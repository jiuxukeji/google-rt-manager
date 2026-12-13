//go:build windows

package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"
	"unsafe"
)

var (
	modKernel32                  = syscall.NewLazyDLL("kernel32.dll")
	procSetDefaultDllDirectories = modKernel32.NewProc("SetDefaultDllDirectories")
	procGetSystemDirectoryW      = modKernel32.NewProc("GetSystemDirectoryW")
	procLocalFree                = modKernel32.NewProc("LocalFree")
	modAdvapi32                  = loadSystemDLL("advapi32.dll")
	procRegOpenKeyExW            = modAdvapi32.NewProc("RegOpenKeyExW")
	procRegQueryValueExW         = modAdvapi32.NewProc("RegQueryValueExW")
	procRegCloseKey              = modAdvapi32.NewProc("RegCloseKey")
	modCrypt32                   = loadSystemDLL("crypt32.dll")
	procCryptProtectData         = modCrypt32.NewProc("CryptProtectData")
	procCryptUnprotectData       = modCrypt32.NewProc("CryptUnprotectData")
)

const (
	loadLibrarySearchSystem32 = 0x00000800
	hkeyLocalMachine          = 0x80000002
	keyRead                   = 0x20019
	keyWow6464Key             = 0x0100
)

func init() {
	// Restrict Windows dynamic DLL search path strictly to System32 to eliminate DLL planting / side-loading (CWE-427)
	// when users double-click KeyPulse-Helper.exe directly from their Downloads folder.
	_, _, _ = procSetDefaultDllDirectories.Call(uintptr(loadLibrarySearchSystem32))
}

// getAuthoritativeSystem32 queries Windows kernel32!GetSystemDirectoryW directly
// instead of trusting spoofable environment variables like SystemRoot.
func getAuthoritativeSystem32() string {
	buf := make([]uint16, 260)
	n, _, _ := procGetSystemDirectoryW.Call(uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)))
	if n > 0 && int(n) < len(buf) {
		dir := strings.TrimSpace(syscall.UTF16ToString(buf[:n]))
		if dir != "" {
			return dir
		}
	}
	return `C:\Windows\System32`
}

func loadSystemDLL(name string) *syscall.LazyDLL {
	full := filepath.Join(getAuthoritativeSystem32(), name)
	if st, err := os.Stat(full); err == nil && !st.IsDir() {
		return syscall.NewLazyDLL(full)
	}
	return syscall.NewLazyDLL(name)
}

type dataBlob struct {
	cbData uint32
	pbData *byte
}

func readRegString(subKey, valueName string) string {
	subPtr, err := syscall.UTF16PtrFromString(subKey)
	if err != nil {
		return ""
	}
	valPtr, err := syscall.UTF16PtrFromString(valueName)
	if err != nil {
		return ""
	}
	var hKey uintptr
	r1, _, _ := procRegOpenKeyExW.Call(
		uintptr(hkeyLocalMachine),
		uintptr(unsafe.Pointer(subPtr)),
		0,
		uintptr(keyRead|keyWow6464Key),
		uintptr(unsafe.Pointer(&hKey)),
	)
	if r1 != 0 {
		return ""
	}
	defer procRegCloseKey.Call(hKey)

	var typ uint32
	var bufLen uint32 = 512
	buf := make([]uint16, bufLen/2)
	r2, _, _ := procRegQueryValueExW.Call(
		hKey,
		uintptr(unsafe.Pointer(valPtr)),
		0,
		uintptr(unsafe.Pointer(&typ)),
		uintptr(unsafe.Pointer(&buf[0])),
		uintptr(unsafe.Pointer(&bufLen)),
	)
	if r2 != 0 {
		return ""
	}
	n := int(bufLen / 2)
	if n > len(buf) {
		n = len(buf)
	}
	return strings.TrimSpace(syscall.UTF16ToString(buf[:n]))
}

func dpapiProtect(plain, entropy []byte) ([]byte, error) {
	if len(plain) == 0 {
		return nil, fmt.Errorf("empty data")
	}
	in := dataBlob{cbData: uint32(len(plain)), pbData: &plain[0]}
	var entPtr uintptr
	var entBlob dataBlob
	if len(entropy) > 0 {
		entBlob = dataBlob{cbData: uint32(len(entropy)), pbData: &entropy[0]}
		entPtr = uintptr(unsafe.Pointer(&entBlob))
	}
	var out dataBlob
	r, _, err := procCryptProtectData.Call(
		uintptr(unsafe.Pointer(&in)),
		0, entPtr, 0, 0,
		0x1, // CRYPTPROTECT_UI_FORBIDDEN
		uintptr(unsafe.Pointer(&out)),
	)
	if r == 0 {
		return nil, fmt.Errorf("CryptProtectData failed: %v", err)
	}
	defer procLocalFree.Call(uintptr(unsafe.Pointer(out.pbData)))
	res := make([]byte, out.cbData)
	copy(res, unsafe.Slice(out.pbData, out.cbData))
	return res, nil
}

func dpapiUnprotect(cipher, entropy []byte) ([]byte, error) {
	if len(cipher) == 0 {
		return nil, fmt.Errorf("empty cipher")
	}
	in := dataBlob{cbData: uint32(len(cipher)), pbData: &cipher[0]}
	var entPtr uintptr
	var entBlob dataBlob
	if len(entropy) > 0 {
		entBlob = dataBlob{cbData: uint32(len(entropy)), pbData: &entropy[0]}
		entPtr = uintptr(unsafe.Pointer(&entBlob))
	}
	var out dataBlob
	r, _, err := procCryptUnprotectData.Call(
		uintptr(unsafe.Pointer(&in)),
		0, entPtr, 0, 0,
		0x1,
		uintptr(unsafe.Pointer(&out)),
	)
	if r == 0 {
		return nil, fmt.Errorf("CryptUnprotectData failed: %v", err)
	}
	defer procLocalFree.Call(uintptr(unsafe.Pointer(out.pbData)))
	rawSlice := unsafe.Slice(out.pbData, out.cbData)
	res := make([]byte, out.cbData)
	copy(res, rawSlice)
	// Wipe DPAPI plaintext buffer before releasing heap memory
	for i := range rawSlice {
		rawSlice[i] = 0
	}
	return res, nil
}

type DeviceIdentity struct {
	DeviceID   string
	DeviceName string
	OSInfo     string
	PublicKey  ed25519.PublicKey
	PrivateKey ed25519.PrivateKey
}

type DeviceProof struct {
	DeviceID     string `json:"device_id"`
	DeviceName   string `json:"device_name"`
	OSInfo       string `json:"os_info"`
	PublicKeyB64 string `json:"public_key_b64"`
	Action       string `json:"action"`
	Timestamp    int64  `json:"timestamp"`
	Nonce        string `json:"nonce"`
	SignatureB64 string `json:"signature_b64"`
}

func collectHardwareFingerprint() string {
	machineGuid := readRegString(`SOFTWARE\Microsoft\Cryptography`, "MachineGuid")
	productID := readRegString(`SOFTWARE\Microsoft\Windows NT\CurrentVersion`, "ProductId")
	host, _ := os.Hostname()
	if machineGuid == "" {
		machineGuid = host
	}
	sum := sha256.Sum256([]byte("kp-hw-v1|" + machineGuid + "|" + productID))
	return hex.EncodeToString(sum[:])
}

func initDeviceIdentity() (*DeviceIdentity, error) {
	machineGuid := readRegString(`SOFTWARE\Microsoft\Cryptography`, "MachineGuid")
	productID := readRegString(`SOFTWARE\Microsoft\Windows NT\CurrentVersion`, "ProductId")
	host, _ := os.Hostname()
	if machineGuid == "" {
		machineGuid = host
	}

	sum := sha256.Sum256([]byte("kp-hw-v1|" + machineGuid + "|" + productID))
	deviceID := "dev_" + hex.EncodeToString(sum[:16])
	entSum := sha256.Sum256([]byte("kp-dpapi-ent-v1|" + machineGuid + "|" + productID))
	entropy := entSum[:]

	baseDir := os.Getenv("LOCALAPPDATA")
	if baseDir == "" {
		baseDir, _ = os.UserHomeDir()
	}
	keyDir := filepath.Join(baseDir, "KeyPulseHelper")
	_ = os.MkdirAll(keyDir, 0o700)
	keyPath := filepath.Join(keyDir, "device.dpapi.key")

	var priv ed25519.PrivateKey
	var pub ed25519.PublicKey

	writeSealedKey := func(p ed25519.PrivateKey) error {
		if lst, lerr := os.Lstat(keyPath); lerr == nil && (lst.Mode()&os.ModeSymlink != 0) {
			return fmt.Errorf("拒绝写入符号链接密钥路径")
		}
		enc, err := dpapiProtect(p, entropy)
		if err != nil {
			return err
		}
		tf, err := os.CreateTemp(keyDir, "device.*.tmp")
		if err != nil {
			return err
		}
		tmp := tf.Name()
		_, werr := tf.Write(enc)
		cerr := tf.Close()
		if werr != nil || cerr != nil {
			_ = os.Remove(tmp)
			if werr != nil {
				return werr
			}
			return cerr
		}
		if err := os.Rename(tmp, keyPath); err != nil {
			_ = os.Remove(keyPath)
			if err2 := os.Rename(tmp, keyPath); err2 != nil {
				_ = os.WriteFile(keyPath, enc, 0o600)
				_ = os.Remove(tmp)
			}
		}
		return nil
	}

	if st, serr := os.Lstat(keyPath); serr == nil && (st.Mode()&os.ModeSymlink == 0) && !st.IsDir() && st.Size() > 0 && st.Size() <= 65536 {
		if raw, err := os.ReadFile(keyPath); err == nil && len(raw) > 0 {
			if dec, derr := dpapiUnprotect(raw, entropy); derr == nil && len(dec) == ed25519.PrivateKeySize {
				priv = make(ed25519.PrivateKey, ed25519.PrivateKeySize)
				copy(priv, dec)
				clear(dec)
				pub = priv.Public().(ed25519.PublicKey)
			} else if decLegacy, lerr := dpapiUnprotect(raw, nil); lerr == nil && len(decLegacy) == ed25519.PrivateKeySize {
				// Seamless migration: upgrade legacy v2.1.2 key file to hardware-entropy DPAPI without changing DeviceID/PublicKey!
				priv = make(ed25519.PrivateKey, ed25519.PrivateKeySize)
				copy(priv, decLegacy)
				clear(decLegacy)
				pub = priv.Public().(ed25519.PublicKey)
				_ = writeSealedKey(priv)
			}
		}
	}
	if len(priv) != ed25519.PrivateKeySize {
		var err error
		pub, priv, err = ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return nil, err
		}
		if err := writeSealedKey(priv); err != nil {
			return nil, err
		}
	}

	return &DeviceIdentity{
		DeviceID:   deviceID,
		DeviceName: host,
		OSInfo:     fmt.Sprintf("%s/%s", runtime.GOOS, runtime.GOARCH),
		PublicKey:  pub,
		PrivateKey: priv,
	}, nil
}

func (d *DeviceIdentity) SignProof(action string) DeviceProof {
	nb := make([]byte, 12)
	_, _ = rand.Read(nb)
	nonce := hex.EncodeToString(nb)
	ts := time.Now().Unix()
	msg := fmt.Sprintf("kp-v1|%s|%s|%d|%s", d.DeviceID, action, ts, nonce)
	sig := ed25519.Sign(d.PrivateKey, []byte(msg))
	return DeviceProof{
		DeviceID:     d.DeviceID,
		DeviceName:   d.DeviceName,
		OSInfo:       d.OSInfo,
		PublicKeyB64: base64.StdEncoding.EncodeToString(d.PublicKey),
		Action:       action,
		Timestamp:    ts,
		Nonce:        nonce,
		SignatureB64: base64.StdEncoding.EncodeToString(sig),
	}
}

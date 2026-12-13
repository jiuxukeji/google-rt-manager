//go:build windows

package main

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"encoding/base32"
	"encoding/binary"
	"fmt"
	"math/big"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode/utf16"
	"unsafe"
)

const (
	inputKeyboard    = 1
	keyeventfKeyUp   = 0x0002
	keyeventfUnicode = 0x0004
	vkBack           = 0x08
	vkReturn         = 0x0D
	vkControl        = 0x11
	vkKeyA           = 0x41
)

var (
	procSendInput = modUser32.NewProc("SendInput")
	// Serialize Win32 SendInput across all 5 concurrent sessions so simultaneous auto-fill
	// clicks NEVER interleave keystrokes between two Chrome windows!
	globalTypeMu sync.Mutex
)

// Exact Windows amd64 layout of INPUT (40 bytes: 4-byte type + 4-byte pad + 32-byte union).
type winKeyboardInput struct {
	WVk         uint16
	WScan       uint16
	DwFlags     uint32
	Time        uint32
	_           uint32
	DwExtraInfo uintptr
}

type winInput struct {
	Type uint32
	_    uint32
	Ki   winKeyboardInput
	_    [8]byte
}

// SessionCredentials stays strictly in local Go process memory (NEVER persisted to disk,
// NEVER transmitted to the cloud server, and explicitly wiped on session end).
type SessionCredentials struct {
	Email      string
	Password   string
	TOTPSecret string
}

func (c *SessionCredentials) Wipe() {
	if c == nil {
		return
	}
	c.Email = ""
	c.Password = ""
	c.TOTPSecret = ""
}

// normalizeTOTPSecret strips spaces/dashes and normalizes Base32 padding.
func normalizeTOTPSecret(raw string) string {
	var b strings.Builder
	for _, r := range strings.ToUpper(strings.TrimSpace(raw)) {
		if (r >= 'A' && r <= 'Z') || (r >= '2' && r <= '7') {
			b.WriteRune(r)
		}
	}
	s := b.String()
	if rem := len(s) % 8; rem != 0 {
		s += strings.Repeat("=", 8-rem)
	}
	return s
}

// generateTOTPAt computes an RFC 6238 6-digit SHA-1 TOTP code (30s period, Google Authenticator compatible).
func generateTOTPAt(secret string, unixSec int64) (string, int, error) {
	norm := normalizeTOTPSecret(secret)
	if len(norm) < 8 {
		return "", 0, fmt.Errorf("2FA 密钥格式无效")
	}
	key, err := base32.StdEncoding.DecodeString(norm)
	if err != nil || len(key) == 0 {
		return "", 0, fmt.Errorf("2FA Base32 解码失败")
	}
	const step int64 = 30
	counter := uint64(unixSec / step)
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], counter)
	mac := hmac.New(sha1.New, key)
	mac.Write(msg[:])
	sum := mac.Sum(nil)
	offset := sum[len(sum)-1] & 0x0f
	binCode := (uint32(sum[offset]&0x7f) << 24) |
		(uint32(sum[offset+1]) << 16) |
		(uint32(sum[offset+2]) << 8) |
		uint32(sum[offset+3])
	code := fmt.Sprintf("%06d", binCode%1000000)
	remaining := int(step - (unixSec % step))
	return code, remaining, nil
}

func generateTOTPNow(secret string) (string, int, error) {
	return generateTOTPAt(secret, time.Now().Unix())
}

func sendInputs(inputs []winInput) error {
	if len(inputs) == 0 {
		return nil
	}
	n, _, err := procSendInput.Call(
		uintptr(len(inputs)),
		uintptr(unsafe.Pointer(&inputs[0])),
		unsafe.Sizeof(inputs[0]),
	)
	if int(n) != len(inputs) {
		return fmt.Errorf("SendInput 发送按键受阻（可能目标窗口被系统隔离或已关闭）: %v", err)
	}
	return nil
}

func randJitterMs(minMs, maxMs int) time.Duration {
	if maxMs <= minMs {
		return time.Duration(minMs) * time.Millisecond
	}
	n, err := rand.Int(rand.Reader, big.NewInt(int64(maxMs-minMs+1)))
	if err != nil {
		return time.Duration(minMs) * time.Millisecond
	}
	return time.Duration(minMs+int(n.Int64())) * time.Millisecond
}

func sendClearInputBox() error {
	// Ctrl+A then Backspace clears any leftover partial text cleanly without side effects.
	seq := []winInput{
		{Type: inputKeyboard, Ki: winKeyboardInput{WVk: vkControl}},
		{Type: inputKeyboard, Ki: winKeyboardInput{WVk: vkKeyA}},
		{Type: inputKeyboard, Ki: winKeyboardInput{WVk: vkKeyA, DwFlags: keyeventfKeyUp}},
		{Type: inputKeyboard, Ki: winKeyboardInput{WVk: vkControl, DwFlags: keyeventfKeyUp}},
		{Type: inputKeyboard, Ki: winKeyboardInput{WVk: vkBack}},
		{Type: inputKeyboard, Ki: winKeyboardInput{WVk: vkBack, DwFlags: keyeventfKeyUp}},
	}
	return sendInputs(seq)
}

func sendEnterKey() error {
	return sendInputs([]winInput{
		{Type: inputKeyboard, Ki: winKeyboardInput{WVk: vkReturn}},
		{Type: inputKeyboard, Ki: winKeyboardInput{WVk: vkReturn, DwFlags: keyeventfKeyUp}},
	})
}

// sendUnicodeString types UTF-16 code units via KEYEVENTF_UNICODE, bypassing Windows IME/layout completely
// so active Chinese IME NEVER garbles email addresses, passwords, or 2FA digits.
func sendUnicodeString(text string) error {
	units := utf16.Encode([]rune(text))
	for _, u := range units {
		pair := []winInput{
			{Type: inputKeyboard, Ki: winKeyboardInput{WScan: u, DwFlags: keyeventfUnicode}},
			{Type: inputKeyboard, Ki: winKeyboardInput{WScan: u, DwFlags: keyeventfUnicode | keyeventfKeyUp}},
		}
		if err := sendInputs(pair); err != nil {
			return err
		}
		time.Sleep(randJitterMs(12, 28))
	}
	return nil
}

// typeIntoSessionWindow focuses the exact Chrome_WidgetWin_1 window belonging to hJob
// and types text cleanly via Win32 SendInput (zero CDP, zero browser extensions).
func typeIntoSessionWindow(hJob syscall.Handle, text string, clearFirst, pressEnter bool) error {
	if text == "" {
		return fmt.Errorf("待填充内容为空")
	}
	globalTypeMu.Lock()
	defer globalTypeMu.Unlock()

	if !focusJobBrowserWindow(hJob) {
		return fmt.Errorf("未找到该会话的独立浏览器窗口（请确认浏览器已打开且未关闭）")
	}
	time.Sleep(240 * time.Millisecond)
	if clearFirst {
		_ = sendClearInputBox()
		time.Sleep(60 * time.Millisecond)
	}
	if err := sendUnicodeString(text); err != nil {
		return err
	}
	if pressEnter {
		time.Sleep(110 * time.Millisecond)
		if err := sendEnterKey(); err != nil {
			return err
		}
	}
	return nil
}

//go:build windows

package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"
)

const (
	processQueryLimitedInfo = 0x1000
	swRestore               = 9
	mbOK                    = 0x00000000
	mbIconError             = 0x00000010
	mbIconInfo              = 0x00000040
	asfwAny                 = 0xFFFFFFFF
	dwmwaUseImmersiveDark   = 20
	dwmwaUseImmersiveDark19 = 19
	dwmwaBorderColor        = 34
	dwmwaCaptionColor       = 35
	dwmwaTextColor          = 36
	swpFrameChangedFlags    = 0x0001 | 0x0002 | 0x0004 | 0x0010 | 0x0020 // NOSIZE|NOMOVE|NOZORDER|NOACTIVATE|FRAMECHANGED
)

var (
	modUser32                    = loadSystemDLL("user32.dll")
	modDwmapi                    = loadSystemDLL("dwmapi.dll")
	procMessageBoxW              = modUser32.NewProc("MessageBoxW")
	procEnumWindows              = modUser32.NewProc("EnumWindows")
	procGetWindowThreadProcessId = modUser32.NewProc("GetWindowThreadProcessId")
	procIsWindowVisible          = modUser32.NewProc("IsWindowVisible")
	procIsIconic                 = modUser32.NewProc("IsIconic")
	procShowWindow               = modUser32.NewProc("ShowWindow")
	procSetForegroundWindow      = modUser32.NewProc("SetForegroundWindow")
	procBringWindowToTop         = modUser32.NewProc("BringWindowToTop")
	procAllowSetForegroundWindow = modUser32.NewProc("AllowSetForegroundWindow")
	procSetWindowPos             = modUser32.NewProc("SetWindowPos")
	procGetClassNameW            = modUser32.NewProc("GetClassNameW")
	procGetWindowTextLengthW     = modUser32.NewProc("GetWindowTextLengthW")
	procGetWindowTextW           = modUser32.NewProc("GetWindowTextW")
	procDwmSetWindowAttribute    = modDwmapi.NewProc("DwmSetWindowAttribute")
	procIsProcessInJob           = modKernel32.NewProc("IsProcessInJob")
)

func showMessageBox(title, text string, flags uintptr) {
	tPtr, err1 := syscall.UTF16PtrFromString(title)
	mPtr, err2 := syscall.UTF16PtrFromString(text)
	if err1 != nil || err2 != nil {
		return
	}
	_, _, _ = procMessageBoxW.Call(0, uintptr(unsafe.Pointer(mPtr)), uintptr(unsafe.Pointer(tPtr)), flags)
}

func defaultLocalConsoleURL(port int) string {
	return fmt.Sprintf("http://127.0.0.1:%d/", port)
}

func validateDesktopUIURL(raw string, port int, devMode bool) string {
	defURL := defaultLocalConsoleURL(port)
	raw = strings.TrimSpace(raw)
	if raw == "" || !devMode {
		return defURL
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return defURL
	}
	host := strings.ToLower(u.Hostname())
	if u.Scheme == "http" && (host == "127.0.0.1" || host == "localhost") {
		return raw
	}
	return defURL
}

func desktopUIProfileDir() (string, error) {
	base := strings.TrimSpace(os.Getenv("LOCALAPPDATA"))
	if base == "" {
		var err error
		base, err = os.UserConfigDir()
		if err != nil {
			base = os.TempDir()
		}
	}
	parent := filepath.Join(base, "KeyPulseHelper")
	if fi, err := os.Lstat(parent); err == nil && fi.Mode()&os.ModeSymlink != 0 {
		return "", fmt.Errorf("拒绝符号链接目录: %s", parent)
	}
	if err := os.MkdirAll(parent, 0o700); err != nil {
		return "", err
	}
	dir := filepath.Join(parent, "desktop-ui")
	if fi, err := os.Lstat(dir); err == nil && fi.Mode()&os.ModeSymlink != 0 {
		return "", fmt.Errorf("拒绝符号链接目录: %s", dir)
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	configureDesktopBrowserPrefs(dir)
	return dir, nil
}

// configureDesktopBrowserPrefs disables Chrome/Edge Password Manager, Autofill, Translate,
// and crash-restore popups inside the dedicated desktop-ui profile so the app feels 100% native.
func configureDesktopBrowserPrefs(profileDir string) {
	defDir := filepath.Join(profileDir, "Default")
	if fi, err := os.Lstat(defDir); err == nil && fi.Mode()&os.ModeSymlink != 0 {
		return
	}
	if err := os.MkdirAll(defDir, 0o700); err != nil {
		return
	}
	prefPath := filepath.Join(defDir, "Preferences")
	if fi, err := os.Lstat(prefPath); err == nil && fi.Mode()&os.ModeSymlink != 0 {
		return
	}

	root := map[string]any{}
	if raw, err := os.ReadFile(prefPath); err == nil && len(raw) > 0 {
		_ = json.Unmarshal(raw, &root)
	}
	ensureObj := func(m map[string]any, key string) map[string]any {
		if sub, ok := m[key].(map[string]any); ok && sub != nil {
			return sub
		}
		sub := map[string]any{}
		m[key] = sub
		return sub
	}

	root["credentials_enable_service"] = false
	root["credentials_enable_autosignin"] = false
	prof := ensureObj(root, "profile")
	prof["password_manager_enabled"] = false
	prof["exit_type"] = "Normal"
	prof["exited_cleanly"] = true
	autofill := ensureObj(root, "autofill")
	autofill["profile_enabled"] = false
	autofill["credit_card_enabled"] = false
	translate := ensureObj(root, "translate")
	translate["enabled"] = false

	encoded, err := json.Marshal(root)
	if err != nil {
		return
	}
	tmp, err := os.CreateTemp(defDir, ".prefs-*.tmp")
	if err != nil {
		return
	}
	tmpName := tmp.Name()
	if _, err := tmp.Write(encoded); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return
	}
	_ = tmp.Close()
	if err := os.Rename(tmpName, prefPath); err != nil {
		_ = os.Remove(prefPath)
		_ = os.Rename(tmpName, prefPath)
	}
}

func applyDarkTitleBar(hwnd uintptr) {
	if hwnd == 0 {
		return
	}
	one := uint32(1)
	captionBGR := uint32(0x00160E0A) // #0a0e16 (BGR) matching sidebar/cmd-bar
	textBGR := uint32(0x00F7EDE6)    // #e6edf7 (BGR)
	borderBGR := uint32(0x003B291E)  // #1e293b (BGR)
	_, _, _ = procDwmSetWindowAttribute.Call(hwnd, uintptr(dwmwaUseImmersiveDark), uintptr(unsafe.Pointer(&one)), unsafe.Sizeof(one))
	_, _, _ = procDwmSetWindowAttribute.Call(hwnd, uintptr(dwmwaUseImmersiveDark19), uintptr(unsafe.Pointer(&one)), unsafe.Sizeof(one))
	_, _, _ = procDwmSetWindowAttribute.Call(hwnd, uintptr(dwmwaCaptionColor), uintptr(unsafe.Pointer(&captionBGR)), unsafe.Sizeof(captionBGR))
	_, _, _ = procDwmSetWindowAttribute.Call(hwnd, uintptr(dwmwaTextColor), uintptr(unsafe.Pointer(&textBGR)), unsafe.Sizeof(textBGR))
	_, _, _ = procDwmSetWindowAttribute.Call(hwnd, uintptr(dwmwaBorderColor), uintptr(unsafe.Pointer(&borderBGR)), unsafe.Sizeof(borderBGR))
	_, _, _ = procSetWindowPos.Call(hwnd, 0, 0, 0, 0, 0, uintptr(swpFrameChangedFlags))
}

type DesktopAppWindow struct {
	mu         sync.Mutex
	jobHandle  syscall.Handle
	procHandle syscall.Handle
	pid        int
	engine     string
	closed     bool
}

func launchDesktopAppWindow(uiURL, proxy string) (*DesktopAppWindow, error) {
	exe := findBrowserExe()
	if exe == "" {
		return nil, fmt.Errorf("未检测到本机 Chrome 或 Microsoft Edge 浏览器，无法打开桌面界面")
	}
	profileDir, err := desktopUIProfileDir()
	if err != nil {
		return nil, err
	}
	args := []string{
		fmt.Sprintf("--user-data-dir=%s", profileDir),
		fmt.Sprintf("--app=%s", uiURL),
		"--window-size=1380,860",
		"--no-first-run",
		"--no-default-browser-check",
		"--noerrdialogs",
		"--disable-infobars",
		"--password-store=basic",
		"--proxy-bypass-list=127.0.0.1;localhost;[::1]",
		"--disable-extensions",
		"--disable-sync",
		"--disable-background-mode",
		"--no-service-autorun",
		"--no-pings",
		"--disable-features=PasswordManager,AutofillServerCommunication,Translate,msEdgeSidebarV2",
	}
	proxy = strings.TrimSpace(proxy)
	if proxy != "" && !hasControlOrSpace(proxy) {
		if strings.HasPrefix(proxy, "http://") || strings.HasPrefix(proxy, "https://") || strings.HasPrefix(proxy, "socks5://") {
			args = append(args, fmt.Sprintf("--proxy-server=%s", proxy))
		} else if strings.HasPrefix(proxy, "socks5h://") {
			args = append(args, fmt.Sprintf("--proxy-server=socks5://%s", strings.TrimPrefix(proxy, "socks5h://")))
		}
	}

	appPtr, err := syscall.UTF16PtrFromString(exe)
	if err != nil {
		return nil, err
	}
	cmdLinePtr, err := syscall.UTF16PtrFromString(buildWindowsCmdLine(exe, args))
	if err != nil {
		return nil, err
	}

	hJobRaw, _, jErr := procCreateJobObjectW.Call(0, 0)
	if hJobRaw == 0 {
		return nil, fmt.Errorf("CreateJobObjectW failed: %v", jErr)
	}
	hJob := syscall.Handle(hJobRaw)

	var limitInfo jobObjectExtendedLimitInfoStruct
	limitInfo.BasicLimitInformation.LimitFlags = jobObjectLimitKillOnJobClose
	rSet, _, sErr := procSetInformationJobObject.Call(
		uintptr(hJob),
		uintptr(jobObjectExtendedLimitInfo),
		uintptr(unsafe.Pointer(&limitInfo)),
		unsafe.Sizeof(limitInfo),
	)
	if rSet == 0 {
		_ = syscall.CloseHandle(hJob)
		return nil, fmt.Errorf("SetInformationJobObject failed: %v", sErr)
	}

	var si syscall.StartupInfo
	si.Cb = uint32(unsafe.Sizeof(si))
	var pi syscall.ProcessInformation
	if err := syscall.CreateProcess(appPtr, cmdLinePtr, nil, nil, false, detachedProcessFlag|createSuspendedFlag, nil, nil, &si, &pi); err != nil {
		_ = syscall.CloseHandle(hJob)
		return nil, err
	}

	rAssign, _, aErr := procAssignProcessToJobObject.Call(uintptr(hJob), uintptr(pi.Process))
	if rAssign == 0 {
		_ = syscall.TerminateProcess(pi.Process, 1)
		_ = syscall.CloseHandle(pi.Thread)
		_ = syscall.CloseHandle(pi.Process)
		_ = syscall.CloseHandle(hJob)
		return nil, fmt.Errorf("AssignProcessToJobObject failed: %v", aErr)
	}

	_, _, _ = procResumeThread.Call(uintptr(pi.Thread))
	_ = syscall.CloseHandle(pi.Thread)

	dw := &DesktopAppWindow{
		jobHandle:  hJob,
		procHandle: pi.Process,
		pid:        int(pi.ProcessId),
		engine:     filepath.Base(exe),
	}
	go dw.applyDarkThemeWhenReady()
	return dw, nil
}

func (w *DesktopAppWindow) findMainHwnd() uintptr {
	w.mu.Lock()
	hJob := w.jobHandle
	w.mu.Unlock()
	if hJob == 0 || hJob == syscall.InvalidHandle {
		return 0
	}
	var targetHwnd uintptr
	var fallbackHwnd uintptr
	cb := syscall.NewCallback(func(hwnd uintptr, _ uintptr) uintptr {
		vis, _, _ := procIsWindowVisible.Call(hwnd)
		if vis == 0 {
			return 1
		}
		var pid uint32
		_, _, _ = procGetWindowThreadProcessId.Call(hwnd, uintptr(unsafe.Pointer(&pid)))
		if !isPIDInJob(pid, hJob) {
			return 1
		}
		var clsBuf [128]uint16
		n, _, _ := procGetClassNameW.Call(hwnd, uintptr(unsafe.Pointer(&clsBuf[0])), uintptr(len(clsBuf)))
		cls := ""
		if n > 0 && int(n) < len(clsBuf) {
			cls = syscall.UTF16ToString(clsBuf[:n])
		}
		tLen, _, _ := procGetWindowTextLengthW.Call(hwnd)
		if cls == "Chrome_WidgetWin_1" && tLen > 0 {
			targetHwnd = hwnd
			return 0
		}
		if fallbackHwnd == 0 && tLen > 0 {
			fallbackHwnd = hwnd
		}
		return 1
	})
	_, _, _ = procEnumWindows.Call(cb, 0)
	if targetHwnd != 0 {
		return targetHwnd
	}
	return fallbackHwnd
}

func (w *DesktopAppWindow) applyDarkThemeWhenReady() {
	deadline := time.Now().Add(8 * time.Second)
	for time.Now().Before(deadline) {
		w.mu.Lock()
		closed := w.closed
		w.mu.Unlock()
		if closed {
			return
		}
		if hwnd := w.findMainHwnd(); hwnd != 0 {
			applyDarkTitleBar(hwnd)
			// Re-apply once more after Chrome finishes initial non-client frame paint
			time.Sleep(350 * time.Millisecond)
			applyDarkTitleBar(hwnd)
			return
		}
		time.Sleep(60 * time.Millisecond)
	}
}

// Wait blocks until the main desktop application browser process exits (when the user closes the window).
func (w *DesktopAppWindow) Wait() {
	if w == nil {
		return
	}
	w.mu.Lock()
	hProc := w.procHandle
	w.mu.Unlock()
	if hProc == 0 || hProc == syscall.InvalidHandle {
		return
	}
	_, _ = syscall.WaitForSingleObject(hProc, syscall.INFINITE)
}

// Close terminates any residual processes inside the UI Job Object and releases all Win32 handles.
func (w *DesktopAppWindow) Close() {
	if w == nil {
		return
	}
	w.mu.Lock()
	if w.closed {
		w.mu.Unlock()
		return
	}
	w.closed = true
	hJob := w.jobHandle
	hProc := w.procHandle
	w.jobHandle = 0
	w.procHandle = 0
	w.mu.Unlock()

	if hJob != 0 && hJob != syscall.InvalidHandle {
		terminateBrowserJob(hJob)
	}
	if hProc != 0 && hProc != syscall.InvalidHandle {
		_ = syscall.CloseHandle(hProc)
	}
}

func isPIDInJob(pid uint32, hJob syscall.Handle) bool {
	if pid == 0 || hJob == 0 || hJob == syscall.InvalidHandle {
		return false
	}
	hProc, err := syscall.OpenProcess(processQueryLimitedInfo, false, pid)
	if err != nil || hProc == 0 {
		return false
	}
	defer syscall.CloseHandle(hProc)
	var inJob int32
	r, _, _ := procIsProcessInJob.Call(uintptr(hProc), uintptr(hJob), uintptr(unsafe.Pointer(&inJob)))
	return r != 0 && inJob != 0
}

// Focus locates the visible top-level window inside this DesktopAppWindow's Win32 Job Object and brings it to front.
func (w *DesktopAppWindow) Focus() bool {
	if w == nil {
		return false
	}
	targetHwnd := w.findMainHwnd()
	if targetHwnd == 0 {
		return false
	}
	applyDarkTitleBar(targetHwnd)
	iconic, _, _ := procIsIconic.Call(targetHwnd)
	if iconic != 0 {
		_, _, _ = procShowWindow.Call(targetHwnd, swRestore)
	}
	_, _, _ = procBringWindowToTop.Call(targetHwnd)
	_, _, _ = procSetForegroundWindow.Call(targetHwnd)
	return true
}

func focusExistingInstance(addr string) bool {
	// Permit the already-running primary instance to bring its window to the foreground cleanly.
	_, _, _ = procAllowSetForegroundWindow.Call(uintptr(asfwAny))
	client := &http.Client{
		Timeout: 2 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	req, err := http.NewRequest(http.MethodPost, fmt.Sprintf("http://%s/ui/focus", addr), bytes.NewReader([]byte("{}")))
	if err != nil {
		return false
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return false
	}
	var out struct {
		OK      bool `json:"ok"`
		Focused bool `json:"focused"`
	}
	_ = json.NewDecoder(io.LimitReader(resp.Body, 4<<10)).Decode(&out)
	return out.OK && out.Focused
}

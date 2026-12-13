//go:build windows

package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"
	"unsafe"
)

var (
	procCreateJobObjectW         = modKernel32.NewProc("CreateJobObjectW")
	procSetInformationJobObject  = modKernel32.NewProc("SetInformationJobObject")
	procAssignProcessToJobObject = modKernel32.NewProc("AssignProcessToJobObject")
	procTerminateJobObject       = modKernel32.NewProc("TerminateJobObject")
	procResumeThread             = modKernel32.NewProc("ResumeThread")
	procGetWindow                = modUser32.NewProc("GetWindow")
)

const (
	jobObjectExtendedLimitInfo    = 9
	jobObjectLimitKillOnJobClose  = 0x00002000
	createSuspendedFlag           = 0x00000004
	detachedProcessFlag           = 0x00000008
	gwOwner                       = 4
)

// Exact Windows amd64 layout of JOBOBJECT_EXTENDED_LIMIT_INFORMATION (144 bytes).
type jobObjectBasicLimitInfo struct {
	PerProcessUserTimeLimit int64
	PerJobUserTimeLimit     int64
	LimitFlags              uint32
	_                       uint32
	MinimumWorkingSetSize   uintptr
	MaximumWorkingSetSize   uintptr
	ActiveProcessLimit      uint32
	_                       uint32
	Affinity                uintptr
	PriorityClass           uint32
	SchedulingClass         uint32
}

type ioCounters struct {
	ReadOperationCount  uint64
	WriteOperationCount uint64
	OtherOperationCount uint64
	ReadTransferCount   uint64
	WriteTransferCount  uint64
	OtherTransferCount  uint64
}

type jobObjectExtendedLimitInfoStruct struct {
	BasicLimitInformation jobObjectBasicLimitInfo
	IoInfo                ioCounters
	ProcessMemoryLimit    uintptr
	JobMemoryLimit        uintptr
	PeakProcessMemoryUsed uintptr
	PeakJobMemoryUsed     uintptr
}

func findBrowserExe() string {
	home, _ := os.UserHomeDir()
	envChrome := strings.Trim(strings.TrimSpace(os.Getenv("CHROME_PATH")), `"`)
	if envChrome != "" {
		base := strings.ToLower(filepath.Base(envChrome))
		if base != "chrome.exe" && base != "msedge.exe" {
			envChrome = ""
		}
	}
	candidates := []string{
		envChrome,
		readRegString(`SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\chrome.exe`, ""),
		`D:\Google\Chrome\Application\chrome.exe`,
		`C:\Program Files\Google\Chrome\Application\chrome.exe`,
		`C:\Program Files (x86)\Google\Chrome\Application\chrome.exe`,
		filepath.Join(home, `AppData\Local\Google\Chrome\Application\chrome.exe`),
		readRegString(`SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\msedge.exe`, ""),
		`C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe`,
		`C:\Program Files\Microsoft\Edge\Application\msedge.exe`,
	}
	for _, c := range candidates {
		c = strings.Trim(strings.TrimSpace(c), `"`)
		if c == "" {
			continue
		}
		base := strings.ToLower(filepath.Base(c))
		if base != "chrome.exe" && base != "msedge.exe" {
			continue
		}
		if st, err := os.Stat(c); err == nil && !st.IsDir() {
			return c
		}
	}
	return ""
}

type BrowserLaunchResult struct {
	Launched bool   `json:"launched"`
	Manual   bool   `json:"manual,omitempty"`
	Engine   string `json:"engine,omitempty"`
	PID      int    `json:"pid,omitempty"`
	Profile  string `json:"profile,omitempty"`
	Error    string `json:"error,omitempty"`
}

func buildWindowsCmdLine(exe string, args []string) string {
	parts := make([]string, 0, len(args)+1)
	parts = append(parts, syscall.EscapeArg(exe))
	for _, a := range args {
		parts = append(parts, syscall.EscapeArg(a))
	}
	return strings.Join(parts, " ")
}

// launchIsolatedBrowser spawns Chrome/Edge suspended inside a dedicated Win32 Kernel Job Object
// configured with JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE:
//   - Zero powershell.exe / cmd.exe / taskkill.exe child processes (zero shell injection, clean EDR posture).
//   - Zero Windows PID-reuse collateral kill risk.
//   - Kernel automatically terminates the entire Chrome process tree (including GPU/renderer/crashpad)
//     on TerminateJobObject OR even if KeyPulse-Helper.exe crashes / is killed via Task Manager.
func launchIsolatedBrowser(url, proxy, profileDir string, slotIndex int) (BrowserLaunchResult, syscall.Handle) {
	exe := findBrowserExe()
	if exe == "" {
		return BrowserLaunchResult{Launched: false, Profile: profileDir, Error: "未找到本机 Chrome 或 Edge 浏览器"}, 0
	}
	// Pre-seed clean Chrome preferences to suppress "Save password?" and "Translate page?" bubble popups!
	configureDesktopBrowserPrefs(profileDir)
	col := slotIndex % 8
	row := (slotIndex / 8) % 4
	x := 70 + col*46 + row*24
	y := 48 + col*34 + row*22
	args := []string{
		fmt.Sprintf("--user-data-dir=%s", profileDir),
		"--no-first-run",
		"--no-default-browser-check",
		"--disable-extensions",
		"--disable-sync",
		"--no-pings",
		"--proxy-bypass-list=127.0.0.1;localhost;[::1]",
		"--disable-blink-features=AutomationControlled",
		"--window-size=1080,780",
		fmt.Sprintf("--window-position=%d,%d", x, y),
	}
	proxy = strings.TrimSpace(proxy)
	if proxy != "" && !hasControlOrSpace(proxy) {
		if strings.HasPrefix(proxy, "http://") || strings.HasPrefix(proxy, "https://") || strings.HasPrefix(proxy, "socks5://") {
			args = append(args, fmt.Sprintf("--proxy-server=%s", proxy))
		} else if strings.HasPrefix(proxy, "socks5h://") {
			args = append(args, fmt.Sprintf("--proxy-server=socks5://%s", strings.TrimPrefix(proxy, "socks5h://")))
		}
	}
	args = append(args, url)

	appPtr, err := syscall.UTF16PtrFromString(exe)
	if err != nil {
		return BrowserLaunchResult{Launched: false, Profile: profileDir, Error: err.Error()}, 0
	}
	cmdLinePtr, err := syscall.UTF16PtrFromString(buildWindowsCmdLine(exe, args))
	if err != nil {
		return BrowserLaunchResult{Launched: false, Profile: profileDir, Error: err.Error()}, 0
	}

	hJobRaw, _, jErr := procCreateJobObjectW.Call(0, 0)
	if hJobRaw == 0 {
		return BrowserLaunchResult{Launched: false, Profile: profileDir, Error: fmt.Sprintf("CreateJobObjectW failed: %v", jErr)}, 0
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
		return BrowserLaunchResult{Launched: false, Profile: profileDir, Error: fmt.Sprintf("SetInformationJobObject failed: %v", sErr)}, 0
	}

	var si syscall.StartupInfo
	si.Cb = uint32(unsafe.Sizeof(si))
	var pi syscall.ProcessInformation
	if err := syscall.CreateProcess(appPtr, cmdLinePtr, nil, nil, false, detachedProcessFlag|createSuspendedFlag, nil, nil, &si, &pi); err != nil {
		_ = syscall.CloseHandle(hJob)
		return BrowserLaunchResult{Launched: false, Profile: profileDir, Error: err.Error()}, 0
	}

	// Assign suspended Chrome root process to our Job Object BEFORE its first instruction executes.
	rAssign, _, aErr := procAssignProcessToJobObject.Call(uintptr(hJob), uintptr(pi.Process))
	if rAssign == 0 {
		_ = syscall.TerminateProcess(pi.Process, 1)
		_ = syscall.CloseHandle(pi.Thread)
		_ = syscall.CloseHandle(pi.Process)
		_ = syscall.CloseHandle(hJob)
		return BrowserLaunchResult{Launched: false, Profile: profileDir, Error: fmt.Sprintf("AssignProcessToJobObject failed: %v", aErr)}, 0
	}

	_, _, _ = procResumeThread.Call(uintptr(pi.Thread))
	pid := int(pi.ProcessId)
	_ = syscall.CloseHandle(pi.Thread)
	_ = syscall.CloseHandle(pi.Process)

	return BrowserLaunchResult{
		Launched: true,
		Engine:   filepath.Base(exe),
		PID:      pid,
		Profile:  profileDir,
	}, hJob
}

func terminateBrowserJob(hJob syscall.Handle) {
	if hJob == 0 || hJob == syscall.InvalidHandle {
		return
	}
	_, _, _ = procTerminateJobObject.Call(uintptr(hJob), 1)
	_ = syscall.CloseHandle(hJob)
}

// openURLInBrowserJob opens targetURL as a new tab inside the session's already-running isolated
// Chrome/Edge profile (sharing its Google login session cookies) by invoking the browser with the
// identical --user-data-dir. If the user manually closed the browser window, Chrome starts a fresh
// window inside the SAME Win32 Job Object so kernel cleanup & profile isolation remain 100% intact.
func openURLInBrowserJob(targetURL, proxy, profileDir string, slotIndex int, existingJob syscall.Handle) (BrowserLaunchResult, syscall.Handle) {
	if existingJob == 0 || existingJob == syscall.InvalidHandle {
		return launchIsolatedBrowser(targetURL, proxy, profileDir, slotIndex)
	}
	exe := findBrowserExe()
	if exe == "" {
		return BrowserLaunchResult{Launched: false, Profile: profileDir, Error: "未找到本机 Chrome 或 Edge 浏览器"}, existingJob
	}
	col := slotIndex % 8
	row := (slotIndex / 8) % 4
	x := 70 + col*46 + row*24
	y := 48 + col*34 + row*22
	args := []string{
		fmt.Sprintf("--user-data-dir=%s", profileDir),
		"--no-first-run",
		"--no-default-browser-check",
		"--disable-extensions",
		"--disable-sync",
		"--no-pings",
		"--proxy-bypass-list=127.0.0.1;localhost;[::1]",
		"--disable-blink-features=AutomationControlled",
		"--window-size=1080,780",
		fmt.Sprintf("--window-position=%d,%d", x, y),
		targetURL,
	}
	proxy = strings.TrimSpace(proxy)
	if proxy != "" && !hasControlOrSpace(proxy) {
		if strings.HasPrefix(proxy, "http://") || strings.HasPrefix(proxy, "https://") || strings.HasPrefix(proxy, "socks5://") {
			args = append(args[:len(args)-1], fmt.Sprintf("--proxy-server=%s", proxy), targetURL)
		} else if strings.HasPrefix(proxy, "socks5h://") {
			args = append(args[:len(args)-1], fmt.Sprintf("--proxy-server=socks5://%s", strings.TrimPrefix(proxy, "socks5h://")), targetURL)
		}
	}

	appPtr, err := syscall.UTF16PtrFromString(exe)
	if err != nil {
		return BrowserLaunchResult{Launched: false, Profile: profileDir, Error: err.Error()}, existingJob
	}
	cmdLinePtr, err := syscall.UTF16PtrFromString(buildWindowsCmdLine(exe, args))
	if err != nil {
		return BrowserLaunchResult{Launched: false, Profile: profileDir, Error: err.Error()}, existingJob
	}

	var si syscall.StartupInfo
	si.Cb = uint32(unsafe.Sizeof(si))
	var pi syscall.ProcessInformation
	if err := syscall.CreateProcess(appPtr, cmdLinePtr, nil, nil, false, detachedProcessFlag|createSuspendedFlag, nil, nil, &si, &pi); err != nil {
		return BrowserLaunchResult{Launched: false, Profile: profileDir, Error: err.Error()}, existingJob
	}
	// Assign to the existing Win32 Job Object BEFORE first instruction executes.
	_, _, _ = procAssignProcessToJobObject.Call(uintptr(existingJob), uintptr(pi.Process))
	_, _, _ = procResumeThread.Call(uintptr(pi.Thread))
	pid := int(pi.ProcessId)
	_ = syscall.CloseHandle(pi.Thread)
	_ = syscall.CloseHandle(pi.Process)

	go func(hj syscall.Handle) {
		time.Sleep(350 * time.Millisecond)
		focusJobBrowserWindow(hj)
	}(existingJob)

	return BrowserLaunchResult{
		Launched: true,
		Engine:   filepath.Base(exe),
		PID:      pid,
		Profile:  profileDir,
	}, existingJob
}

func findJobBrowserWindow(hJob syscall.Handle) (uintptr, string) {
	if hJob == 0 || hJob == syscall.InvalidHandle {
		return 0, ""
	}
	var targetHwnd, fallbackHwnd uintptr
	var targetTitle, fallbackTitle string
	cb := syscall.NewCallback(func(hwnd uintptr, _ uintptr) uintptr {
		vis, _, _ := procIsWindowVisible.Call(hwnd)
		if vis == 0 {
			return 1
		}
		// Skip owned Chrome bubbles/dialogs (such as "Save password?" / "要保存密码吗？" popups)
		owner, _, _ := procGetWindow.Call(hwnd, gwOwner)
		if owner != 0 {
			return 1
		}
		var pid uint32
		_, _, _ = procGetWindowThreadProcessId.Call(hwnd, uintptr(unsafe.Pointer(&pid)))
		if !isPIDInJob(pid, hJob) {
			return 1
		}
		var clsBuf [128]uint16
		n, _, _ := procGetClassNameW.Call(hwnd, uintptr(unsafe.Pointer(&clsBuf[0])), uintptr(len(clsBuf)))
		if n == 0 || int(n) >= len(clsBuf) || syscall.UTF16ToString(clsBuf[:n]) != "Chrome_WidgetWin_1" {
			return 1
		}
		var titleBuf [512]uint16
		tn, _, _ := procGetWindowTextW.Call(hwnd, uintptr(unsafe.Pointer(&titleBuf[0])), uintptr(len(titleBuf)))
		if tn > 0 && int(tn) < len(titleBuf) {
			t := strings.TrimSpace(syscall.UTF16ToString(titleBuf[:tn]))
			if t != "" {
				if strings.Contains(t, "Chrome") || strings.Contains(t, "Edge") || strings.Contains(t, "Chromium") {
					targetHwnd = hwnd
					targetTitle = t
					return 0
				}
				if fallbackHwnd == 0 {
					fallbackHwnd = hwnd
					fallbackTitle = t
				}
			}
		}
		return 1
	})
	_, _, _ = procEnumWindows.Call(cb, 0)
	if targetHwnd != 0 {
		return targetHwnd, targetTitle
	}
	return fallbackHwnd, fallbackTitle
}

func getJobBrowserWindowTitle(hJob syscall.Handle) string {
	_, title := findJobBrowserWindow(hJob)
	return title
}

func focusJobBrowserWindow(hJob syscall.Handle) bool {
	hwnd, _ := findJobBrowserWindow(hJob)
	if hwnd == 0 {
		return false
	}
	iconic, _, _ := procIsIconic.Call(hwnd)
	if iconic != 0 {
		_, _, _ = procShowWindow.Call(hwnd, swRestore)
	}
	_, _, _ = procBringWindowToTop.Call(hwnd)
	_, _, _ = procSetForegroundWindow.Call(hwnd)
	return true
}

func removeProfileDir(profileDir string) bool {
	if profileDir == "" {
		return false
	}
	for i := 0; i < 6; i++ {
		if err := os.RemoveAll(profileDir); err == nil {
			return true
		}
		time.Sleep(500 * time.Millisecond)
	}
	_, err := os.Stat(profileDir)
	return os.IsNotExist(err)
}

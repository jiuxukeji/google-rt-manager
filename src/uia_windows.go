//go:build windows

package main

import (
	"fmt"
	"net/url"
	"runtime"
	"strings"
	"syscall"
	"time"
	"unsafe"
)

var (
	modOle32    = loadSystemDLL("ole32.dll")
	modOleAut32 = loadSystemDLL("oleaut32.dll")

	procCoInitializeEx   = modOle32.NewProc("CoInitializeEx")
	procCoUninitialize   = modOle32.NewProc("CoUninitialize")
	procCoCreateInstance = modOle32.NewProc("CoCreateInstance")
	procVariantClear     = modOleAut32.NewProc("VariantClear")
	procSysAllocString   = modOleAut32.NewProc("SysAllocString")
	procSysFreeString    = modOleAut32.NewProc("SysFreeString")
	procSysStringLen     = modOleAut32.NewProc("SysStringLen")
	procLstrcpynW        = modKernel32.NewProc("lstrcpynW")
	procEnumChildWindows = modUser32.NewProc("EnumChildWindows")
)

type comGUID struct {
	Data1 uint32
	Data2 uint16
	Data3 uint16
	Data4 [8]byte
}

// CLSID_CUIAutomation {ff48dba4-60ef-4201-aa87-54103eef594e}
var clsidCUIAutomation = comGUID{0xff48dba4, 0x60ef, 0x4201, [8]byte{0xaa, 0x87, 0x54, 0x10, 0x3e, 0xef, 0x59, 0x4e}}

// IID_IUIAutomation {30cbe57d-d9d0-452a-ab13-7ac5ac4825ee}
var iidIUIAutomation = comGUID{0x30cbe57d, 0xd9d0, 0x452a, [8]byte{0xab, 0x13, 0x7a, 0xc5, 0xac, 0x48, 0x25, 0xee}}

type comVariant struct {
	vt   uint16
	r1   uint16
	r2   uint16
	r3   uint16
	val1 uintptr
	val2 uintptr
}

type comObject struct {
	vtbl *[64]uintptr
}

const (
	uiaTreeScopeDescendants = 4

	uiaControlTypePropertyID      = 30003
	uiaNamePropertyID             = 30005
	uiaHasKeyboardFocusPropertyID = 30008
	uiaIsEnabledPropertyID        = 30010
	uiaAutomationIDPropertyID     = 30011
	uiaClassNamePropertyID        = 30012
	uiaIsPasswordPropertyID       = 30019
	uiaValueValuePropertyID       = 30045

	uiaButtonControlTypeID    = 50000
	uiaCheckBoxControlTypeID  = 50002
	uiaEditControlTypeID      = 50004
	uiaHyperlinkControlTypeID = 50005
	uiaListItemControlTypeID  = 50007
	uiaTextControlTypeID      = 50020
	uiaDocumentControlTypeID  = 50030

	uiaInvokePatternID = 10000
	uiaValuePatternID  = 10002
	uiaTogglePatternID = 10015
)

func comRelease(p *comObject) {
	if p != nil && p.vtbl != nil {
		_, _, _ = syscall.SyscallN(p.vtbl[2], uintptr(unsafe.Pointer(p)))
	}
}

func uiaGetPropBSTR(el *comObject, propID int32) string {
	if el == nil || el.vtbl == nil {
		return ""
	}
	var v comVariant
	hr, _, _ := syscall.SyscallN(el.vtbl[10], uintptr(unsafe.Pointer(el)), uintptr(propID), uintptr(unsafe.Pointer(&v)))
	if int32(hr) < 0 {
		return ""
	}
	defer procVariantClear.Call(uintptr(unsafe.Pointer(&v)))
	if v.vt == 8 && v.val1 != 0 { // VT_BSTR
		n, _, _ := procSysStringLen.Call(v.val1)
		if n > 0 && n < 1<<16 {
			buf := make([]uint16, n+1)
			_, _, _ = procLstrcpynW.Call(uintptr(unsafe.Pointer(&buf[0])), v.val1, n+1)
			return syscall.UTF16ToString(buf[:n])
		}
	}
	return ""
}

func uiaGetPropBool(el *comObject, propID int32) bool {
	if el == nil || el.vtbl == nil {
		return false
	}
	var v comVariant
	hr, _, _ := syscall.SyscallN(el.vtbl[10], uintptr(unsafe.Pointer(el)), uintptr(propID), uintptr(unsafe.Pointer(&v)))
	if int32(hr) < 0 {
		return false
	}
	defer procVariantClear.Call(uintptr(unsafe.Pointer(&v)))
	return v.vt == 11 && int16(v.val1) != 0
}

type uiaSession struct {
	uia       *comObject
	condDoc   *comObject
	condEdit  *comObject
	condBtn   *comObject
	condCheck *comObject
	condLink  *comObject
	condItem  *comObject
	condText  *comObject
	comInited bool
}

// newUIASession binds the calling goroutine to a single OS thread and initializes
// Windows COM IUIAutomation cleanly (pure Win32 System32 ole32/oleaut32, zero CDP).
func newUIASession() (*uiaSession, error) {
	runtime.LockOSThread()
	hr, _, _ := procCoInitializeEx.Call(0, 0) // COINIT_MULTITHREADED
	// S_OK (0) or S_FALSE (1) means we must call CoUninitialize; RPC_E_CHANGED_MODE (0x80010106) means already init'd in STA.
	inited := int32(hr) >= 0

	var uia *comObject
	hr2, _, _ := procCoCreateInstance.Call(
		uintptr(unsafe.Pointer(&clsidCUIAutomation)),
		0,
		1, // CLSCTX_INPROC_SERVER
		uintptr(unsafe.Pointer(&iidIUIAutomation)),
		uintptr(unsafe.Pointer(&uia)),
	)
	if int32(hr2) < 0 || uia == nil {
		if inited {
			procCoUninitialize.Call()
		}
		runtime.UnlockOSThread()
		return nil, fmt.Errorf("CoCreateInstance(CUIAutomation) failed: 0x%x", uint32(hr2))
	}

	mkCtrlCond := func(ctrlType int32) *comObject {
		v := comVariant{vt: 3, val1: uintptr(ctrlType)} // VT_I4
		var c *comObject
		_, _, _ = syscall.SyscallN(uia.vtbl[23], uintptr(unsafe.Pointer(uia)), uintptr(uiaControlTypePropertyID), uintptr(unsafe.Pointer(&v)), uintptr(unsafe.Pointer(&c)))
		return c
	}

	return &uiaSession{
		uia:       uia,
		condDoc:   mkCtrlCond(uiaDocumentControlTypeID),
		condEdit:  mkCtrlCond(uiaEditControlTypeID),
		condBtn:   mkCtrlCond(uiaButtonControlTypeID),
		condCheck: mkCtrlCond(uiaCheckBoxControlTypeID),
		condLink:  mkCtrlCond(uiaHyperlinkControlTypeID),
		condItem:  mkCtrlCond(uiaListItemControlTypeID),
		condText:  mkCtrlCond(uiaTextControlTypeID),
		comInited: inited,
	}, nil
}

func (u *uiaSession) Close() {
	if u == nil {
		return
	}
	comRelease(u.condDoc)
	comRelease(u.condEdit)
	comRelease(u.condBtn)
	comRelease(u.condCheck)
	comRelease(u.condLink)
	comRelease(u.condItem)
	comRelease(u.condText)
	comRelease(u.uia)
	u.uia = nil
	if u.comInited {
		procCoUninitialize.Call()
	}
	runtime.UnlockOSThread()
}

func (u *uiaSession) condForType(ctrlType int32) *comObject {
	switch ctrlType {
	case uiaDocumentControlTypeID:
		return u.condDoc
	case uiaEditControlTypeID:
		return u.condEdit
	case uiaButtonControlTypeID:
		return u.condBtn
	case uiaCheckBoxControlTypeID:
		return u.condCheck
	case uiaHyperlinkControlTypeID:
		return u.condLink
	case uiaListItemControlTypeID:
		return u.condItem
	case uiaTextControlTypeID:
		return u.condText
	}
	return nil
}

type uiaEditInfo struct {
	Name       string
	Value      string
	Automation string
	ClassName  string
	HasFocus   bool
	IsPassword bool
	IsEnabled  bool
}

type uiaButtonInfo struct {
	Name       string
	Automation string
	IsEnabled  bool
}

type uiaCheckInfo struct {
	Name    string
	Checked bool
}

type pageSnapshot struct {
	HWND          uintptr
	WindowTitle   string
	URL           string
	DocURL        string
	OmniboxURL    string
	IsChromeError bool
	HasDocument   bool
	Edits         []uiaEditInfo
	Buttons       []uiaButtonInfo
	CheckBoxes    []uiaCheckInfo
	Texts         []string
	AllTextLower  string
}

func normalizeOmniboxURL(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if strings.HasPrefix(s, "http://") || strings.HasPrefix(s, "https://") || strings.HasPrefix(s, "chrome-error://") || strings.HasPrefix(s, "about:") {
		return s
	}
	if strings.Contains(s, ".") && !strings.ContainsAny(s, " \t") {
		return "https://" + s
	}
	return s
}

func sanitizeURLForUI(raw string) string {
	u, err := url.Parse(normalizeOmniboxURL(raw))
	if err != nil || u.Host == "" {
		return ""
	}
	p := u.Path
	if len(p) > 48 {
		p = p[:48] + "…"
	}
	return u.Host + p
}

// findChromeRenderHWND locates Chrome/Edge's active web content child HWND (Chrome_RenderWidgetHostHWND)
// in <0.1ms via Win32 EnumChildWindows, avoiding expensive full-window UIA chrome scans!
func findChromeRenderHWND(parent uintptr) uintptr {
	if parent == 0 {
		return 0
	}
	var found uintptr
	cb := syscall.NewCallback(func(child uintptr, _ uintptr) uintptr {
		var clsBuf [64]uint16
		n, _, _ := procGetClassNameW.Call(child, uintptr(unsafe.Pointer(&clsBuf[0])), uintptr(len(clsBuf)))
		if n > 0 && int(n) < len(clsBuf) && syscall.UTF16ToString(clsBuf[:n]) == "Chrome_RenderWidgetHostHWND" {
			found = child
			return 0
		}
		return 1
	})
	_, _, _ = procEnumChildWindows.Call(parent, cb, 0)
	return found
}

func (u *uiaSession) getRootAndDoc(hwnd uintptr) (root *comObject, doc *comObject) {
	if u == nil || u.uia == nil || hwnd == 0 {
		return nil, nil
	}
	// Fast path (<1ms): obtain the web Document directly from Chrome_RenderWidgetHostHWND!
	if renderHwnd := findChromeRenderHWND(hwnd); renderHwnd != 0 {
		var rEl *comObject
		_, _, _ = syscall.SyscallN(u.uia.vtbl[6], uintptr(unsafe.Pointer(u.uia)), renderHwnd, uintptr(unsafe.Pointer(&rEl)))
		if rEl != nil {
			// Check if rEl itself is already the Document, else FindFirst(condDoc) inside the tiny render root
			var ctVar comVariant
			hr, _, _ := syscall.SyscallN(rEl.vtbl[10], uintptr(unsafe.Pointer(rEl)), uintptr(uiaControlTypePropertyID), uintptr(unsafe.Pointer(&ctVar)))
			isDoc := int32(hr) >= 0 && ctVar.vt == 3 && int32(ctVar.val1) == uiaDocumentControlTypeID
			procVariantClear.Call(uintptr(unsafe.Pointer(&ctVar)))
			if isDoc {
				// AddRef so callers can safely Release both root and doc independently!
				_, _, _ = syscall.SyscallN(rEl.vtbl[1], uintptr(unsafe.Pointer(rEl)))
				return rEl, rEl
			}
			if u.condDoc != nil {
				_, _, _ = syscall.SyscallN(rEl.vtbl[5], uintptr(unsafe.Pointer(rEl)), uintptr(uiaTreeScopeDescendants), uintptr(unsafe.Pointer(u.condDoc)), uintptr(unsafe.Pointer(&doc)))
			}
			if doc != nil {
				return rEl, doc
			}
			comRelease(rEl)
		}
	}
	// Fallback path: top-level browser HWND
	_, _, _ = syscall.SyscallN(u.uia.vtbl[6], uintptr(unsafe.Pointer(u.uia)), hwnd, uintptr(unsafe.Pointer(&root)))
	if root == nil {
		return nil, nil
	}
	if u.condDoc != nil {
		_, _, _ = syscall.SyscallN(root.vtbl[5], uintptr(unsafe.Pointer(root)), uintptr(uiaTreeScopeDescendants), uintptr(unsafe.Pointer(u.condDoc)), uintptr(unsafe.Pointer(&doc)))
	}
	return root, doc
}

func (u *uiaSession) InspectWindow(hwnd uintptr, title string) *pageSnapshot {
	snap := &pageSnapshot{
		HWND:        hwnd,
		WindowTitle: title,
	}
	root, doc := u.getRootAndDoc(hwnd)
	if root == nil {
		return snap
	}
	defer comRelease(root)

	if doc != nil {
		defer comRelease(doc)
		snap.HasDocument = true
		snap.DocURL = normalizeOmniboxURL(uiaGetPropBSTR(doc, uiaValueValuePropertyID))
		if strings.HasPrefix(strings.ToLower(snap.DocURL), "chrome-error://") {
			snap.IsChromeError = true
		}

		// Collect web Edits inside Document
		if u.condEdit != nil {
			var arr *comObject
			_, _, _ = syscall.SyscallN(doc.vtbl[6], uintptr(unsafe.Pointer(doc)), uintptr(uiaTreeScopeDescendants), uintptr(unsafe.Pointer(u.condEdit)), uintptr(unsafe.Pointer(&arr)))
			if arr != nil {
				var cnt int32
				_, _, _ = syscall.SyscallN(arr.vtbl[3], uintptr(unsafe.Pointer(arr)), uintptr(unsafe.Pointer(&cnt)))
				for i := int32(0); i < cnt && i < 12; i++ {
					var el *comObject
					_, _, _ = syscall.SyscallN(arr.vtbl[4], uintptr(unsafe.Pointer(arr)), uintptr(i), uintptr(unsafe.Pointer(&el)))
					if el == nil {
						continue
					}
					snap.Edits = append(snap.Edits, uiaEditInfo{
						Name:       uiaGetPropBSTR(el, uiaNamePropertyID),
						Value:      uiaGetPropBSTR(el, uiaValueValuePropertyID),
						Automation: uiaGetPropBSTR(el, uiaAutomationIDPropertyID),
						ClassName:  uiaGetPropBSTR(el, uiaClassNamePropertyID),
						HasFocus:   uiaGetPropBool(el, uiaHasKeyboardFocusPropertyID),
						IsPassword: uiaGetPropBool(el, uiaIsPasswordPropertyID),
						IsEnabled:  uiaGetPropBool(el, uiaIsEnabledPropertyID),
					})
					comRelease(el)
				}
				comRelease(arr)
			}
		}

		// Collect web Buttons inside Document
		if u.condBtn != nil {
			var arr *comObject
			_, _, _ = syscall.SyscallN(doc.vtbl[6], uintptr(unsafe.Pointer(doc)), uintptr(uiaTreeScopeDescendants), uintptr(unsafe.Pointer(u.condBtn)), uintptr(unsafe.Pointer(&arr)))
			if arr != nil {
				var cnt int32
				_, _, _ = syscall.SyscallN(arr.vtbl[3], uintptr(unsafe.Pointer(arr)), uintptr(unsafe.Pointer(&cnt)))
				for i := int32(0); i < cnt && i < 40; i++ {
					var el *comObject
					_, _, _ = syscall.SyscallN(arr.vtbl[4], uintptr(unsafe.Pointer(arr)), uintptr(i), uintptr(unsafe.Pointer(&el)))
					if el == nil {
						continue
					}
					nm := strings.TrimSpace(uiaGetPropBSTR(el, uiaNamePropertyID))
					aid := strings.TrimSpace(uiaGetPropBSTR(el, uiaAutomationIDPropertyID))
					if nm != "" || aid != "" {
						snap.Buttons = append(snap.Buttons, uiaButtonInfo{
							Name:       nm,
							Automation: aid,
							IsEnabled:  uiaGetPropBool(el, uiaIsEnabledPropertyID),
						})
					}
					comRelease(el)
				}
				comRelease(arr)
			}
		}

		// Collect web CheckBoxes inside Document
		if u.condCheck != nil {
			var arr *comObject
			_, _, _ = syscall.SyscallN(doc.vtbl[6], uintptr(unsafe.Pointer(doc)), uintptr(uiaTreeScopeDescendants), uintptr(unsafe.Pointer(u.condCheck)), uintptr(unsafe.Pointer(&arr)))
			if arr != nil {
				var cnt int32
				_, _, _ = syscall.SyscallN(arr.vtbl[3], uintptr(unsafe.Pointer(arr)), uintptr(unsafe.Pointer(&cnt)))
				for i := int32(0); i < cnt && i < 12; i++ {
					var el *comObject
					_, _, _ = syscall.SyscallN(arr.vtbl[4], uintptr(unsafe.Pointer(arr)), uintptr(i), uintptr(unsafe.Pointer(&el)))
					if el == nil {
						continue
					}
					nm := strings.TrimSpace(uiaGetPropBSTR(el, uiaNamePropertyID))
					checked := false
					var tog *comObject
					_, _, _ = syscall.SyscallN(el.vtbl[16], uintptr(unsafe.Pointer(el)), uintptr(uiaTogglePatternID), uintptr(unsafe.Pointer(&tog)))
					if tog != nil {
						var state int32
						_, _, _ = syscall.SyscallN(tog.vtbl[4], uintptr(unsafe.Pointer(tog)), uintptr(unsafe.Pointer(&state)))
						checked = state == 1
						comRelease(tog)
					}
					snap.CheckBoxes = append(snap.CheckBoxes, uiaCheckInfo{Name: nm, Checked: checked})
					comRelease(el)
				}
				comRelease(arr)
			}
		}

		// Collect web visible Texts inside Document (for accurate CAPTCHA & stage detection)
		if u.condText != nil {
			var arr *comObject
			_, _, _ = syscall.SyscallN(doc.vtbl[6], uintptr(unsafe.Pointer(doc)), uintptr(uiaTreeScopeDescendants), uintptr(unsafe.Pointer(u.condText)), uintptr(unsafe.Pointer(&arr)))
			if arr != nil {
				var cnt int32
				_, _, _ = syscall.SyscallN(arr.vtbl[3], uintptr(unsafe.Pointer(arr)), uintptr(unsafe.Pointer(&cnt)))
				for i := int32(0); i < cnt && i < 70; i++ {
					var el *comObject
					_, _, _ = syscall.SyscallN(arr.vtbl[4], uintptr(unsafe.Pointer(arr)), uintptr(i), uintptr(unsafe.Pointer(&el)))
					if el == nil {
						continue
					}
					t := strings.TrimSpace(uiaGetPropBSTR(el, uiaNamePropertyID))
					if t != "" {
						snap.Texts = append(snap.Texts, t)
					}
					comRelease(el)
				}
				comRelease(arr)
			}
		}
	}

	// Only scan browser chrome Omnibox when Document URL is missing or chrome-error:// (avoids costly full-window scans!)
	if (snap.DocURL == "" || snap.IsChromeError) && u.condEdit != nil {
		var el *comObject
		_, _, _ = syscall.SyscallN(root.vtbl[5], uintptr(unsafe.Pointer(root)), uintptr(uiaTreeScopeDescendants), uintptr(unsafe.Pointer(u.condEdit)), uintptr(unsafe.Pointer(&el)))
		if el != nil {
			if uiaGetPropBSTR(el, uiaClassNamePropertyID) == "OmniboxViewViews" {
				snap.OmniboxURL = normalizeOmniboxURL(uiaGetPropBSTR(el, uiaValueValuePropertyID))
			}
			comRelease(el)
		}
	}

	if snap.DocURL != "" && !snap.IsChromeError {
		snap.URL = snap.DocURL
	} else {
		snap.URL = snap.OmniboxURL
	}

	var b strings.Builder
	b.WriteString(strings.ToLower(snap.WindowTitle))
	for _, t := range snap.Texts {
		b.WriteByte(' ')
		b.WriteString(strings.ToLower(t))
	}
	for _, btn := range snap.Buttons {
		b.WriteByte(' ')
		b.WriteString(strings.ToLower(btn.Name))
	}
	for _, ed := range snap.Edits {
		b.WriteByte(' ')
		b.WriteString(strings.ToLower(ed.Name))
	}
	snap.AllTextLower = b.String()
	return snap
}

func bringWindowFront(hwnd uintptr) {
	if hwnd == 0 {
		return
	}
	iconic, _, _ := procIsIconic.Call(hwnd)
	if iconic != 0 {
		_, _, _ = procShowWindow.Call(hwnd, swRestore)
	}
	_, _, _ = procBringWindowToTop.Call(hwnd)
	_, _, _ = procSetForegroundWindow.Call(hwnd)
}

// FocusAndTypeEdit fills a matching web <input> cleanly using Chromium's native UIA ValuePattern
// (which dispatches trusted Blink input+change events and works even in background windows or under UIPI
// where SendInput is blocked!), falling back to Win32 SendInput only if ValuePattern is unsupported.
// When pressEnter is true, it invokes the page's primary submit button ("下一步"/"Next"/etc.) via UIA
// InvokePattern (zero focus stealing!), falling back to SendInput(Enter) if no submit button exists.
func (u *uiaSession) FocusAndTypeEdit(hwnd uintptr, matcher func(uiaEditInfo) bool, text string, pressEnter bool) (bool, error) {
	root, doc := u.getRootAndDoc(hwnd)
	if root == nil {
		return false, fmt.Errorf("未找到浏览器窗口")
	}
	defer comRelease(root)
	if doc == nil || u.condEdit == nil {
		return false, nil
	}
	defer comRelease(doc)

	var arr *comObject
	_, _, _ = syscall.SyscallN(doc.vtbl[6], uintptr(unsafe.Pointer(doc)), uintptr(uiaTreeScopeDescendants), uintptr(unsafe.Pointer(u.condEdit)), uintptr(unsafe.Pointer(&arr)))
	if arr == nil {
		return false, nil
	}
	defer comRelease(arr)

	var target *comObject
	var cnt int32
	_, _, _ = syscall.SyscallN(arr.vtbl[3], uintptr(unsafe.Pointer(arr)), uintptr(unsafe.Pointer(&cnt)))
	for i := int32(0); i < cnt && i < 12; i++ {
		var el *comObject
		_, _, _ = syscall.SyscallN(arr.vtbl[4], uintptr(unsafe.Pointer(arr)), uintptr(i), uintptr(unsafe.Pointer(&el)))
		if el == nil {
			continue
		}
		info := uiaEditInfo{
			Name:       uiaGetPropBSTR(el, uiaNamePropertyID),
			Value:      uiaGetPropBSTR(el, uiaValueValuePropertyID),
			Automation: uiaGetPropBSTR(el, uiaAutomationIDPropertyID),
			ClassName:  uiaGetPropBSTR(el, uiaClassNamePropertyID),
			HasFocus:   uiaGetPropBool(el, uiaHasKeyboardFocusPropertyID),
			IsPassword: uiaGetPropBool(el, uiaIsPasswordPropertyID),
			IsEnabled:  uiaGetPropBool(el, uiaIsEnabledPropertyID),
		}
		if matcher(info) {
			target = el
			break
		}
		comRelease(el)
	}
	if target == nil {
		return false, nil
	}
	defer comRelease(target)

	// Path 1 (Preferred): UIA ValuePattern::SetValue(BSTR) -> Blink dispatches trusted input+change events
	// without needing foreground focus or SendInput (works across 5 background windows & locked/UIPI sessions!).
	filledByValuePattern := false
	var valPat *comObject
	hrP, _, _ := syscall.SyscallN(target.vtbl[16], uintptr(unsafe.Pointer(target)), uintptr(uiaValuePatternID), uintptr(unsafe.Pointer(&valPat)))
	if int32(hrP) >= 0 && valPat != nil {
		if u16Ptr, err := syscall.UTF16PtrFromString(text); err == nil {
			bstr, _, _ := procSysAllocString.Call(uintptr(unsafe.Pointer(u16Ptr)))
			if bstr != 0 {
				_, _, _ = syscall.SyscallN(target.vtbl[3], uintptr(unsafe.Pointer(target))) // SetFocus()
				hrSet, _, _ := syscall.SyscallN(valPat.vtbl[3], uintptr(unsafe.Pointer(valPat)), bstr)
				procSysFreeString.Call(bstr)
				if int32(hrSet) >= 0 {
					filledByValuePattern = true
				}
			}
		}
		comRelease(valPat)
	}

	if filledByValuePattern {
		if !pressEnter {
			return true, nil
		}
		time.Sleep(180 * time.Millisecond)
		// Prefer UIA InvokePattern on the page's Next/Submit button directly inside the ALREADY-FOUND doc (zero re-scan!)
		submitted := u.invokeInDoc(hwnd, doc, []int32{uiaButtonControlTypeID}, func(name, aid string) bool {
			low := strings.ToLower(strings.TrimSpace(name))
			la := strings.ToLower(strings.TrimSpace(aid))
			return low == "下一步" || low == "next" || low == "继续" || low == "continue" ||
				low == "登录" || low == "sign in" ||
				la == "identifiernext" || la == "passwordnext" || la == "totpnext"
		})
		if submitted {
			return true, nil
		}
		// Fallback to Enter key if page had no matching submit button
		globalTypeMu.Lock()
		bringWindowFront(hwnd)
		time.Sleep(100 * time.Millisecond)
		_, _, _ = syscall.SyscallN(target.vtbl[3], uintptr(unsafe.Pointer(target)))
		time.Sleep(60 * time.Millisecond)
		_ = sendEnterKey()
		globalTypeMu.Unlock()
		return true, nil
	}

	// Path 2 (Fallback): Win32 foreground SendInput
	globalTypeMu.Lock()
	defer globalTypeMu.Unlock()

	bringWindowFront(hwnd)
	time.Sleep(160 * time.Millisecond)
	_, _, _ = syscall.SyscallN(target.vtbl[3], uintptr(unsafe.Pointer(target))) // SetFocus()
	time.Sleep(120 * time.Millisecond)

	// Clear existing content cleanly with Ctrl+A + Backspace, then type unicode characters + optional Enter.
	_ = sendClearInputBox()
	time.Sleep(55 * time.Millisecond)
	if err := sendUnicodeString(text); err != nil {
		return false, err
	}
	if pressEnter {
		time.Sleep(110 * time.Millisecond)
		if err := sendEnterKey(); err != nil {
			return false, err
		}
	}
	time.Sleep(100 * time.Millisecond)
	return true, nil
}

// InvokeDocElement finds a clickable element (Button / Hyperlink / ListItem) in the web Document and invokes it.
// Uses IUIAutomationInvokePattern first (works even without moving mouse), falling back to SetFocus + Enter.
func (u *uiaSession) InvokeDocElement(hwnd uintptr, ctrlTypes []int32, matcher func(name, aid string) bool) bool {
	root, doc := u.getRootAndDoc(hwnd)
	if root == nil {
		return false
	}
	defer comRelease(root)
	if doc == nil {
		return false
	}
	defer comRelease(doc)
	return u.invokeInDoc(hwnd, doc, ctrlTypes, matcher)
}

func (u *uiaSession) invokeInDoc(hwnd uintptr, doc *comObject, ctrlTypes []int32, matcher func(name, aid string) bool) bool {
	if doc == nil {
		return false
	}

	for _, ct := range ctrlTypes {
		cond := u.condForType(ct)
		if cond == nil {
			continue
		}
		var arr *comObject
		_, _, _ = syscall.SyscallN(doc.vtbl[6], uintptr(unsafe.Pointer(doc)), uintptr(uiaTreeScopeDescendants), uintptr(unsafe.Pointer(cond)), uintptr(unsafe.Pointer(&arr)))
		if arr == nil {
			continue
		}
		var cnt int32
		_, _, _ = syscall.SyscallN(arr.vtbl[3], uintptr(unsafe.Pointer(arr)), uintptr(unsafe.Pointer(&cnt)))
		for i := int32(0); i < cnt && i < 50; i++ {
			var el *comObject
			_, _, _ = syscall.SyscallN(arr.vtbl[4], uintptr(unsafe.Pointer(arr)), uintptr(i), uintptr(unsafe.Pointer(&el)))
			if el == nil {
				continue
			}
			nm := strings.TrimSpace(uiaGetPropBSTR(el, uiaNamePropertyID))
			aid := strings.TrimSpace(uiaGetPropBSTR(el, uiaAutomationIDPropertyID))
			enabled := uiaGetPropBool(el, uiaIsEnabledPropertyID)
			if enabled && matcher(nm, aid) {
				var inv *comObject
				hrP, _, _ := syscall.SyscallN(el.vtbl[16], uintptr(unsafe.Pointer(el)), uintptr(uiaInvokePatternID), uintptr(unsafe.Pointer(&inv)))
				if int32(hrP) >= 0 && inv != nil {
					hrI, _, _ := syscall.SyscallN(inv.vtbl[3], uintptr(unsafe.Pointer(inv)))
					comRelease(inv)
					comRelease(el)
					comRelease(arr)
					if int32(hrI) >= 0 {
						return true
					}
					return false
				}
				// Fallback: SetFocus + Enter inside globalTypeMu
				globalTypeMu.Lock()
				bringWindowFront(hwnd)
				time.Sleep(120 * time.Millisecond)
				_, _, _ = syscall.SyscallN(el.vtbl[3], uintptr(unsafe.Pointer(el)))
				time.Sleep(100 * time.Millisecond)
				_ = sendEnterKey()
				globalTypeMu.Unlock()
				comRelease(el)
				comRelease(arr)
				return true
			}
			comRelease(el)
		}
		comRelease(arr)
	}
	return false
}

// CheckDocCheckBox ensures a matching CheckBox inside Document is checked via IUIAutomationTogglePattern.
func (u *uiaSession) CheckDocCheckBox(hwnd uintptr, matcher func(name string) bool) bool {
	root, doc := u.getRootAndDoc(hwnd)
	if root == nil {
		return false
	}
	defer comRelease(root)
	if doc == nil || u.condCheck == nil {
		return false
	}
	defer comRelease(doc)

	var arr *comObject
	_, _, _ = syscall.SyscallN(doc.vtbl[6], uintptr(unsafe.Pointer(doc)), uintptr(uiaTreeScopeDescendants), uintptr(unsafe.Pointer(u.condCheck)), uintptr(unsafe.Pointer(&arr)))
	if arr == nil {
		return false
	}
	defer comRelease(arr)

	var cnt int32
	_, _, _ = syscall.SyscallN(arr.vtbl[3], uintptr(unsafe.Pointer(arr)), uintptr(unsafe.Pointer(&cnt)))
	for i := int32(0); i < cnt && i < 12; i++ {
		var el *comObject
		_, _, _ = syscall.SyscallN(arr.vtbl[4], uintptr(unsafe.Pointer(arr)), uintptr(i), uintptr(unsafe.Pointer(&el)))
		if el == nil {
			continue
		}
		nm := strings.TrimSpace(uiaGetPropBSTR(el, uiaNamePropertyID))
		if matcher(nm) {
			var tog *comObject
			_, _, _ = syscall.SyscallN(el.vtbl[16], uintptr(unsafe.Pointer(el)), uintptr(uiaTogglePatternID), uintptr(unsafe.Pointer(&tog)))
			if tog != nil {
				var state int32
				_, _, _ = syscall.SyscallN(tog.vtbl[4], uintptr(unsafe.Pointer(tog)), uintptr(unsafe.Pointer(&state)))
				if state == 0 {
					_, _, _ = syscall.SyscallN(tog.vtbl[3], uintptr(unsafe.Pointer(tog))) // Toggle()
				}
				comRelease(tog)
				comRelease(el)
				return true
			}
		}
		comRelease(el)
	}
	return false
}

// =========================================================================
// Pure-Go State Classification & CAPTCHA / Verification Challenge Detection
// =========================================================================

func containsAny(s string, subs ...string) bool {
	for _, sub := range subs {
		if sub != "" && strings.Contains(s, sub) {
			return true
		}
	}
	return false
}

// detectManualChallenge strictly detects ANY CAPTCHA, reCAPTCHA, human-verification,
// phone verification, or account error state. Whenever this returns true, the engine
// MUST NEVER click or type — it immediately pauses and lets the user complete it manually.
func detectManualChallenge(snap *pageSnapshot, hasTOTP bool) (bool, string) {
	if snap == nil {
		return false, ""
	}
	lowURL := strings.ToLower(snap.URL)
	lowTxt := snap.AllTextLower

	// 1) Explicit Google CAPTCHA / reCAPTCHA / identity / phone challenge URLs
	if strings.Contains(lowURL, "accounts.google.com") {
		if containsAny(lowURL,
			"/challenge/recaptcha",
			"/challenge/captcha",
			"/challenge/kpe",
			"/challenge/ipp",
			"/challenge/iap",
			"/challenge/dp",
			"/challenge/bc",
			"/challenge/az",
			"/challenge/sk",
			"/challenge/ootp",
			"/signin/rejected",
			"/disabled/",
			"/speedbump/idv",
			"/confirmidentifier",
		) {
			return true, "谷歌验证码 / 安全核验"
		}
		// Unknown /challenge/* path that is NOT pwd, totp, or selection
		if strings.Contains(lowURL, "/challenge/") &&
			!strings.Contains(lowURL, "/challenge/pwd") &&
			!strings.Contains(lowURL, "/challenge/totp") &&
			!strings.Contains(lowURL, "/challenge/selection") {
			return true, "谷歌附加安全验证"
		}
		// Account/password errors — stop typing and let user inspect!
		if containsAny(lowTxt,
			"couldn't find your google account", "找不到您的 google 账号", "找不到您的google账号",
			"wrong password", "密码错误", "您输入的密码有误",
			"wrong code", "验证码无效", "验证码有误", "try again or click forgot",
			"this browser or app may not be secure", "此浏览器或应用可能不安全",
			"your account has been disabled", "您的账号已被停用",
		) {
			return true, "账号或密码异常提示"
		}
		// Inline CAPTCHA box or text (can appear directly on /signin/identifier or /challenge/pwd!)
		for _, ed := range snap.Edits {
			en := strings.ToLower(ed.Name)
			ea := strings.ToLower(ed.Automation)
			if ea == "ca" || containsAny(en, "captcha", "type the text", "hear or see", "输入您听到或看到的文字", "请输入您看到的文字", "图形验证码") {
				return true, "图形验证码（CAPTCHA）"
			}
		}
		if containsAny(lowTxt,
			"recaptcha", "i'm not a robot", "not a robot", "type the text you hear or see",
			"进行人机身份验证", "我不是机器人", "输入您听到或看到的文字", "请输入您看到的文字",
			"confirm you're not a robot", "确认您不是机器人",
			"enter a phone number", "输入电话号码", "get a verification code",
		) {
			return true, "谷歌人机验证码 / 手机验证"
		}
		// TOTP step without a configured 2FA secret -> pause for user to type manually
		if strings.Contains(lowURL, "/challenge/totp") && !hasTOTP {
			return true, "2FA 动态验证码（未配置密钥）"
		}
	}

	// 2) Other Google verification / CAPTCHA challenges (only if user manually navigates to Cloud Console)
	if strings.Contains(lowURL, "console.cloud.google.com") || strings.Contains(lowURL, "shell.cloud.google.com") {
		if containsAny(lowTxt,
			"recaptcha", "i'm not a robot", "not a robot", "verify you are human", "confirm you're not a robot",
			"进行人机身份验证", "我不是机器人", "确认您不是机器人",
			"verify your account", "verify your identity", "confirm your identity", "security check",
			"验证您的账号", "验证您的身份", "确认您的身份", "安全检查",
			"complete the captcha", "完成验证码", "phone verification", "手机验证",
		) {
			return true, "谷歌人机安全验证"
		}
	}

	return false, ""
}

func isValidationUnlockURL(rawURL string) bool {
	s := strings.TrimSpace(rawURL)
	if s == "" {
		return false
	}
	low := strings.ToLower(s)
	parseIn := s
	if !strings.HasPrefix(low, "http://") && !strings.HasPrefix(low, "https://") {
		parseIn = "https://" + parseIn
	}
	u, err := url.Parse(parseIn)
	if err != nil || u == nil {
		return false
	}
	host := strings.ToLower(u.Hostname())
	p := strings.ToLower(u.Path)
	return host == "developers.google.com" && strings.Contains(p, "/gemini-code-assist/auth/auth_success")
}

// classifyGooglePage determines the exact deterministic workflow state from Chrome's live UIA snapshot.
func classifyGooglePage(snap *pageSnapshot, hasTOTP bool) (state string, reason string) {
	if snap == nil || strings.TrimSpace(snap.URL) == "" {
		return "loading", ""
	}
	if snap.IsChromeError {
		return "network_error", "页面加载连接中断"
	}
	if paused, why := detectManualChallenge(snap, hasTOTP); paused {
		return "captcha", why
	}

	lowURL := strings.ToLower(strings.TrimSpace(snap.URL))
	lowTxt := snap.AllTextLower
	parseInput := strings.TrimSpace(snap.URL)
	if !strings.HasPrefix(lowURL, "http://") && !strings.HasPrefix(lowURL, "https://") {
		parseInput = "https://" + parseInput
	}
	host := ""
	urlPath := ""
	if pu, pErr := url.Parse(parseInput); pErr == nil && pu != nil {
		host = strings.ToLower(pu.Hostname())
		urlPath = strings.ToLower(pu.Path)
	}

	// 0) Local loopback login-done confirmation page
	if (host == "127.0.0.1" || host == "localhost") && strings.HasPrefix(urlPath, "/login-done") {
		return "login_done_page", ""
	}

	// 0b) Official Google Gemini Code Assist / Antigravity verification-success landing page
	if isValidationUnlockURL(snap.URL) {
		return "validation_unlocked", ""
	}

	// 1) Antigravity OAuth authorization pages (Step 2: RT Extraction)
	if host == "accounts.google.com" &&
		(strings.Contains(urlPath, "/o/oauth2/") || strings.Contains(urlPath, "/signin/oauth/") || strings.Contains(urlPath, "/v3/signin/oauth")) {
		if !snap.HasDocument {
			return "loading", ""
		}
		// Consent screen: look for Continue / Allow / 继续 / 允许 button
		for _, btn := range snap.Buttons {
			bn := strings.ToLower(strings.TrimSpace(btn.Name))
			if btn.IsEnabled && (bn == "continue" || bn == "allow" || bn == "继续" || bn == "允许") {
				return "oauth_consent", ""
			}
		}
		if containsAny(lowTxt, "choose an account", "选择账号", "选择一个账号", "use another account", "使用其他账号") {
			return "oauth_chooser", ""
		}
		return "oauth_wait", ""
	}

	// 2) Google Sign-In pages (Step 1)
	if host == "accounts.google.com" {
		if !snap.HasDocument {
			return "loading", ""
		}
		if strings.Contains(urlPath, "/challenge/totp") {
			return "google_totp", ""
		}
		if strings.Contains(urlPath, "/challenge/selection") {
			if hasTOTP && containsAny(lowTxt, "authenticator", "身份验证器") {
				return "google_2fa_select", ""
			}
			return "captcha", "谷歌二次验证方式选择"
		}
		if strings.Contains(urlPath, "/challenge/pwd") {
			return "google_password", ""
		}
		// Check password Edit first (in case URL didn't update yet)
		for _, ed := range snap.Edits {
			if ed.IsPassword && ed.IsEnabled {
				return "google_password", ""
			}
		}
		// Check TOTP Edit by AutomationId
		for _, ed := range snap.Edits {
			ea := strings.ToLower(ed.Automation)
			if ea == "totppin" || ea == "idvpin" {
				return "google_totp", ""
			}
		}
		// Email identifier page
		if strings.Contains(urlPath, "/identifier") || strings.Contains(urlPath, "servicelogin") {
			for _, ed := range snap.Edits {
				if !ed.IsPassword && ed.IsEnabled {
					return "google_email", ""
				}
			}
			return "loading", ""
		}
		// Post-login Google Account landing URLs on accounts.google.com
		if strings.HasPrefix(urlPath, "/manageaccount") || strings.HasPrefix(urlPath, "/signoutoptions") {
			return "google_logged_in", ""
		}
		// Post-login speedbump (e.g. passkey / recovery prompt)
		if containsAny(urlPath, "/speedbump/", "/signin/v2/sl/pwd") {
			return "google_interstitial", ""
		}
		return "loading", ""
	}

	// 3) Post-login Google interstitial domain (gds.google.com passkey/recovery prompt)
	if host == "gds.google.com" {
		return "google_interstitial", ""
	}

	// 4) Post-login Google Account home (login succeeded; never jump to Cloud Shell!)
	if host == "myaccount.google.com" && !strings.HasPrefix(urlPath, "/intro") {
		if !snap.HasDocument {
			return "loading", ""
		}
		return "google_logged_in", ""
	}
	_ = lowURL

	return "loading", ""
}

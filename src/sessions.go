//go:build windows

package main

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"fmt"
	"html"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"
)

func listenLoopbackExclusive(port int) (net.Listener, error) {
	lc := net.ListenConfig{
		Control: func(network, address string, c syscall.RawConn) error {
			var sockErr error
			if err := c.Control(func(fd uintptr) {
				// Windows SO_EXCLUSIVEADDRUSE = ^SO_REUSEADDR (-5): prevents multi-user/local wildcard socket hijacking.
				sockErr = syscall.SetsockoptInt(syscall.Handle(fd), syscall.SOL_SOCKET, ^syscall.SO_REUSEADDR, 1)
			}); err != nil {
				return err
			}
			return sockErr
		},
	}
	return lc.Listen(context.Background(), "tcp4", fmt.Sprintf("127.0.0.1:%d", port))
}

func hasControlOrSpace(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] <= 0x20 || s[i] == 0x7f {
			return true
		}
	}
	return false
}

func validateAuthURL(raw string, expectedPort int, allowDevLocal bool) (*url.URL, error) {
	s := strings.TrimSpace(raw)
	if s == "" || len(s) > 4096 || hasControlOrSpace(s) {
		return nil, fmt.Errorf("auth_url 缺失、过长或包含非法空白/控制字符")
	}
	u, err := url.Parse(s)
	if err != nil {
		return nil, fmt.Errorf("auth_url 格式无效")
	}
	host := strings.ToLower(u.Hostname())
	if u.Scheme == "https" && host == "accounts.google.com" && strings.HasPrefix(u.Path, "/o/oauth2/") {
		// Pin redirect_uri strictly to THIS session's loopback callback port so Google can never redirect tokens to an external domain!
		q := u.Query()
		wantRedir := fmt.Sprintf("http://127.0.0.1:%d/oauth2callback", expectedPort)
		if q.Get("redirect_uri") != wantRedir {
			return nil, fmt.Errorf("安全拦截：auth_url 的 redirect_uri 必须严格绑定当前会话回环端口（%s）", wantRedir)
		}
		if q.Get("response_type") != "code" {
			return nil, fmt.Errorf("安全拦截：auth_url 的 response_type 必须为 code")
		}
		return u, nil
	}
	if allowDevLocal && (u.Scheme == "http" || u.Scheme == "https") && (host == "127.0.0.1" || host == "localhost") {
		return u, nil
	}
	return nil, fmt.Errorf("安全拦截：生产模式仅允许打开 Google 官方 OAuth 授权地址（https://accounts.google.com/o/oauth2/...）")
}

func validateProxyOverride(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", nil
	}
	if len(s) > 256 || hasControlOrSpace(s) {
		return "", fmt.Errorf("代理地址包含非法空白或控制字符")
	}
	u, err := url.Parse(s)
	if err != nil {
		return "", fmt.Errorf("无效代理格式")
	}
	host := strings.ToLower(u.Hostname())
	if host != "127.0.0.1" && host != "localhost" {
		return "", fmt.Errorf("安全拦截：HTTP 接口仅允许配置本机环回代理（127.0.0.1）")
	}
	switch u.Scheme {
	case "http", "https", "socks5", "socks5h":
		return s, nil
	default:
		return "", fmt.Errorf("不支持的代理协议")
	}
}

const (
	DefaultMaxConcurrentSessions = 0 // 0 = 无限制自动并发窗口 (v1.0.1+)
	MaxConcurrentSessions        = 0
	MaxAllowedConcurrency        = 500
	PortRangeStart               = 5387
	PortRangeEnd                 = 5450
	// Strictly hardcoded official Google entry URLs for the streamlined 2-step workflow:
	//   Step 1: Open Google Sign-In directly (after sign-in, lands on Google Account / shows "登录完成" — NEVER opens Cloud Shell!)
	//   Step 2: Advance directly to the session's pre-validated Antigravity OAuth URL (RT extraction)
	GoogleLoginURL       = "https://accounts.google.com/"
	GoogleAccountHomeURL = "https://myaccount.google.com/"
)

func isGoogleLoginCompletedTitle(rawTitle string) bool {
	t := strings.TrimSpace(rawTitle)
	if t == "" {
		return false
	}
	// Strip standard Chromium/Edge suffix
	for _, suf := range []string{" - Google Chrome", " - Microsoft\u200b Edge", " - Microsoft Edge", " - Chromium"} {
		if strings.HasSuffix(t, suf) {
			t = strings.TrimSpace(strings.TrimSuffix(t, suf))
			break
		}
	}
	low := strings.ToLower(t)
	if low == "" {
		return false
	}
	// Reject any sign-in / 2FA / account chooser / blank / challenge titles
	for _, pending := range []string{
		"登录", "登入", "sign in", "signin", "login",
		"选择账号", "选择帐户", "choose an account",
		"验证", "verify", "verification", "challenge", "2-step", "两步",
		"新标签页", "new tab", "untitled", "about:blank",
		"accounts.google.com", "servicelogin", "recover", "找回", "privacy", "隐私", "terms", "条款",
	} {
		if strings.Contains(low, pending) {
			return false
		}
	}
	// Match post-login landing title on myaccount.google.com / Google Account home
	for _, okKw := range []string{
		"google 账号", "google 帐户", "google account",
		"首页 - google", "home - google", "myaccount.google.com",
	} {
		if strings.Contains(low, okKw) {
			return true
		}
	}
	return false
}

var validSessionIDRe = regexp.MustCompile(`^[a-f0-9]{12,64}$`)
var validProfileDirNameRe = regexp.MustCompile(`^(?:[a-f0-9]{12,64}|(?:acct|unlock)_goa_[a-f0-9]{8,32})$`)

type Session struct {
	ID               string              `json:"session_id"`
	Slot             int                 `json:"slot"`
	Port             int                 `json:"port"`
	Stage            string              `json:"stage"` // prepared|login_google|login_done|waiting|code_received|extracting|verifying|done|timeout|cancelled|error
	FlowMode         string              `json:"flow_mode"`
	AutoOpen           bool                `json:"auto_open"`
	AutoPilot          bool                `json:"auto_pilot"`
	KeepBrowserOpen    bool                `json:"keep_browser_open"`
	AutoOpenValidation bool                `json:"auto_open_validation"`
	ValidationWatching bool                `json:"validation_watching,omitempty"`
	PausedForCaptcha   bool                `json:"paused_for_captcha,omitempty"`
	PauseReason      string              `json:"pause_reason,omitempty"`
	CurrentURL       string              `json:"current_url,omitempty"`
	ProxyIP          string              `json:"proxy_ip,omitempty"`
	ProxyCountry     string              `json:"proxy_country,omitempty"`
	ProxyRegion      string              `json:"proxy_region,omitempty"`
	ProxySlot        string              `json:"proxy_slot,omitempty"`
	VerifyMode       string              `json:"verify_mode,omitempty"`
	Note             string              `json:"note"`
	TierTag          string              `json:"tier_tag"`
	AccountRole      string              `json:"account_role,omitempty"`
	SavedAccountID   string              `json:"saved_account_id,omitempty"`
	SavedEmail       string              `json:"-"`
	AuthURL          string              `json:"auth_url,omitempty"`
	Code             string              `json:"code,omitempty"`
	Error            string              `json:"error,omitempty"`
	Warning          string              `json:"warning,omitempty"`
	ValidationURL    string              `json:"validation_url,omitempty"`
	ResultText       string              `json:"result_text,omitempty"`
	StepHint         string              `json:"step_hint,omitempty"`
	LoginDetected    bool                `json:"login_detected,omitempty"`
	CreatedAt        time.Time           `json:"created_at"`
	DeadlineAt       time.Time           `json:"deadline_at"`
	FinishedAt       *time.Time          `json:"finished_at,omitempty"`
	Browser          BrowserLaunchResult `json:"browser"`
	ProfileDir       string              `json:"-"`
	ExpectedState    string              `json:"-"`
	PKCEVerifier     string              `json:"-"`
	ActiveProxy      string              `json:"-"`
	DirectProxyRaw   string              `json:"-"`
	Creds            *SessionCredentials `json:"-"`
	proxyForwarder   *sessionProxyForwarder
	jobHandle        syscall.Handle
	listener         net.Listener
	server           *http.Server
	timer            *time.Timer
}

type SessionView struct {
	ID               string              `json:"session_id"`
	Slot             int                 `json:"slot"`
	Port             int                 `json:"port"`
	Stage            string              `json:"stage"`
	FlowMode         string              `json:"flow_mode"`
	AutoOpen           bool                `json:"auto_open"`
	AutoPilot          bool                `json:"auto_pilot"`
	KeepBrowserOpen    bool                `json:"keep_browser_open"`
	AutoOpenValidation bool                `json:"auto_open_validation"`
	ValidationWatching bool                `json:"validation_watching,omitempty"`
	BrowserOpen        bool                `json:"browser_open"`
	CanReopen        bool                `json:"can_reopen"`
	PausedForCaptcha bool                `json:"paused_for_captcha,omitempty"`
	PauseReason      string              `json:"pause_reason,omitempty"`
	CurrentURL       string              `json:"current_url,omitempty"`
	ProxyIP          string              `json:"proxy_ip,omitempty"`
	ProxyCountry     string              `json:"proxy_country,omitempty"`
	ProxyRegion      string              `json:"proxy_region,omitempty"`
	ProxySlot        string              `json:"proxy_slot,omitempty"`
	VerifyMode       string              `json:"verify_mode,omitempty"`
	Note             string              `json:"note"`
	TierTag          string              `json:"tier_tag"`
	AccountRole      string              `json:"account_role,omitempty"`
	SavedAccountID   string              `json:"saved_account_id,omitempty"`
	AuthURL          string              `json:"auth_url,omitempty"`
	Code             string              `json:"code,omitempty"`
	Error            string              `json:"error,omitempty"`
	Warning          string              `json:"warning,omitempty"`
	ValidationURL    string              `json:"validation_url,omitempty"`
	ResultText       string              `json:"result_text,omitempty"`
	StepHint         string              `json:"step_hint,omitempty"`
	LoginDetected    bool                `json:"login_detected,omitempty"`
	AccountEmail     string              `json:"account_email,omitempty"`
	HasPassword      bool                `json:"has_password,omitempty"`
	HasTOTP          bool                `json:"has_totp,omitempty"`
	TOTPCode         string              `json:"totp_code,omitempty"`
	TOTPRemaining    int                 `json:"totp_remaining,omitempty"`
	CreatedAt        string              `json:"created_at"`
	DeadlineAt       string              `json:"deadline_at"`
	RemainingSec     int                 `json:"remaining_sec"`
	Active           bool                `json:"active"`
	Browser          BrowserLaunchResult `json:"browser"`
}

func isActiveStage(stage string) bool {
	switch stage {
	case "prepared", "login_google", "login_done", "waiting", "code_received", "extracting", "verifying":
		return true
	default:
		return false
	}
}

type SessionManager struct {
	mu            sync.Mutex
	sessions      map[string]*Session
	reservedPort  map[int]string
	rootDir       string
	timeout       time.Duration
	defaultProxy  string
	devMode       bool
	vault         *LocalVault
	supplier      *SupplierClient
	maxConcurrent int
	nextSlot      int
}

func (m *SessionManager) SetSupplierClient(sc *SupplierClient) {
	m.mu.Lock()
	m.supplier = sc
	m.mu.Unlock()
}

func newSessionManager(timeout time.Duration, defaultProxy string, devMode bool, vault *LocalVault, maxConcurrent int) *SessionManager {
	home, _ := os.UserHomeDir()
	rootDir := filepath.Join(home, ".kp-ag-browser")
	if vault != nil && strings.TrimSpace(vault.path) != "" {
		if defPath, dErr := defaultLocalVaultPath(); dErr == nil && !strings.EqualFold(filepath.Clean(vault.path), filepath.Clean(defPath)) {
			rootDir = filepath.Join(filepath.Dir(vault.path), "browser-profiles")
		}
	}
	_ = os.MkdirAll(rootDir, 0o700)
	if maxConcurrent < 0 {
		maxConcurrent = DefaultMaxConcurrentSessions
	}
	if maxConcurrent > MaxAllowedConcurrency {
		maxConcurrent = MaxAllowedConcurrency
	}
	mgr := &SessionManager{
		sessions:      make(map[string]*Session),
		reservedPort:  make(map[int]string),
		rootDir:       rootDir,
		timeout:       timeout,
		defaultProxy:  defaultProxy,
		devMode:       devMode,
		vault:         vault,
		maxConcurrent: maxConcurrent,
	}
	// Sweep stale leftover isolated Chrome profile dirs from prior power loss / crashes (>10 min old)
	go mgr.sweepStaleProfiles()
	return mgr
}

func (m *SessionManager) MaxConcurrent() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.maxConcurrent
}

func (m *SessionManager) SetMaxConcurrent(n int) int {
	if n <= 0 {
		n = 0 // 0 = 无限制自动并发
	}
	if n > MaxAllowedConcurrency {
		n = MaxAllowedConcurrency
	}
	m.mu.Lock()
	m.maxConcurrent = n
	m.mu.Unlock()
	return n
}

func (m *SessionManager) protectedProfileNames() map[string]bool {
	keep := make(map[string]bool)
	if m.vault == nil {
		return keep
	}
	for _, a := range m.vault.ListAccounts(false) {
		if bs := strings.TrimSpace(a.BrowserSession); bs != "" {
			keep[bs] = true
		}
		if a.ID != "" {
			keep["acct_"+a.ID] = true
			keep["unlock_"+a.ID] = true
		}
	}
	return keep
}

func (m *SessionManager) sweepStaleProfiles() {
	if m.vault == nil {
		return
	}
	entries, err := os.ReadDir(m.rootDir)
	if err != nil {
		return
	}
	protected := m.protectedProfileNames()
	cutoff := time.Now().Add(-10 * time.Minute)
	for _, e := range entries {
		name := e.Name()
		if !e.IsDir() || !validProfileDirNameRe.MatchString(name) {
			continue
		}
		if strings.HasPrefix(name, "acct_") || strings.HasPrefix(name, "unlock_") || protected[name] {
			continue
		}
		info, err := e.Info()
		if err != nil || info.ModTime().After(cutoff) {
			continue
		}
		full := filepath.Join(m.rootDir, name)
		_ = removeProfileDir(full)
	}
}

func (m *SessionManager) activeCountLocked() int {
	n := 0
	for _, s := range m.sessions {
		if isActiveStage(s.Stage) {
			n++
		}
	}
	return n
}

func (m *SessionManager) pickFreePortLocked(sessionID string) (int, net.Listener, error) {
	for p := PortRangeStart; p <= PortRangeEnd; p++ {
		if _, used := m.reservedPort[p]; used {
			continue
		}
		ln, err := listenLoopbackExclusive(p)
		if err == nil {
			// Keep exclusive listener held open until Launch() serves on it to prevent local port-squatting TOCTOU!
			m.reservedPort[p] = sessionID
			return p, ln, nil
		}
	}
	// Fallback to OS-assigned ephemeral loopback port (49152-65535) so Windows SO_EXCLUSIVEADDRUSE TIME_WAIT
	// during high-volume continuous batch extraction can NEVER exhaust the callback port pool.
	for attempt := 0; attempt < 16; attempt++ {
		ln, err := listenLoopbackExclusive(0)
		if err != nil {
			continue
		}
		tcpAddr, ok := ln.Addr().(*net.TCPAddr)
		if !ok || tcpAddr.Port < 1024 || tcpAddr.Port > 65535 {
			_ = ln.Close()
			continue
		}
		if _, used := m.reservedPort[tcpAddr.Port]; used {
			_ = ln.Close()
			continue
		}
		m.reservedPort[tcpAddr.Port] = sessionID
		return tcpAddr.Port, ln, nil
	}
	return 0, nil, fmt.Errorf("无法分配本地回环回调端口（固定池与临时端口均不可用）")
}

func (m *SessionManager) pruneOldLocked() {
	if len(m.sessions) <= 25 {
		return
	}
	type finishedItem struct {
		id string
		at time.Time
	}
	var finished []finishedItem
	for id, s := range m.sessions {
		if !isActiveStage(s.Stage) && s.jobHandle == 0 && s.proxyForwarder == nil {
			at := s.CreatedAt
			if s.FinishedAt != nil {
				at = *s.FinishedAt
			}
			finished = append(finished, finishedItem{id: id, at: at})
		}
	}
	sort.Slice(finished, func(i, j int) bool { return finished[i].at.Before(finished[j].at) })
	for len(finished) > 20 {
		delete(m.sessions, finished[0].id)
		finished = finished[1:]
	}
}

func (m *SessionManager) toViewLocked(s *Session) SessionView {
	active := isActiveStage(s.Stage)
	rem := 0
	if active {
		sec := int(time.Until(s.DeadlineAt).Seconds())
		if sec > 0 {
			rem = sec
		}
	}
	var acctEmail, totpCode string
	var hasPwd, hasTotp bool
	var totpRem int
	if s.Creds != nil {
		acctEmail = s.Creds.Email
		hasPwd = s.Creds.Password != ""
		if s.Creds.TOTPSecret != "" {
			hasTotp = true
			if active {
				if c, r, err := generateTOTPNow(s.Creds.TOTPSecret); err == nil {
					totpCode = c
					totpRem = r
				}
			}
		}
	}
	if acctEmail == "" && s.SavedEmail != "" {
		acctEmail = s.SavedEmail
	}
	return SessionView{
		ID:               s.ID,
		Slot:             s.Slot,
		Port:             s.Port,
		Stage:            s.Stage,
		FlowMode:         s.FlowMode,
		AutoOpen:           s.AutoOpen,
		AutoPilot:          s.AutoPilot,
		KeepBrowserOpen:    s.KeepBrowserOpen,
		AutoOpenValidation: s.AutoOpenValidation,
		ValidationWatching: s.ValidationWatching,
		BrowserOpen:        s.jobHandle != 0,
		CanReopen:        true,
		PausedForCaptcha: s.PausedForCaptcha,
		PauseReason:      s.PauseReason,
		CurrentURL:       s.CurrentURL,
		ProxyIP:          s.ProxyIP,
		ProxyCountry:     s.ProxyCountry,
		ProxyRegion:      s.ProxyRegion,
		ProxySlot:        s.ProxySlot,
		VerifyMode:       s.VerifyMode,
		Note:             s.Note,
		TierTag:          s.TierTag,
		AccountRole:      s.AccountRole,
		SavedAccountID:   s.SavedAccountID,
		AuthURL:          s.AuthURL,
		Code:             s.Code,
		Error:            s.Error,
		Warning:          s.Warning,
		ValidationURL:    s.ValidationURL,
		ResultText:       s.ResultText,
		StepHint:         s.StepHint,
		LoginDetected:    s.LoginDetected,
		AccountEmail:     acctEmail,
		HasPassword:      hasPwd,
		HasTOTP:          hasTotp,
		TOTPCode:         totpCode,
		TOTPRemaining:    totpRem,
		CreatedAt:        s.CreatedAt.UTC().Format(time.RFC3339),
		DeadlineAt:       s.DeadlineAt.UTC().Format(time.RFC3339),
		RemainingSec:     rem,
		Active:           active,
		Browser:          s.Browser,
	}
}

func (m *SessionManager) Prepare(autoOpen bool, note, tierTag string, creds *SessionCredentials) (*SessionView, int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.pruneOldLocked()

	active := m.activeCountLocked()
	if m.maxConcurrent > 0 && active >= m.maxConcurrent {
		return nil, active, fmt.Errorf("当前并发窗口上限为 %d 个（运行中 %d 个），可在右上角切换为「∞ 无限制自动并发」", m.maxConcurrent, active)
	}

	rawID := make([]byte, 12)
	_, _ = rand.Read(rawID)
	sid := hex.EncodeToString(rawID)

	port, ln, err := m.pickFreePortLocked(sid)
	if err != nil {
		return nil, active, err
	}

	profileDir := filepath.Join(m.rootDir, sid)
	_ = os.MkdirAll(profileDir, 0o700)

	now := time.Now()
	slot := m.nextSlot
	m.nextSlot++

	var cleanCreds *SessionCredentials
	if creds != nil {
		em := strings.TrimSpace(creds.Email)
		pw := creds.Password
		tp := normalizeTOTPSecret(creds.TOTPSecret)
		if len(em) > 160 {
			em = em[:160]
		}
		if len(pw) > 256 {
			pw = pw[:256]
		}
		if len(tp) > 128 {
			tp = tp[:128]
		}
		if em != "" || pw != "" || tp != "" {
			cleanCreds = &SessionCredentials{Email: em, Password: pw, TOTPSecret: tp}
		}
	}

	s := &Session{
		ID:              sid,
		Slot:            slot,
		Port:            port,
		Stage:           "prepared",
		AutoOpen:        autoOpen,
		KeepBrowserOpen: true, // Default: never auto-close Google Chrome; user can keep using or reopen anytime!
		Note:            note,
		TierTag:         tierTag,
		CreatedAt:       now,
		DeadlineAt:      now.Add(m.timeout),
		ProfileDir:      profileDir,
		Creds:           cleanCreds,
		listener:        ln,
	}

	// Hard lifecycle timer: if not finished within 5 minutes, reclaim port,
	// kill isolated Chrome process tree, wipe profile dir, and release the slot.
	s.timer = time.AfterFunc(m.timeout, func() {
		m.reclaimTimeout(sid)
	})

	m.sessions[sid] = s
	v := m.toViewLocked(s)
	return &v, active + 1, nil
}

func (m *SessionManager) reclaimTimeout(sessionID string) {
	m.mu.Lock()
	s, ok := m.sessions[sessionID]
	if !ok || !isActiveStage(s.Stage) {
		m.mu.Unlock()
		return
	}
	now := time.Now()
	keepBrowser := s.KeepBrowserOpen
	s.Stage = "timeout"
	if keepBrowser {
		s.Error = "超过 5 分钟等待期，已释放回调端口（谷歌浏览器与登录态已保留，未自动关闭，可随时点击「重新打开」继续）"
	} else {
		s.Error = "超过 5 分钟未完成登录与验证，已自动关闭回调端口、清理浏览器进程并释放窗口席位"
	}
	s.Code = ""
	s.PKCEVerifier = ""
	s.FinishedAt = &now
	srv := s.server
	s.server = nil
	ln := s.listener
	s.listener = nil
	var fwd *sessionProxyForwarder
	var hJob syscall.Handle
	profileDir := ""
	if !keepBrowser {
		if s.Creds != nil {
			s.Creds.Wipe()
			s.Creds = nil
		}
		fwd = s.proxyForwarder
		s.proxyForwarder = nil
		hJob = s.jobHandle
		s.jobHandle = 0
		profileDir = s.ProfileDir
	}
	delete(m.reservedPort, s.Port)
	m.mu.Unlock()

	if fwd != nil {
		fwd.Close()
	}
	if ln != nil {
		_ = ln.Close()
	}
	if srv != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		_ = srv.Shutdown(ctx)
		cancel()
	}
	if !keepBrowser {
		terminateBrowserJob(hJob)
		_ = removeProfileDir(profileDir)
	}
}

func (m *SessionManager) startCallbackServerLocked(s *Session, port int, expectedState string, ln net.Listener) error {
	sessionID := s.ID
	mux := http.NewServeMux()
	mux.HandleFunc("/login-done", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
			return
		}
		if !isAllowedHostHeader(r.Host, port) {
			http.Error(w, "Forbidden Host", http.StatusForbidden)
			return
		}
		if expectedState != "" {
			gotState := strings.TrimSpace(r.URL.Query().Get("state"))
			if len(gotState) != len(expectedState) || subtle.ConstantTimeCompare([]byte(gotState), []byte(expectedState)) != 1 {
				http.Error(w, "Forbidden", http.StatusForbidden)
				return
			}
		}
		m.mu.Lock()
		accountEmail := ""
		curRole := ""
		if cur, exists := m.sessions[sessionID]; exists {
			curRole = cur.AccountRole
			if cur.Creds != nil {
				accountEmail = strings.TrimSpace(cur.Creds.Email)
			}
		}
		m.mu.Unlock()

		emailLine := ""
		if accountEmail != "" {
			emailLine = fmt.Sprintf(`<div class="acct">当前账号：%s</div>`, html.EscapeString(accountEmail))
		}
		stEsc := url.QueryEscape(expectedState)
		nextHref := "/go-oauth?state=" + stEsc
		parentHref := "/set-role?state=" + stEsc + "&role=parent"
		childHref := "/set-role?state=" + stEsc + "&role=child"
		parentCls, childCls := "rbtn", "rbtn"
		roleStatus := `<div class="rstat">请选择该账号类型（可选，也可提取后再设置）：</div>`
		if curRole == "parent" {
			parentCls = "rbtn on-parent"
			roleStatus = `<div class="rstat p">✓ 已设为：<b>👑 母账号</b>（提取入库后自动锁定防误删，移除需二次确认）</div>`
		} else if curRole == "child" {
			childCls = "rbtn on-child"
			roleStatus = `<div class="rstat c">✓ 已设为：<b>🧩 子账号</b></div>`
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'")
		_, _ = fmt.Fprintf(w, `<!doctype html><html lang="zh-CN"><head><meta charset="utf-8"><title>✓ 登录完成 — google转发管理</title><style>
body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;background:#0b1220;color:#edf2fc;font-family:system-ui,'Microsoft YaHei',sans-serif;padding:24px;box-sizing:border-box}
.card{max-width:520px;width:100%%;background:#121b2d;border:1px solid #24344f;border-radius:14px;padding:32px 28px;text-align:center;box-shadow:0 24px 64px rgba(0,0,0,.55)}
.badge{display:inline-flex;align-items:center;justify-content:center;width:54px;height:54px;border-radius:999px;background:rgba(16,185,129,.16);border:1px solid rgba(52,211,153,.45);color:#4ade80;font-size:26px;font-weight:700;margin-bottom:12px}
h1{margin:0 0 8px;font-size:24px;color:#4ade80}
.acct{display:inline-block;margin:6px 0 10px;padding:4px 12px;border-radius:999px;background:#0c1424;border:1px solid #253654;color:#93c5fd;font-size:13px;font-family:Consolas,monospace}
p{margin:6px 0 16px;color:#9fb0cc;font-size:13.5px;line-height:1.65}
.role-box{background:#0c1424;border:1px solid #1e2d47;border-radius:10px;padding:14px 14px 16px;margin:0 0 20px}
.rstat{font-size:12.5px;color:#94a3b8;margin-bottom:12px}
.rstat.p{color:#fcd34d}
.rstat.c{color:#7dd3fc}
.rrow{display:flex;gap:10px;justify-content:center;flex-wrap:wrap}
.rbtn{display:inline-block;padding:9px 16px;border-radius:8px;border:1px solid #2a3b59;background:#142036;color:#cbd5e1;font-size:13px;font-weight:600;text-decoration:none}
.rbtn:hover{border-color:#64748b;color:#fff}
.rbtn.on-parent{background:rgba(245,158,11,.18);border-color:#f59e0b;color:#fde68a}
.rbtn.on-child{background:rgba(56,189,248,.16);border-color:#38bdf8;color:#bae6fd}
.btn{display:inline-block;padding:12px 26px;border-radius:9px;background:linear-gradient(135deg,#f59e0b,#d97706);color:#0b1220;font-weight:700;font-size:15px;text-decoration:none;box-shadow:0 8px 24px rgba(245,158,11,.28)}
.btn:hover{filter:brightness(1.06)}
.tip{margin-top:16px;font-size:12px;color:#64748b}
</style></head><body><div class="card"><div class="badge">✓</div><h1>登录完成</h1>%s<p>谷歌账号已成功登录（不再跳转 Cloud Shell 页面）。</p><div class="role-box">%s<div class="rrow"><a class="%s" href="%s">👑 设为母账号（自动锁定防误删）</a><a class="%s" href="%s">🧩 设为子账号</a></div></div><a class="btn" href="%s">下一步：跳转 RT 提取界面 →</a><div class="tip">也可以在桌面控制台窗口卡片或本地账号库随时设置角色</div></div></body></html>`, emailLine, roleStatus, parentCls, parentHref, childCls, childHref, nextHref)
	})
	mux.HandleFunc("/set-role", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
			return
		}
		if !isAllowedHostHeader(r.Host, port) {
			http.Error(w, "Forbidden Host", http.StatusForbidden)
			return
		}
		if expectedState != "" {
			gotState := strings.TrimSpace(r.URL.Query().Get("state"))
			if len(gotState) != len(expectedState) || subtle.ConstantTimeCompare([]byte(gotState), []byte(expectedState)) != 1 {
				http.Error(w, "Forbidden", http.StatusForbidden)
				return
			}
		}
		role, okRole := normalizeAccountRole(r.URL.Query().Get("role"))
		if !okRole {
			http.Error(w, "Invalid Role", http.StatusBadRequest)
			return
		}
		_, _ = m.SetSessionRole(sessionID, role, false)
		w.Header().Set("Cache-Control", "no-store")
		http.Redirect(w, r, "/login-done?state="+url.QueryEscape(expectedState), http.StatusFound)
	})
	mux.HandleFunc("/go-oauth", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
			return
		}
		if !isAllowedHostHeader(r.Host, port) {
			http.Error(w, "Forbidden Host", http.StatusForbidden)
			return
		}
		if expectedState != "" {
			gotState := strings.TrimSpace(r.URL.Query().Get("state"))
			if len(gotState) != len(expectedState) || subtle.ConstantTimeCompare([]byte(gotState), []byte(expectedState)) != 1 {
				http.Error(w, "Forbidden", http.StatusForbidden)
				return
			}
		}
		m.mu.Lock()
		cur, exists := m.sessions[sessionID]
		authURL := ""
		if exists && isActiveStage(cur.Stage) && cur.AuthURL != "" {
			authURL = cur.AuthURL
			cur.Stage = "waiting"
			cur.LoginDetected = true
			cur.PausedForCaptcha = false
			cur.PauseReason = ""
			cur.StepHint = "第 2 步：已打开 RT 提取授权页，直接选择已登录账号点击「继续/允许」即可自动捕获并提取 RT/AT"
		}
		m.mu.Unlock()
		if authURL == "" {
			http.Error(w, "Session is no longer active", http.StatusGone)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Referrer-Policy", "no-referrer")
		http.Redirect(w, r, authURL, http.StatusFound)
	})
	mux.HandleFunc("/oauth2callback", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
			return
		}
		if !isAllowedHostHeader(r.Host, port) {
			http.Error(w, "Forbidden Host", http.StatusForbidden)
			return
		}
		if expectedState != "" {
			gotState := strings.TrimSpace(r.URL.Query().Get("state"))
			if len(gotState) != len(expectedState) || subtle.ConstantTimeCompare([]byte(gotState), []byte(expectedState)) != 1 {
				w.Header().Set("Content-Type", "text/plain; charset=utf-8")
				w.Header().Set("Cache-Control", "no-store")
				w.WriteHeader(http.StatusBadRequest)
				_, _ = w.Write([]byte("Invalid OAuth state (CSRF check failed)"))
				return
			}
		}
		code := strings.TrimSpace(r.URL.Query().Get("code"))
		if len(code) > 1024 {
			code = ""
		}
		for i := 0; i < len(code); i++ {
			if code[i] < 0x21 || code[i] > 0x7e {
				code = ""
				break
			}
		}
		errParam := strings.TrimSpace(r.URL.Query().Get("error"))
		if len(errParam) > 64 {
			errParam = errParam[:64]
		}

		m.mu.Lock()
		cur, exists := m.sessions[sessionID]
		var srvToClose *http.Server
		var failedFwd *sessionProxyForwarder
		var failedJob syscall.Handle
		cleanupFailedProfile := ""
		keepBrowser := true
		var localComplete *localOAuthCompleteParams
		if exists && isActiveStage(cur.Stage) {
			keepBrowser = cur.KeepBrowserOpen
			if code != "" {
				cur.LoginDetected = true
				if cur.PKCEVerifier != "" && m.vault != nil {
					fallbackEmail := ""
					if cur.Creds != nil {
						fallbackEmail = cur.Creds.Email
					}
					localComplete = &localOAuthCompleteParams{
						SessionID:     sessionID,
						Code:          code,
						Port:          cur.Port,
						PKCEVerifier:  cur.PKCEVerifier,
						VerifyMode:    cur.VerifyMode,
						ActiveProxy:   cur.ActiveProxy,
						Note:          cur.Note,
						TierTag:       cur.TierTag,
						AccountRole:   cur.AccountRole,
						ProxyIP:       cur.ProxyIP,
						ProxyCountry:  cur.ProxyCountry,
						ProxyRegion:   cur.ProxyRegion,
						FallbackEmail: fallbackEmail,
					}
					cur.Code = ""
					cur.PKCEVerifier = ""
					cur.Stage = "extracting"
					cur.Error = ""
					cur.PausedForCaptcha = false
					cur.PauseReason = ""
					cur.StepHint = "✓ 已捕获授权码，正在本机换取 RT/AT 并按策略验活入库…"
				} else {
					cur.Code = code
					cur.Stage = "code_received"
					cur.Error = ""
				}
			} else {
				cur.Stage = "error"
				if errParam != "" {
					cur.Error = "Google 拒绝授权: " + errParam
				} else {
					cur.Error = "回调缺少 code 参数"
				}
				if cur.timer != nil {
					cur.timer.Stop()
					cur.timer = nil
				}
				now := time.Now()
				cur.FinishedAt = &now
				cur.Code = ""
				cur.PKCEVerifier = ""
				if !keepBrowser {
					if cur.Creds != nil {
						cur.Creds.Wipe()
						cur.Creds = nil
					}
					failedFwd = cur.proxyForwarder
					cur.proxyForwarder = nil
					cleanupFailedProfile = cur.ProfileDir
					failedJob = cur.jobHandle
					cur.jobHandle = 0
				}
				delete(m.reservedPort, cur.Port)
			}
			srvToClose = cur.server
			cur.server = nil
		}
		m.mu.Unlock()
		if failedFwd != nil {
			failedFwd.Close()
		}
		if localComplete != nil {
			go m.completeLocalOAuthSession(*localComplete)
		}

		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		if code != "" {
			_, _ = w.Write([]byte(`<!doctype html><html><body style="font-family:system-ui,'Microsoft YaHei',sans-serif;padding:48px;background:#0b1220;color:#edf2fc"><h2 style="color:#4ade80">✓ 授权成功（已自动回传）</h2><p>本机引擎已自动捕获授权码，正在本机提取 RT/AT 并加密存入本地账号库。谷歌浏览器窗口不会自动关闭，你可继续操作或手动关闭。</p></body></html>`))
		} else if keepBrowser {
			_, _ = w.Write([]byte(`<!doctype html><html><body style="font-family:system-ui,'Microsoft YaHei',sans-serif;padding:48px;background:#0b1220;color:#edf2fc"><h2 style="color:#f87171">✗ 授权未完成</h2><p>未收到授权码，谷歌浏览器窗口已为您保留，请返回控制台点击「重新授权提取 RT」或继续操作。</p></body></html>`))
		} else {
			_, _ = w.Write([]byte(`<!doctype html><html><body style="font-family:system-ui,'Microsoft YaHei',sans-serif;padding:48px;background:#0b1220;color:#edf2fc"><h2 style="color:#f87171">✗ 授权未完成</h2><p>未收到授权码，窗口与临时缓存将自动关闭清理，请返回控制台重试。</p></body></html>`))
		}
		if srvToClose != nil {
			go func() {
				time.Sleep(400 * time.Millisecond)
				ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
				_ = srvToClose.Shutdown(ctx)
				cancel()
			}()
		}
		if !keepBrowser && (cleanupFailedProfile != "" || failedJob != 0) {
			go func(pdir string, hj syscall.Handle) {
				time.Sleep(1500 * time.Millisecond)
				terminateBrowserJob(hj)
				_ = removeProfileDir(pdir)
			}(cleanupFailedProfile, failedJob)
		}
	})

	if ln == nil {
		var lerr error
		ln, lerr = listenLoopbackExclusive(port)
		if lerr != nil {
			return fmt.Errorf("监听本地回调端口 %d 失败: %v", port, lerr)
		}
	}
	srv := &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
		MaxHeaderBytes:    16 << 10,
	}
	s.server = srv
	go func() { _ = srv.Serve(ln) }()
	return nil
}

func (m *SessionManager) Launch(sessionID, authURL string, autoOpen bool, proxyOverride, flowMode string, autoPilot bool, upstreamProxy *UpstreamProxySpec) (*SessionView, error) {
	cleanProxyOverride, err := validateProxyOverride(proxyOverride)
	if err != nil {
		return nil, err
	}
	if upstreamProxy != nil {
		if err := validateUpstreamProxySpec(upstreamProxy); err != nil {
			upstreamProxy.Wipe()
			return nil, err
		}
	}
	mode := strings.ToLower(strings.TrimSpace(flowMode))
	if mode != "guided" {
		mode = "direct"
	}
	m.mu.Lock()
	s, ok := m.sessions[sessionID]
	if !ok {
		m.mu.Unlock()
		return nil, fmt.Errorf("会话不存在或已回收")
	}
	if s.Stage != "prepared" {
		m.mu.Unlock()
		return nil, fmt.Errorf("会话已启动或已结束（状态: %s），禁止重复启动", s.Stage)
	}
	port := s.Port
	parsedURL, err := validateAuthURL(authURL, port, m.devMode)
	if err != nil {
		m.mu.Unlock()
		return nil, err
	}
	expectedState := strings.TrimSpace(parsedURL.Query().Get("state"))
	profileDir := s.ProfileDir
	slot := s.Slot
	ln := s.listener
	s.listener = nil
	s.AuthURL = authURL
	s.ExpectedState = expectedState
	s.AutoOpen = autoOpen
	s.FlowMode = mode
	s.AutoPilot = autoPilot && autoOpen
	if mode == "guided" && autoOpen {
		s.Stage = "login_google"
		if s.AutoPilot && s.Creds != nil && s.Creds.Email != "" {
			s.StepHint = "🤖 智能托管已启动：打开谷歌登录页 → 自动填入账号/密码/2FA（跳验证码暂停等你处理）→ 登录完成后直接跳转 RT 提取界面"
		} else {
			s.StepHint = "第 1 步：请在浏览器完成 Google 账号登录，登录成功后直接显示「登录完成」，下一步跳转 RT 提取界面"
		}
	} else {
		s.Stage = "waiting"
		s.StepHint = "请在浏览器同意授权，回调将自动捕获并提取 RT/AT"
	}

	if err := m.startCallbackServerLocked(s, port, expectedState, ln); err != nil {
		m.mu.Unlock()
		return nil, err
	}

	px := cleanProxyOverride
	if upstreamProxy != nil {
		fwd, fErr := startSessionProxyForwarder(upstreamProxy, m.defaultProxy)
		if fErr != nil {
			upstreamProxy.Wipe()
			if s.server != nil {
				_ = s.server.Close()
				s.server = nil
			}
			m.mu.Unlock()
			return nil, fErr
		}
		s.proxyForwarder = fwd
		s.ProxyIP = upstreamProxy.ExitIP
		s.ProxyCountry = upstreamProxy.CountryCode
		s.ProxyRegion = upstreamProxy.Region
		s.ProxySlot = upstreamProxy.Slot
		upstreamProxy.Wipe()
		px = fwd.LocalProxyURL()
	}
	if px == "" {
		px = m.defaultProxy
	}
	s.ActiveProxy = px
	startSmartFlow := false
	if autoOpen {
		initialURL := authURL
		if mode == "guided" {
			// Directly open Google Sign-In (lands cleanly on Google Account home after sign-in,
			// NEVER redirecting to console.cloud.google.com/welcome/new?cloudshell=true).
			initialURL = GoogleLoginURL
		}
		res, hJob := launchIsolatedBrowser(initialURL, px, profileDir, slot)
		s.Browser = res
		s.jobHandle = hJob
		startSmartFlow = res.Launched && hJob != 0
	} else {
		s.Browser = BrowserLaunchResult{Launched: false, Manual: true, Profile: profileDir}
	}
	v := m.toViewLocked(s)
	m.mu.Unlock()
	if startSmartFlow {
		go m.runSmartFlow(sessionID)
	}
	return &v, nil
}

// SetSessionRole updates whether a session's Google account is marked as parent (auto-locked) or child.
// If the account has already been saved to LocalVault, it synchronizes the role & lock status immediately.
func (m *SessionManager) SetSessionRole(sessionID, rawRole string, confirmUnlock bool) (*SessionView, error) {
	role, ok := normalizeAccountRole(rawRole)
	if !ok {
		return nil, fmt.Errorf("非法的账号角色（仅支持 parent 母账号 / child 子账号 / 空）")
	}
	m.mu.Lock()
	s, exists := m.sessions[sessionID]
	if !exists {
		m.mu.Unlock()
		return nil, fmt.Errorf("会话不存在或已过期")
	}
	savedID := s.SavedAccountID
	m.mu.Unlock()

	if savedID != "" && m.vault != nil {
		if _, _, err := m.vault.SetAccountRole(savedID, role, confirmUnlock); err != nil {
			return nil, err
		}
		if role == "child" && m.supplier != nil {
			m.supplier.TriggerAutoListChildrenAsync([]string{savedID})
		}
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	cur, ok2 := m.sessions[sessionID]
	if !ok2 {
		return nil, fmt.Errorf("会话不存在或已过期")
	}
	cur.AccountRole = role
	v := m.toViewLocked(cur)
	return &v, nil
}

// SetAutoPilot toggles autonomous step progression for an active session at any time.
func (m *SessionManager) SetAutoPilot(sessionID string, enabled bool) (*SessionView, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	s, ok := m.sessions[sessionID]
	if !ok || !isActiveStage(s.Stage) {
		return nil, fmt.Errorf("会话不存在或已结束")
	}
	s.AutoPilot = enabled && s.AutoOpen
	if s.AutoPilot {
		s.PausedForCaptcha = false
		s.PauseReason = ""
		s.StepHint = "🤖 已恢复智能托管，正在检测当前浏览器页面状态并自动推进…"
	} else {
		s.StepHint = "已切换为手动模式，你可以直接操作浏览器或点击卡片分步按钮"
	}
	v := m.toViewLocked(s)
	return &v, nil
}

// runSmartFlow drives the pure-Win32 UIA + SendInput state machine (ZERO CDP, ZERO CAPTCHA bypass):
//   - Directly monitors this session's isolated Chrome window URL & web controls via IUIAutomation.
//   - Automatically fills Email -> Password -> live RFC 6238 2FA code as each page loads.
//   - Immediately PAUSES and alerts the user whenever ANY CAPTCHA / reCAPTCHA / human or phone verification appears;
//     automatically RESUMES the instant the user completes it in the browser!
//   - Once Google sign-in succeeds (myaccount.google.com), marks the session "login_done" ("✓ 登录完成", NEVER opening Cloud Shell):
//     - With AutoPilot ON: advances directly to the Antigravity OAuth RT extraction page, selects the account, and clicks Continue/Allow.
//     - With AutoPilot OFF: shows the local "✓ 登录完成" confirmation screen (with a "下一步：跳转 RT 提取界面 →" button) and waits for the user.
func (m *SessionManager) runSmartFlow(sessionID string) {
	uia, err := newUIASession()
	if err != nil {
		m.watchGoogleLoginFallback(sessionID)
		return
	}
	defer uia.Close()

	ticker := time.NewTicker(900 * time.Millisecond)
	defer ticker.Stop()

	var (
		emailSentAt         time.Time
		pwdSentAt           time.Time
		totpSentAt          time.Time
		select2faSentAt     time.Time
		interstitialSentAt  time.Time
		oauthChooserSentAt  time.Time
		oauthConsentSentAt  time.Time
		reloadCount         int
		lastReloadAt        time.Time
		loginDoneAt         time.Time
		loginDonePageOpened bool
		captchaAlerted      bool
		oauthAdvanced       bool
	)

	setHint := func(hint string) {
		m.mu.Lock()
		if cur, ok := m.sessions[sessionID]; ok && isActiveStage(cur.Stage) {
			cur.StepHint = hint
		}
		m.mu.Unlock()
	}

	openLoginDoneTab := func() {
		m.mu.Lock()
		cur, exists := m.sessions[sessionID]
		if !exists || !cur.AutoOpen || cur.ExpectedState == "" || cur.server == nil {
			m.mu.Unlock()
			return
		}
		doneURL := fmt.Sprintf("http://127.0.0.1:%d/login-done?state=%s", cur.Port, url.QueryEscape(cur.ExpectedState))
		px := cur.ActiveProxy
		profileDir := cur.ProfileDir
		slot := cur.Slot
		hJob := cur.jobHandle
		m.mu.Unlock()

		res, nextJob := openURLInBrowserJob(doneURL, px, profileDir, slot, hJob)
		m.mu.Lock()
		if cur2, ok2 := m.sessions[sessionID]; ok2 && isActiveStage(cur2.Stage) {
			cur2.Browser = res
			cur2.jobHandle = nextJob
		}
		m.mu.Unlock()
	}

	for range ticker.C {
		m.mu.Lock()
		s, ok := m.sessions[sessionID]
		if !ok || s.jobHandle == 0 || (s.Stage != "login_google" && s.Stage != "login_done" && s.Stage != "waiting") {
			m.mu.Unlock()
			return
		}
		hJob := s.jobHandle
		stage := s.Stage
		autoPilot := s.AutoPilot
		var email, password, totpSecret string
		if s.Creds != nil {
			email = s.Creds.Email
			password = s.Creds.Password
			totpSecret = s.Creds.TOTPSecret
		}
		m.mu.Unlock()

		hwnd, title := findJobBrowserWindow(hJob)
		if hwnd == 0 {
			continue
		}
		snap := uia.InspectWindow(hwnd, title)
		if snap == nil {
			continue
		}
		safeURL := sanitizeURLForUI(snap.URL)
		if safeURL != "" {
			m.mu.Lock()
			if cur, exists := m.sessions[sessionID]; exists && isActiveStage(cur.Stage) {
				cur.CurrentURL = safeURL
			}
			m.mu.Unlock()
		}

		pageState, reason := classifyGooglePage(snap, totpSecret != "")

		// 1) Transient proxy/network error page -> auto-click Reload up to 2 times
		if pageState == "network_error" {
			if autoPilot && reloadCount < 2 && time.Since(lastReloadAt) > 3*time.Second {
				okClick := uia.InvokeDocElement(hwnd, []int32{uiaButtonControlTypeID}, func(name, _ string) bool {
					low := strings.ToLower(name)
					return low == "reload" || low == "重新加载"
				})
				if okClick {
					reloadCount++
					lastReloadAt = time.Now()
					setHint(fmt.Sprintf("检测到页面连接波动，已自动点击刷新重试（%d/2）…", reloadCount))
				}
			}
			continue
		}

		// 2) STRICT ANTI-CAPTCHA / MANUAL CHALLENGE PAUSE:
		// Never click or type on any CAPTCHA/reCAPTCHA/human-verification challenge; hand control to the user!
		if pageState == "captcha" {
			m.mu.Lock()
			if cur, exists := m.sessions[sessionID]; exists && isActiveStage(cur.Stage) {
				cur.PausedForCaptcha = true
				cur.PauseReason = reason
				cur.StepHint = "⚠ 检测到" + reason + "，已自动暂停！请直接在浏览器手动完成验证，完成后将自动继续下一步"
			}
			m.mu.Unlock()
			if !captchaAlerted {
				bringWindowFront(hwnd)
				captchaAlerted = true
			}
			continue
		}

		// Clear CAPTCHA pause flag as soon as the user completes verification and Google moves on!
		if captchaAlerted {
			captchaAlerted = false
			m.mu.Lock()
			if cur, exists := m.sessions[sessionID]; exists && isActiveStage(cur.Stage) {
				cur.PausedForCaptcha = false
				cur.PauseReason = ""
				cur.StepHint = "✓ 检测到手动验证已完成，自动恢复后续流程…"
			}
			m.mu.Unlock()
		}

		// 3) Track Google login completion -> "login_done" ("✓ 登录完成", NEVER opening Cloud Shell!)
		if stage == "login_google" && pageState == "google_logged_in" {
			if loginDoneAt.IsZero() {
				loginDoneAt = time.Now()
			}
			m.mu.Lock()
			if cur, exists := m.sessions[sessionID]; exists && cur.Stage == "login_google" {
				cur.Stage = "login_done"
				cur.LoginDetected = true
				cur.PausedForCaptcha = false
				cur.PauseReason = ""
				if cur.AutoPilot {
					cur.StepHint = "✓ 谷歌账号登录完成！正在自动跳转 RT 提取界面…"
				} else {
					cur.StepHint = "✓ 谷歌账号登录完成！请点击「下一步：跳转提取 RT →」进入授权提取界面"
				}
			}
			m.mu.Unlock()
			stage = "login_done"
			if !autoPilot && !loginDonePageOpened {
				loginDonePageOpened = true
				openLoginDoneTab()
			}
		}

		// 4) Handle login_done -> either auto-jump to RT extraction (AutoPilot ON) or wait cleanly for user click (AutoPilot OFF)
		if stage == "login_done" {
			if !autoPilot {
				if !loginDonePageOpened {
					loginDonePageOpened = true
					openLoginDoneTab()
				}
				continue
			}
			if loginDoneAt.IsZero() {
				loginDoneAt = time.Now()
			}
			if !oauthAdvanced && time.Since(loginDoneAt) >= 1000*time.Millisecond {
				oauthAdvanced = true
				_, _ = m.AdvanceStep(sessionID, "oauth", true)
			}
			continue
		}

		if !autoPilot {
			continue
		}

		// 5) Smart Autonomous Step Execution
		switch pageState {
		case "google_email":
			if email != "" && emailSentAt.IsZero() {
				typed, err := uia.FocusAndTypeEdit(hwnd, func(ed uiaEditInfo) bool {
					return ed.IsEnabled && !ed.IsPassword && (strings.EqualFold(ed.Automation, "identifierId") || !strings.Contains(strings.ToLower(ed.Name), "captcha"))
				}, email, true)
				if err == nil && typed {
					emailSentAt = time.Now()
					setHint("✓ 已自动填入邮箱，等待进入密码页（如跳验证码将自动暂停等你完成）…")
				}
			}

		case "google_password":
			if password != "" && pwdSentAt.IsZero() {
				// Let Google's password input animation settle briefly
				time.Sleep(350 * time.Millisecond)
				typed, err := uia.FocusAndTypeEdit(hwnd, func(ed uiaEditInfo) bool {
					return ed.IsEnabled && ed.IsPassword
				}, password, true)
				if err == nil && typed {
					pwdSentAt = time.Now()
					setHint("✓ 已自动填入密码，等待 2FA 或登录完成…")
				}
			} else if password == "" {
				m.mu.Lock()
				if cur, exists := m.sessions[sessionID]; exists && isActiveStage(cur.Stage) {
					cur.PausedForCaptcha = true
					cur.PauseReason = "未配置密码"
					cur.StepHint = "⚠ 当前窗口未绑定密码，请在浏览器手动输入密码，完成后将自动继续"
				}
				m.mu.Unlock()
			}

		case "google_2fa_select":
			if totpSecret != "" && select2faSentAt.IsZero() {
				okClick := uia.InvokeDocElement(hwnd, []int32{uiaButtonControlTypeID, uiaHyperlinkControlTypeID, uiaListItemControlTypeID}, func(name, _ string) bool {
					low := strings.ToLower(name)
					return strings.Contains(low, "authenticator") || strings.Contains(low, "身份验证器")
				})
				if okClick {
					select2faSentAt = time.Now()
					setHint("✓ 已自动选择 Google 身份验证器，等待输入 6 位动态码…")
				}
			}

		case "google_totp":
			if totpSecret != "" && totpSentAt.IsZero() {
				code, rem, err := generateTOTPNow(totpSecret)
				if err == nil {
					if rem <= 2 {
						setHint("2FA 动态码即将刷新，等待新 30 秒周期后自动填入…")
						time.Sleep(time.Duration(rem)*time.Second + 350*time.Millisecond)
						code, _, err = generateTOTPNow(totpSecret)
					}
				}
				if err == nil && code != "" {
					typed, tErr := uia.FocusAndTypeEdit(hwnd, func(ed uiaEditInfo) bool {
						ea := strings.ToLower(ed.Automation)
						return ed.IsEnabled && !ed.IsPassword && (ea == "totppin" || ea == "idvpin" || true)
					}, code, true)
					if tErr == nil && typed {
						totpSentAt = time.Now()
						setHint(fmt.Sprintf("✓ 已自动填入 2FA 验证码（%s），等待登录完成…", code))
					}
				}
			}

		case "google_interstitial":
			if interstitialSentAt.IsZero() || time.Since(interstitialSentAt) > 4*time.Second {
				_ = uia.InvokeDocElement(hwnd, []int32{uiaButtonControlTypeID, uiaHyperlinkControlTypeID}, func(name, _ string) bool {
					low := strings.ToLower(strings.TrimSpace(name))
					return low == "not now" || low == "skip" || low == "以后再说" || low == "暂不" || low == "跳过" || low == "cancel" || low == "取消"
				})
				interstitialSentAt = time.Now()
			}

		case "oauth_chooser":
			if oauthChooserSentAt.IsZero() || time.Since(oauthChooserSentAt) > 5*time.Second {
				time.Sleep(450 * time.Millisecond)
				targetEmail := strings.ToLower(strings.TrimSpace(email))
				okPick := uia.InvokeDocElement(hwnd, []int32{uiaHyperlinkControlTypeID, uiaButtonControlTypeID, uiaListItemControlTypeID}, func(name, _ string) bool {
					low := strings.ToLower(name)
					if strings.Contains(low, "use another account") || strings.Contains(low, "使用其他账号") {
						return false
					}
					if targetEmail != "" && strings.Contains(low, targetEmail) {
						return true
					}
					return targetEmail == "" && strings.Contains(low, "@")
				})
				if okPick {
					oauthChooserSentAt = time.Now()
					setHint("✓ 已自动选择已登录 Google 账号，等待授权确认页…")
				}
			}

		case "oauth_consent":
			if oauthConsentSentAt.IsZero() || time.Since(oauthConsentSentAt) > 5*time.Second {
				time.Sleep(450 * time.Millisecond)
				okAllow := uia.InvokeDocElement(hwnd, []int32{uiaButtonControlTypeID}, func(name, _ string) bool {
					low := strings.ToLower(strings.TrimSpace(name))
					return low == "continue" || low == "allow" || low == "继续" || low == "允许"
				})
				if okAllow {
					oauthConsentSentAt = time.Now()
					setHint("✓ 已自动点击确认授权，正在回传授权码并提取 RT/AT…")
				}
			}
		}
	}
}

// watchGoogleLoginFallback is a pure window-title fallback used only if COM UIA cannot initialize.
func (m *SessionManager) watchGoogleLoginFallback(sessionID string) {
	ticker := time.NewTicker(800 * time.Millisecond)
	defer ticker.Stop()
	consecutiveHits := 0
	for range ticker.C {
		m.mu.Lock()
		s, ok := m.sessions[sessionID]
		if !ok || s.Stage != "login_google" || s.jobHandle == 0 {
			m.mu.Unlock()
			return
		}
		hJob := s.jobHandle
		m.mu.Unlock()

		title := getJobBrowserWindowTitle(hJob)
		if isGoogleLoginCompletedTitle(title) {
			consecutiveHits++
			if consecutiveHits >= 2 {
				var autoPilot, autoOpen bool
				var doneURL, px, profileDir string
				var slot int
				m.mu.Lock()
				if cur, exists := m.sessions[sessionID]; exists && cur.Stage == "login_google" {
					cur.Stage = "login_done"
					cur.LoginDetected = true
					autoPilot = cur.AutoPilot
					autoOpen = cur.AutoOpen
					if cur.AutoPilot {
						cur.StepHint = "✓ 谷歌账号登录完成！正在自动跳转 RT 提取界面…"
					} else {
						cur.StepHint = "✓ 谷歌账号登录完成！请点击「下一步：跳转提取 RT →」进入授权提取界面"
						if cur.ExpectedState != "" && cur.server != nil {
							doneURL = fmt.Sprintf("http://127.0.0.1:%d/login-done?state=%s", cur.Port, url.QueryEscape(cur.ExpectedState))
							px = cur.ActiveProxy
							profileDir = cur.ProfileDir
							slot = cur.Slot
						}
					}
				}
				m.mu.Unlock()
				if autoPilot {
					time.Sleep(1000 * time.Millisecond)
					_, _ = m.AdvanceStep(sessionID, "oauth", true)
				} else if autoOpen && doneURL != "" {
					res, nextJob := openURLInBrowserJob(doneURL, px, profileDir, slot, hJob)
					m.mu.Lock()
					if cur, exists := m.sessions[sessionID]; exists && isActiveStage(cur.Stage) {
						cur.Browser = res
						cur.jobHandle = nextJob
					}
					m.mu.Unlock()
				}
				return
			}
		} else {
			consecutiveHits = 0
		}
	}
}

// AutoFill types stored local-RAM credentials into THIS session's isolated Chrome window using Win32 SendInput
// (zero CDP, zero browser extensions, zero cloud transmission of passwords/2FA secrets).
func (m *SessionManager) AutoFill(sessionID, field string, pressEnter bool) (string, error) {
	f := strings.ToLower(strings.TrimSpace(field))
	if f != "email" && f != "password" && f != "totp" && f != "auto_login" {
		return "", fmt.Errorf("非法的自动填充字段（仅允许 email / password / totp / auto_login）")
	}

	m.mu.Lock()
	s, ok := m.sessions[sessionID]
	if !ok || !isActiveStage(s.Stage) {
		m.mu.Unlock()
		return "", fmt.Errorf("会话不存在或已结束")
	}
	if s.jobHandle == 0 || !s.AutoOpen {
		m.mu.Unlock()
		return "", fmt.Errorf("当前会话未启动受控隔离浏览器，无法自动填充")
	}
	if s.Creds == nil {
		m.mu.Unlock()
		return "", fmt.Errorf("当前窗口未绑定待填充的邮箱/密码/2FA 信息")
	}
	hJob := s.jobHandle
	email := s.Creds.Email
	password := s.Creds.Password
	totpSecret := s.Creds.TOTPSecret
	m.mu.Unlock()

	fillField := func(matcher func(uiaEditInfo) bool, text string, enter bool) error {
		hwnd, _ := findJobBrowserWindow(hJob)
		if hwnd != 0 {
			if uia, err := newUIASession(); err == nil {
				okUIA, uErr := uia.FocusAndTypeEdit(hwnd, matcher, text, enter)
				uia.Close()
				if uErr == nil && okUIA {
					return nil
				}
			}
		}
		return typeIntoSessionWindow(hJob, text, true, enter)
	}

	typeFreshTOTP := func(enter bool) (string, error) {
		if totpSecret == "" {
			return "", fmt.Errorf("当前账号未配置 2FA 密钥")
		}
		code, rem, err := generateTOTPNow(totpSecret)
		if err != nil {
			return "", err
		}
		// Never submit a TOTP code with <= 2 seconds remaining; wait briefly for the fresh 30s code.
		if rem <= 2 {
			time.Sleep(time.Duration(rem)*time.Second + 300*time.Millisecond)
			code, _, err = generateTOTPNow(totpSecret)
			if err != nil {
				return "", err
			}
		}
		if err := fillField(func(ed uiaEditInfo) bool {
			return ed.IsEnabled && !ed.IsPassword
		}, code, enter); err != nil {
			return "", err
		}
		return code, nil
	}

	switch f {
	case "email":
		if email == "" {
			return "", fmt.Errorf("未配置邮箱")
		}
		if err := fillField(func(ed uiaEditInfo) bool {
			return ed.IsEnabled && !ed.IsPassword
		}, email, pressEnter); err != nil {
			return "", err
		}
		return "已自动填入邮箱", nil

	case "password":
		if password == "" {
			return "", fmt.Errorf("未配置密码")
		}
		if err := fillField(func(ed uiaEditInfo) bool {
			return ed.IsEnabled && ed.IsPassword
		}, password, pressEnter); err != nil {
			return "", err
		}
		return "已自动填入密码", nil

	case "totp":
		code, err := typeFreshTOTP(pressEnter)
		if err != nil {
			return "", err
		}
		return fmt.Sprintf("已自动填入 2FA 验证码（%s）", code), nil

	case "auto_login":
		if email == "" || password == "" {
			return "", fmt.Errorf("一键自动登录至少需要邮箱和密码")
		}
		if err := fillField(func(ed uiaEditInfo) bool {
			return ed.IsEnabled && !ed.IsPassword
		}, email, true); err != nil {
			return "", err
		}
		time.Sleep(2400 * time.Millisecond)
		// Abort password typing if session already closed or already landed on Cloud Shell
		if isGoogleLoginCompletedTitle(getJobBrowserWindowTitle(hJob)) {
			return "已登录完成，跳过后续填充", nil
		}
		if err := fillField(func(ed uiaEditInfo) bool {
			return ed.IsEnabled && ed.IsPassword
		}, password, true); err != nil {
			return "", err
		}
		if totpSecret != "" {
			time.Sleep(2800 * time.Millisecond)
			if !isGoogleLoginCompletedTitle(getJobBrowserWindowTitle(hJob)) {
				code, err := typeFreshTOTP(true)
				if err != nil {
					return "已填入邮箱与密码（2FA 填入失败：" + err.Error() + "）", nil
				}
				return fmt.Sprintf("已依次自动填入邮箱 → 密码 → 2FA（%s）", code), nil
			}
		}
		return "已依次自动填入邮箱 → 密码", nil
	}
	return "", fmt.Errorf("未知操作")
}

// AdvanceStep moves an active guided session between Step 1 (Google Sign-In) and Step 2 (validated OAuth RT extraction).
// Arbitrary URLs are NEVER accepted — only hardcoded official Google endpoints or the session's pre-validated AuthURL.
func (m *SessionManager) AdvanceStep(sessionID, target string, autoTriggered bool) (*SessionView, error) {
	t := strings.ToLower(strings.TrimSpace(target))
	if t != "oauth" && t != "login" {
		return nil, fmt.Errorf("非法的流程步骤目标（仅允许 login / oauth）")
	}

	m.mu.Lock()
	s, ok := m.sessions[sessionID]
	if !ok {
		m.mu.Unlock()
		return nil, fmt.Errorf("会话不存在或已回收")
	}
	if !isActiveStage(s.Stage) || s.Stage == "prepared" || s.Stage == "code_received" || s.Stage == "extracting" || s.Stage == "verifying" {
		st := s.Stage
		m.mu.Unlock()
		return nil, fmt.Errorf("当前会话状态（%s）不可切换步骤", st)
	}
	// If auto-triggered after user already manually advanced past the expected stage, do not regress stage.
	if autoTriggered {
		if t == "oauth" && s.Stage != "login_done" && s.Stage != "login_google" {
			v := m.toViewLocked(s)
			m.mu.Unlock()
			return &v, nil
		}
	}
	s.PausedForCaptcha = false
	s.PauseReason = ""

	var openURL string
	switch t {
	case "login":
		openURL = GoogleLoginURL
		s.Stage = "login_google"
		s.StepHint = "第 1 步：请先在浏览器完成 Google 账号登录，登录成功后直接显示「登录完成」，下一步跳转 RT 提取界面"
	case "oauth":
		if s.AuthURL == "" {
			m.mu.Unlock()
			return nil, fmt.Errorf("会话缺少有效的 OAuth 授权地址")
		}
		openURL = s.AuthURL
		s.Stage = "waiting"
		s.LoginDetected = true
		s.StepHint = "第 2 步：已打开 RT 提取授权页，直接选择已登录账号点击「继续/允许」即可自动捕获并提取 RT/AT"
	}

	profileDir := s.ProfileDir
	px := s.ActiveProxy
	slot := s.Slot
	hJob := s.jobHandle
	autoOpen := s.AutoOpen
	m.mu.Unlock()

	if autoOpen {
		res, nextJob := openURLInBrowserJob(openURL, px, profileDir, slot, hJob)
		m.mu.Lock()
		if cur, exists := m.sessions[sessionID]; exists && isActiveStage(cur.Stage) {
			cur.Browser = res
			cur.jobHandle = nextJob
			v := m.toViewLocked(cur)
			m.mu.Unlock()
			return &v, nil
		}
		m.mu.Unlock()
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	cur, exists := m.sessions[sessionID]
	if !exists {
		return nil, fmt.Errorf("会话已结束")
	}
	v := m.toViewLocked(cur)
	return &v, nil
}

func (m *SessionManager) UpdateStage(sessionID, stage string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	s, ok := m.sessions[sessionID]
	if !ok || !isActiveStage(s.Stage) {
		return false
	}
	if stage == "extracting" || stage == "verifying" {
		s.Stage = stage
		// Immediately wipe captured OAuth code from memory once console has picked it up for extraction!
		s.Code = ""
		return true
	}
	return false
}

func (m *SessionManager) Finish(sessionID string, keepProfile bool) (bool, string) {
	m.mu.Lock()
	s, ok := m.sessions[sessionID]
	if !ok {
		m.mu.Unlock()
		return false, "会话不存在"
	}
	if s.timer != nil {
		s.timer.Stop()
		s.timer = nil
	}
	now := time.Now()
	if isActiveStage(s.Stage) {
		s.Stage = "done"
	}
	keepBrowser := keepProfile || s.KeepBrowserOpen
	s.Code = ""
	s.PKCEVerifier = ""
	s.FinishedAt = &now
	srv := s.server
	s.server = nil
	ln := s.listener
	s.listener = nil
	var fwd *sessionProxyForwarder
	var hJob syscall.Handle
	profileDir := ""
	if !keepBrowser {
		if s.Creds != nil {
			s.Creds.Wipe()
			s.Creds = nil
		}
		fwd = s.proxyForwarder
		s.proxyForwarder = nil
		hJob = s.jobHandle
		s.jobHandle = 0
		profileDir = s.ProfileDir
	}
	delete(m.reservedPort, s.Port)
	m.mu.Unlock()

	if fwd != nil {
		fwd.Close()
	}
	if ln != nil {
		_ = ln.Close()
	}
	if srv != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		_ = srv.Shutdown(ctx)
		cancel()
	}
	if !keepBrowser {
		terminateBrowserJob(hJob)
		_ = removeProfileDir(profileDir)
	}
	return true, ""
}

// concludeLocalError ends the OAuth attempt cleanly as "error" while keeping Chrome,
// its proxy forwarder, and its isolated ProfileDir alive whenever KeepBrowserOpen is true!
func (m *SessionManager) concludeLocalError(sessionID, errTxt, resultTxt string) {
	m.mu.Lock()
	s, ok := m.sessions[sessionID]
	if !ok {
		m.mu.Unlock()
		return
	}
	if s.timer != nil {
		s.timer.Stop()
		s.timer = nil
	}
	now := time.Now()
	s.Stage = "error"
	s.Error = errTxt
	s.ResultText = resultTxt
	s.Code = ""
	s.PKCEVerifier = ""
	s.FinishedAt = &now
	keepBrowser := s.KeepBrowserOpen
	srv := s.server
	s.server = nil
	ln := s.listener
	s.listener = nil
	var fwd *sessionProxyForwarder
	var hJob syscall.Handle
	profileDir := ""
	if !keepBrowser {
		if s.Creds != nil {
			s.Creds.Wipe()
			s.Creds = nil
		}
		fwd = s.proxyForwarder
		s.proxyForwarder = nil
		hJob = s.jobHandle
		s.jobHandle = 0
		profileDir = s.ProfileDir
	}
	delete(m.reservedPort, s.Port)
	m.mu.Unlock()

	if fwd != nil {
		fwd.Close()
	}
	if ln != nil {
		_ = ln.Close()
	}
	if srv != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		_ = srv.Shutdown(ctx)
		cancel()
	}
	if !keepBrowser {
		terminateBrowserJob(hJob)
		_ = removeProfileDir(profileDir)
	}
}

// ReopenSession brings the session's kept-open Chrome window to front, relaunches Chrome with
// the exact same isolated ProfileDir & proxy if it was closed, OR restarts OAuth extraction
// (mode="reauth") right inside that same logged-in Chrome window!
func (m *SessionManager) ReopenSession(sessionID, mode string) (*SessionView, string, error) {
	md := strings.ToLower(strings.TrimSpace(mode))
	if md != "reauth" {
		md = "browser"
	}

	m.mu.Lock()
	s, ok := m.sessions[sessionID]
	if !ok {
		m.mu.Unlock()
		return nil, "", fmt.Errorf("会话不存在或已过期")
	}
	if s.ProfileDir == "" {
		s.ProfileDir = filepath.Join(m.rootDir, s.ID)
	}
	_ = os.MkdirAll(s.ProfileDir, 0o700)
	s.KeepBrowserOpen = true
	s.AutoOpen = true

	// Restart direct proxy forwarder if it was previously torn down
	if s.proxyForwarder == nil && strings.TrimSpace(s.DirectProxyRaw) != "" {
		if spec, pErr := parseDirectProxySpec(s.DirectProxyRaw); pErr == nil {
			if fwd, fErr := startSessionProxyForwarder(spec, m.defaultProxy); fErr == nil {
				s.proxyForwarder = fwd
				s.ActiveProxy = fwd.LocalProxyURL()
			}
			spec.Wipe()
		}
	}
	px := s.ActiveProxy
	if px == "" || (s.proxyForwarder == nil && strings.HasPrefix(px, "http://127.0.0.1:")) {
		// Avoid pointing Chrome at a dead previous forwarder port; fall back to default proxy/direct
		if s.proxyForwarder == nil && s.DirectProxyRaw == "" {
			px = m.defaultProxy
			s.ActiveProxy = px
		}
	}
	profileDir := s.ProfileDir
	slot := s.Slot
	hJob := s.jobHandle

	if md == "browser" {
		openURL := GoogleAccountHomeURL
		if !s.LoginDetected {
			openURL = GoogleLoginURL
		}
		if s.Stage == "login_done" && s.server != nil && s.ExpectedState != "" {
			openURL = fmt.Sprintf("http://127.0.0.1:%d/login-done?state=%s", s.Port, url.QueryEscape(s.ExpectedState))
		} else if s.Stage == "waiting" && s.AuthURL != "" {
			openURL = s.AuthURL
		}
		m.mu.Unlock()

		// If Chrome window is already open & visible, simply bring it to front without opening duplicate windows!
		if hJob != 0 {
			if hwnd, _ := findJobBrowserWindow(hJob); hwnd != 0 {
				bringWindowFront(hwnd)
				m.mu.Lock()
				cur := m.sessions[sessionID]
				v := m.toViewLocked(cur)
				m.mu.Unlock()
				return &v, "已将原谷歌浏览器窗口置顶显示（登录态已保留）", nil
			}
		}

		res, nextJob := openURLInBrowserJob(openURL, px, profileDir, slot, hJob)
		m.mu.Lock()
		cur, exists := m.sessions[sessionID]
		if !exists {
			m.mu.Unlock()
			return nil, "", fmt.Errorf("会话不存在")
		}
		cur.Browser = res
		cur.jobHandle = nextJob
		v := m.toViewLocked(cur)
		m.mu.Unlock()
		if !res.Launched {
			return &v, "", fmt.Errorf("重新打开浏览器失败: %s", res.Error)
		}
		return &v, "已使用原账号登录缓存与代理重新打开谷歌浏览器", nil
	}

	// mode == "reauth": start a fresh OAuth callback listener + PKCE challenge and reopen Chrome!
	if isActiveStage(s.Stage) {
		openURL := s.AuthURL
		if openURL == "" {
			openURL = GoogleLoginURL
		}
		m.mu.Unlock()
		res, nextJob := openURLInBrowserJob(openURL, px, profileDir, slot, hJob)
		m.mu.Lock()
		cur := m.sessions[sessionID]
		cur.Browser = res
		cur.jobHandle = nextJob
		v := m.toViewLocked(cur)
		m.mu.Unlock()
		return &v, "已在原浏览器重新打开当前步骤页面", nil
	}

	if m.maxConcurrent > 0 && m.activeCountLocked() >= m.maxConcurrent {
		m.mu.Unlock()
		return nil, "", fmt.Errorf("当前并发窗口上限为 %d 个，请先释放空闲窗口或切换无限并发", m.maxConcurrent)
	}
	if cid, csec := getActiveOAuthClient(); cid == "" || csec == "" {
		m.mu.Unlock()
		return nil, "", fmt.Errorf("请先在页面上方「⚙ OAuth 客户端配置」或环境变量 AG_OAUTH_CLIENT_ID / AG_OAUTH_CLIENT_SECRET 中填写 Google OAuth Client ID 与 Secret")
	}
	port, ln, err := m.pickFreePortLocked(sessionID)
	if err != nil {
		m.mu.Unlock()
		return nil, "", err
	}
	verifier, challenge, state := generatePKCELocal()
	authURL := buildAntigravityAuthURL(port, state, challenge)

	if s.timer != nil {
		s.timer.Stop()
	}
	s.Port = port
	s.AuthURL = authURL
	s.ExpectedState = state
	s.PKCEVerifier = verifier
	s.Code = ""
	s.Error = ""
	s.Warning = ""
	s.ValidationURL = ""
	s.ResultText = ""
	s.FinishedAt = nil
	s.PausedForCaptcha = false
	s.PauseReason = ""
	s.DeadlineAt = time.Now().Add(m.timeout)
	if s.FlowMode == "" {
		s.FlowMode = "guided"
	}
	if s.VerifyMode == "" {
		s.VerifyMode = "fast"
	}

	openURL := GoogleLoginURL
	if s.LoginDetected {
		// Account already logged in previously (e.g. failed 0/2 model check) -> jump straight to fresh OAuth consent!
		s.Stage = "waiting"
		s.StepHint = "已重新开启授权回调并在原谷歌浏览器打开 RT 提取授权页，请选择账号点击「继续/允许」重新提取 RT/AT"
		openURL = authURL
	} else {
		s.Stage = "login_google"
		s.StepHint = "已重新打开谷歌浏览器并重启登录授权流程（保留原登录缓存与代理）"
	}

	if err := m.startCallbackServerLocked(s, port, state, ln); err != nil {
		delete(m.reservedPort, port)
		s.Stage = "error"
		s.Error = err.Error()
		m.mu.Unlock()
		return nil, "", err
	}
	s.timer = time.AfterFunc(m.timeout, func() {
		m.reclaimTimeout(sessionID)
	})
	m.mu.Unlock()

	res, nextJob := openURLInBrowserJob(openURL, px, profileDir, slot, hJob)
	m.mu.Lock()
	cur, exists := m.sessions[sessionID]
	if !exists {
		m.mu.Unlock()
		return nil, "", fmt.Errorf("会话不存在")
	}
	cur.Browser = res
	cur.jobHandle = nextJob
	startFlow := res.Launched && nextJob != 0
	v := m.toViewLocked(cur)
	m.mu.Unlock()
	if !res.Launched {
		return &v, "", fmt.Errorf("重新打开浏览器失败: %s", res.Error)
	}
	if startFlow {
		go m.runSmartFlow(sessionID)
	}
	return &v, "已重新开启授权监听并在原谷歌浏览器打开页面（保留原登录态与代理）", nil
}

func isAllowedGoogleValidationURL(raw string) bool {
	s := strings.TrimSpace(raw)
	if s == "" || len(s) > 2048 || hasControlOrSpace(s) {
		return false
	}
	u, err := url.Parse(s)
	if err != nil || !strings.EqualFold(u.Scheme, "https") {
		return false
	}
	host := strings.ToLower(u.Hostname())
	return host == "accounts.google.com" || host == "developers.google.com" || host == "myaccount.google.com"
}

func (m *SessionManager) OpenValidationURL(sessionID string) (*SessionView, string, error) {
	m.mu.Lock()
	s, ok := m.sessions[sessionID]
	if !ok {
		m.mu.Unlock()
		return nil, "", fmt.Errorf("会话不存在或已过期")
	}
	valURL := strings.TrimSpace(s.ValidationURL)
	savedID := s.SavedAccountID
	px := s.ActiveProxy
	if px == "" {
		px = m.defaultProxy
	}
	m.mu.Unlock()

	if savedID != "" && m.vault != nil {
		if acct, exists := m.vault.GetAccount(savedID); exists && !acct.Deleted && acct.RefreshToken != "" {
			prov, _, fErr := agFetchFreshValidationState(acct.RefreshToken, px)
			if fErr != nil && px != m.defaultProxy {
				prov, _, fErr = agFetchFreshValidationState(acct.RefreshToken, m.defaultProxy)
			}
			if fErr == nil {
				if prov.ValidationURL == "" {
					snap := agActivateAndCheckAfterUnlock(acct.RefreshToken, acct.TierTag, px)
					if snap.NetworkErr && px != m.defaultProxy {
						snap = agActivateAndCheckAfterUnlock(acct.RefreshToken, acct.TierTag, m.defaultProxy)
					}
					_, _ = m.vault.UpdateAccountHealth(savedID, snap)
					m.mu.Lock()
					var outView SessionView
					if cur, ok2 := m.sessions[sessionID]; ok2 {
						cur.ValidationURL = ""
						cur.ValidationWatching = false
						cur.Warning = ""
						cur.ResultText = formatUnlockedResultText(acct.Email, snap)
						cur.StepHint = cur.ResultText
						outView = m.toViewLocked(cur)
					}
					m.mu.Unlock()
					return &outView, "✓ 检测到该账号验证锁已解除，已自动激活并更新体检状态！", nil
				}
				if isAllowedGoogleValidationURL(prov.ValidationURL) {
					valURL = prov.ValidationURL
					m.mu.Lock()
					if cur, ok2 := m.sessions[sessionID]; ok2 {
						cur.ValidationURL = valURL
					}
					m.mu.Unlock()
				}
			}
		}
	}

	if !isAllowedGoogleValidationURL(valURL) {
		return nil, "", fmt.Errorf("当前会话没有有效的 Google 人工验证链接")
	}

	m.mu.Lock()
	s, ok = m.sessions[sessionID]
	if !ok {
		m.mu.Unlock()
		return nil, "", fmt.Errorf("会话不存在或已过期")
	}
	if s.ProfileDir == "" {
		s.ProfileDir = filepath.Join(m.rootDir, s.ID)
	}
	_ = os.MkdirAll(s.ProfileDir, 0o700)
	s.KeepBrowserOpen = true
	if s.proxyForwarder == nil && strings.TrimSpace(s.DirectProxyRaw) != "" {
		if spec, pErr := parseDirectProxySpec(s.DirectProxyRaw); pErr == nil {
			if fwd, fErr := startSessionProxyForwarder(spec, m.defaultProxy); fErr == nil {
				s.proxyForwarder = fwd
				s.ActiveProxy = fwd.LocalProxyURL()
			}
			spec.Wipe()
		}
	}
	px = s.ActiveProxy
	if px == "" {
		px = m.defaultProxy
	}
	profileDir := s.ProfileDir
	slot := s.Slot
	hJob := s.jobHandle
	m.mu.Unlock()

	res, nextJob := openURLInBrowserJob(valURL, px, profileDir, slot, hJob)
	m.mu.Lock()
	cur, exists := m.sessions[sessionID]
	if !exists {
		m.mu.Unlock()
		return nil, "", fmt.Errorf("会话不存在")
	}
	cur.Browser = res
	cur.jobHandle = nextJob
	cur.StepHint = "🔓 已在原隔离浏览器打开最新 Google 验证页，请手动完成验证；完成后将自动检测激活并刷新额度！"
	v := m.toViewLocked(cur)
	m.mu.Unlock()
	if !res.Launched {
		return &v, "", fmt.Errorf("打开 Google 验证页失败: %s", res.Error)
	}
	if savedID != "" {
		go m.watchValidationUnlock(sessionID, savedID, px)
	}
	return &v, "已在原隔离谷歌浏览器打开最新 Google 人工验证页（完成后将自动检测并激活！）", nil
}

func (m *SessionManager) UnlockAccountValidation(accountID string) (alreadyUnlocked bool, snap *AccountHealthSnapshot, view *SessionView, msg string, err error) {
	if m.vault == nil {
		return false, nil, nil, "", fmt.Errorf("本地加密库未初始化")
	}
	acct, exists := m.vault.GetAccount(strings.TrimSpace(accountID))
	if !exists || acct.Deleted || acct.RefreshToken == "" {
		return false, nil, nil, "", fmt.Errorf("账号不存在或无可用 RT")
	}
	px := m.defaultProxy

	prov, _, fErr := agFetchFreshValidationState(acct.RefreshToken, px)
	if fErr != nil {
		return false, nil, nil, "", fmt.Errorf("查询账号最新验证状态失败：%v", fErr)
	}
	if prov.ValidationURL == "" {
		hs := agActivateAndCheckAfterUnlock(acct.RefreshToken, acct.TierTag, px)
		_, _ = m.vault.UpdateAccountHealth(acct.ID, hs)
		return true, &hs, nil, fmt.Sprintf("✓ %s 验证锁已解除并自动激活（%s）", acct.Email, hs.LivenessLabel), nil
	}
	if !isAllowedGoogleValidationURL(prov.ValidationURL) {
		return false, nil, nil, "", fmt.Errorf("Google 返回的验证链接格式异常")
	}

	if acct.BrowserSession != "" {
		m.mu.Lock()
		if existing, ok := m.sessions[acct.BrowserSession]; ok {
			existing.ValidationURL = prov.ValidationURL
			existing.SavedAccountID = acct.ID
			existing.SavedEmail = acct.Email
			existing.AccountRole = acct.AccountRole
			m.mu.Unlock()
			v, mStr, oErr := m.OpenValidationURL(acct.BrowserSession)
			return false, nil, v, mStr, oErr
		}
		m.mu.Unlock()
	}

	profileDir := ""
	if acct.BrowserSession != "" && validProfileDirNameRe.MatchString(acct.BrowserSession) {
		cand := filepath.Join(m.rootDir, acct.BrowserSession)
		if info, stErr := os.Stat(cand); stErr == nil && info.IsDir() {
			profileDir = cand
		}
	}
	if profileDir == "" {
		cand := filepath.Join(m.rootDir, "acct_"+acct.ID)
		if info, stErr := os.Stat(cand); stErr == nil && info.IsDir() {
			profileDir = cand
		}
	}
	sid := randomHexID("", 12)
	if profileDir == "" {
		profileDir = filepath.Join(m.rootDir, "acct_"+acct.ID)
		_ = os.MkdirAll(profileDir, 0o700)
		_ = m.vault.SetAccountBrowserSession(acct.ID, "acct_"+acct.ID)
	}

	var fwd *sessionProxyForwarder
	launchPx := px
	proxyIP, proxyCountry, proxyRegion, proxySlot := acct.ProxyIP, acct.ProxyCountry, acct.ProxyRegion, ""
	alloc := allocateSessionProxyLocal(m.vault, sid, acct.Email, m.defaultProxy, false)
	if alloc.Enabled && alloc.OK && alloc.Proxy != nil {
		if f, fe := startSessionProxyForwarder(alloc.Proxy, m.defaultProxy); fe == nil {
			fwd = f
			launchPx = f.LocalProxyURL()
			proxyIP = alloc.Proxy.ExitIP
			proxyCountry = alloc.Proxy.CountryCode
			proxyRegion = alloc.Proxy.Region
			proxySlot = alloc.Proxy.Slot
		}
		alloc.Proxy.Wipe()
	}

	now := time.Now()
	m.mu.Lock()
	slot := m.nextSlot
	m.nextSlot++
	s := &Session{
		ID:                 sid,
		Slot:               slot,
		Stage:              "done",
		FlowMode:           "guided",
		AutoOpen:           true,
		KeepBrowserOpen:    true,
		AutoOpenValidation: true,
		Note:               "验证解锁 · " + acct.Email,
		TierTag:            acct.TierTag,
		AccountRole:        acct.AccountRole,
		SavedAccountID:     acct.ID,
		SavedEmail:         acct.Email,
		LoginDetected:      true,
		ValidationURL:      prov.ValidationURL,
		Warning:            "正在等待你在隔离谷歌浏览器中完成 Google 人工验证，跳转成功页后将自动激活并刷新额度！",
		ResultText:         fmt.Sprintf("🔓 %s · 已打开最新 Google 验证页，等待手动完成验证…", acct.Email),
		StepHint:           "🔓 请在弹出的隔离谷歌浏览器中完成 Google 验证，完成后自动检测并激活",
		ProxyIP:            proxyIP,
		ProxyCountry:       proxyCountry,
		ProxyRegion:        proxyRegion,
		ProxySlot:          proxySlot,
		ActiveProxy:        launchPx,
		ProfileDir:         profileDir,
		proxyForwarder:     fwd,
		CreatedAt:          now,
		DeadlineAt:         now.Add(5 * time.Minute),
		FinishedAt:         &now,
	}
	m.sessions[sid] = s
	m.mu.Unlock()

	res, hJob := launchIsolatedBrowser(prov.ValidationURL, launchPx, profileDir, slot)
	m.mu.Lock()
	cur := m.sessions[sid]
	cur.Browser = res
	cur.jobHandle = hJob
	v := m.toViewLocked(cur)
	m.mu.Unlock()

	if !res.Launched {
		if fwd != nil {
			fwd.Close()
		}
		return false, nil, &v, "", fmt.Errorf("打开隔离浏览器失败: %s", res.Error)
	}
	go m.watchValidationUnlock(sid, acct.ID, launchPx)
	return false, nil, &v, fmt.Sprintf("已在独立隔离谷歌浏览器打开 %s 的最新 Google 验证页（完成后自动激活复检）", acct.Email), nil
}

func formatUnlockedResultText(email string, snap AccountHealthSnapshot) string {
	tierStr := snap.Tier
	if tierStr == "" {
		tierStr = "free-tier"
	}
	q5 := ""
	if snap.Quota5hPct != nil {
		q5 = fmt.Sprintf(" · 5H %.0f%%", *snap.Quota5hPct)
	}
	if snap.LivenessStatus == "alive" {
		return fmt.Sprintf("✓ %s · 已解锁并自动激活！（真存活 · %s%s）", email, tierStr, q5)
	}
	return fmt.Sprintf("✓ %s · 已完成验证并复检（%s · %s%s）", email, snap.LivenessLabel, tierStr, q5)
}

func (m *SessionManager) watchValidationUnlock(sessionID, accountID, proxyURL string) {
	m.mu.Lock()
	s, ok := m.sessions[sessionID]
	if !ok || s.ValidationWatching || s.jobHandle == 0 {
		m.mu.Unlock()
		return
	}
	s.ValidationWatching = true
	hJob := s.jobHandle
	m.mu.Unlock()

	defer func() {
		m.mu.Lock()
		if cur, exists := m.sessions[sessionID]; exists {
			cur.ValidationWatching = false
		}
		m.mu.Unlock()
	}()

	uia, uiaErr := newUIASession()
	if uiaErr == nil {
		defer uia.Close()
	}

	deadline := time.Now().Add(5 * time.Minute)
	ticker := time.NewTicker(1200 * time.Millisecond)
	defer ticker.Stop()

	for range ticker.C {
		if time.Now().After(deadline) {
			return
		}
		m.mu.Lock()
		cur, exists := m.sessions[sessionID]
		if !exists || cur.jobHandle == 0 || cur.ValidationURL == "" {
			m.mu.Unlock()
			return
		}
		hJob = cur.jobHandle
		m.mu.Unlock()

		hwnd, title := findJobBrowserWindow(hJob)
		if hwnd == 0 {
			continue
		}
		unlocked := false
		if uia != nil {
			if snap := uia.InspectWindow(hwnd, title); snap != nil {
				if safeURL := sanitizeURLForUI(snap.URL); safeURL != "" {
					m.mu.Lock()
					if c2, ok2 := m.sessions[sessionID]; ok2 {
						c2.CurrentURL = safeURL
					}
					m.mu.Unlock()
				}
				if isValidationUnlockURL(snap.URL) {
					unlocked = true
				}
			}
		} else {
			lowT := strings.ToLower(title)
			if strings.Contains(lowT, "auth_success") || strings.Contains(lowT, "gemini code assist") {
				unlocked = true
			}
		}
		if !unlocked {
			continue
		}

		m.mu.Lock()
		if c2, ok2 := m.sessions[sessionID]; ok2 {
			c2.StepHint = "✓ 检测到 Google 验证完成！正在自动激活（onboardUser）并复检账号资格与 5H 额度…"
			c2.Warning = "检测到 Google 验证已完成，正在自动激活并复检…"
		}
		m.mu.Unlock()

		if m.vault == nil {
			return
		}
		acct, okAcct := m.vault.GetAccount(accountID)
		if !okAcct || acct.Deleted || acct.RefreshToken == "" {
			return
		}
		var snap AccountHealthSnapshot
		for attempt := 0; attempt < 3; attempt++ {
			time.Sleep(time.Duration(1500+attempt*1500) * time.Millisecond)
			snap = agActivateAndCheckAfterUnlock(acct.RefreshToken, acct.TierTag, proxyURL)
			if snap.NetworkErr && proxyURL != m.defaultProxy {
				snap = agActivateAndCheckAfterUnlock(acct.RefreshToken, acct.TierTag, m.defaultProxy)
			}
			if snap.LivenessStatus != "validation_required" {
				break
			}
		}
		_, _ = m.vault.UpdateAccountHealth(accountID, snap)

		m.mu.Lock()
		if c2, ok2 := m.sessions[sessionID]; ok2 {
			if snap.LivenessStatus == "validation_required" && isAllowedGoogleValidationURL(snap.ValidationURL) {
				c2.ValidationURL = snap.ValidationURL
				c2.Warning = "Google 仍提示需继续完成验证，已自动刷新验证链接，请点击下方按钮重试"
				c2.ResultText = fmt.Sprintf("✓ %s · RT 已入库（⚠ Google 仍需继续验证）", acct.Email)
				c2.StepHint = c2.Warning
			} else {
				c2.ValidationURL = ""
				c2.Warning = ""
				c2.ResultText = formatUnlockedResultText(acct.Email, snap)
				c2.StepHint = c2.ResultText
			}
		}
		m.mu.Unlock()
		return
	}
}

func hasChromeProfileCookies(profileDir string) bool {
	if strings.TrimSpace(profileDir) == "" {
		return false
	}
	for _, rel := range []string{
		filepath.Join("Default", "Network", "Cookies"),
		filepath.Join("Default", "Cookies"),
	} {
		if fi, err := os.Stat(filepath.Join(profileDir, rel)); err == nil && !fi.IsDir() && fi.Size() > 0 {
			return true
		}
	}
	return false
}

func resolveAccountBrowserTargetURL(email, target string, hasCookies bool) string {
	switch strings.ToLower(strings.TrimSpace(target)) {
	case "gmail", "mail":
		return "https://mail.google.com/"
	case "family", "families":
		return "https://families.google.com/families"
	case "login":
		if strings.TrimSpace(email) != "" {
			return "https://accounts.google.com/ServiceLogin?Email=" + url.QueryEscape(strings.TrimSpace(email)) + "&continue=" + url.QueryEscape(GoogleAccountHomeURL)
		}
		return GoogleLoginURL
	default:
		if hasCookies {
			return GoogleAccountHomeURL
		}
		if strings.TrimSpace(email) != "" {
			return "https://accounts.google.com/ServiceLogin?Email=" + url.QueryEscape(strings.TrimSpace(email)) + "&continue=" + url.QueryEscape(GoogleAccountHomeURL)
		}
		return GoogleAccountHomeURL
	}
}

// OpenAccountBrowser opens (or brings to front) a dedicated persistent isolated Google Chrome
// window for ANY account stored in the Local Account Library, preserving its Google cookies
// across app restarts & updates and routing via the configured proxy pool.
func (m *SessionManager) OpenAccountBrowser(accountID, target string) (view *SessionView, reopenedExisting bool, hasSavedSession bool, msg string, err error) {
	if m.vault == nil {
		return nil, false, false, "", fmt.Errorf("本地加密库未初始化")
	}
	acct, exists := m.vault.GetAccount(strings.TrimSpace(accountID))
	if !exists || acct.Deleted {
		return nil, false, false, "", fmt.Errorf("账号不存在或已移除")
	}
	normTarget := strings.ToLower(strings.TrimSpace(target))
	if normTarget == "" {
		normTarget = "account"
	}

	m.mu.Lock()
	var existingID string
	var existingJob syscall.Handle
	var existingProfile string
	var existingPx string
	var existingSlot int
	for id, s := range m.sessions {
		if s.SavedAccountID == acct.ID || (acct.BrowserSession != "" && id == acct.BrowserSession) {
			if existingID == "" || s.jobHandle != 0 {
				existingID = id
				existingJob = s.jobHandle
				existingProfile = s.ProfileDir
				existingPx = s.ActiveProxy
				existingSlot = s.Slot
			}
		}
	}
	m.mu.Unlock()

	if existingID != "" && existingJob != 0 {
		if hwnd, _ := findJobBrowserWindow(existingJob); hwnd != 0 {
			if normTarget == "account" {
				bringWindowFront(hwnd)
				m.mu.Lock()
				var outView SessionView
				if cur, ok := m.sessions[existingID]; ok {
					outView = m.toViewLocked(cur)
				}
				m.mu.Unlock()
				return &outView, true, true, fmt.Sprintf("✓ 已将 %s 已打开的隔离谷歌窗口置顶显示", acct.Email), nil
			}
			openURL := resolveAccountBrowserTargetURL(acct.Email, normTarget, hasChromeProfileCookies(existingProfile))
			res, nextJob := openURLInBrowserJob(openURL, existingPx, existingProfile, existingSlot, existingJob)
			m.mu.Lock()
			var outView SessionView
			if cur, ok := m.sessions[existingID]; ok {
				cur.Browser = res
				cur.jobHandle = nextJob
				outView = m.toViewLocked(cur)
			}
			m.mu.Unlock()
			if !res.Launched {
				return &outView, false, true, "", fmt.Errorf("在已打开的隔离谷歌窗口中跳转失败: %s", res.Error)
			}
			return &outView, true, true, fmt.Sprintf("✓ 已在 %s 原隔离谷歌窗口中打开目标页面", acct.Email), nil
		}
	}

	profileName := ""
	profileDir := ""
	if bs := strings.TrimSpace(acct.BrowserSession); bs != "" && validProfileDirNameRe.MatchString(bs) {
		cand := filepath.Join(m.rootDir, bs)
		if fi, stErr := os.Stat(cand); stErr == nil && fi.IsDir() {
			profileName = bs
			profileDir = cand
		}
	}
	if profileDir == "" {
		candName := "acct_" + acct.ID
		cand := filepath.Join(m.rootDir, candName)
		if fi, stErr := os.Stat(cand); stErr == nil && fi.IsDir() {
			profileName = candName
			profileDir = cand
		}
	}
	if profileDir == "" {
		profileName = "acct_" + acct.ID
		profileDir = filepath.Join(m.rootDir, profileName)
		if mkErr := os.MkdirAll(profileDir, 0o700); mkErr != nil {
			return nil, false, false, "", fmt.Errorf("创建账号独立浏览器目录失败: %v", mkErr)
		}
	}
	if acct.BrowserSession != profileName {
		_ = m.vault.SetAccountBrowserSession(acct.ID, profileName)
	}

	hasCookies := hasChromeProfileCookies(profileDir)
	openURL := resolveAccountBrowserTargetURL(acct.Email, normTarget, hasCookies)

	sid := randomHexID("", 12)
	launchPx := m.defaultProxy
	var fwd *sessionProxyForwarder
	proxyIP, proxyCountry, proxyRegion, proxySlot := acct.ProxyIP, acct.ProxyCountry, acct.ProxyRegion, ""
	alloc := allocateSessionProxyLocal(m.vault, sid, acct.Email, m.defaultProxy, false)
	if alloc.Enabled && alloc.OK && alloc.Proxy != nil {
		if f, fe := startSessionProxyForwarder(alloc.Proxy, m.defaultProxy); fe == nil {
			fwd = f
			launchPx = f.LocalProxyURL()
			proxyIP = alloc.Proxy.ExitIP
			proxyCountry = alloc.Proxy.CountryCode
			proxyRegion = alloc.Proxy.Region
			proxySlot = alloc.Proxy.Slot
		}
		alloc.Proxy.Wipe()
	}

	now := time.Now()
	m.mu.Lock()
	slot := m.nextSlot
	m.nextSlot++
	s := &Session{
		ID:                 sid,
		Slot:               slot,
		Stage:              "done",
		FlowMode:           "guided",
		AutoOpen:           true,
		KeepBrowserOpen:    true,
		AutoOpenValidation: true,
		Note:               "账号库直开 · " + acct.Email,
		TierTag:            acct.TierTag,
		AccountRole:        acct.AccountRole,
		SavedAccountID:     acct.ID,
		SavedEmail:         acct.Email,
		LoginDetected:      hasCookies,
		ResultText:         fmt.Sprintf("🌐 %s · 独立隔离谷歌窗口已打开", acct.Email),
		StepHint:           "🌐 该窗口使用账号专属独立缓存，登录态将永久保留（除非手动移除该账号）",
		ProxyIP:            proxyIP,
		ProxyCountry:       proxyCountry,
		ProxyRegion:        proxyRegion,
		ProxySlot:          proxySlot,
		ActiveProxy:        launchPx,
		ProfileDir:         profileDir,
		proxyForwarder:     fwd,
		CreatedAt:          now,
		DeadlineAt:         now.Add(5 * time.Minute),
		FinishedAt:         &now,
	}
	m.sessions[sid] = s
	m.mu.Unlock()

	res, hJob := launchIsolatedBrowser(openURL, launchPx, profileDir, slot)
	m.mu.Lock()
	cur := m.sessions[sid]
	cur.Browser = res
	cur.jobHandle = hJob
	v := m.toViewLocked(cur)
	m.mu.Unlock()

	if !res.Launched {
		if fwd != nil {
			fwd.Close()
		}
		m.mu.Lock()
		delete(m.sessions, sid)
		m.mu.Unlock()
		return &v, false, hasCookies, "", fmt.Errorf("打开隔离谷歌浏览器失败: %s", res.Error)
	}

	if hasCookies {
		return &v, false, true, fmt.Sprintf("✓ 已打开 %s 的专属隔离谷歌窗口（已沿用保留的独立登录态）", acct.Email), nil
	}
	return &v, false, false, fmt.Sprintf("✓ 已打开 %s 的专属隔离谷歌窗口（已预填邮箱；首次登录一次后，后续重启软件也会永久记住登录态）", acct.Email), nil
}

func (m *SessionManager) Cancel(sessionID string) bool {
	return m.closeSession(sessionID, false)
}

func (m *SessionManager) closeSession(sessionID string, forcePreserveSavedProfile bool) bool {
	m.mu.Lock()
	s, ok := m.sessions[sessionID]
	if !ok {
		m.mu.Unlock()
		return false
	}
	if s.timer != nil {
		s.timer.Stop()
		s.timer = nil
	}
	now := time.Now()
	if isActiveStage(s.Stage) {
		s.Stage = "cancelled"
	}
	s.Code = ""
	s.PKCEVerifier = ""
	if s.Creds != nil {
		s.Creds.Wipe()
		s.Creds = nil
	}
	s.FinishedAt = &now
	srv := s.server
	s.server = nil
	ln := s.listener
	s.listener = nil
	fwd := s.proxyForwarder
	s.proxyForwarder = nil
	hJob := s.jobHandle
	s.jobHandle = 0
	profileDir := s.ProfileDir
	savedAcctID := s.SavedAccountID
	delete(m.reservedPort, s.Port)
	m.mu.Unlock()

	if fwd != nil {
		fwd.Close()
	}
	if ln != nil {
		_ = ln.Close()
	}
	if srv != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		_ = srv.Shutdown(ctx)
		cancel()
	}
	terminateBrowserJob(hJob)

	preserve := forcePreserveSavedProfile || savedAcctID != ""
	if !preserve && profileDir != "" {
		if protected := m.protectedProfileNames(); protected[filepath.Base(profileDir)] {
			preserve = true
		}
	}
	if !preserve {
		_ = removeProfileDir(profileDir)
	}
	return true
}

func (m *SessionManager) ShutdownAll() {
	m.mu.Lock()
	var ids []string
	for id, s := range m.sessions {
		if isActiveStage(s.Stage) || s.jobHandle != 0 || s.proxyForwarder != nil {
			ids = append(ids, id)
		}
	}
	m.mu.Unlock()
	var wg sync.WaitGroup
	for _, id := range ids {
		wg.Add(1)
		go func(sid string) {
			defer wg.Done()
			m.closeSession(sid, false)
		}(id)
	}
	wg.Wait()
}

func (m *SessionManager) Destroy(sessionID string) (bool, string) {
	if !validProfileDirNameRe.MatchString(sessionID) {
		return false, "非法 session_id，拒绝销毁"
	}
	targetDir := filepath.Join(m.rootDir, sessionID)
	if filepath.Clean(targetDir) == filepath.Clean(m.rootDir) {
		return false, "拒绝删除根目录"
	}

	var hJob syscall.Handle
	var ln net.Listener
	var fwd *sessionProxyForwarder
	m.mu.Lock()
	if s, ok := m.sessions[sessionID]; ok {
		hJob = s.jobHandle
		s.jobHandle = 0
		ln = s.listener
		s.listener = nil
		fwd = s.proxyForwarder
		s.proxyForwarder = nil
		if s.timer != nil {
			s.timer.Stop()
			s.timer = nil
		}
		if isActiveStage(s.Stage) {
			s.Stage = "cancelled"
			now := time.Now()
			s.FinishedAt = &now
		}
		s.Code = ""
		if s.Creds != nil {
			s.Creds.Wipe()
			s.Creds = nil
		}
		if s.server != nil {
			srv := s.server
			s.server = nil
			go func() {
				ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
				_ = srv.Shutdown(ctx)
				cancel()
			}()
		}
		delete(m.reservedPort, s.Port)
	}
	m.mu.Unlock()

	if fwd != nil {
		fwd.Close()
	}
	if ln != nil {
		_ = ln.Close()
	}
	terminateBrowserJob(hJob)
	removed := removeProfileDir(targetDir)
	return removed, targetDir
}

func (m *SessionManager) List() ([]SessionView, int) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]SessionView, 0, len(m.sessions))
	active := 0
	for _, s := range m.sessions {
		v := m.toViewLocked(s)
		if v.Active {
			active++
		}
		out = append(out, v)
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].CreatedAt > out[j].CreatedAt
	})
	return out, active
}

// ---------- Standalone Local Mode (Open Source Unrestricted) ----------

type LocalStartSessionReq struct {
	Note               string `json:"note"`
	TierTag            string `json:"tier_tag"`
	AccountRole        string `json:"account_role"` // ""|parent|child
	AutoOpen           *bool  `json:"auto_open"`
	AutoPilot          *bool  `json:"auto_pilot"`
	KeepBrowserOpen    *bool  `json:"keep_browser_open"`
	AutoOpenValidation *bool  `json:"auto_open_validation"`
	FlowMode           string `json:"flow_mode"`
	VerifyMode         string `json:"verify_mode"` // smart|skip|fast|full
	UseProxy           *bool  `json:"use_proxy"`
	DirectProxy        string `json:"direct_proxy"` // Optional direct custom proxy IP: ip:port / ip:port:user:pass / http://... / socks5://...
	AccountEmail       string `json:"account_email"`
	AccountPassword    string `json:"account_password"`
	AccountTOTP        string `json:"account_totp"`
}

type localOAuthCompleteParams struct {
	SessionID     string
	Code          string
	Port          int
	PKCEVerifier  string
	VerifyMode    string
	ActiveProxy   string
	Note          string
	TierTag       string
	AccountRole   string
	ProxyIP       string
	ProxyCountry  string
	ProxyRegion   string
	FallbackEmail string
}

func (m *SessionManager) StartLocalSession(req LocalStartSessionReq) (*SessionView, error) {
	if m.vault == nil {
		return nil, fmt.Errorf("本地加密库未初始化")
	}
	if cid, csec := getActiveOAuthClient(); cid == "" || csec == "" {
		return nil, fmt.Errorf("请先在页面上方「⚙ OAuth 客户端配置」或环境变量 AG_OAUTH_CLIENT_ID / AG_OAUTH_CLIENT_SECRET 中填写 Google OAuth Client ID 与 Secret")
	}
	autoOpen := true
	if req.AutoOpen != nil {
		autoOpen = *req.AutoOpen
	}
	autoPilot := true
	if req.AutoPilot != nil {
		autoPilot = *req.AutoPilot
	}
	useProxy := true
	if req.UseProxy != nil {
		useProxy = *req.UseProxy
	}
	verifyMode := strings.ToLower(strings.TrimSpace(req.VerifyMode))
	if verifyMode != "smart" && verifyMode != "fast" && verifyMode != "skip" && verifyMode != "full" {
		verifyMode = "smart"
	}
	note := strings.TrimSpace(req.Note)
	if len(note) > 120 {
		note = note[:120]
	}
	tierTag := strings.TrimSpace(req.TierTag)
	if len(tierTag) > 32 {
		tierTag = tierTag[:32]
	}
	var creds *SessionCredentials
	if req.AccountEmail != "" || req.AccountPassword != "" || req.AccountTOTP != "" {
		creds = &SessionCredentials{
			Email:      req.AccountEmail,
			Password:   req.AccountPassword,
			TOTPSecret: req.AccountTOTP,
		}
	}

	prep, _, err := m.Prepare(autoOpen, note, tierTag, creds)
	if err != nil {
		return nil, err
	}

	var upstreamProxy *UpstreamProxySpec
	directRaw := strings.TrimSpace(req.DirectProxy)
	if directRaw != "" {
		spec, pErr := parseDirectProxySpec(directRaw)
		if pErr != nil {
			m.Cancel(prep.ID)
			return nil, fmt.Errorf("直连代理 IP 格式错误：%v", pErr)
		}
		// Quick non-blocking exit-IP probe (5s); even if ipinfo.io is blocked, still launch Chrome through the user's direct proxy!
		pr := probeCustomProxyLocal(spec, m.defaultProxy, 5*time.Second)
		if pr.OK && pr.ExitIP != "" {
			spec.ExitIP = pr.ExitIP
			spec.CountryCode = pr.CountryCode
			spec.Region = pr.Region
			spec.Org = pr.Org
			_, _, _ = m.vault.ReserveUniqueExitIP(UsedProxyIPRecord{
				ExitIP:       pr.ExitIP,
				ProxySlot:    spec.Slot,
				CountryCode:  pr.CountryCode,
				Region:       pr.Region,
				Org:          pr.Org,
				SessionID:    prep.ID,
				AccountEmail: req.AccountEmail,
			})
		} else {
			spec.ExitIP = spec.Host
			spec.CountryCode = "DIRECT"
			spec.Region = fmt.Sprintf("直连 %s 代理", strings.ToUpper(spec.Scheme))
		}
		upstreamProxy = spec
	} else if useProxy {
		alloc := allocateSessionProxyLocal(m.vault, prep.ID, req.AccountEmail, m.defaultProxy, true)
		if alloc.Enabled && !alloc.OK {
			m.Cancel(prep.ID)
			return nil, fmt.Errorf("%s", alloc.Error)
		}
		if alloc.Enabled && alloc.OK {
			upstreamProxy = alloc.Proxy
		}
	}

	verifier, challenge, state := generatePKCELocal()
	authURL := buildAntigravityAuthURL(prep.Port, state, challenge)

	keepBrowserOpen := true
	if req.KeepBrowserOpen != nil {
		keepBrowserOpen = *req.KeepBrowserOpen
	}
	autoOpenVal := true
	if req.AutoOpenValidation != nil {
		autoOpenVal = *req.AutoOpenValidation
	}
	initRole, okRole := normalizeAccountRole(req.AccountRole)
	if !okRole {
		initRole = ""
	}
	m.mu.Lock()
	if s, ok := m.sessions[prep.ID]; ok {
		s.PKCEVerifier = verifier
		s.VerifyMode = verifyMode
		s.KeepBrowserOpen = keepBrowserOpen
		s.AutoOpenValidation = autoOpenVal
		s.DirectProxyRaw = directRaw
		s.AccountRole = initRole
	}
	m.mu.Unlock()

	view, err := m.Launch(prep.ID, authURL, autoOpen, "", req.FlowMode, autoPilot, upstreamProxy)
	if err != nil {
		m.Cancel(prep.ID)
		return nil, err
	}
	return view, nil
}

func (m *SessionManager) completeLocalOAuthSession(p localOAuthCompleteParams) {
	exchangeProxy := p.ActiveProxy
	res := exchangeAntigravityCodeLocal(p.Code, p.Port, p.PKCEVerifier, exchangeProxy)
	if !res.OK && exchangeProxy != m.defaultProxy {
		// Fallback to default local proxy/direct if the residential tunnel dropped mid-exchange
		res = exchangeAntigravityCodeLocal(p.Code, p.Port, p.PKCEVerifier, m.defaultProxy)
		if res.OK {
			exchangeProxy = m.defaultProxy
		}
	}
	if !res.OK {
		m.concludeLocalError(p.SessionID, res.Error, "✗ "+res.Error)
		return
	}

	email := strings.TrimSpace(res.Email)
	if email == "" {
		email = strings.TrimSpace(p.FallbackEmail)
	}
	if email == "" {
		email = "antigravity.user@gmail.com"
	}

	latestRole := p.AccountRole
	m.mu.Lock()
	if cur, ok := m.sessions[p.SessionID]; ok && cur.AccountRole != "" {
		latestRole = cur.AccountRole
	}
	m.mu.Unlock()

	acct, err := m.vault.UpsertAccount(LocalOAuthAccount{
		GoogleSub:      res.GoogleSub,
		Email:          email,
		DisplayName:    res.DisplayName,
		Scopes:         res.Scopes,
		RefreshToken:   res.RefreshToken,
		AccountRole:    latestRole,
		Locked:         latestRole == "parent",
		Note:           p.Note,
		TierTag:        p.TierTag,
		BrowserSession: p.SessionID,
		ProxyIP:        p.ProxyIP,
		ProxyCountry:   p.ProxyCountry,
		ProxyRegion:    p.ProxyRegion,
	})
	if err != nil {
		msg := "本地加密库写入失败: " + err.Error()
		m.concludeLocalError(p.SessionID, msg, "✗ "+msg)
		return
	}

	var syncRole string
	m.mu.Lock()
	if cur, ok := m.sessions[p.SessionID]; ok {
		cur.SavedAccountID = acct.ID
		cur.SavedEmail = acct.Email
		if cur.AccountRole == "" && acct.AccountRole != "" {
			cur.AccountRole = acct.AccountRole
		} else if cur.AccountRole != "" && cur.AccountRole != acct.AccountRole {
			syncRole = cur.AccountRole
		}
	}
	m.mu.Unlock()
	if syncRole != "" {
		_, _, _ = m.vault.SetAccountRole(acct.ID, syncRole, false)
	}
	finalRole := acct.AccountRole
	if syncRole != "" {
		finalRole = syncRole
	}
	autoListedNote := ""
	if finalRole == "child" && m.supplier != nil {
		if triggered, _ := m.supplier.TriggerAutoListChildrenAsync([]string{acct.ID}); triggered {
			autoListedNote = " · 🚀 已自动触发上架跑付平台"
		}
	}

	if p.ProxyIP != "" {
		m.vault.BindProxyIPToAccount(p.ProxyIP, p.SessionID, acct.ID, acct.Email)
	}

	if p.VerifyMode == "skip" {
		m.mu.Lock()
		if cur, ok := m.sessions[p.SessionID]; ok {
			cur.ResultText = fmt.Sprintf("✓ %s · RT/AT 已秒入本地加密库（跳过验模型）%s", acct.Email, autoListedNote)
			cur.StepHint = cur.ResultText
		}
		m.mu.Unlock()
		m.Finish(p.SessionID, false)
		return
	}

	if p.VerifyMode == "smart" {
		m.mu.Lock()
		autoOpenVal := false
		if cur, ok := m.sessions[p.SessionID]; ok && isActiveStage(cur.Stage) {
			cur.Stage = "verifying"
			cur.StepHint = fmt.Sprintf("✓ %s 已提取 RT/AT，正在智能检测账号资格与验证锁（约 1 秒）…", acct.Email)
			autoOpenVal = cur.AutoOpenValidation && cur.AutoOpen
		}
		m.mu.Unlock()

		prov, _, fErr := agFetchFreshValidationState(res.RefreshToken, exchangeProxy)
		if fErr != nil && exchangeProxy != m.defaultProxy {
			prov, _, fErr = agFetchFreshValidationState(res.RefreshToken, m.defaultProxy)
			if fErr == nil {
				exchangeProxy = m.defaultProxy
			}
		}
		if fErr != nil {
			m.mu.Lock()
			if cur, ok := m.sessions[p.SessionID]; ok {
				cur.Error = ""
				cur.Warning = "RT 已成功提取并存入本地账号库；资格快检暂未连通，可稍后在账号库点「体检」：" + fErr.Error()
				cur.ResultText = fmt.Sprintf("✓ %s · RT 已提取入库（资格快检暂未连通）", acct.Email)
				cur.StepHint = cur.ResultText
			}
			m.mu.Unlock()
			m.Finish(p.SessionID, false)
			return
		}
		if prov.ValidationURL != "" && isAllowedGoogleValidationURL(prov.ValidationURL) {
			reason := prov.IneligibleReason
			if reason == "" {
				reason = "VALIDATION_REQUIRED: Google 要求完成一次人工身份验证后才能使用 Antigravity"
			}
			_, _ = m.vault.UpdateAccountHealth(acct.ID, AccountHealthSnapshot{
				OK:             true,
				CheckedAt:      time.Now().UTC().Format(time.RFC3339),
				LivenessStatus: "validation_required",
				LivenessLabel:  livenessStatusLabel("validation_required"),
				LivenessDetail: reason,
				ValidationURL:  prov.ValidationURL,
				Email:          acct.Email,
				Tier:           prov.Tier,
				Project:        prov.Project,
			})
			m.mu.Lock()
			if cur, ok := m.sessions[p.SessionID]; ok {
				cur.Error = ""
				cur.ValidationURL = prov.ValidationURL
				if autoOpenVal {
					cur.Warning = "RT 已提取入库！Google 返回 VALIDATION_REQUIRED（需人工验证锁），已在原隔离浏览器自动打开验证页，请手动完成验证（完成后自动激活复检）！"
				} else {
					cur.Warning = "RT 已提取入库！Google 返回 VALIDATION_REQUIRED（需人工验证锁），点击下方「🔓 去原浏览器完成验证」即可解除锁定（完成后自动激活）！"
				}
				cur.ResultText = fmt.Sprintf("✓ %s · RT 已提取入库（⚠ 需完成 Google 人工验证解锁）", acct.Email)
				cur.StepHint = cur.Warning
			}
			m.mu.Unlock()
			m.Finish(p.SessionID, false)
			if autoOpenVal {
				_, _, _ = m.OpenValidationURL(p.SessionID)
			}
			return
		}

		snap := agCheckAccountHealthLocal(res.RefreshToken, p.TierTag, exchangeProxy, false)
		if snap.NetworkErr && exchangeProxy != m.defaultProxy {
			snap = agCheckAccountHealthLocal(res.RefreshToken, p.TierTag, m.defaultProxy, false)
		}
		if snap.LivenessStatus == "" || snap.LivenessStatus == "unknown" {
			snap.LivenessStatus = "alive"
			snap.LivenessLabel = livenessStatusLabel("alive")
		}
		_, _ = m.vault.UpdateAccountHealth(acct.ID, snap)
		tierDisp := snap.Tier
		if tierDisp == "" {
			tierDisp = prov.Tier
		}
		if tierDisp == "" {
			tierDisp = "free-tier"
		}
		q5 := ""
		if snap.Quota5hPct != nil {
			q5 = fmt.Sprintf(" · 5H %.0f%%", *snap.Quota5hPct)
		}
		m.mu.Lock()
		if cur, ok := m.sessions[p.SessionID]; ok {
			cur.Error = ""
			cur.Warning = ""
			cur.ValidationURL = ""
			cur.ResultText = fmt.Sprintf("✓ %s · RT 已入库 · 资格正常（%s%s）", acct.Email, tierDisp, q5)
			cur.StepHint = cur.ResultText
		}
		m.mu.Unlock()
		m.Finish(p.SessionID, false)
		return
	}

	m.mu.Lock()
	if cur, ok := m.sessions[p.SessionID]; ok && isActiveStage(cur.Stage) {
		cur.Stage = "verifying"
		if p.VerifyMode == "full" {
			cur.StepHint = fmt.Sprintf("✓ %s 已提取 RT/AT，正在全量检测 29 个模型可用性…", acct.Email)
		} else {
			cur.StepHint = fmt.Sprintf("✓ %s 已提取 RT/AT，正在极速探活核心模型（约 3 秒）…", acct.Email)
		}
	}
	m.mu.Unlock()

	vRes := agVerifyModelsLocal(res.RefreshToken, nil, p.VerifyMode, exchangeProxy)
	if !vRes.OK && exchangeProxy != m.defaultProxy {
		vRes = agVerifyModelsLocal(res.RefreshToken, nil, p.VerifyMode, m.defaultProxy)
	}
	if !vRes.OK {
		errTxt := vRes.Error
		if errTxt == "" {
			errTxt = "模型探活请求暂未连通"
		}
		_, _ = m.vault.UpdateAccount(acct.ID, map[string]string{
			"status":     "valid",
			"last_error": "RT 已入库；模型探活失败: " + errTxt,
		})
		m.mu.Lock()
		if cur, ok := m.sessions[p.SessionID]; ok {
			cur.Error = ""
			cur.Warning = "RT 已成功提取并存入本地账号库；但后续模型探活暂未连通：" + errTxt
			cur.ResultText = fmt.Sprintf("✓ %s · RT 已提取入库（模型探活暂未连通，可在账号库复查）", acct.Email)
			cur.StepHint = cur.ResultText
		}
		m.mu.Unlock()
		m.Finish(p.SessionID, false)
		return
	}

	_ = m.vault.AddModelVerification(acct.ID, LocalModelVerification{
		ID:         randomHexID("mv_", 5),
		At:         vRes.At,
		DurationMs: vRes.DurationMs,
		Tested:     vRes.Tested,
		Usable:     vRes.Usable,
		FastMode:   vRes.FastMode,
		Results:    vRes.Results,
	})

	if vRes.Usable == 0 {
		detail := vRes.PreconditionDetail
		if detail == "" {
			detail = fmt.Sprintf("模型探活 0/%d 可用，可稍后在账号库点击「体检」复查", vRes.Tested)
		}
		valURL := strings.TrimSpace(vRes.ValidationURL)
		if valURL != "" && !isAllowedGoogleValidationURL(valURL) {
			valURL = ""
		}
		if valURL != "" {
			_, _ = m.vault.UpdateAccountHealth(acct.ID, AccountHealthSnapshot{
				OK:             true,
				CheckedAt:      time.Now().UTC().Format(time.RFC3339),
				LivenessStatus: "validation_required",
				LivenessLabel:  livenessStatusLabel("validation_required"),
				LivenessDetail: detail,
				ValidationURL:  valURL,
				Email:          acct.Email,
				Tier:           vRes.AccountTier,
				Project:        vRes.AccountProject,
			})
		} else {
			_, _ = m.vault.UpdateAccount(acct.ID, map[string]string{
				"status":     "valid",
				"last_error": detail,
			})
		}
		autoOpenVal := false
		m.mu.Lock()
		if cur, ok := m.sessions[p.SessionID]; ok {
			cur.Error = ""
			cur.ValidationURL = valURL
			autoOpenVal = valURL != "" && cur.AutoOpenValidation && cur.AutoOpen
			if valURL != "" {
				if autoOpenVal {
					cur.Warning = "RT 已成功提取入库！Google 返回 VALIDATION_REQUIRED（需人工验证锁），已在原隔离浏览器自动打开验证页，请手动完成验证（完成后自动激活）！"
				} else {
					cur.Warning = "RT 已成功提取入库！Google 返回 VALIDATION_REQUIRED（需人工验证锁），点击下方「🔓 去原浏览器完成验证」即可解除锁定。"
				}
				cur.ResultText = fmt.Sprintf("✓ %s · RT 已提取入库（⚠ 需完成 Google 人工验证解锁）", acct.Email)
			} else {
				cur.Warning = fmt.Sprintf("RT 已成功提取并存入本地账号库；当前模型探活 0/%d（%s），可在账号库点「体检」查看详情。", vRes.Tested, detail)
				cur.ResultText = fmt.Sprintf("✓ %s · RT 已提取入库（模型探活 0/%d · RT 已保存）", acct.Email, vRes.Tested)
			}
			cur.StepHint = cur.ResultText
		}
		m.mu.Unlock()
		m.Finish(p.SessionID, false)
		if autoOpenVal {
			_, _, _ = m.OpenValidationURL(p.SessionID)
		}
		return
	}

	m.mu.Lock()
	if cur, ok := m.sessions[p.SessionID]; ok {
		modeStr := "全量验活"
		if vRes.FastMode {
			modeStr = "极速探活"
		}
		cur.ResultText = fmt.Sprintf("✓ %s · %s %d/%d 可用（已入本地加密库）", acct.Email, modeStr, vRes.Usable, vRes.Tested)
		cur.StepHint = cur.ResultText
	}
	m.mu.Unlock()
	m.Finish(p.SessionID, false)
}

//go:build windows

package main

import (
	"bufio"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unsafe"
)

func TestIsGoogleLoginCompletedTitle(t *testing.T) {
	shouldReject := []string{
		"",
		"新标签页 - Google Chrome",
		"New Tab - Google Chrome",
		"登录 - Google 账号 - Google Chrome",
		"Sign in - Google Accounts - Google Chrome",
		"选择账号 - Google 账号 - Google Chrome",
		"Choose an account - Google Accounts - Google Chrome",
		"两步验证 - Google 账号 - Google Chrome",
		"2-Step Verification - Google Chrome",
		"Verify it's you - Google Account - Google Chrome",
		"验证您的身份 - Google 账号 - Google Chrome",
		"accounts.google.com - Google Chrome",
	}
	for _, s := range shouldReject {
		if isGoogleLoginCompletedTitle(s) {
			t.Errorf("expected FALSE for pre-login title %q, got true", s)
		}
	}

	shouldAccept := []string{
		"Google 账号 - Google Chrome",
		"首页 - Google 账号 - Google Chrome",
		"Google 帐户 - Microsoft Edge",
		"Google Account - Google Chrome",
		"Home - Google Account - Google Chrome",
		"myaccount.google.com - Google Chrome",
	}
	for _, s := range shouldAccept {
		if !isGoogleLoginCompletedTitle(s) {
			t.Errorf("expected TRUE for post-login title %q, got false", s)
		}
	}
}

func TestRFC6238TOTP(t *testing.T) {
	// Official RFC 6238 SHA-1 test vector ("12345678901234567890" in Base32)
	secret := "GEZD GN BV GY3T QOJQ GEZD GNBV GY3T QOJQ"
	c1, r1, err := generateTOTPAt(secret, 59)
	if err != nil {
		t.Fatalf("generateTOTPAt(59) failed: %v", err)
	}
	if c1 != "287082" || r1 != 1 {
		t.Fatalf("RFC 6238 vector t=59 mismatch: got code=%s rem=%d, want 287082 / 1", c1, r1)
	}
	c2, r2, err := generateTOTPAt(secret, 1111111109)
	if err != nil {
		t.Fatalf("generateTOTPAt(1111111109) failed: %v", err)
	}
	// 1111111109 % 30 == 29 -> 1 second remaining in current 30s window
	if c2 != "081804" || r2 != 1 {
		t.Fatalf("RFC 6238 vector t=1111111109 mismatch: got code=%s rem=%d, want 081804 / 1", c2, r2)
	}
	c3, r3, err := generateTOTPAt(secret, 1234567890)
	if err != nil {
		t.Fatalf("generateTOTPAt(1234567890) failed: %v", err)
	}
	// 1234567890 % 30 == 0 -> 30 seconds remaining; RFC 6238 8-digit 89005924 -> 6-digit 005924
	if c3 != "005924" || r3 != 30 {
		t.Fatalf("RFC 6238 vector t=1234567890 mismatch: got code=%s rem=%d, want 005924 / 30", c3, r3)
	}
}

func TestWinInputSizeAMD64(t *testing.T) {
	if got := unsafe.Sizeof(winInput{}); got != 40 {
		t.Fatalf("sizeof(winInput) on windows/amd64 MUST be 40 bytes for user32!SendInput, got %d", got)
	}
}

func TestClassifyGooglePageAndCaptchaPause(t *testing.T) {
	cases := []struct {
		name      string
		snap      pageSnapshot
		hasTOTP   bool
		wantState string
	}{
		{
			name: "Email identifier page",
			snap: pageSnapshot{
				URL:         "https://accounts.google.com/v3/signin/identifier?service=cloudconsole",
				HasDocument: true,
				Edits:       []uiaEditInfo{{Name: "电子邮件地址", Automation: "identifierId", IsEnabled: true}},
			},
			hasTOTP:   true,
			wantState: "google_email",
		},
		{
			name: "Inline CAPTCHA on identifier page MUST pause",
			snap: pageSnapshot{
				URL:          "https://accounts.google.com/v3/signin/identifier?service=cloudconsole",
				HasDocument:  true,
				Edits:        []uiaEditInfo{{Name: "输入您听到或看到的文字", Automation: "ca", IsEnabled: true}},
				AllTextLower: "登录 输入您听到或看到的文字",
			},
			hasTOTP:   true,
			wantState: "captcha",
		},
		{
			name: "reCAPTCHA URL MUST pause",
			snap: pageSnapshot{
				URL:         "https://accounts.google.com/v3/signin/challenge/recaptcha?TL=abc",
				HasDocument: true,
			},
			hasTOTP:   true,
			wantState: "captcha",
		},
		{
			name: "Password challenge page",
			snap: pageSnapshot{
				URL:         "https://accounts.google.com/v3/signin/challenge/pwd?TL=abc",
				HasDocument: true,
				Edits:       []uiaEditInfo{{Name: "输入您的密码", IsPassword: true, IsEnabled: true}},
			},
			hasTOTP:   true,
			wantState: "google_password",
		},
		{
			name: "Wrong password error MUST pause",
			snap: pageSnapshot{
				URL:          "https://accounts.google.com/v3/signin/challenge/pwd?TL=abc",
				HasDocument:  true,
				Edits:        []uiaEditInfo{{Name: "输入您的密码", IsPassword: true, IsEnabled: true}},
				AllTextLower: "wrong password. try again or click forgot password",
			},
			hasTOTP:   true,
			wantState: "captcha",
		},
		{
			name: "TOTP page WITH secret auto-fills",
			snap: pageSnapshot{
				URL:         "https://accounts.google.com/v3/signin/challenge/totp?TL=abc",
				HasDocument: true,
				Edits:       []uiaEditInfo{{Automation: "totpPin", IsEnabled: true}},
			},
			hasTOTP:   true,
			wantState: "google_totp",
		},
		{
			name: "TOTP page WITHOUT secret pauses for user",
			snap: pageSnapshot{
				URL:         "https://accounts.google.com/v3/signin/challenge/totp?TL=abc",
				HasDocument: true,
			},
			hasTOTP:   false,
			wantState: "captcha",
		},
		{
			name: "Logged-in Google Account home marks login complete",
			snap: pageSnapshot{
				URL:          "https://myaccount.google.com/?utm_source=sign_in_no_continue&pli=1",
				HasDocument:  true,
				AllTextLower: "welcome alice google account",
			},
			hasTOTP:   true,
			wantState: "google_logged_in",
		},
		{
			name: "Chrome schemeless address bar myaccount.google.com marks login complete",
			snap: pageSnapshot{
				URL:          "myaccount.google.com/?pli=1",
				HasDocument:  true,
				AllTextLower: "google 账号",
			},
			hasTOTP:   true,
			wantState: "google_logged_in",
		},
		{
			name: "Logged-out myaccount intro page must NOT mark login complete",
			snap: pageSnapshot{
				URL:          "https://myaccount.google.com/intro",
				HasDocument:  true,
				AllTextLower: "google account sign in",
			},
			hasTOTP:   true,
			wantState: "loading",
		},
		{
			name: "Sign-in URL carrying continue=myaccount must stay google_email",
			snap: pageSnapshot{
				URL:         "accounts.google.com/v3/signin/identifier?continue=https://myaccount.google.com/",
				HasDocument: true,
				Edits:       []uiaEditInfo{{Name: "电子邮件地址", Automation: "identifierId", IsEnabled: true}},
			},
			hasTOTP:   true,
			wantState: "google_email",
		},
		{
			name: "Local login-done confirmation page",
			snap: pageSnapshot{
				URL:         "http://127.0.0.1:5387/login-done?state=abc123",
				HasDocument: true,
			},
			hasTOTP:   true,
			wantState: "login_done_page",
		},
		{
			name: "Post-login speedbump interstitial on gds.google.com",
			snap: pageSnapshot{
				URL:          "https://gds.google.com/web/chip?continue=https://myaccount.google.com/",
				HasDocument:  true,
				AllTextLower: "protect your account not now",
			},
			hasTOTP:   true,
			wantState: "google_interstitial",
		},
		{
			name: "OAuth Account Chooser",
			snap: pageSnapshot{
				URL:          "https://accounts.google.com/o/oauth2/v2/auth/oauthchooseaccount?client_id=123",
				HasDocument:  true,
				AllTextLower: "选择一个账号 alice@gmail.com 使用其他账号",
			},
			hasTOTP:   true,
			wantState: "oauth_chooser",
		},
		{
			name: "OAuth Consent Continue button",
			snap: pageSnapshot{
				URL:         "https://accounts.google.com/signin/oauth/consent?client_id=123",
				HasDocument: true,
				Buttons:     []uiaButtonInfo{{Name: "取消", IsEnabled: true}, {Name: "继续", IsEnabled: true}},
			},
			hasTOTP:   true,
			wantState: "oauth_consent",
		},
	}

	for _, tc := range cases {
		got, _ := classifyGooglePage(&tc.snap, tc.hasTOTP)
		if got != tc.wantState {
			t.Errorf("[%s] classifyGooglePage() = %q, want %q", tc.name, got, tc.wantState)
		}
	}
}

func TestLiveChromeUIAPipeline(t *testing.T) {
	if os.Getenv("KP_LIVE_UIA") != "1" {
		t.Skip("set KP_LIVE_UIA=1 to run live Chrome UIA E2E test")
	}
	var gotEmail, gotPwd, gotTotp string
	var gotConsent bool
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		switch r.URL.Path {
		case "/step1":
			if r.Method == "POST" {
				_ = r.ParseForm()
				gotEmail = r.FormValue("email")
				t.Logf("HTTP POST /step1 email=%q", gotEmail)
				http.Redirect(w, r, "/step2", http.StatusSeeOther)
				return
			}
			_, _ = w.Write([]byte(`<!doctype html><html><head><title>Step 1 Email</title></head><body><form method="POST"><input id="identifierId" name="email" type="email" aria-label="电子邮件地址"><button type="submit">下一步</button></form></body></html>`))
		case "/step2":
			if r.Method == "POST" {
				_ = r.ParseForm()
				gotPwd = r.FormValue("pwd")
				t.Logf("HTTP POST /step2 pwd=%q", gotPwd)
				http.Redirect(w, r, "/step3", http.StatusSeeOther)
				return
			}
			_, _ = w.Write([]byte(`<!doctype html><html><head><title>Step 2 Password</title></head><body><form method="POST"><input id="pwd" name="pwd" type="password" aria-label="输入您的密码"><button type="submit">下一步</button></form></body></html>`))
		case "/step3":
			if r.Method == "POST" {
				_ = r.ParseForm()
				gotTotp = r.FormValue("totp")
				t.Logf("HTTP POST /step3 totp=%q", gotTotp)
				http.Redirect(w, r, "/step4", http.StatusSeeOther)
				return
			}
			_, _ = w.Write([]byte(`<!doctype html><html><head><title>Step 3 TOTP</title></head><body><form method="POST"><input id="totpPin" name="totp" type="text" aria-label="输入验证码"><button type="submit">下一步</button></form></body></html>`))
		case "/step4":
			t.Logf("HTTP GET /step4")
			_, _ = w.Write([]byte(`<!doctype html><html><head><title>Step 4 Consent</title></head><body><button onclick="fetch('/done').then(()=>document.title='ALL_DONE')">继续</button></body></html>`))
		case "/done":
			t.Logf("HTTP GET /done")
			gotConsent = true
			_, _ = w.Write([]byte("ok"))
		}
	}))
	defer ts.Close()

	prof := filepath.Join(os.TempDir(), "kp-live-uia-e2e")
	_ = os.RemoveAll(prof)
	defer removeProfileDir(prof)

	res, hJob := launchIsolatedBrowser(ts.URL+"/step1", "", prof, 0)
	if !res.Launched || hJob == 0 {
		t.Fatalf("Chrome launch failed: %+v", res)
	}
	defer terminateBrowserJob(hJob)

	uia, err := newUIASession()
	if err != nil {
		t.Fatalf("newUIASession failed: %v", err)
	}
	defer uia.Close()

	secret := "JBSWY3DPEHPK3PXP"
	wantEmail := "autotest.v26@gmail.com"
	wantPwd := "P@ssW0rd#2026!"
	var expectedTotp string

	tStart := time.Now()
	deadline := time.Now().Add(25 * time.Second)
	var step1Done, step2Done, step3Done, step4Done bool
	ticks := 0
	for time.Now().Before(deadline) && !gotConsent {
		time.Sleep(300 * time.Millisecond)
		ticks++
		hwnd, title := findJobBrowserWindow(hJob)
		if hwnd == 0 {
			continue
		}
		tA := time.Now()
		snap := uia.InspectWindow(hwnd, title)
		tInsp := time.Since(tA)
		t.Logf("[+%v] tick %d (insp=%v): title=%q hasDoc=%v url=%q", time.Since(tStart).Round(time.Millisecond), ticks, tInsp.Round(time.Millisecond), title, snap.HasDocument, snap.URL)
		if snap == nil || !snap.HasDocument {
			continue
		}
		u := snap.URL
		if strings.HasSuffix(u, "/step1") && !step1Done {
			tB := time.Now()
			ok, err := uia.FocusAndTypeEdit(hwnd, func(e uiaEditInfo) bool { return e.Automation == "identifierId" }, wantEmail, true)
			t.Logf("[+%v] step1 FocusAndTypeEdit (%v): ok=%v err=%v", time.Since(tStart).Round(time.Millisecond), time.Since(tB).Round(time.Millisecond), ok, err)
			if err == nil && ok {
				step1Done = true
			}
		} else if strings.HasSuffix(u, "/step2") && !step2Done {
			tB := time.Now()
			ok, err := uia.FocusAndTypeEdit(hwnd, func(e uiaEditInfo) bool { return e.IsPassword }, wantPwd, true)
			t.Logf("[+%v] step2 FocusAndTypeEdit (%v): ok=%v err=%v", time.Since(tStart).Round(time.Millisecond), time.Since(tB).Round(time.Millisecond), ok, err)
			if err == nil && ok {
				step2Done = true
			}
		} else if strings.HasSuffix(u, "/step3") && !step3Done {
			code, _, _ := generateTOTPNow(secret)
			expectedTotp = code
			tB := time.Now()
			ok, err := uia.FocusAndTypeEdit(hwnd, func(e uiaEditInfo) bool { return e.Automation == "totpPin" }, code, true)
			t.Logf("[+%v] step3 FocusAndTypeEdit (%v): ok=%v err=%v", time.Since(tStart).Round(time.Millisecond), time.Since(tB).Round(time.Millisecond), ok, err)
			if err == nil && ok {
				step3Done = true
			}
		} else if strings.HasSuffix(u, "/step4") && !step4Done {
			tB := time.Now()
			ok := uia.InvokeDocElement(hwnd, []int32{uiaButtonControlTypeID}, func(name, _ string) bool { return name == "继续" })
			t.Logf("[+%v] step4 Invoke (%v): ok=%v", time.Since(tStart).Round(time.Millisecond), time.Since(tB).Round(time.Millisecond), ok)
			if ok {
				step4Done = true
			}
		}
	}

	if gotEmail != wantEmail {
		t.Fatalf("email mismatch: got %q want %q", gotEmail, wantEmail)
	}
	if gotPwd != wantPwd {
		t.Fatalf("password mismatch: got %q want %q", gotPwd, wantPwd)
	}
	if gotTotp != expectedTotp || len(gotTotp) != 6 {
		t.Fatalf("totp mismatch: got %q want %q", gotTotp, expectedTotp)
	}
	if !gotConsent {
		t.Fatalf("consent button Invoke() did not fire!")
	}
	t.Logf("LIVE CHROME UIA E2E PASSED: email=%q pwd_len=%d totp=%q consent=%v", gotEmail, len(gotPwd), gotTotp, gotConsent)
}

func TestValidateUpstreamProxySpec(t *testing.T) {
	good := []*UpstreamProxySpec{
		{Provider: "webshare", Host: "p.webshare.io", Port: 80, Username: "usr-US-1", Password: "pwd", CountryCode: "US"},
		{Provider: "webshare", Host: "198.51.100.42", Port: 6123, Username: "usr", Password: "pwd", CountryCode: "US"},
	}
	for _, g := range good {
		if err := validateUpstreamProxySpec(g); err != nil {
			t.Errorf("expected valid upstream proxy %+v, got err=%v", g, err)
		}
	}
	bad := []*UpstreamProxySpec{
		{Provider: "evil", Host: "p.webshare.io", Port: 80, Username: "u", Password: "p"},
		{Provider: "webshare", Host: "evil.example", Port: 80, Username: "u", Password: "p"},
		{Provider: "webshare", Host: "127.0.0.1", Port: 8080, Username: "u", Password: "p"},
		{Provider: "webshare", Host: "169.254.169.254", Port: 80, Username: "u", Password: "p"},
		{Provider: "webshare", Host: "10.0.0.5", Port: 8080, Username: "u", Password: "p"},
		{Provider: "webshare", Host: "p.webshare.io", Port: 80, Username: "u", Password: "p", CountryCode: "DE"},
		{Provider: "webshare", Host: "p.webshare.io", Port: 80, Username: "u\r\nX: y", Password: "p"},
	}
	for _, b := range bad {
		if err := validateUpstreamProxySpec(b); err == nil {
			t.Errorf("expected rejection for invalid upstream proxy %+v, got nil", b)
		}
	}
}

func TestSessionProxyForwarderInjectsAuth(t *testing.T) {
	// Mock upstream HTTP proxy verifying Proxy-Authorization header on CONNECT tunnel
	var gotAuth string
	upLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen mock upstream: %v", err)
	}
	defer upLn.Close()
	go func() {
		c, err := upLn.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		br := bufio.NewReader(c)
		req, err := http.ReadRequest(br)
		if err != nil {
			return
		}
		gotAuth = req.Header.Get("Proxy-Authorization")
		_, _ = c.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\nPING_OK"))
	}()

	// Construct forwarder pointing directly to our local mock upstream (bypassing public-IP check in unit test)
	localLn, err := listenLoopbackExclusive(0)
	if err != nil {
		t.Fatalf("listen local fwd: %v", err)
	}
	wantAuth := "Basic " + base64.StdEncoding.EncodeToString([]byte("user-US-7:secret99"))
	fwd := &sessionProxyForwarder{
		ln:           localLn,
		localAddr:    localLn.Addr().String(),
		upstreamAddr: upLn.Addr().String(),
		authHeader:   wantAuth,
	}
	go fwd.serve()
	defer fwd.Close()

	cc, err := net.DialTimeout("tcp", fwd.localAddr, 3*time.Second)
	if err != nil {
		t.Fatalf("dial local fwd: %v", err)
	}
	defer cc.Close()
	_, _ = cc.Write([]byte("CONNECT ipinfo.io:443 HTTP/1.1\r\nHost: ipinfo.io:443\r\n\r\n"))
	br := bufio.NewReader(cc)
	line, err := br.ReadString('\n')
	if err != nil || !strings.Contains(line, " 200") {
		t.Fatalf("expected 200 Connection Established, got %q err=%v", line, err)
	}
	for {
		h, _ := br.ReadString('\n')
		if h == "\r\n" || h == "\n" || h == "" {
			break
		}
	}
	buf := make([]byte, 7)
	_, _ = br.Read(buf)
	if string(buf) != "PING_OK" {
		t.Fatalf("tunnel payload mismatch: got %q", string(buf))
	}
	if gotAuth != wantAuth {
		t.Fatalf("upstream Proxy-Authorization mismatch: got %q want %q", gotAuth, wantAuth)
	}
}

func TestLiveForwarderWebshareUS(t *testing.T) {
	wsUser := os.Getenv("WS_TEST_USER")
	wsPass := os.Getenv("WS_TEST_PASS")
	if wsUser == "" || wsPass == "" {
		t.Skip("set WS_TEST_USER & WS_TEST_PASS to run live Webshare forwarder E2E test")
	}
	spec := &UpstreamProxySpec{
		Provider: "webshare", Host: "p.webshare.io", Port: 80,
		Username: wsUser, Password: wsPass, CountryCode: "US", Slot: "US-1",
	}
	fwd, err := startSessionProxyForwarder(spec, os.Getenv("WS_TEST_CHAIN"))
	if err != nil {
		t.Fatalf("startSessionProxyForwarder: %v", err)
	}
	defer fwd.Close()
	t.Logf("localFwd=%s chain=%s", fwd.LocalProxyURL(), fwd.chainAddr)
	out, err := exec.Command("curl.exe", "-sS", "--max-time", "15", "-x", fwd.LocalProxyURL(), "https://ipinfo.io/json").CombinedOutput()
	if err != nil {
		t.Fatalf("curl via local forwarder failed: %v\n%s", err, string(out))
	}
	s := strings.Join(strings.Fields(string(out)), " ")
	t.Logf("exitGeo=%s", s)
	if !strings.Contains(s, `"country": "US"`) {
		t.Fatalf("expected US exit country, got %s", s)
	}
}

func TestValidateDesktopUIURLLocalOnly(t *testing.T) {
	if got := validateDesktopUIURL("", 5399, false); got != "http://127.0.0.1:5399/" {
		t.Fatalf("default URL = %q, want http://127.0.0.1:5399/", got)
	}
	if got := validateDesktopUIURL("https://untrusted.example/", 5399, true); got != "http://127.0.0.1:5399/" {
		t.Fatalf("external HTTPS URL must be rejected even in dev mode, got %q", got)
	}
	if got := validateDesktopUIURL("http://127.0.0.1:3000/", 5399, true); got != "http://127.0.0.1:3000/" {
		t.Fatalf("dev loopback URL should be allowed, got %q", got)
	}
}

func TestLocalVaultDPAPIAndDedup(t *testing.T) {
	tmpFile := filepath.Join(t.TempDir(), "test_vault_v3.dpapi")
	v, err := openLocalVault(tmpFile)
	if err != nil {
		t.Fatalf("openLocalVault: %v", err)
	}

	en := true
	cfgView, err := v.SaveProxyConfig("test-secret-ws-key-998877", &en, "ws_user_demo", "ws_pass_secret_42", "backbone", 19380480)
	if err != nil {
		t.Fatalf("SaveProxyConfig: %v", err)
	}
	if !cfgView.Configured || !cfgView.Enabled || cfgView.USPoolCount != 19380480 {
		t.Fatalf("unexpected cfgView: %+v", cfgView)
	}

	acct, err := v.UpsertAccount(LocalOAuthAccount{
		Email:        "LocalTest@gmail.com",
		RefreshToken: "1//0eSecretLocalRefreshTokenXYZ",
		Note:         "unit-test",
		TierTag:      "ultra5x",
		ProxyIP:      "24.242.42.238",
		ProxyCountry: "US",
		ProxyRegion:  "Texas / Dallas",
	})
	if err != nil {
		t.Fatalf("UpsertAccount: %v", err)
	}
	if acct.Email != "localtest@gmail.com" || acct.ProxyIP != "24.242.42.238" {
		t.Fatalf("unexpected account view: %+v", acct)
	}

	// Verify ZERO plaintext secrets on disk (Windows DPAPI ciphertext only!)
	diskBytes, err := os.ReadFile(tmpFile)
	if err != nil {
		t.Fatalf("ReadFile vault: %v", err)
	}
	diskStr := string(diskBytes)
	for _, secret := range []string{"test-secret-ws-key-998877", "ws_pass_secret_42", "1//0eSecretLocalRefreshTokenXYZ", "localtest@gmail.com"} {
		if strings.Contains(diskStr, secret) {
			t.Fatalf("SECURITY FAILURE: plaintext secret %q found in DPAPI vault file!", secret)
		}
	}

	// Verify atomic monotonic slot & strict exit-IP deduplication
	if s1, s2 := v.NextProxySlot(), v.NextProxySlot(); s1 != 1 || s2 != 2 {
		t.Fatalf("expected slots 1,2 got %d,%d", s1, s2)
	}
	ok1, dup1, _ := v.ReserveUniqueExitIP(UsedProxyIPRecord{ExitIP: "24.242.42.238", ProxySlot: "US-1", SessionID: "sess1"})
	if !ok1 || dup1 {
		t.Fatalf("first reserve should succeed, got ok=%v dup=%v", ok1, dup1)
	}
	ok2, dup2, _ := v.ReserveUniqueExitIP(UsedProxyIPRecord{ExitIP: "24.242.42.238", ProxySlot: "US-2", SessionID: "sess2"})
	if ok2 || !dup2 {
		t.Fatalf("duplicate exit IP MUST be rejected, got ok=%v dup=%v", ok2, dup2)
	}
	v.BindProxyIPToAccount("24.242.42.238", "sess1", acct.ID, acct.Email)

	// Re-open vault from encrypted disk file & verify full persistence
	v2, err := openLocalVault(tmpFile)
	if err != nil {
		t.Fatalf("reopenLocalVault: %v", err)
	}
	sec := v2.GetProxyConfigSecret()
	if sec.APIKey != "test-secret-ws-key-998877" || sec.ProxyPassword != "ws_pass_secret_42" || sec.NextSlot != 3 {
		t.Fatalf("reopened proxy secret mismatch: %+v", sec)
	}
	used := v2.ListUsedProxyIPs(10)
	if len(used) != 1 || used[0].Status != "used" || used[0].AccountEmail != "localtest@gmail.com" {
		t.Fatalf("reopened used IPs mismatch: %+v", used)
	}
	fullAcct, ok := v2.GetAccount(acct.ID)
	if !ok || fullAcct.RefreshToken != "1//0eSecretLocalRefreshTokenXYZ" {
		t.Fatalf("reopened account RT mismatch")
	}

	// Soft-delete wipes RT; purge removes record
	delOK, _, err := v2.SoftDeleteAccount(acct.ID)
	if err != nil || !delOK {
		t.Fatalf("SoftDeleteAccount failed: %v", err)
	}
	afterDel, _ := v2.GetAccount(acct.ID)
	if afterDel.RefreshToken != "" || !afterDel.Deleted {
		t.Fatalf("SoftDeleteAccount must wipe RT and mark deleted")
	}
	purged, err := v2.PurgeAccount(acct.ID)
	if err != nil || !purged || len(v2.ListAccounts(true)) != 0 {
		t.Fatalf("PurgeAccount failed")
	}
}

func TestAllocateUniqueUSProxyLocal(t *testing.T) {
	tmpFile := filepath.Join(t.TempDir(), "alloc_vault_v3.dpapi")
	v, err := openLocalVault(tmpFile)
	if err != nil {
		t.Fatalf("openLocalVault: %v", err)
	}
	en := true
	_, err = v.SaveProxyConfig("k", &en, "demo_u", "demo_p", "backbone", 1000)
	if err != nil {
		t.Fatalf("SaveProxyConfig: %v", err)
	}
	// Pre-seed an already-used IP
	v.ReserveUniqueExitIP(UsedProxyIPRecord{ExitIP: "24.242.42.238", ProxySlot: "US-0", SessionID: "prev"})

	call := 0
	mockProbe := func(spec *UpstreamProxySpec, _ string) webshareProbeResult {
		call++
		switch call {
		case 1:
			return webshareProbeResult{OK: false, Error: "上游节点不可用: HTTP/1.1 502 Bad Gateway"}
		case 2:
			return webshareProbeResult{OK: true, ExitIP: "185.10.20.30", CountryCode: "DE"}
		case 3:
			return webshareProbeResult{OK: true, ExitIP: "24.242.42.238", CountryCode: "US", Region: "Texas"}
		default:
			return webshareProbeResult{OK: true, ExitIP: "75.228.175.119", CountryCode: "US", Region: "California / LA", Org: "AT&T", LatencyMs: 420}
		}
	}

	res := allocateUniqueUSProxyLocal(v, "sess_new", "u@gmail.com", "", true, mockProbe)
	if !res.OK || !res.Enabled || res.Proxy == nil {
		t.Fatalf("expected successful US dedup allocation, got %+v", res)
	}
	if res.Attempts != 4 || res.Proxy.ExitIP != "75.228.175.119" || res.Proxy.Slot != "US-4" {
		t.Fatalf("unexpected allocation result: attempts=%d ip=%s slot=%s", res.Attempts, res.Proxy.ExitIP, res.Proxy.Slot)
	}
}

func TestParseDirectProxySpec(t *testing.T) {
	cases := []struct {
		raw      string
		wantSch  string
		wantHost string
		wantPort int
		wantUser string
		wantPass string
	}{
		{"198.51.100.10:8080", "http", "198.51.100.10", 8080, "", ""},
		{"198.51.100.11:8080:myuser:myp:ass", "http", "198.51.100.11", 8080, "myuser", "myp:ass"},
		{"u1:p1@198.51.100.12:8888", "http", "198.51.100.12", 8888, "u1", "p1"},
		{"http://u2:p2@proxy.example.com:3128", "http", "proxy.example.com", 3128, "u2", "p2"},
		{"socks5://suser:spass@203.0.113.5:1080", "socks5", "203.0.113.5", 1080, "suser", "spass"},
		{"socks5h://127.0.0.1:7890", "socks5", "127.0.0.1", 7890, "", ""},
	}
	for _, tc := range cases {
		spec, err := parseDirectProxySpec(tc.raw)
		if err != nil {
			t.Fatalf("parseDirectProxySpec(%q) unexpected err: %v", tc.raw, err)
		}
		if spec.Provider != "custom" || spec.Scheme != tc.wantSch || spec.Host != tc.wantHost || spec.Port != tc.wantPort || spec.Username != tc.wantUser || spec.Password != tc.wantPass {
			t.Fatalf("parseDirectProxySpec(%q) = %+v, want %+v", tc.raw, spec, tc)
		}
	}

	bad := []string{
		"",
		"not-a-proxy",
		"169.254.169.254:80",
		"0.0.0.0:8080",
		"ftp://198.51.100.1:21",
		"http://198.51.100.1:99999",
		"http://u\r\nx:p@198.51.100.1:8080",
	}
	for _, b := range bad {
		if _, err := parseDirectProxySpec(b); err == nil {
			t.Errorf("expected rejection for bad direct proxy %q, got nil", b)
		}
	}
}

func TestSOCKS5AuthForwarder(t *testing.T) {
	// Mock local RFC 1928 + RFC 1929 SOCKS5 server verifying user/pass auth & DOMAINNAME CONNECT
	var gotUser, gotPass, gotDomain string
	var gotPort int
	s5Ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen mock socks5: %v", err)
	}
	defer s5Ln.Close()
	go func() {
		c, err := s5Ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		var hdr [2]byte
		if _, err := io.ReadFull(c, hdr[:]); err != nil || hdr[0] != 0x05 {
			return
		}
		methods := make([]byte, hdr[1])
		if _, err := io.ReadFull(c, methods); err != nil {
			return
		}
		// Select username/password auth (0x02)
		_, _ = c.Write([]byte{0x05, 0x02})
		var ah [2]byte
		if _, err := io.ReadFull(c, ah[:]); err != nil {
			return
		}
		ub := make([]byte, ah[1])
		_, _ = io.ReadFull(c, ub)
		gotUser = string(ub)
		var pl [1]byte
		_, _ = io.ReadFull(c, pl[:])
		pb := make([]byte, pl[0])
		_, _ = io.ReadFull(c, pb)
		gotPass = string(pb)
		_, _ = c.Write([]byte{0x01, 0x00}) // Auth OK

		var reqHdr [4]byte
		if _, err := io.ReadFull(c, reqHdr[:]); err != nil || reqHdr[1] != 0x01 || reqHdr[3] != 0x03 {
			return
		}
		var dl [1]byte
		_, _ = io.ReadFull(c, dl[:])
		db := make([]byte, dl[0])
		_, _ = io.ReadFull(c, db)
		gotDomain = string(db)
		var pb2 [2]byte
		_, _ = io.ReadFull(c, pb2[:])
		gotPort = int(pb2[0])<<8 | int(pb2[1])
		// Reply succeeded (BND 127.0.0.1:0)
		_, _ = c.Write([]byte{0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0})
		_, _ = c.Write([]byte("SOCKS5_TUNNEL_OK"))
	}()

	host, pStr, _ := net.SplitHostPort(s5Ln.Addr().String())
	spec, err := parseDirectProxySpec("socks5://s5user:s5pass@" + host + ":" + pStr)
	if err != nil {
		t.Fatalf("parseDirectProxySpec loopback socks5: %v", err)
	}
	fwd, err := startSessionProxyForwarder(spec, "")
	if err != nil {
		t.Fatalf("startSessionProxyForwarder socks5: %v", err)
	}
	defer fwd.Close()

	cc, err := net.DialTimeout("tcp", fwd.localAddr, 3*time.Second)
	if err != nil {
		t.Fatalf("dial local fwd: %v", err)
	}
	defer cc.Close()
	_, _ = cc.Write([]byte("CONNECT accounts.google.com:443 HTTP/1.1\r\nHost: accounts.google.com:443\r\n\r\n"))
	br := bufio.NewReader(cc)
	line, err := br.ReadString('\n')
	if err != nil || !strings.Contains(line, " 200") {
		t.Fatalf("expected 200 Connection Established, got %q err=%v", line, err)
	}
	for {
		h, _ := br.ReadString('\n')
		if h == "\r\n" || h == "\n" || h == "" {
			break
		}
	}
	buf := make([]byte, 16)
	_, _ = io.ReadFull(br, buf)
	if string(buf) != "SOCKS5_TUNNEL_OK" {
		t.Fatalf("SOCKS5 tunnel payload mismatch: got %q", string(buf))
	}
	if gotUser != "s5user" || gotPass != "s5pass" || gotDomain != "accounts.google.com" || gotPort != 443 {
		t.Fatalf("SOCKS5 handshake mismatch: user=%q pass=%q domain=%q port=%d", gotUser, gotPass, gotDomain, gotPort)
	}
}

func TestUnlimitedConcurrencyAndCustomPool(t *testing.T) {
	tmpFile := filepath.Join(t.TempDir(), "unlimited_vault.dpapi")
	v, err := openLocalVault(tmpFile)
	if err != nil {
		t.Fatalf("openLocalVault: %v", err)
	}

	// Default maxConcurrent = 0 (unlimited): prepare 8 simultaneous sessions cleanly with zero 429!
	mgr := newSessionManager(30*time.Second, "", true, v, DefaultMaxConcurrentSessions)
	defer mgr.ShutdownAll()
	if mgr.MaxConcurrent() != 0 {
		t.Fatalf("expected default unlimited concurrency 0, got %d", mgr.MaxConcurrent())
	}
	seenPorts := map[int]bool{}
	for i := 0; i < 8; i++ {
		sv, active, err := mgr.Prepare(false, "batch", "ultra5x", nil)
		if err != nil {
			t.Fatalf("unlimited Prepare #%d failed: %v", i+1, err)
		}
		if active != i+1 {
			t.Fatalf("expected active=%d, got %d", i+1, active)
		}
		if seenPorts[sv.Port] {
			t.Fatalf("duplicate port allocated: %d", sv.Port)
		}
		seenPorts[sv.Port] = true
	}

	// Verify DPAPI-encrypted custom proxy pool persistence & masked view (no password exposure)
	en := true
	view, saved, bad, err := v.SaveCustomProxyPool([]string{
		"198.51.100.10:8080",
		"socks5://secretUser:secretPass99@203.0.113.9:1080",
		"invalid-line-here",
	}, "custom", &en)
	if err != nil || saved != 2 || len(bad) != 1 || view.CustomProxyCount != 2 || view.ProxySource != "custom" {
		t.Fatalf("SaveCustomProxyPool mismatch: saved=%d bad=%v view=%+v err=%v", saved, bad, view, err)
	}
	for _, pv := range view.CustomProxyPreview {
		if strings.Contains(pv, "secretPass99") {
			t.Fatalf("SECURITY FAILURE: custom proxy password leaked into preview: %q", pv)
		}
	}
	diskBytes, _ := os.ReadFile(tmpFile)
	if strings.Contains(string(diskBytes), "secretPass99") {
		t.Fatalf("SECURITY FAILURE: custom proxy password found in plaintext on disk!")
	}
}

func TestKeepBrowserOpenAndSessionLifecycle(t *testing.T) {
	v, err := openLocalVault(filepath.Join(t.TempDir(), "keep_open.dpapi"))
	if err != nil {
		t.Fatalf("openLocalVault: %v", err)
	}
	mgr := newSessionManager(30*time.Second, "", true, v, 0)
	defer mgr.ShutdownAll()

	// 1) Default session MUST keep browser profile & credentials on model check error (0/2), Finish, and timeout!
	sv1, _, err := mgr.Prepare(false, "keep-err", "ultra5x", &SessionCredentials{Email: "keep@gmail.com", Password: "pw1"})
	if err != nil {
		t.Fatal(err)
	}
	if !sv1.KeepBrowserOpen || !sv1.CanReopen {
		t.Fatalf("expected KeepBrowserOpen=true and CanReopen=true by default, got %+v", sv1)
	}
	mgr.mu.Lock()
	pdir1 := mgr.sessions[sv1.ID].ProfileDir
	mgr.mu.Unlock()
	marker1 := filepath.Join(pdir1, "cookies_marker.txt")
	_ = os.WriteFile(marker1, []byte("logged_in"), 0o600)

	// Simulate 0/2 model check failure -> concludeLocalError MUST preserve profile & creds!
	mgr.concludeLocalError(sv1.ID, "模型探活 0/2 可用", "✗ 0/2")
	if _, err := os.Stat(marker1); err != nil {
		t.Fatalf("KeepBrowserOpen=true MUST preserve profile dir on error! err=%v", err)
	}
	mgr.mu.Lock()
	s1 := mgr.sessions[sv1.ID]
	if s1.Stage != "error" || s1.Creds == nil || s1.Creds.Email != "keep@gmail.com" {
		mgr.mu.Unlock()
		t.Fatalf("expected error stage with preserved creds, got stage=%s creds=%+v", s1.Stage, s1.Creds)
	}
	mgr.mu.Unlock()

	// Explicit Cancel (user clicks 关闭浏览器) MUST clean profile & wipe creds!
	mgr.Cancel(sv1.ID)
	if _, err := os.Stat(pdir1); !os.IsNotExist(err) {
		t.Fatalf("explicit Cancel MUST remove profile dir")
	}

	// 2) Timeout with KeepBrowserOpen=true MUST also preserve profile!
	sv2, _, err := mgr.Prepare(false, "keep-to", "", nil)
	if err != nil {
		t.Fatal(err)
	}
	mgr.mu.Lock()
	pdir2 := mgr.sessions[sv2.ID].ProfileDir
	mgr.mu.Unlock()
	marker2 := filepath.Join(pdir2, "cookies_marker.txt")
	_ = os.WriteFile(marker2, []byte("logged_in"), 0o600)

	mgr.reclaimTimeout(sv2.ID)
	if _, err := os.Stat(marker2); err != nil {
		t.Fatalf("KeepBrowserOpen=true MUST preserve profile dir on timeout! err=%v", err)
	}

	// 3) Opt-out KeepBrowserOpen=false MUST clean up profile on error!
	sv3, _, err := mgr.Prepare(false, "auto-close", "", nil)
	if err != nil {
		t.Fatal(err)
	}
	mgr.mu.Lock()
	mgr.sessions[sv3.ID].KeepBrowserOpen = false
	pdir3 := mgr.sessions[sv3.ID].ProfileDir
	mgr.mu.Unlock()
	mgr.concludeLocalError(sv3.ID, "err", "err")
	if _, err := os.Stat(pdir3); !os.IsNotExist(err) {
		t.Fatalf("KeepBrowserOpen=false MUST remove profile dir on error")
	}
}

func TestLoginDoneToOAuthFlowNoCloudShell(t *testing.T) {
	// 1) Entry login URL MUST NOT contain cloudshell or console.cloud.google.com
	if strings.Contains(strings.ToLower(GoogleLoginURL), "cloudshell") || strings.Contains(strings.ToLower(GoogleLoginURL), "console.cloud.google.com") {
		t.Fatalf("GoogleLoginURL must NOT target Cloud Shell, got %q", GoogleLoginURL)
	}

	tmpDir := t.TempDir()
	v, err := openLocalVault(filepath.Join(tmpDir, "vault.dpapi"))
	if err != nil {
		t.Fatal(err)
	}
	mgr := newSessionManager(30*time.Second, "", true, v, 0)
	defer mgr.ShutdownAll()

	sv, _, err := mgr.Prepare(false, "direct-rt", "pro", &SessionCredentials{Email: "user@gmail.com"})
	if err != nil {
		t.Fatal(err)
	}
	_, challenge, state := generatePKCELocal()
	authURL := buildAntigravityAuthURL(sv.Port, state, challenge)
	if _, err := mgr.Launch(sv.ID, authURL, false, "", "guided", false, nil); err != nil {
		t.Fatal(err)
	}

	// Simulate post-login state (login_done)
	mgr.mu.Lock()
	mgr.sessions[sv.ID].Stage = "login_done"
	mgr.sessions[sv.ID].LoginDetected = true
	mgr.mu.Unlock()

	// 2) Legacy "cloudshell" step MUST be rejected
	if _, err := mgr.AdvanceStep(sv.ID, "cloudshell", false); err == nil {
		t.Fatalf("expected AdvanceStep(cloudshell) to fail after Cloud Shell removal")
	}

	// 3) /login-done MUST reject bad state and render "登录完成" + /go-oauth link for valid state
	noRedirectClient := &http.Client{
		Timeout: 5 * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	badResp, err := noRedirectClient.Get("http://127.0.0.1:" + itoaPort(sv.Port) + "/login-done?state=wrong")
	if err != nil {
		t.Fatal(err)
	}
	_ = badResp.Body.Close()
	if badResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for invalid state on /login-done, got %d", badResp.StatusCode)
	}

	okResp, err := noRedirectClient.Get("http://127.0.0.1:" + itoaPort(sv.Port) + "/login-done?state=" + state)
	if err != nil {
		t.Fatal(err)
	}
	bodyBytes, _ := io.ReadAll(okResp.Body)
	_ = okResp.Body.Close()
	bodyStr := string(bodyBytes)
	if okResp.StatusCode != http.StatusOK || !strings.Contains(bodyStr, "登录完成") || !strings.Contains(bodyStr, "/go-oauth?state="+state) {
		t.Fatalf("unexpected /login-done response: status=%d body=%s", okResp.StatusCode, bodyStr)
	}

	// 4) Clicking "下一步：跳转 RT 提取界面 →" (/go-oauth) MUST 302 redirect directly to authURL & enter waiting stage
	goResp, err := noRedirectClient.Get("http://127.0.0.1:" + itoaPort(sv.Port) + "/go-oauth?state=" + state)
	if err != nil {
		t.Fatal(err)
	}
	_ = goResp.Body.Close()
	if goResp.StatusCode != http.StatusFound || goResp.Header.Get("Location") != authURL {
		t.Fatalf("expected 302 to %s, got status=%d loc=%s", authURL, goResp.StatusCode, goResp.Header.Get("Location"))
	}

	mgr.mu.Lock()
	gotStage := mgr.sessions[sv.ID].Stage
	mgr.mu.Unlock()
	if gotStage != "waiting" {
		t.Fatalf("expected session stage to transition to waiting after /go-oauth, got %q", gotStage)
	}
}

func TestParentRoleLockAndSecondConfirmProtection(t *testing.T) {
	tmpDir := t.TempDir()
	v, err := openLocalVault(filepath.Join(tmpDir, "vault_role.dpapi"))
	if err != nil {
		t.Fatal(err)
	}
	mgr := newSessionManager(30*time.Second, "", true, v, 0)
	defer mgr.ShutdownAll()

	// 1) Session /set-role endpoint right after login_done (CSRF protected + sets parent role)
	sv, _, err := mgr.Prepare(false, "mom-sess", "ultra5x", &SessionCredentials{Email: "mom@gmail.com"})
	if err != nil {
		t.Fatal(err)
	}
	_, challenge, state := generatePKCELocal()
	authURL := buildAntigravityAuthURL(sv.Port, state, challenge)
	if _, err := mgr.Launch(sv.ID, authURL, false, "", "guided", false, nil); err != nil {
		t.Fatal(err)
	}
	noRedirect := &http.Client{
		Timeout: 5 * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	badRoleResp, err := noRedirect.Get("http://127.0.0.1:" + itoaPort(sv.Port) + "/set-role?state=bad&role=parent")
	if err != nil {
		t.Fatal(err)
	}
	_ = badRoleResp.Body.Close()
	if badRoleResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for invalid state on /set-role, got %d", badRoleResp.StatusCode)
	}
	setRoleResp, err := noRedirect.Get("http://127.0.0.1:" + itoaPort(sv.Port) + "/set-role?state=" + state + "&role=parent")
	if err != nil {
		t.Fatal(err)
	}
	_ = setRoleResp.Body.Close()
	if setRoleResp.StatusCode != http.StatusFound {
		t.Fatalf("expected 302 redirect on /set-role, got %d", setRoleResp.StatusCode)
	}
	doneResp, err := noRedirect.Get("http://127.0.0.1:" + itoaPort(sv.Port) + "/login-done?state=" + state)
	if err != nil {
		t.Fatal(err)
	}
	doneBody, _ := io.ReadAll(doneResp.Body)
	_ = doneResp.Body.Close()
	if !strings.Contains(string(doneBody), "母账号") || !strings.Contains(string(doneBody), "自动锁定防误删") {
		t.Fatalf("expected /login-done to display locked parent badge after /set-role, got: %s", string(doneBody))
	}

	// 2) Upsert parent account MUST auto-lock; re-upserting without role MUST preserve parent lock
	parentAcct, err := v.UpsertAccount(LocalOAuthAccount{
		Email:        "mom@gmail.com",
		RefreshToken: "1//0g_parent_token_001",
		AccountRole:  "parent",
	})
	if err != nil {
		t.Fatal(err)
	}
	if parentAcct.AccountRole != "parent" || !parentAcct.Locked {
		t.Fatalf("parent account MUST be auto-locked, got role=%q locked=%v", parentAcct.AccountRole, parentAcct.Locked)
	}
	reUpsert, err := v.UpsertAccount(LocalOAuthAccount{
		Email:        "mom@gmail.com",
		RefreshToken: "1//0g_parent_token_002",
		AccountRole:  "child",
	})
	if err != nil {
		t.Fatal(err)
	}
	if reUpsert.AccountRole != "parent" || !reUpsert.Locked {
		t.Fatalf("re-upserting existing parent MUST NOT silently demote or unlock, got role=%q locked=%v", reUpsert.AccountRole, reUpsert.Locked)
	}

	childAcct, err := v.UpsertAccount(LocalOAuthAccount{
		Email:        "kid@gmail.com",
		RefreshToken: "1//0g_child_token_001",
		AccountRole:  "child",
	})
	if err != nil {
		t.Fatal(err)
	}
	if childAcct.AccountRole != "child" || childAcct.Locked {
		t.Fatalf("child account MUST NOT be locked, got role=%q locked=%v", childAcct.AccountRole, childAcct.Locked)
	}

	// 3) CleanupRevokedAccounts MUST protect locked parent even if revoked, while cleaning revoked child
	_, _ = v.UpdateAccount(parentAcct.ID, map[string]string{"status": "revoked"})
	_, _ = v.UpdateAccount(childAcct.ID, map[string]string{"status": "revoked"})
	removed, skippedLocked, _, err := v.CleanupRevokedAccounts()
	if err != nil {
		t.Fatal(err)
	}
	if removed != 1 || skippedLocked != 1 {
		t.Fatalf("expected CleanupRevokedAccounts removed=1 skippedLocked=1, got removed=%d skippedLocked=%d", removed, skippedLocked)
	}
	if pCheck, ok := v.GetAccount(parentAcct.ID); !ok || pCheck.Deleted {
		t.Fatalf("locked parent MUST NOT be deleted by CleanupRevokedAccounts!")
	}

	// 4) Unconfirmed demote & unconfirmed delete MUST be blocked
	if _, needConfirm, err := v.SetAccountRole(parentAcct.ID, "child", false); err == nil || !needConfirm {
		t.Fatalf("expected demoting locked parent without confirmUnlock to fail with needConfirm=true")
	}
	if del, blocked, _, _, _, _ := v.SoftDeleteAccountProtected(parentAcct.ID, false, ""); del || !blocked {
		t.Fatalf("expected unconfirmed parent delete to be blocked")
	}
	if del, blocked, _, _, _, _ := v.SoftDeleteAccountProtected(parentAcct.ID, true, "wrong@gmail.com"); del || !blocked {
		t.Fatalf("expected mismatched confirmEmail parent delete to be blocked")
	}

	// 5) Confirmed demote -> unlock -> re-lock -> confirmed delete -> confirmed purge
	demoted, needConfirm, err := v.SetAccountRole(parentAcct.ID, "child", true)
	if err != nil || needConfirm || demoted.AccountRole != "child" || demoted.Locked {
		t.Fatalf("expected confirmed demote to succeed and unlock, got %+v err=%v", demoted, err)
	}
	relocked, _, err := v.SetAccountRole(parentAcct.ID, "parent", false)
	if err != nil || relocked.AccountRole != "parent" || !relocked.Locked {
		t.Fatalf("expected setting back to parent to auto-lock, got %+v err=%v", relocked, err)
	}

	delOK, blocked, _, _, _, err := v.SoftDeleteAccountProtected(parentAcct.ID, true, "MOM@GMAIL.COM")
	if err != nil || blocked || !delOK {
		t.Fatalf("expected confirmed parent delete with matching email to succeed, got ok=%v blocked=%v err=%v", delOK, blocked, err)
	}
	if purged, pBlocked, _, _ := v.PurgeAccountProtected(parentAcct.ID, false, ""); purged || !pBlocked {
		t.Fatalf("expected unconfirmed purge of archived parent to be blocked")
	}
	purged, pBlocked, _, err := v.PurgeAccountProtected(parentAcct.ID, true, "mom@gmail.com")
	if err != nil || pBlocked || !purged {
		t.Fatalf("expected confirmed purge of archived parent to succeed, got purged=%v blocked=%v err=%v", purged, pBlocked, err)
	}
}

func TestGoogleValidationURLAllowlistAndValidationHealthStatus(t *testing.T) {
	if !isAllowedGoogleValidationURL("https://accounts.google.com/v3/signin/continue?plt=abc&continue=https://developers.google.com/gemini-code-assist/auth/auth_success_gemini") {
		t.Fatalf("expected official Google validation URL to be allowed")
	}
	if !isAllowedGoogleValidationURL("https://developers.google.com/gemini-code-assist/auth/auth_success_gemini") {
		t.Fatalf("expected developers.google.com HTTPS URL to be allowed")
	}
	for _, bad := range []string{
		"",
		"http://accounts.google.com/v3/signin/continue",
		"https://evil.example.com/accounts.google.com",
		"javascript:alert(1)",
		"https://accounts.google.com/foo bar",
	} {
		if isAllowedGoogleValidationURL(bad) {
			t.Fatalf("expected unsafe URL %q to be rejected", bad)
		}
	}

	v, err := openLocalVault(filepath.Join(t.TempDir(), "vault_valreq.dpapi"))
	if err != nil {
		t.Fatal(err)
	}
	acct, err := v.UpsertAccount(LocalOAuthAccount{
		Email:        "needval@gmail.com",
		RefreshToken: "1//0g_valid_rt_need_validation",
	})
	if err != nil {
		t.Fatal(err)
	}
	updated, err := v.UpdateAccountHealth(acct.ID, AccountHealthSnapshot{
		OK:             true,
		LivenessStatus: "validation_required",
		LivenessLabel:  "需人工验证锁",
		LivenessDetail: "VALIDATION_REQUIRED",
		ValidationURL:  "https://accounts.google.com/v3/signin/continue?plt=test",
	})
	if err != nil {
		t.Fatal(err)
	}
	if updated.Status != "valid" {
		t.Fatalf("validation_required account with valid RT MUST keep status=valid (not error), got %q", updated.Status)
	}
	removed, _, _, err := v.CleanupRevokedAccounts()
	if err != nil || removed != 0 {
		t.Fatalf("CleanupRevokedAccounts MUST NOT remove validation_required valid RT, got removed=%d err=%v", removed, err)
	}

	// Verify auth_success_gemini unlock detection (MUST reject continue= query param while still on accounts.google.com!)
	if isValidationUnlockURL("https://accounts.google.com/v3/signin/continue?plt=abc&continue=https://developers.google.com/gemini-code-assist/auth/auth_success_gemini") {
		t.Fatalf("MUST NOT treat accounts.google.com continue= query param as unlocked!")
	}
	if !isValidationUnlockURL("https://developers.google.com/gemini-code-assist/auth/auth_success_gemini") {
		t.Fatalf("expected developers.google.com auth_success_gemini to be detected as unlocked")
	}
	if !isValidationUnlockURL("developers.google.com/gemini-code-assist/auth/auth_success_gemini?authuser=0") {
		t.Fatalf("expected schemeless Chrome address bar auth_success_gemini to be detected as unlocked")
	}
	if st, _ := classifyGooglePage(&pageSnapshot{URL: "developers.google.com/gemini-code-assist/auth/auth_success_gemini", HasDocument: true}, true); st != "validation_unlocked" {
		t.Fatalf("expected classifyGooglePage to return validation_unlocked, got %q", st)
	}
}

func TestSemverUpdaterAllowlistAndEncryptedMergeBackup(t *testing.T) {
	// 1) Semver comparison
	if compareSemver("1.3.0", "1.2.9") != 1 || compareSemver("1.10.0", "1.3.0") != 1 || compareSemver("v1.3.0", "1.3.0") != 0 || compareSemver("1.2.0", "1.3.0") != -1 {
		t.Fatalf("compareSemver failed basic ordering checks")
	}

	// 2) OSS download URL allowlist
	if !isAllowedOSSUpdateDownloadURL("https://raw.githubusercontent.com/jiuxukeji/google-rt-manager/main/releases/google.exe") {
		t.Fatalf("expected official raw.githubusercontent.com repo URL to be allowed")
	}
	for _, bad := range []string{
		"http://github.com/jiuxukeji/google-rt-manager/releases/latest.exe",
		"https://github.com/evil/google-rt-manager/releases/latest.exe",
		"https://evil.example.com/jiuxukeji/google-rt-manager/latest.exe",
		"",
	} {
		if isAllowedOSSUpdateDownloadURL(bad) {
			t.Fatalf("expected unsafe update URL %q to be rejected", bad)
		}
	}

	// 3) Encrypted portable bundle export -> wrong passphrase fails -> merge import into target vault preserves parent lock & updates in-place!
	v1, err := openLocalVault(filepath.Join(t.TempDir(), "src_vault.dpapi"))
	if err != nil {
		t.Fatal(err)
	}
	_, _ = v1.UpsertAccount(LocalOAuthAccount{
		Email:        "mom@gmail.com",
		RefreshToken: "1//0g_mom_v1_token",
		AccountRole:  "parent",
		Note:         "原始母号备注",
		TierTag:      "ultra5x",
	})
	_, _ = v1.UpsertAccount(LocalOAuthAccount{
		Email:        "kid1@gmail.com",
		RefreshToken: "1//0g_kid1_token",
		AccountRole:  "child",
		Note:         "子号1",
	})
	_, _, _ = v1.UpsertFamilyParent(FamilyParentAccount{
		Email:       "mom@gmail.com",
		TierLabel:   "ultra5x",
		Note:        "主力母号",
		ParentRT:    "1//0g_mom_v1_token",
		MaxChildren: 5,
	})

	encBytes, counts, err := v1.ExportPortableBundle("StrongPass#2026")
	if err != nil {
		t.Fatal(err)
	}
	if counts["accounts"] != 2 || counts["family_parents"] != 1 {
		t.Fatalf("unexpected export counts: %+v", counts)
	}
	if strings.Contains(string(encBytes), "1//0g_mom_v1_token") {
		t.Fatalf("SECURITY FAILURE: encrypted backup leaked plaintext RT!")
	}

	v2, err := openLocalVault(filepath.Join(t.TempDir(), "dst_vault.dpapi"))
	if err != nil {
		t.Fatal(err)
	}
	// Pre-populate v2 with an existing account that MUST NOT be deleted by merge import!
	_, _ = v2.UpsertAccount(LocalOAuthAccount{
		Email:        "existing@gmail.com",
		RefreshToken: "1//0g_existing_stay",
		AccountRole:  "child",
	})

	// Wrong passphrase MUST fail
	if _, err := v2.MergeImportPayload(string(encBytes), "WrongPass"); err == nil {
		t.Fatalf("expected wrong passphrase to fail decryption")
	}

	// Correct passphrase MUST merge cleanly
	rep, err := v2.MergeImportPayload(string(encBytes), "StrongPass#2026")
	if err != nil {
		t.Fatalf("MergeImportPayload encrypted failed: %v", err)
	}
	if rep.AccountsAdded != 2 || rep.FamilyAdded != 1 || rep.BackupPath == "" {
		t.Fatalf("unexpected merge report: %+v", rep)
	}
	if len(v2.ListAccounts(false)) != 3 {
		t.Fatalf("expected 3 total accounts after non-destructive merge, got %d", len(v2.ListAccounts(false)))
	}

	// 4) Batch text in-place update on locked parent MUST update RT & note WITHOUT unlocking or demoting parent!
	batchTxt := "mom@gmail.com----1//0g_mom_v2_refreshed----child----ultra20x----升级备注\nnewkid@gmail.com----1//0g_newkid_01----child----pro----新子号"
	rep2, err := v2.MergeImportPayload(batchTxt, "")
	if err != nil {
		t.Fatalf("MergeImportPayload batch text failed: %v", err)
	}
	if rep2.AccountsUpdated != 1 || rep2.AccountsAdded != 1 {
		t.Fatalf("expected updated=1 added=1, got %+v", rep2)
	}
	var foundMom *LocalAccountView
	for _, a := range v2.ListAccounts(false) {
		if a.Email == "mom@gmail.com" {
			cp := a
			foundMom = &cp
		}
	}
	if foundMom == nil || foundMom.AccountRole != "parent" || !foundMom.Locked || foundMom.TierTag != "ultra20x" || foundMom.Note != "升级备注" {
		t.Fatalf("locked parent MUST stay locked parent while updating RT/tier/note in-place, got %+v", foundMom)
	}
}

func TestPersistentAccountBrowserProfilesAndProxyFormatExport(t *testing.T) {
	// 1) Persistent per-account browser profile MUST survive sweepStaleProfiles and ShutdownAll!
	tmpDir := t.TempDir()
	v, err := openLocalVault(filepath.Join(tmpDir, "vault_prof.dpapi"))
	if err != nil {
		t.Fatal(err)
	}
	acct, err := v.UpsertAccount(LocalOAuthAccount{
		Email:          "sticky@gmail.com",
		RefreshToken:   "1//0g_sticky_test",
		AccountRole:    "parent",
		BrowserSession: "abcdef0123456789abcdef01",
		ProxyIP:        "47.163.42.76",
		ProxyCountry:   "US",
		ProxyRegion:    "California / Los Angeles",
	})
	if err != nil {
		t.Fatal(err)
	}

	mgr := newSessionManager(30*time.Second, "", true, v, 0)
	mgr.rootDir = filepath.Join(tmpDir, "profiles")
	_ = os.MkdirAll(mgr.rootDir, 0o700)

	// Create 3 dirs: saved account's session dir, saved account's acct_ dir, and an orphaned temp session dir
	savedSessDir := filepath.Join(mgr.rootDir, "abcdef0123456789abcdef01")
	savedAcctDir := filepath.Join(mgr.rootDir, "acct_"+acct.ID)
	orphanDir := filepath.Join(mgr.rootDir, "111122223333444455556666")
	for _, d := range []string{savedSessDir, savedAcctDir, orphanDir} {
		_ = os.MkdirAll(filepath.Join(d, "Default", "Network"), 0o700)
		_ = os.WriteFile(filepath.Join(d, "Default", "Network", "Cookies"), []byte("cookie_data"), 0o600)
		oldTime := time.Now().Add(-2 * time.Hour)
		_ = os.Chtimes(d, oldTime, oldTime)
	}

	if !hasChromeProfileCookies(savedSessDir) {
		t.Fatalf("expected hasChromeProfileCookies=true for dir with Cookies file")
	}
	if u := resolveAccountBrowserTargetURL("sticky@gmail.com", "account", true); u != GoogleAccountHomeURL {
		t.Fatalf("expected %s for logged-in profile, got %s", GoogleAccountHomeURL, u)
	}
	if u := resolveAccountBrowserTargetURL("sticky@gmail.com", "account", false); !strings.Contains(u, "ServiceLogin") || !strings.Contains(u, "sticky%40gmail.com") {
		t.Fatalf("expected pre-filled ServiceLogin URL for fresh profile, got %s", u)
	}

	mgr.sweepStaleProfiles()
	if _, err := os.Stat(savedSessDir); err != nil {
		t.Fatalf("sweepStaleProfiles MUST preserve saved account BrowserSession dir! err=%v", err)
	}
	if _, err := os.Stat(savedAcctDir); err != nil {
		t.Fatalf("sweepStaleProfiles MUST preserve saved account acct_<id> dir! err=%v", err)
	}
	if _, err := os.Stat(orphanDir); !os.IsNotExist(err) {
		t.Fatalf("sweepStaleProfiles MUST clean truly orphaned old session dir")
	}

	// Register a session bound to savedAcct and call ShutdownAll -> profile MUST remain intact!
	mgr.mu.Lock()
	mgr.sessions["abcdef0123456789abcdef01"] = &Session{
		ID:             "abcdef0123456789abcdef01",
		Stage:          "done",
		SavedAccountID: acct.ID,
		ProfileDir:     savedSessDir,
	}
	mgr.mu.Unlock()
	mgr.ShutdownAll()
	if _, err := os.Stat(savedSessDir); err != nil {
		t.Fatalf("ShutdownAll MUST preserve saved account profile dir! err=%v", err)
	}

	// 2) Shareable proxy IP format generation & ledger reconstruction (Webshare + Custom SOCKS5)
	wsSpec := &UpstreamProxySpec{
		Provider:    "webshare",
		Scheme:      "http",
		Host:        "p.webshare.io",
		Port:        80,
		Username:    "demoUser-US-7",
		Password:    "p@ss#123",
		ExitIP:      "76.34.238.75",
		CountryCode: "US",
		Region:      "Ohio / Lorain",
		Org:         "AS7922 Comcast",
		Slot:        "US-7",
	}
	expWS := buildExportedProxyItem(wsSpec, 145)
	if expWS.FormatColon != "p.webshare.io:80:demoUser-US-7:p@ss#123" {
		t.Fatalf("unexpected FormatColon: %q", expWS.FormatColon)
	}
	if expWS.FormatHTTP != "http://demoUser-US-7:p%40ss%23123@p.webshare.io:80" {
		t.Fatalf("unexpected FormatHTTP: %q", expWS.FormatHTTP)
	}
	if expWS.FormatSOCKS5 != "socks5://demoUser-US-7:p%40ss%23123@p.webshare.io:80" {
		t.Fatalf("unexpected FormatSOCKS5: %q", expWS.FormatSOCKS5)
	}

	customSpec := &UpstreamProxySpec{
		Provider:    "custom",
		Scheme:      "socks5",
		Host:        "198.51.100.20",
		Port:        1080,
		Username:    "u1",
		Password:    "pw1",
		ExitIP:      "198.51.100.20",
		CountryCode: "US",
		Slot:        "198.51.100.20:1080",
	}
	expCust := buildExportedProxyItem(customSpec, 88)
	if expCust.FormatSOCKS5 != "socks5://u1:pw1@198.51.100.20:1080" || expCust.FormatHTTP != "" {
		t.Fatalf("custom socks5 format mismatch: %+v", expCust)
	}

	// 3) Reconstruct sticky Webshare proxy format from account/ledger record
	en := true
	_, err = v.SaveProxyConfig("dummy_key_12345678", &en, "wsbaseuser", "wssecretpw", "backbone", 1000)
	if err != nil {
		t.Fatal(err)
	}
	okRes, _, _ := v.ReserveUniqueExitIP(UsedProxyIPRecord{
		ExitIP:       "47.163.42.76",
		ProxySlot:    "US-3",
		CountryCode:  "US",
		Region:       "California / Los Angeles",
		AccountID:    acct.ID,
		AccountEmail: acct.Email,
	})
	if !okRes {
		t.Fatalf("expected ReserveUniqueExitIP to succeed")
	}
	resolved, err := resolveExportedProxyFromRecord(v, "", "", acct.ID, "")
	if err != nil {
		t.Fatalf("resolveExportedProxyFromRecord by accountID failed: %v", err)
	}
	if resolved.FormatColon != "p.webshare.io:80:wsbaseuser-US-3:wssecretpw" || resolved.ExitIP != "47.163.42.76" {
		t.Fatalf("unexpected resolved proxy: %+v", resolved)
	}
}

func TestVaultNeverSilentlyOverwritesCorruptFileAndAutoRecovers(t *testing.T) {
	// 1) Corrupt/unreadable existing vault WITH NO backup MUST fail loudly & archive raw bytes (never return empty vault!)
	dir1 := t.TempDir()
	vp1 := filepath.Join(dir1, "local_vault_v3.dpapi")
	_ = os.WriteFile(vp1, []byte("not-valid-dpapi-ciphertext-bytes"), 0o600)
	if _, err := openLocalVault(vp1); err == nil {
		t.Fatalf("SECURITY/DATA-SAFETY FAILURE: openLocalVault MUST refuse to return an empty vault for unreadable existing file")
	}
	unreadableCopies, _ := filepath.Glob(filepath.Join(dir1, "backups", "local_vault_unreadable_*.dpapi"))
	if len(unreadableCopies) == 0 {
		t.Fatalf("expected unreadable vault bytes to be archived in backups/")
	}

	// 2) Corrupt primary vault WITH a valid backup MUST auto-recover all accounts seamlessly!
	dir2 := t.TempDir()
	vp2 := filepath.Join(dir2, "local_vault_v3.dpapi")
	v2, err := openLocalVault(vp2)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := v2.UpsertAccount(LocalOAuthAccount{
		Email:        "precious@gmail.com",
		RefreshToken: "1//0g_precious_rt",
		AccountRole:  "parent",
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := v2.CreateAutoBackup("pre_test"); err != nil {
		t.Fatal(err)
	}
	// Simulate primary file corruption
	_ = os.WriteFile(vp2, []byte("corrupted-primary-blob"), 0o600)
	vRecovered, err := openLocalVault(vp2)
	if err != nil {
		t.Fatalf("expected auto-recovery from backups/, got err=%v", err)
	}
	accts := vRecovered.ListAccounts(false)
	if len(accts) != 1 || accts[0].Email != "precious@gmail.com" || !accts[0].Locked {
		t.Fatalf("expected recovered locked parent account, got %+v", accts)
	}
}

func TestParentAssignHideChildrenAndSafeDetach(t *testing.T) {
	v, err := openLocalVault(filepath.Join(t.TempDir(), "vault_tree.dpapi"))
	if err != nil {
		t.Fatal(err)
	}
	parent, _ := v.UpsertAccount(LocalOAuthAccount{
		Email:        "mom@gmail.com",
		RefreshToken: "1//0g_mom_tree",
		AccountRole:  "parent",
	})
	otherParent, _ := v.UpsertAccount(LocalOAuthAccount{
		Email:        "mom2@gmail.com",
		RefreshToken: "1//0g_mom2_tree",
		AccountRole:  "parent",
	})
	unnoted1, _ := v.UpsertAccount(LocalOAuthAccount{
		Email:        "free1@gmail.com",
		RefreshToken: "1//0g_free1_tree",
	})
	noted1, _ := v.UpsertAccount(LocalOAuthAccount{
		Email:        "noted1@gmail.com",
		RefreshToken: "1//0g_noted1_tree",
		Note:         "已有备注",
	})

	// 1) onlyUnnoted=true MUST assign unnoted1, skip noted1, and refuse otherParent (locked parent!)
	assigned, skipped, err := v.AssignChildrenToParent(parent.ID, []string{unnoted1.ID, noted1.ID, otherParent.ID, parent.ID}, true)
	if err != nil {
		t.Fatalf("AssignChildrenToParent failed: %v", err)
	}
	if len(assigned) != 1 || assigned[0].Email != "free1@gmail.com" || assigned[0].AccountRole != "child" || assigned[0].ParentAccountID != parent.ID {
		t.Fatalf("unexpected assigned result: %+v", assigned)
	}
	if len(skipped) != 3 {
		t.Fatalf("expected 3 skipped items (noted, locked parent, self), got %d: %v", len(skipped), skipped)
	}

	// Verify ListAccounts populates ChildCount=1 on mom and ParentEmail on free1
	list := v.ListAccounts(false)
	var gotMom, gotKid LocalAccountView
	for _, a := range list {
		if a.ID == parent.ID {
			gotMom = a
		}
		if a.ID == unnoted1.ID {
			gotKid = a
		}
	}
	if gotMom.ChildCount != 1 || gotKid.ParentAccountID != parent.ID || gotKid.ParentEmail != "mom@gmail.com" {
		t.Fatalf("unexpected parent-child view link: mom=%+v kid=%+v", gotMom, gotKid)
	}

	// 2) Cross-machine encrypted backup -> merge into fresh vault MUST preserve parent->child link by email!
	encBytes, _, err := v.ExportPortableBundle("TreePass#2026")
	if err != nil {
		t.Fatal(err)
	}
	vTarget, err := openLocalVault(filepath.Join(t.TempDir(), "vault_tree_target.dpapi"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := vTarget.MergeImportPayload(string(encBytes), "TreePass#2026"); err != nil {
		t.Fatalf("MergeImportPayload failed: %v", err)
	}
	var tMom, tKid LocalAccountView
	for _, a := range vTarget.ListAccounts(false) {
		if a.Email == "mom@gmail.com" {
			tMom = a
		}
		if a.Email == "free1@gmail.com" {
			tKid = a
		}
	}
	if tMom.ChildCount != 1 || tKid.ParentAccountID != tMom.ID || tKid.ParentEmail != "mom@gmail.com" {
		t.Fatalf("cross-machine merge lost parent-child hierarchy: mom=%+v kid=%+v", tMom, tKid)
	}

	// 3) DetachChildFromParent restores child to unassigned visible list
	if _, err := v.DetachChildFromParent(unnoted1.ID, false); err != nil {
		t.Fatal(err)
	}
	for _, a := range v.ListAccounts(false) {
		if a.ID == unnoted1.ID && a.ParentAccountID != "" {
			t.Fatalf("expected detached child to have empty ParentAccountID")
		}
	}

	// 4) Re-assign and demote parent (after confirmUnlock) -> children MUST auto-detach so none become invisible orphans!
	if _, _, err := v.AssignChildrenToParent(parent.ID, []string{unnoted1.ID, noted1.ID}, false); err != nil {
		t.Fatal(err)
	}
	if _, _, err := v.SetAccountRole(parent.ID, "child", true); err != nil {
		t.Fatal(err)
	}
	for _, a := range v.ListAccounts(false) {
		if (a.ID == unnoted1.ID || a.ID == noted1.ID) && a.ParentAccountID != "" {
			t.Fatalf("demoting parent MUST auto-detach child %s!", a.Email)
		}
	}
}

func TestSupplierAutoListAPIAndSafetyGuards(t *testing.T) {
	var gotAuth, gotMethod string
	var gotTokens []string
	return403 := false

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/accounts/overview":
			_, _ = w.Write([]byte(`{"accounts":{"total":2,"normal":2,"schedulable":2,"abnormal":0,"disabled":0,"invalid":0},"capacity":{"inflight":0,"limit":40},"rpm":1.5,"tpm":200}`))
		case "/accounts":
			_, _ = w.Write([]byte(`{"facets":{"tiers":{"Ultra":2}},"items":[{"id":"ag-remote-999","email":"synced_kid@gmail.com","status":"active","tier_id":"g1-ultra-tier","project_id":"aicode-consumers","upstream_method":"oa2","schedulable":true,"disabled":false}]}`))
		case "/import/refresh-tokens":
			if return403 {
				w.WriteHeader(http.StatusForbidden)
				_, _ = w.Write([]byte(`{"error":"管理员已关闭自助添加账号"}`))
				return
			}
			var req struct {
				RefreshTokens  []string `json:"refresh_tokens"`
				OnConflict     string   `json:"on_conflict"`
				UpstreamMethod string   `json:"upstream_method"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			gotTokens = req.RefreshTokens
			gotMethod = req.UpstreamMethod
			items := make([]map[string]any, 0, len(req.RefreshTokens))
			for idx := range req.RefreshTokens {
				items = append(items, map[string]any{
					"ref":        fmt.Sprintf("line %d", idx+1),
					"result":     "created",
					"account_id": fmt.Sprintf("ag-new-%d", idx+1),
					"email":      "child_auto@gmail.com",
					"status":     "active",
					"tier_id":    "g1-ultra-tier",
					"project_id": "aicode-consumers",
					"warnings":   []string{},
				})
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"total": len(items), "created": len(items), "updated": 0, "skipped": 0, "failed": 0, "items": items,
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer ts.Close()

	v, err := openLocalVault(filepath.Join(t.TempDir(), "vault_sup.dpapi"))
	if err != nil {
		t.Fatal(err)
	}
	en, auto := true, true
	cfgView, err := v.SaveSupplierConfig(ts.URL, "yfp_test_secret_token_12345", &en, &auto, "oa2", "update", true)
	if err != nil {
		t.Fatalf("SaveSupplierConfig failed: %v", err)
	}
	if !cfgView.Configured || !cfgView.Enabled || !cfgView.AutoListOnChild || strings.Contains(cfgView.APIKeyPreview, "secret_token") {
		t.Fatalf("unexpected safe supplier config view: %+v", cfgView)
	}

	parent, _ := v.UpsertAccount(LocalOAuthAccount{Email: "mom_guard@gmail.com", RefreshToken: "1//0g_parent_never_list", AccountRole: "parent"})
	child, _ := v.UpsertAccount(LocalOAuthAccount{Email: "child_auto@gmail.com", RefreshToken: "1//0g_child_auto_list", AccountRole: "child"})
	syncedKid, _ := v.UpsertAccount(LocalOAuthAccount{Email: "synced_kid@gmail.com", RefreshToken: "1//0g_synced_kid", AccountRole: "child"})

	sc := newSupplierClient(v, "")

	// 1) Overview & sync existing remote accounts by email
	ov := sc.CheckOverviewAndSync()
	if !ov.OK || ov.Schedulable != 2 || ov.SyncedLocalCount != 1 {
		t.Fatalf("unexpected overview sync: %+v", ov)
	}
	gotSynced, _ := v.GetAccount(syncedKid.ID)
	if gotSynced.SupplierListing == nil || gotSynced.SupplierListing.Status != "listed" || gotSynced.SupplierListing.RemoteAccountID != "ag-remote-999" {
		t.Fatalf("expected synced_kid marked listed, got %+v", gotSynced.SupplierListing)
	}

	// 2) Safety guard: parent account MUST NEVER be listed even if passed directly!
	resParent := sc.ImportAccounts([]string{parent.ID}, true)
	if resParent.Listed != 0 || resParent.Skipped != 1 {
		t.Fatalf("SECURITY FAILURE: locked parent MUST be skipped by ImportAccounts, got %+v", resParent)
	}

	// 3) Auto-list async trigger on child account -> sends Bearer token + oa2 + marks listed!
	trig, cnt := sc.TriggerAutoListChildrenAsync([]string{child.ID})
	if !trig || cnt != 1 {
		t.Fatalf("expected TriggerAutoListChildrenAsync triggered=true count=1, got %v %d", trig, cnt)
	}
	deadline := time.Now().Add(4 * time.Second)
	for time.Now().Before(deadline) {
		cur, _ := v.GetAccount(child.ID)
		if cur.SupplierListing != nil && cur.SupplierListing.Status == "listed" {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	curChild, _ := v.GetAccount(child.ID)
	if curChild.SupplierListing == nil || curChild.SupplierListing.Status != "listed" || curChild.SupplierListing.RemoteAccountID != "ag-new-1" {
		t.Fatalf("expected child auto-listed cleanly, got %+v", curChild.SupplierListing)
	}
	if gotAuth != "Bearer yfp_test_secret_token_12345" || gotMethod != "oa2" || len(gotTokens) != 1 || gotTokens[0] != "1//0g_child_auto_list" {
		t.Fatalf("unexpected upstream request: auth=%q method=%q tokens=%v", gotAuth, gotMethod, gotTokens)
	}

	// 4) HTTP 403 admin-closed gate MUST surface clear Chinese error & status=failed
	return403 = true
	res403 := sc.ImportAccounts([]string{child.ID}, true)
	if res403.Failed != 1 || res403.HTTPStatus != 403 || !strings.Contains(res403.Error, "403") {
		t.Fatalf("expected clear 403 failure report, got %+v", res403)
	}
	curChild403, _ := v.GetAccount(child.ID)
	if curChild403.SupplierListing == nil || curChild403.SupplierListing.Status != "failed" || !strings.Contains(curChild403.SupplierListing.LastError, "403") {
		t.Fatalf("expected child marked failed on 403, got %+v", curChild403.SupplierListing)
	}
}

func itoaPort(p int) string {
	return strings.TrimSpace(string(rune('0'+p/1000)) + string(rune('0'+(p/100)%10)) + string(rune('0'+(p/10)%10)) + string(rune('0'+p%10)))
}

//go:build windows

package main

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func floatPtr(v float64) *float64 { return &v }

func TestPlatformPoolParseRTBatch(t *testing.T) {
	raw := `
# comment line
1//0eTokenBareAAAAAAAAAAAAAAAAAAAAAAAAAAAA
alice@gmail.com----1//0eTokenAliceBBBBBBBBBBBBBBBBBBBBBB
bob@gmail.com | ultra5x | 1//0eTokenBobCCCCCCCCCCCCCCCCCCCCCCCC
alice@gmail.com----1//0eTokenAliceBBBBBBBBBBBBBBBBBBBBBB
`
	parsed := parseRTBatchText(raw, "default-note")
	if len(parsed) != 3 {
		t.Fatalf("expected 3 unique parsed RTs, got %d: %+v", len(parsed), parsed)
	}
	if parsed[0].RefreshToken != "1//0eTokenBareAAAAAAAAAAAAAAAAAAAAAAAAAAAA" || parsed[0].Note != "default-note" {
		t.Fatalf("entry 0 mismatch: %+v", parsed[0])
	}
	if parsed[1].Email != "alice@gmail.com" || parsed[1].RefreshToken != "1//0eTokenAliceBBBBBBBBBBBBBBBBBBBBBB" {
		t.Fatalf("entry 1 mismatch: %+v", parsed[1])
	}
	if parsed[2].Email != "bob@gmail.com" || parsed[2].Note != "ultra5x" {
		t.Fatalf("entry 2 mismatch: %+v", parsed[2])
	}

	jsonRaw := `[{"email":"j1@gmail.com","refresh_token":"1//0eJsonTokenOne11111111111111111"},{"email":"j2@gmail.com","rt":"1//0eJsonTokenTwo22222222222222222"}]`
	jp := parseRTBatchText(jsonRaw, "")
	if len(jp) != 2 || jp[0].Email != "j1@gmail.com" || jp[1].Email != "j2@gmail.com" {
		t.Fatalf("JSON batch parse failed: %+v", jp)
	}
}

func TestPlatformSecurityGuards(t *testing.T) {
	for _, badDir := range []string{"", `C:\`, `C:\Windows\System32`, `relative\dir`, `C:\Program Files\Test`} {
		if _, err := validateSafeAuthDir(badDir); err == nil {
			t.Errorf("expected validateSafeAuthDir(%q) to fail, got nil", badDir)
		}
	}
	for _, badHook := range []string{"ftp://example.com/hook", "http://169.254.169.254/latest/meta-data/", "javascript:alert(1)"} {
		if err := validateWebhookURL(badHook); err == nil {
			t.Errorf("expected validateWebhookURL(%q) to fail, got nil", badHook)
		}
	}
	if err := validateWebhookURL("https://panel.example.com/hook"); err != nil {
		t.Errorf("valid HTTPS webhook rejected: %v", err)
	}
}

func TestPlatformPoolAutoSwapAuthDirWebhookAndGateway(t *testing.T) {
	tmpDir := t.TempDir()
	vaultFile := filepath.Join(tmpDir, "pool_test.dpapi")
	authDir := filepath.Join(tmpDir, "cliproxy-auths")
	if err := os.MkdirAll(authDir, 0o700); err != nil {
		t.Fatal(err)
	}
	// Plant an unrelated file to verify SyncAuthDir NEVER deletes non-kp_slot_ files
	unrelatedFile := filepath.Join(authDir, "keep_me.txt")
	if err := os.WriteFile(unrelatedFile, []byte("do-not-delete"), 0o600); err != nil {
		t.Fatal(err)
	}

	// Local webhook receiver verifying HMAC-SHA256 signature & replacement RT delivery
	const webhookSecret = "whsec_test_9911"
	var whMu sync.Mutex
	var whEvents []map[string]any
	whSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		sig := r.Header.Get("X-KeyPulse-Signature")
		mac := hmac.New(sha256.New, []byte(webhookSecret))
		mac.Write(body)
		wantSig := "sha256=" + hex.EncodeToString(mac.Sum(nil))
		if sig != wantSig {
			t.Errorf("webhook signature mismatch: got %q want %q", sig, wantSig)
		}
		var obj map[string]any
		_ = json.Unmarshal(body, &obj)
		whMu.Lock()
		whEvents = append(whEvents, obj)
		whMu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer whSrv.Close()

	v, err := openLocalVault(vaultFile)
	if err != nil {
		t.Fatalf("openLocalVault: %v", err)
	}
	slots := 2
	en := true
	incRT := true
	whURL := whSrv.URL
	whSec := webhookSecret
	_, err = v.SavePlatformConfig(PlatformConfigPatch{
		Enabled:           &en,
		TargetActiveSlots: &slots,
		AuthDirEnabled:    &en,
		AuthDirPath:       &authDir,
		WebhookURL:        &whURL,
		WebhookSecret:     &whSec,
		WebhookIncludeRT:  &incRT,
	})
	if err != nil {
		t.Fatalf("SavePlatformConfig: %v", err)
	}

	pm := newPlatformManager(v, "")
	// Mock RT inspection: all 4 RTs start healthy with 100% quota; later acct1 reports 5h=0% (cooldown)
	acct1Depleted := false
	pm.inspectHook = func(rt, hintEmail string, minQuotaPct float64) rtInspectResult {
		if strings.Contains(rt, "RT1_") && acct1Depleted {
			return rtInspectResult{
				OK:            false,
				Email:         "acct1@gmail.com",
				Tier:          "g1-ultra-tier",
				Project:       "aicode-consumers",
				State:         "cooldown",
				Quota5hPct:    floatPtr(0),
				QuotaWeekPct:  floatPtr(80),
				CooldownUntil: time.Now().UTC().Add(5 * time.Hour).Format(time.RFC3339),
				Error:         "5h 额度已耗尽（剩余 0.0%），冷却至 5h 后自动回池",
			}
		}
		return rtInspectResult{
			OK:           true,
			Email:        hintEmail,
			Tier:         "g1-ultra-tier",
			Project:      "aicode-consumers",
			State:        "standby",
			Quota5hPct:   floatPtr(100),
			QuotaWeekPct: floatPtr(100),
			AccessToken:  "at_for_" + hintEmail,
			ExpiresIn:    3600,
		}
	}
	pm.refreshHook = func(rt string) agRtToAtResult {
		return agRtToAtResult{OK: true, AccessToken: "at_" + rt, ExpiresIn: 3600}
	}

	// 1) Batch onboard 4 RTs -> top 2 auto-activate into slots #1 & #2, remaining 2 wait in standby!
	batch := strings.Join([]string{
		"acct1@gmail.com----1//0eRT1_AAAAAAAAAAAAAAAAAAAAAAA",
		"acct2@gmail.com----1//0eRT2_BBBBBBBBBBBBBBBBBBBBBBB",
		"acct3@gmail.com----1//0eRT3_CCCCCCCCCCCCCCCCCCCCCCC",
		"acct4@gmail.com----1//0eRT4_DDDDDDDDDDDDDDDDDDDDDDD",
	}, "\n")
	onb := pm.OnboardRTs(batch, "ultra5x")
	if !onb.OK || onb.Total != 4 || onb.Healthy != 4 || onb.Activated != 2 || onb.StandbyLeft != 2 {
		t.Fatalf("unexpected onboard summary: %+v", onb)
	}

	// Verify DPAPI vault file contains ZERO plaintext RTs and ZERO plaintext GatewayAPIKey!
	diskRaw, err := os.ReadFile(vaultFile)
	if err != nil {
		t.Fatal(err)
	}
	diskStr := string(diskRaw)
	cfg := v.GetPlatformConfig()
	for _, secret := range []string{"1//0eRT1_AAA", "1//0eRT3_CCC", cfg.GatewayAPIKey, webhookSecret} {
		if strings.Contains(diskStr, secret) {
			t.Fatalf("SECURITY FAILURE: plaintext secret %q leaked into DPAPI vault!", secret)
		}
	}

	// Verify CLIProxyAPI Auth-Dir has exact 2 active kp_slot_*.json + untouched keep_me.txt
	if _, err := os.Stat(filepath.Join(authDir, "kp_slot_01_acct1@gmail.com.json")); err != nil {
		t.Fatalf("expected slot 1 auth file: %v", err)
	}
	if _, err := os.Stat(filepath.Join(authDir, "kp_slot_02_acct2@gmail.com.json")); err != nil {
		t.Fatalf("expected slot 2 auth file: %v", err)
	}

	// 2) Live OpenAI Gateway Auto-Failover Test:
	//    acct1 hits 429 (5h exhausted -> cooldown & swap in acct3)
	//    acct2 hits 403 (disabled -> retired & swap in acct4)
	//    acct3 answers HTTP 200 -> caller gets HTTP 200 seamlessly!
	pm.chatHook = func(acct PlatformPoolAccount, at, model, userMsg string, history []map[string]any) chatCallOutcome {
		switch acct.Email {
		case "acct1@gmail.com":
			acct1Depleted = true
			return chatCallOutcome{HTTPStatus: 429, ErrorMsg: "RESOURCE_EXHAUSTED: 5h quota depleted"}
		case "acct2@gmail.com":
			return chatCallOutcome{HTTPStatus: 403, ErrorMsg: "PERMISSION_DENIED: account disabled"}
		default:
			return chatCallOutcome{HTTPStatus: 200, Text: "OK from " + acct.Email, PromptTokens: 10, CompletionTokens: 5, TotalTokens: 15}
		}
	}

	reqBody := `{"model":"gemini-3-flash","messages":[{"role":"user","content":"ping"}]}`
	req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", strings.NewReader(reqBody))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	pm.HandleOpenAIChatCompletions(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected seamless HTTP 200 after auto-failover, got %d: %s", rec.Code, rec.Body.String())
	}
	var oaiResp struct {
		Choices []struct {
			Message struct {
				Content string `json:"content"`
			} `json:"message"`
		} `json:"choices"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &oaiResp); err != nil || len(oaiResp.Choices) == 0 {
		t.Fatalf("invalid OpenAI response: %s", rec.Body.String())
	}
	gotTxt := oaiResp.Choices[0].Message.Content
	if !strings.HasPrefix(gotTxt, "OK from acct3@gmail.com") && !strings.HasPrefix(gotTxt, "OK from acct4@gmail.com") {
		t.Fatalf("expected response from swapped replacement account, got %q", gotTxt)
	}
	if rec.Header().Get("X-KeyPulse-AutoSwapped") == "" {
		t.Fatalf("expected X-KeyPulse-AutoSwapped header to be set")
	}

	// Verify acct1 -> cooldown, acct2 -> disabled, and Auth-Dir hot-replaced old json with new json!
	pool := v.ListPlatformPool(false)
	stateByEmail := map[string]string{}
	for _, a := range pool {
		stateByEmail[a.Email] = a.State
	}
	if stateByEmail["acct1@gmail.com"] != "cooldown" {
		t.Fatalf("acct1 should be cooldown, got %q", stateByEmail["acct1@gmail.com"])
	}
	if stateByEmail["acct2@gmail.com"] != "disabled" {
		t.Fatalf("acct2 should be disabled, got %q", stateByEmail["acct2@gmail.com"])
	}
	if stateByEmail["acct3@gmail.com"] != "active" || stateByEmail["acct4@gmail.com"] != "active" {
		t.Fatalf("acct3 & acct4 should both be active now, got %+v", stateByEmail)
	}
	if _, err := os.Stat(filepath.Join(authDir, "kp_slot_01_acct1@gmail.com.json")); !os.IsNotExist(err) {
		t.Fatalf("old slot 1 auth file should have been deleted on swap")
	}
	if _, err := os.Stat(unrelatedFile); err != nil {
		t.Fatalf("unrelated keep_me.txt must NEVER be deleted!")
	}

	// 3) Verify 5h Cooldown Automatic Recovery!
	acct1Depleted = false
	for _, a := range pool {
		if a.Email == "acct1@gmail.com" {
			_, _, _ = v.UpdatePlatformPoolAccount(a.ID, func(p *PlatformPoolAccount) {
				p.CooldownUntil = time.Now().UTC().Add(-1 * time.Minute).Format(time.RFC3339)
			})
		}
	}
	pat := pm.PatrolNow()
	if pat.Recovered != 1 {
		t.Fatalf("expected 1 recovered 5h-cooldown account, got %+v", pat)
	}
	// Verify acct1 is back in standby ready to replace the next dead account!
	a1After, _ := v.FindPlatformPoolByMatch("", "acct1@gmail.com", "")
	if a1After.State != "standby" {
		t.Fatalf("expected acct1 recovered back to standby, got %q", a1After.State)
	}

	// 4) Verify External Platform Report-Dead API atomically retires acct3 & hands back recovered acct1!
	rdPayload := `{"email":"acct3@gmail.com","reason":"revoked","detail":"401 banned","include_at":true}`
	rdReq := httptest.NewRequest(http.MethodPost, "/api/platform/report-dead", bytes.NewBufferString(rdPayload))
	rdReq.Header.Set("Content-Type", "application/json")
	rdRec := httptest.NewRecorder()
	pm.HandlePlatformReportDead(rdRec, rdReq)
	if rdRec.Code != http.StatusOK {
		t.Fatalf("report-dead failed %d: %s", rdRec.Code, rdRec.Body.String())
	}
	var rdOut struct {
		OK         bool `json:"ok"`
		Replaced   bool `json:"replaced"`
		NewAccount struct {
			Email        string `json:"email"`
			RefreshToken string `json:"refresh_token"`
			AccessToken  string `json:"access_token"`
		} `json:"new_account"`
	}
	if err := json.Unmarshal(rdRec.Body.Bytes(), &rdOut); err != nil {
		t.Fatal(err)
	}
	if !rdOut.OK || !rdOut.Replaced || rdOut.NewAccount.Email != "acct1@gmail.com" || !strings.HasPrefix(rdOut.NewAccount.RefreshToken, "1//0eRT1_") || rdOut.NewAccount.AccessToken == "" {
		t.Fatalf("unexpected report-dead replacement payload: %+v", rdOut)
	}

	// Wait briefly for async webhooks & verify delivery
	time.Sleep(150 * time.Millisecond)
	whMu.Lock()
	whCount := len(whEvents)
	whMu.Unlock()
	if whCount < 2 {
		t.Fatalf("expected at least 2 signed webhook deliveries, got %d", whCount)
	}
}

func TestPlatformPatrolDoesNotKillOnNetworkError(t *testing.T) {
	v, err := openLocalVault(filepath.Join(t.TempDir(), "net_test.dpapi"))
	if err != nil {
		t.Fatal(err)
	}
	pm := newPlatformManager(v, "")
	_, _, err = v.UpsertPlatformPoolAccount(PlatformPoolAccount{
		Email:        "good@gmail.com",
		RefreshToken: "1//0eGoodToken1111111111111111111111",
		State:        "standby",
	})
	if err != nil {
		t.Fatal(err)
	}
	v.RebalancePlatformSlots()

	// Simulate temporary local proxy/VPN outage (HTTPCode == 0 -> NetworkErr == true)
	pm.inspectHook = func(rt, hintEmail string, _ float64) rtInspectResult {
		return rtInspectResult{OK: false, NetworkErr: true, State: "network_error", Error: "proxy TLS reset"}
	}
	pat := pm.PatrolNow()
	if pat.Swapped != 0 {
		t.Fatalf("transient network outage must NOT retire active account, got %+v", pat)
	}
	a, _ := v.FindPlatformPoolByMatch("", "good@gmail.com", "")
	if a.State != "active" {
		t.Fatalf("active account must remain active on network error, got %q", a.State)
	}
}

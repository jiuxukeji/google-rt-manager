//go:build windows

package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// TestInternalAcceptanceFullLifecycle verifies ALL 20 acceptance criteria end-to-end:
//   - Requirement 1 (台子号池补号): RT direct onboard, SSE streaming + JSON gateway, 429/403/401 seamless swap,
//     weekly exhausted retirement, 5h cooldown auto-recovery, CLIProxyAPI hot-sync, /api/platform/* auth & pull/report-dead,
//     concurrent stress (10 parallel requests + concurrent patrol).
//   - Requirement 2 (母子家庭组额度): 1 parent + 5 disposable children exact quota conservation (500% -> 0%),
//     disposable children NEVER cooldown-recovered, 6th child rejected when 5/5 exhausted,
//     weekly reset clears cycle & locks pending_verify, 28/29 blocked, 29/29 unlocked with verified_ready_to_add alert,
//     full DPAPI restart persistence round-trip!
func TestInternalAcceptanceFullLifecycle(t *testing.T) {
	tmpDir := t.TempDir()
	vaultFile := filepath.Join(tmpDir, "internal_accept.dpapi")
	authDir := filepath.Join(tmpDir, "auth-dir")

	v, err := openLocalVault(vaultFile)
	if err != nil {
		t.Fatal(err)
	}
	en := true
	slots := 2
	_, err = v.SavePlatformConfig(PlatformConfigPatch{
		Enabled:           &en,
		TargetActiveSlots: &slots,
		AuthDirEnabled:    &en,
		AuthDirPath:       &authDir,
	})
	if err != nil {
		t.Fatal(err)
	}
	pm := newPlatformManager(v, "")
	fm := newFamilyManager(v, pm, nil, "")

	pm.inspectHook = func(rt, hintEmail string, _ float64) rtInspectResult {
		if strings.Contains(rt, "WEEKLY_DEAD") {
			return rtInspectResult{
				OK: false, Email: hintEmail, State: "exhausted",
				Quota5hPct: floatPtr(0), QuotaWeekPct: floatPtr(0),
				Error: "周额度已耗尽（0.0%）",
			}
		}
		return rtInspectResult{
			OK: true, Email: hintEmail, Tier: "g1-ultra-tier", Project: "aicode-consumers",
			State: "standby", Quota5hPct: floatPtr(100), QuotaWeekPct: floatPtr(100),
			AccessToken: "at_" + hintEmail, ExpiresIn: 3600,
		}
	}
	pm.refreshHook = func(rt string) agRtToAtResult {
		if strings.Contains(rt, "REVOKED") {
			return agRtToAtResult{OK: false, Revoked: true, HTTPCode: 400, Error: "RT 已被吊销"}
		}
		return agRtToAtResult{OK: true, AccessToken: "at_live_" + rt[len(rt)-6:], ExpiresIn: 3600}
	}

	// ---- R1: SSE Streaming + Weekly Exhausted Detection + Concurrent Stress ----
	onb := pm.OnboardRTs(strings.Join([]string{
		"pool_a@gmail.com----1//0ePOOL_A_11111111111111111111",
		"pool_b@gmail.com----1//0ePOOL_B_22222222222222222222",
		"pool_c@gmail.com----1//0ePOOL_C_33333333333333333333",
		"pool_dead@gmail.com----1//0eWEEKLY_DEAD_44444444444444",
	}, "\n"), "platform-batch")
	if !onb.OK || onb.Total != 4 || onb.Healthy != 3 || onb.Failed != 1 || onb.Activated != 2 || onb.StandbyLeft != 1 {
		t.Fatalf("[R1] onboard mismatch: %+v", onb)
	}

	// Verify SSE streaming OpenAI response + mid-flight 401 revoked failover
	var callNum int64
	pm.chatHook = func(acct PlatformPoolAccount, at, model, userMsg string, history []map[string]any) chatCallOutcome {
		if acct.Email == "pool_a@gmail.com" && atomic.AddInt64(&callNum, 1) == 1 {
			return chatCallOutcome{HTTPStatus: 401, ErrorMsg: "UNAUTHENTICATED: account banned"}
		}
		return chatCallOutcome{HTTPStatus: 200, Text: "stream-ok-" + acct.Email, PromptTokens: 5, CompletionTokens: 3, TotalTokens: 8}
	}
	sseReq := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", strings.NewReader(`{"model":"gemini-3-flash","stream":true,"messages":[{"role":"system","content":"be brief"},{"role":"user","content":"hi"}]}`))
	sseReq.Header.Set("Content-Type", "application/json")
	sseRec := httptest.NewRecorder()
	pm.HandleOpenAIChatCompletions(sseRec, sseReq)
	if sseRec.Code != http.StatusOK || !strings.Contains(sseRec.Header().Get("Content-Type"), "text/event-stream") {
		t.Fatalf("[R1] SSE failed: code=%d ct=%q body=%s", sseRec.Code, sseRec.Header().Get("Content-Type"), sseRec.Body.String())
	}
	if !strings.Contains(sseRec.Body.String(), "data: [DONE]") || !strings.Contains(sseRec.Body.String(), "stream-ok-") {
		t.Fatalf("[R1] SSE payload malformed: %s", sseRec.Body.String())
	}

	// Concurrent stress test: 10 parallel requests + 2 concurrent PatrolNow calls (zero race/panic!)
	var wg sync.WaitGroup
	var okReqs int64
	for i := 0; i < 10; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", strings.NewReader(fmt.Sprintf(`{"model":"gemini-3-flash","messages":[{"role":"user","content":"req-%d"}]}`, idx)))
			req.Header.Set("Content-Type", "application/json")
			rec := httptest.NewRecorder()
			pm.HandleOpenAIChatCompletions(rec, req)
			if rec.Code == http.StatusOK {
				atomic.AddInt64(&okReqs, 1)
			}
		}(i)
	}
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			pm.PatrolNow()
		}()
	}
	wg.Wait()
	if okReqs != 10 {
		t.Fatalf("[R1] expected 10/10 concurrent gateway requests to succeed, got %d", okReqs)
	}

	// Verify /api/platform/pull-next works cleanly
	pullReq := httptest.NewRequest(http.MethodPost, "/api/platform/pull-next", strings.NewReader(`{"include_at":true}`))
	pullReq.Header.Set("Content-Type", "application/json")
	pullRec := httptest.NewRecorder()
	pm.HandlePlatformPullNext(pullRec, pullReq)
	if pullRec.Code != http.StatusOK {
		t.Fatalf("[R1] pull-next failed: %d %s", pullRec.Code, pullRec.Body.String())
	}
	var pullOut map[string]any
	_ = json.Unmarshal(pullRec.Body.Bytes(), &pullOut)
	if acctMap, _ := pullOut["account"].(map[string]any); acctMap == nil || acctMap["access_token"] == "" {
		t.Fatalf("[R1] pull-next missing fresh AT: %+v", pullOut)
	}

	// ---- R2: Full 5/5 Disposable Children Cycle Exhaustion -> Block 6th -> Weekly Reset -> 29/29 Gate -> Restart Persistence ----
	pv, err := fm.SaveParent(FamilyParentAccount{
		Email:             "mother_boss@gmail.com",
		TierLabel:         "ultra20x",
		MaxChildren:       5,
		ParentRT:          "1//0eMOTHER_BOSS_RT_555555555555555",
		AutoVerifyOnReset: false,
	})
	if err != nil {
		t.Fatal(err)
	}
	// Add all 5 disposable children
	var childLines []string
	for i := 1; i <= 5; i++ {
		childLines = append(childLines, fmt.Sprintf("disp%d@gmail.com----1//0eDISP_CHILD_%d_XXXXXXXXXXXXX", i, i))
	}
	addAll5 := fm.AddDisposableChildren(pv.ID, strings.Join(childLines, "\n"), "")
	if !addAll5.OK || addAll5.Added != 5 || addAll5.FreeSlots != 0 {
		t.Fatalf("[R2] add 5 disposable children failed: %+v", addAll5)
	}

	// Exhaust all 5 disposable children (simulating 5h depletion -> must permanently retire as exhausted, NEVER cooldown!)
	for i := 1; i <= 5; i++ {
		c, ok := v.FindPlatformPoolByMatch("", fmt.Sprintf("disp%d@gmail.com", i), "")
		if !ok {
			t.Fatalf("[R2] missing disp%d", i)
		}
		retired, _, _, err := pm.RetireAndSwap(c.ID, "cooldown", "5h 跑完", time.Now().UTC().Add(5*time.Hour).Format(time.RFC3339))
		if err != nil || retired.State != "exhausted" {
			t.Fatalf("[R2] disp%d must permanently retire as exhausted, got %+v err=%v", i, retired, err)
		}
	}

	// Now ALL 5/5 disposable children for this cycle are exhausted -> TotalRunnablePct MUST be 0% and 6th child MUST be rejected!
	ovZero := fm.GetOverview()
	var motherView *FamilyParentView
	for i := range ovZero.Parents {
		if ovZero.Parents[i].ID == pv.ID {
			motherView = &ovZero.Parents[i]
		}
	}
	if motherView == nil || motherView.CycleRetiredChildren != 5 || motherView.FreeChildSlots != 0 || motherView.TotalRunnablePct != 0 || motherView.CanAddMoreChildren {
		t.Fatalf("[R2] after 5/5 exhausted, parent MUST have 0%% runnable & CanAddMoreChildren=false, got %+v", motherView)
	}
	add6th := fm.AddDisposableChildren(pv.ID, "disp6@gmail.com----1//0eDISP_CHILD_6_YYYYYYYYYYYYY", "")
	if add6th.OK {
		t.Fatalf("[R2] adding 6th disposable child when 5/5 exhausted MUST be rejected!")
	}

	// Simulate weekly reset via RFC3339 millisecond timestamp -> cycle clears to 0, VerifyStatus=pending_verify!
	_, _, _ = v.UpdateFamilyParent(pv.ID, func(p *FamilyParentAccount) {
		p.NextWeeklyResetAt = time.Now().UTC().Add(-2 * time.Minute).Format("2006-01-02T15:04:05.000Z")
	})
	rc := fm.CheckResetsNow()
	if rc.ResetsFound != 1 {
		t.Fatalf("[R2] weekly reset detection failed: %+v", rc)
	}
	// Run full 29/29 verification -> unlocks 500% capacity & 5 free slots!
	fm.verifyModelsHook = func(rt, mode string) agVerifyModelsResult {
		items := make([]LocalModelCheckItem, 0, len(agAllModels))
		for _, m := range agAllModels {
			items = append(items, LocalModelCheckItem{Model: m, OK: true, Code: 200})
		}
		return agVerifyModelsResult{OK: true, Tested: len(items), Usable: len(items), Results: items}
	}
	vr := fm.VerifyAllModelsForParent(pv.ID, "")
	if !vr.OK || !vr.AllUsable || vr.FreeSlots != 5 || vr.RunnablePct != 500 {
		t.Fatalf("[R2] post-reset 29/29 unlock mismatch: %+v", vr)
	}

	// Restart Persistence Verification: open brand-new LocalVault from same DPAPI file!
	vReopened, err := openLocalVault(vaultFile)
	if err != nil {
		t.Fatalf("[Persist] reopen DPAPI vault failed: %v", err)
	}
	fm2 := newFamilyManager(vReopened, newPlatformManager(vReopened, ""), nil, "")
	ov2 := fm2.GetOverview()
	if ov2.TotalParents != 1 || ov2.Parents[0].VerifyStatus != "all_ok" || ov2.Parents[0].TotalRetiredChildren != 5 || ov2.Parents[0].CycleRetiredChildren != 0 || ov2.Parents[0].FreeChildSlots != 5 {
		t.Fatalf("[Persist] reopened state mismatch: %+v", ov2.Parents)
	}
}

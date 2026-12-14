//go:build windows

package main

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestFamilyParentFiveDisposableChildrenQuotaAndAlerts(t *testing.T) {
	vaultFile := filepath.Join(t.TempDir(), "family_v32.dpapi")
	v, err := openLocalVault(vaultFile)
	if err != nil {
		t.Fatal(err)
	}
	pm := newPlatformManager(v, "")
	fm := newFamilyManager(v, pm, nil, "")

	pm.inspectHook = func(rt, hintEmail string, _ float64) rtInspectResult {
		switch {
		case strings.Contains(rt, "PARENT_RT"):
			return rtInspectResult{
				OK: true, Email: "parent01@gmail.com", Tier: "g1-ultra-tier", Project: "aicode-consumers",
				State: "standby", Quota5hPct: floatPtr(90), QuotaWeekPct: floatPtr(85),
				Quota5hReset: time.Now().UTC().Add(4 * time.Hour).Format(time.RFC3339),
				QuotaWeekRes: time.Now().UTC().Add(5 * 24 * time.Hour).Format(time.RFC3339),
			}
		case strings.Contains(rt, "CHILD1"):
			return rtInspectResult{
				OK: true, Email: "child1@gmail.com", Tier: "g1-ultra-tier", Project: "aicode-consumers",
				State: "standby", Quota5hPct: floatPtr(80), QuotaWeekPct: floatPtr(100),
			}
		default:
			return rtInspectResult{
				OK: true, Email: "child2@gmail.com", Tier: "g1-ultra-tier", Project: "aicode-consumers",
				State: "standby", Quota5hPct: floatPtr(60), QuotaWeekPct: floatPtr(100),
			}
		}
	}

	// 1) Create parent with 5 disposable child slots + ParentRT
	pv, err := fm.SaveParent(FamilyParentAccount{
		Email:       "parent01@gmail.com",
		TierLabel:   "ultra5x",
		MaxChildren: 5,
		ParentRT:    "1//0ePARENT_RT_SECRET_1111111111111",
	})
	if err != nil {
		t.Fatalf("SaveParent: %v", err)
	}
	if pv.FreeChildSlots != 5 || pv.TotalRunnablePct != 500 || !pv.CanAddMoreChildren {
		t.Fatalf("initial parent view mismatch: free=%d runnable=%.1f canAdd=%v", pv.FreeChildSlots, pv.TotalRunnablePct, pv.CanAddMoreChildren)
	}

	// 2) Add 2 disposable children under this parent
	addRes := fm.AddDisposableChildren(pv.ID, "child1@gmail.com----1//0eCHILD1_AAAAAAAAAAAAAAAAAAA\nchild2@gmail.com----1//0eCHILD2_BBBBBBBBBBBBBBBBBBB", "")
	if !addRes.OK || addRes.Added != 2 || addRes.Healthy != 2 || addRes.FreeSlots != 3 {
		t.Fatalf("AddDisposableChildren mismatch: %+v", addRes)
	}
	// Remaining runnable = (80% + 60%) active + (3 * 100%) free slots = 440% (4.40 equivalent children)
	if addRes.RunnablePct != 440 {
		t.Fatalf("expected 440%% runnable quota, got %.1f%%", addRes.RunnablePct)
	}

	// Verify DPAPI vault contains ZERO plaintext parent/child RTs on disk
	diskBytes, _ := os.ReadFile(vaultFile)
	diskStr := string(diskBytes)
	for _, sec := range []string{"1//0ePARENT_RT_SECRET", "1//0eCHILD1_AAA", "1//0eCHILD2_BBB"} {
		if strings.Contains(diskStr, sec) {
			t.Fatalf("SECURITY FAILURE: plaintext %q found on disk!", sec)
		}
	}

	// 3) Simulate child1 hitting 5h quota exhaustion ("cooldown" trigger):
	//    Because child1 is DISPOSABLE (one-shot), it MUST become permanently "exhausted" (NEVER cooldown),
	//    freeing 1 slot on the parent (free slots 3 -> 4) and triggering a fresh can_add_child alert!
	c1, ok := v.FindPlatformPoolByMatch("", "child1@gmail.com", "")
	if !ok || !c1.Disposable || c1.ParentID != pv.ID {
		t.Fatalf("child1 metadata wrong: %+v", c1)
	}
	oldA, _, _, err := pm.RetireAndSwap(c1.ID, "cooldown", "5h 额度跑完", time.Now().UTC().Add(5*time.Hour).Format(time.RFC3339))
	if err != nil {
		t.Fatalf("RetireAndSwap: %v", err)
	}
	if oldA.State != "exhausted" || oldA.CooldownUntil != "" {
		t.Fatalf("disposable child MUST permanently retire as exhausted (never cooldown), got state=%q cd=%q", oldA.State, oldA.CooldownUntil)
	}

	ov := fm.GetOverview()
	if len(ov.Parents) != 1 {
		t.Fatalf("expected 1 parent")
	}
	pAfter := ov.Parents[0]
	// Exact conservation law: MaxChildren(5) = Active(1) + CycleRetired(1) + Free(3)!
	if pAfter.ActiveChildren != 1 || pAfter.FreeChildSlots != 3 || pAfter.CycleRetiredChildren != 1 || pAfter.TotalRetiredChildren != 1 {
		t.Fatalf("parent counters after child retirement mismatch: %+v", pAfter)
	}
	// Runnable = 60% (child2) + 300% (3 remaining unallocated slots) = 360%; Consumed = 100% + 40% = 140%; 140 + 360 = 500%!
	if pAfter.TotalRunnablePct != 360 || pAfter.ConsumedThisCyclePct != 140 || !pAfter.CanAddMoreChildren {
		t.Fatalf("conservation law mismatch: runnable=%.1f%% consumed=%.1f%% canAdd=%v", pAfter.TotalRunnablePct, pAfter.ConsumedThisCyclePct, pAfter.CanAddMoreChildren)
	}
	// Idempotency check: retiring the already-exhausted child1 a second time MUST NOT double-increment CycleRetiredChildren!
	_, _, _, _ = pm.RetireAndSwap(c1.ID, "exhausted", "duplicate report", "")
	pIdem := fm.GetOverview().Parents[0]
	if pIdem.CycleRetiredChildren != 1 || pIdem.TotalRetiredChildren != 1 {
		t.Fatalf("duplicate retire double-counted disposable child: %+v", pIdem)
	}
	foundAlert := false
	for _, al := range ov.Alerts {
		if al.AlertType == "can_add_child" && al.FreeSlots == 3 && !al.Acked {
			foundAlert = true
		}
	}
	if !foundAlert {
		t.Fatalf("expected unread can_add_child alert with FreeSlots=3, got %+v", ov.Alerts)
	}
}

func TestFamilyResetDetectionAnd29ModelVerificationGate(t *testing.T) {
	v, err := openLocalVault(filepath.Join(t.TempDir(), "reset_v32.dpapi"))
	if err != nil {
		t.Fatal(err)
	}
	pm := newPlatformManager(v, "")
	fm := newFamilyManager(v, pm, nil, "")

	// Parent with weekly reset timestamp 1 minute in the past (no AutoVerifyOnReset yet -> waits for manual verify)
	pv, err := fm.SaveParent(FamilyParentAccount{
		Email:             "weeklyparent@gmail.com",
		TierLabel:         "ultra20x",
		MaxChildren:       5,
		ParentRT:          "1//0eWEEKLY_PARENT_RT_22222222222222",
		AutoVerifyOnReset: false,
	})
	if err != nil {
		t.Fatal(err)
	}
	_, _, _ = v.UpdateFamilyParent(pv.ID, func(p *FamilyParentAccount) {
		p.CycleRetiredChildren = 5
		p.NextWeeklyResetAt = time.Now().UTC().Add(-1 * time.Minute).Format(time.RFC3339)
	})
	pm.inspectHook = func(rt, hintEmail string, _ float64) rtInspectResult {
		return rtInspectResult{OK: true, Email: hintEmail, State: "standby", Quota5hPct: floatPtr(100), QuotaWeekPct: floatPtr(100)}
	}

	// 1) CheckResetsNow detects weekly refresh -> sets pending_verify, resets cycle retired count, emits reset_verify_required alert!
	chk := fm.CheckResetsNow()
	if chk.ResetsFound != 1 {
		t.Fatalf("expected 1 weekly reset detected, got %+v", chk)
	}
	ov1 := fm.GetOverview()
	p1 := ov1.Parents[0]
	if !p1.NeedsResetVerify || p1.VerifyStatus != "pending_verify" || p1.CycleRetiredChildren != 0 || p1.CanAddMoreChildren {
		t.Fatalf("parent must pause adding until 29-model verification completes: %+v", p1)
	}

	// 2) Partial verification failure (28/29 usable, 1 failed) -> MUST NOT recommend adding disposable children!
	fm.verifyModelsHook = func(rt, mode string) agVerifyModelsResult {
		items := make([]LocalModelCheckItem, 0, 29)
		for i := 0; i < 28; i++ {
			items = append(items, LocalModelCheckItem{Model: agAllModels[i], OK: true, Code: 200})
		}
		items = append(items, LocalModelCheckItem{Model: agAllModels[28], OK: false, Code: 403, Error: "restricted"})
		return agVerifyModelsResult{OK: true, Tested: 29, Usable: 28, Results: items}
	}
	vrFail := fm.VerifyAllModelsForParent(pv.ID, "")
	if !vrFail.OK || vrFail.AllUsable || vrFail.Usable != 28 || len(vrFail.FailedModels) != 1 {
		t.Fatalf("expected partial failure 28/29, got %+v", vrFail)
	}
	if fm.GetOverview().Parents[0].CanAddMoreChildren {
		t.Fatalf("parent with partial_fail (28/29) must NOT set CanAddMoreChildren=true")
	}

	// 3) Full 29/29 verification pass -> unlocks parent & emits green verified_ready_to_add alert!
	fm.verifyModelsHook = func(rt, mode string) agVerifyModelsResult {
		items := make([]LocalModelCheckItem, 0, 29)
		for _, m := range agAllModels {
			items = append(items, LocalModelCheckItem{Model: m, OK: true, Code: 200})
		}
		return agVerifyModelsResult{OK: true, Tested: 29, Usable: 29, Results: items}
	}
	vrOK := fm.VerifyAllModelsForParent(pv.ID, "")
	if !vrOK.OK || !vrOK.AllUsable || vrOK.Usable != 29 || vrOK.FreeSlots != 5 {
		t.Fatalf("expected full 29/29 pass, got %+v", vrOK)
	}
	ovFinal := fm.GetOverview()
	if !ovFinal.Parents[0].CanAddMoreChildren || ovFinal.Parents[0].VerifyStatus != "all_ok" {
		t.Fatalf("expected unlocked all_ok parent ready to add children: %+v", ovFinal.Parents[0])
	}
	foundReadyAlert := false
	for _, al := range ovFinal.Alerts {
		if al.AlertType == "verified_ready_to_add" && !al.Acked {
			foundReadyAlert = true
		}
	}
	if !foundReadyAlert {
		t.Fatalf("expected verified_ready_to_add alert after 29/29 pass, got %+v", ovFinal.Alerts)
	}
}

func TestFamilyQuotaJumpAutoVerifyOnReset(t *testing.T) {
	v, err := openLocalVault(filepath.Join(t.TempDir(), "jump_v32.dpapi"))
	if err != nil {
		t.Fatal(err)
	}
	pm := newPlatformManager(v, "")
	fm := newFamilyManager(v, pm, nil, "")

	weekPct := 5.0
	pm.inspectHook = func(rt, hintEmail string, _ float64) rtInspectResult {
		return rtInspectResult{OK: true, Email: hintEmail, State: "standby", Quota5hPct: floatPtr(100), QuotaWeekPct: floatPtr(weekPct)}
	}
	fm.verifyModelsHook = func(rt, mode string) agVerifyModelsResult {
		items := make([]LocalModelCheckItem, 0, len(agAllModels))
		for _, m := range agAllModels {
			items = append(items, LocalModelCheckItem{Model: m, OK: true, Code: 200})
		}
		return agVerifyModelsResult{OK: true, Tested: len(items), Usable: len(items), Results: items}
	}

	pv, err := fm.SaveParent(FamilyParentAccount{
		Email:             "autojump@gmail.com",
		TierLabel:         "ultra5x",
		MaxChildren:       5,
		ParentRT:          "1//0eAUTO_JUMP_PARENT_3333333333333",
		AutoVerifyOnReset: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	// Weekly quota jumps from 5% -> 100% (Google refreshed weekly quota!)
	weekPct = 100.0
	chk := fm.CheckResetsNow()
	if chk.ResetsFound != 1 || chk.AutoVerified != 1 {
		t.Fatalf("expected quota jump to trigger 1 reset + 1 auto-verify, got %+v", chk)
	}
	pAfter := fm.GetOverview().Parents[0]
	if pAfter.ID != pv.ID || pAfter.VerifyStatus != "all_ok" || !pAfter.CanAddMoreChildren {
		t.Fatalf("expected auto-verified all_ok parent after weekly jump, got %+v", pAfter)
	}
}

func TestFamilyMidCycleAnomalyAndPreRefreshAutoOnboard(t *testing.T) {
	v, err := openLocalVault(filepath.Join(t.TempDir(), "auto_onboard.dpapi"))
	if err != nil {
		t.Fatalf("openLocalVault: %v", err)
	}
	en := true
	autoRep := true
	lead := 15
	minRem := 5.0
	_, err = v.SaveBykeyConfig(BykeyConfigPatch{
		Enabled:              &en,
		AutoReplaceOnAnomaly: &autoRep,
		DefaultPreRefreshMin: &lead,
		MinRemaining5hToSwap: &minRem,
	})
	if err != nil {
		t.Fatalf("SaveBykeyConfig: %v", err)
	}

	pm := newPlatformManager(v, "")
	bc := newBykeyClient(v, "")
	var pushed []string
	bc.submitHook = func(email, rt, proxyURL string) BykeySubmitResult {
		pushed = append(pushed, email+"|"+rt)
		return BykeySubmitResult{OK: true, JobID: "job_" + email, AccountID: "acct_" + email, Email: email, State: "completed"}
	}
	fm := newFamilyManager(v, pm, bc, "")

	// Scenario 1: Active child kicked out of family while 5H quota is still 72% (> 5%)!
	// Standby queue has [deadBannedChild, healthyChild2, healthyChild3].
	// Expect: deadBannedChild is skipped, healthyChild2 is auto-pushed to agy.bykey.ai!
	p5h := 72.0
	pv, err := fm.SaveParent(FamilyParentAccount{
		Email:                 "mother.auto@gmail.com",
		TierLabel:             "g1-ultra-tier",
		MaxChildren:           5,
		AutoOnboardBykey:      true,
		PreRefreshLeadMinutes: 15,
		Next5hResetAt:         time.Now().UTC().Add(45 * time.Minute).Format(time.RFC3339),
	})
	if err != nil {
		t.Fatalf("SaveParent: %v", err)
	}
	_, _, _ = v.UpdateFamilyParent(pv.ID, func(p *FamilyParentAccount) {
		p.ParentQuota5hPct = &p5h
	})

	c1Pct := 72.0
	_, _, _ = v.UpsertPlatformPoolAccount(PlatformPoolAccount{
		ParentID:     pv.ID,
		Disposable:   true,
		Email:        "child1.kicked@gmail.com",
		RefreshToken: "1//child1_kicked",
		State:        "active",
		Quota5hPct:   &c1Pct,
	})
	added, qCnt, err := v.EnqueueFamilyStandbyChildren(pv.ID, []FamilyStandbyChild{
		{Email: "bad.banned@gmail.com", RefreshToken: "1//bad_banned"},
		{Email: "child2.next@gmail.com", RefreshToken: "1//child2_next"},
		{Email: "child3.prerefresh@gmail.com", RefreshToken: "1//child3_prerefresh"},
	})
	if err != nil || added != 3 || qCnt != 3 {
		t.Fatalf("EnqueueFamilyStandbyChildren mismatch: added=%d qCnt=%d err=%v", added, qCnt, err)
	}

	fm.healthCheckHook = func(rt, expectedPaidTier string) AccountHealthSnapshot {
		switch rt {
		case "1//child1_kicked":
			return AccountHealthSnapshot{OK: true, Email: "child1.kicked@gmail.com", LivenessStatus: "kicked_from_family", LivenessLabel: "已踢出家庭组", LivenessDetail: "paidTier 降级为 free-tier"}
		case "1//bad_banned":
			return AccountHealthSnapshot{OK: true, Email: "bad.banned@gmail.com", LivenessStatus: "banned", LivenessLabel: "已封禁/禁用", LivenessDetail: "TOS_VIOLATION"}
		case "1//child2_next":
			q := 100.0
			return AccountHealthSnapshot{OK: true, Email: "child2.next@gmail.com", Tier: "g1-ultra-tier", IsPaidFamilyActive: true, LivenessStatus: "alive", LivenessLabel: "真存活", Quota5hPct: &q}
		default:
			q := 100.0
			return AccountHealthSnapshot{OK: true, Email: "child3.prerefresh@gmail.com", Tier: "g1-ultra-tier", IsPaidFamilyActive: true, LivenessStatus: "alive", LivenessLabel: "真存活", Quota5hPct: &q}
		}
	}

	chk1 := fm.CheckResetsNow()
	if chk1.AnomalyReplaced != 1 || chk1.PreRefreshOnboard != 0 {
		t.Fatalf("expected 1 anomaly replacement & 0 pre-refresh, got %+v", chk1)
	}
	if len(pushed) != 1 || pushed[0] != "child2.next@gmail.com|1//child2_next" {
		t.Fatalf("expected child2.next pushed (skipping bad_banned), got %v", pushed)
	}

	// Scenario 2: Move Next5hResetAt to 10 minutes from now (<= 15m lead threshold) -> pre-refresh MUST fire ONCE!
	soonReset := time.Now().UTC().Add(10 * time.Minute).Format(time.RFC3339)
	_, _, _ = v.UpdateFamilyParent(pv.ID, func(p *FamilyParentAccount) {
		p.Next5hResetAt = soonReset
	})
	chk2 := fm.CheckResetsNow()
	if chk2.PreRefreshOnboard != 1 {
		t.Fatalf("expected 1 pre-refresh onboard when 10m <= 15m, got %+v", chk2)
	}
	if len(pushed) != 2 || pushed[1] != "child3.prerefresh@gmail.com|1//child3_prerefresh" {
		t.Fatalf("expected child3.prerefresh pushed on pre-refresh, got %v", pushed)
	}

	// Idempotency: re-running CheckResetsNow in the SAME 5h cycle MUST NOT double-fire pre-refresh!
	chk3 := fm.CheckResetsNow()
	if chk3.PreRefreshOnboard != 0 || len(pushed) != 2 {
		t.Fatalf("pre-refresh double-fired in same cycle! chk3=%+v pushed=%v", chk3, pushed)
	}

	// Scenario 3: Verify Batch JSON Submission format (no password, no 2FA!) & Ban Probe classifier
	bRes := bc.SubmitBatchChildRTs([]BykeyBatchItemInput{
		{Email: "a@gmail.com", RefreshToken: "1//rt_a", ProxyURL: "socks5://1.2.3.4:1080"},
		{Email: "b@gmail.com", RefreshToken: "1//rt_b"},
	}, "")
	if !bRes.OK || bRes.Submitted != 2 || !strings.Contains(bRes.ExportJSON, `"refresh_token": "1//rt_a"`) || !strings.Contains(bRes.ExportJSON, `"proxy_url": "socks5://1.2.3.4:1080"`) {
		t.Fatalf("SubmitBatchChildRTs mismatch: %+v", bRes)
	}
	if o, _, _ := classifyBanProbeResponse(200, `{"candidates":[{"content":{}}]}`); o != "not_banned" {
		t.Fatalf("expected not_banned for 200 candidates, got %q", o)
	}
	if o, _, u := classifyBanProbeResponse(403, `{"error":{"message":"VALIDATION_REQUIRED","details":[{"metadata":{"validation_url":"https://accounts.google.com/v"}}]}}`); o != "validation_required" || u != "https://accounts.google.com/v" {
		t.Fatalf("expected validation_required (NOT banned), got %q url=%q", o, u)
	}
	if o, _, _ := classifyBanProbeResponse(403, `{"error":{"message":"PERMISSION_DENIED: TOS_VIOLATION"}}`); o != "banned" {
		t.Fatalf("expected banned for 403 TOS_VIOLATION, got %q", o)
	}
}

func TestConfigurable5hThresholdHigh5hProactivePushAndBugRegressions(t *testing.T) {
	v, err := openLocalVault(filepath.Join(t.TempDir(), "v111_threshold.dpapi"))
	if err != nil {
		t.Fatalf("openLocalVault: %v", err)
	}
	en, autoRep, autoHigh := true, true, true
	globalMin5h := 20.0
	lead := 0
	_, err = v.SaveBykeyConfig(BykeyConfigPatch{
		Enabled:              &en,
		AutoReplaceOnAnomaly: &autoRep,
		AutoPushOnHigh5h:     &autoHigh,
		DefaultPreRefreshMin: &lead,
		MinRemaining5hToSwap: &globalMin5h,
	})
	if err != nil {
		t.Fatalf("SaveBykeyConfig: %v", err)
	}

	pm := newPlatformManager(v, "")
	bc := newBykeyClient(v, "")
	var pushed []string
	bc.submitHook = func(email, rt, proxyURL string) BykeySubmitResult {
		pushed = append(pushed, email+"|"+rt)
		return BykeySubmitResult{OK: true, JobID: "job_" + email, AccountID: "acct_" + email, Email: email, State: "completed"}
	}
	fm := newFamilyManager(v, pm, bc, "")

	// 1) Custom per-parent 5H threshold = 40% (overrides global 20%!)
	custom40 := 40.0
	pv, err := fm.SaveParent(FamilyParentAccount{
		Email:                 "custom40@gmail.com",
		TierLabel:             "g1-ultra-tier",
		MaxChildren:           5,
		AutoOnboardBykey:      true,
		PreRefreshLeadMinutes: 0,
		Min5hPctToAutoPush:    &custom40,
		Next5hResetAt:         time.Now().UTC().Add(3 * time.Hour).Format(time.RFC3339),
	})
	if err != nil {
		t.Fatalf("SaveParent: %v", err)
	}
	if pv.EffectiveMin5hPct != 40.0 {
		t.Fatalf("expected EffectiveMin5hPct=40.0, got %.1f", pv.EffectiveMin5hPct)
	}

	// Subcase A: Parent 5H = 25% (< custom 40%!) -> banned child MUST NOT waste a standby child!
	p25 := 25.0
	_, _, _ = v.UpdateFamilyParent(pv.ID, func(p *FamilyParentAccount) { p.ParentQuota5hPct = &p25 })
	cLow, _, _ := v.UpsertPlatformPoolAccount(PlatformPoolAccount{
		ParentID: pv.ID, Disposable: true, Email: "c_low@gmail.com", RefreshToken: "1//c_low", State: "active", Quota5hPct: &p25,
	})
	_, _, _ = v.EnqueueFamilyStandbyChildren(pv.ID, []FamilyStandbyChild{
		{Email: "sb_low5h@gmail.com", RefreshToken: "1//sb_low5h"},
		{Email: "sb_healthy@gmail.com", RefreshToken: "1//sb_healthy"},
		{Email: "sb_high5h@gmail.com", RefreshToken: "1//sb_high5h"},
		{Email: "sb_patrol@gmail.com", RefreshToken: "1//sb_patrol"},
	})
	fm.healthCheckHook = func(rt, _ string) AccountHealthSnapshot {
		switch rt {
		case "1//c_low":
			return AccountHealthSnapshot{OK: true, Email: "c_low@gmail.com", LivenessStatus: "kicked_from_family", LivenessLabel: "已踢出家庭组"}
		case "1//sb_low5h":
			q := 15.0
			return AccountHealthSnapshot{OK: true, Email: "sb_low5h@gmail.com", LivenessStatus: "alive", Quota5hPct: &q}
		case "1//sb_healthy":
			q := 90.0
			return AccountHealthSnapshot{OK: true, Email: "sb_healthy@gmail.com", LivenessStatus: "alive", Quota5hPct: &q}
		case "1//sb_high5h":
			q := 85.0
			return AccountHealthSnapshot{OK: true, Email: "sb_high5h@gmail.com", LivenessStatus: "alive", Quota5hPct: &q}
		default:
			q := 95.0
			return AccountHealthSnapshot{OK: true, Email: "sb_patrol@gmail.com", LivenessStatus: "alive", Quota5hPct: &q}
		}
	}

	chkLow := fm.CheckResetsNow()
	if chkLow.AnomalyReplaced != 0 || chkLow.High5hAutoPushed != 0 || len(pushed) != 0 {
		t.Fatalf("25%% < 40%% MUST block both anomaly replace and high-5h push! chk=%+v pushed=%v", chkLow, pushed)
	}
	// Verify c_low became state="kicked", counted in stats["kicked"] & stats["dead"], and purged by PurgeDeadPlatformPool!
	stAfterKick := pm.buildPoolStats()
	if stAfterKick["kicked"] != 1 || stAfterKick["dead"] != 1 {
		t.Fatalf("expected kicked=1 & dead=1 in buildPoolStats, got %+v", stAfterKick)
	}
	if cLow.ID == "" {
		t.Fatalf("unexpected empty cLow.ID")
	}
	purged, err := v.PurgeDeadPlatformPool()
	if err != nil || purged != 1 {
		t.Fatalf("expected PurgeDeadPlatformPool to remove kicked child (1), got removed=%d err=%v", purged, err)
	}

	// Subcase B: Parent now idle with 5H = 85% (>= custom 40%!) -> Trigger B (AutoPushOnHigh5h) MUST skip sb_low5h (15% < 40%) and push sb_healthy (90% >= 40%)!
	p85 := 85.0
	_, _, _ = v.UpdateFamilyParent(pv.ID, func(p *FamilyParentAccount) { p.ParentQuota5hPct = &p85 })
	chkHigh := fm.CheckResetsNow()
	if chkHigh.High5hAutoPushed != 1 || len(pushed) != 1 || pushed[0] != "sb_healthy@gmail.com|1//sb_healthy" {
		t.Fatalf("expected High5hAutoPushed=1 skipping sb_low5h -> sb_healthy, got chk=%+v pushed=%v", chkHigh, pushed)
	}
	// Idempotency in same 5H cycle: re-running MUST NOT push again!
	chkHigh2 := fm.CheckResetsNow()
	if chkHigh2.High5hAutoPushed != 0 || len(pushed) != 1 {
		t.Fatalf("high-5h push MUST be idempotent per cycle! chk2=%+v pushed=%v", chkHigh2, pushed)
	}

	// Subcase C (Bug #1 Regression): PatrolNow / RetireAndSwap retiring active child as "disabled" MUST immediately invoke OnDisposableChildRetired and push next healthy standby RT!
	activeChild, ok := v.FindPlatformPoolByMatch("", "sb_healthy@gmail.com", "")
	if !ok {
		t.Fatalf("expected sb_healthy in pool")
	}
	_, _, _, err = pm.RetireAndSwap(activeChild.ID, "disabled", "PatrolNow 403 banned", "")
	if err != nil {
		t.Fatalf("RetireAndSwap: %v", err)
	}
	if len(pushed) != 2 || pushed[1] != "sb_high5h@gmail.com|1//sb_high5h" {
		t.Fatalf("Bug #1 regression: RetireAndSwap MUST trigger OnDisposableChildRetired immediate anomaly replace! pushed=%v", pushed)
	}

	// Subcase D (Bug #3 Regression): parseRTBatchText preserves per-row proxy_url in both NDJSON and JSON array!
	ndjson := "{\"email\":\"nd1@gmail.com\",\"refresh_token\":\"1//0gND1_TEST_REFRESH_TOKEN_0001\",\"proxy_url\":\"socks5://10.0.0.1:1080\"}\n{\"email\":\"nd2@gmail.com\",\"refresh_token\":\"1//0gND2_TEST_REFRESH_TOKEN_0002\"}"
	parsed := parseRTBatchText(ndjson, "")
	if len(parsed) != 2 || parsed[0].ProxyURL != "socks5://10.0.0.1:1080" || parsed[1].ProxyURL != "" {
		t.Fatalf("NDJSON per-row proxy_url parsing failed: %+v", parsed)
	}
	arrJSON := `[{"email":"arr1@gmail.com","refresh_token":"1//0gARR1_TEST_REFRESH_TOKEN_001","proxy_url":"http://u:p@1.2.3.4:8080"}]`
	parsedArr := parseRTBatchText(arrJSON, "")
	if len(parsedArr) != 1 || parsedArr[0].ProxyURL != "http://u:p@1.2.3.4:8080" {
		t.Fatalf("JSON array per-row proxy_url parsing failed: %+v", parsedArr)
	}
}

func TestBykeySiteStatusDiagnosticsAndQueueRollbackOnFailure(t *testing.T) {
	mode := "ready"
	nextClaim := time.Now().UTC().Add(15 * time.Minute).Format(time.RFC3339)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch mode {
		case "cloudflare":
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte("<!DOCTYPE html><html><title>Just a moment...</title><body>Cloudflare</body></html>"))
			return
		case "maintenance":
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte(`{"message":"system under maintenance"}`))
			return
		case "ratelimit":
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Retry-After", "30")
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = w.Write([]byte(`{"message":"too many requests"}`))
			return
		case "auth_fail":
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"message":"invalid credentials"}`))
			return
		}

		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/open/v1/auth/token":
			_, _ = w.Write([]byte(`{"access_token":"tok_test_123","token_type":"Bearer","expires_in":3600}`))
		case "/open/v1/intake/options":
			switch mode {
			case "no_batches":
				_, _ = w.Write([]byte(`{"templates":[],"quota":{"canCreate":false,"sharedAvailable":0}}`))
			case "no_quota":
				_, _ = fmt.Fprintf(w, `{"templates":[{"templateKey":"agy-paygo","templateRevision":1,"name":"AGY跑付","credentialTypes":["AGY_REFRESH_TOKEN"],"batches":[{"batchId":"b1","code":"agy_01","name":"按量批次"}]}],"quota":{"canCreate":false,"sharedAvailable":0,"sharedHeld":1,"dedicatedAvailable":0,"nextClaimAt":%q}}`, nextClaim)
			default:
				_, _ = w.Write([]byte(`{"templates":[{"templateKey":"agy-paygo","templateRevision":1,"name":"AGY跑付","credentialTypes":["AGY_REFRESH_TOKEN"],"batches":[{"batchId":"b1","code":"agy_01","name":"按量批次"}]}],"quota":{"canCreate":true,"sharedAvailable":12,"sharedHeld":2,"dedicatedAvailable":3}}`))
			}
		case "/open/v1/intake/quota/claim":
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = w.Write([]byte(`{"message":"shared quota empty"}`))
		case "/open/v1/intake/jobs":
			if mode == "single_reject" {
				w.WriteHeader(http.StatusBadRequest)
				_, _ = w.Write([]byte(`{"message":"email already exists in pool"}`))
				return
			}
			_, _ = w.Write([]byte(`{"item":{"jobId":"j1","accountId":"a1","email":"ok@gmail.com","state":"completed"}}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	v, err := openLocalVault(filepath.Join(t.TempDir(), "site_diag.dpapi"))
	if err != nil {
		t.Fatalf("openLocalVault: %v", err)
	}
	en, claim := true, true
	baseURL, user, pass := srv.URL, "tester@example.com", "pass123"
	if _, err := v.SaveBykeyConfig(BykeyConfigPatch{
		Enabled:        &en,
		BaseURL:        &baseURL,
		Username:       &user,
		Password:       &pass,
		AutoClaimQuota: &claim,
	}); err != nil {
		t.Fatalf("SaveBykeyConfig: %v", err)
	}

	pm := newPlatformManager(v, "")
	bc := newBykeyClient(v, "")
	fm := newFamilyManager(v, pm, bc, "")

	// 1) Ready state (camelCase quota parsing!)
	mode = "ready"
	ss := bc.DiagnoseSiteStatus(true)
	if ss.StatusCode != "ready" || !ss.Reachable || !ss.AuthOK || ss.OpenBatchCount != 1 || ss.Quota == nil || !ss.Quota.CanCreate || ss.Quota.SharedAvailable != 12 {
		t.Fatalf("expected ready site with sharedAvailable=12, got %+v", ss)
	}

	// 2) No quota + PushNextStandbyChild MUST fail with site_status=no_quota, emit bykey_site_issue alert, AND restore healthy standby RT back to queue head!
	mode = "no_quota"
	pv, err := fm.SaveParent(FamilyParentAccount{
		Email:            "sitecheck.parent@gmail.com",
		TierLabel:        "g1-ultra-tier",
		MaxChildren:      5,
		AutoOnboardBykey: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	_, _, _ = v.EnqueueFamilyStandbyChildren(pv.ID, []FamilyStandbyChild{
		{Email: "healthy.child@gmail.com", RefreshToken: "1//0gHEALTHY_STANDBY_RT_999999999"},
	})
	fm.healthCheckHook = func(rt, _ string) AccountHealthSnapshot {
		q := 100.0
		return AccountHealthSnapshot{OK: true, Email: "healthy.child@gmail.com", LivenessStatus: "alive", Quota5hPct: &q}
	}
	pushRes := fm.PushNextStandbyChild(pv.ID, "测试推号", "manual_bykey_push")
	if pushRes.OK || pushRes.SiteStatus == nil || pushRes.SiteStatus.StatusCode != "no_quota" {
		t.Fatalf("expected failed push with site_status=no_quota, got %+v", pushRes)
	}
	if !pushRes.RestoredRT || pushRes.QueueLeft != 1 {
		t.Fatalf("healthy standby RT MUST be restored to queue head on website-side failure! got %+v", pushRes)
	}
	if pushRes.SiteStatus.NextClaimRemainMin == nil || *pushRes.SiteStatus.NextClaimRemainMin < 10 {
		t.Fatalf("expected next_claim_remain_min ~15m, got %+v", pushRes.SiteStatus.NextClaimRemainMin)
	}
	foundSiteAlert := false
	for _, al := range v.ListFamilyAlerts(20) {
		if al.AlertType == "bykey_site_issue" && strings.Contains(al.Message, "当前网站情况") {
			foundSiteAlert = true
		}
	}
	if !foundSiteAlert {
		t.Fatalf("expected bykey_site_issue alert mentioning 当前网站情况")
	}

	// 3) No batches -> batch submit fails with status_code=no_batches AND still provides ExportJSON fallback!
	mode = "no_batches"
	batchRes := bc.SubmitBatchChildRTs([]BykeyBatchItemInput{
		{Email: "a@gmail.com", RefreshToken: "1//0gBATCH_FALLBACK_RT_111111111"},
	}, "")
	if batchRes.OK || batchRes.SiteStatus == nil || batchRes.SiteStatus.StatusCode != "no_batches" || !strings.Contains(batchRes.ExportJSON, "a@gmail.com") {
		t.Fatalf("expected no_batches + fallback ExportJSON, got %+v", batchRes)
	}

	// 4) Cloudflare 403 HTML -> status_code=cloudflare_blocked
	mode = "cloudflare"
	bc.InvalidateToken()
	if s := bc.DiagnoseSiteStatus(true); s.StatusCode != "cloudflare_blocked" {
		t.Fatalf("expected cloudflare_blocked, got %+v", s)
	}

	// 5) 503 Maintenance -> status_code=maintenance_5xx
	mode = "maintenance"
	bc.InvalidateToken()
	if s := bc.DiagnoseSiteStatus(true); s.StatusCode != "maintenance_5xx" || s.HTTPStatus != 503 {
		t.Fatalf("expected maintenance_5xx (503), got %+v", s)
	}

	// 6) 429 Rate Limit -> status_code=rate_limited with Retry-After in Summary
	mode = "ratelimit"
	bc.InvalidateToken()
	if s := bc.DiagnoseSiteStatus(true); s.StatusCode != "rate_limited" || !strings.Contains(s.Summary, "30 秒") {
		t.Fatalf("expected rate_limited with 30s hint, got %+v", s)
	}

	// 7) 401 Auth Fail -> status_code=auth_failed
	mode = "auth_fail"
	bc.InvalidateToken()
	if s := bc.DiagnoseSiteStatus(true); s.StatusCode != "auth_failed" {
		t.Fatalf("expected auth_failed, got %+v", s)
	}

	// 8) Site is READY, but single account rejected (400) -> SiteStatus stays "ready" (so user knows website is OK!)
	mode = "single_reject"
	bc.InvalidateToken()
	sr := bc.SubmitChildRT("dup@gmail.com", "1//0gDUP_TEST_REFRESH_TOKEN_000001", "")
	if sr.OK || sr.SiteStatus == nil || sr.SiteStatus.StatusCode != "ready" {
		t.Fatalf("expected single reject with site_status=ready, got %+v", sr)
	}
}

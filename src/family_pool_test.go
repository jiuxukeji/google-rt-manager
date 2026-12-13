//go:build windows

package main

import (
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
	fm := newFamilyManager(v, pm, "")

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
	fm := newFamilyManager(v, pm, "")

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
	fm := newFamilyManager(v, pm, "")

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

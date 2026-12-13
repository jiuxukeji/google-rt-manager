//go:build windows

package main

import (
	"fmt"
	"math"
	"strings"
	"time"
)

type FamilyParentView struct {
	ID                     string                    `json:"id"`
	Email                  string                    `json:"email"`
	TierLabel              string                    `json:"tier_label"`
	Note                   string                    `json:"note"`
	MaxChildren            int                       `json:"max_children"`
	HasParentRT            bool                      `json:"has_parent_rt"`
	ParentRTPreview        string                    `json:"parent_rt_preview,omitempty"`
	Status                 string                    `json:"status"`
	AutoVerifyOnReset      bool                      `json:"auto_verify_on_reset"`
	ParentQuota5hPct       *float64                  `json:"parent_quota_5h_pct,omitempty"`
	ParentQuotaWeeklyPct   *float64                  `json:"parent_quota_weekly_pct,omitempty"`
	Next5hResetAt          string                    `json:"next_5h_reset_at,omitempty"`
	NextWeeklyResetAt      string                    `json:"next_weekly_reset_at,omitempty"`
	LastResetKind          string                    `json:"last_reset_kind,omitempty"`
	LastResetAt            string                    `json:"last_reset_at,omitempty"`
	VerifyStatus           string                    `json:"verify_status"`
	LastVerifyAt           string                    `json:"last_verify_at,omitempty"`
	LastVerifyTested       int                       `json:"last_verify_tested,omitempty"`
	LastVerifyUsable       int                       `json:"last_verify_usable,omitempty"`
	LastVerifyFailedModels []string                  `json:"last_verify_failed_models,omitempty"`
	LastVerifyDetail       string                    `json:"last_verify_detail,omitempty"`
	CycleRetiredChildren   int                       `json:"cycle_retired_children"`
	TotalRetiredChildren   int                       `json:"total_retired_children"`
	LastCheckAt            string                    `json:"last_check_at,omitempty"`
	CreatedAt              string                    `json:"created_at"`

	// Live aggregated runnable quota & disposable child slot stats (exact conservation: Consumed + Runnable = MaxChildren*100%)
	ActiveChildren         int                       `json:"active_children"`
	FreeChildSlots         int                       `json:"free_child_slots"`
	ConsumedThisCyclePct   float64                   `json:"consumed_this_cycle_pct"`
	ActiveRemainingPct     float64                   `json:"active_remaining_pct"`
	FreeSlotPotentialPct   float64                   `json:"free_slot_potential_pct"`
	TotalRunnablePct       float64                   `json:"total_runnable_pct"`
	EquivalentFullChildren float64                   `json:"equivalent_full_children"`
	CanAddMoreChildren     bool                      `json:"can_add_more_children"`
	NeedsResetVerify       bool                      `json:"needs_reset_verify"`
	ActionPrompt           string                    `json:"action_prompt"`
	Children               []PlatformPoolAccountView `json:"children"`
}

type FamilyOverview struct {
	OK                     bool               `json:"ok"`
	TotalParents           int                `json:"total_parents"`
	TotalMaxChildSlots     int                `json:"total_max_child_slots"`
	TotalActiveChildren    int                `json:"total_active_children"`
	TotalFreeChildSlots    int                `json:"total_free_child_slots"`
	TotalRunnablePct       float64            `json:"total_runnable_pct"`
	TotalEquivalentChilds  float64            `json:"total_equivalent_children"`
	PendingVerifyParents   int                `json:"pending_verify_parents"`
	ReadyToAddParents      int                `json:"ready_to_add_parents"`
	UnreadAlerts           int                `json:"unread_alerts"`
	Parents                []FamilyParentView `json:"parents"`
	Alerts                 []FamilyAlert      `json:"alerts"`
}

type FamilyManager struct {
	vault    *LocalVault
	pm       *PlatformManager
	cliProxy string

	// Testable hook for deterministic 29-model verification tests (nil in production -> calls agVerifyModelsLocal)
	verifyModelsHook func(rt, mode string) agVerifyModelsResult
}

func newFamilyManager(vault *LocalVault, pm *PlatformManager, cliProxy string) *FamilyManager {
	fm := &FamilyManager{
		vault:    vault,
		pm:       pm,
		cliProxy: cliProxy,
	}
	if pm != nil {
		pm.onChildRetired = fm.OnDisposableChildRetired
		pm.onPatrolTick = fm.CheckResetsNow
	}
	return fm
}

func round1(v float64) float64 {
	return math.Round(v*10) / 10
}

func round2(v float64) float64 {
	return math.Round(v*100) / 100
}

// ComputeParentView calculates exactly how much runnable quota remains for a parent account,
// how many disposable child slots are still open (out of 5), and the exact action prompt.
func (fm *FamilyManager) ComputeParentView(p FamilyParentAccount, allPool []PlatformPoolAccountView) FamilyParentView {
	maxC := p.MaxChildren
	if maxC < 1 {
		maxC = 5
	}
	cfg := fm.vault.GetPlatformConfig()
	minQ := cfg.MinQuotaPct

	var children []PlatformPoolAccountView
	activeCnt := 0
	activeRemPct := 0.0
	for _, a := range allPool {
		if a.ParentID != p.ID {
			continue
		}
		children = append(children, a)
		if a.State == "active" || a.State == "standby" {
			activeCnt++
			rem := 100.0
			if a.Quota5hPct != nil && *a.Quota5hPct < rem {
				rem = *a.Quota5hPct
			}
			if a.QuotaWeeklyPct != nil && *a.QuotaWeeklyPct < rem {
				rem = *a.QuotaWeeklyPct
			}
			if rem < 0 {
				rem = 0
			}
			activeRemPct += rem
		}
	}
	if children == nil {
		children = []PlatformPoolAccountView{}
	}

	cycleRetired := p.CycleRetiredChildren
	if cycleRetired < 0 {
		cycleRetired = 0
	}
	// Exact conservation law within a weekly cycle: MaxChildren = ActiveChildren + CycleRetiredChildren + FreeChildSlots
	freeSlots := maxC - activeCnt - cycleRetired
	if freeSlots < 0 {
		freeSlots = 0
	}
	consumedPct := float64(cycleRetired)*100.0 + (float64(activeCnt)*100.0 - activeRemPct)
	if consumedPct < 0 {
		consumedPct = 0
	}

	parentExhausted := p.Status != "active" ||
		(p.ParentQuotaWeeklyPct != nil && *p.ParentQuotaWeeklyPct <= minQ)

	freePotential := float64(freeSlots) * 100.0
	if parentExhausted {
		freePotential = 0
	}
	totalRunnable := activeRemPct + freePotential
	equiv := totalRunnable / 100.0

	needsVerify := p.VerifyStatus == "pending_verify"
	canAdd := p.Status == "active" && !parentExhausted && freeSlots > 0 && !needsVerify && p.VerifyStatus != "partial_fail"

	prompt := ""
	switch {
	case p.Status != "active":
		prompt = "母账号当前已暂停/停用，不分配新子账号。"
	case needsVerify:
		kLbl := "额度已重置"
		if p.LastResetKind == "weekly" {
			kLbl = "周额度已刷新"
		} else if p.LastResetKind == "5h" {
			kLbl = "5h 额度已重置"
		}
		prompt = fmt.Sprintf("🔔 检测到%s！请先点「验证全 29 模型」确认所有模型都能正常使用，通过后再增加子账号跑付！", kLbl)
	case p.VerifyStatus == "partial_fail":
		prompt = fmt.Sprintf("⚠ 上次全模型验证仅 %d/%d 可用（存在不可用模型），暂不建议盲目新增一次性子账号，请复检！", p.LastVerifyUsable, p.LastVerifyTested)
	case parentExhausted:
		prompt = "母账号本周共享额度已跑完，等待周额度刷新重置后系统将自动提醒验模型再加子号。"
	case freeSlots == 0 && activeCnt == 0:
		prompt = fmt.Sprintf("⏳ 本周期 %d/%d 个一次性子账号额度已全部跑完（已消耗 %.0f%%），等待 5h 重置或周额度刷新后系统将自动提醒验证 29 模型再开启新一轮跑付！", cycleRetired, maxC, consumedPct)
	case freeSlots > 0 && p.VerifyStatus == "all_ok":
		prompt = fmt.Sprintf("✅ 全 29/29 模型已验证通过！母账号还可跑约 %.0f%%（等效 %.2f 个子号），剩余 %d 个可加名额，请立即增加一次性子账号去做跑付！", totalRunnable, equiv, freeSlots)
	case freeSlots > 0:
		prompt = fmt.Sprintf("📢 母账号还可跑约 %.0f%%（等效 %.2f 个子号），本周期还可继续新增 %d 个一次性子账号去做跑付！", totalRunnable, equiv, freeSlots)
	default:
		prompt = fmt.Sprintf("当前 %d/%d 个在役子号正在跑付（本周期已用完 %d 个，在役还剩 %.0f%% 额度），待跑完下线后自动更新状态。", activeCnt, maxC, cycleRetired, activeRemPct)
	}

	return FamilyParentView{
		ID:                     p.ID,
		Email:                  p.Email,
		TierLabel:              p.TierLabel,
		Note:                   p.Note,
		MaxChildren:            maxC,
		HasParentRT:            p.ParentRT != "",
		ParentRTPreview:        p.ParentRTPreview,
		Status:                 p.Status,
		AutoVerifyOnReset:      p.AutoVerifyOnReset,
		ParentQuota5hPct:       p.ParentQuota5hPct,
		ParentQuotaWeeklyPct:   p.ParentQuotaWeeklyPct,
		Next5hResetAt:          p.Next5hResetAt,
		NextWeeklyResetAt:      p.NextWeeklyResetAt,
		LastResetKind:          p.LastResetKind,
		LastResetAt:            p.LastResetAt,
		VerifyStatus:           p.VerifyStatus,
		LastVerifyAt:           p.LastVerifyAt,
		LastVerifyTested:       p.LastVerifyTested,
		LastVerifyUsable:       p.LastVerifyUsable,
		LastVerifyFailedModels: p.LastVerifyFailedModels,
		LastVerifyDetail:       p.LastVerifyDetail,
		CycleRetiredChildren:   cycleRetired,
		TotalRetiredChildren:   p.TotalRetiredChildren,
		LastCheckAt:            p.LastCheckAt,
		CreatedAt:              p.CreatedAt,
		ActiveChildren:         activeCnt,
		FreeChildSlots:         freeSlots,
		ConsumedThisCyclePct:   round1(consumedPct),
		ActiveRemainingPct:     round1(activeRemPct),
		FreeSlotPotentialPct:   round1(freePotential),
		TotalRunnablePct:       round1(totalRunnable),
		EquivalentFullChildren: round2(equiv),
		CanAddMoreChildren:     canAdd,
		NeedsResetVerify:       needsVerify,
		ActionPrompt:           prompt,
		Children:               children,
	}
}

func (fm *FamilyManager) GetOverview() FamilyOverview {
	parents := fm.vault.ListFamilyParents()
	allPool := fm.vault.ListPlatformPool(false)
	alerts := fm.vault.ListFamilyAlerts(60)

	ov := FamilyOverview{
		OK:      true,
		Parents: make([]FamilyParentView, 0, len(parents)),
		Alerts:  alerts,
	}
	for _, p := range parents {
		pv := fm.ComputeParentView(p, allPool)
		ov.Parents = append(ov.Parents, pv)
		ov.TotalParents++
		ov.TotalMaxChildSlots += pv.MaxChildren
		ov.TotalActiveChildren += pv.ActiveChildren
		ov.TotalFreeChildSlots += pv.FreeChildSlots
		ov.TotalRunnablePct += pv.TotalRunnablePct
		if pv.NeedsResetVerify {
			ov.PendingVerifyParents++
		}
		if pv.CanAddMoreChildren {
			ov.ReadyToAddParents++
		}
	}
	ov.TotalRunnablePct = round1(ov.TotalRunnablePct)
	ov.TotalEquivalentChilds = round2(ov.TotalRunnablePct / 100.0)
	for _, a := range alerts {
		if !a.Acked {
			ov.UnreadAlerts++
		}
	}
	return ov
}

// SaveParent creates or updates a Family Parent Account and optionally inspects its ParentRT right away.
func (fm *FamilyManager) SaveParent(in FamilyParentAccount) (*FamilyParentView, error) {
	if in.ParentRT != "" && !strings.HasPrefix(strings.TrimSpace(in.ParentRT), "1//") {
		return nil, fmt.Errorf("母账号 RT 格式无效（必须以 1// 开头，若暂不绑定请留空）")
	}
	rec, created, err := fm.vault.UpsertFamilyParent(in)
	if err != nil {
		return nil, err
	}
	// If parent RT is provided, inspect its real quota & reset times immediately (non-fatal on network wobble)
	if rec.ParentRT != "" && fm.pm != nil {
		cfg := fm.vault.GetPlatformConfig()
		ins := fm.pm.inspectRT(rec.ParentRT, rec.Email, cfg.MinQuotaPct)
		if !ins.NetworkErr {
			updated, ok, _ := fm.vault.UpdateFamilyParent(rec.ID, func(p *FamilyParentAccount) {
				if ins.Email != "" && strings.TrimSpace(in.Email) == "" {
					p.Email = strings.ToLower(ins.Email)
				}
				if ins.Tier != "" && p.TierLabel == "" {
					p.TierLabel = ins.Tier
				}
				p.ParentQuota5hPct = ins.Quota5hPct
				p.ParentQuotaWeeklyPct = ins.QuotaWeekPct
				if ins.Quota5hReset != "" {
					p.Next5hResetAt = ins.Quota5hReset
				}
				if ins.QuotaWeekRes != "" {
					p.NextWeeklyResetAt = ins.QuotaWeekRes
				}
				p.LastCheckAt = time.Now().UTC().Format(time.RFC3339)
			})
			if ok && updated != nil {
				rec = *updated
			}
		}
	}

	view := fm.ComputeParentView(rec, fm.vault.ListPlatformPool(false))
	if created && view.CanAddMoreChildren {
		fm.vault.AddFamilyAlert(FamilyAlert{
			ParentID:    view.ID,
			ParentEmail: view.Email,
			AlertType:   "can_add_child",
			Severity:    "info",
			Title:       fmt.Sprintf("📢 新母账号已建档 · 还可新增 %d 个子账号跑付", view.FreeChildSlots),
			Message:     view.ActionPrompt,
			FreeSlots:   view.FreeChildSlots,
			RunnablePct: int(math.Round(view.TotalRunnablePct)),
		})
	}
	return &view, nil
}

type AddDisposableChildResult struct {
	OK           bool                      `json:"ok"`
	ParentID     string                    `json:"parent_id"`
	Added        int                       `json:"added"`
	Healthy      int                       `json:"healthy"`
	Failed       int                       `json:"failed"`
	Activated    int                       `json:"activated"`
	FreeSlots    int                       `json:"free_slots"`
	RunnablePct  float64                   `json:"runnable_pct"`
	ActionPrompt string                    `json:"action_prompt"`
	Items        []PlatformPoolAccountView `json:"items"`
	Error        string                    `json:"error,omitempty"`
}

// AddDisposableChildren verifies & adds one-shot disposable child RTs under a specific parent,
// automatically placing them on the Platform Pool (with Disposable=true so they NEVER cooldown-recover).
func (fm *FamilyManager) AddDisposableChildren(parentID, rawText, note string) AddDisposableChildResult {
	parent, ok := fm.vault.GetFamilyParent(strings.TrimSpace(parentID))
	if !ok {
		return AddDisposableChildResult{OK: false, Error: "母账号不存在"}
	}
	if parent.Status != "active" {
		return AddDisposableChildResult{OK: false, Error: "该母账号处于暂停/停用状态，请先启用"}
	}
	parsed := parseRTBatchText(rawText, note)
	if len(parsed) == 0 {
		return AddDisposableChildResult{OK: false, Error: "未识别到有效的 1// 子账号 RT"}
	}
	curView := fm.ComputeParentView(*parent, fm.vault.ListPlatformPool(false))
	if curView.FreeChildSlots <= 0 {
		return AddDisposableChildResult{
			OK:    false,
			Error: fmt.Sprintf("该母账号本周期 %d/%d 个一次性子账号配额已全部占满或跑完（在役 %d，本周期已耗 %d），请等待 5h/周额度刷新重置后再添加", curView.ActiveChildren+curView.CycleRetiredChildren, curView.MaxChildren, curView.ActiveChildren, curView.CycleRetiredChildren),
		}
	}
	if len(parsed) > curView.FreeChildSlots {
		parsed = parsed[:curView.FreeChildSlots]
	}

	cfg := fm.vault.GetPlatformConfig()
	res := AddDisposableChildResult{OK: true, ParentID: parent.ID}
	var latest5hReset, latestWeekReset string

	for _, in := range parsed {
		ins := fm.pm.inspectRT(in.RefreshToken, in.Email, cfg.MinQuotaPct)
		if ins.NetworkErr {
			res.Failed++
			res.Items = append(res.Items, PlatformPoolAccountView{
				ParentID:  parent.ID,
				Email:     in.Email,
				RTPreview: maskSecretStr(in.RefreshToken, 6, 4),
				State:     "network_error",
				LastError: ins.Error,
			})
			continue
		}
		// Disposable children NEVER stay in cooldown — if already depleted on arrival, mark exhausted!
		st := ins.State
		cdUntil := ""
		if st == "cooldown" {
			st = "exhausted"
		}
		if ins.Quota5hReset != "" {
			latest5hReset = ins.Quota5hReset
		}
		if ins.QuotaWeekRes != "" {
			latestWeekReset = ins.QuotaWeekRes
		}
		em := ins.Email
		if em == "" {
			em = in.Email
		}
		childNote := in.Note
		if childNote == "" {
			childNote = fmt.Sprintf("一次性子号[%s]", parent.Email)
		}
		acct, _, err := fm.vault.UpsertPlatformPoolAccount(PlatformPoolAccount{
			ParentID:         parent.ID,
			Disposable:       true,
			Email:            em,
			RefreshToken:     in.RefreshToken,
			Tier:             ins.Tier,
			Project:          ins.Project,
			Note:             childNote,
			State:            st,
			Quota5hPct:       ins.Quota5hPct,
			Quota5hReset:     ins.Quota5hReset,
			QuotaWeeklyPct:   ins.QuotaWeekPct,
			QuotaWeeklyReset: ins.QuotaWeekRes,
			CooldownUntil:    cdUntil,
			LastError:        ins.Error,
		})
		if err != nil {
			res.Failed++
			continue
		}
		if ins.AccessToken != "" && ins.OK {
			ttl := ins.ExpiresIn
			if ttl <= 120 {
				ttl = 3000
			}
			fm.pm.atMu.Lock()
			fm.pm.atCache[acct.ID] = cachedPlatformAT{
				AccessToken: ins.AccessToken,
				ExpiresAt:   time.Now().Add(time.Duration(ttl-180) * time.Second),
			}
			fm.pm.atMu.Unlock()
		}
		res.Added++
		if st == "standby" || st == "active" {
			res.Healthy++
		} else {
			res.Failed++
		}
		res.Items = append(res.Items, toPlatformPoolView(acct, false))
	}

	// Learn 5h/weekly reset timestamps from children if parent itself has no ParentRT
	if latest5hReset != "" || latestWeekReset != "" {
		_, _, _ = fm.vault.UpdateFamilyParent(parent.ID, func(p *FamilyParentAccount) {
			if p.Next5hResetAt == "" && latest5hReset != "" {
				p.Next5hResetAt = latest5hReset
			}
			if p.NextWeeklyResetAt == "" && latestWeekReset != "" {
				p.NextWeeklyResetAt = latestWeekReset
			}
		})
	}

	promoted, _, standbyLeft := fm.vault.RebalancePlatformSlots()
	res.Activated = len(promoted)
	if cfg.AuthDirEnabled && cfg.AuthDirPath != "" {
		_, _ = fm.pm.SyncAuthDir()
	}
	fm.vault.AppendPlatformEvent(PlatformSwapEvent{
		EventType:   "onboard",
		Reason:      fmt.Sprintf("母号 %s 新增 %d 个一次性子账号（健康 %d，自动上台子 %d）", parent.Email, res.Added, res.Healthy, res.Activated),
		StandbyLeft: standbyLeft,
	})

	// Recalculate parent remaining runnable quota & alert if still has free slots!
	if refreshed, ok := fm.vault.GetFamilyParent(parent.ID); ok {
		nv := fm.ComputeParentView(*refreshed, fm.vault.ListPlatformPool(false))
		res.FreeSlots = nv.FreeChildSlots
		res.RunnablePct = nv.TotalRunnablePct
		res.ActionPrompt = nv.ActionPrompt
		if nv.CanAddMoreChildren {
			fm.vault.AddFamilyAlert(FamilyAlert{
				ParentID:    nv.ID,
				ParentEmail: nv.Email,
				AlertType:   "can_add_child",
				Severity:    "info",
				Title:       fmt.Sprintf("📢 母号 %s 还有余量（还可新增 %d 个子账号跑付）", nv.Email, nv.FreeChildSlots),
				Message:     nv.ActionPrompt,
				FreeSlots:   nv.FreeChildSlots,
				RunnablePct: int(math.Round(nv.TotalRunnablePct)),
			})
		}
	}
	return res
}

// OnDisposableChildRetired is called automatically whenever a disposable child finishes quota or is banned/disabled.
// It permanently releases the parent's slot, updates consumed counters, and alerts the operator if more quota remains!
func (fm *FamilyManager) OnDisposableChildRetired(oldAcct *PlatformPoolAccount, reason string) {
	if oldAcct == nil || oldAcct.ParentID == "" {
		return
	}
	parent, ok, err := fm.vault.UpdateFamilyParent(oldAcct.ParentID, func(p *FamilyParentAccount) {
		p.CycleRetiredChildren++
		p.TotalRetiredChildren++
	})
	if err != nil || !ok || parent == nil {
		return
	}

	nv := fm.ComputeParentView(*parent, fm.vault.ListPlatformPool(false))
	if nv.CanAddMoreChildren {
		msg := fmt.Sprintf(
			"一次性子号 %s 已消耗下线（%s）。母号 %s 当前还可跑约 %.0f%%（等效 %.2f 个子号），现余 %d 个空位，可立即新增子账号继续跑付！",
			oldAcct.Email, reason, nv.Email, nv.TotalRunnablePct, nv.EquivalentFullChildren, nv.FreeChildSlots,
		)
		fm.vault.AddFamilyAlert(FamilyAlert{
			ParentID:    nv.ID,
			ParentEmail: nv.Email,
			AlertType:   "can_add_child",
			Severity:    "warn",
			Title:       fmt.Sprintf("🔥 一次性子号已跑完释放坑位 · 母号 %s 还可再加 %d 个子号跑付", nv.Email, nv.FreeChildSlots),
			Message:     msg,
			FreeSlots:   nv.FreeChildSlots,
			RunnablePct: int(math.Round(nv.TotalRunnablePct)),
		})
		if fm.pm != nil {
			fm.pm.fireWebhookAsync("family_can_add_child", 0, oldAcct, nil, msg, nv.FreeChildSlots)
		}
	} else {
		fm.vault.AddFamilyAlert(FamilyAlert{
			ParentID:    nv.ID,
			ParentEmail: nv.Email,
			AlertType:   "child_disposed",
			Severity:    "info",
			Title:       fmt.Sprintf("一次性子号 %s 已消耗淘汰（母号 %s）", oldAcct.Email, nv.Email),
			Message:     nv.ActionPrompt,
			FreeSlots:   nv.FreeChildSlots,
			RunnablePct: int(math.Round(nv.TotalRunnablePct)),
		})
	}
}

type FamilyResetCheckResult struct {
	OK           bool     `json:"ok"`
	Checked      int      `json:"checked"`
	ResetsFound  int      `json:"resets_found"`
	AutoVerified int      `json:"auto_verified"`
	ResetParents []string `json:"reset_parents"`
}

// CheckResetsNow scans all active parents for 5h quota resets or weekly quota refreshes
// (via BOTH timestamp crossing AND live quota jump detection), emitting `reset_verify_required` alerts!
func (fm *FamilyManager) CheckResetsNow() FamilyResetCheckResult {
	parents := fm.vault.ListFamilyParents()
	cfg := fm.vault.GetPlatformConfig()
	now := time.Now().UTC()
	out := FamilyResetCheckResult{OK: true}

	for _, p := range parents {
		if p.Status != "active" {
			continue
		}
		out.Checked++
		resetKind := ""

		// 1) Live ParentRT probe (if bound) -> detect real quota jump + capture fresh resetTime!
		var new5hPct, newWeekPct *float64
		var new5hReset, newWeekReset string
		probed := false
		if p.ParentRT != "" && fm.pm != nil {
			ins := fm.pm.inspectRT(p.ParentRT, p.Email, cfg.MinQuotaPct)
			if !ins.NetworkErr {
				probed = true
				new5hPct = ins.Quota5hPct
				newWeekPct = ins.QuotaWeekPct
				new5hReset = ins.Quota5hReset
				newWeekReset = ins.QuotaWeekRes
				if p.ParentQuotaWeeklyPct != nil && newWeekPct != nil && (*newWeekPct-*p.ParentQuotaWeeklyPct) >= 35.0 {
					resetKind = "weekly"
				} else if p.ParentQuota5hPct != nil && new5hPct != nil && (*new5hPct-*p.ParentQuota5hPct) >= 35.0 {
					resetKind = "5h"
				}
			}
		}

		// 2) Time-based reset detection using parsed time.Time (handles timezone/millisecond RFC3339 safely!)
		var lastResetTime time.Time
		if p.LastResetAt != "" {
			lastResetTime, _ = time.Parse(time.RFC3339, p.LastResetAt)
		}
		if resetKind == "" && p.NextWeeklyResetAt != "" {
			if tw, err := time.Parse(time.RFC3339, p.NextWeeklyResetAt); err == nil && !now.Before(tw) {
				if lastResetTime.IsZero() || lastResetTime.Before(tw) {
					resetKind = "weekly"
					if newWeekReset == "" {
						newWeekReset = tw.Add(7 * 24 * time.Hour).Format(time.RFC3339)
					}
				}
			}
		}
		if resetKind == "" && p.Next5hResetAt != "" {
			if t5, err := time.Parse(time.RFC3339, p.Next5hResetAt); err == nil && !now.Before(t5) {
				if lastResetTime.IsZero() || lastResetTime.Before(t5) {
					resetKind = "5h"
					if new5hReset == "" {
						new5hReset = t5.Add(5 * time.Hour).Format(time.RFC3339)
					}
				}
			}
		}

		if probed || resetKind != "" {
			nowISO := now.Format(time.RFC3339)
			_, _, _ = fm.vault.UpdateFamilyParent(p.ID, func(cur *FamilyParentAccount) {
				cur.LastCheckAt = nowISO
				if probed {
					cur.ParentQuota5hPct = new5hPct
					cur.ParentQuotaWeeklyPct = newWeekPct
				}
				if new5hReset != "" {
					cur.Next5hResetAt = new5hReset
				}
				if newWeekReset != "" {
					cur.NextWeeklyResetAt = newWeekReset
				}
				if resetKind != "" {
					cur.LastResetKind = resetKind
					cur.LastResetAt = nowISO
					cur.VerifyStatus = "pending_verify"
					if resetKind == "weekly" {
						cur.CycleRetiredChildren = 0
					}
				}
			})
		}

		if resetKind != "" {
			out.ResetsFound++
			out.ResetParents = append(out.ResetParents, p.Email)
			titleKind := "5h 额度已重置"
			if resetKind == "weekly" {
				titleKind = "周额度已刷新重置"
			}
			msg := fmt.Sprintf("母账号 %s 检测到【%s】！请立即验证全部 29 个模型是否都能正常使用；若全部可用即可马上增加一次性子账号继续跑付！", p.Email, titleKind)
			fm.vault.AddFamilyAlert(FamilyAlert{
				ParentID:    p.ID,
				ParentEmail: p.Email,
				AlertType:   "reset_verify_required",
				Severity:    "warn",
				Title:       fmt.Sprintf("🔔 [%s] %s 待验证全部 29 模型", titleKind, p.Email),
				Message:     msg,
			})
			if fm.pm != nil {
				fm.pm.fireWebhookAsync("family_reset_verify_required", 0, nil, nil, msg, 0)
			}
			if p.AutoVerifyOnReset {
				vr := fm.VerifyAllModelsForParent(p.ID, "")
				if vr.OK {
					out.AutoVerified++
				}
			}
		}
	}
	return out
}

// TriggerResetReminder lets an operator manually mark a parent as reset/weekly-refreshed
// (e.g., when they know their Google One billing/weekly window just rolled over) to run the verify gate!
func (fm *FamilyManager) TriggerResetReminder(parentID, resetKind string) (*FamilyParentView, error) {
	p, ok := fm.vault.GetFamilyParent(strings.TrimSpace(parentID))
	if !ok {
		return nil, fmt.Errorf("母账号不存在")
	}
	kind := strings.ToLower(strings.TrimSpace(resetKind))
	if kind != "5h" {
		kind = "weekly"
	}
	nowISO := time.Now().UTC().Format(time.RFC3339)
	updated, _, err := fm.vault.UpdateFamilyParent(p.ID, func(cur *FamilyParentAccount) {
		cur.LastResetKind = kind
		cur.LastResetAt = nowISO
		cur.VerifyStatus = "pending_verify"
		if kind == "weekly" {
			cur.CycleRetiredChildren = 0
		}
	})
	if err != nil {
		return nil, err
	}
	titleKind := "周额度刷新"
	if kind == "5h" {
		titleKind = "5h 额度重置"
	}
	msg := fmt.Sprintf("母账号 %s 已标记【%s】！请先点击「验证全部 29 模型」确认所有模型都能使用，全通过后再增加子账号跑付。", updated.Email, titleKind)
	fm.vault.AddFamilyAlert(FamilyAlert{
		ParentID:    updated.ID,
		ParentEmail: updated.Email,
		AlertType:   "reset_verify_required",
		Severity:    "warn",
		Title:       fmt.Sprintf("🔔 [%s] %s 请验证全部 29 模型", titleKind, updated.Email),
		Message:     msg,
	})
	v := fm.ComputeParentView(*updated, fm.vault.ListPlatformPool(false))
	return &v, nil
}

type FamilyVerifyResult struct {
	OK           bool                 `json:"ok"`
	ParentID     string               `json:"parent_id"`
	ParentEmail  string               `json:"parent_email"`
	AllUsable    bool                 `json:"all_usable"`
	Tested       int                  `json:"tested"`
	Usable       int                  `json:"usable"`
	FailedModels []string             `json:"failed_models"`
	FreeSlots    int                  `json:"free_slots"`
	RunnablePct  float64              `json:"runnable_pct"`
	ActionPrompt string               `json:"action_prompt"`
	Detail       agVerifyModelsResult `json:"detail"`
	Error        string               `json:"error,omitempty"`
}

// VerifyAllModelsForParent tests ALL 29 Antigravity models on the parent's RT (or a supplied/child RT).
// If ALL models pass (usable == tested), automatically unlocks the parent & alerts the user to add disposable child accounts!
func (fm *FamilyManager) VerifyAllModelsForParent(parentID, overrideRT string) FamilyVerifyResult {
	p, ok := fm.vault.GetFamilyParent(strings.TrimSpace(parentID))
	if !ok {
		return FamilyVerifyResult{OK: false, Error: "母账号不存在"}
	}
	rt := strings.TrimSpace(overrideRT)
	if rt == "" {
		rt = strings.TrimSpace(p.ParentRT)
	}
	if rt == "" {
		// Fallback: use any active or standby child RT under this parent to verify model availability
		for _, a := range fm.vault.ListPlatformPool(true) {
			if a.ParentID == p.ID && (a.State == "active" || a.State == "standby") && strings.HasPrefix(a.RefreshToken, "1//") {
				rt = a.RefreshToken
				break
			}
		}
	}
	if !strings.HasPrefix(rt, "1//") {
		return FamilyVerifyResult{
			OK:          false,
			ParentID:    p.ID,
			ParentEmail: p.Email,
			Error:       "请先为该母账号绑定母号 RT，或在下方临时填入任意一条该家庭组 RT 用于全量 29 模型验证",
		}
	}

	var vRes agVerifyModelsResult
	if fm.verifyModelsHook != nil {
		vRes = fm.verifyModelsHook(rt, "full")
	} else {
		vRes = agVerifyModelsLocal(rt, nil, "full", fm.cliProxy)
	}
	if !vRes.OK {
		errTxt := vRes.Error
		if errTxt == "" {
			errTxt = "29 模型验证调用失败"
		}
		_, _, _ = fm.vault.UpdateFamilyParent(p.ID, func(cur *FamilyParentAccount) {
			cur.VerifyStatus = "partial_fail"
			cur.LastVerifyAt = time.Now().UTC().Format(time.RFC3339)
			cur.LastVerifyDetail = errTxt
		})
		fm.vault.AddFamilyAlert(FamilyAlert{
			ParentID:    p.ID,
			ParentEmail: p.Email,
			AlertType:   "verify_failed",
			Severity:    "err",
			Title:       fmt.Sprintf("✗ 母号 %s 全模型验证失败", p.Email),
			Message:     errTxt,
		})
		return FamilyVerifyResult{OK: false, ParentID: p.ID, ParentEmail: p.Email, Error: errTxt, Detail: vRes}
	}

	var failed []string
	for _, r := range vRes.Results {
		if !r.OK {
			failed = append(failed, r.Model)
		}
	}
	allOK := vRes.Tested > 0 && vRes.Usable == vRes.Tested && len(failed) == 0
	newStatus := "partial_fail"
	if allOK {
		newStatus = "all_ok"
	}
	detailStr := fmt.Sprintf("全模型检测 %d/%d 可用", vRes.Usable, vRes.Tested)
	if vRes.PreconditionDetail != "" {
		detailStr += " · " + vRes.PreconditionDetail
	}

	updated, _, _ := fm.vault.UpdateFamilyParent(p.ID, func(cur *FamilyParentAccount) {
		cur.VerifyStatus = newStatus
		cur.LastVerifyAt = time.Now().UTC().Format(time.RFC3339)
		cur.LastVerifyTested = vRes.Tested
		cur.LastVerifyUsable = vRes.Usable
		cur.LastVerifyFailedModels = failed
		cur.LastVerifyDetail = detailStr
	})

	view := fm.ComputeParentView(*updated, fm.vault.ListPlatformPool(false))
	if allOK {
		msg := fmt.Sprintf(
			"✅ 母号 %s 全部 %d/%d 个模型均已验证可用！当前空余 %d 个一次性子账号位（还可跑约 %.0f%% / 等效 %.2f 个子号），请立即增加子账号去做跑付！",
			view.Email, vRes.Usable, vRes.Tested, view.FreeChildSlots, view.TotalRunnablePct, view.EquivalentFullChildren,
		)
		fm.vault.AddFamilyAlert(FamilyAlert{
			ParentID:    view.ID,
			ParentEmail: view.Email,
			AlertType:   "verified_ready_to_add",
			Severity:    "ok",
			Title:       fmt.Sprintf("✅ [%d/%d 全模型可用] 母号 %s 请立即增加子账号跑付！", vRes.Usable, vRes.Tested, view.Email),
			Message:     msg,
			FreeSlots:   view.FreeChildSlots,
			RunnablePct: int(math.Round(view.TotalRunnablePct)),
		})
		if fm.pm != nil {
			fm.pm.fireWebhookAsync("family_verified_ready", 0, nil, nil, msg, view.FreeChildSlots)
		}
	} else {
		previewFail := strings.Join(failed, ", ")
		if len(failed) > 5 {
			previewFail = strings.Join(failed[:5], ", ") + fmt.Sprintf(" 等共 %d 个模型", len(failed))
		}
		msg := fmt.Sprintf("⚠ 母号 %s 模型未全部可用（仅 %d/%d 通过），失败模型：%s。建议暂缓新增一次性子账号，避免浪费。", view.Email, vRes.Usable, vRes.Tested, previewFail)
		fm.vault.AddFamilyAlert(FamilyAlert{
			ParentID:    view.ID,
			ParentEmail: view.Email,
			AlertType:   "verify_failed",
			Severity:    "err",
			Title:       fmt.Sprintf("⚠ [%d/%d 未全通过] 母号 %s 存在不可用模型", vRes.Usable, vRes.Tested, view.Email),
			Message:     msg,
			FreeSlots:   view.FreeChildSlots,
			RunnablePct: int(math.Round(view.TotalRunnablePct)),
		})
		if fm.pm != nil {
			fm.pm.fireWebhookAsync("family_verify_failed", 0, nil, nil, msg, view.FreeChildSlots)
		}
	}

	return FamilyVerifyResult{
		OK:           true,
		ParentID:     view.ID,
		ParentEmail:  view.Email,
		AllUsable:    allOK,
		Tested:       vRes.Tested,
		Usable:       vRes.Usable,
		FailedModels: failed,
		FreeSlots:    view.FreeChildSlots,
		RunnablePct:  view.TotalRunnablePct,
		ActionPrompt: view.ActionPrompt,
		Detail:       vRes,
	}
}

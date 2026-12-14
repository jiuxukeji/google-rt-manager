//go:build windows

package main

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

type cachedPlatformAT struct {
	AccessToken string
	ExpiresAt   time.Time
}

type quotaSnapshot struct {
	HasData    bool
	Pct5h      *float64
	Reset5h    string
	PctWeekly  *float64
	ResetWeek  string
	RawBuckets int
}

type rtInspectResult struct {
	OK            bool
	NetworkErr    bool
	Email         string
	Tier          string
	Project       string
	State         string // standby|cooldown|exhausted|disabled|revoked|network_error
	Quota5hPct    *float64
	Quota5hReset  string
	QuotaWeekPct  *float64
	QuotaWeekRes  string
	CooldownUntil string
	Error         string
	AccessToken   string
	ExpiresIn     int
}

type chatCallOutcome struct {
	HTTPStatus        int
	Text              string
	PromptTokens      int
	CompletionTokens  int
	TotalTokens       int
	RemainingFcaQuota *float64
	ErrorMsg          string
}

type PlatformManager struct {
	vault    *LocalVault
	cliProxy string

	atMu    sync.Mutex
	atCache map[string]cachedPlatformAT

	rrCounter uint64
	stopCh    chan struct{}
	stopOnce  sync.Once

	patrolMu   sync.Mutex
	lastPatrol time.Time

	syncMu       sync.Mutex
	lastSyncDir  string
	lastSyncCnt  int
	lastSyncAt   string
	lastSyncErr  string

	// Family group integration callbacks (v3.2.0)
	onChildRetired func(oldAcct *PlatformPoolAccount, reason string)
	onPatrolTick   func() FamilyResetCheckResult

	// Testable hooks (nil in production -> uses real Google OAuth & Antigravity endpoints)
	inspectHook func(rt, hintEmail string, minQuotaPct float64) rtInspectResult
	refreshHook func(rt string) agRtToAtResult
	chatHook    func(acct PlatformPoolAccount, at, model, userMsg string, history []map[string]any) chatCallOutcome
}

func newPlatformManager(vault *LocalVault, cliProxy string) *PlatformManager {
	pm := &PlatformManager{
		vault:    vault,
		cliProxy: cliProxy,
		atCache:  make(map[string]cachedPlatformAT),
		stopCh:   make(chan struct{}),
	}
	return pm
}

func (pm *PlatformManager) Start() {
	if pm.vault == nil {
		return
	}
	// Initial rebalance + auth-dir sync on startup
	cfg := pm.vault.GetPlatformConfig()
	if cfg.Enabled {
		pm.vault.RebalancePlatformSlots()
		if cfg.AuthDirEnabled && cfg.AuthDirPath != "" {
			_, _ = pm.SyncAuthDir()
		}
	}
	go pm.patrolLoop()
}

func (pm *PlatformManager) Stop() {
	pm.stopOnce.Do(func() {
		close(pm.stopCh)
	})
}

func (pm *PlatformManager) patrolLoop() {
	ticker := time.NewTicker(10 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-pm.stopCh:
			return
		case <-ticker.C:
			cfg := pm.vault.GetPlatformConfig()
			bykeyCfg := pm.vault.GetBykeyConfigSecret()
			if !cfg.Enabled && !bykeyCfg.Enabled {
				continue
			}
			interval := time.Duration(cfg.PatrolIntervalSec) * time.Second
			if interval < 15*time.Second {
				interval = 15 * time.Second
			}
			pm.patrolMu.Lock()
			due := pm.lastPatrol.IsZero() || time.Since(pm.lastPatrol) >= interval
			pm.patrolMu.Unlock()
			if due {
				pm.PatrolNow()
			}
		}
	}
}

func (pm *PlatformManager) VerifyAPIKey(r *http.Request) bool {
	cfg := pm.vault.GetPlatformConfig()
	want := strings.TrimSpace(cfg.GatewayAPIKey)
	if want == "" {
		return false
	}
	got := ""
	auth := strings.TrimSpace(r.Header.Get("Authorization"))
	if len(auth) > 7 && strings.EqualFold(auth[:7], "Bearer ") {
		got = strings.TrimSpace(auth[7:])
	}
	if got == "" {
		got = strings.TrimSpace(r.Header.Get("X-API-Key"))
	}
	if got == "" || len(got) != len(want) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(got), []byte(want)) == 1
}

// ---------- Quota Summary Parser (5h vs Weekly exact split) ----------

func fetchQuotaMetricsLocal(client *http.Client, accessToken string) quotaSnapshot {
	var snap quotaSnapshot
	for _, base := range agQuotaEndpoints {
		st, raw, err := agPostJSON(client, base+"/v1internal:retrieveUserQuotaSummary", accessToken, map[string]any{})
		if err != nil || st < 200 || st >= 300 {
			continue
		}
		var d struct {
			Groups []struct {
				DisplayName string `json:"displayName"`
				Buckets     []struct {
					BucketID          string   `json:"bucketId"`
					Window            string   `json:"window"`
					RemainingFraction *float64 `json:"remainingFraction"`
					ResetTime         string   `json:"resetTime"`
				} `json:"buckets"`
			} `json:"groups"`
		}
		if json.Unmarshal(raw, &d) != nil {
			continue
		}
		for _, g := range d.Groups {
			for _, b := range g.Buckets {
				if b.RemainingFraction == nil {
					continue
				}
				snap.HasData = true
				snap.RawBuckets++
				pct := *b.RemainingFraction * 100.0
				if pct < 0 {
					pct = 0
				}
				if pct > 100 {
					pct = 100
				}
				tag := strings.ToLower(b.BucketID + " " + b.Window + " " + g.DisplayName)
				isWeekly := strings.Contains(tag, "week") || strings.Contains(tag, "7d") || strings.Contains(tag, "168h")
				is5h := strings.Contains(tag, "5h") || strings.Contains(tag, "five") || strings.Contains(tag, "hour") || strings.Contains(tag, "short")
				// Fallback heuristic based on resetTime distance if window label is opaque
				if !isWeekly && !is5h && b.ResetTime != "" {
					if rt, err := time.Parse(time.RFC3339, b.ResetTime); err == nil {
						if time.Until(rt) > 12*time.Hour {
							isWeekly = true
						} else {
							is5h = true
						}
					}
				}
				if isWeekly {
					if snap.PctWeekly == nil || pct < *snap.PctWeekly {
						val := pct
						snap.PctWeekly = &val
						snap.ResetWeek = b.ResetTime
					}
				} else {
					if snap.Pct5h == nil || pct < *snap.Pct5h {
						val := pct
						snap.Pct5h = &val
						snap.Reset5h = b.ResetTime
					}
				}
			}
		}
		if snap.HasData {
			break
		}
	}
	return snap
}

func (pm *PlatformManager) inspectRT(rt, hintEmail string, minQuotaPct float64) rtInspectResult {
	if pm.inspectHook != nil {
		return pm.inspectHook(rt, hintEmail, minQuotaPct)
	}
	rt = strings.TrimSpace(rt)
	if !strings.HasPrefix(rt, "1//") {
		return rtInspectResult{OK: false, State: "revoked", Error: "RT 格式无效（必须以 1// 开头）"}
	}
	var atRes agRtToAtResult
	if pm.refreshHook != nil {
		atRes = pm.refreshHook(rt)
	} else {
		atRes = agRtToAtLocal(rt, pm.cliProxy)
	}
	if !atRes.OK {
		// Never falsely mark an RT as revoked/disabled when Google was never reached (HTTPCode == 0)!
		if atRes.HTTPCode == 0 && !atRes.Revoked {
			msg := atRes.Error
			if atRes.Detail != "" {
				msg += " (" + atRes.Detail + ")"
			}
			return rtInspectResult{OK: false, NetworkErr: true, Email: strings.TrimSpace(hintEmail), State: "network_error", Error: msg}
		}
		st := "disabled"
		if atRes.Revoked {
			st = "revoked"
		}
		return rtInspectResult{OK: false, Email: strings.TrimSpace(hintEmail), State: st, Error: atRes.Error}
	}

	email := strings.TrimSpace(hintEmail)
	if uEm, _, _ := fetchGoogleEmailFromAT(atRes.AccessToken, pm.cliProxy); uEm != "" {
		email = uEm
	}

	client := newLocalOutboundHTTPClient(pm.cliProxy, 18*time.Second)
	prov := loadAndOnboardAntigravityLocal(client, atRes.AccessToken)
	tier := prov.Tier
	project := prov.Project
	if project == "" {
		project = "aicode-consumers"
	}

	// Detect disabled / 3501 / ineligible accounts immediately!
	if tier == "" && prov.IneligibleReason != "" {
		return rtInspectResult{
			OK:      false,
			Email:   email,
			Tier:    tier,
			Project: project,
			State:   "disabled",
			Error:   "账号不可用/受限: " + prov.IneligibleReason,
		}
	}

	q := fetchQuotaMetricsLocal(client, atRes.AccessToken)
	state := "standby"
	reason := ""
	cooldownUntil := ""
	if q.PctWeekly != nil && *q.PctWeekly <= minQuotaPct {
		state = "exhausted"
		reason = fmt.Sprintf("周额度已耗尽（剩余 %.1f%% ≤ %.1f%%）", *q.PctWeekly, minQuotaPct)
	} else if q.Pct5h != nil && *q.Pct5h <= minQuotaPct {
		state = "cooldown"
		cooldownUntil = q.Reset5h
		if cooldownUntil == "" {
			cooldownUntil = time.Now().UTC().Add(5 * time.Hour).Format(time.RFC3339)
		}
		reason = fmt.Sprintf("5h 额度已耗尽（剩余 %.1f%% ≤ %.1f%%），冷却至 %s 后自动回池", *q.Pct5h, minQuotaPct, cooldownUntil)
	}

	return rtInspectResult{
		OK:            state == "standby",
		Email:         email,
		Tier:          tier,
		Project:       project,
		State:         state,
		Quota5hPct:    q.Pct5h,
		Quota5hReset:  q.Reset5h,
		QuotaWeekPct:  q.PctWeekly,
		QuotaWeekRes:  q.ResetWeek,
		CooldownUntil: cooldownUntil,
		Error:         reason,
		AccessToken:   atRes.AccessToken,
		ExpiresIn:     atRes.ExpiresIn,
	}
}

func (pm *PlatformManager) getFreshAT(acct PlatformPoolAccount, forceRefresh bool) (string, int, agRtToAtResult) {
	if !forceRefresh {
		pm.atMu.Lock()
		c, ok := pm.atCache[acct.ID]
		pm.atMu.Unlock()
		if ok && c.AccessToken != "" && time.Now().Before(c.ExpiresAt) {
			return c.AccessToken, int(time.Until(c.ExpiresAt).Seconds()), agRtToAtResult{OK: true, AccessToken: c.AccessToken}
		}
	}
	var res agRtToAtResult
	if pm.refreshHook != nil {
		res = pm.refreshHook(acct.RefreshToken)
	} else {
		res = agRtToAtLocal(acct.RefreshToken, pm.cliProxy)
	}
	if !res.OK {
		return "", 0, res
	}
	ttl := res.ExpiresIn
	if ttl <= 120 {
		ttl = 3000
	}
	pm.atMu.Lock()
	pm.atCache[acct.ID] = cachedPlatformAT{
		AccessToken: res.AccessToken,
		ExpiresAt:   time.Now().Add(time.Duration(ttl-180) * time.Second),
	}
	pm.atMu.Unlock()
	return res.AccessToken, res.ExpiresIn, res
}

func (pm *PlatformManager) invalidateAT(id string) {
	pm.atMu.Lock()
	delete(pm.atCache, id)
	pm.atMu.Unlock()
}

// ---------- Batch RT Parsing & Direct Onboarding ----------

type parsedRTInput struct {
	Email        string
	RefreshToken string
	Note         string
	ProxyURL     string
}

var rtTokenRe = regexp.MustCompile(`1//[A-Za-z0-9_\-\.]+`)

func parseRTBatchText(rawText, defaultNote string) []parsedRTInput {
	trimmed := strings.TrimSpace(rawText)
	if trimmed == "" {
		return nil
	}
	seen := map[string]bool{}
	var out []parsedRTInput
	addOne := func(email, rt, note, proxyURL string) {
		rt = strings.TrimSpace(rt)
		if !strings.HasPrefix(rt, "1//") || len(rt) < 20 || seen[rt] {
			return
		}
		seen[rt] = true
		if note == "" {
			note = defaultNote
		}
		out = append(out, parsedRTInput{
			Email:        strings.ToLower(strings.TrimSpace(email)),
			RefreshToken: rt,
			Note:         strings.TrimSpace(note),
			ProxyURL:     strings.TrimSpace(proxyURL),
		})
	}

	extractJSONObj := func(m map[string]any) {
		rt, _ := m["refresh_token"].(string)
		if rt == "" {
			rt, _ = m["rt"].(string)
		}
		em, _ := m["email"].(string)
		nt, _ := m["note"].(string)
		px, _ := m["proxy_url"].(string)
		if px == "" {
			px, _ = m["proxyUrl"].(string)
		}
		if px == "" {
			px, _ = m["proxy"].(string)
		}
		addOne(em, rt, nt, px)
	}

	// 1) Support direct JSON array or single CLIProxyAPI / agy.bykey.ai JSON object!
	if strings.HasPrefix(trimmed, "[") || strings.HasPrefix(trimmed, "{") {
		if strings.HasPrefix(trimmed, "[") {
			var arr []map[string]any
			if json.Unmarshal([]byte(trimmed), &arr) == nil {
				for _, m := range arr {
					extractJSONObj(m)
				}
				if len(out) > 0 {
					return out
				}
			}
		} else {
			var obj map[string]any
			if json.Unmarshal([]byte(trimmed), &obj) == nil {
				extractJSONObj(obj)
				if len(out) > 0 {
					return out
				}
			}
		}
	}

	// 2) Line-by-line parser: NDJSON (`{"email":...,"refresh_token":"1//...","proxy_url":...}`),
	//    `1//...`, `email----1//...`, `email|1//...`, `email 1//...`, `email----note----1//...`
	for _, line := range strings.Split(trimmed, "\n") {
		ln := strings.TrimSpace(line)
		if ln == "" || strings.HasPrefix(ln, "#") || strings.HasPrefix(ln, "//") {
			continue
		}
		if strings.HasPrefix(ln, "{") {
			var obj map[string]any
			if json.Unmarshal([]byte(strings.TrimSuffix(ln, ",")), &obj) == nil {
				extractJSONObj(obj)
				continue
			}
		}
		m := rtTokenRe.FindString(ln)
		if m == "" {
			continue
		}
		rest := strings.TrimSpace(strings.Replace(ln, m, " ", 1))
		email := ""
		note := ""
		proxyURL := ""
		parts := regexp.MustCompile(`[\s\|,;]+|----+`).Split(rest, -1)
		for _, p := range parts {
			p = strings.TrimSpace(strings.Trim(p, `":'`))
			if p == "" {
				continue
			}
			lowP := strings.ToLower(p)
			if proxyURL == "" && (strings.HasPrefix(lowP, "http://") || strings.HasPrefix(lowP, "https://") || strings.HasPrefix(lowP, "socks5://") || strings.HasPrefix(lowP, "socks5h://")) {
				proxyURL = p
			} else if email == "" && strings.Contains(p, "@") {
				email = p
			} else if note == "" && len(p) <= 60 {
				note = p
			}
		}
		addOne(email, m, note, proxyURL)
	}
	return out
}

type OnboardSummary struct {
	OK          bool                      `json:"ok"`
	Total       int                       `json:"total"`
	Added       int                       `json:"added"`
	Updated     int                       `json:"updated"`
	Healthy     int                       `json:"healthy"`
	Cooldown    int                       `json:"cooldown"`
	Failed      int                       `json:"failed"`
	Activated   int                       `json:"activated"`
	StandbyLeft int                       `json:"standby_left"`
	Items       []PlatformPoolAccountView `json:"items"`
}

func (pm *PlatformManager) OnboardRTs(rawText, defaultNote string) OnboardSummary {
	parsed := parseRTBatchText(rawText, defaultNote)
	if len(parsed) == 0 {
		return OnboardSummary{OK: false}
	}
	cfg := pm.vault.GetPlatformConfig()
	inspected := make([]rtInspectResult, len(parsed))
	var wg sync.WaitGroup
	sem := make(chan struct{}, 5)

	// 1) Inspect all RTs concurrently (up to 5 workers)
	for i, item := range parsed {
		wg.Add(1)
		go func(idx int, in parsedRTInput) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			inspected[idx] = pm.inspectRT(in.RefreshToken, in.Email, cfg.MinQuotaPct)
		}(i, item)
	}
	wg.Wait()

	// 2) Persist in exact input order so Slot #1..N deterministically follow pasted priority!
	sum := OnboardSummary{OK: true, Total: len(parsed)}
	for i, in := range parsed {
		ins := inspected[i]
		if ins.NetworkErr {
			// Do not insert or overwrite valid pool accounts as dead on transient proxy outage!
			sum.Failed++
			sum.Items = append(sum.Items, PlatformPoolAccountView{
				Email:     in.Email,
				RTPreview: maskSecretStr(in.RefreshToken, 6, 4),
				State:     "network_error",
				LastError: ins.Error,
			})
			continue
		}
		em := ins.Email
		if em == "" {
			em = in.Email
		}
		acct, created, err := pm.vault.UpsertPlatformPoolAccount(PlatformPoolAccount{
			Email:            em,
			RefreshToken:     in.RefreshToken,
			Tier:             ins.Tier,
			Project:          ins.Project,
			Note:             in.Note,
			State:            ins.State,
			Quota5hPct:       ins.Quota5hPct,
			Quota5hReset:     ins.Quota5hReset,
			QuotaWeeklyPct:   ins.QuotaWeekPct,
			QuotaWeeklyReset: ins.QuotaWeekRes,
			CooldownUntil:    ins.CooldownUntil,
			LastError:        ins.Error,
		})
		if err != nil {
			sum.Failed++
			continue
		}
		if ins.AccessToken != "" && ins.OK {
			ttl := ins.ExpiresIn
			if ttl <= 120 {
				ttl = 3000
			}
			pm.atMu.Lock()
			pm.atCache[acct.ID] = cachedPlatformAT{
				AccessToken: ins.AccessToken,
				ExpiresAt:   time.Now().Add(time.Duration(ttl-180) * time.Second),
			}
			pm.atMu.Unlock()
		}
		if created {
			sum.Added++
		} else {
			sum.Updated++
		}
		switch acct.State {
		case "standby", "active":
			sum.Healthy++
		case "cooldown":
			sum.Cooldown++
		default:
			sum.Failed++
		}
		sum.Items = append(sum.Items, toPlatformPoolView(acct, false))
	}

	promoted, _, standbyLeft := pm.vault.RebalancePlatformSlots()
	sum.Activated = len(promoted)
	sum.StandbyLeft = standbyLeft

	pm.vault.AppendPlatformEvent(PlatformSwapEvent{
		EventType:   "onboard",
		Reason:      fmt.Sprintf("批量导入 %d 条 RT：可用 %d，冷却 %d，失效 %d，自动顶上 %d 个槽位", sum.Total, sum.Healthy, sum.Cooldown, sum.Failed, sum.Activated),
		StandbyLeft: standbyLeft,
	})
	if cfg.AuthDirEnabled && cfg.AuthDirPath != "" {
		_, _ = pm.SyncAuthDir()
	}
	for _, p := range promoted {
		pm.fireWebhookAsync("activate", p.SlotIndex, nil, &p, "新号自动上线", standbyLeft)
	}
	return sum
}

func (pm *PlatformManager) SyncFromLocalAccounts() OnboardSummary {
	list := pm.vault.ListAccounts(false)
	var lines []string
	for _, v := range list {
		if v.Status == "revoked" || v.Deleted {
			continue
		}
		if full, ok := pm.vault.GetAccount(v.ID); ok && strings.HasPrefix(full.RefreshToken, "1//") {
			note := full.TierTag
			if note == "" {
				note = full.Note
			}
			lines = append(lines, fmt.Sprintf("%s----%s----%s", full.Email, note, full.RefreshToken))
		}
	}
	if len(lines) == 0 {
		return OnboardSummary{OK: true, Total: 0}
	}
	return pm.OnboardRTs(strings.Join(lines, "\n"), "")
}

// ---------- Patrol & Automatic Failover / Cooldown Recovery ----------

type PatrolSummary struct {
	OK          bool `json:"ok"`
	Checked     int  `json:"checked"`
	Healthy     int  `json:"healthy"`
	Swapped     int  `json:"swapped"`
	Recovered   int  `json:"recovered"`
	Promoted    int  `json:"promoted"`
	StandbyLeft int  `json:"standby_left"`
}

func (pm *PlatformManager) RetireAndSwap(id, newState, reason, cooldownUntil string) (*PlatformPoolAccount, *PlatformPoolAccount, int, error) {
	pm.invalidateAT(id)
	// Disposable one-shot child accounts NEVER enter 5h cooldown recovery — once spent they retire permanently!
	wasRunning := false
	if cur, ok := pm.vault.GetPlatformPoolSecret(id); ok {
		wasRunning = cur.State == "active" || cur.State == "standby"
		if cur.Disposable && newState == "cooldown" {
			newState = "exhausted"
			cooldownUntil = ""
			if !strings.Contains(reason, "一次性") {
				reason = reason + "（一次性子号不回池，已释放母号坑位）"
			}
		}
	}
	oldAcct, newAcct, standbyLeft, err := pm.vault.RetireAndSwapPlatformAccount(id, newState, reason, cooldownUntil)
	if err != nil {
		return oldAcct, newAcct, standbyLeft, err
	}
	// Idempotent: only count disposable child consumption on first transition from running -> retired!
	if wasRunning && oldAcct != nil && oldAcct.Disposable && oldAcct.ParentID != "" && newState != "standby" && pm.onChildRetired != nil {
		pm.onChildRetired(oldAcct, reason)
	}
	cfg := pm.vault.GetPlatformConfig()
	if cfg.AuthDirEnabled && cfg.AuthDirPath != "" {
		_, _ = pm.SyncAuthDir()
	}
	slotIdx := 0
	if newAcct != nil {
		slotIdx = newAcct.SlotIndex
	}
	evType := newState
	if newAcct != nil {
		evType = "swap"
	}
	pm.fireWebhookAsync(evType, slotIdx, oldAcct, newAcct, reason, standbyLeft)
	if standbyLeft <= cfg.LowStockThreshold {
		pm.fireWebhookAsync("low_stock", 0, nil, nil, fmt.Sprintf("热备库存仅剩 %d 个 RT", standbyLeft), standbyLeft)
	}
	return oldAcct, newAcct, standbyLeft, nil
}

func (pm *PlatformManager) PatrolNow() PatrolSummary {
	pm.patrolMu.Lock()
	pm.lastPatrol = time.Now()
	pm.patrolMu.Unlock()

	cfg := pm.vault.GetPlatformConfig()
	var sum PatrolSummary
	sum.OK = true
	now := time.Now().UTC()

	// 1) Recover 5h-cooldown accounts whose resetTime has passed!
	if cfg.AutoRecover5h {
		all := pm.vault.ListPlatformPool(false)
		for _, a := range all {
			if a.State != "cooldown" || a.CooldownUntil == "" || a.Disposable {
				continue
			}
			tReset, err := time.Parse(time.RFC3339, a.CooldownUntil)
			if err != nil || now.Before(tReset) {
				continue
			}
			full, ok := pm.vault.GetPlatformPoolSecret(a.ID)
			if !ok {
				continue
			}
			ins := pm.inspectRT(full.RefreshToken, full.Email, cfg.MinQuotaPct)
			if ins.NetworkErr {
				continue
			}
			if ins.State == "standby" {
				_, _, _ = pm.vault.UpdatePlatformPoolAccount(full.ID, func(p *PlatformPoolAccount) {
					p.State = "standby"
					p.CooldownUntil = ""
					p.LastError = ""
					p.Quota5hPct = ins.Quota5hPct
					p.Quota5hReset = ins.Quota5hReset
					p.QuotaWeeklyPct = ins.QuotaWeekPct
					p.QuotaWeeklyReset = ins.QuotaWeekRes
					p.LastCheckAt = time.Now().UTC().Format(time.RFC3339)
				})
				sum.Recovered++
				pm.vault.AppendPlatformEvent(PlatformSwapEvent{
					EventType:   "recovered",
					NewEmail:    full.Email,
					Reason:      "5h 冷却已到期，额度恢复并自动回到热备池",
					StandbyLeft: pm.countStandby(),
				})
				pm.fireWebhookAsync("recovered", 0, nil, full, "5h 冷却恢复回池", pm.countStandby())
			} else if ins.State == "cooldown" && ins.CooldownUntil != "" {
				_, _, _ = pm.vault.UpdatePlatformPoolAccount(full.ID, func(p *PlatformPoolAccount) {
					p.CooldownUntil = ins.CooldownUntil
					p.Quota5hPct = ins.Quota5hPct
					p.LastCheckAt = time.Now().UTC().Format(time.RFC3339)
				})
			} else if ins.State == "revoked" || ins.State == "disabled" || ins.State == "exhausted" {
				_, _, _ = pm.vault.UpdatePlatformPoolAccount(full.ID, func(p *PlatformPoolAccount) {
					p.State = ins.State
					p.CooldownUntil = ""
					p.LastError = ins.Error
					p.LastCheckAt = time.Now().UTC().Format(time.RFC3339)
				})
			}
		}
	}

	// 2) Ensure slots are balanced before active patrol
	promoted1, _, _ := pm.vault.RebalancePlatformSlots()
	sum.Promoted += len(promoted1)

	// 3) Inspect all active accounts concurrently (up to 5)
	actives := pm.vault.ListActivePlatformSecrets()
	var wg sync.WaitGroup
	sem := make(chan struct{}, 5)
	var mu sync.Mutex
	for _, acct := range actives {
		wg.Add(1)
		go func(a PlatformPoolAccount) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			ins := pm.inspectRT(a.RefreshToken, a.Email, cfg.MinQuotaPct)
			mu.Lock()
			sum.Checked++
			mu.Unlock()

			if ins.NetworkErr {
				// Transient proxy/VPN outage: NEVER falsely retire healthy active RTs!
				_, _, _ = pm.vault.UpdatePlatformPoolAccount(a.ID, func(p *PlatformPoolAccount) {
					p.LastError = "网络波动（保留在役不误杀）: " + ins.Error
					p.LastCheckAt = time.Now().UTC().Format(time.RFC3339)
				})
				return
			}
			if ins.State == "standby" {
				_, _, _ = pm.vault.UpdatePlatformPoolAccount(a.ID, func(p *PlatformPoolAccount) {
					if ins.Email != "" {
						p.Email = ins.Email
					}
					if ins.Tier != "" {
						p.Tier = ins.Tier
					}
					if ins.Project != "" {
						p.Project = ins.Project
					}
					p.Quota5hPct = ins.Quota5hPct
					p.Quota5hReset = ins.Quota5hReset
					p.QuotaWeeklyPct = ins.QuotaWeekPct
					p.QuotaWeeklyReset = ins.QuotaWeekRes
					p.LastError = ""
					p.LastCheckAt = time.Now().UTC().Format(time.RFC3339)
				})
				mu.Lock()
				sum.Healthy++
				mu.Unlock()
				return
			}

			// Active account is exhausted / cooldown / disabled / revoked -> IMMEDIATELY retire & swap!
			_, _, _ = pm.vault.UpdatePlatformPoolAccount(a.ID, func(p *PlatformPoolAccount) {
				p.Quota5hPct = ins.Quota5hPct
				p.Quota5hReset = ins.Quota5hReset
				p.QuotaWeeklyPct = ins.QuotaWeekPct
				p.QuotaWeeklyReset = ins.QuotaWeekRes
			})
			_, newAcct, _, err := pm.RetireAndSwap(a.ID, ins.State, ins.Error, ins.CooldownUntil)
			if err == nil {
				mu.Lock()
				if newAcct != nil {
					sum.Swapped++
				}
				mu.Unlock()
			}
		}(acct)
	}
	wg.Wait()

	promoted2, _, standbyLeft := pm.vault.RebalancePlatformSlots()
	sum.Promoted += len(promoted2)
	sum.StandbyLeft = standbyLeft
	if (sum.Promoted > 0 || sum.Swapped > 0) && cfg.AuthDirEnabled && cfg.AuthDirPath != "" {
		_, _ = pm.SyncAuthDir()
	}
	if pm.onPatrolTick != nil {
		pm.onPatrolTick()
	}
	return sum
}

func (pm *PlatformManager) countStandby() int {
	n := 0
	for _, a := range pm.vault.ListPlatformPool(false) {
		if a.State == "standby" {
			n++
		}
	}
	return n
}

// ---------- CLIProxyAPI / Auth-Dir Hot-Replacement ----------

var unsafeFileRe = regexp.MustCompile(`[^A-Za-z0-9@\._\-]+`)

func validateSafeAuthDir(rawPath string) (string, error) {
	p := strings.TrimSpace(rawPath)
	if p == "" {
		return "", fmt.Errorf("未配置目录路径")
	}
	clean := filepath.Clean(p)
	if !filepath.IsAbs(clean) {
		return "", fmt.Errorf("目录路径必须为绝对路径（例如 C:\\cliproxy\\auths）")
	}
	// Block drive root (e.g. C:\) and system directories
	vol := filepath.VolumeName(clean)
	if clean == vol+`\` || clean == vol {
		return "", fmt.Errorf("禁止使用磁盘根目录作为热替换目录")
	}
	low := strings.ToLower(clean)
	for _, blocked := range []string{`\windows`, `\program files`, `\program files (x86)`, `\system32`} {
		if strings.HasPrefix(low, strings.ToLower(vol)+blocked) {
			return "", fmt.Errorf("安全拦截：禁止写入系统目录 %s", clean)
		}
	}
	if fi, err := os.Lstat(clean); err == nil && fi.Mode()&os.ModeSymlink != 0 {
		return "", fmt.Errorf("安全拦截：禁止写入符号链接目录")
	}
	return clean, nil
}

func (pm *PlatformManager) SyncAuthDir() (int, error) {
	pm.syncMu.Lock()
	defer pm.syncMu.Unlock()
	cfg := pm.vault.GetPlatformConfig()
	if !cfg.AuthDirEnabled || strings.TrimSpace(cfg.AuthDirPath) == "" {
		return 0, nil
	}
	dir, err := validateSafeAuthDir(cfg.AuthDirPath)
	if err != nil {
		pm.lastSyncErr = err.Error()
		return 0, err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		pm.lastSyncErr = err.Error()
		return 0, err
	}

	actives := pm.vault.ListActivePlatformSecrets()
	sort.Slice(actives, func(i, j int) bool { return actives[i].SlotIndex < actives[j].SlotIndex })

	keepFiles := map[string]bool{}
	now := time.Now().UTC().Format(time.RFC3339)
	written := 0
	for _, a := range actives {
		safeEmail := unsafeFileRe.ReplaceAllString(a.Email, "_")
		if len(safeEmail) > 64 {
			safeEmail = safeEmail[:64]
		}
		fname := fmt.Sprintf("kp_slot_%02d_%s.json", a.SlotIndex, safeEmail)
		keepFiles[strings.ToLower(fname)] = true

		cid, csec := getActiveOAuthClient()
		payload := map[string]any{
			"type":          "antigravity",
			"email":         a.Email,
			"refresh_token": a.RefreshToken,
			"client_id":     cid,
			"client_secret": csec,
			"tier":          a.Tier,
			"project":       a.Project,
			"slot":          a.SlotIndex,
			"note":          a.Note,
			"updated_at":    now,
		}
		raw, _ := json.MarshalIndent(payload, "", "  ")
		fullPath := filepath.Join(dir, fname)
		tmpPath := fmt.Sprintf("%s.%d.tmp", fullPath, time.Now().UnixNano())
		if wErr := os.WriteFile(tmpPath, raw, 0o600); wErr != nil {
			pm.lastSyncErr = wErr.Error()
			return written, wErr
		}
		if rErr := os.Rename(tmpPath, fullPath); rErr != nil {
			_ = os.Remove(fullPath)
			if rErr2 := os.Rename(tmpPath, fullPath); rErr2 != nil {
				_ = os.Remove(tmpPath)
				pm.lastSyncErr = rErr2.Error()
				return written, rErr2
			}
		}
		written++
	}

	// Remove stale kp_slot_*.json files (NEVER touches any unrelated files!)
	if entries, err := os.ReadDir(dir); err == nil {
		for _, e := range entries {
			if e.IsDir() {
				continue
			}
			name := e.Name()
			low := strings.ToLower(name)
			if strings.HasPrefix(low, "kp_slot_") && strings.HasSuffix(low, ".json") && !keepFiles[low] {
				_ = os.Remove(filepath.Join(dir, name))
			}
		}
	}

	pm.lastSyncDir = dir
	pm.lastSyncCnt = written
	pm.lastSyncAt = now
	pm.lastSyncErr = ""
	return written, nil
}

// ---------- Webhook Event Pusher ----------

func validateWebhookURL(raw string) error {
	s := strings.TrimSpace(raw)
	if s == "" {
		return nil
	}
	u, err := url.Parse(s)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return fmt.Errorf("Webhook URL 必须为合法的 http:// 或 https:// 地址")
	}
	host := strings.TrimSpace(u.Hostname())
	if ip := net.ParseIP(host); ip != nil {
		if ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified() {
			return fmt.Errorf("安全拦截：Webhook 禁止访问云元数据或链路本地地址 (%s)", host)
		}
	}
	return nil
}

func (pm *PlatformManager) fireWebhookAsync(eventType string, slotIndex int, oldAcct, newAcct *PlatformPoolAccount, reason string, standbyLeft int) {
	cfg := pm.vault.GetPlatformConfig()
	target := strings.TrimSpace(cfg.WebhookURL)
	if target == "" || validateWebhookURL(target) != nil {
		return
	}
	payload := map[string]any{
		"event":        eventType,
		"at":           time.Now().UTC().Format(time.RFC3339),
		"slot_index":   slotIndex,
		"reason":       reason,
		"standby_left": standbyLeft,
	}
	if oldAcct != nil {
		payload["old_account"] = map[string]any{
			"id":    oldAcct.ID,
			"email": oldAcct.Email,
			"state": oldAcct.State,
		}
	}
	if newAcct != nil {
		na := map[string]any{
			"id":         newAcct.ID,
			"email":      newAcct.Email,
			"slot_index": newAcct.SlotIndex,
			"tier":       newAcct.Tier,
			"project":    newAcct.Project,
			"rt_preview": newAcct.RTPreview,
		}
		if cfg.WebhookIncludeRT {
			cid, csec := getActiveOAuthClient()
			na["refresh_token"] = newAcct.RefreshToken
			na["client_id"] = cid
			na["client_secret"] = csec
		}
		payload["new_account"] = na
	}
	body, _ := json.Marshal(payload)
	secret := cfg.WebhookSecret

	go func() {
		client := &http.Client{Timeout: 8 * time.Second}
		req, err := http.NewRequest(http.MethodPost, target, bytes.NewReader(body))
		if err != nil {
			return
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("User-Agent", "KeyPulse-PlatformPool/3.1")
		req.Header.Set("X-KeyPulse-Event", eventType)
		if secret != "" {
			mac := hmac.New(sha256.New, []byte(secret))
			mac.Write(body)
			req.Header.Set("X-KeyPulse-Signature", "sha256="+hex.EncodeToString(mac.Sum(nil)))
		}
		resp, err := client.Do(req)
		if err == nil {
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4<<10))
			_ = resp.Body.Close()
		}
	}()
}

// ---------- OpenAI-Compatible Auto-Failover Gateway (/v1/models, /v1/chat/completions) ----------

func extractOpenAITextContent(v any) string {
	switch c := v.(type) {
	case string:
		return c
	case []any:
		var parts []string
		for _, item := range c {
			if m, ok := item.(map[string]any); ok {
				if t, ok := m["text"].(string); ok && t != "" {
					parts = append(parts, t)
				}
			}
		}
		return strings.Join(parts, "\n")
	default:
		return ""
	}
}

func convertOpenAIMessages(msgs []map[string]any) (userMessage string, history []map[string]any) {
	var sysParts []string
	type turn struct {
		role string
		text string
	}
	var conv []turn
	for _, m := range msgs {
		role := strings.ToLower(strings.TrimSpace(fmt.Sprintf("%v", m["role"])))
		txt := strings.TrimSpace(extractOpenAITextContent(m["content"]))
		if txt == "" {
			continue
		}
		if role == "system" || role == "developer" {
			sysParts = append(sysParts, txt)
		} else {
			conv = append(conv, turn{role: role, text: txt})
		}
	}
	if len(conv) == 0 {
		userMessage = strings.Join(sysParts, "\n")
		return
	}
	last := conv[len(conv)-1]
	userMessage = last.text
	if len(sysParts) > 0 {
		userMessage = "[System Instructions]\n" + strings.Join(sysParts, "\n") + "\n\n" + userMessage
	}
	for _, t := range conv[:len(conv)-1] {
		author := "user"
		if t.role == "assistant" || t.role == "model" {
			author = "model"
		}
		history = append(history, map[string]any{
			"role":    author,
			"content": t.text,
		})
	}
	return
}

func extractGenerateChatText(d map[string]any) string {
	for _, k := range []string{"markdown", "text", "response", "content"} {
		if s, ok := d[k].(string); ok && strings.TrimSpace(s) != "" {
			return strings.TrimSpace(s)
		}
	}
	for _, k := range []string{"chatMessage", "message"} {
		if sub, ok := d[k].(map[string]any); ok {
			for _, k2 := range []string{"markdown", "text", "content"} {
				if s, ok := sub[k2].(string); ok && strings.TrimSpace(s) != "" {
					return strings.TrimSpace(s)
				}
			}
		}
	}
	return ""
}

func (pm *PlatformManager) invokeAntigravityChat(acct PlatformPoolAccount, at, model, userMsg string, history []map[string]any) chatCallOutcome {
	if pm.chatHook != nil {
		return pm.chatHook(acct, at, model, userMsg, history)
	}
	proj := acct.Project
	if proj == "" {
		proj = "aicode-consumers"
	}
	tier := acct.Tier
	if tier == "" {
		tier = "g1-ultra-tier"
	}
	body := map[string]any{
		"project":       proj,
		"requestId":     randomHexID("kpgw-", 6),
		"userMessage":   userMsg,
		"modelConfigId": model,
		"tierId":        tier,
	}
	if len(history) > 0 {
		body["history"] = history
	}
	client := newLocalOutboundHTTPClient(pm.cliProxy, 90*time.Second)
	st, raw, err := agPostJSON(client, agCloudBase+"/v1internal:generateChat", at, body)
	if err != nil {
		return chatCallOutcome{HTTPStatus: 0, ErrorMsg: err.Error()}
	}
	var parsed map[string]any
	_ = json.Unmarshal(raw, &parsed)
	if st >= 200 && st < 300 {
		txt := extractGenerateChatText(parsed)
		var pt, ct, tt int
		if um, ok := parsed["usageMetadata"].(map[string]any); ok {
			if v, ok := um["promptTokenCount"].(float64); ok {
				pt = int(v)
			}
			if v, ok := um["candidatesTokenCount"].(float64); ok {
				ct = int(v)
			}
			if v, ok := um["totalTokenCount"].(float64); ok {
				tt = int(v)
			}
		}
		if tt == 0 {
			tt = pt + ct
		}
		var remFca *float64
		if v, ok := parsed["remainingFcaQuota"].(float64); ok {
			val := v
			remFca = &val
		}
		return chatCallOutcome{
			HTTPStatus:        st,
			Text:              txt,
			PromptTokens:      pt,
			CompletionTokens:  ct,
			TotalTokens:       tt,
			RemainingFcaQuota: remFca,
		}
	}
	errMsg := fmt.Sprintf("HTTP %d", st)
	if eObj, ok := parsed["error"].(map[string]any); ok {
		if m, ok := eObj["message"].(string); ok && m != "" {
			errMsg = m
		}
	}
	if len(errMsg) > 220 {
		errMsg = errMsg[:220]
	}
	return chatCallOutcome{HTTPStatus: st, ErrorMsg: errMsg}
}

func (pm *PlatformManager) HandleOpenAIModels(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, r, http.StatusMethodNotAllowed, map[string]any{"error": map[string]any{"message": "GET required"}})
		return
	}
	now := time.Now().Unix()
	data := make([]map[string]any, 0, len(agAllModels))
	for _, m := range agAllModels {
		data = append(data, map[string]any{
			"id":       m,
			"object":   "model",
			"created":  now,
			"owned_by": "google-antigravity-pool",
		})
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"object": "list", "data": data})
}

func (pm *PlatformManager) HandleOpenAIChatCompletions(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, r, http.StatusMethodNotAllowed, map[string]any{"error": map[string]any{"message": "POST required"}})
		return
	}
	var req struct {
		Model    string           `json:"model"`
		Messages []map[string]any `json:"messages"`
		Stream   bool             `json:"stream"`
	}
	if !readJSONLimit(w, r, &req, 2<<20) {
		return
	}
	model := strings.TrimSpace(req.Model)
	if model == "" {
		model = "gemini-3-flash"
	}
	userMsg, history := convertOpenAIMessages(req.Messages)
	if strings.TrimSpace(userMsg) == "" {
		writeJSON(w, r, http.StatusBadRequest, map[string]any{"error": map[string]any{"message": "messages cannot be empty", "type": "invalid_request_error"}})
		return
	}

	tried := map[string]bool{}
	lastErr := "号池中暂无可用的活跃或热备 RT，请先在「台子号池补号」导入 RT"
	var swappedDuringReq int

	for attempt := 0; attempt < 6; attempt++ {
		actives := pm.vault.ListActivePlatformSecrets()
		if len(actives) == 0 {
			pm.vault.RebalancePlatformSlots()
			actives = pm.vault.ListActivePlatformSecrets()
		}
		if len(actives) == 0 {
			break
		}
		sort.Slice(actives, func(i, j int) bool { return actives[i].SlotIndex < actives[j].SlotIndex })

		// Round-robin pick an untried active slot
		startIdx := int(atomic.AddUint64(&pm.rrCounter, 1)-1) % len(actives)
		var picked *PlatformPoolAccount
		for k := 0; k < len(actives); k++ {
			cand := actives[(startIdx+k)%len(actives)]
			if !tried[cand.ID] {
				cp := cand
				picked = &cp
				break
			}
		}
		if picked == nil {
			break
		}
		tried[picked.ID] = true

		at, _, atRes := pm.getFreshAT(*picked, false)
		if !atRes.OK {
			if atRes.HTTPCode == 0 && !atRes.Revoked {
				lastErr = fmt.Sprintf("槽位 #%d (%s) 本机代理/网络不通: %s", picked.SlotIndex, picked.Email, atRes.Error)
				continue
			}
			newState := "disabled"
			if atRes.Revoked {
				newState = "revoked"
			}
			lastErr = fmt.Sprintf("槽位 #%d (%s) 换发 AT 失败: %s", picked.SlotIndex, picked.Email, atRes.Error)
			_, newAcct, _, _ := pm.RetireAndSwap(picked.ID, newState, "转发时 "+atRes.Error, "")
			if newAcct != nil {
				swappedDuringReq++
			}
			continue
		}

		out := pm.invokeAntigravityChat(*picked, at, model, userMsg, history)
		if out.HTTPStatus == 401 {
			// Refresh AT once before declaring revoked
			at2, _, atRes2 := pm.getFreshAT(*picked, true)
			if !atRes2.OK {
				if atRes2.HTTPCode == 0 && !atRes2.Revoked {
					lastErr = fmt.Sprintf("槽位 #%d (%s) 401 重刷时网络波动: %s", picked.SlotIndex, picked.Email, atRes2.Error)
					continue
				}
				newState := "disabled"
				if atRes2.Revoked {
					newState = "revoked"
				}
				lastErr = fmt.Sprintf("槽位 #%d (%s) 401 刷新失败: %s", picked.SlotIndex, picked.Email, atRes2.Error)
				_, newAcct, _, _ := pm.RetireAndSwap(picked.ID, newState, "401 吊销/失效: "+atRes2.Error, "")
				if newAcct != nil {
					swappedDuringReq++
				}
				continue
			}
			out = pm.invokeAntigravityChat(*picked, at2, model, userMsg, history)
		}

		if out.HTTPStatus >= 200 && out.HTTPStatus < 300 {
			pm.vault.RecordPlatformUsage(picked.ID, int64(out.TotalTokens))
			if out.RemainingFcaQuota != nil && *out.RemainingFcaQuota <= 0 {
				// Proactively inspect quota in background so next request gets a fresh slot!
				acctID := picked.ID
				go pm.checkAndMaybeSwapAfterDepletion(acctID)
			}

			w.Header().Set("X-KeyPulse-Slot", strconv.Itoa(picked.SlotIndex))
			w.Header().Set("X-KeyPulse-Account", picked.Email)
			if swappedDuringReq > 0 {
				w.Header().Set("X-KeyPulse-AutoSwapped", strconv.Itoa(swappedDuringReq))
			}

			compID := "chatcmpl-" + randomHexID("", 10)
			created := time.Now().Unix()
			if req.Stream {
				w.Header().Set("Content-Type", "text/event-stream; charset=utf-8")
				w.Header().Set("Cache-Control", "no-cache")
				w.Header().Set("X-Content-Type-Options", "nosniff")
				w.WriteHeader(http.StatusOK)
				chunk1, _ := json.Marshal(map[string]any{
					"id":      compID,
					"object":  "chat.completion.chunk",
					"created": created,
					"model":   model,
					"choices": []map[string]any{{"index": 0, "delta": map[string]any{"role": "assistant", "content": out.Text}, "finish_reason": nil}},
				})
				chunk2, _ := json.Marshal(map[string]any{
					"id":      compID,
					"object":  "chat.completion.chunk",
					"created": created,
					"model":   model,
					"choices": []map[string]any{{"index": 0, "delta": map[string]any{}, "finish_reason": "stop"}},
				})
				_, _ = fmt.Fprintf(w, "data: %s\n\ndata: %s\n\ndata: [DONE]\n\n", chunk1, chunk2)
				if f, ok := w.(http.Flusher); ok {
					f.Flush()
				}
				return
			}

			writeJSON(w, r, http.StatusOK, map[string]any{
				"id":      compID,
				"object":  "chat.completion",
				"created": created,
				"model":   model,
				"choices": []map[string]any{{
					"index":         0,
					"message":       map[string]any{"role": "assistant", "content": out.Text},
					"finish_reason": "stop",
				}},
				"usage": map[string]any{
					"prompt_tokens":     out.PromptTokens,
					"completion_tokens": out.CompletionTokens,
					"total_tokens":      out.TotalTokens,
				},
			})
			return
		}

		// Classify failure and auto-swap immediately!
		lastErr = fmt.Sprintf("槽位 #%d (%s) HTTP %d: %s", picked.SlotIndex, picked.Email, out.HTTPStatus, out.ErrorMsg)
		lowErr := strings.ToLower(out.ErrorMsg)
		switch {
		case out.HTTPStatus == 401:
			_, newAcct, _, _ := pm.RetireAndSwap(picked.ID, "revoked", "上游返回 401 未授权/封号: "+out.ErrorMsg, "")
			if newAcct != nil {
				swappedDuringReq++
			}
		case out.HTTPStatus == 403 || (out.HTTPStatus == 400 && (strings.Contains(lowErr, "precondition") || strings.Contains(lowErr, "disabled") || strings.Contains(lowErr, "permission") || strings.Contains(lowErr, "3501"))):
			_, newAcct, _, _ := pm.RetireAndSwap(picked.ID, "disabled", fmt.Sprintf("上游禁用/资格失效 (HTTP %d): %s", out.HTTPStatus, out.ErrorMsg), "")
			if newAcct != nil {
				swappedDuringReq++
			}
		case out.HTTPStatus == 429 || strings.Contains(lowErr, "quota") || strings.Contains(lowErr, "resource_exhausted"):
			// Determine whether 5h cooldown or weekly exhausted!
			newState := "cooldown"
			cooldownUntil := time.Now().UTC().Add(5 * time.Hour).Format(time.RFC3339)
			reason := "触发 429 额度耗尽，进入 5h 冷却并自动切下个 RT"
			if pm.inspectHook != nil || pm.refreshHook == nil {
				cfg := pm.vault.GetPlatformConfig()
				ins := pm.inspectRT(picked.RefreshToken, picked.Email, cfg.MinQuotaPct)
				if ins.State == "exhausted" {
					newState = "exhausted"
					cooldownUntil = ""
					reason = ins.Error
				} else if ins.State == "cooldown" && ins.CooldownUntil != "" {
					cooldownUntil = ins.CooldownUntil
					reason = ins.Error
				} else if ins.State == "revoked" || ins.State == "disabled" {
					newState = ins.State
					cooldownUntil = ""
					reason = ins.Error
				}
			}
			_, newAcct, _, _ := pm.RetireAndSwap(picked.ID, newState, reason, cooldownUntil)
			if newAcct != nil {
				swappedDuringReq++
			}
		default:
			// Transient 5xx or network hiccup: increment fail count and try next slot; retire after 3 consecutive fails
			var curFails int
			_, _, _ = pm.vault.UpdatePlatformPoolAccount(picked.ID, func(p *PlatformPoolAccount) {
				p.FailCount++
				p.LastError = out.ErrorMsg
				curFails = p.FailCount
			})
			if curFails >= 3 {
				_, newAcct, _, _ := pm.RetireAndSwap(picked.ID, "disabled", "连续 3 次上游异常: "+out.ErrorMsg, "")
				if newAcct != nil {
					swappedDuringReq++
				}
			}
		}
	}

	writeJSON(w, r, http.StatusServiceUnavailable, map[string]any{
		"error": map[string]any{
			"message": lastErr,
			"type":    "pool_exhausted",
			"code":    "no_healthy_rt",
		},
	})
}

func (pm *PlatformManager) checkAndMaybeSwapAfterDepletion(acctID string) {
	acct, ok := pm.vault.GetPlatformPoolSecret(acctID)
	if !ok || acct.State != "active" {
		return
	}
	cfg := pm.vault.GetPlatformConfig()
	ins := pm.inspectRT(acct.RefreshToken, acct.Email, cfg.MinQuotaPct)
	if ins.State != "standby" {
		_, _, _, _ = pm.RetireAndSwap(acct.ID, ins.State, ins.Error, ins.CooldownUntil)
	}
}

// ---------- External Platform Supply APIs (/api/platform/*) ----------

func (pm *PlatformManager) buildPoolStats() map[string]any {
	list := pm.vault.ListPlatformPool(false)
	counts := map[string]int{"active": 0, "standby": 0, "cooldown": 0, "exhausted": 0, "disabled": 0, "revoked": 0, "kicked": 0}
	var totalReqs, totalTokens int64
	for _, a := range list {
		counts[a.State]++
		totalReqs += a.TotalRequests
		totalTokens += a.TotalTokens
	}
	cfg := pm.vault.GetPlatformConfig()
	pm.syncMu.Lock()
	syncInfo := map[string]any{
		"dir":   pm.lastSyncDir,
		"count": pm.lastSyncCnt,
		"at":    pm.lastSyncAt,
		"error": pm.lastSyncErr,
	}
	pm.syncMu.Unlock()
	return map[string]any{
		"enabled":             cfg.Enabled,
		"target_active_slots": cfg.TargetActiveSlots,
		"total":               len(list),
		"active":              counts["active"],
		"standby":             counts["standby"],
		"cooldown":            counts["cooldown"],
		"exhausted":           counts["exhausted"],
		"disabled":            counts["disabled"],
		"revoked":             counts["revoked"],
		"kicked":              counts["kicked"],
		"dead":                counts["exhausted"] + counts["disabled"] + counts["revoked"] + counts["kicked"],
		"total_requests":      totalReqs,
		"total_tokens":        totalTokens,
		"low_stock":           counts["standby"] <= cfg.LowStockThreshold,
		"auth_dir_sync":       syncInfo,
	}
}

func (pm *PlatformManager) HandlePlatformStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, r, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": "GET required"})
		return
	}
	writeJSON(w, r, http.StatusOK, map[string]any{
		"ok":    true,
		"stats": pm.buildPoolStats(),
	})
}

func (pm *PlatformManager) HandlePlatformActive(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, r, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": "GET required"})
		return
	}
	includeRT := r.URL.Query().Get("include_rt") != "0"
	includeAT := r.URL.Query().Get("include_at") == "1"

	pm.vault.RebalancePlatformSlots()
	actives := pm.vault.ListActivePlatformSecrets()
	sort.Slice(actives, func(i, j int) bool { return actives[i].SlotIndex < actives[j].SlotIndex })

	items := make([]map[string]any, 0, len(actives))
	for _, a := range actives {
		cid, csec := getActiveOAuthClient()
		row := map[string]any{
			"id":               a.ID,
			"slot_index":       a.SlotIndex,
			"email":            a.Email,
			"tier":             a.Tier,
			"project":          a.Project,
			"note":             a.Note,
			"rt_preview":       a.RTPreview,
			"quota_5h_pct":     a.Quota5hPct,
			"quota_5h_reset":   a.Quota5hReset,
			"quota_weekly_pct": a.QuotaWeeklyPct,
			"client_id":        cid,
			"client_secret":    csec,
		}
		if includeRT {
			row["refresh_token"] = a.RefreshToken
		}
		if includeAT {
			if at, exp, res := pm.getFreshAT(a, false); res.OK {
				row["access_token"] = at
				row["expires_in"] = exp
			}
		}
		items = append(items, row)
	}
	writeJSON(w, r, http.StatusOK, map[string]any{
		"ok":           true,
		"active_count": len(items),
		"standby_left": pm.countStandby(),
		"accounts":     items,
	})
}

func (pm *PlatformManager) HandlePlatformReportDead(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, r, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": "POST required"})
		return
	}
	var body struct {
		AccountID       string `json:"account_id"`
		Email           string `json:"email"`
		RefreshToken    string `json:"refresh_token"`
		Reason          string `json:"reason"` // cooldown|exhausted|disabled|revoked
		Detail          string `json:"detail"`
		CooldownMinutes int    `json:"cooldown_minutes"`
		IncludeAT       bool   `json:"include_at"`
	}
	if !readJSON(w, r, &body) {
		return
	}
	target, found := pm.vault.FindPlatformPoolByMatch(body.AccountID, body.Email, body.RefreshToken)
	if !found {
		writeJSON(w, r, http.StatusNotFound, map[string]any{"ok": false, "error": "未找到对应账号（请传 account_id / email / refresh_token）"})
		return
	}
	st := strings.ToLower(strings.TrimSpace(body.Reason))
	switch st {
	case "cooldown", "5h", "rate_limit", "429":
		st = "cooldown"
	case "exhausted", "weekly", "empty":
		st = "exhausted"
	case "disabled", "banned", "403", "3501":
		st = "disabled"
	case "kicked", "kicked_from_family":
		st = "kicked"
	case "revoked", "invalid_grant", "401":
		st = "revoked"
	default:
		st = "disabled"
	}
	cdUntil := ""
	if st == "cooldown" {
		mins := body.CooldownMinutes
		if mins <= 0 {
			mins = 300
		}
		cdUntil = time.Now().UTC().Add(time.Duration(mins) * time.Minute).Format(time.RFC3339)
	}
	detail := strings.TrimSpace(body.Detail)
	if detail == "" {
		detail = "台子上报异常下线 (" + st + ")"
	}
	oldAcct, newAcct, standbyLeft, err := pm.RetireAndSwap(target.ID, st, detail, cdUntil)
	if err != nil {
		writeJSON(w, r, http.StatusInternalServerError, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	resp := map[string]any{
		"ok":           true,
		"retired":      toPlatformPoolView(*oldAcct, false),
		"replaced":     newAcct != nil,
		"standby_left": standbyLeft,
	}
	if newAcct != nil {
		cid, csec := getActiveOAuthClient()
		na := map[string]any{
			"id":            newAcct.ID,
			"slot_index":    newAcct.SlotIndex,
			"email":         newAcct.Email,
			"refresh_token": newAcct.RefreshToken,
			"tier":          newAcct.Tier,
			"project":       newAcct.Project,
			"client_id":     cid,
			"client_secret": csec,
		}
		if body.IncludeAT {
			if at, exp, res := pm.getFreshAT(*newAcct, false); res.OK {
				na["access_token"] = at
				na["expires_in"] = exp
			}
		}
		resp["new_account"] = na
	}
	writeJSON(w, r, http.StatusOK, resp)
}

func (pm *PlatformManager) HandlePlatformPullNext(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, r, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": "POST required"})
		return
	}
	var body struct {
		SlotIndex int  `json:"slot_index"`
		IncludeAT bool `json:"include_at"`
	}
	if !readJSON(w, r, &body) {
		return
	}
	acct, standbyLeft, err := pm.vault.PullNextStandbyAccount(body.SlotIndex)
	if err != nil {
		writeJSON(w, r, http.StatusServiceUnavailable, map[string]any{"ok": false, "error": err.Error(), "standby_left": 0})
		return
	}
	cfg := pm.vault.GetPlatformConfig()
	if cfg.AuthDirEnabled && cfg.AuthDirPath != "" {
		_, _ = pm.SyncAuthDir()
	}
	pm.fireWebhookAsync("activate", acct.SlotIndex, nil, acct, "外部台子接口拉取上线", standbyLeft)
	cid, csec := getActiveOAuthClient()
	na := map[string]any{
		"id":            acct.ID,
		"slot_index":    acct.SlotIndex,
		"email":         acct.Email,
		"refresh_token": acct.RefreshToken,
		"tier":          acct.Tier,
		"project":       acct.Project,
		"client_id":     cid,
		"client_secret": csec,
	}
	if body.IncludeAT {
		if at, exp, res := pm.getFreshAT(*acct, false); res.OK {
			na["access_token"] = at
			na["expires_in"] = exp
		}
	}
	writeJSON(w, r, http.StatusOK, map[string]any{
		"ok":           true,
		"account":      na,
		"standby_left": standbyLeft,
	})
}

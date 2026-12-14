//go:build windows

package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

const defaultSupplierBaseURL = "https://web.agentdata.vip/api/supplier"

// SupplierAutoListConfig stores DPAPI-encrypted settings for automatic child-account listing
// to external paygo/supplier platforms implementing the /api/supplier/* API (e.g. web.agentdata.vip).
type SupplierAutoListConfig struct {
	Enabled         bool   `json:"enabled"`
	BaseURL         string `json:"base_url"`
	APIKey          string `json:"api_key,omitempty"` // DPAPI encrypted on disk; never returned in safe view
	APIKeyPreview   string `json:"api_key_preview,omitempty"`
	UpstreamMethod  string `json:"upstream_method"` // "oa2" (default) | "oa1"
	OnConflict      string `json:"on_conflict"`     // "update" (default)
	AutoListOnChild bool   `json:"auto_list_on_child"`
	UpdatedAt       string `json:"updated_at,omitempty"`
}

type SupplierAutoListConfigView struct {
	Enabled         bool   `json:"enabled"`
	Configured      bool   `json:"configured"`
	BaseURL         string `json:"base_url"`
	APIKeyPreview   string `json:"api_key_preview,omitempty"`
	UpstreamMethod  string `json:"upstream_method"`
	OnConflict      string `json:"on_conflict"`
	AutoListOnChild bool   `json:"auto_list_on_child"`
	UpdatedAt       string `json:"updated_at,omitempty"`
}

// AccountSupplierListing records the latest listing status of a local child account on the supplier platform.
type AccountSupplierListing struct {
	Status          string   `json:"status"` // ""|listing|listed|failed
	Platform        string   `json:"platform,omitempty"`
	Result          string   `json:"result,omitempty"` // created|updated|skipped|failed|synced
	RemoteAccountID string   `json:"remote_account_id,omitempty"`
	RemoteStatus    string   `json:"remote_status,omitempty"`
	RemoteTierID    string   `json:"remote_tier_id,omitempty"`
	RemoteProjectID string   `json:"remote_project_id,omitempty"`
	UpstreamMethod  string   `json:"upstream_method,omitempty"`
	Warnings        []string `json:"warnings,omitempty"`
	LastError       string   `json:"last_error,omitempty"`
	HTTPStatus      int      `json:"http_status,omitempty"`
	ListedAt        string   `json:"listed_at,omitempty"`
	UpdatedAt       string   `json:"updated_at,omitempty"`
}

type SupplierOverviewResult struct {
	OK               bool                   `json:"ok"`
	BaseURL          string                 `json:"base_url"`
	HTTPStatus       int                    `json:"http_status,omitempty"`
	LatencyMs        int64                  `json:"latency_ms,omitempty"`
	Total            int                    `json:"total"`
	Normal           int                    `json:"normal"`
	Schedulable      int                    `json:"schedulable"`
	Abnormal         int                    `json:"abnormal"`
	Disabled         int                    `json:"disabled"`
	Invalid          int                    `json:"invalid"`
	Inflight         int                    `json:"inflight"`
	CapacityLimit    int                    `json:"capacity_limit"`
	RPM              float64                `json:"rpm"`
	TPM              float64                `json:"tpm"`
	Tiers            map[string]int         `json:"tiers,omitempty"`
	SyncedLocalCount int                    `json:"synced_local_count"`
	Message          string                 `json:"message,omitempty"`
	Error            string                 `json:"error,omitempty"`
}

type SupplierListBatchItem struct {
	AccountID       string   `json:"account_id"`
	Email           string   `json:"email"`
	OK              bool     `json:"ok"`
	Result          string   `json:"result,omitempty"`
	RemoteAccountID string   `json:"remote_account_id,omitempty"`
	RemoteStatus    string   `json:"remote_status,omitempty"`
	RemoteTierID    string   `json:"remote_tier_id,omitempty"`
	Warnings        []string `json:"warnings,omitempty"`
	Error           string   `json:"error,omitempty"`
}

type SupplierListBatchResult struct {
	OK         bool                    `json:"ok"`
	Requested  int                     `json:"requested"`
	Listed     int                     `json:"listed"`
	Failed     int                     `json:"failed"`
	Skipped    int                     `json:"skipped"`
	HTTPStatus int                     `json:"http_status,omitempty"`
	Items      []SupplierListBatchItem `json:"items"`
	Message    string                  `json:"message,omitempty"`
	Error      string                  `json:"error,omitempty"`
}

func defaultSupplierConfig() SupplierAutoListConfig {
	return SupplierAutoListConfig{
		Enabled:         false,
		BaseURL:         defaultSupplierBaseURL,
		UpstreamMethod:  "oa2",
		OnConflict:      "update",
		AutoListOnChild: true,
	}
}

func normalizeSupplierUpstreamMethod(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "oa1":
		return "oa1"
	default:
		return "oa2"
	}
}

func normalizeSupplierConfig(c *SupplierAutoListConfig) {
	if c == nil {
		return
	}
	if strings.TrimSpace(c.BaseURL) == "" {
		c.BaseURL = defaultSupplierBaseURL
	}
	c.BaseURL = strings.TrimRight(strings.TrimSpace(c.BaseURL), "/")
	c.UpstreamMethod = normalizeSupplierUpstreamMethod(c.UpstreamMethod)
	if strings.TrimSpace(c.OnConflict) == "" {
		c.OnConflict = "update"
	}
}

func validateSupplierBaseURL(raw string, allowLoopbackHTTP bool) (string, error) {
	s := strings.TrimRight(strings.TrimSpace(raw), "/")
	if s == "" {
		return defaultSupplierBaseURL, nil
	}
	if len(s) > 256 || hasControlOrSpace(s) {
		return "", fmt.Errorf("跑付平台 API 地址过长或包含非法字符")
	}
	u, err := url.Parse(s)
	if err != nil || u.Host == "" {
		return "", fmt.Errorf("跑付平台 API 地址格式无效")
	}
	host := strings.ToLower(u.Hostname())
	if u.Scheme == "https" {
		return s, nil
	}
	if allowLoopbackHTTP && u.Scheme == "http" && (host == "127.0.0.1" || host == "localhost") {
		return s, nil
	}
	return "", fmt.Errorf("安全限制：跑付平台 API 地址必须使用 https://")
}

func supplierPlatformHost(baseURL string) string {
	u, err := url.Parse(strings.TrimSpace(baseURL))
	if err == nil && u.Host != "" {
		return u.Host
	}
	return "web.agentdata.vip"
}

func formatSupplierHTTPError(status int, retryAfter string, raw []byte, stage string) string {
	detail := extractSupplierErrMsg(raw)
	switch status {
	case http.StatusUnauthorized:
		if detail != "" {
			return fmt.Sprintf("API Key 鉴权失败 (HTTP 401): %s", detail)
		}
		return "API Key 无效或已失效 (HTTP 401)，请检查跑付平台供应商令牌"
	case http.StatusForbidden:
		if strings.Contains(strings.ToLower(detail), "自助") || strings.Contains(strings.ToLower(detail), "disabled") || strings.Contains(strings.ToLower(detail), "closed") || detail == "" {
			if detail != "" {
				return fmt.Sprintf("平台拒绝导入 (HTTP 403): %s（若管理员关闭了「供应商自助添加账号」，待开启后点「重试上架」即可）", detail)
			}
			return "平台返回 HTTP 403：管理员当前可能已关闭「供应商自助添加账号」，待管理员开启后点「重试上架」即可"
		}
		return fmt.Sprintf("无权限操作 (HTTP 403): %s", detail)
	case http.StatusTooManyRequests:
		ra := strings.TrimSpace(retryAfter)
		if ra != "" {
			return fmt.Sprintf("触发平台限流 (HTTP 429，每分钟上限 120 次，请 %s 秒后重试)", ra)
		}
		return "触发平台限流 (HTTP 429，每分钟上限 120 次)，请稍后重试"
	case http.StatusBadRequest:
		if detail != "" {
			return fmt.Sprintf("请求参数被拒 (HTTP 400): %s", detail)
		}
		return "请求参数无效 (HTTP 400)"
	default:
		if status >= 500 {
			if detail != "" {
				return fmt.Sprintf("跑付平台服务端异常 (HTTP %d): %s", status, detail)
			}
			return fmt.Sprintf("跑付平台服务端异常或维护中 (HTTP %d)", status)
		}
		if detail != "" {
			return fmt.Sprintf("%s失败 (HTTP %d): %s", stage, status, detail)
		}
		return fmt.Sprintf("%s失败 (HTTP %d)", stage, status)
	}
}

func extractSupplierErrMsg(raw []byte) string {
	if len(raw) == 0 {
		return ""
	}
	var m struct {
		Error   string `json:"error"`
		Message string `json:"message"`
		Detail  string `json:"detail"`
	}
	if json.Unmarshal(raw, &m) == nil {
		for _, s := range []string{m.Error, m.Message, m.Detail} {
			if t := strings.TrimSpace(s); t != "" {
				if len(t) > 220 {
					t = t[:220] + "…"
				}
				return t
			}
		}
	}
	txt := strings.TrimSpace(string(raw))
	if strings.HasPrefix(strings.ToLower(txt), "<!doctype") || strings.HasPrefix(strings.ToLower(txt), "<html") {
		return "服务端返回了 HTML 页面而非 JSON"
	}
	if len(txt) > 220 {
		txt = txt[:220] + "…"
	}
	return txt
}

type SupplierClient struct {
	mu           sync.Mutex
	vault        *LocalVault
	defaultProxy string
	inFlight     map[string]bool
}

func newSupplierClient(vault *LocalVault, defaultProxy string) *SupplierClient {
	return &SupplierClient{
		vault:        vault,
		defaultProxy: defaultProxy,
		inFlight:     make(map[string]bool),
	}
}

func (sc *SupplierClient) doRequest(method, fullURL, apiKey string, bodyObj any, timeout time.Duration) (int, http.Header, []byte, int64, error) {
	t0 := time.Now()
	var bodyReader io.Reader
	if bodyObj != nil {
		raw, err := json.Marshal(bodyObj)
		if err != nil {
			return 0, nil, nil, 0, err
		}
		bodyReader = bytes.NewReader(raw)
	}
	req, err := http.NewRequest(method, fullURL, bodyReader)
	if err != nil {
		return 0, nil, nil, 0, err
	}
	req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(apiKey))
	req.Header.Set("Accept", "application/json")
	if bodyObj != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	client := newLocalOutboundHTTPClient(sc.defaultProxy, timeout)
	resp, err := client.Do(req)
	ms := time.Since(t0).Milliseconds()
	if err != nil {
		return 0, nil, nil, ms, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	return resp.StatusCode, resp.Header, raw, ms, err
}

// CheckOverviewAndSync verifies API connectivity via GET /accounts/overview and syncs
// already-listed accounts from GET /accounts into the local vault by email.
func (sc *SupplierClient) CheckOverviewAndSync() SupplierOverviewResult {
	if sc.vault == nil {
		return SupplierOverviewResult{OK: false, Error: "本地加密库未初始化"}
	}
	cfg := sc.vault.GetSupplierConfigSecret()
	normalizeSupplierConfig(&cfg)
	if strings.TrimSpace(cfg.APIKey) == "" {
		return SupplierOverviewResult{OK: false, BaseURL: cfg.BaseURL, Error: "尚未配置跑付平台 API Key（yfp_...）"}
	}

	st, hdr, raw, ms, err := sc.doRequest(http.MethodGet, cfg.BaseURL+"/accounts/overview", cfg.APIKey, nil, 20*time.Second)
	if err != nil {
		return SupplierOverviewResult{OK: false, BaseURL: cfg.BaseURL, LatencyMs: ms, Error: "无法连接跑付平台: " + err.Error()}
	}
	if st < 200 || st >= 300 {
		return SupplierOverviewResult{
			OK:         false,
			BaseURL:    cfg.BaseURL,
			HTTPStatus: st,
			LatencyMs:  ms,
			Error:      formatSupplierHTTPError(st, hdr.Get("Retry-After"), raw, "连接概览接口"),
		}
	}

	var ov struct {
		Accounts struct {
			Total       int `json:"total"`
			Normal      int `json:"normal"`
			Schedulable int `json:"schedulable"`
			Abnormal    int `json:"abnormal"`
			Disabled    int `json:"disabled"`
			Invalid     int `json:"invalid"`
		} `json:"accounts"`
		Capacity struct {
			Inflight int `json:"inflight"`
			Limit    int `json:"limit"`
		} `json:"capacity"`
		RPM float64 `json:"rpm"`
		TPM float64 `json:"tpm"`
	}
	_ = json.Unmarshal(raw, &ov)

	res := SupplierOverviewResult{
		OK:            true,
		BaseURL:       cfg.BaseURL,
		HTTPStatus:    st,
		LatencyMs:     ms,
		Total:         ov.Accounts.Total,
		Normal:        ov.Accounts.Normal,
		Schedulable:   ov.Accounts.Schedulable,
		Abnormal:      ov.Accounts.Abnormal,
		Disabled:      ov.Accounts.Disabled,
		Invalid:       ov.Accounts.Invalid,
		Inflight:      ov.Capacity.Inflight,
		CapacityLimit: ov.Capacity.Limit,
		RPM:           ov.RPM,
		TPM:           ov.TPM,
	}

	// Best-effort read-only sync of already-listed remote accounts into local vault by email
	if st2, _, raw2, _, err2 := sc.doRequest(http.MethodGet, cfg.BaseURL+"/accounts", cfg.APIKey, nil, 20*time.Second); err2 == nil && st2 >= 200 && st2 < 300 {
		var listResp struct {
			Facets struct {
				Tiers map[string]int `json:"tiers"`
			} `json:"facets"`
			Items []struct {
				ID             string `json:"id"`
				Email          string `json:"email"`
				Status         string `json:"status"`
				TierID         string `json:"tier_id"`
				ProjectID      string `json:"project_id"`
				UpstreamMethod string `json:"upstream_method"`
				Schedulable    bool   `json:"schedulable"`
				Disabled       bool   `json:"disabled"`
			} `json:"items"`
		}
		if json.Unmarshal(raw2, &listResp) == nil {
			res.Tiers = listResp.Facets.Tiers
			nowStr := time.Now().UTC().Format(time.RFC3339)
			platHost := supplierPlatformHost(cfg.BaseURL)
			byEmail := make(map[string]AccountSupplierListing)
			for _, it := range listResp.Items {
				em := strings.ToLower(strings.TrimSpace(it.Email))
				if em == "" {
					continue
				}
				remSt := strings.TrimSpace(it.Status)
				if it.Disabled {
					remSt = "disabled"
				}
				byEmail[em] = AccountSupplierListing{
					Status:          "listed",
					Platform:        platHost,
					Result:          "synced",
					RemoteAccountID: strings.TrimSpace(it.ID),
					RemoteStatus:    remSt,
					RemoteTierID:    strings.TrimSpace(it.TierID),
					RemoteProjectID: strings.TrimSpace(it.ProjectID),
					UpstreamMethod:  strings.TrimSpace(it.UpstreamMethod),
					ListedAt:        nowStr,
					UpdatedAt:       nowStr,
				}
			}
			synced := 0
			for _, acct := range sc.vault.ListAccounts(false) {
				if ls, ok := byEmail[strings.ToLower(strings.TrimSpace(acct.Email))]; ok {
					_ = sc.vault.UpdateAccountSupplierListing(acct.ID, ls)
					synced++
				}
			}
			res.SyncedLocalCount = synced
		}
	}

	res.Message = fmt.Sprintf("✓ 已连通 %s（延迟 %dms · 平台账号 %d 个 · 可调度 %d · 正常 %d · 已同步本地 %d 个）",
		supplierPlatformHost(cfg.BaseURL), ms, res.Total, res.Schedulable, res.Normal, res.SyncedLocalCount)
	return res
}

// ImportAccounts submits one or more local child accounts to POST /import/refresh-tokens
// (batched up to 50 per request), updates each account's SupplierListing snapshot in vault,
// and NEVER uploads locked parent accounts!
func (sc *SupplierClient) ImportAccounts(accountIDs []string, force bool) SupplierListBatchResult {
	if sc.vault == nil {
		return SupplierListBatchResult{OK: false, Error: "本地加密库未初始化"}
	}
	cfg := sc.vault.GetSupplierConfigSecret()
	normalizeSupplierConfig(&cfg)
	if strings.TrimSpace(cfg.APIKey) == "" {
		return SupplierListBatchResult{OK: false, Error: "请先配置跑付平台 API Key（yfp_...）"}
	}

	type targetAcct struct {
		ID    string
		Email string
		RT    string
	}
	targets := make([]targetAcct, 0, len(accountIDs))
	out := SupplierListBatchResult{Requested: len(accountIDs), Items: []SupplierListBatchItem{}}
	seen := make(map[string]bool)

	for _, rawID := range accountIDs {
		id := strings.TrimSpace(rawID)
		if id == "" || seen[id] {
			continue
		}
		seen[id] = true
		acct, exists := sc.vault.GetAccount(id)
		if !exists || acct.Deleted {
			out.Skipped++
			continue
		}
		if acct.AccountRole == "parent" || acct.Locked {
			out.Skipped++
			out.Items = append(out.Items, SupplierListBatchItem{
				AccountID: acct.ID,
				Email:     acct.Email,
				OK:        false,
				Result:    "skipped",
				Error:     "安全拦截：已锁定母账号禁止自动上架到跑付平台",
			})
			continue
		}
		rt := strings.TrimSpace(acct.RefreshToken)
		if !strings.HasPrefix(rt, "1//") {
			out.Skipped++
			out.Items = append(out.Items, SupplierListBatchItem{
				AccountID: acct.ID,
				Email:     acct.Email,
				OK:        false,
				Result:    "skipped",
				Error:     "缺少有效的 1// refresh_token",
			})
			continue
		}
		if !force && acct.SupplierListing != nil && acct.SupplierListing.Status == "listed" {
			out.Skipped++
			out.Items = append(out.Items, SupplierListBatchItem{
				AccountID:       acct.ID,
				Email:           acct.Email,
				OK:              true,
				Result:          "already_listed",
				RemoteAccountID: acct.SupplierListing.RemoteAccountID,
				RemoteStatus:    acct.SupplierListing.RemoteStatus,
				RemoteTierID:    acct.SupplierListing.RemoteTierID,
			})
			continue
		}
		sc.mu.Lock()
		if sc.inFlight[acct.ID] {
			sc.mu.Unlock()
			out.Skipped++
			continue
		}
		sc.inFlight[acct.ID] = true
		sc.mu.Unlock()
		targets = append(targets, targetAcct{ID: acct.ID, Email: acct.Email, RT: rt})
	}

	defer func() {
		sc.mu.Lock()
		for _, t := range targets {
			delete(sc.inFlight, t.ID)
		}
		sc.mu.Unlock()
	}()

	if len(targets) == 0 {
		out.OK = true
		if out.Skipped > 0 {
			out.Message = fmt.Sprintf("无新增待上架子账号（已跳过 %d 个已上架/非子账号）", out.Skipped)
		} else {
			out.Message = "没有待上架的子账号"
		}
		return out
	}

	platHost := supplierPlatformHost(cfg.BaseURL)
	nowStr := time.Now().UTC().Format(time.RFC3339)
	for _, t := range targets {
		_ = sc.vault.UpdateAccountSupplierListing(t.ID, AccountSupplierListing{
			Status:         "listing",
			Platform:       platHost,
			UpstreamMethod: cfg.UpstreamMethod,
			UpdatedAt:      nowStr,
		})
	}

	// Process in batches of up to 50 RTs per official API docs
	for start := 0; start < len(targets); start += 50 {
		end := start + 50
		if end > len(targets) {
			end = len(targets)
		}
		chunk := targets[start:end]
		rts := make([]string, len(chunk))
		for i, t := range chunk {
			rts[i] = t.RT
		}
		payload := map[string]any{
			"refresh_tokens":  rts,
			"on_conflict":     cfg.OnConflict,
			"upstream_method": cfg.UpstreamMethod,
		}
		st, hdr, raw, _, reqErr := sc.doRequest(http.MethodPost, cfg.BaseURL+"/import/refresh-tokens", cfg.APIKey, payload, 120*time.Second)
		out.HTTPStatus = st
		finNow := time.Now().UTC().Format(time.RFC3339)

		if reqErr != nil {
			errMsg := "请求跑付平台上架接口失败: " + reqErr.Error()
			out.Error = errMsg
			for _, t := range chunk {
				out.Failed++
				_ = sc.vault.UpdateAccountSupplierListing(t.ID, AccountSupplierListing{
					Status:         "failed",
					Platform:       platHost,
					Result:         "failed",
					UpstreamMethod: cfg.UpstreamMethod,
					LastError:      errMsg,
					UpdatedAt:      finNow,
				})
				out.Items = append(out.Items, SupplierListBatchItem{AccountID: t.ID, Email: t.Email, OK: false, Result: "failed", Error: errMsg})
			}
			continue
		}

		if st < 200 || st >= 300 {
			errMsg := formatSupplierHTTPError(st, hdr.Get("Retry-After"), raw, "上架导入")
			out.Error = errMsg
			for _, t := range chunk {
				out.Failed++
				_ = sc.vault.UpdateAccountSupplierListing(t.ID, AccountSupplierListing{
					Status:         "failed",
					Platform:       platHost,
					Result:         "failed",
					UpstreamMethod: cfg.UpstreamMethod,
					LastError:      errMsg,
					HTTPStatus:     st,
					UpdatedAt:      finNow,
				})
				out.Items = append(out.Items, SupplierListBatchItem{AccountID: t.ID, Email: t.Email, OK: false, Result: "failed", Error: errMsg})
			}
			continue
		}

		var apiResp struct {
			Total   int `json:"total"`
			Created int `json:"created"`
			Updated int `json:"updated"`
			Skipped int `json:"skipped"`
			Failed  int `json:"failed"`
			Items   []struct {
				Ref       string   `json:"ref"`
				Result    string   `json:"result"`
				AccountID string   `json:"account_id"`
				Email     string   `json:"email"`
				Status    string   `json:"status"`
				TierID    string   `json:"tier_id"`
				ProjectID string   `json:"project_id"`
				Warnings  []string `json:"warnings"`
				Error     string   `json:"error"`
			} `json:"items"`
		}
		if err := json.Unmarshal(raw, &apiResp); err != nil {
			errMsg := "解析跑付平台返回结果失败: " + err.Error()
			out.Error = errMsg
			for _, t := range chunk {
				out.Failed++
				_ = sc.vault.UpdateAccountSupplierListing(t.ID, AccountSupplierListing{
					Status:         "failed",
					Platform:       platHost,
					Result:         "failed",
					UpstreamMethod: cfg.UpstreamMethod,
					LastError:      errMsg,
					HTTPStatus:     st,
					UpdatedAt:      finNow,
				})
				out.Items = append(out.Items, SupplierListBatchItem{AccountID: t.ID, Email: t.Email, OK: false, Result: "failed", Error: errMsg})
			}
			continue
		}

		for i, t := range chunk {
			var matchedIdx = -1
			// 1) Prefer exact email match
			for j := range apiResp.Items {
				if apiResp.Items[j].Email != "" && strings.EqualFold(strings.TrimSpace(apiResp.Items[j].Email), strings.TrimSpace(t.Email)) {
					matchedIdx = j
					break
				}
			}
			// 2) Fallback to positional index (items order matches input refresh_tokens order)
			if matchedIdx < 0 && i < len(apiResp.Items) {
				matchedIdx = i
			}
			if matchedIdx < 0 {
				errMsg := "平台未返回该账号的上架明细"
				out.Failed++
				_ = sc.vault.UpdateAccountSupplierListing(t.ID, AccountSupplierListing{
					Status:         "failed",
					Platform:       platHost,
					Result:         "failed",
					UpstreamMethod: cfg.UpstreamMethod,
					LastError:      errMsg,
					HTTPStatus:     st,
					UpdatedAt:      finNow,
				})
				out.Items = append(out.Items, SupplierListBatchItem{AccountID: t.ID, Email: t.Email, OK: false, Result: "failed", Error: errMsg})
				continue
			}

			it := apiResp.Items[matchedIdx]
			isFailed := strings.EqualFold(it.Result, "failed") || (strings.TrimSpace(it.Error) != "" && strings.TrimSpace(it.AccountID) == "")
			if isFailed {
				errMsg := strings.TrimSpace(it.Error)
				if errMsg == "" && len(it.Warnings) > 0 {
					errMsg = strings.Join(it.Warnings, "；")
				}
				if errMsg == "" {
					errMsg = fmt.Sprintf("上架被平台拒绝 (result=%s, status=%s)", it.Result, it.Status)
				}
				out.Failed++
				_ = sc.vault.UpdateAccountSupplierListing(t.ID, AccountSupplierListing{
					Status:          "failed",
					Platform:        platHost,
					Result:          it.Result,
					RemoteAccountID: strings.TrimSpace(it.AccountID),
					RemoteStatus:    strings.TrimSpace(it.Status),
					RemoteTierID:    strings.TrimSpace(it.TierID),
					RemoteProjectID: strings.TrimSpace(it.ProjectID),
					UpstreamMethod:  cfg.UpstreamMethod,
					Warnings:        it.Warnings,
					LastError:       errMsg,
					HTTPStatus:      st,
					UpdatedAt:       finNow,
				})
				out.Items = append(out.Items, SupplierListBatchItem{
					AccountID: t.ID,
					Email:     t.Email,
					OK:        false,
					Result:    it.Result,
					Warnings:  it.Warnings,
					Error:     errMsg,
				})
				continue
			}

			out.Listed++
			_ = sc.vault.UpdateAccountSupplierListing(t.ID, AccountSupplierListing{
				Status:          "listed",
				Platform:        platHost,
				Result:          it.Result,
				RemoteAccountID: strings.TrimSpace(it.AccountID),
				RemoteStatus:    strings.TrimSpace(it.Status),
				RemoteTierID:    strings.TrimSpace(it.TierID),
				RemoteProjectID: strings.TrimSpace(it.ProjectID),
				UpstreamMethod:  cfg.UpstreamMethod,
				Warnings:        it.Warnings,
				LastError:       "",
				HTTPStatus:      st,
				ListedAt:        finNow,
				UpdatedAt:       finNow,
			})
			out.Items = append(out.Items, SupplierListBatchItem{
				AccountID:       t.ID,
				Email:           t.Email,
				OK:              true,
				Result:          it.Result,
				RemoteAccountID: strings.TrimSpace(it.AccountID),
				RemoteStatus:    strings.TrimSpace(it.Status),
				RemoteTierID:    strings.TrimSpace(it.TierID),
				Warnings:        it.Warnings,
			})
		}
	}

	out.OK = out.Failed == 0
	if out.Listed > 0 && out.Failed == 0 {
		out.Message = fmt.Sprintf("✓ 成功上架 %d 个子账号到 %s", out.Listed, platHost)
	} else if out.Listed > 0 && out.Failed > 0 {
		out.Message = fmt.Sprintf("部分上架完成：成功 %d 个，失败 %d 个（查看每行失败原因）", out.Listed, out.Failed)
	} else if out.Error != "" {
		out.Message = out.Error
	} else {
		out.Message = fmt.Sprintf("上架失败 %d 个（请检查每行错误提示）", out.Failed)
	}
	return out
}

// TriggerAutoListChildrenAsync fires a non-blocking auto-listing job for newly set child accounts
// whenever SupplierAutoListConfig.Enabled && AutoListOnChild && APIKey != "".
func (sc *SupplierClient) TriggerAutoListChildrenAsync(accountIDs []string) (bool, int) {
	if sc == nil || sc.vault == nil || len(accountIDs) == 0 {
		return false, 0
	}
	cfg := sc.vault.GetSupplierConfigSecret()
	normalizeSupplierConfig(&cfg)
	if !cfg.Enabled || !cfg.AutoListOnChild || strings.TrimSpace(cfg.APIKey) == "" {
		return false, 0
	}
	eligible := make([]string, 0, len(accountIDs))
	for _, rawID := range accountIDs {
		id := strings.TrimSpace(rawID)
		acct, ok := sc.vault.GetAccount(id)
		if !ok || acct.Deleted || acct.AccountRole != "child" || acct.Locked {
			continue
		}
		if !strings.HasPrefix(strings.TrimSpace(acct.RefreshToken), "1//") {
			continue
		}
		if acct.SupplierListing != nil && (acct.SupplierListing.Status == "listed" || acct.SupplierListing.Status == "listing") {
			continue
		}
		eligible = append(eligible, id)
	}
	if len(eligible) == 0 {
		return false, 0
	}
	nowStr := time.Now().UTC().Format(time.RFC3339)
	platHost := supplierPlatformHost(cfg.BaseURL)
	for _, id := range eligible {
		_ = sc.vault.UpdateAccountSupplierListing(id, AccountSupplierListing{
			Status:         "listing",
			Platform:       platHost,
			UpstreamMethod: cfg.UpstreamMethod,
			UpdatedAt:      nowStr,
		})
	}
	go func(ids []string) {
		_ = sc.ImportAccounts(ids, false)
	}(eligible)
	return true, len(eligible)
}

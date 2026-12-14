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

// BykeyPlatformConfig stores credentials and auto-onboarding rules for external platforms
// implementing the agy.bykey.ai Open API (/open/v1/*). Password is encrypted at rest via Windows DPAPI.
type BykeyPlatformConfig struct {
	Enabled              bool    `json:"enabled"`
	BaseURL              string  `json:"base_url"`
	Username             string  `json:"username"`
	Password             string  `json:"password,omitempty"` // DPAPI encrypted on disk; never returned in safe view
	PasswordPreview      string  `json:"password_preview,omitempty"`
	Product              string  `json:"product,omitempty"` // "" (Antigravity) | "claude"
	TemplateKey          string  `json:"template_key,omitempty"`
	TemplateRevision     int     `json:"template_revision,omitempty"`
	BatchID              string  `json:"batch_id,omitempty"`
	BatchLabel           string  `json:"batch_label,omitempty"`
	DefaultProxyURL      string  `json:"default_proxy_url,omitempty"`
	AutoClaimQuota       bool    `json:"auto_claim_quota"`
	AutoReplaceOnAnomaly bool    `json:"auto_replace_on_anomaly"`
	AutoPushOnHigh5h     bool    `json:"auto_push_on_high_5h"`    // proactively push next healthy child when idle & 5h quota >= threshold
	DefaultPreRefreshMin int     `json:"default_pre_refresh_min"` // 0 = disabled, >0 = auto-onboard when 5h reset <= N minutes
	MinRemaining5hToSwap float64 `json:"min_remaining_5h_to_swap"` // configurable 5H quota threshold (%) for auto-push (e.g. 20%, 50%, 80%)
	UpdatedAt            string  `json:"updated_at,omitempty"`
}

type BykeyPlatformConfigView struct {
	Enabled              bool    `json:"enabled"`
	Configured           bool    `json:"configured"`
	BaseURL              string  `json:"base_url"`
	Username             string  `json:"username"`
	PasswordPreview      string  `json:"password_preview,omitempty"`
	Product              string  `json:"product,omitempty"`
	TemplateKey          string  `json:"template_key,omitempty"`
	TemplateRevision     int     `json:"template_revision,omitempty"`
	BatchID              string  `json:"batch_id,omitempty"`
	BatchLabel           string  `json:"batch_label,omitempty"`
	DefaultProxyURL      string  `json:"default_proxy_url,omitempty"`
	AutoClaimQuota       bool    `json:"auto_claim_quota"`
	AutoReplaceOnAnomaly bool    `json:"auto_replace_on_anomaly"`
	AutoPushOnHigh5h     bool    `json:"auto_push_on_high_5h"`
	DefaultPreRefreshMin int     `json:"default_pre_refresh_min"`
	MinRemaining5hToSwap float64 `json:"min_remaining_5h_to_swap"`
	UpdatedAt            string  `json:"updated_at,omitempty"`
}

type BykeyBatchOption struct {
	TemplateKey      string `json:"template_key"`
	TemplateRevision int    `json:"template_revision"`
	TemplateName     string `json:"template_name"`
	BatchID          string `json:"batch_id"`
	Code             string `json:"code"`
	Name             string `json:"name"`
	Label            string `json:"label"`
}

type BykeyQuotaSummary struct {
	CanCreate          bool   `json:"can_create"`
	SharedAvailable    int    `json:"shared_available"`
	SharedHeld         int    `json:"shared_held"`
	DedicatedAvailable int    `json:"dedicated_available"`
	NextClaimAt        string `json:"next_claim_at,omitempty"`
}

type BykeySiteStatus struct {
	CheckedAt          string             `json:"checked_at"`
	BaseURL            string             `json:"base_url"`
	StatusCode         string             `json:"status_code"`  // ready|no_quota|no_batches|cloudflare_blocked|auth_failed|rate_limited|maintenance_5xx|unreachable|not_configured|api_error
	Severity           string             `json:"severity"`     // ok|warn|err
	StatusLabel        string             `json:"status_label"` // concise Chinese label
	Summary            string             `json:"summary"`      // clear Chinese diagnosis of current website condition
	Suggestion         string             `json:"suggestion"`   // actionable guidance for the user
	Reachable          bool               `json:"reachable"`
	AuthOK             bool               `json:"auth_ok"`
	HTTPStatus         int                `json:"http_status,omitempty"`
	LatencyMs          int64              `json:"latency_ms,omitempty"`
	OpenBatchCount     int                `json:"open_batch_count"`
	OpenBatchNames     []string           `json:"open_batch_names,omitempty"`
	Quota              *BykeyQuotaSummary `json:"quota,omitempty"`
	NextClaimRemainMin *int               `json:"next_claim_remain_min,omitempty"`
	RawError           string             `json:"raw_error,omitempty"`
}

type BykeyOptionsResult struct {
	OK         bool               `json:"ok"`
	Quota      BykeyQuotaSummary  `json:"quota"`
	Batches    []BykeyBatchOption `json:"batches"`
	SiteStatus *BykeySiteStatus   `json:"site_status,omitempty"`
	Error      string             `json:"error,omitempty"`
}

type BykeySubmitResult struct {
	OK         bool             `json:"ok"`
	JobID      string           `json:"job_id,omitempty"`
	AccountID  string           `json:"account_id,omitempty"`
	Email      string           `json:"email,omitempty"`
	State      string           `json:"state,omitempty"`
	Message    string           `json:"message,omitempty"`
	ErrorCode  string           `json:"error_code,omitempty"`
	SiteStatus *BykeySiteStatus `json:"site_status,omitempty"`
	Error      string           `json:"error,omitempty"`
}

type BykeyRemoteStatus struct {
	OK             bool   `json:"ok"`
	AccountID      string `json:"account_id,omitempty"`
	Email          string `json:"email,omitempty"`
	RuntimeStatus  string `json:"runtime_status,omitempty"`
	DeliveryState  string `json:"delivery_state,omitempty"`
	CanReauthorize bool   `json:"can_reauthorize,omitempty"`
	IsDead         bool   `json:"is_dead,omitempty"`
	SyncedAt       string `json:"synced_at,omitempty"`
	Error          string `json:"error,omitempty"`
}

func defaultBykeyConfig() BykeyPlatformConfig {
	return BykeyPlatformConfig{
		Enabled:              false,
		BaseURL:              "https://agy.bykey.ai",
		AutoClaimQuota:       true,
		AutoReplaceOnAnomaly: true,
		AutoPushOnHigh5h:     true,
		DefaultPreRefreshMin: 10,
		MinRemaining5hToSwap: 20.0,
	}
}

func normalizeBykeyConfig(c *BykeyPlatformConfig) {
	if strings.TrimSpace(c.BaseURL) == "" {
		c.BaseURL = "https://agy.bykey.ai"
	}
	c.BaseURL = strings.TrimRight(strings.TrimSpace(c.BaseURL), "/")
	if c.DefaultPreRefreshMin < 0 {
		c.DefaultPreRefreshMin = 0
	}
	if c.DefaultPreRefreshMin > 290 {
		c.DefaultPreRefreshMin = 290
	}
	if c.MinRemaining5hToSwap <= 0 {
		c.MinRemaining5hToSwap = 20.0
	}
	if c.MinRemaining5hToSwap > 100 {
		c.MinRemaining5hToSwap = 100.0
	}
}

func validateBykeyBaseURL(raw string) (string, error) {
	s := strings.TrimRight(strings.TrimSpace(raw), "/")
	if s == "" {
		return "https://agy.bykey.ai", nil
	}
	u, err := url.Parse(s)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return "", fmt.Errorf("台子 Base URL 必须为合法的 https:// 或 http:// 地址")
	}
	return s, nil
}

// BykeyClient talks to external agy.bykey.ai-compatible Open API (/open/v1/*) endpoints.
type BykeyClient struct {
	vault    *LocalVault
	cliProxy string

	mu          sync.Mutex
	accessToken string
	tokenExp    time.Time
	tokenKey    string // baseURL + "|" + username

	siteMu         sync.Mutex
	lastSiteStatus *BykeySiteStatus

	// Testable hooks for deterministic unit/acceptance testing (nil in production)
	submitHook   func(email, rt, proxyURL string) BykeySubmitResult
	statusHook   func(accountID, email string) BykeyRemoteStatus
	siteDiagHook func() BykeySiteStatus
}

func (bc *BykeyClient) LastSiteStatus() *BykeySiteStatus {
	bc.siteMu.Lock()
	defer bc.siteMu.Unlock()
	if bc.lastSiteStatus == nil {
		return nil
	}
	cp := *bc.lastSiteStatus
	return &cp
}

func (bc *BykeyClient) saveSiteStatus(s BykeySiteStatus) *BykeySiteStatus {
	if s.CheckedAt == "" {
		s.CheckedAt = time.Now().UTC().Format(time.RFC3339)
	}
	bc.siteMu.Lock()
	cp := s
	bc.lastSiteStatus = &cp
	bc.siteMu.Unlock()
	out := cp
	return &out
}

func isWebsiteSideFailure(s *BykeySiteStatus) bool {
	if s == nil {
		return false
	}
	switch s.StatusCode {
	case "no_quota", "no_batches", "cloudflare_blocked", "auth_failed", "rate_limited", "maintenance_5xx", "unreachable", "not_configured":
		return true
	default:
		return false
	}
}

func formatSiteStatusAlertLine(s *BykeySiteStatus) string {
	if s == nil {
		return ""
	}
	line := fmt.Sprintf("【当前网站情况：%s】%s", s.StatusLabel, s.Summary)
	if s.Suggestion != "" {
		line += " ｜ 建议：" + s.Suggestion
	}
	return line
}

func parseFlexibleQuotaSummary(raw []byte) BykeyQuotaSummary {
	var top map[string]any
	if json.Unmarshal(raw, &top) != nil {
		return BykeyQuotaSummary{}
	}
	qm, _ := top["quota"].(map[string]any)
	if qm == nil {
		return BykeyQuotaSummary{}
	}
	getBool := func(keys ...string) bool {
		for _, k := range keys {
			if v, ok := qm[k].(bool); ok {
				return v
			}
		}
		return false
	}
	getInt := func(keys ...string) int {
		for _, k := range keys {
			if v, ok := qm[k].(float64); ok {
				return int(v)
			}
		}
		return 0
	}
	getStr := func(keys ...string) string {
		for _, k := range keys {
			if v, ok := qm[k].(string); ok && strings.TrimSpace(v) != "" {
				return strings.TrimSpace(v)
			}
		}
		return ""
	}
	return BykeyQuotaSummary{
		CanCreate:          getBool("canCreate", "can_create"),
		SharedAvailable:    getInt("sharedAvailable", "shared_available"),
		SharedHeld:         getInt("sharedHeld", "shared_held"),
		DedicatedAvailable: getInt("dedicatedAvailable", "dedicated_available"),
		NextClaimAt:        getStr("nextClaimAt", "next_claim_at"),
	}
}

type bykeyHTTPMeta struct {
	StatusCode  int
	LatencyMs   int64
	ContentType string
	RetryAfter  string
	CFBlocked   bool
}

func classifyBykeyHTTPError(baseURL string, meta bykeyHTTPMeta, raw []byte, err error, stage string) BykeySiteStatus {
	nowStr := time.Now().UTC().Format(time.RFC3339)
	s := BykeySiteStatus{
		CheckedAt:  nowStr,
		BaseURL:    baseURL,
		HTTPStatus: meta.StatusCode,
		LatencyMs:  meta.LatencyMs,
	}
	rawMsg := extractBykeyErrorMessage(raw)
	if err != nil {
		s.RawError = err.Error()
	} else if rawMsg != "" {
		s.RawError = rawMsg
	}

	if meta.CFBlocked || (err != nil && strings.Contains(err.Error(), "Cloudflare")) {
		s.StatusCode = "cloudflare_blocked"
		s.Severity = "err"
		s.Reachable = true
		s.StatusLabel = "Cloudflare 人机拦截"
		s.Summary = fmt.Sprintf("目标站点 %s 返回 HTTP 403 Cloudflare 人机验证盾，当前出口无法直调 Open API（延迟 %dms）。", baseURL, meta.LatencyMs)
		s.Suggestion = "请确认站点 /open/v1/ 已放行，或切换可放行的出口代理；也可直接复制下方已生成的标准批量 JSON 到已过盾的网页端粘贴提交。"
		return s
	}

	if err != nil && meta.StatusCode == 0 {
		low := strings.ToLower(err.Error())
		reason := "网络连接异常"
		switch {
		case strings.Contains(low, "timeout") || strings.Contains(low, "deadline exceeded"):
			reason = "请求超时（网站响应过慢、宕机或代理链路卡顿）"
		case strings.Contains(low, "no such host") || strings.Contains(low, "dns"):
			reason = "域名 DNS 解析失败（域名可能已更换或本地 DNS 异常）"
		case strings.Contains(low, "connection refused") || strings.Contains(low, "actively refused") || strings.Contains(low, "reset"):
			reason = "连接被拒绝或重置（网站服务未启动、端口关闭或代理异常）"
		case strings.Contains(low, "tls") || strings.Contains(low, "x509") || strings.Contains(low, "certificate"):
			reason = "HTTPS / TLS 握手失败（证书异常或网络劫持）"
		}
		s.StatusCode = "unreachable"
		s.Severity = "err"
		s.Reachable = false
		s.StatusLabel = "网站无法连接"
		s.Summary = fmt.Sprintf("无法连接 %s（%s，耗时 %dms）。", baseURL, reason, meta.LatencyMs)
		s.Suggestion = "请检查目标站点是否宕机/换域名，或检查本机代理通道是否正常。"
		return s
	}

	s.Reachable = true
	switch {
	case meta.StatusCode == http.StatusUnauthorized || meta.StatusCode == http.StatusForbidden:
		s.StatusCode = "auth_failed"
		s.Severity = "err"
		s.AuthOK = false
		s.StatusLabel = "鉴权失败/无权限"
		detail := rawMsg
		if detail == "" {
			detail = "账号密码无效、Token 过期或已被站点禁用"
		}
		s.Summary = fmt.Sprintf("站点 %s 在线（HTTP %d，%dms），但%s失败：%s。", baseURL, meta.StatusCode, meta.LatencyMs, stage, detail)
		s.Suggestion = "请检查台子登录账号与密码是否正确、账号是否在网页端被封禁/停用，更新后重新点击「保存台子配置」。"
	case meta.StatusCode == http.StatusTooManyRequests:
		s.StatusCode = "rate_limited"
		s.Severity = "warn"
		s.AuthOK = stage != "登录鉴权"
		s.StatusLabel = "网站限流 (429)"
		raHint := ""
		if meta.RetryAfter != "" {
			raHint = fmt.Sprintf("，站点要求 %s 秒后重试", meta.RetryAfter)
		}
		s.Summary = fmt.Sprintf("站点 %s 在线但触发频率限制（HTTP 429%s，%dms）。%s", baseURL, raHint, meta.LatencyMs, rawMsg)
		s.Suggestion = "请放缓批量上号/巡检频率，稍等片刻后重试。"
	case meta.StatusCode >= 500:
		s.StatusCode = "maintenance_5xx"
		s.Severity = "err"
		s.StatusLabel = fmt.Sprintf("网站异常/维护中 (%d)", meta.StatusCode)
		detail := rawMsg
		if detail == "" {
			detail = http.StatusText(meta.StatusCode)
		}
		s.Summary = fmt.Sprintf("站点 %s 服务端异常或正在维护（HTTP %d %s，%dms）。", baseURL, meta.StatusCode, detail, meta.LatencyMs)
		s.Suggestion = "网站后端当前不可用，请稍后点击「检测网站状态」确认恢复后再上号。"
	default:
		s.StatusCode = "api_error"
		s.Severity = "warn"
		s.AuthOK = stage != "登录鉴权"
		s.StatusLabel = fmt.Sprintf("接口返回异常 (%d)", meta.StatusCode)
		s.Summary = fmt.Sprintf("站点 %s 在线但%s返回 HTTP %d（%dms）：%s。", baseURL, stage, meta.StatusCode, meta.LatencyMs, rawMsg)
		s.Suggestion = "请根据上方错误提示检查批次设置、代理地址或账号状态。"
	}
	return s
}

func extractBykeyErrorMessage(raw []byte) string {
	if len(raw) == 0 {
		return ""
	}
	var m struct {
		Message string `json:"message"`
		Error   string `json:"error"`
		Detail  string `json:"detail"`
		Item    struct {
			Message string `json:"message"`
		} `json:"item"`
	}
	if json.Unmarshal(raw, &m) == nil {
		for _, cand := range []string{m.Message, m.Item.Message, m.Error, m.Detail} {
			if s := strings.TrimSpace(cand); s != "" {
				return truncateStr(s, 180)
			}
		}
	}
	txt := strings.TrimSpace(string(raw))
	if strings.HasPrefix(strings.ToLower(txt), "<!doctype") || strings.HasPrefix(strings.ToLower(txt), "<html") {
		return "服务端返回 HTML 页面而非 JSON（可能处于维护页或网关错误页）"
	}
	return truncateStr(txt, 180)
}

func buildSiteStatusFromOptions(baseURL string, latencyMs int64, batches []BykeyBatchOption, quota BykeyQuotaSummary) BykeySiteStatus {
	now := time.Now().UTC()
	names := make([]string, 0, len(batches))
	for i, b := range batches {
		if i >= 6 {
			break
		}
		names = append(names, b.Label)
	}
	qCopy := quota
	nextMin := computeResetRemainingMinutes(quota.NextClaimAt, now)
	s := BykeySiteStatus{
		CheckedAt:          now.Format(time.RFC3339),
		BaseURL:            baseURL,
		Reachable:          true,
		AuthOK:             true,
		HTTPStatus:         http.StatusOK,
		LatencyMs:          latencyMs,
		OpenBatchCount:     len(batches),
		OpenBatchNames:     names,
		Quota:              &qCopy,
		NextClaimRemainMin: nextMin,
	}

	if len(batches) == 0 {
		s.StatusCode = "no_batches"
		s.Severity = "warn"
		s.StatusLabel = "暂停收号（无开放批次）"
		s.Summary = fmt.Sprintf("网站 %s 在线且登录正常（%dms），但当前没有开放支持 RT 上号的投递批次（可能已收满或暂停收号）。", baseURL, latencyMs)
		s.Suggestion = "请等待网站新开投递批次后再试，或登录网页端查看最新收号公告。"
		return s
	}

	if !quota.CanCreate && quota.SharedAvailable <= 0 && quota.DedicatedAvailable <= 0 {
		s.StatusCode = "no_quota"
		s.Severity = "warn"
		s.StatusLabel = "缺口已满 / 等待配额"
		nextHint := ""
		if nextMin != nil && *nextMin > 0 {
			nextHint = fmt.Sprintf("，预计约 %d 分钟后可再次申领", *nextMin)
		} else if quota.NextClaimAt != "" {
			nextHint = fmt.Sprintf("（下次申领时间 %s）", quota.NextClaimAt)
		}
		s.Summary = fmt.Sprintf("网站 %s 在线（%dms），当前有 %d 个开放批次（%s），但账号可建单配额与共享缺口均为 0（已持有 %d）%s。", baseURL, latencyMs, len(batches), strings.Join(names, "、"), quota.SharedHeld, nextHint)
		s.Suggestion = "请等待网站释放新共享缺口或冷却结束后再自动上号（若已开启自动申领配额，缺口放出后将自动申领）。"
		return s
	}

	s.StatusCode = "ready"
	s.Severity = "ok"
	s.StatusLabel = "正常收号中"
	s.Summary = fmt.Sprintf("网站 %s 正常在线（%dms），开放 %d 个批次（%s），可建单=%v · 共享缺口=%d · 专属配额=%d。", baseURL, latencyMs, len(batches), strings.Join(names, "、"), quota.CanCreate, quota.SharedAvailable, quota.DedicatedAvailable)
	s.Suggestion = "网站接口与收号配额均正常；若仍提示单号上号失败，请检查该 RT 是否有效、邮箱是否已在站内重复提交、或所填代理是否可用。"
	return s
}

// DiagnoseSiteStatus actively probes the configured platform (auth + intake options + quota)
// and returns a structured, operator-friendly snapshot of the current website situation.
func (bc *BykeyClient) DiagnoseSiteStatus(forceAuth bool) BykeySiteStatus {
	if bc.siteDiagHook != nil {
		return *bc.saveSiteStatus(bc.siteDiagHook())
	}
	cfg := bc.vault.GetBykeyConfigSecret()
	base := strings.TrimRight(strings.TrimSpace(cfg.BaseURL), "/")
	if base == "" {
		base = "https://agy.bykey.ai"
	}
	if strings.TrimSpace(cfg.Username) == "" || strings.TrimSpace(cfg.Password) == "" {
		return *bc.saveSiteStatus(BykeySiteStatus{
			CheckedAt:   time.Now().UTC().Format(time.RFC3339),
			BaseURL:     base,
			StatusCode:  "not_configured",
			Severity:    "warn",
			StatusLabel: "未配置台子账号",
			Summary:     fmt.Sprintf("尚未配置 %s 的登录账号与密码，无法自动探测网站收号状态。", base),
			Suggestion:  "请先在上方填写台子账号与密码并点击「保存台子配置」，然后再检测网站状态或自动上号。",
		})
	}
	opts := bc.fetchIntakeOptionsInternal(forceAuth)
	if opts.SiteStatus != nil {
		return *opts.SiteStatus
	}
	return *bc.saveSiteStatus(BykeySiteStatus{
		CheckedAt:   time.Now().UTC().Format(time.RFC3339),
		BaseURL:     base,
		StatusCode:  "api_error",
		Severity:    "err",
		StatusLabel: "探测异常",
		Summary:     opts.Error,
		RawError:    opts.Error,
	})
}

func newBykeyClient(vault *LocalVault, cliProxy string) *BykeyClient {
	return &BykeyClient{
		vault:    vault,
		cliProxy: cliProxy,
	}
}

func (bc *BykeyClient) InvalidateToken() {
	bc.mu.Lock()
	bc.accessToken = ""
	bc.tokenExp = time.Time{}
	bc.mu.Unlock()
	bc.siteMu.Lock()
	bc.lastSiteStatus = nil
	bc.siteMu.Unlock()
}

func (bc *BykeyClient) buildURL(cfg BykeyPlatformConfig, pathname string) string {
	base := strings.TrimRight(strings.TrimSpace(cfg.BaseURL), "/")
	if base == "" {
		base = "https://agy.bykey.ai"
	}
	full := base + pathname
	if strings.EqualFold(strings.TrimSpace(cfg.Product), "claude") {
		if strings.Contains(full, "?") {
			full += "&product=claude"
		} else {
			full += "?product=claude"
		}
	}
	return full
}

func (bc *BykeyClient) doJSONWithMeta(method, targetURL, bearer string, bodyObj any) (int, []byte, bykeyHTTPMeta, error) {
	started := time.Now()
	var meta bykeyHTTPMeta
	var bodyReader io.Reader
	if bodyObj != nil {
		b, err := json.Marshal(bodyObj)
		if err != nil {
			return 0, nil, meta, err
		}
		bodyReader = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, targetURL, bodyReader)
	if err != nil {
		return 0, nil, meta, err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "google-rt-manager/1.1.2")
	if bodyObj != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	client := newLocalOutboundHTTPClient(bc.cliProxy, 20*time.Second)
	resp, err := client.Do(req)
	meta.LatencyMs = time.Since(started).Milliseconds()
	if err != nil {
		return 0, nil, meta, err
	}
	defer resp.Body.Close()
	meta.StatusCode = resp.StatusCode
	meta.ContentType = resp.Header.Get("Content-Type")
	meta.RetryAfter = strings.TrimSpace(resp.Header.Get("Retry-After"))
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	if err != nil {
		return resp.StatusCode, nil, meta, err
	}
	// Detect HTML Cloudflare challenge responses cleanly without attempting to bypass
	ct := strings.ToLower(meta.ContentType)
	if resp.StatusCode == http.StatusForbidden && strings.Contains(ct, "text/html") && (bytes.Contains(raw, []byte("Just a moment")) || bytes.Contains(raw, []byte("Cloudflare")) || bytes.Contains(raw, []byte("请稍候"))) {
		meta.CFBlocked = true
		return resp.StatusCode, raw, meta, fmt.Errorf("目标站点返回 Cloudflare 人机防护拦截（HTTP 403），请确认该域名 /open/v1/ 已放行 API 访问或切换允许直连的出口代理")
	}
	return resp.StatusCode, raw, meta, nil
}

func (bc *BykeyClient) doJSON(method, targetURL, bearer string, bodyObj any) (int, []byte, error) {
	st, raw, _, err := bc.doJSONWithMeta(method, targetURL, bearer, bodyObj)
	return st, raw, err
}

func (bc *BykeyClient) getAccessTokenWithStatus(force bool) (string, BykeyPlatformConfig, *BykeySiteStatus, error) {
	cfg := bc.vault.GetBykeyConfigSecret()
	base := strings.TrimRight(strings.TrimSpace(cfg.BaseURL), "/")
	if base == "" {
		base = "https://agy.bykey.ai"
	}
	if strings.TrimSpace(cfg.Username) == "" || strings.TrimSpace(cfg.Password) == "" {
		ss := bc.saveSiteStatus(BykeySiteStatus{
			BaseURL:     base,
			StatusCode:  "not_configured",
			Severity:    "warn",
			StatusLabel: "未配置台子账号",
			Summary:     fmt.Sprintf("尚未配置 %s 的登录账号与密码。", base),
			Suggestion:  "请先在上方填写台子账号与密码并保存。",
		})
		return "", cfg, ss, fmt.Errorf("请先配置台子（%s）登录账号与密码", base)
	}
	key := cfg.BaseURL + "|" + cfg.Username + "|" + cfg.Product
	bc.mu.Lock()
	if !force && bc.accessToken != "" && bc.tokenKey == key && time.Now().Before(bc.tokenExp) {
		tok := bc.accessToken
		bc.mu.Unlock()
		return tok, cfg, nil, nil
	}
	bc.mu.Unlock()

	st, raw, meta, err := bc.doJSONWithMeta(http.MethodPost, bc.buildURL(cfg, "/open/v1/auth/token"), "", map[string]string{
		"username": cfg.Username,
		"password": cfg.Password,
	})
	if err != nil {
		ss := bc.saveSiteStatus(classifyBykeyHTTPError(base, meta, raw, err, "登录鉴权"))
		return "", cfg, ss, fmt.Errorf("请求台子鉴权接口失败: %v", err)
	}
	var resp struct {
		AccessToken string `json:"access_token"`
		TokenType   string `json:"token_type"`
		ExpiresIn   int    `json:"expires_in"`
		Error       string `json:"error"`
		Message     string `json:"message"`
	}
	_ = json.Unmarshal(raw, &resp)
	if st < 200 || st >= 300 || resp.AccessToken == "" {
		ss := bc.saveSiteStatus(classifyBykeyHTTPError(base, meta, raw, nil, "登录鉴权"))
		msg := resp.Message
		if msg == "" {
			msg = resp.Error
		}
		if msg == "" {
			msg = extractBykeyErrorMessage(raw)
		}
		return "", cfg, ss, fmt.Errorf("台子登录换取 Open API Token 失败 (HTTP %d): %s", st, msg)
	}
	ttl := resp.ExpiresIn
	if ttl < 180 {
		ttl = 3000
	}
	bc.mu.Lock()
	bc.accessToken = resp.AccessToken
	bc.tokenKey = key
	bc.tokenExp = time.Now().Add(time.Duration(ttl-120) * time.Second)
	bc.mu.Unlock()
	return resp.AccessToken, cfg, nil, nil
}

func (bc *BykeyClient) GetAccessToken(force bool) (string, BykeyPlatformConfig, error) {
	tok, cfg, _, err := bc.getAccessTokenWithStatus(force)
	return tok, cfg, err
}

func (bc *BykeyClient) FetchIntakeOptions() BykeyOptionsResult {
	return bc.fetchIntakeOptionsInternal(false)
}

func (bc *BykeyClient) fetchIntakeOptionsInternal(forceAuth bool) BykeyOptionsResult {
	tok, cfg, authSS, err := bc.getAccessTokenWithStatus(forceAuth)
	if err != nil {
		return BykeyOptionsResult{OK: false, SiteStatus: authSS, Error: err.Error()}
	}
	base := strings.TrimRight(strings.TrimSpace(cfg.BaseURL), "/")
	if base == "" {
		base = "https://agy.bykey.ai"
	}
	st, raw, meta, err := bc.doJSONWithMeta(http.MethodGet, bc.buildURL(cfg, "/open/v1/intake/options"), tok, nil)
	if st == http.StatusUnauthorized {
		tok, cfg, authSS, err = bc.getAccessTokenWithStatus(true)
		if err != nil {
			return BykeyOptionsResult{OK: false, SiteStatus: authSS, Error: err.Error()}
		}
		st, raw, meta, err = bc.doJSONWithMeta(http.MethodGet, bc.buildURL(cfg, "/open/v1/intake/options"), tok, nil)
	}
	if err != nil {
		ss := bc.saveSiteStatus(classifyBykeyHTTPError(base, meta, raw, err, "查询收号批次"))
		return BykeyOptionsResult{OK: false, SiteStatus: ss, Error: err.Error()}
	}
	if st < 200 || st >= 300 {
		ss := bc.saveSiteStatus(classifyBykeyHTTPError(base, meta, raw, nil, "查询收号批次"))
		return BykeyOptionsResult{OK: false, SiteStatus: ss, Error: fmt.Sprintf("拉取台子投递批次失败 (HTTP %d): %s", st, extractBykeyErrorMessage(raw))}
	}
	var parsed struct {
		Templates []struct {
			TemplateKey      string   `json:"templateKey"`
			TemplateRevision int      `json:"templateRevision"`
			Name             string   `json:"name"`
			CredentialTypes  []string `json:"credentialTypes"`
			Batches          []struct {
				BatchID string `json:"batchId"`
				Code    string `json:"code"`
				Name    string `json:"name"`
			} `json:"batches"`
		} `json:"templates"`
	}
	if err := json.Unmarshal(raw, &parsed); err != nil {
		ss := bc.saveSiteStatus(BykeySiteStatus{
			BaseURL:     base,
			Reachable:   true,
			AuthOK:      true,
			HTTPStatus:  st,
			LatencyMs:   meta.LatencyMs,
			StatusCode:  "api_error",
			Severity:    "err",
			StatusLabel: "返回格式异常",
			Summary:     fmt.Sprintf("站点 %s 返回的批次数据无法解析（%s）。", base, err.Error()),
			Suggestion:  "目标站点可能正在升级接口或返回了非 JSON 维护页面。",
			RawError:    err.Error(),
		})
		return BykeyOptionsResult{OK: false, SiteStatus: ss, Error: "解析台子批次 JSON 失败: " + err.Error()}
	}
	quota := parseFlexibleQuotaSummary(raw)
	var opts []BykeyBatchOption
	for _, t := range parsed.Templates {
		supportsRT := len(t.CredentialTypes) == 0
		for _, ct := range t.CredentialTypes {
			if strings.EqualFold(ct, "AGY_REFRESH_TOKEN") || strings.Contains(strings.ToUpper(ct), "REFRESH_TOKEN") {
				supportsRT = true
				break
			}
		}
		if !supportsRT {
			continue
		}
		rev := t.TemplateRevision
		if rev < 1 {
			rev = 1
		}
		for _, b := range t.Batches {
			lbl := strings.TrimSpace(b.Name)
			if b.Code != "" {
				if lbl != "" {
					lbl += " / " + b.Code
				} else {
					lbl = b.Code
				}
			}
			if t.Name != "" {
				lbl = t.Name + " · " + lbl
			}
			opts = append(opts, BykeyBatchOption{
				TemplateKey:      t.TemplateKey,
				TemplateRevision: rev,
				TemplateName:     t.Name,
				BatchID:          b.BatchID,
				Code:             b.Code,
				Name:             b.Name,
				Label:            lbl,
			})
		}
	}
	if opts == nil {
		opts = []BykeyBatchOption{}
	}
	ss := bc.saveSiteStatus(buildSiteStatusFromOptions(base, meta.LatencyMs, opts, quota))
	return BykeyOptionsResult{
		OK:         true,
		Quota:      quota,
		Batches:    opts,
		SiteStatus: ss,
	}
}

func (bc *BykeyClient) ClaimQuota(tok string, cfg BykeyPlatformConfig) error {
	st, raw, err := bc.doJSON(http.MethodPost, bc.buildURL(cfg, "/open/v1/intake/quota/claim"), tok, map[string]string{
		"requestId": randomHexID("claim_", 12),
	})
	if err != nil {
		return err
	}
	if st < 200 || st >= 300 {
		return fmt.Errorf("领取台子上号缺口失败 (HTTP %d): %s", st, truncateStr(string(raw), 160))
	}
	return nil
}

// SubmitChildRT submits a Google Antigravity child RT to agy.bykey.ai via POST /open/v1/intake/jobs.
// Even if caller only provides a bare 1//... refresh_token (empty email), automatically resolves
// the Google email via RT->AT->userinfo and wraps {"email","refresh_token"} transparently!
func (bc *BykeyClient) SubmitChildRT(email, refreshToken, proxyOverride string) BykeySubmitResult {
	rt := strings.TrimSpace(refreshToken)
	if !strings.HasPrefix(rt, "1//") {
		return BykeySubmitResult{OK: false, Error: "无效的 refresh_token（必须以 1// 开头）"}
	}
	em := strings.ToLower(strings.TrimSpace(email))

	if bc.submitHook != nil {
		return bc.submitHook(em, rt, proxyOverride)
	}

	// Auto-resolve email from RT if user only pasted a bare 1//... RT!
	if em == "" || !strings.Contains(em, "@") {
		atRes := agRtToAtLocal(rt, bc.cliProxy)
		if atRes.OK && atRes.AccessToken != "" {
			if resolvedEm, _, _ := fetchGoogleEmailFromAT(atRes.AccessToken, bc.cliProxy); resolvedEm != "" {
				em = strings.ToLower(strings.TrimSpace(resolvedEm))
			}
		}
	}
	if em == "" || !strings.Contains(em, "@") {
		return BykeySubmitResult{OK: false, Error: "无法从该 RT 自动反查 Google 邮箱（请确认 RT 有效，或在导入时附带 邮箱----1//...）"}
	}

	tok, cfg, authSS, err := bc.getAccessTokenWithStatus(false)
	if err != nil {
		return BykeySubmitResult{OK: false, Email: em, SiteStatus: authSS, Error: err.Error()}
	}
	base := strings.TrimRight(strings.TrimSpace(cfg.BaseURL), "/")
	if base == "" {
		base = "https://agy.bykey.ai"
	}

	tplKey := strings.TrimSpace(cfg.TemplateKey)
	tplRev := cfg.TemplateRevision
	batchID := strings.TrimSpace(cfg.BatchID)

	// Fetch live options to verify site condition, quota, or auto-select first valid RT template/batch
	opts := bc.FetchIntakeOptions()
	siteStatus := opts.SiteStatus
	if !opts.OK {
		return BykeySubmitResult{OK: false, Email: em, SiteStatus: siteStatus, Error: opts.Error}
	}
	if tplKey == "" || batchID == "" {
		if len(opts.Batches) > 0 {
			tplKey = opts.Batches[0].TemplateKey
			tplRev = opts.Batches[0].TemplateRevision
			batchID = opts.Batches[0].BatchID
		}
	}
	if tplKey == "" || batchID == "" {
		return BykeySubmitResult{OK: false, Email: em, SiteStatus: siteStatus, Error: "台子当前无可用投递批次（可能暂停收号或批次已收满）"}
	}
	if !opts.Quota.CanCreate && cfg.AutoClaimQuota {
		if claimErr := bc.ClaimQuota(tok, cfg); claimErr != nil {
			if siteStatus != nil && siteStatus.StatusCode == "no_quota" {
				return BykeySubmitResult{OK: false, Email: em, SiteStatus: siteStatus, Error: fmt.Sprintf("台子当前配额/缺口不足，自动申领失败：%v", claimErr)}
			}
		} else {
			// Refresh live quota snapshot after claim succeeded
			if refreshed := bc.FetchIntakeOptions(); refreshed.SiteStatus != nil {
				siteStatus = refreshed.SiteStatus
			}
		}
	}
	if tplRev < 1 {
		tplRev = 1
	}

	payload := map[string]any{
		"email":              em,
		"templateKey":        tplKey,
		"templateRevision":   tplRev,
		"batchId":            batchID,
		"clientSubmissionId": randomHexID("kp_", 12),
		"credentialType":     "AGY_REFRESH_TOKEN",
		"antigravityAccount": map[string]string{
			"email":         em,
			"refresh_token": rt,
		},
	}
	px := strings.TrimSpace(proxyOverride)
	if px == "" {
		px = strings.TrimSpace(cfg.DefaultProxyURL)
	}
	if px != "" {
		payload["proxyUrl"] = px
	} else {
		payload["randomProxy"] = true
	}

	st, raw, meta, err := bc.doJSONWithMeta(http.MethodPost, bc.buildURL(cfg, "/open/v1/intake/jobs"), tok, payload)
	if err != nil {
		errSS := bc.saveSiteStatus(classifyBykeyHTTPError(base, meta, raw, err, "提交上号"))
		return BykeySubmitResult{OK: false, Email: em, SiteStatus: errSS, Error: "提交上号请求失败: " + err.Error()}
	}
	var resp struct {
		Item struct {
			JobID     string `json:"jobId"`
			AccountID string `json:"accountId"`
			Email     string `json:"email"`
			State     string `json:"state"`
			ErrorCode string `json:"errorCode"`
			Message   string `json:"message"`
		} `json:"item"`
		Error   string `json:"error"`
		Message string `json:"message"`
	}
	_ = json.Unmarshal(raw, &resp)
	if st < 200 || st >= 300 {
		// If HTTP 401/403/429/5xx, update site status directly; otherwise keep live site status (ready / no_quota / etc.)!
		if st == http.StatusUnauthorized || st == http.StatusForbidden || st == http.StatusTooManyRequests || st >= 500 {
			siteStatus = bc.saveSiteStatus(classifyBykeyHTTPError(base, meta, raw, nil, "提交上号"))
		} else if siteStatus == nil {
			siteStatus = bc.saveSiteStatus(classifyBykeyHTTPError(base, meta, raw, nil, "提交上号"))
		}
		msg := resp.Message
		if msg == "" {
			msg = resp.Error
		}
		if msg == "" {
			msg = extractBykeyErrorMessage(raw)
		}
		return BykeySubmitResult{
			OK:         false,
			Email:      em,
			ErrorCode:  resp.Item.ErrorCode,
			SiteStatus: siteStatus,
			Error:      fmt.Sprintf("台子上号被拒绝 (HTTP %d): %s", st, msg),
		}
	}

	jobID := resp.Item.JobID
	acctID := resp.Item.AccountID
	state := resp.Item.State
	msg := resp.Item.Message

	// Short poll (up to 3 polls x 1.5s) to catch instant completion / immediate rejection
	if jobID != "" && state != "completed" && state != "failed" && state != "rejected" && state != "cancelled" {
		for attempt := 0; attempt < 3; attempt++ {
			time.Sleep(1500 * time.Millisecond)
			pst, praw, perr := bc.doJSON(http.MethodGet, bc.buildURL(cfg, "/open/v1/intake/jobs/"+url.PathEscape(jobID)), tok, nil)
			if perr != nil || pst < 200 || pst >= 300 {
				break
			}
			var pr struct {
				Item struct {
					AccountID string `json:"accountId"`
					State     string `json:"state"`
					ErrorCode string `json:"errorCode"`
					Message   string `json:"message"`
				} `json:"item"`
			}
			if json.Unmarshal(praw, &pr) == nil && pr.Item.State != "" {
				state = pr.Item.State
				if pr.Item.AccountID != "" {
					acctID = pr.Item.AccountID
				}
				if pr.Item.Message != "" {
					msg = pr.Item.Message
				}
				if state == "completed" || state == "failed" || state == "rejected" || state == "cancelled" {
					break
				}
			}
		}
	}

	if state == "failed" || state == "rejected" || state == "cancelled" {
		return BykeySubmitResult{
			OK:         false,
			JobID:      jobID,
			AccountID:  acctID,
			Email:      em,
			State:      state,
			SiteStatus: siteStatus,
			Error:      fmt.Sprintf("台子录入任务 %s: %s", state, msg),
		}
	}
	return BykeySubmitResult{
		OK:         true,
		JobID:      jobID,
		AccountID:  acctID,
		Email:      em,
		State:      state,
		Message:    msg,
		SiteStatus: siteStatus,
	}
}

type BykeyBatchItemInput struct {
	Email        string `json:"email"`
	RefreshToken string `json:"refresh_token"`
	ProxyURL     string `json:"proxy_url,omitempty"`
}

type BykeyBatchItemStatus struct {
	Row     int    `json:"row"`
	Email   string `json:"email"`
	State   string `json:"state"`
	JobID   string `json:"job_id,omitempty"`
	Message string `json:"message,omitempty"`
}

type BykeyBatchSubmitResult struct {
	OK         bool                   `json:"ok"`
	BatchJobID string                 `json:"batch_job_id,omitempty"`
	Submitted  int                    `json:"submitted"`
	Failed     int                    `json:"failed"`
	Items      []BykeyBatchItemStatus `json:"items,omitempty"`
	ExportJSON string                 `json:"export_json,omitempty"`
	SiteStatus *BykeySiteStatus       `json:"site_status,omitempty"`
	Error      string                 `json:"error,omitempty"`
}

// SubmitBatchChildRTs submits up to 500 accounts via POST /open/v1/intake/batches (批量账号 JSON 提交).
// Only refresh_token is strictly required from user input: any entry with missing email automatically
// resolves its Google email via RT->AT->userinfo, requiring ZERO password and ZERO 2FA!
func (bc *BykeyClient) SubmitBatchChildRTs(inputs []BykeyBatchItemInput, defaultProxy string) BykeyBatchSubmitResult {
	if len(inputs) == 0 {
		return BykeyBatchSubmitResult{OK: false, Error: "批量上号列表为空"}
	}
	if len(inputs) > 500 {
		inputs = inputs[:500]
	}

	// Build normalized {"email","refresh_token","proxy_url"?} JSON entries (auto-resolving missing email from RT)
	normalized := make([]map[string]string, 0, len(inputs))
	seenEmail := map[string]bool{}
	var preErrs []BykeyBatchItemStatus
	for idx, in := range inputs {
		rt := strings.TrimSpace(in.RefreshToken)
		if !strings.HasPrefix(rt, "1//") {
			preErrs = append(preErrs, BykeyBatchItemStatus{Row: idx + 1, Email: in.Email, State: "invalid", Message: "RT 必须以 1// 开头"})
			continue
		}
		em := strings.ToLower(strings.TrimSpace(in.Email))
		if (em == "" || !strings.Contains(em, "@")) && bc.submitHook == nil {
			atRes := agRtToAtLocal(rt, bc.cliProxy)
			if atRes.OK && atRes.AccessToken != "" {
				if resolvedEm, _, _ := fetchGoogleEmailFromAT(atRes.AccessToken, bc.cliProxy); resolvedEm != "" {
					em = strings.ToLower(strings.TrimSpace(resolvedEm))
				}
			}
		}
		if em == "" || !strings.Contains(em, "@") {
			preErrs = append(preErrs, BykeyBatchItemStatus{Row: idx + 1, State: "invalid", Message: "无法反查邮箱，请确认 RT 有效"})
			continue
		}
		if seenEmail[em] {
			continue
		}
		seenEmail[em] = true
		row := map[string]string{
			"email":         em,
			"refresh_token": rt,
		}
		px := strings.TrimSpace(in.ProxyURL)
		if px == "" {
			px = strings.TrimSpace(defaultProxy)
		}
		if px != "" {
			row["proxy_url"] = px
		}
		normalized = append(normalized, row)
	}

	exportBytes, _ := json.MarshalIndent(normalized, "", "  ")
	exportJSON := string(exportBytes)
	if len(normalized) == 0 {
		return BykeyBatchSubmitResult{OK: false, Failed: len(preErrs), Items: preErrs, ExportJSON: exportJSON, Error: "未解析出有效的 email + refresh_token 账号"}
	}

	// Support deterministic testing via submitHook
	if bc.submitHook != nil {
		var items []BykeyBatchItemStatus
		okCnt, failCnt := 0, len(preErrs)
		items = append(items, preErrs...)
		for i, row := range normalized {
			r := bc.submitHook(row["email"], row["refresh_token"], row["proxy_url"])
			if r.OK {
				okCnt++
				items = append(items, BykeyBatchItemStatus{Row: i + 1, Email: row["email"], State: r.State, JobID: r.JobID, Message: r.Message})
			} else {
				failCnt++
				items = append(items, BykeyBatchItemStatus{Row: i + 1, Email: row["email"], State: "failed", Message: r.Error})
			}
		}
		return BykeyBatchSubmitResult{OK: okCnt > 0, BatchJobID: randomHexID("batch_", 6), Submitted: okCnt, Failed: failCnt, Items: items, ExportJSON: exportJSON}
	}

	tok, cfg, authSS, err := bc.getAccessTokenWithStatus(false)
	if err != nil {
		return BykeyBatchSubmitResult{OK: false, ExportJSON: exportJSON, SiteStatus: authSS, Error: err.Error()}
	}
	base := strings.TrimRight(strings.TrimSpace(cfg.BaseURL), "/")
	if base == "" {
		base = "https://agy.bykey.ai"
	}
	tplKey := strings.TrimSpace(cfg.TemplateKey)
	tplRev := cfg.TemplateRevision
	batchID := strings.TrimSpace(cfg.BatchID)
	opts := bc.FetchIntakeOptions()
	siteStatus := opts.SiteStatus
	if !opts.OK {
		return BykeyBatchSubmitResult{OK: false, ExportJSON: exportJSON, SiteStatus: siteStatus, Error: opts.Error}
	}
	if tplKey == "" || batchID == "" {
		if len(opts.Batches) > 0 {
			tplKey = opts.Batches[0].TemplateKey
			tplRev = opts.Batches[0].TemplateRevision
			batchID = opts.Batches[0].BatchID
		}
	}
	if tplKey == "" || batchID == "" {
		return BykeyBatchSubmitResult{OK: false, ExportJSON: exportJSON, SiteStatus: siteStatus, Error: "台子当前无可用投递批次，已为您生成标准批量 JSON（可直接粘贴到网页批量提交框）"}
	}
	if !opts.Quota.CanCreate && cfg.AutoClaimQuota {
		if claimErr := bc.ClaimQuota(tok, cfg); claimErr != nil {
			if siteStatus != nil && siteStatus.StatusCode == "no_quota" {
				return BykeyBatchSubmitResult{OK: false, ExportJSON: exportJSON, SiteStatus: siteStatus, Error: fmt.Sprintf("台子当前缺口/配额已满，自动申领失败：%v（已为您生成标准批量 JSON 备用）", claimErr)}
			}
		} else {
			if refreshed := bc.FetchIntakeOptions(); refreshed.SiteStatus != nil {
				siteStatus = refreshed.SiteStatus
			}
		}
	}
	if tplRev < 1 {
		tplRev = 1
	}

	// Apply global default proxy if row didn't specify one
	if defPx := strings.TrimSpace(cfg.DefaultProxyURL); defPx != "" {
		for _, row := range normalized {
			if row["proxy_url"] == "" {
				row["proxy_url"] = defPx
			}
		}
	}

	st, raw, meta, err := bc.doJSONWithMeta(http.MethodPost, bc.buildURL(cfg, "/open/v1/intake/batches"), tok, map[string]any{
		"requestId":        randomHexID("kpbatch_", 12),
		"templateKey":      tplKey,
		"templateRevision": tplRev,
		"batchId":          batchID,
		"accounts":         normalized,
	})
	if err != nil {
		errSS := bc.saveSiteStatus(classifyBykeyHTTPError(base, meta, raw, err, "批量提交上号"))
		return BykeyBatchSubmitResult{OK: false, ExportJSON: exportJSON, SiteStatus: errSS, Error: "提交批量账号 JSON 失败: " + err.Error()}
	}
	var createResp struct {
		ID      string `json:"id"`
		Error   string `json:"error"`
		Message string `json:"message"`
	}
	_ = json.Unmarshal(raw, &createResp)
	if st < 200 || st >= 300 || createResp.ID == "" {
		if st == http.StatusUnauthorized || st == http.StatusForbidden || st == http.StatusTooManyRequests || st >= 500 {
			siteStatus = bc.saveSiteStatus(classifyBykeyHTTPError(base, meta, raw, nil, "批量提交上号"))
		} else if siteStatus == nil {
			siteStatus = bc.saveSiteStatus(classifyBykeyHTTPError(base, meta, raw, nil, "批量提交上号"))
		}
		msg := createResp.Message
		if msg == "" {
			msg = createResp.Error
		}
		if msg == "" {
			msg = extractBykeyErrorMessage(raw)
		}
		return BykeyBatchSubmitResult{OK: false, ExportJSON: exportJSON, SiteStatus: siteStatus, Error: fmt.Sprintf("台子批量上号被拒绝 (HTTP %d): %s", st, msg)}
	}

	// Poll batch status briefly (2 x 1.5s)
	var items []BykeyBatchItemStatus
	items = append(items, preErrs...)
	for attempt := 0; attempt < 2; attempt++ {
		time.Sleep(1500 * time.Millisecond)
		pst, praw, perr := bc.doJSON(http.MethodGet, bc.buildURL(cfg, "/open/v1/intake/batches/"+url.PathEscape(createResp.ID)), tok, nil)
		if perr != nil || pst < 200 || pst >= 300 {
			break
		}
		var pr struct {
			Items []struct {
				Row     int    `json:"row"`
				Email   string `json:"email"`
				State   string `json:"state"`
				JobID   string `json:"jobId"`
				Message string `json:"message"`
			} `json:"items"`
		}
		if json.Unmarshal(praw, &pr) == nil && len(pr.Items) > 0 {
			items = append([]BykeyBatchItemStatus{}, preErrs...)
			for _, it := range pr.Items {
				items = append(items, BykeyBatchItemStatus{
					Row:     it.Row,
					Email:   it.Email,
					State:   it.State,
					JobID:   it.JobID,
					Message: it.Message,
				})
			}
			break
		}
	}
	return BykeyBatchSubmitResult{
		OK:         true,
		BatchJobID: createResp.ID,
		Submitted:  len(normalized),
		Failed:     len(preErrs),
		Items:      items,
		ExportJSON: exportJSON,
		SiteStatus: siteStatus,
	}
}

func (bc *BykeyClient) GetAccountStatus(accountID, email string) BykeyRemoteStatus {
	if bc.statusHook != nil {
		return bc.statusHook(accountID, email)
	}
	id := strings.TrimSpace(accountID)
	if id == "" {
		return BykeyRemoteStatus{OK: false, Error: "缺少台子 accountId"}
	}
	tok, cfg, err := bc.GetAccessToken(false)
	if err != nil {
		return BykeyRemoteStatus{OK: false, Error: err.Error()}
	}
	st, raw, err := bc.doJSON(http.MethodGet, bc.buildURL(cfg, "/open/v1/accounts/"+url.PathEscape(id)+"/status"), tok, nil)
	if err != nil || st < 200 || st >= 300 {
		return BykeyRemoteStatus{OK: false, Error: fmt.Sprintf("查询台子账号状态失败 (HTTP %d)", st)}
	}
	var parsed struct {
		Item struct {
			AccountID      string `json:"accountId"`
			ID             string `json:"id"`
			Email          string `json:"email"`
			RuntimeStatus  string `json:"runtimeStatus"`
			DeliveryState  string `json:"deliveryState"`
			CanReauthorize bool   `json:"canReauthorize"`
			SyncedAt       string `json:"syncedAt"`
		} `json:"item"`
	}
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return BykeyRemoteStatus{OK: false, Error: err.Error()}
	}
	rs := strings.ToLower(strings.TrimSpace(parsed.Item.RuntimeStatus))
	ds := strings.ToLower(strings.TrimSpace(parsed.Item.DeliveryState))
	isDead := strings.Contains(rs, "dead") || strings.Contains(rs, "ban") || strings.Contains(rs, "disable") ||
		strings.Contains(rs, "revoke") || strings.Contains(rs, "invalid") ||
		strings.Contains(ds, "dead") || strings.Contains(ds, "ban") || strings.Contains(ds, "disable")
	aid := parsed.Item.AccountID
	if aid == "" {
		aid = parsed.Item.ID
	}
	return BykeyRemoteStatus{
		OK:             true,
		AccountID:      aid,
		Email:          parsed.Item.Email,
		RuntimeStatus:  parsed.Item.RuntimeStatus,
		DeliveryState:  parsed.Item.DeliveryState,
		CanReauthorize: parsed.Item.CanReauthorize,
		IsDead:         isDead,
		SyncedAt:       parsed.Item.SyncedAt,
	}
}

func truncateStr(s string, maxLen int) string {
	s = strings.TrimSpace(s)
	if len(s) <= maxLen {
		return s
	}
	return s[:maxLen] + "…"
}

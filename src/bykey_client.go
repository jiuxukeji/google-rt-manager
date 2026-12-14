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

type BykeyOptionsResult struct {
	OK      bool               `json:"ok"`
	Quota   BykeyQuotaSummary  `json:"quota"`
	Batches []BykeyBatchOption `json:"batches"`
	Error   string             `json:"error,omitempty"`
}

type BykeySubmitResult struct {
	OK        bool   `json:"ok"`
	JobID     string `json:"job_id,omitempty"`
	AccountID string `json:"account_id,omitempty"`
	Email     string `json:"email,omitempty"`
	State     string `json:"state,omitempty"`
	Message   string `json:"message,omitempty"`
	ErrorCode string `json:"error_code,omitempty"`
	Error     string `json:"error,omitempty"`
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

	// Testable hooks for deterministic unit/acceptance testing (nil in production)
	submitHook func(email, rt, proxyURL string) BykeySubmitResult
	statusHook func(accountID, email string) BykeyRemoteStatus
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

func (bc *BykeyClient) doJSON(method, targetURL, bearer string, bodyObj any) (int, []byte, error) {
	var bodyReader io.Reader
	if bodyObj != nil {
		b, err := json.Marshal(bodyObj)
		if err != nil {
			return 0, nil, err
		}
		bodyReader = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, targetURL, bodyReader)
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "google-rt-manager/1.1.0")
	if bodyObj != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	client := newLocalOutboundHTTPClient(bc.cliProxy, 20*time.Second)
	resp, err := client.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	if err != nil {
		return resp.StatusCode, nil, err
	}
	// Detect HTML Cloudflare challenge responses cleanly without attempting to bypass
	ct := strings.ToLower(resp.Header.Get("Content-Type"))
	if resp.StatusCode == http.StatusForbidden && strings.Contains(ct, "text/html") && (bytes.Contains(raw, []byte("Just a moment")) || bytes.Contains(raw, []byte("Cloudflare")) || bytes.Contains(raw, []byte("请稍候"))) {
		return resp.StatusCode, raw, fmt.Errorf("目标站点返回 Cloudflare 人机防护拦截（HTTP 403），请确认该域名 /open/v1/ 已放行 API 访问或切换允许直连的出口代理")
	}
	return resp.StatusCode, raw, nil
}

func (bc *BykeyClient) GetAccessToken(force bool) (string, BykeyPlatformConfig, error) {
	cfg := bc.vault.GetBykeyConfigSecret()
	if strings.TrimSpace(cfg.Username) == "" || strings.TrimSpace(cfg.Password) == "" {
		return "", cfg, fmt.Errorf("请先配置台子（agy.bykey.ai）登录账号与密码")
	}
	key := cfg.BaseURL + "|" + cfg.Username + "|" + cfg.Product
	bc.mu.Lock()
	if !force && bc.accessToken != "" && bc.tokenKey == key && time.Now().Before(bc.tokenExp) {
		tok := bc.accessToken
		bc.mu.Unlock()
		return tok, cfg, nil
	}
	bc.mu.Unlock()

	st, raw, err := bc.doJSON(http.MethodPost, bc.buildURL(cfg, "/open/v1/auth/token"), "", map[string]string{
		"username": cfg.Username,
		"password": cfg.Password,
	})
	if err != nil {
		return "", cfg, fmt.Errorf("请求台子鉴权接口失败: %v", err)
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
		msg := resp.Message
		if msg == "" {
			msg = resp.Error
		}
		if msg == "" {
			msg = strings.TrimSpace(string(raw))
			if len(msg) > 160 {
				msg = msg[:160]
			}
		}
		return "", cfg, fmt.Errorf("台子登录换取 Open API Token 失败 (HTTP %d): %s", st, msg)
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
	return resp.AccessToken, cfg, nil
}

func (bc *BykeyClient) FetchIntakeOptions() BykeyOptionsResult {
	tok, cfg, err := bc.GetAccessToken(false)
	if err != nil {
		return BykeyOptionsResult{OK: false, Error: err.Error()}
	}
	st, raw, err := bc.doJSON(http.MethodGet, bc.buildURL(cfg, "/open/v1/intake/options"), tok, nil)
	if st == http.StatusUnauthorized {
		tok, cfg, err = bc.GetAccessToken(true)
		if err != nil {
			return BykeyOptionsResult{OK: false, Error: err.Error()}
		}
		st, raw, err = bc.doJSON(http.MethodGet, bc.buildURL(cfg, "/open/v1/intake/options"), tok, nil)
	}
	if err != nil {
		return BykeyOptionsResult{OK: false, Error: err.Error()}
	}
	if st < 200 || st >= 300 {
		return BykeyOptionsResult{OK: false, Error: fmt.Sprintf("拉取台子投递批次失败 (HTTP %d): %s", st, truncateStr(string(raw), 180))}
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
		Quota BykeyQuotaSummary `json:"quota"`
	}
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return BykeyOptionsResult{OK: false, Error: "解析台子批次 JSON 失败: " + err.Error()}
	}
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
	return BykeyOptionsResult{
		OK:      true,
		Quota:   parsed.Quota,
		Batches: opts,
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

	tok, cfg, err := bc.GetAccessToken(false)
	if err != nil {
		return BykeySubmitResult{OK: false, Email: em, Error: err.Error()}
	}

	tplKey := strings.TrimSpace(cfg.TemplateKey)
	tplRev := cfg.TemplateRevision
	batchID := strings.TrimSpace(cfg.BatchID)

	// Fetch live options to verify quota or auto-select first valid RT template/batch
	opts := bc.FetchIntakeOptions()
	if opts.OK {
		if tplKey == "" || batchID == "" {
			if len(opts.Batches) > 0 {
				tplKey = opts.Batches[0].TemplateKey
				tplRev = opts.Batches[0].TemplateRevision
				batchID = opts.Batches[0].BatchID
			}
		}
		if !opts.Quota.CanCreate && cfg.AutoClaimQuota {
			_ = bc.ClaimQuota(tok, cfg)
		}
	}
	if tplKey == "" || batchID == "" {
		return BykeySubmitResult{OK: false, Email: em, Error: "台子当前无可用投递批次（请先在台子配置页点「拉取可用批次」确认站点正在收号）"}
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

	st, raw, err := bc.doJSON(http.MethodPost, bc.buildURL(cfg, "/open/v1/intake/jobs"), tok, payload)
	if err != nil {
		return BykeySubmitResult{OK: false, Email: em, Error: "提交上号请求失败: " + err.Error()}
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
		msg := resp.Message
		if msg == "" {
			msg = resp.Error
		}
		if msg == "" {
			msg = truncateStr(string(raw), 200)
		}
		return BykeySubmitResult{
			OK:        false,
			Email:     em,
			ErrorCode: resp.Item.ErrorCode,
			Error:     fmt.Sprintf("台子上号被拒绝 (HTTP %d): %s", st, msg),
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
			OK:        false,
			JobID:     jobID,
			AccountID: acctID,
			Email:     em,
			State:     state,
			Error:     fmt.Sprintf("台子录入任务 %s: %s", state, msg),
		}
	}
	return BykeySubmitResult{
		OK:        true,
		JobID:     jobID,
		AccountID: acctID,
		Email:     em,
		State:     state,
		Message:   msg,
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
	OK        bool                   `json:"ok"`
	BatchJobID string                `json:"batch_job_id,omitempty"`
	Submitted int                    `json:"submitted"`
	Failed    int                    `json:"failed"`
	Items     []BykeyBatchItemStatus `json:"items,omitempty"`
	ExportJSON string                `json:"export_json,omitempty"`
	Error     string                 `json:"error,omitempty"`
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

	tok, cfg, err := bc.GetAccessToken(false)
	if err != nil {
		return BykeyBatchSubmitResult{OK: false, ExportJSON: exportJSON, Error: err.Error()}
	}
	tplKey := strings.TrimSpace(cfg.TemplateKey)
	tplRev := cfg.TemplateRevision
	batchID := strings.TrimSpace(cfg.BatchID)
	opts := bc.FetchIntakeOptions()
	if opts.OK {
		if tplKey == "" || batchID == "" {
			if len(opts.Batches) > 0 {
				tplKey = opts.Batches[0].TemplateKey
				tplRev = opts.Batches[0].TemplateRevision
				batchID = opts.Batches[0].BatchID
			}
		}
		if !opts.Quota.CanCreate && cfg.AutoClaimQuota {
			_ = bc.ClaimQuota(tok, cfg)
		}
	}
	if tplKey == "" || batchID == "" {
		return BykeyBatchSubmitResult{OK: false, ExportJSON: exportJSON, Error: "台子当前无可用投递批次，已为您生成标准批量 JSON（可直接粘贴到网页批量提交框）"}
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

	st, raw, err := bc.doJSON(http.MethodPost, bc.buildURL(cfg, "/open/v1/intake/batches"), tok, map[string]any{
		"requestId":        randomHexID("kpbatch_", 12),
		"templateKey":      tplKey,
		"templateRevision": tplRev,
		"batchId":          batchID,
		"accounts":         normalized,
	})
	if err != nil {
		return BykeyBatchSubmitResult{OK: false, ExportJSON: exportJSON, Error: "提交批量账号 JSON 失败: " + err.Error()}
	}
	var createResp struct {
		ID      string `json:"id"`
		Error   string `json:"error"`
		Message string `json:"message"`
	}
	_ = json.Unmarshal(raw, &createResp)
	if st < 200 || st >= 300 || createResp.ID == "" {
		msg := createResp.Message
		if msg == "" {
			msg = createResp.Error
		}
		if msg == "" {
			msg = truncateStr(string(raw), 200)
		}
		return BykeyBatchSubmitResult{OK: false, ExportJSON: exportJSON, Error: fmt.Sprintf("台子批量上号被拒绝 (HTTP %d): %s", st, msg)}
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

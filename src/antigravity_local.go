//go:build windows

package main

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	agOAuthAuthURL     = "https://accounts.google.com/o/oauth2/v2/auth"
	agOAuthTokenURL    = "https://oauth2.googleapis.com/token"
	agOAuthUserinfoURL = "https://www.googleapis.com/oauth2/v2/userinfo"
	agOAuthRevokeURL   = "https://oauth2.googleapis.com/revoke"
	agCloudBase        = "https://daily-cloudcode-pa.googleapis.com"
	agCloudSandboxBase = "https://daily-cloudcode-pa.sandbox.googleapis.com"
	agCloudProdBase    = "https://cloudcode-pa.googleapis.com"
	agUserAgent        = "antigravity/1.0"
)

var agQuotaEndpoints = []string{agCloudBase, agCloudSandboxBase}

var agBanProbeEndpoints = []string{
	agCloudBase + "/v1internal:generateContent",
	agCloudProdBase + "/v1internal:generateContent",
}

var (
	agOAuthCfgMu          sync.RWMutex
	agOAuthClientIDVal    = strings.TrimSpace(os.Getenv("AG_OAUTH_CLIENT_ID"))
	agOAuthClientSecVal   = strings.TrimSpace(os.Getenv("AG_OAUTH_CLIENT_SECRET"))
	agOAuthClientFromEnv  = agOAuthClientIDVal != "" && agOAuthClientSecVal != ""
)

func setActiveOAuthClient(clientID, clientSecret string) {
	agOAuthCfgMu.Lock()
	defer agOAuthCfgMu.Unlock()
	agOAuthClientIDVal = strings.TrimSpace(clientID)
	agOAuthClientSecVal = strings.TrimSpace(clientSecret)
}

func getActiveOAuthClient() (string, string) {
	agOAuthCfgMu.RLock()
	defer agOAuthCfgMu.RUnlock()
	return agOAuthClientIDVal, agOAuthClientSecVal
}

var agOAuthScopes = strings.Join([]string{
	"openid",
	"https://www.googleapis.com/auth/userinfo.email",
	"https://www.googleapis.com/auth/userinfo.profile",
	"https://www.googleapis.com/auth/cloud-platform",
	"https://www.googleapis.com/auth/aicode",
	"https://www.googleapis.com/auth/cclog",
	"https://www.googleapis.com/auth/experimentsandconfigs",
}, " ")

var agAllModels = []string{
	"gemini-4-neon-extra-high", "gemini-4-neon-high", "gemini-4-neon-medium", "gemini-4-neon-low",
	"gemini-4-carbon-high", "gemini-4-carbon-medium", "gemini-4-carbon-low",
	"gemini-4-argon-high", "gemini-4-argon-medium", "gemini-4-argon-low",
	"gemini-4-hydrogen-sonar", "gemini-4-hydrogen-high", "gemini-4-hydrogen-medium", "gemini-4-hydrogen-low",
	"gemini-3.8-flash-tiered", "gemini-3.5-flash-lite", "gemini-3-flash",
	"gemini-3.1-flash-image", "gemini-3.1-flash-lite",
	"gemini-2.5-flash", "gemini-2.5-flash-lite", "gemini-2.5-flash-thinking",
	"claude-opus-5-5-max", "claude-opus-5-5-high", "claude-opus-5-5-medium", "claude-opus-5-5-low",
	"claude-sonnet-5-5-high", "claude-sonnet-5-5-medium", "claude-sonnet-5-5-low",
}

var agFastProbeModels = []string{"gemini-3-flash", "gemini-4-neon-high"}

func generatePKCELocal() (verifier, challenge, state string) {
	vb := make([]byte, 32)
	_, _ = rand.Read(vb)
	verifier = base64.RawURLEncoding.EncodeToString(vb)
	sum := sha256.Sum256([]byte(verifier))
	challenge = base64.RawURLEncoding.EncodeToString(sum[:])
	sb := make([]byte, 12)
	_, _ = rand.Read(sb)
	state = hex.EncodeToString(sb)
	return
}

func buildAntigravityAuthURL(port int, state, challenge string) string {
	cid, _ := getActiveOAuthClient()
	q := url.Values{}
	q.Set("client_id", cid)
	q.Set("response_type", "code")
	q.Set("scope", agOAuthScopes)
	q.Set("redirect_uri", fmt.Sprintf("http://127.0.0.1:%d/oauth2callback", port))
	q.Set("access_type", "offline")
	q.Set("prompt", "select_account consent")
	q.Set("code_challenge_method", "S256")
	q.Set("code_challenge", challenge)
	q.Set("state", state)
	return agOAuthAuthURL + "?" + q.Encode()
}

type agTokenExchangeResult struct {
	OK           bool   `json:"ok"`
	RefreshToken string `json:"refresh_token,omitempty"`
	AccessToken  string `json:"access_token,omitempty"`
	Email        string `json:"email,omitempty"`
	DisplayName  string `json:"display_name,omitempty"`
	GoogleSub    string `json:"google_sub,omitempty"`
	Scopes       string `json:"scopes,omitempty"`
	ExpiresIn    int    `json:"expires_in,omitempty"`
	Error        string `json:"error,omitempty"`
}

func exchangeAntigravityCodeLocal(code string, port int, verifier, proxyURL string) agTokenExchangeResult {
	code = strings.TrimSpace(code)
	if code == "" {
		return agTokenExchangeResult{OK: false, Error: "缺少授权码 code"}
	}
	cid, csec := getActiveOAuthClient()
	if cid == "" || csec == "" {
		return agTokenExchangeResult{OK: false, Error: "请先在界面「OAuth 客户端配置」或环境变量 AG_OAUTH_CLIENT_ID / AG_OAUTH_CLIENT_SECRET 中填写 Google OAuth Client ID 与 Secret"}
	}
	client := newLocalOutboundHTTPClient(proxyURL, 22*time.Second)
	form := url.Values{}
	form.Set("client_id", cid)
	form.Set("client_secret", csec)
	form.Set("code", code)
	form.Set("grant_type", "authorization_code")
	form.Set("redirect_uri", fmt.Sprintf("http://127.0.0.1:%d/oauth2callback", port))
	form.Set("code_verifier", verifier)

	var resp *http.Response
	var err error
	for attempt := 1; attempt <= 2; attempt++ {
		req, _ := http.NewRequest(http.MethodPost, agOAuthTokenURL, strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("User-Agent", agUserAgent)
		resp, err = client.Do(req)
		if err == nil {
			break
		}
		time.Sleep(500 * time.Millisecond)
	}
	if err != nil {
		return agTokenExchangeResult{OK: false, Error: "连接 Google Token 接口超时或网络异常: " + err.Error()}
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 512<<10))
	var tok struct {
		AccessToken  string `json:"access_token"`
		RefreshToken string `json:"refresh_token"`
		IDToken      string `json:"id_token"`
		Scope        string `json:"scope"`
		ExpiresIn    int    `json:"expires_in"`
		Error        string `json:"error"`
		ErrorDesc    string `json:"error_description"`
	}
	_ = json.Unmarshal(raw, &tok)
	if resp.StatusCode < 200 || resp.StatusCode >= 300 || tok.AccessToken == "" {
		msg := tok.ErrorDesc
		if msg == "" {
			msg = tok.Error
		}
		return agTokenExchangeResult{OK: false, Error: fmt.Sprintf("换取 Token 失败 (HTTP %d): %s", resp.StatusCode, msg)}
	}
	if tok.RefreshToken == "" {
		return agTokenExchangeResult{OK: false, Error: "Google 未返回 refresh_token（请确认已同意授权）"}
	}

	var email, name, sub string
	if parts := strings.Split(tok.IDToken, "."); len(parts) >= 2 {
		if b, err := base64.RawURLEncoding.DecodeString(parts[1]); err == nil {
			var claims struct {
				Email string `json:"email"`
				Name  string `json:"name"`
				Sub   string `json:"sub"`
			}
			if json.Unmarshal(b, &claims) == nil {
				email = claims.Email
				name = claims.Name
				sub = claims.Sub
			}
		}
	}
	if ureq, err := http.NewRequest(http.MethodGet, agOAuthUserinfoURL, nil); err == nil {
		ureq.Header.Set("Authorization", "Bearer "+tok.AccessToken)
		ureq.Header.Set("User-Agent", agUserAgent)
		if uresp, err := client.Do(ureq); err == nil {
			defer uresp.Body.Close()
			if uresp.StatusCode == 200 {
				var info struct {
					Email string `json:"email"`
					Name  string `json:"name"`
					ID    string `json:"id"`
					Sub   string `json:"sub"`
				}
				if json.NewDecoder(uresp.Body).Decode(&info) == nil {
					if info.Email != "" {
						email = info.Email
					}
					if info.Name != "" {
						name = info.Name
					}
					if info.ID != "" {
						sub = info.ID
					} else if info.Sub != "" {
						sub = info.Sub
					}
				}
			}
		}
	}
	if tok.ExpiresIn <= 0 {
		tok.ExpiresIn = 3600
	}
	return agTokenExchangeResult{
		OK:           true,
		RefreshToken: tok.RefreshToken,
		AccessToken:  tok.AccessToken,
		Email:        email,
		DisplayName:  name,
		GoogleSub:    sub,
		Scopes:       tok.Scope,
		ExpiresIn:    tok.ExpiresIn,
	}
}

type agRtToAtResult struct {
	OK          bool   `json:"ok"`
	Revoked     bool   `json:"revoked"`
	AccessToken string `json:"access_token,omitempty"`
	ExpiresIn   int    `json:"expires_in,omitempty"`
	Scope       string `json:"scope,omitempty"`
	HTTPCode    int    `json:"http,omitempty"`
	Error       string `json:"error,omitempty"`
	Detail      string `json:"detail,omitempty"`
}

func agRtToAtLocal(rt, proxyURL string) agRtToAtResult {
	clean := strings.TrimSpace(rt)
	if !strings.HasPrefix(clean, "1//") {
		return agRtToAtResult{OK: false, Error: "RT 格式不正确（应以 1// 开头）"}
	}
	cid, csec := getActiveOAuthClient()
	if cid == "" || csec == "" {
		return agRtToAtResult{OK: false, Error: "未配置 Google OAuth Client ID / Secret（请在界面「OAuth 客户端配置」或环境变量设置）"}
	}
	client := newLocalOutboundHTTPClient(proxyURL, 20*time.Second)
	form := url.Values{}
	form.Set("client_id", cid)
	form.Set("client_secret", csec)
	form.Set("refresh_token", clean)
	form.Set("grant_type", "refresh_token")

	req, _ := http.NewRequest(http.MethodPost, agOAuthTokenURL, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("User-Agent", agUserAgent)
	resp, err := client.Do(req)
	if err != nil {
		return agRtToAtResult{OK: false, Error: "网络不通或连接超时", Detail: err.Error()}
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 256<<10))
	var d struct {
		AccessToken string `json:"access_token"`
		ExpiresIn   int    `json:"expires_in"`
		Scope       string `json:"scope"`
		Error       string `json:"error"`
		ErrorDesc   string `json:"error_description"`
	}
	_ = json.Unmarshal(raw, &d)
	if resp.StatusCode < 200 || resp.StatusCode >= 300 || d.AccessToken == "" {
		desc := d.ErrorDesc
		if desc == "" {
			desc = d.Error
		}
		low := strings.ToLower(desc)
		revoked := strings.Contains(low, "revoked") || strings.Contains(low, "expired") || strings.Contains(low, "invalid_grant")
		msg := fmt.Sprintf("换发失败: %s (HTTP %d)", desc, resp.StatusCode)
		if strings.Contains(low, "revoked") {
			msg = "RT 已被吊销或账号已登出"
		} else if strings.Contains(low, "expired") {
			msg = "RT 已过期"
		} else if strings.Contains(low, "invalid_grant") {
			msg = "RT 无效或与当前 client 不匹配"
		}
		return agRtToAtResult{OK: false, Revoked: revoked, Error: msg, Detail: desc, HTTPCode: resp.StatusCode}
	}
	if d.ExpiresIn <= 0 {
		d.ExpiresIn = 3600
	}
	return agRtToAtResult{OK: true, AccessToken: d.AccessToken, ExpiresIn: d.ExpiresIn, Scope: d.Scope, HTTPCode: resp.StatusCode}
}

func agRevokeRtLocal(rt, proxyURL string) bool {
	clean := strings.TrimSpace(rt)
	if clean == "" {
		return false
	}
	client := newLocalOutboundHTTPClient(proxyURL, 12*time.Second)
	form := url.Values{}
	form.Set("token", clean)
	req, _ := http.NewRequest(http.MethodPost, agOAuthRevokeURL, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := client.Do(req)
	if err != nil {
		return false
	}
	_ = resp.Body.Close()
	return resp.StatusCode >= 200 && resp.StatusCode < 300
}

func agPostJSON(client *http.Client, endpoint, accessToken string, payload any) (int, []byte, error) {
	b, _ := json.Marshal(payload)
	req, err := http.NewRequest(http.MethodPost, endpoint, bytes.NewReader(b))
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Authorization", "Bearer "+accessToken)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", agUserAgent)
	resp, err := client.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	return resp.StatusCode, raw, err
}

func agVerifyRtLocal(rt, proxyURL string) map[string]any {
	atRes := agRtToAtLocal(rt, proxyURL)
	if !atRes.OK {
		return map[string]any{"valid": false, "error": atRes.Error, "detail": atRes.Detail, "http": atRes.HTTPCode}
	}
	client := newLocalOutboundHTTPClient(proxyURL, 16*time.Second)
	tier := ""
	models := 0
	agErr := ""
	st, raw, err := agPostJSON(client, agCloudBase+"/v1internal:loadCodeAssist", atRes.AccessToken, map[string]any{
		"metadata": map[string]string{"pluginType": "GEMINI", "ideType": "ANTIGRAVITY"},
	})
	if err != nil {
		agErr = err.Error()
	} else if st >= 200 && st < 300 {
		var d struct {
			CurrentTier  *struct{ ID string } `json:"currentTier"`
			AllowedTiers []struct{ ID string } `json:"allowedTiers"`
		}
		if json.Unmarshal(raw, &d) == nil {
			if d.CurrentTier != nil && d.CurrentTier.ID != "" {
				tier = d.CurrentTier.ID
			} else if len(d.AllowedTiers) > 0 {
				var ids []string
				for _, t := range d.AllowedTiers {
					if t.ID != "" {
						ids = append(ids, t.ID)
					}
				}
				tier = strings.Join(ids, ",")
			}
		}
		if fst, fraw, ferr := agPostJSON(client, agCloudBase+"/v1internal:fetchAvailableModels", atRes.AccessToken, map[string]any{}); ferr == nil && fst >= 200 && fst < 300 {
			var fm struct {
				Models map[string]any `json:"models"`
			}
			if json.Unmarshal(fraw, &fm) == nil {
				models = len(fm.Models)
			}
		}
	} else {
		agErr = fmt.Sprintf("loadCodeAssist HTTP %d", st)
	}
	detail := "RT 可换发 AT；额度端点未返回模型列表"
	if models > 0 {
		detail = fmt.Sprintf("RT 可换发 AT；可用 %d 个模型", models)
	}
	return map[string]any{
		"valid":      true,
		"tier":       tier,
		"models":     models,
		"agError":    agErr,
		"detail":     detail,
		"expires_in": atRes.ExpiresIn,
	}
}

type ModelQuotaItem struct {
	ModelID        string  `json:"model_id"`
	Group          string  `json:"group"` // claude_3p|gemini_pro|gemini_flash|image|other
	RemainingPct   float64 `json:"remaining_pct"`
	ResetTime      string  `json:"reset_time,omitempty"`
	ResetInMinutes *int    `json:"reset_in_minutes,omitempty"`
}

type AccountHealthSnapshot struct {
	OK                   bool             `json:"ok"`
	CheckedAt            string           `json:"checked_at"`
	LivenessStatus       string           `json:"liveness_status"` // alive|banned|validation_required|kicked_from_family|revoked|exhausted_5h|exhausted_weekly|network_error|unknown
	LivenessLabel        string           `json:"liveness_label"`
	LivenessDetail       string           `json:"liveness_detail,omitempty"`
	ValidationURL        string           `json:"validation_url,omitempty"`
	Email                string           `json:"email,omitempty"`
	Tier                 string           `json:"tier,omitempty"`
	PaidTier             string           `json:"paid_tier,omitempty"`
	CurrentTier          string           `json:"current_tier,omitempty"`
	IsPaidFamilyActive   bool             `json:"is_paid_family_active"`
	Project              string           `json:"project,omitempty"`
	Quota5hPct           *float64         `json:"quota_5h_pct,omitempty"`
	Quota5hResetAt       string           `json:"quota_5h_reset_at,omitempty"`
	Quota5hRemainMin     *int             `json:"quota_5h_remain_min,omitempty"`
	QuotaWeeklyPct       *float64         `json:"quota_weekly_pct,omitempty"`
	QuotaWeeklyResetAt   string           `json:"quota_weekly_reset_at,omitempty"`
	QuotaWeeklyRemainMin *int             `json:"quota_weekly_remain_min,omitempty"`
	ClaudePct            *float64         `json:"claude_pct,omitempty"`
	ClaudeResetAt        string           `json:"claude_reset_at,omitempty"`
	GeminiProPct         *float64         `json:"gemini_pro_pct,omitempty"`
	GeminiProResetAt     string           `json:"gemini_pro_reset_at,omitempty"`
	GeminiFlashPct       *float64         `json:"gemini_flash_pct,omitempty"`
	Models               []ModelQuotaItem `json:"models,omitempty"`
	Buckets              []map[string]any `json:"buckets,omitempty"`
	NetworkErr           bool             `json:"network_err,omitempty"`
	Error                string           `json:"error,omitempty"`
}

func computeResetRemainingMinutes(resetISO string, now time.Time) *int {
	s := strings.TrimSpace(resetISO)
	if s == "" {
		return nil
	}
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		t, err = time.Parse(time.RFC3339Nano, s)
		if err != nil {
			return nil
		}
	}
	diff := t.Sub(now)
	mins := int(diff.Minutes())
	if diff > 0 && diff%time.Minute > 0 {
		mins++
	}
	if mins < 0 {
		mins = 0
	}
	return &mins
}

func isPaidTierName(tier string) bool {
	l := strings.ToLower(strings.TrimSpace(tier))
	return strings.Contains(l, "ultra") || strings.Contains(l, "pro")
}

func classifyModelGroup(modelID string) string {
	l := strings.ToLower(strings.TrimSpace(modelID))
	switch {
	case strings.Contains(l, "claude") || strings.Contains(l, "gpt") || strings.Contains(l, "3p"):
		return "claude_3p"
	case strings.Contains(l, "image") || strings.Contains(l, "imagen"):
		return "image"
	case strings.Contains(l, "flash") || strings.Contains(l, "lite"):
		return "gemini_flash"
	case strings.Contains(l, "gemini") || strings.Contains(l, "neon") || strings.Contains(l, "carbon"):
		return "gemini_pro"
	default:
		return "other"
	}
}

func classifyBanProbeResponse(status int, body string) (outcome, detail, validationURL string) {
	if status >= 200 && status < 300 {
		if strings.Contains(body, `"candidates"`) {
			return "not_banned", "", ""
		}
		return "unknown", "", ""
	}
	if status != http.StatusForbidden {
		return "unknown", "", ""
	}
	low := strings.ToLower(body)
	if strings.Contains(low, "validation_required") || strings.Contains(low, "validation_url") ||
		strings.Contains(low, "verify your account") || strings.Contains(low, "further action is required") {
		var errObj struct {
			Error struct {
				Message string `json:"message"`
				Details []struct {
					Metadata struct {
						ValidationURL string `json:"validation_url"`
					} `json:"metadata"`
				} `json:"details"`
			} `json:"error"`
		}
		_ = json.Unmarshal([]byte(body), &errObj)
		vurl := ""
		for _, d := range errObj.Error.Details {
			if strings.HasPrefix(strings.ToLower(d.Metadata.ValidationURL), "https://") {
				vurl = d.Metadata.ValidationURL
				break
			}
		}
		msg := errObj.Error.Message
		if msg == "" {
			msg = "账号需要人工完成 Google 安全验证（非永久封禁）"
		}
		return "validation_required", msg, vurl
	}
	for _, kw := range []string{"tos_violation", "terms of service", "account suspended", "account disabled", "has been disabled", "abuse", "banned", "3501"} {
		if strings.Contains(low, kw) {
			return "banned", fmt.Sprintf("数据面推理探针 403 确认封禁/禁用 (%s)", kw), ""
		}
	}
	return "unknown", "", ""
}

func probeAccountBanLocal(client *http.Client, accessToken, projectID string) (outcome, detail, validationURL string) {
	reqBody := map[string]any{
		"model":   "gemini-3-flash",
		"project": projectID,
		"request": map[string]any{
			"contents": []map[string]any{
				{"role": "user", "parts": []map[string]string{{"text": "hi"}}},
			},
			"generationConfig": map[string]any{
				"maxOutputTokens": 1,
			},
		},
	}
	rawPayload, _ := json.Marshal(reqBody)
	for _, ep := range agBanProbeEndpoints {
		req, err := http.NewRequest(http.MethodPost, ep, bytes.NewReader(rawPayload))
		if err != nil {
			continue
		}
		req.Header.Set("Authorization", "Bearer "+accessToken)
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("User-Agent", agUserAgent)
		req.Header.Set("Connection", "close")
		req.Close = true
		resp, err := client.Do(req)
		if err != nil {
			continue
		}
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 256<<10))
		resp.Body.Close()
		out, det, vurl := classifyBanProbeResponse(resp.StatusCode, string(raw))
		if out == "banned" || out == "not_banned" || out == "validation_required" {
			return out, det, vurl
		}
	}
	return "unknown", "", ""
}

func livenessStatusLabel(st string) string {
	switch st {
	case "alive":
		return "真存活"
	case "banned":
		return "已封禁/禁用"
	case "validation_required":
		return "需人工验证锁"
	case "kicked_from_family":
		return "已踢出家庭组"
	case "revoked":
		return "RT 已吊销"
	case "exhausted_5h":
		return "5H 额度耗尽"
	case "exhausted_weekly":
		return "周额度耗尽"
	case "network_error":
		return "网络波动"
	default:
		return "未知"
	}
}

func agCheckAccountHealthLocal(rt, expectedPaidTier, proxyURL string, runDataPlaneProbe bool) AccountHealthSnapshot {
	now := time.Now().UTC()
	snap := AccountHealthSnapshot{
		CheckedAt:      now.Format(time.RFC3339),
		LivenessStatus: "unknown",
		LivenessLabel:  "未知",
	}

	atRes := agRtToAtLocal(rt, proxyURL)
	if !atRes.OK {
		if atRes.Revoked {
			snap.LivenessStatus = "revoked"
			snap.LivenessLabel = livenessStatusLabel("revoked")
			snap.LivenessDetail = atRes.Error
			snap.Error = atRes.Error
			return snap
		}
		snap.NetworkErr = true
		snap.LivenessStatus = "network_error"
		snap.LivenessLabel = livenessStatusLabel("network_error")
		snap.LivenessDetail = atRes.Error
		snap.Error = atRes.Error
		return snap
	}

	client := newLocalOutboundHTTPClient(proxyURL, 16*time.Second)
	if em, _, _ := fetchGoogleEmailFromAT(atRes.AccessToken, proxyURL); em != "" {
		snap.Email = strings.ToLower(strings.TrimSpace(em))
	}

	for _, base := range []string{agCloudBase, agCloudSandboxBase, agCloudProdBase} {
		st, raw, err := agPostJSON(client, base+"/v1internal:loadCodeAssist", atRes.AccessToken, map[string]any{
			"metadata": map[string]string{"pluginType": "GEMINI", "ideType": "ANTIGRAVITY"},
		})
		if err != nil {
			continue
		}
		if st == http.StatusForbidden {
			out, det, vurl := classifyBanProbeResponse(st, string(raw))
			if out == "validation_required" {
				snap.LivenessStatus = "validation_required"
				snap.LivenessLabel = livenessStatusLabel("validation_required")
				snap.LivenessDetail = det
				snap.ValidationURL = vurl
			} else if out == "banned" {
				snap.LivenessStatus = "banned"
				snap.LivenessLabel = livenessStatusLabel("banned")
				snap.LivenessDetail = det
			}
			break
		}
		if st < 200 || st >= 300 {
			continue
		}
		var d struct {
			CurrentTier             *struct{ ID string } `json:"currentTier"`
			PaidTier                *struct{ ID string } `json:"paidTier"`
			CloudAICompanionProject string               `json:"cloudaicompanionProject"`
			IneligibleTiers         []struct {
				ReasonCode    string `json:"reasonCode"`
				ReasonMessage string `json:"reasonMessage"`
				ValidationURL string `json:"validationUrl"`
			} `json:"ineligibleTiers"`
		}
		if json.Unmarshal(raw, &d) == nil {
			if d.CurrentTier != nil {
				snap.CurrentTier = strings.TrimSpace(d.CurrentTier.ID)
			}
			if d.PaidTier != nil {
				snap.PaidTier = strings.TrimSpace(d.PaidTier.ID)
			}
			snap.Tier = snap.PaidTier
			if snap.Tier == "" {
				snap.Tier = snap.CurrentTier
			}
			snap.IsPaidFamilyActive = isPaidTierName(snap.PaidTier) || isPaidTierName(snap.CurrentTier)
			snap.Project = strings.TrimSpace(d.CloudAICompanionProject)
			if snap.Tier == "" && len(d.IneligibleTiers) > 0 {
				f := d.IneligibleTiers[0]
				if strings.Contains(strings.ToUpper(f.ReasonCode), "VALIDATION") || f.ValidationURL != "" {
					snap.LivenessStatus = "validation_required"
					snap.LivenessLabel = livenessStatusLabel("validation_required")
					snap.ValidationURL = strings.TrimSpace(f.ValidationURL)
					snap.LivenessDetail = strings.TrimSpace(f.ReasonCode + ": " + f.ReasonMessage)
				}
			}
			break
		}
	}

	var buckets []map[string]any
	for _, base := range agQuotaEndpoints {
		st, raw, err := agPostJSON(client, base+"/v1internal:retrieveUserQuotaSummary", atRes.AccessToken, map[string]any{})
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
		if json.Unmarshal(raw, &d) == nil {
			for _, g := range d.Groups {
				gname := g.DisplayName
				if gname == "" {
					gname = "default"
				}
				for _, b := range g.Buckets {
					bn := b.BucketID
					if bn == "" {
						bn = b.Window
					}
					if bn == "" {
						bn = "?"
					}
					buckets = append(buckets, map[string]any{
						"group":             gname,
						"bucket":            bn,
						"window":            b.Window,
						"remainingFraction": b.RemainingFraction,
						"resetTime":         b.ResetTime,
					})
					if b.RemainingFraction != nil {
						pct := math.Round(*b.RemainingFraction*1000) / 10
						winLow := strings.ToLower(b.Window + " " + b.BucketID + " " + gname)
						isWeekly := strings.Contains(winLow, "week") || strings.Contains(winLow, "7d") || strings.Contains(winLow, "168h")
						is5h := strings.Contains(winLow, "5h") || strings.Contains(winLow, "5_hour") || strings.Contains(winLow, "five") || strings.Contains(winLow, "short")
						if !isWeekly && !is5h && b.ResetTime != "" {
							if rtTime, err := time.Parse(time.RFC3339, b.ResetTime); err == nil {
								if rtTime.Sub(now) > 12*time.Hour {
									isWeekly = true
								} else {
									is5h = true
								}
							}
						}
						if isWeekly {
							if snap.QuotaWeeklyPct == nil || pct < *snap.QuotaWeeklyPct {
								v := pct
								snap.QuotaWeeklyPct = &v
								if b.ResetTime != "" {
									snap.QuotaWeeklyResetAt = b.ResetTime
								}
							}
						} else {
							if snap.Quota5hPct == nil || pct < *snap.Quota5hPct {
								v := pct
								snap.Quota5hPct = &v
								if b.ResetTime != "" {
									snap.Quota5hResetAt = b.ResetTime
								}
							}
						}
						if strings.Contains(winLow, "3p") || strings.Contains(winLow, "claude") || strings.Contains(winLow, "gpt") {
							if snap.ClaudePct == nil || pct < *snap.ClaudePct {
								v := pct
								snap.ClaudePct = &v
								if b.ResetTime != "" {
									snap.ClaudeResetAt = b.ResetTime
								}
							}
						} else if strings.Contains(winLow, "gemini") {
							if snap.GeminiProPct == nil || pct < *snap.GeminiProPct {
								v := pct
								snap.GeminiProPct = &v
								if b.ResetTime != "" {
									snap.GeminiProResetAt = b.ResetTime
								}
							}
						}
					}
				}
			}
		}
		if len(buckets) > 0 {
			break
		}
	}
	if buckets == nil {
		buckets = []map[string]any{}
	}
	snap.Buckets = buckets

	for _, base := range agQuotaEndpoints {
		body := map[string]any{}
		if snap.Project != "" {
			body["project"] = snap.Project
		}
		st, raw, err := agPostJSON(client, base+"/v1internal:fetchAvailableModels", atRes.AccessToken, body)
		if err != nil || st < 200 || st >= 300 {
			continue
		}
		var d struct {
			Models map[string]struct {
				QuotaInfo *struct {
					RemainingFraction *float64 `json:"remainingFraction"`
					ResetTime         string   `json:"resetTime"`
				} `json:"quotaInfo"`
			} `json:"models"`
		}
		if json.Unmarshal(raw, &d) == nil && len(d.Models) > 0 {
			var modelItems []ModelQuotaItem
			for mid, info := range d.Models {
				if info.QuotaInfo == nil || info.QuotaInfo.RemainingFraction == nil {
					continue
				}
				pct := math.Round(*info.QuotaInfo.RemainingFraction*1000) / 10
				grp := classifyModelGroup(mid)
				remMin := computeResetRemainingMinutes(info.QuotaInfo.ResetTime, now)
				modelItems = append(modelItems, ModelQuotaItem{
					ModelID:        mid,
					Group:          grp,
					RemainingPct:   pct,
					ResetTime:      info.QuotaInfo.ResetTime,
					ResetInMinutes: remMin,
				})
				switch grp {
				case "claude_3p":
					if snap.ClaudePct == nil || pct < *snap.ClaudePct {
						v := pct
						snap.ClaudePct = &v
						if info.QuotaInfo.ResetTime != "" {
							snap.ClaudeResetAt = info.QuotaInfo.ResetTime
						}
					}
				case "gemini_pro":
					if snap.GeminiProPct == nil || pct < *snap.GeminiProPct {
						v := pct
						snap.GeminiProPct = &v
						if info.QuotaInfo.ResetTime != "" {
							snap.GeminiProResetAt = info.QuotaInfo.ResetTime
						}
					}
				case "gemini_flash":
					if snap.GeminiFlashPct == nil || pct < *snap.GeminiFlashPct {
						v := pct
						snap.GeminiFlashPct = &v
					}
				}
				if info.QuotaInfo.ResetTime != "" {
					if rtTime, err := time.Parse(time.RFC3339, info.QuotaInfo.ResetTime); err == nil && rtTime.Sub(now) <= 6*time.Hour {
						if snap.Quota5hResetAt == "" || info.QuotaInfo.ResetTime < snap.Quota5hResetAt {
							snap.Quota5hResetAt = info.QuotaInfo.ResetTime
						}
						if snap.Quota5hPct == nil || pct < *snap.Quota5hPct {
							v := pct
							snap.Quota5hPct = &v
						}
					}
				}
			}
			snap.Models = modelItems
			break
		}
	}

	snap.Quota5hRemainMin = computeResetRemainingMinutes(snap.Quota5hResetAt, now)
	snap.QuotaWeeklyRemainMin = computeResetRemainingMinutes(snap.QuotaWeeklyResetAt, now)

	if snap.LivenessStatus == "unknown" && runDataPlaneProbe {
		out, det, vurl := probeAccountBanLocal(client, atRes.AccessToken, snap.Project)
		switch out {
		case "banned":
			snap.LivenessStatus = "banned"
			snap.LivenessDetail = det
		case "validation_required":
			snap.LivenessStatus = "validation_required"
			snap.LivenessDetail = det
			snap.ValidationURL = vurl
		case "not_banned":
			snap.LivenessStatus = "alive"
		}
	}

	if snap.LivenessStatus != "banned" && snap.LivenessStatus != "validation_required" && isPaidTierName(expectedPaidTier) && !snap.IsPaidFamilyActive {
		snap.LivenessStatus = "kicked_from_family"
		snap.LivenessDetail = fmt.Sprintf("预期家庭组付费档位 (%s)，当前档位已降级为 %q（疑似被踢出家庭组或订阅失效）", expectedPaidTier, snap.Tier)
	}

	if snap.LivenessStatus == "unknown" || snap.LivenessStatus == "alive" {
		if snap.QuotaWeeklyPct != nil && *snap.QuotaWeeklyPct <= 1.0 {
			snap.LivenessStatus = "exhausted_weekly"
			snap.LivenessDetail = "周额度已耗尽"
		} else if snap.Quota5hPct != nil && *snap.Quota5hPct <= 1.0 {
			snap.LivenessStatus = "exhausted_5h"
			snap.LivenessDetail = "当前 5H 额度已耗尽，等待刷新"
		} else {
			snap.LivenessStatus = "alive"
		}
	}

	snap.LivenessLabel = livenessStatusLabel(snap.LivenessStatus)
	snap.OK = true
	return snap
}

func agCollectQuotaLocal(rt, proxyURL string) map[string]any {
	snap := agCheckAccountHealthLocal(rt, "", proxyURL, true)
	if !snap.OK {
		return map[string]any{
			"ok":              false,
			"error":           snap.Error,
			"liveness_status": snap.LivenessStatus,
			"liveness_label":  snap.LivenessLabel,
		}
	}
	return map[string]any{
		"ok":                    true,
		"at":                    snap.CheckedAt,
		"health":                snap,
		"buckets":               snap.Buckets,
		"models":                snap.Models,
		"tier":                  snap.Tier,
		"paid_tier":             snap.PaidTier,
		"project":               snap.Project,
		"quota_5h_pct":          snap.Quota5hPct,
		"quota_5h_reset_at":     snap.Quota5hResetAt,
		"quota_5h_remain_min":   snap.Quota5hRemainMin,
		"quota_weekly_pct":      snap.QuotaWeeklyPct,
		"quota_weekly_reset_at": snap.QuotaWeeklyResetAt,
		"claude_pct":            snap.ClaudePct,
		"gemini_pro_pct":        snap.GeminiProPct,
		"gemini_flash_pct":      snap.GeminiFlashPct,
		"liveness_status":       snap.LivenessStatus,
		"liveness_label":        snap.LivenessLabel,
		"liveness_detail":       snap.LivenessDetail,
		"validation_url":        snap.ValidationURL,
	}
}

type agProvisionMeta struct {
	Tier             string
	Project          string
	Onboarded        bool
	IneligibleReason string
	ValidationURL    string
}

func loadAndOnboardAntigravityLocal(client *http.Client, accessToken string) agProvisionMeta {
	var meta agProvisionMeta
	type ineligibleTierItem struct {
		ReasonCode    string `json:"reasonCode"`
		ReasonMessage string `json:"reasonMessage"`
		ValidationURL string `json:"validationUrl"`
	}
	type loadResp struct {
		CurrentTier             *struct{ ID string } `json:"currentTier"`
		PaidTier                *struct{ ID string } `json:"paidTier"`
		CloudAICompanionProject string               `json:"cloudaicompanionProject"`
		AllowedTiers            []struct {
			ID        string `json:"id"`
			IsDefault bool   `json:"isDefault"`
		} `json:"allowedTiers"`
		IneligibleTiers []ineligibleTierItem `json:"ineligibleTiers"`
	}
	captureIneligible := func(items []ineligibleTierItem) {
		for _, f := range items {
			vurl := strings.TrimSpace(f.ValidationURL)
			reason := strings.TrimSpace(strings.TrimPrefix(f.ReasonCode+": "+f.ReasonMessage, ": "))
			if vurl != "" {
				meta.ValidationURL = vurl
				if reason != "" {
					meta.IneligibleReason = reason
				}
				return
			}
			if reason != "" && meta.IneligibleReason == "" {
				meta.IneligibleReason = reason
			}
		}
	}
	callLoad := func() *loadResp {
		st, raw, err := agPostJSON(client, agCloudBase+"/v1internal:loadCodeAssist", accessToken, map[string]any{
			"metadata": map[string]string{"pluginType": "GEMINI", "ideType": "ANTIGRAVITY"},
		})
		if err != nil {
			if meta.IneligibleReason == "" {
				meta.IneligibleReason = "loadCodeAssist 异常: " + err.Error()
			}
			return nil
		}
		if st < 200 || st >= 300 {
			var eObj struct {
				Error struct{ Message string } `json:"error"`
			}
			_ = json.Unmarshal(raw, &eObj)
			msg := eObj.Error.Message
			if msg == "" {
				msg = fmt.Sprintf("HTTP %d", st)
			}
			if meta.IneligibleReason == "" {
				meta.IneligibleReason = fmt.Sprintf("loadCodeAssist(%d): %s", st, msg)
			}
			return nil
		}
		var out loadResp
		if json.Unmarshal(raw, &out) != nil {
			return nil
		}
		return &out
	}

	d := callLoad()
	if d == nil {
		return meta
	}
	if d.PaidTier != nil && d.PaidTier.ID != "" {
		meta.Tier = d.PaidTier.ID
	} else if d.CurrentTier != nil {
		meta.Tier = d.CurrentTier.ID
	}
	meta.Project = d.CloudAICompanionProject
	if len(d.IneligibleTiers) > 0 {
		captureIneligible(d.IneligibleTiers)
	}

	// Auto-onboard fresh Google accounts before probing generateChat (only when no validation lock is blocking)
	if meta.Tier == "" && meta.ValidationURL == "" && len(d.AllowedTiers) > 0 {
		pick := ""
		for _, pref := range []string{"g1-ultra-tier", "g1-pro-tier"} {
			for _, t := range d.AllowedTiers {
				if t.ID == pref {
					pick = t.ID
					break
				}
			}
			if pick != "" {
				break
			}
		}
		if pick == "" {
			for _, t := range d.AllowedTiers {
				if t.IsDefault && t.ID != "" {
					pick = t.ID
					break
				}
			}
		}
		if pick == "" {
			pick = d.AllowedTiers[0].ID
		}
		if pick != "" {
			obBody := map[string]any{
				"tierId":   pick,
				"metadata": map[string]string{"pluginType": "GEMINI", "ideType": "ANTIGRAVITY"},
			}
			if meta.Project != "" {
				obBody["cloudaicompanionProject"] = meta.Project
			}
			for attempt := 0; attempt < 3; attempt++ {
				st, raw, err := agPostJSON(client, agCloudBase+"/v1internal:onboardUser", accessToken, obBody)
				if err != nil {
					break
				}
				if st < 200 || st >= 300 {
					var eObj struct {
						Error struct{ Message string } `json:"error"`
					}
					_ = json.Unmarshal(raw, &eObj)
					meta.IneligibleReason = fmt.Sprintf("onboardUser(%d): %s", st, eObj.Error.Message)
					break
				}
				var op struct {
					Done     bool `json:"done"`
					Response struct {
						CloudAICompanionProject any `json:"cloudaicompanionProject"`
					} `json:"response"`
				}
				if json.Unmarshal(raw, &op) == nil && op.Done {
					meta.Onboarded = true
					meta.Tier = pick
					switch v := op.Response.CloudAICompanionProject.(type) {
					case string:
						if v != "" {
							meta.Project = v
						}
					case map[string]any:
						if idStr, ok := v["id"].(string); ok && idStr != "" {
							meta.Project = idStr
						}
					}
					break
				}
				time.Sleep(1200 * time.Millisecond)
			}
			if d2 := callLoad(); d2 != nil {
				if d2.PaidTier != nil && d2.PaidTier.ID != "" {
					meta.Tier = d2.PaidTier.ID
				} else if d2.CurrentTier != nil && d2.CurrentTier.ID != "" {
					meta.Tier = d2.CurrentTier.ID
				}
				if d2.CloudAICompanionProject != "" {
					meta.Project = d2.CloudAICompanionProject
				}
				if len(d2.IneligibleTiers) > 0 {
					captureIneligible(d2.IneligibleTiers)
				}
			}
		}
	}
	return meta
}

var resetAfterRe = regexp.MustCompile(`(?i)reset after\s+(\d+)\s*s`)

type agVerifyModelsResult struct {
	OK                 bool                  `json:"ok"`
	FastMode           bool                  `json:"fast_mode,omitempty"`
	At                 string                `json:"at,omitempty"`
	DurationMs         int64                 `json:"duration_ms,omitempty"`
	Tested             int                   `json:"tested"`
	Usable             int                   `json:"usable"`
	AccountTier        string                `json:"account_tier,omitempty"`
	AccountProject     string                `json:"account_project,omitempty"`
	Onboarded          bool                  `json:"onboarded,omitempty"`
	ValidationRequired bool                  `json:"validation_required,omitempty"`
	PreconditionDetail string                `json:"precondition_detail,omitempty"`
	ValidationURL      string                `json:"validation_url,omitempty"`
	Results            []LocalModelCheckItem `json:"results"`
	Error              string                `json:"error,omitempty"`
	Detail             string                `json:"detail,omitempty"`
}

func agVerifyModelsLocal(rt string, models []string, mode, proxyURL string) agVerifyModelsResult {
	t0 := time.Now()
	atRes := agRtToAtLocal(rt, proxyURL)
	if !atRes.OK {
		return agVerifyModelsResult{OK: false, Error: atRes.Error, Detail: atRes.Detail}
	}
	fastMode := strings.EqualFold(strings.TrimSpace(mode), "fast")
	allowedSet := map[string]bool{}
	for _, m := range agAllModels {
		allowedSet[m] = true
	}
	var list []string
	if len(models) > 0 {
		for _, m := range models {
			m = strings.TrimSpace(m)
			if allowedSet[m] {
				list = append(list, m)
			}
		}
	}
	if len(list) == 0 {
		if fastMode {
			list = agFastProbeModels
		} else {
			list = agAllModels
		}
	}

	client := newLocalOutboundHTTPClient(proxyURL, 16*time.Second)
	prov := loadAndOnboardAntigravityLocal(client, atRes.AccessToken)
	if prov.ValidationURL != "" {
		reason := prov.IneligibleReason
		if reason == "" {
			reason = "VALIDATION_REQUIRED: Google 要求先完成人工验证后才能调用 Antigravity 模型"
		}
		return agVerifyModelsResult{
			OK:                 true,
			FastMode:           fastMode,
			At:                 time.Now().UTC().Format(time.RFC3339),
			DurationMs:         time.Since(t0).Milliseconds(),
			Tested:             0,
			Usable:             0,
			AccountTier:        prov.Tier,
			AccountProject:     prov.Project,
			Onboarded:          prov.Onboarded,
			ValidationRequired: true,
			PreconditionDetail: reason,
			ValidationURL:      prov.ValidationURL,
			Results:            []LocalModelCheckItem{},
		}
	}
	type ptPair struct{ proj, tier string }
	var cands []ptPair
	addCand := func(p, t string) {
		p = strings.TrimSpace(p)
		if p == "" {
			p = "aicode-consumers"
		}
		t = strings.TrimSpace(t)
		if t == "" {
			t = "g1-ultra-tier"
		}
		for _, x := range cands {
			if x.proj == p && x.tier == t {
				return
			}
		}
		cands = append(cands, ptPair{p, t})
	}
	if prov.Project != "" && prov.Tier != "" {
		addCand(prov.Project, prov.Tier)
	}
	if prov.Tier != "" {
		addCand("aicode-consumers", prov.Tier)
	}
	if prov.Project != "" {
		addCand(prov.Project, "g1-ultra-tier")
	}
	addCand("aicode-consumers", "g1-ultra-tier")
	if prov.Project != "" {
		addCand(prov.Project, "g1-pro-tier")
	}
	addCand("aicode-consumers", "g1-pro-tier")
	if prov.Project != "" {
		addCand(prov.Project, "free-tier")
	}
	addCand("aicode-consumers", "free-tier")

	activeProj, activeTier := cands[0].proj, cands[0].tier

	probeOnce := func(modelID, proj, tier string) (bool, int, string) {
		st, raw, err := agPostJSON(client, agCloudBase+"/v1internal:generateChat", atRes.AccessToken, map[string]any{
			"project":       proj,
			"requestId":     randomHexID("kp-", 6),
			"userMessage":   "Reply with the single word OK.",
			"modelConfigId": modelID,
			"tierId":        tier,
		})
		if err != nil {
			return false, 0, err.Error()
		}
		if st >= 200 && st < 300 {
			return true, st, ""
		}
		var eObj struct {
			Error struct {
				Message string `json:"message"`
				Details []struct {
					Reason     string `json:"reason"`
					Violations []struct {
						Type        string `json:"type"`
						Description string `json:"description"`
					} `json:"violations"`
				} `json:"details"`
			} `json:"error"`
		}
		_ = json.Unmarshal(raw, &eObj)
		msg := eObj.Error.Message
		if len(msg) > 140 {
			msg = msg[:140]
		}
		for _, det := range eObj.Error.Details {
			if det.Reason != "" {
				msg = fmt.Sprintf("%s [%s]", msg, det.Reason)
				break
			}
			if len(det.Violations) > 0 && det.Violations[0].Description != "" {
				msg = fmt.Sprintf("%s [%s %s]", msg, det.Violations[0].Type, det.Violations[0].Description)
				break
			}
		}
		return false, st, strings.TrimSpace(msg)
	}

	var results []LocalModelCheckItem
	precondDetail := prov.IneligibleReason
	for i, m := range list {
		ok, code, errMsg := false, 0, ""
		for attempt := 1; attempt <= 3; attempt++ {
			ok, code, errMsg = probeOnce(m, activeProj, activeTier)
			if i == 0 && attempt == 1 && !ok && code == 400 && strings.Contains(strings.ToLower(errMsg), "precondition") {
				for c := 1; c < len(cands); c++ {
					aok, acode, aerr := probeOnce(m, cands[c].proj, cands[c].tier)
					if aok || acode != 400 {
						activeProj, activeTier = cands[c].proj, cands[c].tier
						ok, code, errMsg = aok, acode, aerr
						break
					}
				}
			}
			if ok {
				break
			}
			if code == 400 && strings.Contains(strings.ToLower(errMsg), "precondition") && precondDetail == "" {
				tDisp := prov.Tier
				if tDisp == "" {
					tDisp = "未开通"
				}
				pDisp := prov.Project
				if pDisp == "" {
					pDisp = "无"
				}
				precondDetail = fmt.Sprintf("Google 返回 Precondition check failed（tier=%s，project=%s；通常因该账号未通过反重力资格验证或地区受限）", tDisp, pDisp)
			}
			if code == 429 && attempt < 3 {
				waitSec := 1
				if mm := resetAfterRe.FindStringSubmatch(errMsg); len(mm) == 2 {
					if s, err := strconv.Atoi(mm[1]); err == nil && s >= 0 && s <= 5 {
						waitSec = s + 1
					} else if s > 5 {
						break
					}
				}
				time.Sleep(time.Duration(waitSec*attempt) * time.Second)
				continue
			}
			if code == 0 && attempt < 3 {
				time.Sleep(700 * time.Millisecond)
				continue
			}
			break
		}
		results = append(results, LocalModelCheckItem{Model: m, OK: ok, Code: code, Error: errMsg})
		if fastMode && ok {
			break
		}
		if i < len(list)-1 {
			time.Sleep(120 * time.Millisecond)
		}
	}

	usable := 0
	for _, r := range results {
		if r.OK {
			usable++
		}
	}
	outPrecond := ""
	outValURL := ""
	if usable == 0 {
		outPrecond = precondDetail
		outValURL = prov.ValidationURL
		if outPrecond == "" && len(results) > 0 {
			for _, r := range results {
				if r.Code != 0 || r.Error != "" {
					outPrecond = fmt.Sprintf("模型接口返回 HTTP %d (%s)", r.Code, r.Error)
					break
				}
			}
		}
	}
	effTier := prov.Tier
	if effTier == "" {
		effTier = activeTier
	}
	effProj := prov.Project
	if effProj == "" {
		effProj = activeProj
	}
	return agVerifyModelsResult{
		OK:                 true,
		FastMode:           fastMode,
		At:                 time.Now().UTC().Format(time.RFC3339),
		DurationMs:         time.Since(t0).Milliseconds(),
		Tested:             len(results),
		Usable:             usable,
		AccountTier:        effTier,
		AccountProject:     effProj,
		Onboarded:          prov.Onboarded,
		PreconditionDetail: outPrecond,
		ValidationURL:      outValURL,
		Results:            results,
	}
}

func agFetchFreshValidationState(rt, proxyURL string) (agProvisionMeta, string, error) {
	atRes := agRtToAtLocal(rt, proxyURL)
	if !atRes.OK {
		return agProvisionMeta{}, "", fmt.Errorf("%s", atRes.Error)
	}
	client := newLocalOutboundHTTPClient(proxyURL, 16*time.Second)
	prov := loadAndOnboardAntigravityLocal(client, atRes.AccessToken)
	return prov, atRes.AccessToken, nil
}

func agActivateAndCheckAfterUnlock(rt, expectedPaidTier, proxyURL string) AccountHealthSnapshot {
	if atRes := agRtToAtLocal(rt, proxyURL); atRes.OK {
		client := newLocalOutboundHTTPClient(proxyURL, 16*time.Second)
		_ = loadAndOnboardAntigravityLocal(client, atRes.AccessToken)
	}
	return agCheckAccountHealthLocal(rt, expectedPaidTier, proxyURL, true)
}

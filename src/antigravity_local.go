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
	agUserAgent        = "antigravity/1.0"
)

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

func agCollectQuotaLocal(rt, proxyURL string) map[string]any {
	atRes := agRtToAtLocal(rt, proxyURL)
	if !atRes.OK {
		return map[string]any{"ok": false, "error": atRes.Error, "detail": atRes.Detail}
	}
	client := newLocalOutboundHTTPClient(proxyURL, 16*time.Second)
	tier, project := "", ""
	if st, raw, err := agPostJSON(client, agCloudBase+"/v1internal:loadCodeAssist", atRes.AccessToken, map[string]any{
		"metadata": map[string]string{"pluginType": "GEMINI", "ideType": "ANTIGRAVITY"},
	}); err == nil && st >= 200 && st < 300 {
		var d struct {
			CurrentTier             *struct{ ID string } `json:"currentTier"`
			CloudAICompanionProject string               `json:"cloudaicompanionProject"`
		}
		if json.Unmarshal(raw, &d) == nil {
			if d.CurrentTier != nil {
				tier = d.CurrentTier.ID
			}
			project = d.CloudAICompanionProject
		}
	}
	var buckets []map[string]any
	for _, base := range []string{agCloudBase, "https://cloudcode-pa.googleapis.com"} {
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
	return map[string]any{
		"ok":      true,
		"at":      time.Now().UTC().Format(time.RFC3339),
		"buckets": buckets,
		"tier":    tier,
		"project": project,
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
	type loadResp struct {
		CurrentTier             *struct{ ID string } `json:"currentTier"`
		CloudAICompanionProject string               `json:"cloudaicompanionProject"`
		AllowedTiers            []struct {
			ID        string `json:"id"`
			IsDefault bool   `json:"isDefault"`
		} `json:"allowedTiers"`
		IneligibleTiers []struct {
			ReasonCode    string `json:"reasonCode"`
			ReasonMessage string `json:"reasonMessage"`
			ValidationURL string `json:"validationUrl"`
		} `json:"ineligibleTiers"`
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
	if d.CurrentTier != nil {
		meta.Tier = d.CurrentTier.ID
	}
	meta.Project = d.CloudAICompanionProject

	// Auto-onboard fresh Google accounts before probing generateChat
	if meta.Tier == "" && len(d.AllowedTiers) > 0 {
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
				if d2.CurrentTier != nil && d2.CurrentTier.ID != "" {
					meta.Tier = d2.CurrentTier.ID
				}
				if d2.CloudAICompanionProject != "" {
					meta.Project = d2.CloudAICompanionProject
				}
			}
		}
	}
	if meta.Tier == "" && len(d.IneligibleTiers) > 0 {
		f := d.IneligibleTiers[0]
		meta.ValidationURL = strings.TrimSpace(f.ValidationURL)
		meta.IneligibleReason = strings.TrimSpace(strings.TrimPrefix(f.ReasonCode+": "+f.ReasonMessage, ": "))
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
				precondDetail = fmt.Sprintf("Google 返回 Precondition check failed（tier=%s，project=%s；通常因该账号未通过 Cloud Shell / 反重力资格验证或地区受限）", tDisp, pDisp)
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

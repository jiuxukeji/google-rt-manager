//go:build windows

package main

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

type LocalModelCheckItem struct {
	Model string `json:"model"`
	OK    bool   `json:"ok"`
	Code  int    `json:"code"`
	Error string `json:"error,omitempty"`
}

type LocalModelVerification struct {
	ID         string                `json:"id"`
	At         string                `json:"at"`
	DurationMs int64                 `json:"duration_ms"`
	Tested     int                   `json:"tested"`
	Usable     int                   `json:"usable"`
	FastMode   bool                  `json:"fast_mode,omitempty"`
	Results    []LocalModelCheckItem `json:"results"`
}

type LocalOAuthAccount struct {
	ID                 string                   `json:"id"`
	GoogleSub          string                   `json:"google_sub"`
	Email              string                   `json:"email"`
	DisplayName        string                   `json:"display_name"`
	Scopes             string                   `json:"scopes"`
	RefreshToken       string                   `json:"refresh_token"` // stored inside DPAPI-encrypted vault blob; stripped from list views
	RTPreview          string                   `json:"rt_preview"`
	Status             string                   `json:"status"` // valid|revoked|error|disabled
	AccountRole        string                   `json:"account_role,omitempty"` // ""|parent|child
	Locked             bool                     `json:"locked,omitempty"`
	ParentAccountID    string                   `json:"parent_account_id,omitempty"` // non-empty when tucked/hidden under a parent account
	Note               string                   `json:"note"`
	TierTag            string                   `json:"tier_tag"`
	BrowserSession     string                   `json:"browser_session"`
	ProxyIP            string                   `json:"proxy_ip"`
	ProxyCountry       string                   `json:"proxy_country"`
	ProxyRegion        string                   `json:"proxy_region"`
	Deleted            bool                     `json:"deleted"`
	DeletedAt          string                   `json:"deleted_at,omitempty"`
	LastRefreshAt      string                   `json:"last_refresh_at,omitempty"`
	LastError          string                   `json:"last_error,omitempty"`
	CreatedAt          string                   `json:"created_at"`
	LastHealth         *AccountHealthSnapshot   `json:"last_health,omitempty"`
	SupplierListing    *AccountSupplierListing  `json:"supplier_listing,omitempty"`
	ModelVerifications []LocalModelVerification `json:"model_verifications,omitempty"`
}

type LocalAccountView struct {
	ID                string                  `json:"id"`
	GoogleSub         string                  `json:"google_sub"`
	Email             string                  `json:"email"`
	DisplayName       string                  `json:"display_name"`
	Scopes            string                  `json:"scopes"`
	RTPreview         string                  `json:"rt_preview"`
	Status            string                  `json:"status"`
	AccountRole       string                  `json:"account_role,omitempty"`
	Locked            bool                    `json:"locked,omitempty"`
	ParentAccountID   string                  `json:"parent_account_id,omitempty"`
	ParentEmail       string                  `json:"parent_email,omitempty"`
	ChildCount        int                     `json:"child_count,omitempty"`
	Note              string                  `json:"note"`
	TierTag           string                  `json:"tier_tag"`
	BrowserSession    string                  `json:"browser_session"`
	ProxyIP           string                  `json:"proxy_ip"`
	ProxyCountry      string                  `json:"proxy_country"`
	ProxyRegion       string                  `json:"proxy_region"`
	Deleted           bool                    `json:"deleted"`
	DeletedAt         string                  `json:"deleted_at,omitempty"`
	LastRefreshAt     string                  `json:"last_refresh_at,omitempty"`
	LastError         string                  `json:"last_error,omitempty"`
	CreatedAt         string                  `json:"created_at"`
	LastHealth        *AccountHealthSnapshot  `json:"last_health,omitempty"`
	SupplierListing   *AccountSupplierListing `json:"supplier_listing,omitempty"`
	LastVerification  *LocalModelVerification `json:"last_verification,omitempty"`
	VerificationCount int                     `json:"verification_count,omitempty"`
}

type LocalProxyConfig struct {
	Provider          string   `json:"provider"`
	ProxySource       string   `json:"proxy_source,omitempty"` // auto|custom|webshare
	Enabled           bool     `json:"enabled"`
	APIKey            string   `json:"api_key,omitempty"`        // encrypted at rest via DPAPI, never returned in safe view
	APIKeyPreview     string   `json:"api_key_preview"`
	ProxyUsername     string   `json:"proxy_username"`
	ProxyPassword     string   `json:"proxy_password,omitempty"` // encrypted at rest via DPAPI, never returned in safe view
	CountryCode       string   `json:"country_code"`
	Mode              string   `json:"mode"` // backbone|direct
	USPoolCount       int      `json:"us_pool_count"`
	NextSlot          int      `json:"next_slot"`
	CustomProxies     []string `json:"custom_proxies,omitempty"` // DPAPI encrypted at rest, never returned raw in safe view
	CustomProxyCursor int      `json:"custom_proxy_cursor,omitempty"`
	UpdatedAt         string   `json:"updated_at,omitempty"`
}

type LocalProxyConfigView struct {
	Provider           string   `json:"provider"`
	ProxySource        string   `json:"proxy_source"`
	Enabled            bool     `json:"enabled"`
	Configured         bool     `json:"configured"`
	WebshareConfigured bool     `json:"webshare_configured"`
	APIKeyPreview      string   `json:"api_key_preview"`
	ProxyUsername      string   `json:"proxy_username"`
	CountryCode        string   `json:"country_code"`
	Mode               string   `json:"mode"`
	USPoolCount        int      `json:"us_pool_count"`
	NextSlot           int      `json:"next_slot"`
	CustomProxyCount   int      `json:"custom_proxy_count"`
	CustomProxyPreview []string `json:"custom_proxy_preview,omitempty"`
	UsedCount          int      `json:"used_count"`
	UpdatedAt          string   `json:"updated_at,omitempty"`
}

type UsedProxyIPRecord struct {
	ID           string `json:"id"`
	ExitIP       string `json:"exit_ip"`
	ProxySlot    string `json:"proxy_slot"`
	CountryCode  string `json:"country_code"`
	Region       string `json:"region"`
	Org          string `json:"org"`
	SessionID    string `json:"session_id"`
	AccountID    string `json:"account_id"`
	AccountEmail string `json:"account_email"`
	Status       string `json:"status"` // allocated|used
	AllocatedAt  string `json:"allocated_at"`
	UsedAt       string `json:"used_at,omitempty"`
}

type PlatformConfig struct {
	Enabled           bool    `json:"enabled"`
	TargetActiveSlots int     `json:"target_active_slots"`
	MinQuotaPct       float64 `json:"min_quota_pct"`
	PatrolIntervalSec int     `json:"patrol_interval_sec"`
	AutoRecover5h     bool    `json:"auto_recover_5h"`
	GatewayAPIKey     string  `json:"gateway_api_key"`
	AuthDirEnabled    bool    `json:"auth_dir_enabled"`
	AuthDirPath       string  `json:"auth_dir_path"`
	WebhookURL        string  `json:"webhook_url"`
	WebhookSecret     string  `json:"webhook_secret"`
	WebhookIncludeRT  bool    `json:"webhook_include_rt"`
	LowStockThreshold int     `json:"low_stock_threshold"`
	UpdatedAt         string  `json:"updated_at,omitempty"`
}

type PlatformPoolAccount struct {
	ID               string   `json:"id"`
	ParentID         string   `json:"parent_id,omitempty"`
	Disposable       bool     `json:"disposable,omitempty"` // true = one-shot child account (never cooldown-recovered)
	Email            string   `json:"email"`
	RefreshToken     string   `json:"refresh_token"` // stored inside DPAPI-encrypted vault blob
	RTPreview        string   `json:"rt_preview"`
	Tier             string   `json:"tier"`
	Project          string   `json:"project"`
	Note             string   `json:"note"`
	State            string   `json:"state"` // active|standby|cooldown|exhausted|disabled|revoked|kicked
	LivenessStatus   string   `json:"liveness_status,omitempty"`
	BykeyAccountID   string   `json:"bykey_account_id,omitempty"`
	BykeyJobID       string   `json:"bykey_job_id,omitempty"`
	BykeyStatus      string   `json:"bykey_status,omitempty"`
	SlotIndex        int      `json:"slot_index"`
	Quota5hPct       *float64 `json:"quota_5h_pct,omitempty"`
	Quota5hReset     string   `json:"quota_5h_reset,omitempty"`
	QuotaWeeklyPct   *float64 `json:"quota_weekly_pct,omitempty"`
	QuotaWeeklyReset string   `json:"quota_weekly_reset,omitempty"`
	ClaudePct        *float64 `json:"claude_pct,omitempty"`
	GeminiProPct     *float64 `json:"gemini_pro_pct,omitempty"`
	GeminiFlashPct   *float64 `json:"gemini_flash_pct,omitempty"`
	CooldownUntil    string   `json:"cooldown_until,omitempty"`
	FailCount        int      `json:"fail_count"`
	TotalRequests    int64    `json:"total_requests"`
	TotalTokens      int64    `json:"total_tokens"`
	LastError        string   `json:"last_error,omitempty"`
	LastCheckAt      string   `json:"last_check_at,omitempty"`
	ActivatedAt      string   `json:"activated_at,omitempty"`
	RetiredAt        string   `json:"retired_at,omitempty"`
	CreatedAt        string   `json:"created_at"`
}

type PlatformPoolAccountView struct {
	ID               string   `json:"id"`
	ParentID         string   `json:"parent_id,omitempty"`
	Disposable       bool     `json:"disposable,omitempty"`
	Email            string   `json:"email"`
	RTPreview        string   `json:"rt_preview"`
	RefreshToken     string   `json:"refresh_token,omitempty"` // populated ONLY on explicit authorized export/pull
	Tier             string   `json:"tier"`
	Project          string   `json:"project"`
	Note             string   `json:"note"`
	State            string   `json:"state"`
	LivenessStatus   string   `json:"liveness_status,omitempty"`
	BykeyAccountID   string   `json:"bykey_account_id,omitempty"`
	BykeyJobID       string   `json:"bykey_job_id,omitempty"`
	BykeyStatus      string   `json:"bykey_status,omitempty"`
	SlotIndex        int      `json:"slot_index"`
	Quota5hPct       *float64 `json:"quota_5h_pct,omitempty"`
	Quota5hReset     string   `json:"quota_5h_reset,omitempty"`
	Quota5hRemainMin *int     `json:"quota_5h_remain_min,omitempty"`
	QuotaWeeklyPct   *float64 `json:"quota_weekly_pct,omitempty"`
	QuotaWeeklyReset string   `json:"quota_weekly_reset,omitempty"`
	ClaudePct        *float64 `json:"claude_pct,omitempty"`
	GeminiProPct     *float64 `json:"gemini_pro_pct,omitempty"`
	GeminiFlashPct   *float64 `json:"gemini_flash_pct,omitempty"`
	CooldownUntil    string   `json:"cooldown_until,omitempty"`
	FailCount        int      `json:"fail_count"`
	TotalRequests    int64    `json:"total_requests"`
	TotalTokens      int64    `json:"total_tokens"`
	LastError        string   `json:"last_error,omitempty"`
	LastCheckAt      string   `json:"last_check_at,omitempty"`
	ActivatedAt      string   `json:"activated_at,omitempty"`
	RetiredAt        string   `json:"retired_at,omitempty"`
	CreatedAt        string   `json:"created_at"`
}

type PlatformSwapEvent struct {
	ID          string `json:"id"`
	At          string `json:"at"`
	EventType   string `json:"event_type"` // onboard|activate|swap|cooldown|exhausted|disabled|revoked|recovered|manual_swap|low_stock
	SlotIndex   int    `json:"slot_index,omitempty"`
	OldEmail    string `json:"old_email,omitempty"`
	NewEmail    string `json:"new_email,omitempty"`
	Reason      string `json:"reason,omitempty"`
	StandbyLeft int    `json:"standby_left"`
	DurationMs  int64  `json:"duration_ms,omitempty"`
}

type FamilyStandbyChild struct {
	ID           string `json:"id"`
	Email        string `json:"email,omitempty"`
	RefreshToken string `json:"refresh_token"`
	RTPreview    string `json:"rt_preview"`
	Note         string `json:"note,omitempty"`
	AddedAt      string `json:"added_at"`
}

type FamilyStandbyChildView struct {
	ID        string `json:"id"`
	Email     string `json:"email,omitempty"`
	RTPreview string `json:"rt_preview"`
	Note      string `json:"note,omitempty"`
	AddedAt   string `json:"added_at"`
}

type FamilyParentAccount struct {
	ID                     string               `json:"id"`
	Email                  string               `json:"email"`
	TierLabel              string               `json:"tier_label"`
	Note                   string               `json:"note"`
	MaxChildren            int                  `json:"max_children"`
	ParentRT               string               `json:"parent_rt,omitempty"`
	ParentRTPreview        string               `json:"parent_rt_preview,omitempty"`
	Status                 string               `json:"status"`
	AutoVerifyOnReset      bool                 `json:"auto_verify_on_reset"`
	AutoOnboardBykey       bool                 `json:"auto_onboard_bykey"`
	PreRefreshLeadMinutes  int                  `json:"pre_refresh_lead_minutes"`
	Min5hPctToAutoPush     *float64             `json:"min_5h_pct_to_auto_push,omitempty"`
	LastPreRefreshCycleKey string               `json:"last_pre_refresh_cycle_key,omitempty"`
	LastHigh5hPushCycleKey string               `json:"last_high_5h_push_cycle_key,omitempty"`
	StandbyChildQueue      []FamilyStandbyChild `json:"standby_child_queue,omitempty"`
	ParentQuota5hPct       *float64             `json:"parent_quota_5h_pct,omitempty"`
	ParentQuotaWeeklyPct   *float64             `json:"parent_quota_weekly_pct,omitempty"`
	Next5hResetAt          string               `json:"next_5h_reset_at,omitempty"`
	NextWeeklyResetAt      string               `json:"next_weekly_reset_at,omitempty"`
	LastResetKind          string               `json:"last_reset_kind,omitempty"`
	LastResetAt            string               `json:"last_reset_at,omitempty"`
	VerifyStatus           string               `json:"verify_status"`
	LastVerifyAt           string               `json:"last_verify_at,omitempty"`
	LastVerifyTested       int                  `json:"last_verify_tested,omitempty"`
	LastVerifyUsable       int                  `json:"last_verify_usable,omitempty"`
	LastVerifyFailedModels []string             `json:"last_verify_failed_models,omitempty"`
	LastVerifyDetail       string               `json:"last_verify_detail,omitempty"`
	CycleRetiredChildren   int                  `json:"cycle_retired_children"`
	TotalRetiredChildren   int                  `json:"total_retired_children"`
	LastCheckAt            string               `json:"last_check_at,omitempty"`
	CreatedAt              string               `json:"created_at"`
}

type FamilyAlert struct {
	ID          string `json:"id"`
	At          string `json:"at"`
	ParentID    string `json:"parent_id"`
	ParentEmail string `json:"parent_email"`
	AlertType   string `json:"alert_type"` // can_add_child|reset_verify_required|verified_ready_to_add|verify_failed|child_disposed
	Severity    string `json:"severity"`   // info|warn|ok|err
	Title       string `json:"title"`
	Message     string `json:"message"`
	FreeSlots   int    `json:"free_slots,omitempty"`
	RunnablePct int    `json:"runnable_pct,omitempty"`
	Acked       bool   `json:"acked"`
}

type LocalOAuthClientView struct {
	Configured          bool   `json:"configured"`
	ClientID            string `json:"client_id"`
	ClientSecretPreview string `json:"client_secret_preview"`
	Source              string `json:"source"` // env|vault|unset
}

type localVaultPayload struct {
	Version           int                   `json:"version"`
	OAuthClientID     string                `json:"oauth_client_id,omitempty"`
	OAuthClientSecret string                `json:"oauth_client_secret,omitempty"`
	Accounts          []LocalOAuthAccount   `json:"accounts"`
	ProxyConfig       LocalProxyConfig      `json:"proxy_config"`
	UsedProxyIPs      []UsedProxyIPRecord   `json:"used_proxy_ips"`
	PlatformConfig    PlatformConfig         `json:"platform_config"`
	BykeyConfig       BykeyPlatformConfig    `json:"bykey_config"`
	SupplierConfig    SupplierAutoListConfig `json:"supplier_config"`
	PlatformPool      []PlatformPoolAccount  `json:"platform_pool,omitempty"`
	PlatformEvents    []PlatformSwapEvent   `json:"platform_events,omitempty"`
	FamilyParents     []FamilyParentAccount `json:"family_parents,omitempty"`
	FamilyAlerts      []FamilyAlert         `json:"family_alerts,omitempty"`
}

// LocalVault persists all accounts, Webshare credentials, and the global US IP deduplication ledger
// strictly on the local machine, encrypted with Windows DPAPI + hardware entropy (100% local & open source).
type LocalVault struct {
	mu      sync.Mutex
	path    string
	entropy []byte
	data    localVaultPayload
}

func randomHexID(prefix string, nBytes int) string {
	b := make([]byte, nBytes)
	_, _ = rand.Read(b)
	return prefix + hex.EncodeToString(b)
}

func maskSecretStr(s string, head, tail int) string {
	s = strings.TrimSpace(s)
	if len(s) <= head+tail+2 {
		if len(s) <= 4 {
			return "****"
		}
		return s[:2] + "…" + s[len(s)-2:]
	}
	return s[:head] + "…" + s[len(s)-tail:]
}

func defaultLocalVaultPath() (string, error) {
	base := strings.TrimSpace(os.Getenv("LOCALAPPDATA"))
	if base == "" {
		var err error
		base, err = os.UserConfigDir()
		if err != nil {
			base = os.TempDir()
		}
	}
	dir := filepath.Join(base, "KeyPulseHelper")
	if fi, err := os.Lstat(dir); err == nil && fi.Mode()&os.ModeSymlink != 0 {
		return "", fmt.Errorf("拒绝符号链接目录: %s", dir)
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	return filepath.Join(dir, "local_vault_v3.dpapi"), nil
}

func defaultPlatformConfig() PlatformConfig {
	return PlatformConfig{
		Enabled:           true,
		TargetActiveSlots: 3,
		MinQuotaPct:       1.0,
		PatrolIntervalSec: 60,
		AutoRecover5h:     true,
		GatewayAPIKey:     randomHexID("kp_live_", 16),
		LowStockThreshold: 2,
	}
}

func normalizePlatformConfig(c *PlatformConfig) bool {
	changed := false
	if c.TargetActiveSlots < 1 {
		c.TargetActiveSlots = 3
		changed = true
	}
	if c.TargetActiveSlots > 50 {
		c.TargetActiveSlots = 50
		changed = true
	}
	if c.MinQuotaPct < 0 || c.MinQuotaPct > 50 {
		c.MinQuotaPct = 1.0
		changed = true
	}
	if c.PatrolIntervalSec < 15 {
		c.PatrolIntervalSec = 60
		changed = true
	}
	if c.PatrolIntervalSec > 3600 {
		c.PatrolIntervalSec = 3600
		changed = true
	}
	if c.LowStockThreshold < 0 {
		c.LowStockThreshold = 2
		changed = true
	}
	if strings.TrimSpace(c.GatewayAPIKey) == "" {
		c.GatewayAPIKey = randomHexID("kp_live_", 16)
		c.Enabled = true
		c.AutoRecover5h = true
		changed = true
	}
	return changed
}

func openLocalVault(customPath string) (*LocalVault, error) {
	vp := strings.TrimSpace(customPath)
	if vp == "" {
		var err error
		vp, err = defaultLocalVaultPath()
		if err != nil {
			return nil, err
		}
	} else {
		if err := os.MkdirAll(filepath.Dir(vp), 0o700); err != nil {
			return nil, err
		}
	}
	fp := collectHardwareFingerprint()
	entropy := append([]byte("kp-local-vault-v3|"), []byte(fp)...)
	v := &LocalVault{
		path:    vp,
		entropy: entropy,
		data: localVaultPayload{
			Version: 3,
			ProxyConfig: LocalProxyConfig{
				Provider:    "webshare",
				CountryCode: "US",
				Mode:        "backbone",
				NextSlot:    1,
			},
			PlatformConfig: defaultPlatformConfig(),
			BykeyConfig:    defaultBykeyConfig(),
			SupplierConfig: defaultSupplierConfig(),
		},
	}
	loadedOK := false
	if fi, stErr := os.Stat(vp); stErr == nil && !fi.IsDir() && fi.Size() > 0 {
		var enc []byte
		var readErr error
		for attempt := 0; attempt < 5; attempt++ {
			enc, readErr = os.ReadFile(vp)
			if readErr == nil && len(enc) > 0 {
				break
			}
			time.Sleep(150 * time.Millisecond)
		}
		var loadErr error
		if readErr != nil {
			loadErr = fmt.Errorf("读取文件被占用或无权限: %v", readErr)
		} else if plain, dErr := dpapiUnprotect(enc, entropy); dErr != nil {
			loadErr = fmt.Errorf("DPAPI 解密失败（可能是换了 Windows 用户或以管理员身份运行）: %v", dErr)
		} else {
			var loaded localVaultPayload
			if jErr := json.Unmarshal(plain, &loaded); jErr != nil {
				loadErr = fmt.Errorf("加密库 JSON 解析失败: %v", jErr)
			} else {
				if loaded.ProxyConfig.Provider == "" {
					loaded.ProxyConfig.Provider = "webshare"
				}
				if loaded.ProxyConfig.CountryCode == "" {
					loaded.ProxyConfig.CountryCode = "US"
				}
				if loaded.ProxyConfig.NextSlot < 1 {
					loaded.ProxyConfig.NextSlot = 1
				}
				if loaded.BykeyConfig.BaseURL == "" {
					loaded.BykeyConfig = defaultBykeyConfig()
				} else {
					normalizeBykeyConfig(&loaded.BykeyConfig)
				}
				if loaded.SupplierConfig.BaseURL == "" {
					loaded.SupplierConfig = defaultSupplierConfig()
				} else {
					normalizeSupplierConfig(&loaded.SupplierConfig)
				}
				v.data = loaded
				loadedOK = true
			}
		}
		if !loadedOK {
			backupDir := filepath.Join(filepath.Dir(vp), "backups")
			_ = os.MkdirAll(backupDir, 0o700)
			savedCopy := ""
			if len(enc) > 0 {
				savedCopy = filepath.Join(backupDir, fmt.Sprintf("local_vault_unreadable_%s.dpapi", time.Now().Format("20060102_150405")))
				_ = os.WriteFile(savedCopy, enc, 0o600)
			}
			if entries, rdErr := os.ReadDir(backupDir); rdErr == nil {
				var cands []os.FileInfo
				for _, e := range entries {
					if e.IsDir() || !strings.HasSuffix(strings.ToLower(e.Name()), ".dpapi") || strings.Contains(e.Name(), "unreadable") {
						continue
					}
					if info, iErr := e.Info(); iErr == nil && info.Size() > 0 {
						cands = append(cands, info)
					}
				}
				sort.Slice(cands, func(i, j int) bool { return cands[i].ModTime().After(cands[j].ModTime()) })
				for _, info := range cands {
					bRaw, bErr := os.ReadFile(filepath.Join(backupDir, info.Name()))
					if bErr != nil || len(bRaw) == 0 {
						continue
					}
					bPlain, uErr := dpapiUnprotect(bRaw, entropy)
					if uErr != nil {
						continue
					}
					var recovered localVaultPayload
					if json.Unmarshal(bPlain, &recovered) == nil {
						if recovered.ProxyConfig.Provider == "" {
							recovered.ProxyConfig.Provider = "webshare"
						}
						if recovered.ProxyConfig.CountryCode == "" {
							recovered.ProxyConfig.CountryCode = "US"
						}
						if recovered.ProxyConfig.NextSlot < 1 {
							recovered.ProxyConfig.NextSlot = 1
						}
						if recovered.BykeyConfig.BaseURL == "" {
							recovered.BykeyConfig = defaultBykeyConfig()
						} else {
							normalizeBykeyConfig(&recovered.BykeyConfig)
						}
						if recovered.SupplierConfig.BaseURL == "" {
							recovered.SupplierConfig = defaultSupplierConfig()
						} else {
							normalizeSupplierConfig(&recovered.SupplierConfig)
						}
						v.data = recovered
						loadedOK = true
						_ = v.saveLocked()
						break
					}
				}
			}
			if !loadedOK {
				extra := ""
				if savedCopy != "" {
					extra = fmt.Sprintf("\n原文件已自动留档备份至：%s", savedCopy)
				}
				return nil, fmt.Errorf("检测到已有本地加密库 %s（%d 字节）但无法读取（%v）。为防止覆盖丢失你原有的账号数据，程序已拒绝以空库启动！请确认：1) 使用原来相同的 Windows 账户（勿随意切换「以管理员身份运行」）；2) 彻底关闭旧版程序后再打开。%s", vp, fi.Size(), loadErr, extra)
			}
		}
	}
	if normalizePlatformConfig(&v.data.PlatformConfig) && loadedOK {
		_ = v.saveLocked()
	}
	if loadedOK && (len(v.data.Accounts) > 0 || len(v.data.FamilyParents) > 0 || len(v.data.PlatformPool) > 0) {
		dailyName := fmt.Sprintf("local_vault_daily_%s.dpapi", time.Now().Format("20060102"))
		dailyPath := filepath.Join(filepath.Dir(vp), "backups", dailyName)
		if _, err := os.Stat(dailyPath); os.IsNotExist(err) {
			if rawEnc, rErr := os.ReadFile(vp); rErr == nil && len(rawEnc) > 0 {
				_ = os.MkdirAll(filepath.Dir(dailyPath), 0o700)
				_ = os.WriteFile(dailyPath, rawEnc, 0o600)
			}
		}
	}
	if !agOAuthClientFromEnv && v.data.OAuthClientID != "" && v.data.OAuthClientSecret != "" {
		setActiveOAuthClient(v.data.OAuthClientID, v.data.OAuthClientSecret)
	}
	return v, nil
}

func (v *LocalVault) GetOAuthClientView() LocalOAuthClientView {
	v.mu.Lock()
	defer v.mu.Unlock()
	cid, csec := getActiveOAuthClient()
	src := "unset"
	if cid != "" && csec != "" {
		if agOAuthClientFromEnv {
			src = "env"
		} else {
			src = "vault"
		}
	}
	prev := ""
	if csec != "" {
		prev = maskSecretStr(csec, 4, 4)
	}
	return LocalOAuthClientView{
		Configured:          cid != "" && csec != "",
		ClientID:            cid,
		ClientSecretPreview: prev,
		Source:              src,
	}
}

func (v *LocalVault) SaveOAuthClientConfig(clientID, clientSecret string) (LocalOAuthClientView, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	cid := strings.TrimSpace(clientID)
	csec := strings.TrimSpace(clientSecret)
	if cid == "" {
		return LocalOAuthClientView{}, fmt.Errorf("Client ID 不能为空")
	}
	if csec == "" {
		csec = v.data.OAuthClientSecret
	}
	if csec == "" {
		return LocalOAuthClientView{}, fmt.Errorf("Client Secret 不能为空")
	}
	v.data.OAuthClientID = cid
	v.data.OAuthClientSecret = csec
	if err := v.saveLocked(); err != nil {
		return LocalOAuthClientView{}, err
	}
	setActiveOAuthClient(cid, csec)
	return LocalOAuthClientView{
		Configured:          true,
		ClientID:            cid,
		ClientSecretPreview: maskSecretStr(csec, 4, 4),
		Source:              "vault",
	}, nil
}

func (v *LocalVault) saveLocked() error {
	raw, err := json.Marshal(v.data)
	if err != nil {
		return err
	}
	enc, err := dpapiProtect(raw, v.entropy)
	if err != nil {
		return err
	}
	tmp := fmt.Sprintf("%s.%d.tmp", v.path, time.Now().UnixNano())
	if err := os.WriteFile(tmp, enc, 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmp, v.path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

func toAccountView(a LocalOAuthAccount) LocalAccountView {
	out := LocalAccountView{
		ID:                a.ID,
		GoogleSub:         a.GoogleSub,
		Email:             a.Email,
		DisplayName:       a.DisplayName,
		Scopes:            a.Scopes,
		RTPreview:         a.RTPreview,
		Status:            a.Status,
		AccountRole:       a.AccountRole,
		Locked:            a.Locked || a.AccountRole == "parent",
		ParentAccountID:   a.ParentAccountID,
		Note:              a.Note,
		TierTag:           a.TierTag,
		BrowserSession:    a.BrowserSession,
		ProxyIP:           a.ProxyIP,
		ProxyCountry:      a.ProxyCountry,
		ProxyRegion:       a.ProxyRegion,
		Deleted:           a.Deleted,
		DeletedAt:         a.DeletedAt,
		LastRefreshAt:     a.LastRefreshAt,
		LastError:         a.LastError,
		CreatedAt:         a.CreatedAt,
		LastHealth:        a.LastHealth,
		SupplierListing:   a.SupplierListing,
		VerificationCount: len(a.ModelVerifications),
	}
	if out.LastHealth != nil && out.LastHealth.Quota5hResetAt != "" {
		cp := *out.LastHealth
		cp.Quota5hRemainMin = computeResetRemainingMinutes(cp.Quota5hResetAt, time.Now().UTC())
		cp.QuotaWeeklyRemainMin = computeResetRemainingMinutes(cp.QuotaWeeklyResetAt, time.Now().UTC())
		out.LastHealth = &cp
	}
	if n := len(a.ModelVerifications); n > 0 {
		last := a.ModelVerifications[n-1]
		out.LastVerification = &LocalModelVerification{
			ID:         last.ID,
			At:         last.At,
			DurationMs: last.DurationMs,
			Tested:     last.Tested,
			Usable:     last.Usable,
			FastMode:   last.FastMode,
		}
	}
	return out
}

func (v *LocalVault) ListAccounts(includeDeleted bool) []LocalAccountView {
	v.mu.Lock()
	defer v.mu.Unlock()
	activeParents := make(map[string]string)
	for _, a := range v.data.Accounts {
		if !a.Deleted && (a.AccountRole == "parent" || a.Locked) {
			activeParents[a.ID] = a.Email
		}
	}
	childCounts := make(map[string]int)
	for _, a := range v.data.Accounts {
		if a.Deleted || a.ParentAccountID == "" {
			continue
		}
		if _, ok := activeParents[a.ParentAccountID]; ok {
			childCounts[a.ParentAccountID]++
		}
	}
	out := make([]LocalAccountView, 0, len(v.data.Accounts))
	for i := len(v.data.Accounts) - 1; i >= 0; i-- {
		a := v.data.Accounts[i]
		if !includeDeleted && a.Deleted {
			continue
		}
		view := toAccountView(a)
		if view.ParentAccountID != "" {
			if pEmail, ok := activeParents[view.ParentAccountID]; ok {
				view.ParentEmail = pEmail
			} else {
				view.ParentAccountID = ""
			}
		}
		if view.AccountRole == "parent" || view.Locked {
			view.ChildCount = childCounts[view.ID]
		}
		out = append(out, view)
	}
	return out
}

func (v *LocalVault) ListDeletedAccounts() []LocalAccountView {
	v.mu.Lock()
	defer v.mu.Unlock()
	out := make([]LocalAccountView, 0)
	for i := len(v.data.Accounts) - 1; i >= 0; i-- {
		a := v.data.Accounts[i]
		if a.Deleted {
			out = append(out, toAccountView(a))
		}
	}
	return out
}

func (v *LocalVault) GetAccount(id string) (*LocalOAuthAccount, bool) {
	v.mu.Lock()
	defer v.mu.Unlock()
	for i := range v.data.Accounts {
		if v.data.Accounts[i].ID == id {
			cp := v.data.Accounts[i]
			return &cp, true
		}
	}
	return nil, false
}

func normalizeAccountRole(raw string) (string, bool) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", "none", "unset":
		return "", true
	case "parent", "母账号", "母号":
		return "parent", true
	case "child", "子账号", "子号":
		return "child", true
	default:
		return "", false
	}
}

func (v *LocalVault) UpsertAccount(in LocalOAuthAccount) (LocalAccountView, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	em := strings.ToLower(strings.TrimSpace(in.Email))
	if em == "" {
		em = "antigravity.user@gmail.com"
	}
	now := time.Now().UTC().Format(time.RFC3339)
	rt := strings.TrimSpace(in.RefreshToken)
	preview := maskSecretStr(rt, 6, 4)
	inRole, roleOK := normalizeAccountRole(in.AccountRole)
	if !roleOK {
		inRole = ""
	}

	for i := range v.data.Accounts {
		if strings.EqualFold(v.data.Accounts[i].Email, em) {
			rec := &v.data.Accounts[i]
			if in.GoogleSub != "" {
				rec.GoogleSub = in.GoogleSub
			}
			if in.DisplayName != "" {
				rec.DisplayName = in.DisplayName
			}
			if in.Scopes != "" {
				rec.Scopes = in.Scopes
			}
			rec.RefreshToken = rt
			rec.RTPreview = preview
			rec.Status = "valid"
			rec.Deleted = false
			rec.DeletedAt = ""
			rec.LastRefreshAt = now
			rec.LastError = ""
			if inRole != "" {
				if rec.AccountRole != "parent" || inRole == "parent" {
					rec.AccountRole = inRole
				}
			}
			if rec.AccountRole == "parent" || in.Locked {
				rec.Locked = true
			}
			if in.Note != "" {
				rec.Note = in.Note
			}
			if in.TierTag != "" {
				rec.TierTag = in.TierTag
			}
			if in.BrowserSession != "" {
				rec.BrowserSession = in.BrowserSession
			}
			if in.ProxyIP != "" {
				rec.ProxyIP = in.ProxyIP
			}
			if in.ProxyCountry != "" {
				rec.ProxyCountry = in.ProxyCountry
			}
			if in.ProxyRegion != "" {
				rec.ProxyRegion = in.ProxyRegion
			}
			if err := v.saveLocked(); err != nil {
				return LocalAccountView{}, err
			}
			return toAccountView(*rec), nil
		}
	}

	rec := LocalOAuthAccount{
		ID:             randomHexID("goa_", 6),
		GoogleSub:      in.GoogleSub,
		Email:          em,
		DisplayName:    in.DisplayName,
		Scopes:         in.Scopes,
		RefreshToken:   rt,
		RTPreview:      preview,
		Status:         "valid",
		AccountRole:    inRole,
		Locked:         in.Locked || inRole == "parent",
		Note:           in.Note,
		TierTag:        in.TierTag,
		BrowserSession: in.BrowserSession,
		ProxyIP:        in.ProxyIP,
		ProxyCountry:   in.ProxyCountry,
		ProxyRegion:    in.ProxyRegion,
		LastRefreshAt:  now,
		CreatedAt:      now,
	}
	v.data.Accounts = append(v.data.Accounts, rec)
	if err := v.saveLocked(); err != nil {
		return LocalAccountView{}, err
	}
	return toAccountView(rec), nil
}

func (v *LocalVault) SetAccountRole(id, rawRole string, confirmUnlock bool) (*LocalAccountView, bool, error) {
	role, ok := normalizeAccountRole(rawRole)
	if !ok {
		return nil, false, fmt.Errorf("非法的账号角色（仅支持 parent 母账号 / child 子账号 / 空）")
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	for i := range v.data.Accounts {
		if v.data.Accounts[i].ID == id {
			rec := &v.data.Accounts[i]
			wasProtected := rec.AccountRole == "parent" || rec.Locked
			if wasProtected && role != "parent" && !confirmUnlock {
				return nil, true, fmt.Errorf("该账号（%s）为已锁定的母账号，请先完成二次确认解锁后再修改为子账号", rec.Email)
			}
			rec.AccountRole = role
			if role == "parent" {
				rec.Locked = true
				rec.ParentAccountID = ""
			} else {
				rec.Locked = false
				if wasProtected {
					for j := range v.data.Accounts {
						if v.data.Accounts[j].ParentAccountID == rec.ID {
							v.data.Accounts[j].ParentAccountID = ""
						}
					}
				}
			}
			if err := v.saveLocked(); err != nil {
				return nil, false, err
			}
			view := toAccountView(*rec)
			return &view, false, nil
		}
	}
	return nil, false, nil
}

func (v *LocalVault) AssignChildrenToParent(parentID string, childIDs []string, onlyUnnoted bool) ([]LocalAccountView, []string, error) {
	pid := strings.TrimSpace(parentID)
	if pid == "" {
		return nil, nil, fmt.Errorf("母账号 ID 不能为空")
	}
	if len(childIDs) == 0 {
		return nil, nil, fmt.Errorf("请至少选择 1 个要拉入的账号")
	}
	v.mu.Lock()
	defer v.mu.Unlock()

	var parentRec *LocalOAuthAccount
	for i := range v.data.Accounts {
		if v.data.Accounts[i].ID == pid && !v.data.Accounts[i].Deleted {
			parentRec = &v.data.Accounts[i]
			break
		}
	}
	if parentRec == nil {
		return nil, nil, fmt.Errorf("目标母账号不存在或已移除")
	}
	if parentRec.AccountRole != "parent" && !parentRec.Locked {
		return nil, nil, fmt.Errorf("目标账号（%s）不是母账号，请先将其设为母账号", parentRec.Email)
	}

	seen := make(map[string]bool)
	assigned := make([]LocalAccountView, 0, len(childIDs))
	var skipped []string
	changed := false

	for _, rawCID := range childIDs {
		cid := strings.TrimSpace(rawCID)
		if cid == "" || seen[cid] {
			continue
		}
		seen[cid] = true
		if cid == pid {
			skipped = append(skipped, "不能把母账号自己拉入为子账号")
			continue
		}
		idx := -1
		for i := range v.data.Accounts {
			if v.data.Accounts[i].ID == cid {
				idx = i
				break
			}
		}
		if idx < 0 || v.data.Accounts[idx].Deleted {
			skipped = append(skipped, cid+": 账号不存在或已移除")
			continue
		}
		rec := &v.data.Accounts[idx]
		if rec.AccountRole == "parent" || rec.Locked {
			skipped = append(skipped, rec.Email+": 已锁定母账号不可被拉入为子账号")
			continue
		}
		if rec.ParentAccountID != "" && rec.ParentAccountID != pid {
			skipped = append(skipped, rec.Email+": 已归属其他母账号，请先移出")
			continue
		}
		if onlyUnnoted && strings.TrimSpace(rec.Note) != "" {
			skipped = append(skipped, rec.Email+": 已有备注，已按仅限未备注规则跳过")
			continue
		}
		rec.AccountRole = "child"
		rec.Locked = false
		rec.ParentAccountID = pid
		changed = true
		vw := toAccountView(*rec)
		vw.ParentEmail = parentRec.Email
		assigned = append(assigned, vw)
	}

	if len(assigned) == 0 {
		msg := "没有符合条件的账号可拉入"
		if len(skipped) > 0 {
			msg = strings.Join(skipped, "；")
		}
		return nil, skipped, fmt.Errorf("%s", msg)
	}
	if changed {
		if err := v.saveLocked(); err != nil {
			return nil, skipped, err
		}
	}
	return assigned, skipped, nil
}

func (v *LocalVault) DetachChildFromParent(childID string, clearRole bool) (*LocalAccountView, error) {
	cid := strings.TrimSpace(childID)
	v.mu.Lock()
	defer v.mu.Unlock()
	for i := range v.data.Accounts {
		if v.data.Accounts[i].ID == cid && !v.data.Accounts[i].Deleted {
			rec := &v.data.Accounts[i]
			rec.ParentAccountID = ""
			if clearRole && rec.AccountRole == "child" && !rec.Locked {
				rec.AccountRole = ""
			}
			if err := v.saveLocked(); err != nil {
				return nil, err
			}
			vw := toAccountView(*rec)
			return &vw, nil
		}
	}
	return nil, fmt.Errorf("账号不存在或已移除")
}

func (v *LocalVault) UpdateAccount(id string, patch map[string]string) (*LocalAccountView, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	for i := range v.data.Accounts {
		if v.data.Accounts[i].ID == id {
			rec := &v.data.Accounts[i]
			if val, ok := patch["note"]; ok {
				rec.Note = val
			}
			if val, ok := patch["tier_tag"]; ok {
				rec.TierTag = val
			}
			if val, ok := patch["display_name"]; ok {
				rec.DisplayName = val
			}
			if val, ok := patch["status"]; ok && (val == "valid" || val == "revoked" || val == "error" || val == "disabled") {
				rec.Status = val
			}
			if val, ok := patch["last_error"]; ok {
				rec.LastError = val
			}
			if val, ok := patch["last_refresh_at"]; ok {
				rec.LastRefreshAt = val
			}
			if err := v.saveLocked(); err != nil {
				return nil, err
			}
			view := toAccountView(*rec)
			return &view, nil
		}
	}
	return nil, nil
}

func (v *LocalVault) UpdateAccountSupplierListing(id string, ls AccountSupplierListing) error {
	v.mu.Lock()
	defer v.mu.Unlock()
	for i := range v.data.Accounts {
		if v.data.Accounts[i].ID == id && !v.data.Accounts[i].Deleted {
			cp := ls
			v.data.Accounts[i].SupplierListing = &cp
			return v.saveLocked()
		}
	}
	return fmt.Errorf("账号不存在或已移除")
}

func (v *LocalVault) GetSupplierConfigSecret() SupplierAutoListConfig {
	v.mu.Lock()
	defer v.mu.Unlock()
	cfg := v.data.SupplierConfig
	normalizeSupplierConfig(&cfg)
	return cfg
}

func (v *LocalVault) GetSupplierConfigView() SupplierAutoListConfigView {
	v.mu.Lock()
	defer v.mu.Unlock()
	cfg := v.data.SupplierConfig
	normalizeSupplierConfig(&cfg)
	prev := cfg.APIKeyPreview
	if prev == "" && cfg.APIKey != "" {
		prev = maskSecretStr(cfg.APIKey, 6, 4)
	}
	return SupplierAutoListConfigView{
		Enabled:         cfg.Enabled,
		Configured:      strings.TrimSpace(cfg.APIKey) != "",
		BaseURL:         cfg.BaseURL,
		APIKeyPreview:   prev,
		UpstreamMethod:  cfg.UpstreamMethod,
		OnConflict:      cfg.OnConflict,
		AutoListOnChild: cfg.AutoListOnChild,
		UpdatedAt:       cfg.UpdatedAt,
	}
}

func (v *LocalVault) SaveSupplierConfig(baseURL, apiKey string, enabled, autoList *bool, upstreamMethod, onConflict string, allowLoopbackHTTP bool) (SupplierAutoListConfigView, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	cfg := v.data.SupplierConfig
	normalizeSupplierConfig(&cfg)
	if strings.TrimSpace(baseURL) != "" {
		cleanURL, err := validateSupplierBaseURL(baseURL, allowLoopbackHTTP)
		if err != nil {
			return SupplierAutoListConfigView{}, err
		}
		cfg.BaseURL = cleanURL
	}
	if k := strings.TrimSpace(apiKey); k != "" {
		if len(k) > 256 || hasControlOrSpace(k) {
			return SupplierAutoListConfigView{}, fmt.Errorf("API Key 格式无效（包含空白或过长）")
		}
		cfg.APIKey = k
		cfg.APIKeyPreview = maskSecretStr(k, 6, 4)
	}
	if enabled != nil {
		cfg.Enabled = *enabled
	}
	if autoList != nil {
		cfg.AutoListOnChild = *autoList
	}
	if strings.TrimSpace(upstreamMethod) != "" {
		cfg.UpstreamMethod = normalizeSupplierUpstreamMethod(upstreamMethod)
	}
	if strings.TrimSpace(onConflict) != "" {
		cfg.OnConflict = strings.TrimSpace(onConflict)
	}
	normalizeSupplierConfig(&cfg)
	cfg.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
	v.data.SupplierConfig = cfg
	if err := v.saveLocked(); err != nil {
		return SupplierAutoListConfigView{}, err
	}
	return SupplierAutoListConfigView{
		Enabled:         cfg.Enabled,
		Configured:      strings.TrimSpace(cfg.APIKey) != "",
		BaseURL:         cfg.BaseURL,
		APIKeyPreview:   cfg.APIKeyPreview,
		UpstreamMethod:  cfg.UpstreamMethod,
		OnConflict:      cfg.OnConflict,
		AutoListOnChild: cfg.AutoListOnChild,
		UpdatedAt:       cfg.UpdatedAt,
	}, nil
}

// SetAccountBrowserSession binds a persistent isolated Chrome profile folder name
// to a stored account so it can be reopened directly from the Local Account Library across restarts.
func (v *LocalVault) SetAccountBrowserSession(id, browserSession string) error {
	v.mu.Lock()
	defer v.mu.Unlock()
	for i := range v.data.Accounts {
		if v.data.Accounts[i].ID == id && !v.data.Accounts[i].Deleted {
			v.data.Accounts[i].BrowserSession = strings.TrimSpace(browserSession)
			return v.saveLocked()
		}
	}
	return fmt.Errorf("账号不存在或已移除")
}

func (v *LocalVault) AddModelVerification(id string, mv LocalModelVerification) error {
	v.mu.Lock()
	defer v.mu.Unlock()
	for i := range v.data.Accounts {
		if v.data.Accounts[i].ID == id {
			rec := &v.data.Accounts[i]
			rec.ModelVerifications = append(rec.ModelVerifications, mv)
			if len(rec.ModelVerifications) > 30 {
				rec.ModelVerifications = rec.ModelVerifications[len(rec.ModelVerifications)-30:]
			}
			if mv.Usable > 0 {
				rec.Status = "valid"
				rec.LastRefreshAt = time.Now().UTC().Format(time.RFC3339)
				rec.LastError = ""
			}
			return v.saveLocked()
		}
	}
	return fmt.Errorf("账号不存在")
}

func (v *LocalVault) SoftDeleteAccount(id string) (bool, string, error) {
	deleted, blocked, _, _, bs, err := v.SoftDeleteAccountProtected(id, false, "")
	if blocked {
		return false, "", fmt.Errorf("该账号为已锁定的母账号，必须经二次确认后才能移除")
	}
	return deleted, bs, err
}

func (v *LocalVault) SoftDeleteAccountProtected(id string, confirmParentDelete bool, confirmEmail string) (deleted bool, blocked bool, acctEmail string, role string, browserSession string, err error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	for i := range v.data.Accounts {
		if v.data.Accounts[i].ID == id {
			rec := &v.data.Accounts[i]
			if rec.AccountRole == "parent" || rec.Locked {
				if !confirmParentDelete || !strings.EqualFold(strings.TrimSpace(confirmEmail), strings.TrimSpace(rec.Email)) {
					return false, true, rec.Email, rec.AccountRole, "", nil
				}
			}
			bs := rec.BrowserSession
			wasParent := rec.AccountRole == "parent" || rec.Locked
			rec.Deleted = true
			rec.DeletedAt = time.Now().UTC().Format(time.RFC3339)
			rec.RefreshToken = ""
			rec.Status = "disabled"
			rec.ParentAccountID = ""
			if wasParent {
				for j := range v.data.Accounts {
					if v.data.Accounts[j].ParentAccountID == rec.ID {
						v.data.Accounts[j].ParentAccountID = ""
					}
				}
			}
			return true, false, rec.Email, rec.AccountRole, bs, v.saveLocked()
		}
	}
	return false, false, "", "", "", nil
}

func (v *LocalVault) PurgeAccount(id string) (bool, error) {
	purged, blocked, _, err := v.PurgeAccountProtected(id, false, "")
	if blocked {
		return false, fmt.Errorf("该归档账号曾为母账号，必须经二次确认后才能彻底清除")
	}
	return purged, err
}

func (v *LocalVault) PurgeAccountProtected(id string, confirmParentDelete bool, confirmEmail string) (purged bool, blocked bool, acctEmail string, err error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	for i := range v.data.Accounts {
		if v.data.Accounts[i].ID == id {
			rec := &v.data.Accounts[i]
			if rec.AccountRole == "parent" || rec.Locked {
				if !confirmParentDelete || !strings.EqualFold(strings.TrimSpace(confirmEmail), strings.TrimSpace(rec.Email)) {
					return false, true, rec.Email, nil
				}
			}
			v.data.Accounts = append(v.data.Accounts[:i], v.data.Accounts[i+1:]...)
			return true, false, rec.Email, v.saveLocked()
		}
	}
	return false, false, "", nil
}

func (v *LocalVault) CleanupRevokedAccounts() (int, int, []string, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	removed := 0
	skippedLocked := 0
	var emails []string
	now := time.Now().UTC().Format(time.RFC3339)
	for i := range v.data.Accounts {
		rec := &v.data.Accounts[i]
		if !rec.Deleted && (rec.Status == "revoked" || rec.Status == "error") {
			if rec.AccountRole == "parent" || rec.Locked {
				skippedLocked++
				continue
			}
			rec.Deleted = true
			rec.DeletedAt = now
			rec.RefreshToken = ""
			emails = append(emails, rec.Email)
			removed++
		}
	}
	if removed > 0 {
		if err := v.saveLocked(); err != nil {
			return 0, skippedLocked, nil, err
		}
	}
	return removed, skippedLocked, emails, nil
}

// ---------- Local Webshare US Proxy Pool & Global Persistent Exit-IP Deduplication ----------

func maskProxyLineForView(raw string) string {
	spec, err := parseDirectProxySpec(raw)
	if err != nil {
		return "invalid-proxy"
	}
	base := fmt.Sprintf("%s://%s:%d", spec.Scheme, spec.Host, spec.Port)
	if spec.Username != "" || spec.Password != "" {
		return base + " (已认证)"
	}
	return base
}

func (v *LocalVault) buildProxyConfigViewLocked() LocalProxyConfigView {
	c := v.data.ProxyConfig
	src := c.ProxySource
	if src != "custom" && src != "webshare" {
		src = "auto"
	}
	wsOK := c.APIKey != "" && c.ProxyUsername != ""
	customCnt := len(c.CustomProxies)
	previewLimit := customCnt
	if previewLimit > 30 {
		previewLimit = 30
	}
	previews := make([]string, 0, previewLimit)
	for i := 0; i < previewLimit; i++ {
		previews = append(previews, maskProxyLineForView(c.CustomProxies[i]))
	}
	return LocalProxyConfigView{
		Provider:           "webshare",
		ProxySource:        src,
		Enabled:            c.Enabled,
		Configured:         wsOK || customCnt > 0,
		WebshareConfigured: wsOK,
		APIKeyPreview:      c.APIKeyPreview,
		ProxyUsername:      c.ProxyUsername,
		CountryCode:        "US",
		Mode:               c.Mode,
		USPoolCount:        c.USPoolCount,
		NextSlot:           c.NextSlot,
		CustomProxyCount:   customCnt,
		CustomProxyPreview: previews,
		UsedCount:          len(v.data.UsedProxyIPs),
		UpdatedAt:          c.UpdatedAt,
	}
}

func (v *LocalVault) GetProxyConfigView() LocalProxyConfigView {
	v.mu.Lock()
	defer v.mu.Unlock()
	return v.buildProxyConfigViewLocked()
}

func (v *LocalVault) GetProxyConfigSecret() LocalProxyConfig {
	v.mu.Lock()
	defer v.mu.Unlock()
	cp := v.data.ProxyConfig
	if len(v.data.ProxyConfig.CustomProxies) > 0 {
		cp.CustomProxies = append([]string(nil), v.data.ProxyConfig.CustomProxies...)
	}
	return cp
}

func (v *LocalVault) SaveProxyConfig(apiKey string, enabled *bool, username, password, mode string, usPoolCount int) (LocalProxyConfigView, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	c := &v.data.ProxyConfig
	c.Provider = "webshare"
	c.CountryCode = "US"
	if apiKey != "" {
		c.APIKey = strings.TrimSpace(apiKey)
		c.APIKeyPreview = maskSecretStr(c.APIKey, 4, 4)
	}
	if username != "" {
		c.ProxyUsername = strings.TrimSpace(username)
	}
	if password != "" {
		c.ProxyPassword = strings.TrimSpace(password)
	}
	if enabled != nil {
		c.Enabled = *enabled
	} else if apiKey != "" {
		c.Enabled = true
	}
	if mode == "backbone" || mode == "direct" {
		c.Mode = mode
	} else if c.Mode == "" {
		c.Mode = "backbone"
	}
	if usPoolCount > 0 {
		c.USPoolCount = usPoolCount
	}
	if c.NextSlot < 1 {
		c.NextSlot = 1
	}
	c.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
	if err := v.saveLocked(); err != nil {
		return LocalProxyConfigView{}, err
	}
	return v.buildProxyConfigViewLocked(), nil
}

func (v *LocalVault) SaveCustomProxyPool(rawLines []string, source string, enabled *bool) (LocalProxyConfigView, int, []string, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	seen := make(map[string]bool)
	valid := make([]string, 0, len(rawLines))
	var invalid []string
	for _, raw := range rawLines {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "//") {
			continue
		}
		if _, err := parseDirectProxySpec(line); err != nil {
			if len(invalid) < 10 {
				invalid = append(invalid, fmt.Sprintf("%s (%s)", maskSecretStr(line, 12, 6), err.Error()))
			}
			continue
		}
		if seen[line] {
			continue
		}
		seen[line] = true
		valid = append(valid, line)
		if len(valid) >= 5000 {
			break
		}
	}
	c := &v.data.ProxyConfig
	c.CustomProxies = valid
	if c.CustomProxyCursor >= len(valid) {
		c.CustomProxyCursor = 0
	}
	src := strings.ToLower(strings.TrimSpace(source))
	if src == "custom" || src == "webshare" || src == "auto" {
		c.ProxySource = src
	} else if len(valid) > 0 && c.ProxySource == "" {
		c.ProxySource = "auto"
	}
	if enabled != nil {
		c.Enabled = *enabled
	} else if len(valid) > 0 {
		c.Enabled = true
	}
	c.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
	if err := v.saveLocked(); err != nil {
		return LocalProxyConfigView{}, 0, invalid, err
	}
	return v.buildProxyConfigViewLocked(), len(valid), invalid, nil
}

func (v *LocalVault) NextCustomProxyIndex(total int) int {
	v.mu.Lock()
	defer v.mu.Unlock()
	if total <= 0 {
		return 0
	}
	idx := v.data.ProxyConfig.CustomProxyCursor % total
	if idx < 0 {
		idx = 0
	}
	v.data.ProxyConfig.CustomProxyCursor = (idx + 1) % total
	_ = v.saveLocked()
	return idx
}

func (v *LocalVault) NextProxySlot() int {
	v.mu.Lock()
	defer v.mu.Unlock()
	slot := v.data.ProxyConfig.NextSlot
	if slot < 1 {
		slot = 1
	}
	if slot >= 50000 {
		v.data.ProxyConfig.NextSlot = 1
	} else {
		v.data.ProxyConfig.NextSlot = slot + 1
	}
	_ = v.saveLocked()
	return slot
}

func (v *LocalVault) ReserveUniqueExitIP(rec UsedProxyIPRecord) (bool, bool, UsedProxyIPRecord) {
	v.mu.Lock()
	defer v.mu.Unlock()
	ip := strings.TrimSpace(rec.ExitIP)
	if ip == "" {
		return false, false, UsedProxyIPRecord{}
	}
	for _, existing := range v.data.UsedProxyIPs {
		if existing.ExitIP == ip {
			return false, true, existing
		}
	}
	rec.ID = randomHexID("pip_", 6)
	rec.ExitIP = ip
	if strings.TrimSpace(rec.CountryCode) == "" {
		rec.CountryCode = "US"
	}
	rec.Status = "allocated"
	rec.AllocatedAt = time.Now().UTC().Format(time.RFC3339)
	rec.AccountEmail = strings.ToLower(strings.TrimSpace(rec.AccountEmail))
	v.data.UsedProxyIPs = append(v.data.UsedProxyIPs, rec)
	_ = v.saveLocked()
	return true, false, rec
}

func (v *LocalVault) BindProxyIPToAccount(exitIP, sessionID, accountID, email string) {
	v.mu.Lock()
	defer v.mu.Unlock()
	em := strings.ToLower(strings.TrimSpace(email))
	changed := false
	for i := range v.data.UsedProxyIPs {
		r := &v.data.UsedProxyIPs[i]
		if (exitIP != "" && r.ExitIP == exitIP) || (sessionID != "" && r.SessionID == sessionID) {
			r.Status = "used"
			if accountID != "" {
				r.AccountID = accountID
			}
			if em != "" {
				r.AccountEmail = em
			}
			r.UsedAt = time.Now().UTC().Format(time.RFC3339)
			changed = true
			break
		}
	}
	if changed {
		_ = v.saveLocked()
	}
}

func (v *LocalVault) ListUsedProxyIPs(limit int) []UsedProxyIPRecord {
	v.mu.Lock()
	defer v.mu.Unlock()
	if limit <= 0 {
		limit = 200
	}
	n := len(v.data.UsedProxyIPs)
	out := make([]UsedProxyIPRecord, 0, minInt(n, limit))
	for i := n - 1; i >= 0 && len(out) < limit; i-- {
		out = append(out, v.data.UsedProxyIPs[i])
	}
	return out
}

func (v *LocalVault) ResetUsedProxyIPs() (int, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	removed := len(v.data.UsedProxyIPs)
	v.data.UsedProxyIPs = nil
	v.data.ProxyConfig.NextSlot = 1
	return removed, v.saveLocked()
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}

// ---------- Platform Pool & Auto-Failover Storage (v3.1.0) ----------

func toPlatformPoolView(a PlatformPoolAccount, includeRT bool) PlatformPoolAccountView {
	out := PlatformPoolAccountView{
		ID:               a.ID,
		ParentID:         a.ParentID,
		Disposable:       a.Disposable,
		Email:            a.Email,
		RTPreview:        a.RTPreview,
		Tier:             a.Tier,
		Project:          a.Project,
		Note:             a.Note,
		State:            a.State,
		LivenessStatus:   a.LivenessStatus,
		BykeyAccountID:   a.BykeyAccountID,
		BykeyJobID:       a.BykeyJobID,
		BykeyStatus:      a.BykeyStatus,
		SlotIndex:        a.SlotIndex,
		Quota5hPct:       a.Quota5hPct,
		Quota5hReset:     a.Quota5hReset,
		Quota5hRemainMin: computeResetRemainingMinutes(a.Quota5hReset, time.Now().UTC()),
		QuotaWeeklyPct:   a.QuotaWeeklyPct,
		QuotaWeeklyReset: a.QuotaWeeklyReset,
		ClaudePct:        a.ClaudePct,
		GeminiProPct:     a.GeminiProPct,
		GeminiFlashPct:   a.GeminiFlashPct,
		CooldownUntil:    a.CooldownUntil,
		FailCount:        a.FailCount,
		TotalRequests:    a.TotalRequests,
		TotalTokens:      a.TotalTokens,
		LastError:        a.LastError,
		LastCheckAt:      a.LastCheckAt,
		ActivatedAt:      a.ActivatedAt,
		RetiredAt:        a.RetiredAt,
		CreatedAt:        a.CreatedAt,
	}
	if includeRT {
		out.RefreshToken = a.RefreshToken
	}
	return out
}

func (v *LocalVault) UpdateAccountHealth(id string, snap AccountHealthSnapshot) (*LocalAccountView, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	nowStr := time.Now().UTC().Format(time.RFC3339)
	for i := range v.data.Accounts {
		if v.data.Accounts[i].ID == id {
			rec := &v.data.Accounts[i]
			cp := snap
			rec.LastHealth = &cp
			rec.LastRefreshAt = nowStr
			switch snap.LivenessStatus {
			case "alive", "exhausted_5h", "exhausted_weekly":
				rec.Status = "valid"
				rec.LastError = snap.LivenessDetail
			case "validation_required":
				rec.Status = "valid"
				rec.LastError = snap.LivenessLabel + ": " + snap.LivenessDetail
			case "revoked":
				rec.Status = "revoked"
				rec.LastError = snap.LivenessDetail
			case "banned", "kicked_from_family":
				rec.Status = "error"
				rec.LastError = snap.LivenessLabel + ": " + snap.LivenessDetail
			}
			if rec.TierTag == "" && snap.Tier != "" {
				rec.TierTag = snap.Tier
			}
			if err := v.saveLocked(); err != nil {
				return nil, err
			}
			view := toAccountView(*rec)
			return &view, nil
		}
	}
	return nil, fmt.Errorf("账号不存在")
}

func (v *LocalVault) GetBykeyConfigSecret() BykeyPlatformConfig {
	v.mu.Lock()
	defer v.mu.Unlock()
	c := v.data.BykeyConfig
	normalizeBykeyConfig(&c)
	return c
}

func (v *LocalVault) GetBykeyConfigView() BykeyPlatformConfigView {
	v.mu.Lock()
	defer v.mu.Unlock()
	c := v.data.BykeyConfig
	normalizeBykeyConfig(&c)
	return BykeyPlatformConfigView{
		Enabled:              c.Enabled,
		Configured:           c.Username != "" && c.Password != "",
		BaseURL:              c.BaseURL,
		Username:             c.Username,
		PasswordPreview:      c.PasswordPreview,
		Product:              c.Product,
		TemplateKey:          c.TemplateKey,
		TemplateRevision:     c.TemplateRevision,
		BatchID:              c.BatchID,
		BatchLabel:           c.BatchLabel,
		DefaultProxyURL:      c.DefaultProxyURL,
		AutoClaimQuota:       c.AutoClaimQuota,
		AutoReplaceOnAnomaly: c.AutoReplaceOnAnomaly,
		AutoPushOnHigh5h:     c.AutoPushOnHigh5h,
		DefaultPreRefreshMin: c.DefaultPreRefreshMin,
		MinRemaining5hToSwap: c.MinRemaining5hToSwap,
		UpdatedAt:            c.UpdatedAt,
	}
}

type BykeyConfigPatch struct {
	Enabled              *bool    `json:"enabled"`
	BaseURL              *string  `json:"base_url"`
	Username             *string  `json:"username"`
	Password             *string  `json:"password"`
	Product              *string  `json:"product"`
	TemplateKey          *string  `json:"template_key"`
	TemplateRevision     *int     `json:"template_revision"`
	BatchID              *string  `json:"batch_id"`
	BatchLabel           *string  `json:"batch_label"`
	DefaultProxyURL      *string  `json:"default_proxy_url"`
	AutoClaimQuota       *bool    `json:"auto_claim_quota"`
	AutoReplaceOnAnomaly *bool    `json:"auto_replace_on_anomaly"`
	AutoPushOnHigh5h     *bool    `json:"auto_push_on_high_5h"`
	DefaultPreRefreshMin *int     `json:"default_pre_refresh_min"`
	MinRemaining5hToSwap *float64 `json:"min_remaining_5h_to_swap"`
}

func (v *LocalVault) SaveBykeyConfig(p BykeyConfigPatch) (BykeyPlatformConfigView, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	c := &v.data.BykeyConfig
	normalizeBykeyConfig(c)
	if p.BaseURL != nil {
		u, err := validateBykeyBaseURL(*p.BaseURL)
		if err != nil {
			return BykeyPlatformConfigView{}, err
		}
		c.BaseURL = u
	}
	if p.Username != nil {
		c.Username = strings.TrimSpace(*p.Username)
	}
	if p.Password != nil && strings.TrimSpace(*p.Password) != "" {
		c.Password = strings.TrimSpace(*p.Password)
		c.PasswordPreview = maskSecretStr(c.Password, 2, 2)
	}
	if p.Product != nil {
		c.Product = strings.TrimSpace(*p.Product)
	}
	if p.TemplateKey != nil {
		c.TemplateKey = strings.TrimSpace(*p.TemplateKey)
	}
	if p.TemplateRevision != nil {
		c.TemplateRevision = *p.TemplateRevision
	}
	if p.BatchID != nil {
		c.BatchID = strings.TrimSpace(*p.BatchID)
	}
	if p.BatchLabel != nil {
		c.BatchLabel = strings.TrimSpace(*p.BatchLabel)
	}
	if p.DefaultProxyURL != nil {
		c.DefaultProxyURL = strings.TrimSpace(*p.DefaultProxyURL)
	}
	if p.Enabled != nil {
		c.Enabled = *p.Enabled
	}
	if p.AutoClaimQuota != nil {
		c.AutoClaimQuota = *p.AutoClaimQuota
	}
	if p.AutoReplaceOnAnomaly != nil {
		c.AutoReplaceOnAnomaly = *p.AutoReplaceOnAnomaly
	}
	if p.AutoPushOnHigh5h != nil {
		c.AutoPushOnHigh5h = *p.AutoPushOnHigh5h
	}
	if p.DefaultPreRefreshMin != nil {
		c.DefaultPreRefreshMin = *p.DefaultPreRefreshMin
	}
	if p.MinRemaining5hToSwap != nil {
		c.MinRemaining5hToSwap = *p.MinRemaining5hToSwap
	}
	normalizeBykeyConfig(c)
	c.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
	if err := v.saveLocked(); err != nil {
		return BykeyPlatformConfigView{}, err
	}
	return BykeyPlatformConfigView{
		Enabled:              c.Enabled,
		Configured:           c.Username != "" && c.Password != "",
		BaseURL:              c.BaseURL,
		Username:             c.Username,
		PasswordPreview:      c.PasswordPreview,
		Product:              c.Product,
		TemplateKey:          c.TemplateKey,
		TemplateRevision:     c.TemplateRevision,
		BatchID:              c.BatchID,
		BatchLabel:           c.BatchLabel,
		DefaultProxyURL:      c.DefaultProxyURL,
		AutoClaimQuota:       c.AutoClaimQuota,
		AutoReplaceOnAnomaly: c.AutoReplaceOnAnomaly,
		AutoPushOnHigh5h:     c.AutoPushOnHigh5h,
		DefaultPreRefreshMin: c.DefaultPreRefreshMin,
		MinRemaining5hToSwap: c.MinRemaining5hToSwap,
		UpdatedAt:            c.UpdatedAt,
	}, nil
}

func (v *LocalVault) GetPlatformConfig() PlatformConfig {
	v.mu.Lock()
	defer v.mu.Unlock()
	c := v.data.PlatformConfig
	normalizePlatformConfig(&c)
	return c
}

type PlatformConfigPatch struct {
	Enabled           *bool    `json:"enabled"`
	TargetActiveSlots *int     `json:"target_active_slots"`
	MinQuotaPct       *float64 `json:"min_quota_pct"`
	PatrolIntervalSec *int     `json:"patrol_interval_sec"`
	AutoRecover5h     *bool    `json:"auto_recover_5h"`
	AuthDirEnabled    *bool    `json:"auth_dir_enabled"`
	AuthDirPath       *string  `json:"auth_dir_path"`
	WebhookURL        *string  `json:"webhook_url"`
	WebhookSecret     *string  `json:"webhook_secret"`
	WebhookIncludeRT  *bool    `json:"webhook_include_rt"`
	LowStockThreshold *int     `json:"low_stock_threshold"`
}

func (v *LocalVault) SavePlatformConfig(p PlatformConfigPatch) (PlatformConfig, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	c := &v.data.PlatformConfig
	normalizePlatformConfig(c)
	if p.Enabled != nil {
		c.Enabled = *p.Enabled
	}
	if p.TargetActiveSlots != nil {
		n := *p.TargetActiveSlots
		if n < 1 {
			n = 1
		}
		if n > 50 {
			n = 50
		}
		c.TargetActiveSlots = n
	}
	if p.MinQuotaPct != nil {
		q := *p.MinQuotaPct
		if q < 0 {
			q = 0
		}
		if q > 50 {
			q = 50
		}
		c.MinQuotaPct = q
	}
	if p.PatrolIntervalSec != nil {
		s := *p.PatrolIntervalSec
		if s < 15 {
			s = 15
		}
		if s > 3600 {
			s = 3600
		}
		c.PatrolIntervalSec = s
	}
	if p.AutoRecover5h != nil {
		c.AutoRecover5h = *p.AutoRecover5h
	}
	if p.AuthDirEnabled != nil {
		c.AuthDirEnabled = *p.AuthDirEnabled
	}
	if p.AuthDirPath != nil {
		c.AuthDirPath = strings.TrimSpace(*p.AuthDirPath)
	}
	if p.WebhookURL != nil {
		c.WebhookURL = strings.TrimSpace(*p.WebhookURL)
	}
	if p.WebhookSecret != nil {
		c.WebhookSecret = strings.TrimSpace(*p.WebhookSecret)
	}
	if p.WebhookIncludeRT != nil {
		c.WebhookIncludeRT = *p.WebhookIncludeRT
	}
	if p.LowStockThreshold != nil {
		th := *p.LowStockThreshold
		if th < 0 {
			th = 0
		}
		c.LowStockThreshold = th
	}
	c.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
	if err := v.saveLocked(); err != nil {
		return PlatformConfig{}, err
	}
	return *c, nil
}

func (v *LocalVault) RotatePlatformAPIKey() (string, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.data.PlatformConfig.GatewayAPIKey = randomHexID("kp_live_", 16)
	v.data.PlatformConfig.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
	if err := v.saveLocked(); err != nil {
		return "", err
	}
	return v.data.PlatformConfig.GatewayAPIKey, nil
}

func (v *LocalVault) appendPlatformEventLocked(ev PlatformSwapEvent) {
	if ev.ID == "" {
		ev.ID = randomHexID("pev_", 6)
	}
	if ev.At == "" {
		ev.At = time.Now().UTC().Format(time.RFC3339)
	}
	v.data.PlatformEvents = append(v.data.PlatformEvents, ev)
	if len(v.data.PlatformEvents) > 250 {
		v.data.PlatformEvents = v.data.PlatformEvents[len(v.data.PlatformEvents)-250:]
	}
}

func (v *LocalVault) AppendPlatformEvent(ev PlatformSwapEvent) {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.appendPlatformEventLocked(ev)
	_ = v.saveLocked()
}

func (v *LocalVault) ListPlatformEvents(limit int) []PlatformSwapEvent {
	v.mu.Lock()
	defer v.mu.Unlock()
	if limit <= 0 {
		limit = 80
	}
	n := len(v.data.PlatformEvents)
	out := make([]PlatformSwapEvent, 0, minInt(n, limit))
	for i := n - 1; i >= 0 && len(out) < limit; i-- {
		out = append(out, v.data.PlatformEvents[i])
	}
	return out
}

func (v *LocalVault) ListPlatformPool(includeRT bool) []PlatformPoolAccountView {
	v.mu.Lock()
	defer v.mu.Unlock()
	out := make([]PlatformPoolAccountView, 0, len(v.data.PlatformPool))
	for _, a := range v.data.PlatformPool {
		out = append(out, toPlatformPoolView(a, includeRT))
	}
	return out
}

func (v *LocalVault) ListActivePlatformSecrets() []PlatformPoolAccount {
	v.mu.Lock()
	defer v.mu.Unlock()
	var out []PlatformPoolAccount
	for _, a := range v.data.PlatformPool {
		if a.State == "active" && a.RefreshToken != "" {
			out = append(out, a)
		}
	}
	return out
}

func (v *LocalVault) GetPlatformPoolSecret(id string) (*PlatformPoolAccount, bool) {
	v.mu.Lock()
	defer v.mu.Unlock()
	for i := range v.data.PlatformPool {
		if v.data.PlatformPool[i].ID == id {
			cp := v.data.PlatformPool[i]
			return &cp, true
		}
	}
	return nil, false
}

func (v *LocalVault) FindPlatformPoolByMatch(id, email, rt string) (*PlatformPoolAccount, bool) {
	v.mu.Lock()
	defer v.mu.Unlock()
	id = strings.TrimSpace(id)
	em := strings.ToLower(strings.TrimSpace(email))
	rt = strings.TrimSpace(rt)
	for i := range v.data.PlatformPool {
		a := &v.data.PlatformPool[i]
		if (id != "" && a.ID == id) || (rt != "" && a.RefreshToken == rt) || (em != "" && strings.EqualFold(a.Email, em)) {
			cp := *a
			return &cp, true
		}
	}
	return nil, false
}

func (v *LocalVault) countStandbyLocked() int {
	n := 0
	for _, a := range v.data.PlatformPool {
		if a.State == "standby" && a.RefreshToken != "" {
			n++
		}
	}
	return n
}

func (v *LocalVault) pickNextStandbyIndexLocked() int {
	best := -1
	bestScore := -1.0
	for i, a := range v.data.PlatformPool {
		if a.State != "standby" || a.RefreshToken == "" {
			continue
		}
		score := 100.0
		if a.Quota5hPct != nil {
			score = *a.Quota5hPct
		}
		if a.QuotaWeeklyPct != nil && *a.QuotaWeeklyPct < score {
			score = *a.QuotaWeeklyPct
		}
		// Prefer healthy high-quota accounts, preserving FIFO among equals
		if best < 0 || score > bestScore+5.0 {
			best = i
			bestScore = score
		}
	}
	return best
}

func (v *LocalVault) UpsertPlatformPoolAccount(in PlatformPoolAccount) (PlatformPoolAccount, bool, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	rt := strings.TrimSpace(in.RefreshToken)
	em := strings.ToLower(strings.TrimSpace(in.Email))
	now := time.Now().UTC().Format(time.RFC3339)
	preview := maskSecretStr(rt, 6, 4)

	for i := range v.data.PlatformPool {
		cur := &v.data.PlatformPool[i]
		if (rt != "" && cur.RefreshToken == rt) || (em != "" && !strings.HasPrefix(em, "rt-") && strings.EqualFold(cur.Email, em)) {
			if em != "" {
				cur.Email = em
			}
			if rt != "" {
				cur.RefreshToken = rt
				cur.RTPreview = preview
			}
			if in.Tier != "" {
				cur.Tier = in.Tier
			}
			if in.Project != "" {
				cur.Project = in.Project
			}
			if in.Note != "" {
				cur.Note = in.Note
			}
			if in.ParentID != "" {
				cur.ParentID = in.ParentID
			}
			if in.Disposable {
				cur.Disposable = true
			}
			if in.Quota5hPct != nil {
				cur.Quota5hPct = in.Quota5hPct
			}
			if in.Quota5hReset != "" {
				cur.Quota5hReset = in.Quota5hReset
			}
			if in.QuotaWeeklyPct != nil {
				cur.QuotaWeeklyPct = in.QuotaWeeklyPct
			}
			if in.QuotaWeeklyReset != "" {
				cur.QuotaWeeklyReset = in.QuotaWeeklyReset
			}
			if in.CooldownUntil != "" {
				cur.CooldownUntil = in.CooldownUntil
			}
			if in.LivenessStatus != "" {
				cur.LivenessStatus = in.LivenessStatus
			}
			if in.BykeyAccountID != "" {
				cur.BykeyAccountID = in.BykeyAccountID
			}
			if in.BykeyJobID != "" {
				cur.BykeyJobID = in.BykeyJobID
			}
			if in.BykeyStatus != "" {
				cur.BykeyStatus = in.BykeyStatus
			}
			if in.ClaudePct != nil {
				cur.ClaudePct = in.ClaudePct
			}
			if in.GeminiProPct != nil {
				cur.GeminiProPct = in.GeminiProPct
			}
			if in.GeminiFlashPct != nil {
				cur.GeminiFlashPct = in.GeminiFlashPct
			}
			cur.LastCheckAt = now
			cur.LastError = in.LastError
			// If re-importing a healthy RT for a previously dead entry, restore it to standby!
			if in.State != "" && (cur.State != "active" || in.State != "standby") {
				cur.State = in.State
				if cur.State != "active" {
					cur.SlotIndex = 0
				}
			}
			if err := v.saveLocked(); err != nil {
				return PlatformPoolAccount{}, false, err
			}
			return *cur, false, nil
		}
	}

	if em == "" {
		em = "rt-" + randomHexID("", 4) + "@gmail.com"
	}
	st := in.State
	if st == "" {
		st = "standby"
	}
	rec := PlatformPoolAccount{
		ID:               randomHexID("pl_", 6),
		ParentID:         in.ParentID,
		Disposable:       in.Disposable,
		Email:            em,
		RefreshToken:     rt,
		RTPreview:        preview,
		Tier:             in.Tier,
		Project:          in.Project,
		Note:             in.Note,
		State:            st,
		LivenessStatus:   in.LivenessStatus,
		BykeyAccountID:   in.BykeyAccountID,
		BykeyJobID:       in.BykeyJobID,
		BykeyStatus:      in.BykeyStatus,
		SlotIndex:        0,
		Quota5hPct:       in.Quota5hPct,
		Quota5hReset:     in.Quota5hReset,
		QuotaWeeklyPct:   in.QuotaWeeklyPct,
		QuotaWeeklyReset: in.QuotaWeeklyReset,
		ClaudePct:        in.ClaudePct,
		GeminiProPct:     in.GeminiProPct,
		GeminiFlashPct:   in.GeminiFlashPct,
		CooldownUntil:    in.CooldownUntil,
		LastError:        in.LastError,
		LastCheckAt:      now,
		CreatedAt:        now,
	}
	v.data.PlatformPool = append(v.data.PlatformPool, rec)
	if err := v.saveLocked(); err != nil {
		return PlatformPoolAccount{}, false, err
	}
	return rec, true, nil
}

func (v *LocalVault) UpdatePlatformPoolAccount(id string, mut func(*PlatformPoolAccount)) (*PlatformPoolAccount, bool, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	for i := range v.data.PlatformPool {
		if v.data.PlatformPool[i].ID == id {
			mut(&v.data.PlatformPool[i])
			if err := v.saveLocked(); err != nil {
				return nil, false, err
			}
			cp := v.data.PlatformPool[i]
			return &cp, true, nil
		}
	}
	return nil, false, nil
}

func (v *LocalVault) RecordPlatformUsage(id string, tokens int64) {
	v.mu.Lock()
	defer v.mu.Unlock()
	for i := range v.data.PlatformPool {
		if v.data.PlatformPool[i].ID == id {
			v.data.PlatformPool[i].TotalRequests++
			if tokens > 0 {
				v.data.PlatformPool[i].TotalTokens += tokens
			}
			v.data.PlatformPool[i].FailCount = 0
			_ = v.saveLocked()
			return
		}
	}
}

func (v *LocalVault) RemovePlatformPoolAccount(id string) (bool, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	for i := range v.data.PlatformPool {
		if v.data.PlatformPool[i].ID == id {
			v.data.PlatformPool = append(v.data.PlatformPool[:i], v.data.PlatformPool[i+1:]...)
			return true, v.saveLocked()
		}
	}
	return false, nil
}

func (v *LocalVault) PurgeDeadPlatformPool() (int, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	kept := make([]PlatformPoolAccount, 0, len(v.data.PlatformPool))
	removed := 0
	for _, a := range v.data.PlatformPool {
		if a.State == "revoked" || a.State == "disabled" || a.State == "exhausted" || a.State == "kicked" {
			removed++
			continue
		}
		kept = append(kept, a)
	}
	if removed > 0 {
		v.data.PlatformPool = kept
		if err := v.saveLocked(); err != nil {
			return 0, err
		}
	}
	return removed, nil
}

// RebalancePlatformSlots ensures active slots match TargetActiveSlots (promoting standby accounts
// into free slots 1..N, or moving excess active accounts back to standby if TargetActiveSlots shrunk).
func (v *LocalVault) RebalancePlatformSlots() (promoted []PlatformPoolAccount, demoted []PlatformPoolAccount, standbyLeft int) {
	v.mu.Lock()
	defer v.mu.Unlock()
	target := v.data.PlatformConfig.TargetActiveSlots
	if target < 1 {
		target = 1
	}
	usedSlots := map[int]bool{}
	changed := false
	now := time.Now().UTC().Format(time.RFC3339)

	// Demote any active accounts whose slot exceeds target or conflicts
	for i := range v.data.PlatformPool {
		a := &v.data.PlatformPool[i]
		if a.State != "active" {
			if a.SlotIndex != 0 {
				a.SlotIndex = 0
				changed = true
			}
			continue
		}
		if a.SlotIndex < 1 || a.SlotIndex > target || usedSlots[a.SlotIndex] {
			a.State = "standby"
			a.SlotIndex = 0
			demoted = append(demoted, *a)
			changed = true
			continue
		}
		usedSlots[a.SlotIndex] = true
	}

	// Fill every free slot 1..target from standby pool
	for slot := 1; slot <= target; slot++ {
		if usedSlots[slot] {
			continue
		}
		idx := v.pickNextStandbyIndexLocked()
		if idx < 0 {
			break
		}
		a := &v.data.PlatformPool[idx]
		a.State = "active"
		a.SlotIndex = slot
		a.ActivatedAt = now
		a.LastError = ""
		usedSlots[slot] = true
		promoted = append(promoted, *a)
		v.appendPlatformEventLocked(PlatformSwapEvent{
			EventType:   "activate",
			SlotIndex:   slot,
			NewEmail:    a.Email,
			Reason:      fmt.Sprintf("槽位 #%d 自动补位上号", slot),
			StandbyLeft: v.countStandbyLocked(),
		})
		changed = true
	}

	standbyLeft = v.countStandbyLocked()
	if changed {
		_ = v.saveLocked()
	}
	return promoted, demoted, standbyLeft
}

// RetireAndSwapPlatformAccount atomically retires an account (cooldown|exhausted|disabled|revoked|standby)
// and IMMEDIATELY promotes the next healthy standby RT into the freed slot!
func (v *LocalVault) RetireAndSwapPlatformAccount(id, newState, reason, cooldownUntil string) (oldAcct *PlatformPoolAccount, newAcct *PlatformPoolAccount, standbyLeft int, err error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	t0 := time.Now()
	idx := -1
	for i := range v.data.PlatformPool {
		if v.data.PlatformPool[i].ID == id {
			idx = i
			break
		}
	}
	if idx < 0 {
		return nil, nil, v.countStandbyLocked(), fmt.Errorf("号池中不存在该账号")
	}
	now := time.Now().UTC().Format(time.RFC3339)
	old := &v.data.PlatformPool[idx]
	wasActive := old.State == "active"
	freedSlot := old.SlotIndex

	old.State = newState
	old.SlotIndex = 0
	old.LastError = reason
	old.LastCheckAt = now
	if newState != "standby" {
		old.RetiredAt = now
	}
	if newState == "cooldown" {
		old.CooldownUntil = cooldownUntil
	} else {
		old.CooldownUntil = ""
	}
	oldCopy := *old
	oldAcct = &oldCopy

	if wasActive && freedSlot >= 1 {
		nextIdx := v.pickNextStandbyIndexLocked()
		if nextIdx >= 0 && nextIdx != idx {
			next := &v.data.PlatformPool[nextIdx]
			next.State = "active"
			next.SlotIndex = freedSlot
			next.ActivatedAt = now
			next.LastError = ""
			nextCopy := *next
			newAcct = &nextCopy
		}
	}

	standbyLeft = v.countStandbyLocked()
	evType := newState
	if newAcct != nil {
		evType = "swap"
		if newState == "standby" {
			evType = "manual_swap"
		}
	}
	newEmail := ""
	if newAcct != nil {
		newEmail = newAcct.Email
	}
	v.appendPlatformEventLocked(PlatformSwapEvent{
		EventType:   evType,
		SlotIndex:   freedSlot,
		OldEmail:    oldCopy.Email,
		NewEmail:    newEmail,
		Reason:      reason,
		StandbyLeft: standbyLeft,
		DurationMs:  time.Since(t0).Milliseconds(),
	})
	if standbyLeft <= v.data.PlatformConfig.LowStockThreshold {
		v.appendPlatformEventLocked(PlatformSwapEvent{
			EventType:   "low_stock",
			Reason:      fmt.Sprintf("热备池库存告警：当前仅剩 %d 个可用热备 RT（阈值 ≤ %d）", standbyLeft, v.data.PlatformConfig.LowStockThreshold),
			StandbyLeft: standbyLeft,
		})
	}
	if err := v.saveLocked(); err != nil {
		return oldAcct, newAcct, standbyLeft, err
	}
	return oldAcct, newAcct, standbyLeft, nil
}

// PullNextStandbyAccount lets an external platform directly pull & activate the next standby RT on demand.
func (v *LocalVault) PullNextStandbyAccount(requestedSlot int) (*PlatformPoolAccount, int, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	idx := v.pickNextStandbyIndexLocked()
	if idx < 0 {
		return nil, 0, fmt.Errorf("热备队列已空，请先批量导入新的 RT")
	}
	usedSlots := map[int]bool{}
	for _, a := range v.data.PlatformPool {
		if a.State == "active" && a.SlotIndex > 0 {
			usedSlots[a.SlotIndex] = true
		}
	}
	slot := requestedSlot
	if slot < 1 || usedSlots[slot] {
		slot = 1
		for usedSlots[slot] {
			slot++
		}
	}
	now := time.Now().UTC().Format(time.RFC3339)
	a := &v.data.PlatformPool[idx]
	a.State = "active"
	a.SlotIndex = slot
	a.ActivatedAt = now
	a.LastError = ""
	cp := *a
	standbyLeft := v.countStandbyLocked()
	v.appendPlatformEventLocked(PlatformSwapEvent{
		EventType:   "activate",
		SlotIndex:   slot,
		NewEmail:    cp.Email,
		Reason:      fmt.Sprintf("外部台子接口拉取新号上线（槽位 #%d）", slot),
		StandbyLeft: standbyLeft,
	})
	if err := v.saveLocked(); err != nil {
		return nil, standbyLeft, err
	}
	return &cp, standbyLeft, nil
}

// ---------- Family Group Parent & Disposable Child Storage (v3.2.0) ----------

func (v *LocalVault) ListFamilyParents() []FamilyParentAccount {
	v.mu.Lock()
	defer v.mu.Unlock()
	out := make([]FamilyParentAccount, len(v.data.FamilyParents))
	copy(out, v.data.FamilyParents)
	return out
}

func (v *LocalVault) GetFamilyParent(id string) (*FamilyParentAccount, bool) {
	v.mu.Lock()
	defer v.mu.Unlock()
	for i := range v.data.FamilyParents {
		if v.data.FamilyParents[i].ID == id {
			cp := v.data.FamilyParents[i]
			return &cp, true
		}
	}
	return nil, false
}

func (v *LocalVault) UpsertFamilyParent(in FamilyParentAccount) (FamilyParentAccount, bool, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	em := strings.ToLower(strings.TrimSpace(in.Email))
	if em == "" {
		return FamilyParentAccount{}, false, fmt.Errorf("母账号邮箱不能为空")
	}
	maxC := in.MaxChildren
	if maxC < 1 {
		maxC = 5
	}
	if maxC > 10 {
		maxC = 10
	}
	now := time.Now().UTC().Format(time.RFC3339)

	for i := range v.data.FamilyParents {
		cur := &v.data.FamilyParents[i]
		if (in.ID != "" && cur.ID == in.ID) || strings.EqualFold(cur.Email, em) {
			cur.Email = em
			if in.TierLabel != "" {
				cur.TierLabel = strings.TrimSpace(in.TierLabel)
			}
			cur.Note = strings.TrimSpace(in.Note)
			cur.MaxChildren = maxC
			cur.AutoVerifyOnReset = in.AutoVerifyOnReset
			cur.AutoOnboardBykey = in.AutoOnboardBykey
			cur.PreRefreshLeadMinutes = in.PreRefreshLeadMinutes
			if in.Min5hPctToAutoPush != nil {
				if *in.Min5hPctToAutoPush < 0 {
					cur.Min5hPctToAutoPush = nil
				} else {
					val := *in.Min5hPctToAutoPush
					if val > 100 {
						val = 100
					}
					cur.Min5hPctToAutoPush = &val
				}
			}
			if in.Status == "active" || in.Status == "paused" || in.Status == "disabled" {
				cur.Status = in.Status
			}
			if rt := strings.TrimSpace(in.ParentRT); rt != "" {
				cur.ParentRT = rt
				cur.ParentRTPreview = maskSecretStr(rt, 6, 4)
			}
			if in.Next5hResetAt != "" {
				cur.Next5hResetAt = in.Next5hResetAt
			}
			if in.NextWeeklyResetAt != "" {
				cur.NextWeeklyResetAt = in.NextWeeklyResetAt
			}
			if err := v.saveLocked(); err != nil {
				return FamilyParentAccount{}, false, err
			}
			return *cur, false, nil
		}
	}

	rt := strings.TrimSpace(in.ParentRT)
	rtPrev := ""
	if rt != "" {
		rtPrev = maskSecretStr(rt, 6, 4)
	}
	st := in.Status
	if st == "" {
		st = "active"
	}
	vs := in.VerifyStatus
	if vs == "" {
		vs = "unverified"
	}
	var min5hPtr *float64
	if in.Min5hPctToAutoPush != nil && *in.Min5hPctToAutoPush >= 0 {
		val := *in.Min5hPctToAutoPush
		if val > 100 {
			val = 100
		}
		min5hPtr = &val
	}
	rec := FamilyParentAccount{
		ID:                    randomHexID("fam_", 6),
		Email:                 em,
		TierLabel:             strings.TrimSpace(in.TierLabel),
		Note:                  strings.TrimSpace(in.Note),
		MaxChildren:           maxC,
		ParentRT:              rt,
		ParentRTPreview:       rtPrev,
		Status:                st,
		AutoVerifyOnReset:     in.AutoVerifyOnReset,
		AutoOnboardBykey:      in.AutoOnboardBykey,
		PreRefreshLeadMinutes: in.PreRefreshLeadMinutes,
		Min5hPctToAutoPush:    min5hPtr,
		Next5hResetAt:         in.Next5hResetAt,
		NextWeeklyResetAt:     in.NextWeeklyResetAt,
		VerifyStatus:          vs,
		CreatedAt:             now,
	}
	v.data.FamilyParents = append(v.data.FamilyParents, rec)
	if err := v.saveLocked(); err != nil {
		return FamilyParentAccount{}, false, err
	}
	return rec, true, nil
}

func (v *LocalVault) UpdateFamilyParent(id string, mut func(*FamilyParentAccount)) (*FamilyParentAccount, bool, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	for i := range v.data.FamilyParents {
		if v.data.FamilyParents[i].ID == id {
			mut(&v.data.FamilyParents[i])
			if err := v.saveLocked(); err != nil {
				return nil, false, err
			}
			cp := v.data.FamilyParents[i]
			return &cp, true, nil
		}
	}
	return nil, false, nil
}

func (v *LocalVault) RemoveFamilyParent(id string) (bool, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	found := false
	for i := range v.data.FamilyParents {
		if v.data.FamilyParents[i].ID == id {
			v.data.FamilyParents = append(v.data.FamilyParents[:i], v.data.FamilyParents[i+1:]...)
			found = true
			break
		}
	}
	if !found {
		return false, nil
	}
	// Detach children's parent reference cleanly
	for i := range v.data.PlatformPool {
		if v.data.PlatformPool[i].ParentID == id {
			v.data.PlatformPool[i].ParentID = ""
		}
	}
	return true, v.saveLocked()
}

func (v *LocalVault) AddFamilyAlert(a FamilyAlert) FamilyAlert {
	v.mu.Lock()
	defer v.mu.Unlock()
	if a.ID == "" {
		a.ID = randomHexID("fal_", 6)
	}
	if a.At == "" {
		a.At = time.Now().UTC().Format(time.RFC3339)
	}
	// Deduplicate identical unacked alert for the same parent + alertType by updating timestamp/message
	for i := range v.data.FamilyAlerts {
		cur := &v.data.FamilyAlerts[i]
		if !cur.Acked && cur.ParentID == a.ParentID && cur.AlertType == a.AlertType {
			cur.At = a.At
			cur.Title = a.Title
			cur.Message = a.Message
			cur.Severity = a.Severity
			cur.FreeSlots = a.FreeSlots
			cur.RunnablePct = a.RunnablePct
			_ = v.saveLocked()
			return *cur
		}
	}
	v.data.FamilyAlerts = append(v.data.FamilyAlerts, a)
	if len(v.data.FamilyAlerts) > 150 {
		v.data.FamilyAlerts = v.data.FamilyAlerts[len(v.data.FamilyAlerts)-150:]
	}
	_ = v.saveLocked()
	return a
}

func (v *LocalVault) ListFamilyAlerts(limit int) []FamilyAlert {
	v.mu.Lock()
	defer v.mu.Unlock()
	if limit <= 0 {
		limit = 60
	}
	n := len(v.data.FamilyAlerts)
	out := make([]FamilyAlert, 0, minInt(n, limit))
	for i := n - 1; i >= 0 && len(out) < limit; i-- {
		out = append(out, v.data.FamilyAlerts[i])
	}
	return out
}

func (v *LocalVault) AckFamilyAlert(id string) (bool, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	changed := false
	for i := range v.data.FamilyAlerts {
		if id == "ALL" || v.data.FamilyAlerts[i].ID == id {
			if !v.data.FamilyAlerts[i].Acked {
				v.data.FamilyAlerts[i].Acked = true
				changed = true
			}
		}
	}
	if changed {
		return true, v.saveLocked()
	}
	return false, nil
}

func (v *LocalVault) EnqueueFamilyStandbyChildren(parentID string, items []FamilyStandbyChild) (int, int, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	for i := range v.data.FamilyParents {
		p := &v.data.FamilyParents[i]
		if p.ID != parentID {
			continue
		}
		seenRT := map[string]bool{}
		for _, ex := range p.StandbyChildQueue {
			seenRT[ex.RefreshToken] = true
		}
		added := 0
		now := time.Now().UTC().Format(time.RFC3339)
		for _, it := range items {
			rt := strings.TrimSpace(it.RefreshToken)
			if !strings.HasPrefix(rt, "1//") || seenRT[rt] {
				continue
			}
			seenRT[rt] = true
			p.StandbyChildQueue = append(p.StandbyChildQueue, FamilyStandbyChild{
				ID:           randomHexID("fsc_", 5),
				Email:        strings.ToLower(strings.TrimSpace(it.Email)),
				RefreshToken: rt,
				RTPreview:    maskSecretStr(rt, 6, 4),
				Note:         strings.TrimSpace(it.Note),
				AddedAt:      now,
			})
			added++
		}
		if added > 0 {
			if err := v.saveLocked(); err != nil {
				return 0, len(p.StandbyChildQueue), err
			}
		}
		return added, len(p.StandbyChildQueue), nil
	}
	return 0, 0, fmt.Errorf("母账号不存在")
}

func (v *LocalVault) PopNextFamilyStandbyChild(parentID string) (*FamilyStandbyChild, int, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	for i := range v.data.FamilyParents {
		p := &v.data.FamilyParents[i]
		if p.ID != parentID {
			continue
		}
		if len(p.StandbyChildQueue) == 0 {
			return nil, 0, nil
		}
		head := p.StandbyChildQueue[0]
		p.StandbyChildQueue = p.StandbyChildQueue[1:]
		if err := v.saveLocked(); err != nil {
			return nil, len(p.StandbyChildQueue), err
		}
		return &head, len(p.StandbyChildQueue), nil
	}
	return nil, 0, fmt.Errorf("母账号不存在")
}

// PrependFamilyStandbyChild restores a healthy popped standby child back to the head of the queue
// when onboarding fails due to a website-side outage/quota/Cloudflare issue (so healthy RTs are never lost!).
func (v *LocalVault) PrependFamilyStandbyChild(parentID string, item FamilyStandbyChild) (int, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	for i := range v.data.FamilyParents {
		p := &v.data.FamilyParents[i]
		if p.ID != parentID {
			continue
		}
		for _, ex := range p.StandbyChildQueue {
			if ex.RefreshToken == item.RefreshToken {
				return len(p.StandbyChildQueue), nil
			}
		}
		p.StandbyChildQueue = append([]FamilyStandbyChild{item}, p.StandbyChildQueue...)
		if err := v.saveLocked(); err != nil {
			return len(p.StandbyChildQueue), err
		}
		return len(p.StandbyChildQueue), nil
	}
	return 0, fmt.Errorf("母账号不存在")
}

func (v *LocalVault) ClearFamilyStandbyQueue(parentID string) (int, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	for i := range v.data.FamilyParents {
		p := &v.data.FamilyParents[i]
		if p.ID != parentID {
			continue
		}
		removed := len(p.StandbyChildQueue)
		p.StandbyChildQueue = nil
		if removed > 0 {
			if err := v.saveLocked(); err != nil {
				return 0, err
			}
		}
		return removed, nil
	}
	return 0, fmt.Errorf("母账号不存在")
}

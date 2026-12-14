//go:build windows

package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

const (
	backupFormatVersion = "kp-backup-v1"
	backupPBKDF2Iter    = 100000
)

type VaultPortableBundle struct {
	Accounts      []LocalOAuthAccount   `json:"accounts"`
	FamilyParents []FamilyParentAccount `json:"family_parents,omitempty"`
	PlatformPool  []PlatformPoolAccount `json:"platform_pool,omitempty"`
	CustomProxies []string              `json:"custom_proxies,omitempty"`
	UsedProxyIPs  []UsedProxyIPRecord   `json:"used_proxy_ips,omitempty"`
}

type VaultBackupEnvelope struct {
	Format     string               `json:"format"`
	Encrypted  bool                 `json:"encrypted"`
	ExportedAt string               `json:"exported_at"`
	AppVersion string               `json:"app_version"`
	KDF        string               `json:"kdf,omitempty"`
	Iter       int                  `json:"iter,omitempty"`
	Salt       string               `json:"salt,omitempty"`
	Nonce      string               `json:"nonce,omitempty"`
	Ciphertext string               `json:"ciphertext,omitempty"`
	Bundle     *VaultPortableBundle `json:"bundle,omitempty"`
}

type MergeImportReport struct {
	OK              bool   `json:"ok"`
	Format          string `json:"format"`
	AccountsAdded   int    `json:"accounts_added"`
	AccountsUpdated int    `json:"accounts_updated"`
	FamilyAdded     int    `json:"family_added"`
	FamilyUpdated   int    `json:"family_updated"`
	PlatformAdded   int    `json:"platform_added"`
	PlatformUpdated int    `json:"platform_updated"`
	ProxiesAdded    int    `json:"proxies_added"`
	SkippedInvalid  int    `json:"skipped_invalid"`
	BackupPath      string `json:"backup_path,omitempty"`
	Message         string `json:"message"`
}

// pbkdf2SHA256 implements RFC 2898 PBKDF2-HMAC-SHA256 using only Go stdlib.
func pbkdf2SHA256(password, salt []byte, iter, keyLen int) []byte {
	hashLen := sha256.Size
	numBlocks := (keyLen + hashLen - 1) / hashLen
	out := make([]byte, 0, numBlocks*hashLen)
	var blockIdx [4]byte
	for block := 1; block <= numBlocks; block++ {
		binary.BigEndian.PutUint32(blockIdx[:], uint32(block))
		mac := hmac.New(sha256.New, password)
		mac.Write(salt)
		mac.Write(blockIdx[:])
		u := mac.Sum(nil)
		t := make([]byte, len(u))
		copy(t, u)
		for i := 1; i < iter; i++ {
			mac.Reset()
			mac.Write(u)
			u = mac.Sum(nil)
			for j := range t {
				t[j] ^= u[j]
			}
		}
		out = append(out, t...)
	}
	return out[:keyLen]
}

// CreateAutoBackup copies the raw DPAPI vault file into <vaultDir>/backups/ before updates or merge imports,
// automatically rotating to retain the latest 10 snapshots.
func (v *LocalVault) CreateAutoBackup(tag string) (string, error) {
	v.mu.Lock()
	srcPath := v.path
	v.mu.Unlock()
	if srcPath == "" {
		return "", fmt.Errorf("vault path empty")
	}
	raw, err := os.ReadFile(srcPath)
	if err != nil {
		return "", err
	}
	bakDir := filepath.Join(filepath.Dir(srcPath), "backups")
	if err := os.MkdirAll(bakDir, 0o700); err != nil {
		return "", err
	}
	cleanTag := strings.Map(func(r rune) rune {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '_' || r == '-' || r == '.' {
			return r
		}
		return '_'
	}, strings.TrimSpace(tag))
	if cleanTag == "" {
		cleanTag = "auto"
	}
	name := fmt.Sprintf("local_vault_%s_%s.dpapi", cleanTag, time.Now().Format("20060102_150405"))
	dstPath := filepath.Join(bakDir, name)
	if err := os.WriteFile(dstPath, raw, 0o600); err != nil {
		return "", err
	}
	// Rotate keeping newest 10 backups
	if entries, rErr := os.ReadDir(bakDir); rErr == nil && len(entries) > 10 {
		type item struct {
			name string
			mod  time.Time
		}
		var list []item
		for _, e := range entries {
			if e.IsDir() || !strings.HasSuffix(strings.ToLower(e.Name()), ".dpapi") {
				continue
			}
			if info, iErr := e.Info(); iErr == nil {
				list = append(list, item{name: e.Name(), mod: info.ModTime()})
			}
		}
		sort.Slice(list, func(i, j int) bool { return list[i].mod.After(list[j].mod) })
		for i := 10; i < len(list); i++ {
			_ = os.Remove(filepath.Join(bakDir, list[i].name))
		}
	}
	return dstPath, nil
}

// ExportPortableBundle exports all active accounts (with roles & locks), family groups,
// platform pool accounts, custom proxies, and dedup IP records.
// If passphrase is non-empty, the bundle is encrypted with PBKDF2-SHA256 + AES-256-GCM.
func (v *LocalVault) ExportPortableBundle(passphrase string) ([]byte, map[string]int, error) {
	v.mu.Lock()
	bundle := VaultPortableBundle{
		Accounts:      make([]LocalOAuthAccount, 0),
		FamilyParents: append([]FamilyParentAccount(nil), v.data.FamilyParents...),
		PlatformPool:  append([]PlatformPoolAccount(nil), v.data.PlatformPool...),
		CustomProxies: append([]string(nil), v.data.ProxyConfig.CustomProxies...),
		UsedProxyIPs:  append([]UsedProxyIPRecord(nil), v.data.UsedProxyIPs...),
	}
	for _, a := range v.data.Accounts {
		if a.Deleted {
			continue
		}
		cp := a
		cp.ModelVerifications = nil // keep backup compact & fast
		bundle.Accounts = append(bundle.Accounts, cp)
	}
	v.mu.Unlock()

	counts := map[string]int{
		"accounts":       len(bundle.Accounts),
		"family_parents": len(bundle.FamilyParents),
		"platform_pool":  len(bundle.PlatformPool),
		"custom_proxies": len(bundle.CustomProxies),
	}

	env := VaultBackupEnvelope{
		Format:     backupFormatVersion,
		ExportedAt: time.Now().UTC().Format(time.RFC3339),
		AppVersion: HelperVersion,
	}
	pass := strings.TrimSpace(passphrase)
	if pass != "" {
		plain, err := json.Marshal(bundle)
		if err != nil {
			return nil, nil, err
		}
		salt := make([]byte, 16)
		if _, err := rand.Read(salt); err != nil {
			return nil, nil, err
		}
		key := pbkdf2SHA256([]byte(pass), salt, backupPBKDF2Iter, 32)
		blk, err := aes.NewCipher(key)
		if err != nil {
			return nil, nil, err
		}
		gcm, err := cipher.NewGCM(blk)
		if err != nil {
			return nil, nil, err
		}
		nonce := make([]byte, gcm.NonceSize())
		if _, err := rand.Read(nonce); err != nil {
			return nil, nil, err
		}
		ct := gcm.Seal(nil, nonce, plain, []byte(backupFormatVersion))
		env.Encrypted = true
		env.KDF = "pbkdf2-sha256"
		env.Iter = backupPBKDF2Iter
		env.Salt = base64.StdEncoding.EncodeToString(salt)
		env.Nonce = base64.StdEncoding.EncodeToString(nonce)
		env.Ciphertext = base64.StdEncoding.EncodeToString(ct)
	} else {
		env.Encrypted = false
		env.Bundle = &bundle
	}
	out, err := json.MarshalIndent(env, "", "  ")
	if err != nil {
		return nil, nil, err
	}
	return out, counts, nil
}

// MergeImportPayload performs a strictly NON-DESTRUCTIVE incremental merge import:
//   - Accepts kp-backup-v1 (encrypted or plaintext), JSON account arrays, or batch text lines
//     (email----1//...----parent|child----tier----note).
//   - Existing accounts matching by email are UPDATED IN-PLACE (preserving non-empty fields & parent locks!).
//   - Never deletes existing accounts, never silently unlocks or demotes a locked parent account!
func (v *LocalVault) MergeImportPayload(rawText, passphrase string) (MergeImportReport, error) {
	raw := strings.TrimSpace(strings.TrimPrefix(rawText, "\ufeff"))
	if raw == "" {
		return MergeImportReport{}, fmt.Errorf("导入内容不能为空")
	}

	var bundle VaultPortableBundle
	formatName := "batch_text"
	skippedInvalid := 0

	if strings.HasPrefix(raw, "{") {
		var env VaultBackupEnvelope
		if err := json.Unmarshal([]byte(raw), &env); err == nil && env.Format == backupFormatVersion {
			formatName = backupFormatVersion
			if env.Encrypted {
				pass := strings.TrimSpace(passphrase)
				if pass == "" {
					return MergeImportReport{}, fmt.Errorf("该备份包已加密，请输入备份口令后再合并导入")
				}
				salt, err1 := base64.StdEncoding.DecodeString(env.Salt)
				nonce, err2 := base64.StdEncoding.DecodeString(env.Nonce)
				ct, err3 := base64.StdEncoding.DecodeString(env.Ciphertext)
				iter := env.Iter
				if iter < 10000 || iter > 500000 {
					iter = backupPBKDF2Iter
				}
				if err1 != nil || err2 != nil || err3 != nil || len(salt) < 8 || len(nonce) < 12 {
					return MergeImportReport{}, fmt.Errorf("加密备份包格式损坏")
				}
				key := pbkdf2SHA256([]byte(pass), salt, iter, 32)
				blk, err := aes.NewCipher(key)
				if err != nil {
					return MergeImportReport{}, err
				}
				gcm, err := cipher.NewGCM(blk)
				if err != nil {
					return MergeImportReport{}, err
				}
				plain, err := gcm.Open(nil, nonce, ct, []byte(backupFormatVersion))
				if err != nil {
					return MergeImportReport{}, fmt.Errorf("备份口令不正确或文件已被篡改，解密失败")
				}
				if err := json.Unmarshal(plain, &bundle); err != nil {
					return MergeImportReport{}, fmt.Errorf("解析备份内容失败: %v", err)
				}
			} else if env.Bundle != nil {
				bundle = *env.Bundle
			}
		} else {
			// Single JSON account object fallback
			var one struct {
				Email        string `json:"email"`
				RefreshToken string `json:"refresh_token"`
				AccountRole  string `json:"account_role"`
				Role         string `json:"role"`
				TierTag      string `json:"tier_tag"`
				Tier         string `json:"tier"`
				Note         string `json:"note"`
				ProxyIP      string `json:"proxy_ip"`
			}
			if err := json.Unmarshal([]byte(raw), &one); err != nil || !strings.HasPrefix(strings.TrimSpace(one.RefreshToken), "1//") {
				return MergeImportReport{}, fmt.Errorf("无法识别的 JSON 导入格式")
			}
			formatName = "json_account"
			r := one.AccountRole
			if r == "" {
				r = one.Role
			}
			t := one.TierTag
			if t == "" {
				t = one.Tier
			}
			bundle.Accounts = append(bundle.Accounts, LocalOAuthAccount{
				Email:        strings.TrimSpace(one.Email),
				RefreshToken: strings.TrimSpace(one.RefreshToken),
				AccountRole:  r,
				TierTag:      strings.TrimSpace(t),
				Note:         strings.TrimSpace(one.Note),
				ProxyIP:      strings.TrimSpace(one.ProxyIP),
			})
		}
	} else if strings.HasPrefix(raw, "[") {
		formatName = "json_array"
		var arr []struct {
			Email        string `json:"email"`
			RefreshToken string `json:"refresh_token"`
			AccountRole  string `json:"account_role"`
			Role         string `json:"role"`
			Locked       bool   `json:"locked"`
			TierTag      string `json:"tier_tag"`
			Tier         string `json:"tier"`
			Note         string `json:"note"`
			ProxyIP      string `json:"proxy_ip"`
		}
		if err := json.Unmarshal([]byte(raw), &arr); err != nil {
			return MergeImportReport{}, fmt.Errorf("JSON 数组格式解析失败: %v", err)
		}
		for _, item := range arr {
			rt := strings.TrimSpace(item.RefreshToken)
			if !strings.HasPrefix(rt, "1//") {
				skippedInvalid++
				continue
			}
			r := item.AccountRole
			if r == "" {
				r = item.Role
			}
			t := item.TierTag
			if t == "" {
				t = item.Tier
			}
			bundle.Accounts = append(bundle.Accounts, LocalOAuthAccount{
				Email:        strings.TrimSpace(item.Email),
				RefreshToken: rt,
				AccountRole:  r,
				Locked:       item.Locked,
				TierTag:      strings.TrimSpace(t),
				Note:         strings.TrimSpace(item.Note),
				ProxyIP:      strings.TrimSpace(item.ProxyIP),
			})
		}
	} else {
		// Line-by-line text: email----1//...----parent|child----tier----note  OR  1//...
		for _, ln := range strings.Split(raw, "\n") {
			line := strings.TrimSpace(ln)
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			var parts []string
			if strings.Contains(line, "----") {
				parts = strings.Split(line, "----")
			} else if strings.Contains(line, "|") {
				parts = strings.Split(line, "|")
			} else if strings.Contains(line, "\t") {
				parts = strings.Split(line, "\t")
			} else {
				parts = strings.Fields(line)
			}
			var em, rt, role, tier, note string
			for _, p := range parts {
				tok := strings.TrimSpace(p)
				if tok == "" {
					continue
				}
				if strings.HasPrefix(tok, "1//") && rt == "" {
					rt = tok
				} else if strings.Contains(tok, "@") && em == "" {
					em = tok
				} else if rNorm, ok := normalizeAccountRole(tok); ok && rNorm != "" && role == "" {
					role = rNorm
				} else if tier == "" && (strings.EqualFold(tok, "pro") || strings.EqualFold(tok, "ultra5x") || strings.EqualFold(tok, "ultra20x") || strings.HasPrefix(strings.ToLower(tok), "g1-")) {
					tier = tok
				} else if note == "" {
					note = tok
				}
			}
			if rt == "" {
				skippedInvalid++
				continue
			}
			bundle.Accounts = append(bundle.Accounts, LocalOAuthAccount{
				Email:        em,
				RefreshToken: rt,
				AccountRole:  role,
				TierTag:      tier,
				Note:         note,
			})
		}
	}

	if len(bundle.Accounts) == 0 && len(bundle.FamilyParents) == 0 && len(bundle.PlatformPool) == 0 && len(bundle.CustomProxies) == 0 {
		return MergeImportReport{}, fmt.Errorf("未识别到可合并的有效账号、家庭组或代理数据")
	}

	// Automatic safety backup BEFORE mutating local vault!
	backupPath, _ := v.CreateAutoBackup("pre_merge")

	report := MergeImportReport{
		OK:             true,
		Format:         formatName,
		SkippedInvalid: skippedInvalid,
		BackupPath:     backupPath,
	}

	now := time.Now().UTC().Format(time.RFC3339)

	v.mu.Lock()
	defer v.mu.Unlock()

	// 1) Incremental Merge LocalOAuthAccounts (in-place update by email or RT; NEVER unlock existing parent!)
	for _, in := range bundle.Accounts {
		rt := strings.TrimSpace(in.RefreshToken)
		em := strings.ToLower(strings.TrimSpace(in.Email))
		if rt == "" && em == "" {
			report.SkippedInvalid++
			continue
		}
		inRole, okRole := normalizeAccountRole(in.AccountRole)
		if !okRole {
			inRole = ""
		}
		matchIdx := -1
		for i := range v.data.Accounts {
			if em != "" && strings.EqualFold(v.data.Accounts[i].Email, em) {
				matchIdx = i
				break
			}
			if rt != "" && v.data.Accounts[i].RefreshToken == rt {
				matchIdx = i
				break
			}
		}
		if matchIdx >= 0 {
			rec := &v.data.Accounts[matchIdx]
			if rt != "" && strings.HasPrefix(rt, "1//") {
				rec.RefreshToken = rt
				rec.RTPreview = maskSecretStr(rt, 6, 4)
				rec.Deleted = false
				rec.DeletedAt = ""
				rec.Status = "valid"
				rec.LastRefreshAt = now
			}
			if em != "" && (rec.Email == "" || strings.HasPrefix(rec.Email, "manual-")) {
				rec.Email = em
			}
			if in.GoogleSub != "" {
				rec.GoogleSub = in.GoogleSub
			}
			if in.DisplayName != "" {
				rec.DisplayName = in.DisplayName
			}
			if in.Note != "" {
				rec.Note = in.Note
			}
			if in.TierTag != "" {
				rec.TierTag = in.TierTag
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
			if in.LastHealth != nil && rec.LastHealth == nil {
				cp := *in.LastHealth
				rec.LastHealth = &cp
			}
			// Parent lock safety: NEVER demote/unlock an existing locked parent via merge import!
			if inRole != "" {
				if !(rec.AccountRole == "parent" || rec.Locked) || inRole == "parent" {
					rec.AccountRole = inRole
				}
			}
			if rec.AccountRole == "parent" || in.Locked {
				rec.Locked = true
			}
			report.AccountsUpdated++
		} else {
			if em == "" {
				em = "merged-" + randomHexID("", 4) + "@gmail.com"
			}
			rec := LocalOAuthAccount{
				ID:            randomHexID("goa_", 6),
				GoogleSub:     in.GoogleSub,
				Email:         em,
				DisplayName:   in.DisplayName,
				Scopes:        in.Scopes,
				RefreshToken:  rt,
				RTPreview:     maskSecretStr(rt, 6, 4),
				Status:        "valid",
				AccountRole:   inRole,
				Locked:        in.Locked || inRole == "parent",
				Note:          in.Note,
				TierTag:       in.TierTag,
				ProxyIP:       in.ProxyIP,
				ProxyCountry:  in.ProxyCountry,
				ProxyRegion:   in.ProxyRegion,
				LastHealth:    in.LastHealth,
				LastRefreshAt: now,
				CreatedAt:     now,
			}
			if in.CreatedAt != "" {
				rec.CreatedAt = in.CreatedAt
			}
			v.data.Accounts = append(v.data.Accounts, rec)
			report.AccountsAdded++
		}
	}

	// 1b) Remap & preserve parent-child nesting across machines by email (even when account IDs differ on target PC!)
	bundleIDToEmail := make(map[string]string)
	for _, in := range bundle.Accounts {
		if in.ID != "" && strings.TrimSpace(in.Email) != "" {
			bundleIDToEmail[in.ID] = strings.ToLower(strings.TrimSpace(in.Email))
		}
	}
	targetParentIDByEmail := make(map[string]string)
	targetParentIDByID := make(map[string]bool)
	for _, a := range v.data.Accounts {
		if !a.Deleted && (a.AccountRole == "parent" || a.Locked) {
			targetParentIDByEmail[strings.ToLower(strings.TrimSpace(a.Email))] = a.ID
			targetParentIDByID[a.ID] = true
		}
	}
	for _, in := range bundle.Accounts {
		if strings.TrimSpace(in.ParentAccountID) == "" {
			continue
		}
		targetPID := ""
		if pEmail, ok := bundleIDToEmail[in.ParentAccountID]; ok {
			targetPID = targetParentIDByEmail[pEmail]
		}
		if targetPID == "" && targetParentIDByID[in.ParentAccountID] {
			targetPID = in.ParentAccountID
		}
		if targetPID == "" {
			continue
		}
		em := strings.ToLower(strings.TrimSpace(in.Email))
		for i := range v.data.Accounts {
			rec := &v.data.Accounts[i]
			if rec.Deleted || rec.AccountRole == "parent" || rec.Locked || rec.ID == targetPID {
				continue
			}
			if (em != "" && strings.EqualFold(rec.Email, em)) || (in.RefreshToken != "" && rec.RefreshToken == in.RefreshToken) {
				rec.ParentAccountID = targetPID
				rec.AccountRole = "child"
				break
			}
		}
	}

	// 2) Incremental Merge FamilyParents by email (preserves active children & merges standby queue!)
	for _, fp := range bundle.FamilyParents {
		em := strings.ToLower(strings.TrimSpace(fp.Email))
		if em == "" {
			continue
		}
		matchIdx := -1
		for i := range v.data.FamilyParents {
			if strings.EqualFold(v.data.FamilyParents[i].Email, em) {
				matchIdx = i
				break
			}
		}
		if matchIdx >= 0 {
			rec := &v.data.FamilyParents[matchIdx]
			if strings.HasPrefix(strings.TrimSpace(fp.ParentRT), "1//") {
				rec.ParentRT = strings.TrimSpace(fp.ParentRT)
				rec.ParentRTPreview = maskSecretStr(rec.ParentRT, 6, 4)
			}
			if fp.TierLabel != "" {
				rec.TierLabel = fp.TierLabel
			}
			if fp.Note != "" {
				rec.Note = fp.Note
			}
			if fp.MaxChildren > 0 {
				rec.MaxChildren = fp.MaxChildren
			}
			if fp.Min5hPctToAutoPush != nil {
				val := *fp.Min5hPctToAutoPush
				rec.Min5hPctToAutoPush = &val
			}
			if fp.PreRefreshLeadMinutes > 0 {
				rec.PreRefreshLeadMinutes = fp.PreRefreshLeadMinutes
			}
			seenRT := map[string]bool{}
			for _, st := range rec.StandbyChildQueue {
				seenRT[st.RefreshToken] = true
			}
			for _, st := range fp.StandbyChildQueue {
				if st.RefreshToken != "" && !seenRT[st.RefreshToken] {
					seenRT[st.RefreshToken] = true
					rec.StandbyChildQueue = append(rec.StandbyChildQueue, st)
				}
			}
			report.FamilyUpdated++
		} else {
			cp := fp
			if cp.ID == "" {
				cp.ID = randomHexID("fam_", 5)
			}
			cp.Email = em
			if cp.MaxChildren <= 0 {
				cp.MaxChildren = 5
			}
			if cp.ParentRTPreview == "" && cp.ParentRT != "" {
				cp.ParentRTPreview = maskSecretStr(cp.ParentRT, 6, 4)
			}
			if cp.CreatedAt == "" {
				cp.CreatedAt = now
			}
			v.data.FamilyParents = append(v.data.FamilyParents, cp)
			report.FamilyAdded++
		}
	}

	// 3) Incremental Merge PlatformPool by email / RT
	for _, pp := range bundle.PlatformPool {
		rt := strings.TrimSpace(pp.RefreshToken)
		em := strings.ToLower(strings.TrimSpace(pp.Email))
		if rt == "" && em == "" {
			continue
		}
		matchIdx := -1
		for i := range v.data.PlatformPool {
			if (em != "" && strings.EqualFold(v.data.PlatformPool[i].Email, em)) || (rt != "" && v.data.PlatformPool[i].RefreshToken == rt) {
				matchIdx = i
				break
			}
		}
		if matchIdx >= 0 {
			if rt != "" {
				v.data.PlatformPool[matchIdx].RefreshToken = rt
				v.data.PlatformPool[matchIdx].RTPreview = maskSecretStr(rt, 6, 4)
			}
			if pp.Note != "" {
				v.data.PlatformPool[matchIdx].Note = pp.Note
			}
			report.PlatformUpdated++
		} else {
			cp := pp
			if cp.ID == "" {
				cp.ID = randomHexID("pl_", 5)
			}
			if cp.RTPreview == "" && cp.RefreshToken != "" {
				cp.RTPreview = maskSecretStr(cp.RefreshToken, 6, 4)
			}
			v.data.PlatformPool = append(v.data.PlatformPool, cp)
			report.PlatformAdded++
		}
	}

	// 4) Union merge CustomProxies & UsedProxyIPs (deduplicated)
	seenProxy := map[string]bool{}
	for _, p := range v.data.ProxyConfig.CustomProxies {
		seenProxy[strings.TrimSpace(p)] = true
	}
	for _, p := range bundle.CustomProxies {
		p = strings.TrimSpace(p)
		if p != "" && !seenProxy[p] {
			seenProxy[p] = true
			v.data.ProxyConfig.CustomProxies = append(v.data.ProxyConfig.CustomProxies, p)
			report.ProxiesAdded++
		}
	}
	seenUsedIP := map[string]bool{}
	for _, u := range v.data.UsedProxyIPs {
		seenUsedIP[strings.TrimSpace(u.ExitIP)] = true
	}
	for _, u := range bundle.UsedProxyIPs {
		ip := strings.TrimSpace(u.ExitIP)
		if ip != "" && !seenUsedIP[ip] {
			seenUsedIP[ip] = true
			v.data.UsedProxyIPs = append(v.data.UsedProxyIPs, u)
		}
	}

	if err := v.saveLocked(); err != nil {
		return MergeImportReport{}, err
	}

	report.Message = fmt.Sprintf("✓ 增量合并完成：账号新增 %d / 原地更新 %d · 家庭组新增 %d / 更新 %d · 号池新增 %d / 更新 %d（原有数据与母账号锁定全部保留）",
		report.AccountsAdded, report.AccountsUpdated,
		report.FamilyAdded, report.FamilyUpdated,
		report.PlatformAdded, report.PlatformUpdated)
	return report, nil
}

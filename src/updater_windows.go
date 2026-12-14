//go:build windows

package main

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const (
	ossManifestPrimaryURL  = "https://raw.githubusercontent.com/jiuxukeji/google-rt-manager/main/releases/manifest.json"
	ossManifestFallbackURL = "https://jiuxukeji.github.io/google-rt-manager/releases/manifest.json"
	maxUpdateBinaryBytes   = 64 << 20
	minUpdateBinaryBytes   = 1 << 20
)

type UpdateManifest struct {
	Version     string `json:"version"`
	SHA256      string `json:"sha256"`
	Size        int64  `json:"size"`
	Notes       string `json:"notes"`
	DownloadURL string `json:"download_url,omitempty"`
	PublishedAt string `json:"published_at,omitempty"`
}

type UpdateCheckResult struct {
	OK             bool   `json:"ok"`
	CurrentVersion string `json:"current_version"`
	LatestVersion  string `json:"latest_version,omitempty"`
	HasUpdate      bool   `json:"has_update"`
	Channel        string `json:"channel"`
	ChannelLabel   string `json:"channel_label"`
	Notes          string `json:"notes,omitempty"`
	PublishedAt    string `json:"published_at,omitempty"`
	Size           int64  `json:"size,omitempty"`
	SHA256Short    string `json:"sha256_short,omitempty"`
	Error          string `json:"error,omitempty"`
}

type UpdateApplyResult struct {
	OK            bool   `json:"ok"`
	FromVersion   string `json:"from_version"`
	TargetVersion string `json:"target_version,omitempty"`
	BackupPath    string `json:"backup_path,omitempty"`
	Message       string `json:"message,omitempty"`
	Error         string `json:"error,omitempty"`
}

func compareSemver(a, b string) int {
	parse := func(v string) [3]int {
		v = strings.TrimSpace(strings.TrimPrefix(strings.TrimPrefix(v, "v"), "V"))
		if idx := strings.IndexAny(v, "-+"); idx >= 0 {
			v = v[:idx]
		}
		parts := strings.Split(v, ".")
		var out [3]int
		for i := 0; i < 3 && i < len(parts); i++ {
			n, _ := strconv.Atoi(strings.TrimSpace(parts[i]))
			out[i] = n
		}
		return out
	}
	pa, pb := parse(a), parse(b)
	for i := 0; i < 3; i++ {
		if pa[i] > pb[i] {
			return 1
		}
		if pa[i] < pb[i] {
			return -1
		}
	}
	return 0
}

func isValidSHA256Hex(s string) bool {
	s = strings.ToLower(strings.TrimSpace(s))
	if len(s) != 64 {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil
}

func isAllowedOSSUpdateDownloadURL(raw string) bool {
	s := strings.TrimSpace(raw)
	if s == "" || len(s) > 1024 || hasControlOrSpace(s) {
		return false
	}
	u, err := url.Parse(s)
	if err != nil || !strings.EqualFold(u.Scheme, "https") {
		return false
	}
	host := strings.ToLower(u.Hostname())
	p := strings.ToLower(u.Path)
	switch host {
	case "github.com":
		return strings.HasPrefix(p, "/jiuxukeji/google-rt-manager/")
	case "raw.githubusercontent.com":
		return strings.HasPrefix(p, "/jiuxukeji/google-rt-manager/")
	case "jiuxukeji.github.io":
		return strings.HasPrefix(p, "/google-rt-manager/")
	default:
		return false
	}
}

func fetchUpdateManifest(proxyURL string) (*UpdateManifest, string, string, error) {
	chLabel := "🌐 GitHub 开源官方通道 (jiuxukeji/google-rt-manager)"
	client := newLocalOutboundHTTPClient(proxyURL, 20*time.Second)
	var lastErr error
	for _, u := range []string{ossManifestPrimaryURL, ossManifestFallbackURL} {
		req, err := http.NewRequest(http.MethodGet, u, nil)
		if err != nil {
			lastErr = err
			continue
		}
		req.Header.Set("Cache-Control", "no-cache")
		req.Header.Set("User-Agent", "google-rt-manager/"+HelperVersion)
		resp, err := client.Do(req)
		if err != nil {
			lastErr = err
			continue
		}
		if resp.StatusCode != http.StatusOK {
			resp.Body.Close()
			lastErr = fmt.Errorf("HTTP %d (%s)", resp.StatusCode, u)
			continue
		}
		var m UpdateManifest
		decErr := json.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(&m)
		resp.Body.Close()
		if decErr != nil {
			lastErr = decErr
			continue
		}
		m.Version = strings.TrimSpace(strings.TrimPrefix(strings.TrimPrefix(m.Version, "v"), "V"))
		m.SHA256 = strings.ToLower(strings.TrimSpace(m.SHA256))
		if m.Version == "" || !isValidSHA256Hex(m.SHA256) {
			lastErr = fmt.Errorf("开源更新清单缺少有效版本号或 SHA-256")
			continue
		}
		if m.DownloadURL == "" {
			m.DownloadURL = "https://raw.githubusercontent.com/jiuxukeji/google-rt-manager/main/releases/google%E8%BD%AC%E5%8F%91%E7%AE%A1%E7%90%86.exe"
		}
		if !isAllowedOSSUpdateDownloadURL(m.DownloadURL) {
			lastErr = fmt.Errorf("开源更新下载地址未通过域名白名单校验")
			continue
		}
		return &m, "github_oss", chLabel, nil
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("无法获取开源更新清单")
	}
	return nil, "github_oss", chLabel, fmt.Errorf("连接 GitHub 更新源失败（如在国内普通网络请先开本地代理）: %v", lastErr)
}

func checkForUpdatesLocal(proxyURL string) UpdateCheckResult {
	m, ch, chLabel, err := fetchUpdateManifest(proxyURL)
	if err != nil {
		return UpdateCheckResult{
			OK:             false,
			CurrentVersion: HelperVersion,
			Channel:        ch,
			ChannelLabel:   chLabel,
			Error:          err.Error(),
		}
	}
	hasUpd := compareSemver(m.Version, HelperVersion) > 0
	shortHash := m.SHA256
	if len(shortHash) > 16 {
		shortHash = shortHash[:16]
	}
	return UpdateCheckResult{
		OK:             true,
		CurrentVersion: HelperVersion,
		LatestVersion:  m.Version,
		HasUpdate:      hasUpd,
		Channel:        ch,
		ChannelLabel:   chLabel,
		Notes:          m.Notes,
		PublishedAt:    m.PublishedAt,
		Size:           m.Size,
		SHA256Short:    shortHash,
	}
}

func downloadVerifiedUpdateBinary(manifest *UpdateManifest, proxyURL, dstPath string) error {
	if !isAllowedOSSUpdateDownloadURL(manifest.DownloadURL) {
		return fmt.Errorf("拒绝非官方开源下载地址")
	}
	client := newLocalOutboundHTTPClient(proxyURL, 5*time.Minute)
	req, err := http.NewRequest(http.MethodGet, manifest.DownloadURL, nil)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", "google-rt-manager/"+HelperVersion)
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("下载新版程序失败: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("下载更新包失败（HTTP %d）", resp.StatusCode)
	}

	f, err := os.OpenFile(dstPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o700)
	if err != nil {
		return fmt.Errorf("创建临时更新文件失败: %v", err)
	}
	cleanup := func() {
		_ = f.Close()
		_ = os.Remove(dstPath)
	}

	hasher := sha256.New()
	limited := io.LimitReader(resp.Body, maxUpdateBinaryBytes+1)
	written, err := io.Copy(io.MultiWriter(f, hasher), limited)
	if err != nil {
		cleanup()
		return fmt.Errorf("写入更新包中断: %v", err)
	}
	if written < minUpdateBinaryBytes || written > maxUpdateBinaryBytes {
		cleanup()
		return fmt.Errorf("更新包大小异常（%d 字节），已中止安装", written)
	}
	if manifest.Size > 0 && written != manifest.Size {
		cleanup()
		return fmt.Errorf("更新包大小不匹配（期望 %d，实际 %d），已中止", manifest.Size, written)
	}
	if err := f.Sync(); err != nil {
		cleanup()
		return err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(dstPath)
		return err
	}

	gotHash := strings.ToLower(hex.EncodeToString(hasher.Sum(nil)))
	if subtle.ConstantTimeCompare([]byte(gotHash), []byte(strings.ToLower(manifest.SHA256))) != 1 {
		_ = os.Remove(dstPath)
		return fmt.Errorf("SHA-256 完整性校验失败（已拒绝替换并删除临时文件）")
	}

	hdrFile, err := os.Open(dstPath)
	if err != nil {
		_ = os.Remove(dstPath)
		return err
	}
	var mz [2]byte
	_, rErr := io.ReadFull(hdrFile, mz[:])
	_ = hdrFile.Close()
	if rErr != nil || mz[0] != 'M' || mz[1] != 'Z' {
		_ = os.Remove(dstPath)
		return fmt.Errorf("下载文件不是有效的 Windows 可执行程序（缺少 MZ 头），已中止")
	}
	return nil
}

func applySelfUpdateWindows(vault *LocalVault, proxyURL string, listenPort int, headless bool, maxWindows int, vaultPathFlag string, onBeforeRelaunch func()) (*UpdateApplyResult, error) {
	manifest, _, _, err := fetchUpdateManifest(proxyURL)
	if err != nil {
		return nil, err
	}
	if compareSemver(manifest.Version, HelperVersion) <= 0 {
		return &UpdateApplyResult{
			OK:            true,
			FromVersion:   HelperVersion,
			TargetVersion: manifest.Version,
			Message:       fmt.Sprintf("当前已是最新版本 v%s，无需更新", HelperVersion),
		}, nil
	}

	exePath, err := os.Executable()
	if err != nil || strings.TrimSpace(exePath) == "" {
		return nil, fmt.Errorf("无法定位当前程序路径: %v", err)
	}
	if resolved, rErr := filepath.EvalSymlinks(exePath); rErr == nil && resolved != "" {
		exePath = resolved
	}
	if !strings.HasSuffix(strings.ToLower(exePath), ".exe") {
		return nil, fmt.Errorf("当前并非 .exe 运行形态，不支持原地替换")
	}

	backupPath := ""
	if vault != nil {
		if bp, bErr := vault.CreateAutoBackup("pre_update_v" + HelperVersion); bErr == nil {
			backupPath = bp
		}
	}

	tmpPath := exePath + ".download.tmp"
	_ = os.Remove(tmpPath)
	if err := downloadVerifiedUpdateBinary(manifest, proxyURL, tmpPath); err != nil {
		return nil, err
	}

	bakPath := exePath + ".bak"
	if err := os.Remove(bakPath); err != nil && !os.IsNotExist(err) {
		bakPath = fmt.Sprintf("%s.%d.bak", exePath, time.Now().Unix())
	}
	if err := os.Rename(exePath, bakPath); err != nil {
		_ = os.Remove(tmpPath)
		return nil, fmt.Errorf("重命名旧版程序失败（可能所在目录无写入权限，请移动到桌面或非系统目录）: %v", err)
	}
	if err := os.Rename(tmpPath, exePath); err != nil {
		_ = os.Rename(bakPath, exePath)
		_ = os.Remove(tmpPath)
		return nil, fmt.Errorf("写入新版程序失败（已自动回滚旧版）: %v", err)
	}

	args := []string{
		"--port", strconv.Itoa(listenPort),
		"--max-windows", strconv.Itoa(maxWindows),
		"--cleanup-bak", bakPath,
	}
	if headless {
		args = append(args, "--headless")
	}
	if strings.TrimSpace(proxyURL) != "" {
		args = append(args, "--proxy", strings.TrimSpace(proxyURL))
	}
	if strings.TrimSpace(vaultPathFlag) != "" {
		args = append(args, "--vault", strings.TrimSpace(vaultPathFlag))
	}

	go func() {
		time.Sleep(550 * time.Millisecond)
		cmd := exec.Command(exePath, args...)
		cmd.SysProcAttr = &syscall.SysProcAttr{
			CreationFlags: 0x00000008 | 0x08000000,
		}
		if err := cmd.Start(); err != nil {
			log.Printf("⚠ 启动新版进程失败: %v", err)
			return
		}
		if onBeforeRelaunch != nil {
			onBeforeRelaunch()
		}
		time.Sleep(250 * time.Millisecond)
		os.Exit(0)
	}()

	return &UpdateApplyResult{
		OK:            true,
		FromVersion:   HelperVersion,
		TargetVersion: manifest.Version,
		BackupPath:    backupPath,
		Message:       fmt.Sprintf("✓ 已下载校验 v%s 并完成原地替换，正在无缝重启（100%% 保留全部本地账号、锁定母号与配置）…", manifest.Version),
	}, nil
}

func cleanupOldUpdateBackup(bakPath string) {
	bakPath = strings.TrimSpace(bakPath)
	if bakPath == "" {
		return
	}
	exePath, err := os.Executable()
	if err != nil {
		return
	}
	if resolved, rErr := filepath.EvalSymlinks(exePath); rErr == nil && resolved != "" {
		exePath = resolved
	}
	cleanBak := filepath.Clean(bakPath)
	if !strings.EqualFold(filepath.Dir(cleanBak), filepath.Dir(exePath)) {
		return
	}
	if !strings.HasSuffix(strings.ToLower(cleanBak), ".bak") {
		return
	}
	go func() {
		for i := 0; i < 10; i++ {
			time.Sleep(800 * time.Millisecond)
			if err := os.Remove(cleanBak); err == nil || os.IsNotExist(err) {
				return
			}
		}
	}()
}

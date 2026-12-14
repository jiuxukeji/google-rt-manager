//go:build windows

// google转发管理 v1.3.0 — Open Source Unrestricted Local Edition (MIT).
// Zero login, zero quota limits, zero card keys, zero cloud dependencies.
// Unlimited automatic concurrent isolated Chrome windows + direct custom HTTP/SOCKS5/Webshare proxy IP login.
// Anyone can extract unlimited Google Antigravity refresh tokens, run a local
// OpenAI-compatible auto-failover RT pool, and manage 1-parent + 5-disposable-child family quotas.
package main

import (
	"bufio"
	"context"
	"embed"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"
)

//go:embed webui/*
var webuiFS embed.FS

var HelperVersion = "1.4.0"

// Strict loopback-only origin allowlist (populated dynamically with the active loopback listen port).
var allowedOrigins = map[string]bool{}

func isAllowedHostHeader(hostHeader string, listenPort int) bool {
	h := strings.ToLower(strings.TrimSpace(hostHeader))
	return h == fmt.Sprintf("127.0.0.1:%d", listenPort) || h == fmt.Sprintf("localhost:%d", listenPort)
}

func registerAllowedOrigins(extra string) {
	for _, raw := range strings.Split(extra, ",") {
		o := strings.TrimRight(strings.TrimSpace(raw), "/")
		if o == "" || o == "*" {
			continue
		}
		u, err := url.Parse(o)
		if err != nil || u.Host == "" {
			continue
		}
		host := strings.ToLower(u.Hostname())
		if u.Scheme == "https" || (u.Scheme == "http" && (host == "127.0.0.1" || host == "localhost")) {
			allowedOrigins[u.Scheme+"://"+u.Host] = true
		}
	}
}

func isOriginAllowed(origin string) bool {
	if origin == "" {
		return true
	}
	o := strings.TrimRight(strings.TrimSpace(origin), "/")
	return allowedOrigins[o]
}

var (
	procSetConsoleOutputCP = modKernel32.NewProc("SetConsoleOutputCP")
	procSetConsoleCP       = modKernel32.NewProc("SetConsoleCP")
	procSetConsoleTitleW   = modKernel32.NewProc("SetConsoleTitleW")
	procGetConsoleMode     = modKernel32.NewProc("GetConsoleMode")
)

func initWindowsConsole(title string) {
	// Switch Windows console to UTF-8 (CP 65001) so Chinese logs never garble when double-clicked.
	_, _, _ = procSetConsoleOutputCP.Call(65001)
	_, _, _ = procSetConsoleCP.Call(65001)
	if titlePtr, err := syscall.UTF16PtrFromString(title); err == nil {
		_, _, _ = procSetConsoleTitleW.Call(uintptr(unsafe.Pointer(titlePtr)))
	}
}

func isInteractiveConsole() bool {
	h, err := syscall.GetStdHandle(syscall.STD_INPUT_HANDLE)
	if err != nil || h == 0 || h == syscall.InvalidHandle {
		return false
	}
	var mode uint32
	r, _, _ := procGetConsoleMode.Call(uintptr(h), uintptr(unsafe.Pointer(&mode)))
	return r != 0
}

func pauseIfInteractive() {
	if !isInteractiveConsole() {
		return
	}
	fmt.Print("\n按回车键关闭窗口...")
	_, _ = bufio.NewReader(os.Stdin).ReadBytes('\n')
}

func sanitizeConsoleText(v any, maxLen int) string {
	raw := fmt.Sprintf("%v", v)
	var b strings.Builder
	for _, r := range raw {
		if r >= 0x20 && r != 0x7f {
			b.WriteRune(r)
		}
		if b.Len() >= maxLen {
			break
		}
	}
	return b.String()
}

func probeExistingHelper(addr string) (bool, map[string]any) {
	client := &http.Client{
		Timeout: 1500 * time.Millisecond,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	resp, err := client.Get("http://" + addr + "/health")
	if err != nil {
		return false, nil
	}
	defer resp.Body.Close()
	var body map[string]any
	if err := json.NewDecoder(io.LimitReader(resp.Body, 16<<10)).Decode(&body); err != nil {
		return false, nil
	}
	if ok, _ := body["ok"].(bool); ok && body["engine"] == "go-helper" {
		return true, body
	}
	return false, nil
}

func setCORSHeaders(w http.ResponseWriter, r *http.Request) bool {
	origin := strings.TrimSpace(r.Header.Get("Origin"))
	if origin != "" {
		if !isOriginAllowed(origin) {
			return false
		}
		w.Header().Set("Access-Control-Allow-Origin", origin)
		w.Header().Set("Vary", "Origin")
		w.Header().Set("Access-Control-Allow-Private-Network", "true")
		w.Header().Set("Access-Control-Allow-Headers", "Content-Type")
		w.Header().Set("Access-Control-Allow-Methods", "GET,POST,PUT,DELETE,OPTIONS")
	} else {
		// Reject cross-site browser requests that stripped Origin
		sfs := strings.ToLower(strings.TrimSpace(r.Header.Get("Sec-Fetch-Site")))
		if sfs == "cross-site" {
			return false
		}
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	return true
}

func writeJSON(w http.ResponseWriter, r *http.Request, status int, payload any) {
	raw, _ := json.Marshal(payload)
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Content-Length", strconv.Itoa(len(raw)))
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	_, _ = w.Write(raw)
}

func readJSONLimit(w http.ResponseWriter, r *http.Request, dst any, maxBytes int64) bool {
	defer r.Body.Close()
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxBytes))
	if err := dec.Decode(dst); err != nil && !errors.Is(err, io.EOF) {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			writeJSON(w, r, http.StatusRequestEntityTooLarge, map[string]any{"ok": false, "error": fmt.Sprintf("请求体超过 %dKB 限制", maxBytes>>10)})
		} else {
			writeJSON(w, r, http.StatusBadRequest, map[string]any{"ok": false, "error": "JSON 格式无效"})
		}
		return false
	}
	return true
}

func readJSON(w http.ResponseWriter, r *http.Request, dst any) bool {
	return readJSONLimit(w, r, dst, 64<<10)
}

func serveEmbeddedAsset(w http.ResponseWriter, fsPath, contentType string, isHTML bool) {
	data, err := webuiFS.ReadFile(fsPath)
	if err != nil {
		http.Error(w, "asset not found", http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("Content-Length", strconv.Itoa(len(data)))
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Frame-Options", "DENY")
	if isHTML {
		w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; object-src 'none'")
	}
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(data)
}

func fetchGoogleEmailFromAT(accessToken, proxyURL string) (email, name, sub string) {
	client := newLocalOutboundHTTPClient(proxyURL, 12*time.Second)
	req, err := http.NewRequest(http.MethodGet, agOAuthUserinfoURL, nil)
	if err != nil {
		return "", "", ""
	}
	req.Header.Set("Authorization", "Bearer "+accessToken)
	req.Header.Set("User-Agent", agUserAgent)
	resp, err := client.Do(req)
	if err != nil {
		return "", "", ""
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", "", ""
	}
	var info struct {
		Email string `json:"email"`
		Name  string `json:"name"`
		ID    string `json:"id"`
		Sub   string `json:"sub"`
	}
	if json.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(&info) == nil {
		sub = info.ID
		if sub == "" {
			sub = info.Sub
		}
		return info.Email, info.Name, sub
	}
	return "", "", ""
}

func main() {
	port := flag.Int("port", 5399, "Local loopback listen port (127.0.0.1 only)")
	maxWindows := flag.Int("max-windows", DefaultMaxConcurrentSessions, "Max concurrent isolated Chrome auth windows (0 = unlimited, or 1..500)")
	proxy := flag.String("proxy", "", "Optional proxy for outbound traffic & Chrome (e.g. http://127.0.0.1:7890)")
	timeoutMs := flag.Int("timeout-ms", 0, "Override session reclamation timeout in ms (default 300s, up to 1800s)")
	allowOrigin := flag.String("allow-origin", "", "Comma-separated extra allowed web origins")
	devMode := flag.Bool("dev", false, "Allow local dev console origins (http://127.0.0.1:3000 and http://localhost:3000)")
	headless := flag.Bool("headless", false, "Run background engine only without launching standalone desktop UI window")
	uiURLFlag := flag.String("ui-url", "", "Override desktop UI URL (only effective with --dev)")
	vaultPathFlag := flag.String("vault", "", "Optional custom DPAPI vault file path")
	clientIDFlag := flag.String("client-id", "", "Optional Google OAuth Client ID (or set AG_OAUTH_CLIENT_ID)")
	clientSecFlag := flag.String("client-secret", "", "Optional Google OAuth Client Secret (or set AG_OAUTH_CLIENT_SECRET)")
	cleanupBakFlag := flag.String("cleanup-bak", "", "Internal flag: remove previous .exe.bak after self-update")
	flag.Parse()
	if *cleanupBakFlag != "" {
		cleanupOldUpdateBackup(*cleanupBakFlag)
	}
	if strings.TrimSpace(*clientIDFlag) != "" && strings.TrimSpace(*clientSecFlag) != "" {
		setActiveOAuthClient(*clientIDFlag, *clientSecFlag)
		agOAuthClientFromEnv = true
	}

	if envPort := os.Getenv("AGY_OAUTH_BRIDGE_PORT"); envPort != "" {
		if p, err := strconv.Atoi(envPort); err == nil && p > 0 {
			*port = p
		}
	}
	if *proxy == "" {
		for _, k := range []string{"HTTPS_PROXY", "https_proxy", "ALL_PROXY"} {
			if v := os.Getenv(k); v != "" {
				*proxy = v
				break
			}
		}
	}

	// Strictly trust ONLY this local loopback port by default (zero external cloud origins!)
	registerAllowedOrigins(fmt.Sprintf("http://127.0.0.1:%d,http://localhost:%d", *port, *port))
	if *devMode {
		registerAllowedOrigins("http://127.0.0.1:3000,http://localhost:3000")
	}
	registerAllowedOrigins(os.Getenv("KP_ALLOWED_ORIGINS"))
	registerAllowedOrigins(*allowOrigin)

	localConsoleURL := defaultLocalConsoleURL(*port)
	if *headless {
		initWindowsConsole(fmt.Sprintf("google转发管理 v%s — 开源免费无限版 (%s)", HelperVersion, localConsoleURL))
	}

	const defaultTimeout = 5 * time.Minute
	const maxTimeout = 30 * time.Minute
	timeout := defaultTimeout
	if *timeoutMs > 0 {
		timeout = time.Duration(*timeoutMs) * time.Millisecond
	} else if envMs := os.Getenv("AG_LOGIN_TIMEOUT_MS"); envMs != "" {
		if v, err := strconv.Atoi(envMs); err == nil && v >= 500 {
			timeout = time.Duration(v) * time.Millisecond
		}
	}
	if timeout < 500*time.Millisecond {
		timeout = 500 * time.Millisecond
	}
	if timeout > maxTimeout {
		timeout = maxTimeout
	}

	addr := fmt.Sprintf("127.0.0.1:%d", *port)
	ln, err := listenLoopbackExclusive(*port)
	if err != nil && *cleanupBakFlag != "" {
		for attempt := 0; attempt < 24 && err != nil; attempt++ {
			time.Sleep(250 * time.Millisecond)
			ln, err = listenLoopbackExclusive(*port)
		}
	}
	if err != nil {
		if running, info := probeExistingHelper(addr); running {
			if !*headless {
				if focusExistingInstance(addr) {
					return
				}
				showMessageBox(
					"google转发管理",
					fmt.Sprintf("google转发管理 已在运行中（%s）\n设备号：%s (%s)\n\n请直接在浏览器打开本地控制台：%s",
						localConsoleURL,
						sanitizeConsoleText(info["device_id"], 64),
						sanitizeConsoleText(info["device_name"], 64),
						localConsoleURL),
					mbOK|mbIconInfo,
				)
				return
			}
			fmt.Println("============================================================")
			fmt.Printf("  ✓ google转发管理 已在运行中（%s），无需重复启动！\n", localConsoleURL)
			fmt.Printf("  硬件设备号 : %s (%s)\n", sanitizeConsoleText(info["device_id"], 64), sanitizeConsoleText(info["device_name"], 64))
			fmt.Printf("  当前窗口数 : %s / %s\n", sanitizeConsoleText(info["active_count"], 8), sanitizeConsoleText(info["max_concurrent"], 8))
			fmt.Printf("  请直接打开本地控制台：%s\n", localConsoleURL)
			fmt.Println("============================================================")
			pauseIfInteractive()
			return
		}
		if !*headless {
			showMessageBox(
				"google转发管理 — 启动失败",
				fmt.Sprintf("无法监听本机端口 http://%s：%v\n\n该端口已被其他程序占用，请关闭占用进程后重试。", addr, err),
				mbOK|mbIconError,
			)
		} else {
			fmt.Printf("✗ 无法监听 http://%s：%v\n", addr, err)
			fmt.Println("  可能原因：该端口已被其他软件占用，可关闭占用进程或使用 --port 参数排查。")
			pauseIfInteractive()
		}
		os.Exit(1)
	}

	dev, err := initDeviceIdentity()
	if err != nil {
		_ = ln.Close()
		if !*headless {
			showMessageBox("google转发管理 — 初始化失败", fmt.Sprintf("初始化硬件设备指纹失败：%v", err), mbOK|mbIconError)
			os.Exit(1)
		}
		fmt.Printf("✗ 初始化硬件设备指纹失败: %v\n", err)
		pauseIfInteractive()
		log.Fatalf("初始化硬件设备指纹失败: %v", err)
	}

	vault, err := openLocalVault(*vaultPathFlag)
	if err != nil {
		_ = ln.Close()
		if !*headless {
			showMessageBox("google转发管理 — 初始化失败", fmt.Sprintf("初始化本地 DPAPI 加密库失败：%v", err), mbOK|mbIconError)
			os.Exit(1)
		}
		fmt.Printf("✗ 初始化本地 DPAPI 加密库失败: %v\n", err)
		pauseIfInteractive()
		log.Fatalf("初始化本地 DPAPI 加密库失败: %v", err)
	}

	mgr := newSessionManager(timeout, *proxy, *devMode, vault, *maxWindows)
	pm := newPlatformManager(vault, *proxy)
	bykey := newBykeyClient(vault, *proxy)
	supplier := newSupplierClient(vault, *proxy)
	mgr.SetSupplierClient(supplier)
	fm := newFamilyManager(vault, pm, bykey, *proxy)
	pm.Start()
	var desktopWinPtr atomic.Pointer[DesktopAppWindow]
	var triggerUpdateShutdown func()

	listenPort := *port
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		// ---------- External Platform Gateway & Supply APIs (Bearer API Key Auth) ----------
		if r.URL.Path == "/v1/models" || r.URL.Path == "/v1/chat/completions" || strings.HasPrefix(r.URL.Path, "/api/platform/") {
			if origin := strings.TrimSpace(r.Header.Get("Origin")); origin != "" {
				w.Header().Set("Access-Control-Allow-Origin", origin)
				w.Header().Set("Vary", "Origin")
				w.Header().Set("Access-Control-Allow-Headers", "Authorization, Content-Type, X-API-Key")
				w.Header().Set("Access-Control-Allow-Methods", "GET,POST,OPTIONS")
			}
			if r.Method == http.MethodOptions {
				w.Header().Set("Access-Control-Max-Age", "600")
				w.WriteHeader(http.StatusNoContent)
				return
			}
			if !pm.VerifyAPIKey(r) {
				writeJSON(w, r, http.StatusUnauthorized, map[string]any{
					"ok": false,
					"error": map[string]any{
						"message": "Invalid or missing Authorization: Bearer <GatewayAPIKey>",
						"type":    "authentication_error",
					},
				})
				return
			}
			switch r.URL.Path {
			case "/v1/models":
				pm.HandleOpenAIModels(w, r)
				return
			case "/v1/chat/completions":
				pm.HandleOpenAIChatCompletions(w, r)
				return
			case "/api/platform/status":
				pm.HandlePlatformStatus(w, r)
				return
			case "/api/platform/active":
				pm.HandlePlatformActive(w, r)
				return
			case "/api/platform/report-dead":
				pm.HandlePlatformReportDead(w, r)
				return
			case "/api/platform/pull-next":
				pm.HandlePlatformPullNext(w, r)
				return
			}
			writeJSON(w, r, http.StatusNotFound, map[string]any{"ok": false, "error": "not found"})
			return
		}

		if !isAllowedHostHeader(r.Host, listenPort) {
			writeJSON(w, r, http.StatusForbidden, map[string]any{"ok": false, "error": "禁止非法 Host 头访问本机引擎（防 DNS Rebinding 拦截）"})
			return
		}

		// Embedded Local HTML/CSS/JS Workstation (100% open-source standalone local)
		if r.Method == http.MethodGet {
			switch r.URL.Path {
			case "/", "/index.html":
				serveEmbeddedAsset(w, "webui/index.html", "text/html; charset=utf-8", true)
				return
			case "/styles.css":
				serveEmbeddedAsset(w, "webui/styles.css", "text/css; charset=utf-8", false)
				return
			case "/app.js":
				serveEmbeddedAsset(w, "webui/app.js", "application/javascript; charset=utf-8", false)
				return
			}
		}

		if !setCORSHeaders(w, r) {
			writeJSON(w, r, http.StatusForbidden, map[string]any{"ok": false, "error": "禁止未授权来源访问本机引擎（Origin 安全白名单拦截）"})
			return
		}
		if r.Method == http.MethodOptions {
			w.Header().Set("Access-Control-Max-Age", "600")
			w.WriteHeader(http.StatusNoContent)
			return
		}
		if r.Method == http.MethodPost || r.Method == http.MethodPut {
			ct := strings.ToLower(strings.TrimSpace(r.Header.Get("Content-Type")))
			if !strings.HasPrefix(ct, "application/json") {
				writeJSON(w, r, http.StatusUnsupportedMediaType, map[string]any{"ok": false, "error": "写操作请求必须携带 Content-Type: application/json"})
				return
			}
		}
		if strings.HasPrefix(r.URL.Path, "/api/local/") && strings.EqualFold(strings.TrimSpace(r.Header.Get("Sec-Fetch-Mode")), "navigate") {
			writeJSON(w, r, http.StatusForbidden, map[string]any{"ok": false, "error": "禁止浏览器直接导航读取本地 API"})
			return
		}

		// ---------- Local Standalone API (/api/local/*) ----------
		switch r.URL.Path {
		case "/api/local/settings/oauth-client":
			if r.Method == http.MethodGet {
				writeJSON(w, r, http.StatusOK, map[string]any{
					"ok":           true,
					"oauth_client": vault.GetOAuthClientView(),
				})
				return
			}
			if r.Method != http.MethodPost {
				writeJSON(w, r, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": "GET or POST required"})
				return
			}
			var body struct {
				ClientID     string `json:"client_id"`
				ClientSecret string `json:"client_secret"`
			}
			if !readJSON(w, r, &body) {
				return
			}
			view, err := vault.SaveOAuthClientConfig(body.ClientID, body.ClientSecret)
			if err != nil {
				writeJSON(w, r, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
				return
			}
			writeJSON(w, r, http.StatusOK, map[string]any{"ok": true, "oauth_client": view})
			return

		case "/api/local/settings/concurrency":
			if r.Method != http.MethodPost {
				writeJSON(w, r, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": "POST required"})
				return
			}
			var body struct {
				MaxConcurrent int `json:"max_concurrent"`
			}
			if !readJSON(w, r, &body) {
				return
			}
			n := mgr.SetMaxConcurrent(body.MaxConcurrent)
			writeJSON(w, r, http.StatusOK, map[string]any{
				"ok":                    true,
				"max_concurrent":        n,
				"unlimited_concurrency": n == 0,
			})
			return

		case "/api/local/dashboard":
			if r.Method != http.MethodGet {
				writeJSON(w, r, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": "GET required"})
				return
			}
			famOv := fm.GetOverview()
			writeJSON(w, r, http.StatusOK, map[string]any{
				"ok":             true,
				"hostname":       dev.DeviceName,
				"chain_proxy":    detectLocalChainProxy(*proxy),
				"accounts":       vault.ListAccounts(false),
				"deleted":        vault.ListDeletedAccounts(),
				"proxy":          vault.GetProxyConfigView(),
				"oauth_client":   vault.GetOAuthClientView(),
				"bykey":          vault.GetBykeyConfigView(),
				"supplier":       vault.GetSupplierConfigView(),
				"platform_stats": pm.buildPoolStats(),
				"family_summary": map[string]any{
					"total_parents":          famOv.TotalParents,
					"total_free_child_slots": famOv.TotalFreeChildSlots,
					"total_runnable_pct":     famOv.TotalRunnablePct,
					"pending_verify_parents": famOv.PendingVerifyParents,
					"unread_alerts":          famOv.UnreadAlerts,
				},
			})
			return

		case "/api/local/family/overview":
			if r.Method != http.MethodGet {
				writeJSON(w, r, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": "GET required"})
				return
			}
			ov := fm.GetOverview()
			writeJSON(w, r, http.StatusOK, map[string]any{
				"ok":                        ov.OK,
				"total_parents":             ov.TotalParents,
				"total_max_child_slots":     ov.TotalMaxChildSlots,
				"total_active_children":     ov.TotalActiveChildren,
				"total_free_child_slots":    ov.TotalFreeChildSlots,
				"total_runnable_pct":        ov.TotalRunnablePct,
				"total_equivalent_children": ov.TotalEquivalentChilds,
				"pending_verify_parents":    ov.PendingVerifyParents,
				"ready_to_add_parents":      ov.ReadyToAddParents,
				"unread_alerts":             ov.UnreadAlerts,
				"parents":                   ov.Parents,
				"alerts":                    ov.Alerts,
				"bykey":                     vault.GetBykeyConfigView(),
				"bykey_site_status":         bykey.LastSiteStatus(),
			})
			return

		case "/api/local/update/check":
			if r.Method != http.MethodGet && r.Method != http.MethodPost {
				writeJSON(w, r, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": "GET or POST required"})
				return
			}
			writeJSON(w, r, http.StatusOK, checkForUpdatesLocal(*proxy))
			return

		case "/api/local/update/apply":
			if r.Method != http.MethodPost {
				writeJSON(w, r, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": "POST required"})
				return
			}
			var discard map[string]any
			if !readJSON(w, r, &discard) {
				return
			}
			res, uErr := applySelfUpdateWindows(vault, *proxy, listenPort, *headless, mgr.MaxConcurrent(), *vaultPathFlag, triggerUpdateShutdown)
			if uErr != nil {
				writeJSON(w, r, http.StatusBadRequest, map[string]any{"ok": false, "error": uErr.Error()})
				return
			}
			writeJSON(w, r, http.StatusOK, res)
			return

		case "/api/local/vault/export-bundle":
			if r.Method != http.MethodPost {
				writeJSON(w, r, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": "POST required"})
				return
			}
			var body struct {
				Passphrase string `json:"passphrase"`
			}
			if !readJSON(w, r, &body) {
				return
			}
			data, counts, bErr := vault.ExportPortableBundle(body.Passphrase)
			if bErr != nil {
				writeJSON(w, r, http.StatusInternalServerError, map[string]any{"ok": false, "error": bErr.Error()})
				return
			}
			fname := fmt.Sprintf("google-rt-backup-v%s-%s.kpbackup.json", HelperVersion, time.Now().Format("20060102-150405"))
			writeJSON(w, r, http.StatusOK, map[string]any{
				"ok":        true,
				"filename":  fname,
				"encrypted": strings.TrimSpace(body.Passphrase) != "",
				"counts":    counts,
				"content":   string(data),
			})
			return

		case "/api/local/vault/merge-import":
			if r.Method != http.MethodPost {
				writeJSON(w, r, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": "POST required"})
				return
			}
			var body struct {
				Payload    string `json:"payload"`
				Passphrase string `json:"passphrase"`
			}
			if !readJSONLimit(w, r, &body, 16<<20) {
				return
			}
			rep, mErr := vault.MergeImportPayload(body.Payload, body.Passphrase)
			if mErr != nil {
				writeJSON(w, r, http.StatusBadRequest, map[string]any{"ok": false, "error": mErr.Error()})
				return
			}
			writeJSON(w, r, http.StatusOK, rep)
			return

		case "/api/local/supplier/config":
			if r.Method == http.MethodGet {
				writeJSON(w, r, http.StatusOK, map[string]any{"ok": true, "config": vault.GetSupplierConfigView()})
				return
			}
			if r.Method != http.MethodPost {
				writeJSON(w, r, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": "GET or POST required"})
				return
			}
			var body struct {
				BaseURL         string `json:"base_url"`
				APIKey          string `json:"api_key"`
				Enabled         *bool  `json:"enabled"`
				AutoListOnChild *bool  `json:"auto_list_on_child"`
				UpstreamMethod  string `json:"upstream_method"`
				OnConflict      string `json:"on_conflict"`
			}
			if !readJSON(w, r, &body) {
				return
			}
			cfgView, sErr := vault.SaveSupplierConfig(body.BaseURL, body.APIKey, body.Enabled, body.AutoListOnChild, body.UpstreamMethod, body.OnConflict, *devMode)
			if sErr != nil {
				writeJSON(w, r, http.StatusBadRequest, map[string]any{"ok": false, "error": sErr.Error()})
				return
			}
			writeJSON(w, r, http.StatusOK, map[string]any{"ok": true, "config": cfgView})
			return

		case "/api/local/supplier/overview":
			if r.Method != http.MethodPost && r.Method != http.MethodGet {
				writeJSON(w, r, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": "GET or POST required"})
				return
			}
			ov := supplier.CheckOverviewAndSync()
			st := http.StatusOK
			if !ov.OK {
				st = http.StatusBadGateway
			}
			writeJSON(w, r, st, ov)
			return

		case "/api/local/supplier/list-pending":
			if r.Method != http.MethodPost {
				writeJSON(w, r, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": "POST required"})
				return
			}
			var body struct {
				Force bool `json:"force"`
			}
			if !readJSON(w, r, &body) {
				return
			}
			var ids []string
			for _, a := range vault.ListAccounts(false) {
				if a.AccountRole != "child" || a.Locked {
					continue
				}
				if !body.Force && a.SupplierListing != nil && a.SupplierListing.Status == "listed" {
					continue
				}
				ids = append(ids, a.ID)
			}
			res := supplier.ImportAccounts(ids, body.Force)
			st := http.StatusOK
			if !res.OK && res.Listed == 0 && res.Error != "" {
				st = http.StatusBadGateway
			}
			writeJSON(w, r, st, res)
			return

		case "/api/local/bykey/site-status":
			if r.Method == http.MethodGet {
				writeJSON(w, r, http.StatusOK, map[string]any{
					"ok":          true,
					"site_status": bykey.LastSiteStatus(),
				})
				return
			}
			if r.Method != http.MethodPost {
				writeJSON(w, r, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": "GET or POST required"})
				return
			}
			var body struct {
				ForceAuth bool `json:"force_auth"`
			}
			if !readJSON(w, r, &body) {
				return
			}
			ss := bykey.DiagnoseSiteStatus(body.ForceAuth)
			writeJSON(w, r, http.StatusOK, map[string]any{
				"ok":          true,
				"site_status": ss,
			})
			return

		case "/api/local/bykey/config":
			if r.Method == http.MethodGet {
				writeJSON(w, r, http.StatusOK, map[string]any{
					"ok":     true,
					"config": vault.GetBykeyConfigView(),
				})
				return
			}
			if r.Method != http.MethodPost {
				writeJSON(w, r, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": "GET or POST required"})
				return
			}
			var patch BykeyConfigPatch
			if !readJSON(w, r, &patch) {
				return
			}
			view, err := vault.SaveBykeyConfig(patch)
			if err != nil {
				writeJSON(w, r, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
				return
			}
			bykey.InvalidateToken()
			writeJSON(w, r, http.StatusOK, map[string]any{"ok": true, "config": view})
			return

		case "/api/local/bykey/options":
			if r.Method != http.MethodPost {
				writeJSON(w, r, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": "POST required"})
				return
			}
			var discard map[string]any
			if !readJSON(w, r, &discard) {
				return
			}
			opts := bykey.FetchIntakeOptions()
			status := http.StatusOK
			if !opts.OK {
				status = http.StatusBadGateway
			}
			writeJSON(w, r, status, opts)
			return

		case "/api/local/bykey/submit-batch":
			if r.Method != http.MethodPost {
				writeJSON(w, r, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": "POST required"})
				return
			}
			var body struct {
				Text         string `json:"text"`
				DefaultProxy string `json:"default_proxy"`
				DryRun       bool   `json:"dry_run"`
			}
			if !readJSONLimit(w, r, &body, 4<<20) {
				return
			}
			parsed := parseRTBatchText(body.Text, "")
			if len(parsed) == 0 {
				writeJSON(w, r, http.StatusBadRequest, map[string]any{"ok": false, "error": "未识别到有效的 1// refresh_token，支持纯 RT、邮箱----RT 或 JSON 数组"})
				return
			}
			var inputs []BykeyBatchItemInput
			for _, it := range parsed {
				px := strings.TrimSpace(it.ProxyURL)
				if px == "" {
					px = strings.TrimSpace(body.DefaultProxy)
				}
				inputs = append(inputs, BykeyBatchItemInput{
					Email:        it.Email,
					RefreshToken: it.RefreshToken,
					ProxyURL:     px,
				})
			}
			if body.DryRun {
				outRows := make([]map[string]string, 0, len(inputs))
				for _, in := range inputs {
					em := strings.ToLower(strings.TrimSpace(in.Email))
					if em == "" || !strings.Contains(em, "@") {
						if at := agRtToAtLocal(in.RefreshToken, *proxy); at.OK && at.AccessToken != "" {
							if rem, _, _ := fetchGoogleEmailFromAT(at.AccessToken, *proxy); rem != "" {
								em = strings.ToLower(strings.TrimSpace(rem))
							}
						}
					}
					if em == "" {
						continue
					}
					row := map[string]string{"email": em, "refresh_token": in.RefreshToken}
					if in.ProxyURL != "" {
						row["proxy_url"] = in.ProxyURL
					}
					outRows = append(outRows, row)
				}
				rawJSON, _ := json.MarshalIndent(outRows, "", "  ")
				writeJSON(w, r, http.StatusOK, map[string]any{
					"ok":          true,
					"count":       len(outRows),
					"export_json": string(rawJSON),
				})
				return
			}
			res := bykey.SubmitBatchChildRTs(inputs, body.DefaultProxy)
			st := http.StatusOK
			if !res.OK {
				st = http.StatusBadGateway
			}
			writeJSON(w, r, st, res)
			return

		case "/api/local/family/standby/enqueue":
			if r.Method != http.MethodPost {
				writeJSON(w, r, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": "POST required"})
				return
			}
			var body struct {
				ParentID string `json:"parent_id"`
				Text     string `json:"text"`
				Note     string `json:"note"`
			}
			if !readJSONLimit(w, r, &body, 2<<20) {
				return
			}
			parsed := parseRTBatchText(body.Text, body.Note)
			if len(parsed) == 0 {
				writeJSON(w, r, http.StatusBadRequest, map[string]any{"ok": false, "error": "未识别到有效的 1// 子账号 RT（支持直接粘贴纯 RT、邮箱----RT 或 JSON）"})
				return
			}
			var items []FamilyStandbyChild
			for _, it := range parsed {
				items = append(items, FamilyStandbyChild{
					Email:        it.Email,
					RefreshToken: it.RefreshToken,
					Note:         it.Note,
				})
			}
			added, total, err := vault.EnqueueFamilyStandbyChildren(strings.TrimSpace(body.ParentID), items)
			if err != nil {
				writeJSON(w, r, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
				return
			}
			writeJSON(w, r, http.StatusOK, map[string]any{"ok": true, "added": added, "queue_count": total})
			return

		case "/api/local/family/standby/clear":
			if r.Method != http.MethodPost {
				writeJSON(w, r, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": "POST required"})
				return
			}
			var body struct {
				ParentID string `json:"parent_id"`
			}
			if !readJSON(w, r, &body) {
				return
			}
			removed, err := vault.ClearFamilyStandbyQueue(strings.TrimSpace(body.ParentID))
			if err != nil {
				writeJSON(w, r, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
				return
			}
			writeJSON(w, r, http.StatusOK, map[string]any{"ok": true, "removed": removed})
			return

		case "/api/local/family/standby/push-now":
			if r.Method != http.MethodPost {
				writeJSON(w, r, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": "POST required"})
				return
			}
			var body struct {
				ParentID string `json:"parent_id"`
			}
			if !readJSON(w, r, &body) {
				return
			}
			res := fm.PushNextStandbyChild(strings.TrimSpace(body.ParentID), "手动触发推送备用子号", "manual_bykey_push")
			st := http.StatusOK
			if !res.OK {
				st = http.StatusBadRequest
			}
			writeJSON(w, r, st, res)
			return

		case "/api/local/family/parent":
			if r.Method != http.MethodPost {
				writeJSON(w, r, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": "POST required"})
				return
			}
			var body FamilyParentAccount
			if !readJSON(w, r, &body) {
				return
			}
			pv, err := fm.SaveParent(body)
			if err != nil {
				writeJSON(w, r, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
				return
			}
			writeJSON(w, r, http.StatusOK, map[string]any{"ok": true, "parent": pv})
			return

		case "/api/local/family/parent/delete":
			if r.Method != http.MethodPost {
				writeJSON(w, r, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": "POST required"})
				return
			}
			var body struct {
				ID                  string `json:"id"`
				ConfirmParentDelete bool   `json:"confirm_parent_delete"`
				ConfirmEmail        string `json:"confirm_email"`
			}
			if !readJSON(w, r, &body) {
				return
			}
			pid := strings.TrimSpace(body.ID)
			if pRec, exists := vault.GetFamilyParent(pid); exists {
				if !body.ConfirmParentDelete || !strings.EqualFold(strings.TrimSpace(body.ConfirmEmail), strings.TrimSpace(pRec.Email)) {
					writeJSON(w, r, http.StatusConflict, map[string]any{
						"ok":           false,
						"locked":       true,
						"need_confirm": true,
						"email":        pRec.Email,
						"error":        "母账号已锁定防误删，请完成二次确认（勾选确认并输入母账号邮箱）后再删除",
					})
					return
				}
			}
			removed, err := vault.RemoveFamilyParent(pid)
			if err != nil {
				writeJSON(w, r, http.StatusInternalServerError, map[string]any{"ok": false, "error": err.Error()})
				return
			}
			writeJSON(w, r, http.StatusOK, map[string]any{"ok": true, "removed": removed})
			return

		case "/api/local/family/child/add":
			if r.Method != http.MethodPost {
				writeJSON(w, r, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": "POST required"})
				return
			}
			var body struct {
				ParentID string `json:"parent_id"`
				Text     string `json:"text"`
				Note     string `json:"note"`
			}
			if !readJSONLimit(w, r, &body, 2<<20) {
				return
			}
			res := fm.AddDisposableChildren(body.ParentID, body.Text, body.Note)
			status := http.StatusOK
			if !res.OK {
				status = http.StatusBadRequest
			}
			writeJSON(w, r, status, res)
			return

		case "/api/local/family/check-resets":
			if r.Method != http.MethodPost {
				writeJSON(w, r, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": "POST required"})
				return
			}
			var discard map[string]any
			if !readJSON(w, r, &discard) {
				return
			}
			writeJSON(w, r, http.StatusOK, fm.CheckResetsNow())
			return

		case "/api/local/family/trigger-reset":
			if r.Method != http.MethodPost {
				writeJSON(w, r, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": "POST required"})
				return
			}
			var body struct {
				ParentID string `json:"parent_id"`
				Kind     string `json:"kind"` // 5h|weekly
			}
			if !readJSON(w, r, &body) {
				return
			}
			pv, err := fm.TriggerResetReminder(body.ParentID, body.Kind)
			if err != nil {
				writeJSON(w, r, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
				return
			}
			writeJSON(w, r, http.StatusOK, map[string]any{"ok": true, "parent": pv})
			return

		case "/api/local/family/verify-models":
			if r.Method != http.MethodPost {
				writeJSON(w, r, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": "POST required"})
				return
			}
			var body struct {
				ParentID string `json:"parent_id"`
				ProbeRT  string `json:"probe_rt"`
			}
			if !readJSON(w, r, &body) {
				return
			}
			writeJSON(w, r, http.StatusOK, fm.VerifyAllModelsForParent(body.ParentID, body.ProbeRT))
			return

		case "/api/local/family/alerts/ack":
			if r.Method != http.MethodPost {
				writeJSON(w, r, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": "POST required"})
				return
			}
			var body struct {
				ID string `json:"id"`
			}
			if !readJSON(w, r, &body) {
				return
			}
			ok, err := vault.AckFamilyAlert(strings.TrimSpace(body.ID))
			if err != nil {
				writeJSON(w, r, http.StatusInternalServerError, map[string]any{"ok": false, "error": err.Error()})
				return
			}
			writeJSON(w, r, http.StatusOK, map[string]any{"ok": ok})
			return

		case "/api/local/platform/state":
			if r.Method != http.MethodGet {
				writeJSON(w, r, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": "GET required"})
				return
			}
			writeJSON(w, r, http.StatusOK, map[string]any{
				"ok":       true,
				"base_url": fmt.Sprintf("http://127.0.0.1:%d", listenPort),
				"config":   vault.GetPlatformConfig(),
				"stats":    pm.buildPoolStats(),
				"pool":     vault.ListPlatformPool(false),
				"events":   vault.ListPlatformEvents(80),
			})
			return

		case "/api/local/platform/config":
			if r.Method != http.MethodPost {
				writeJSON(w, r, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": "POST required"})
				return
			}
			var patch PlatformConfigPatch
			if !readJSON(w, r, &patch) {
				return
			}
			if patch.WebhookURL != nil {
				if err := validateWebhookURL(*patch.WebhookURL); err != nil {
					writeJSON(w, r, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
					return
				}
			}
			if patch.AuthDirEnabled != nil && *patch.AuthDirEnabled {
				dirToCheck := ""
				if patch.AuthDirPath != nil {
					dirToCheck = *patch.AuthDirPath
				} else {
					dirToCheck = vault.GetPlatformConfig().AuthDirPath
				}
				if _, err := validateSafeAuthDir(dirToCheck); err != nil {
					writeJSON(w, r, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
					return
				}
			}
			cfg, err := vault.SavePlatformConfig(patch)
			if err != nil {
				writeJSON(w, r, http.StatusInternalServerError, map[string]any{"ok": false, "error": err.Error()})
				return
			}
			vault.RebalancePlatformSlots()
			if cfg.AuthDirEnabled && cfg.AuthDirPath != "" {
				_, _ = pm.SyncAuthDir()
			}
			writeJSON(w, r, http.StatusOK, map[string]any{"ok": true, "config": cfg, "stats": pm.buildPoolStats()})
			return

		case "/api/local/platform/rotate-key":
			if r.Method != http.MethodPost {
				writeJSON(w, r, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": "POST required"})
				return
			}
			var discard map[string]any
			if !readJSON(w, r, &discard) {
				return
			}
			newKey, err := vault.RotatePlatformAPIKey()
			if err != nil {
				writeJSON(w, r, http.StatusInternalServerError, map[string]any{"ok": false, "error": err.Error()})
				return
			}
			writeJSON(w, r, http.StatusOK, map[string]any{"ok": true, "gateway_api_key": newKey})
			return

		case "/api/local/platform/import":
			if r.Method != http.MethodPost {
				writeJSON(w, r, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": "POST required"})
				return
			}
			var body struct {
				Text string `json:"text"`
				Note string `json:"note"`
			}
			if !readJSONLimit(w, r, &body, 2<<20) {
				return
			}
			sum := pm.OnboardRTs(body.Text, body.Note)
			if !sum.OK {
				writeJSON(w, r, http.StatusBadRequest, map[string]any{"ok": false, "error": "未识别到有效的 1// refresh_token，请检查粘贴格式"})
				return
			}
			writeJSON(w, r, http.StatusOK, sum)
			return

		case "/api/local/platform/sync-local":
			if r.Method != http.MethodPost {
				writeJSON(w, r, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": "POST required"})
				return
			}
			var discard map[string]any
			if !readJSON(w, r, &discard) {
				return
			}
			writeJSON(w, r, http.StatusOK, pm.SyncFromLocalAccounts())
			return

		case "/api/local/platform/patrol":
			if r.Method != http.MethodPost {
				writeJSON(w, r, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": "POST required"})
				return
			}
			var discard map[string]any
			if !readJSON(w, r, &discard) {
				return
			}
			writeJSON(w, r, http.StatusOK, pm.PatrolNow())
			return

		case "/api/local/platform/sync-dir":
			if r.Method != http.MethodPost {
				writeJSON(w, r, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": "POST required"})
				return
			}
			var discard map[string]any
			if !readJSON(w, r, &discard) {
				return
			}
			cnt, err := pm.SyncAuthDir()
			if err != nil {
				writeJSON(w, r, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
				return
			}
			writeJSON(w, r, http.StatusOK, map[string]any{"ok": true, "written": cnt, "stats": pm.buildPoolStats()})
			return

		case "/api/local/platform/purge-dead":
			if r.Method != http.MethodPost {
				writeJSON(w, r, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": "POST required"})
				return
			}
			var discard map[string]any
			if !readJSON(w, r, &discard) {
				return
			}
			removed, err := vault.PurgeDeadPlatformPool()
			if err != nil {
				writeJSON(w, r, http.StatusInternalServerError, map[string]any{"ok": false, "error": err.Error()})
				return
			}
			writeJSON(w, r, http.StatusOK, map[string]any{"ok": true, "removed": removed})
			return

		case "/api/local/platform/test-chat":
			if r.Method != http.MethodPost {
				writeJSON(w, r, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": "POST required"})
				return
			}
			// Forward directly through the OpenAI auto-failover gateway handler!
			pm.HandleOpenAIChatCompletions(w, r)
			return

		case "/api/local/platform/account/swap":
			if r.Method != http.MethodPost {
				writeJSON(w, r, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": "POST required"})
				return
			}
			var body struct {
				ID     string `json:"id"`
				State  string `json:"state"`
				Reason string `json:"reason"`
			}
			if !readJSON(w, r, &body) {
				return
			}
			st := strings.TrimSpace(body.State)
			if st != "cooldown" && st != "exhausted" && st != "disabled" && st != "kicked" && st != "revoked" && st != "standby" {
				st = "standby"
			}
			reason := strings.TrimSpace(body.Reason)
			if reason == "" {
				reason = "管理员手动切号替换"
			}
			cd := ""
			if st == "cooldown" {
				cd = time.Now().UTC().Add(5 * time.Hour).Format(time.RFC3339)
			}
			oldA, newA, left, err := pm.RetireAndSwap(strings.TrimSpace(body.ID), st, reason, cd)
			if err != nil {
				writeJSON(w, r, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
				return
			}
			var newView *PlatformPoolAccountView
			if newA != nil {
				v := toPlatformPoolView(*newA, false)
				newView = &v
			}
			writeJSON(w, r, http.StatusOK, map[string]any{
				"ok":           true,
				"old":          toPlatformPoolView(*oldA, false),
				"new":          newView,
				"standby_left": left,
			})
			return

		case "/api/local/platform/account/activate":
			if r.Method != http.MethodPost {
				writeJSON(w, r, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": "POST required"})
				return
			}
			var body struct {
				ID string `json:"id"`
			}
			if !readJSON(w, r, &body) {
				return
			}
			_, ok, err := vault.UpdatePlatformPoolAccount(strings.TrimSpace(body.ID), func(p *PlatformPoolAccount) {
				p.State = "standby"
				p.CooldownUntil = ""
				p.LastError = ""
			})
			if err != nil || !ok {
				writeJSON(w, r, http.StatusNotFound, map[string]any{"ok": false, "error": "账号不存在"})
				return
			}
			vault.RebalancePlatformSlots()
			if cfg := vault.GetPlatformConfig(); cfg.AuthDirEnabled && cfg.AuthDirPath != "" {
				_, _ = pm.SyncAuthDir()
			}
			writeJSON(w, r, http.StatusOK, map[string]any{"ok": true, "stats": pm.buildPoolStats()})
			return

		case "/api/local/platform/account/reveal":
			if r.Method != http.MethodPost {
				writeJSON(w, r, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": "POST required"})
				return
			}
			var body struct {
				ID string `json:"id"`
			}
			if !readJSON(w, r, &body) {
				return
			}
			acct, ok := vault.GetPlatformPoolSecret(strings.TrimSpace(body.ID))
			if !ok {
				writeJSON(w, r, http.StatusNotFound, map[string]any{"ok": false, "error": "账号不存在"})
				return
			}
			writeJSON(w, r, http.StatusOK, map[string]any{"ok": true, "email": acct.Email, "refresh_token": acct.RefreshToken})
			return

		case "/api/local/platform/account/remove":
			if r.Method != http.MethodPost {
				writeJSON(w, r, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": "POST required"})
				return
			}
			var body struct {
				ID string `json:"id"`
			}
			if !readJSON(w, r, &body) {
				return
			}
			pm.invalidateAT(strings.TrimSpace(body.ID))
			removed, err := vault.RemovePlatformPoolAccount(strings.TrimSpace(body.ID))
			if err != nil {
				writeJSON(w, r, http.StatusInternalServerError, map[string]any{"ok": false, "error": err.Error()})
				return
			}
			vault.RebalancePlatformSlots()
			if cfg := vault.GetPlatformConfig(); cfg.AuthDirEnabled && cfg.AuthDirPath != "" {
				_, _ = pm.SyncAuthDir()
			}
			writeJSON(w, r, http.StatusOK, map[string]any{"ok": true, "removed": removed})
			return

		case "/api/local/sessions/start":
			if r.Method != http.MethodPost {
				writeJSON(w, r, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": "POST required"})
				return
			}
			var body LocalStartSessionReq
			if !readJSON(w, r, &body) {
				return
			}
			v, err := mgr.StartLocalSession(body)
			if err != nil {
				status := http.StatusBadRequest
				if strings.Contains(err.Error(), "并发窗口上限") {
					status = http.StatusTooManyRequests
				}
				writeJSON(w, r, status, map[string]any{"ok": false, "error": err.Error()})
				return
			}
			writeJSON(w, r, http.StatusOK, map[string]any{
				"ok":           true,
				"session":      v,
				"proxy_ip":     v.ProxyIP,
				"proxy_region": v.ProxyRegion,
				"proxy_slot":   v.ProxySlot,
			})
			return

		case "/api/local/proxy/config":
			if r.Method == http.MethodGet {
				writeJSON(w, r, http.StatusOK, map[string]any{
					"ok":         true,
					"config":     vault.GetProxyConfigView(),
					"recent_ips": vault.ListUsedProxyIPs(200),
				})
				return
			}
			if r.Method != http.MethodPost {
				writeJSON(w, r, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": "GET or POST required"})
				return
			}
			var body struct {
				APIKey  string `json:"api_key"`
				Enabled *bool  `json:"enabled"`
				Sync    bool   `json:"sync"`
			}
			if !readJSON(w, r, &body) {
				return
			}
			key := strings.TrimSpace(body.APIKey)
			curSec := vault.GetProxyConfigSecret()
			if key == "" && curSec.APIKey == "" {
				writeJSON(w, r, http.StatusBadRequest, map[string]any{"ok": false, "error": "请先粘贴 Webshare API 密钥"})
				return
			}
			effectiveKey := key
			if effectiveKey == "" {
				effectiveKey = curSec.APIKey
			}
			needSync := key != "" || (body.Sync && (body.Enabled == nil || *body.Enabled))
			var username, password, mode string
			var usPool int
			if needSync {
				info, err := fetchWebshareConfigLocal(effectiveKey, *proxy)
				if err != nil {
					writeJSON(w, r, http.StatusBadGateway, map[string]any{"ok": false, "error": err.Error()})
					return
				}
				username = info.Username
				password = info.Password
				mode = info.Mode
				usPool = info.USPoolCount
			}
			cfgView, err := vault.SaveProxyConfig(key, body.Enabled, username, password, mode, usPool)
			if err != nil {
				writeJSON(w, r, http.StatusInternalServerError, map[string]any{"ok": false, "error": "保存加密配置失败: " + err.Error()})
				return
			}
			writeJSON(w, r, http.StatusOK, map[string]any{"ok": true, "config": cfgView})
			return

		case "/api/local/proxy/custom":
			if r.Method != http.MethodPost {
				writeJSON(w, r, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": "POST required"})
				return
			}
			var body struct {
				ProxiesText string `json:"proxies_text"`
				ProxySource string `json:"proxy_source"` // auto|custom|webshare
				Enabled     *bool  `json:"enabled"`
			}
			if !readJSONLimit(w, r, &body, 2<<20) {
				return
			}
			lines := strings.Split(strings.ReplaceAll(body.ProxiesText, "\r\n", "\n"), "\n")
			cfgView, savedCnt, invalid, err := vault.SaveCustomProxyPool(lines, body.ProxySource, body.Enabled)
			if err != nil {
				writeJSON(w, r, http.StatusInternalServerError, map[string]any{"ok": false, "error": "保存自定义代理池失败: " + err.Error()})
				return
			}
			writeJSON(w, r, http.StatusOK, map[string]any{
				"ok":       true,
				"config":   cfgView,
				"saved":    savedCnt,
				"invalid":  invalid,
			})
			return

		case "/api/local/proxy/test-direct":
			if r.Method != http.MethodPost {
				writeJSON(w, r, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": "POST required"})
				return
			}
			var body struct {
				Proxy string `json:"proxy"`
			}
			if !readJSON(w, r, &body) {
				return
			}
			spec, err := parseDirectProxySpec(body.Proxy)
			if err != nil {
				writeJSON(w, r, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
				return
			}
			pr := probeCustomProxyLocal(spec, *proxy, 10*time.Second)
			spec.Wipe()
			if !pr.OK {
				writeJSON(w, r, http.StatusBadGateway, map[string]any{"ok": false, "error": "直连代理测试失败: " + pr.Error})
				return
			}
			writeJSON(w, r, http.StatusOK, map[string]any{
				"ok": true,
				"proxy": map[string]any{
					"provider":     "custom",
					"scheme":       spec.Scheme,
					"host":         spec.Host,
					"port":         spec.Port,
					"exit_ip":      pr.ExitIP,
					"country_code": pr.CountryCode,
					"region":       pr.Region,
					"org":          pr.Org,
					"slot":         spec.Slot,
				},
				"latency_ms": pr.LatencyMs,
			})
			return

		case "/api/local/proxy/test":
			if r.Method != http.MethodPost {
				writeJSON(w, r, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": "POST required"})
				return
			}
			var body struct {
				RecordUsage bool `json:"record_usage"`
			}
			if !readJSON(w, r, &body) {
				return
			}
			alloc := allocateSessionProxyLocal(vault, "manual_test", "", *proxy, body.RecordUsage)
			if !alloc.Enabled {
				writeJSON(w, r, http.StatusBadRequest, map[string]any{"ok": false, "error": "请先配置并启用自定义代理 IP 池或 Webshare 美国代理池"})
				return
			}
			if !alloc.OK || alloc.Proxy == nil {
				writeJSON(w, r, http.StatusBadGateway, map[string]any{"ok": false, "error": alloc.Error})
				return
			}
			safeProxy := map[string]any{
				"provider":     alloc.Proxy.Provider,
				"host":         alloc.Proxy.Host,
				"port":         alloc.Proxy.Port,
				"exit_ip":      alloc.Proxy.ExitIP,
				"country_code": alloc.Proxy.CountryCode,
				"region":       alloc.Proxy.Region,
				"org":          alloc.Proxy.Org,
				"slot":         alloc.Proxy.Slot,
			}
			alloc.Proxy.Wipe()
			writeJSON(w, r, http.StatusOK, map[string]any{
				"ok":         true,
				"proxy":      safeProxy,
				"latency_ms": alloc.LatencyMs,
				"attempts":   alloc.Attempts,
			})
			return

		case "/api/local/proxy/extract":
			if r.Method != http.MethodPost {
				writeJSON(w, r, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": "POST required"})
				return
			}
			var body struct {
				Count       int    `json:"count"`
				RecordUsage *bool  `json:"record_usage"`
				Recipient   string `json:"recipient"`
			}
			if !readJSON(w, r, &body) {
				return
			}
			cnt := body.Count
			if cnt <= 0 {
				cnt = 1
			}
			if cnt > 20 {
				cnt = 20
			}
			recordUsage := true
			if body.RecordUsage != nil {
				recordUsage = *body.RecordUsage
			}
			recip := strings.TrimSpace(body.Recipient)
			if len(recip) > 64 {
				recip = recip[:64]
			}
			label := "外发提取"
			if recip != "" {
				label = "外发给:" + recip
			}
			items := make([]ExportedProxyItem, 0, cnt)
			var errs []string
			for i := 0; i < cnt; i++ {
				alloc := allocateSessionProxyLocal(vault, "share_"+randomHexID("", 5), label, *proxy, recordUsage)
				if !alloc.Enabled {
					writeJSON(w, r, http.StatusBadRequest, map[string]any{"ok": false, "error": "请先配置并启用自定义代理 IP 池或 Webshare 美国代理池"})
					return
				}
				if !alloc.OK || alloc.Proxy == nil {
					errs = append(errs, alloc.Error)
					if len(items) == 0 && i == 0 {
						writeJSON(w, r, http.StatusBadGateway, map[string]any{"ok": false, "error": alloc.Error})
						return
					}
					break
				}
				items = append(items, buildExportedProxyItem(alloc.Proxy, alloc.LatencyMs))
				alloc.Proxy.Wipe()
			}
			writeJSON(w, r, http.StatusOK, map[string]any{
				"ok":             true,
				"requested":      cnt,
				"extracted":      len(items),
				"recorded_dedup": recordUsage,
				"items":          items,
				"errors":         errs,
			})
			return

		case "/api/local/proxy/resolve-record":
			if r.Method != http.MethodPost {
				writeJSON(w, r, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": "POST required"})
				return
			}
			var body struct {
				ExitIP    string `json:"exit_ip"`
				ProxySlot string `json:"proxy_slot"`
				AccountID string `json:"account_id"`
			}
			if !readJSON(w, r, &body) {
				return
			}
			item, rErr := resolveExportedProxyFromRecord(vault, body.ExitIP, body.ProxySlot, body.AccountID, *proxy)
			if rErr != nil {
				writeJSON(w, r, http.StatusBadRequest, map[string]any{"ok": false, "error": rErr.Error()})
				return
			}
			writeJSON(w, r, http.StatusOK, map[string]any{
				"ok":   true,
				"item": item,
			})
			return

		case "/api/local/proxy/reset-used":
			if r.Method != http.MethodPost {
				writeJSON(w, r, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": "POST required"})
				return
			}
			var discard map[string]any
			if !readJSON(w, r, &discard) {
				return
			}
			removed, err := vault.ResetUsedProxyIPs()
			if err != nil {
				writeJSON(w, r, http.StatusInternalServerError, map[string]any{"ok": false, "error": err.Error()})
				return
			}
			writeJSON(w, r, http.StatusOK, map[string]any{"ok": true, "removed": removed})
			return

		case "/api/local/verify-rt":
			if r.Method != http.MethodPost {
				writeJSON(w, r, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": "POST required"})
				return
			}
			var body struct {
				RefreshToken string `json:"refresh_token"`
			}
			if !readJSON(w, r, &body) {
				return
			}
			writeJSON(w, r, http.StatusOK, agVerifyRtLocal(body.RefreshToken, *proxy))
			return

		case "/api/local/accounts/import":
			if r.Method != http.MethodPost {
				writeJSON(w, r, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": "POST required"})
				return
			}
			var body struct {
				RefreshToken string `json:"refresh_token"`
				Email        string `json:"email"`
				Note         string `json:"note"`
				TierTag      string `json:"tier_tag"`
				AccountRole  string `json:"account_role"`
			}
			if !readJSON(w, r, &body) {
				return
			}
			rt := strings.TrimSpace(body.RefreshToken)
			if !strings.HasPrefix(rt, "1//") {
				writeJSON(w, r, http.StatusBadRequest, map[string]any{"ok": false, "error": "RT 格式不正确（应以 1// 开头）"})
				return
			}
			atRes := agRtToAtLocal(rt, *proxy)
			if !atRes.OK {
				writeJSON(w, r, http.StatusBadRequest, map[string]any{"ok": false, "error": "RT 验证失败：" + atRes.Error})
				return
			}
			em := strings.TrimSpace(body.Email)
			name, sub := "", ""
			if uEm, uName, uSub := fetchGoogleEmailFromAT(atRes.AccessToken, *proxy); uEm != "" || uName != "" || uSub != "" {
				if em == "" {
					em = uEm
				}
				name = uName
				sub = uSub
			}
			if em == "" {
				em = "manual-" + randomHexID("", 4) + "@gmail.com"
			}
			impRole, okImpRole := normalizeAccountRole(body.AccountRole)
			if !okImpRole {
				impRole = ""
			}
			acct, err := vault.UpsertAccount(LocalOAuthAccount{
				GoogleSub:    sub,
				Email:        em,
				DisplayName:  name,
				Scopes:       atRes.Scope,
				RefreshToken: rt,
				AccountRole:  impRole,
				Locked:       impRole == "parent",
				Note:         strings.TrimSpace(body.Note),
				TierTag:      strings.TrimSpace(body.TierTag),
			})
			if err != nil {
				writeJSON(w, r, http.StatusInternalServerError, map[string]any{"ok": false, "error": err.Error()})
				return
			}
			writeJSON(w, r, http.StatusOK, map[string]any{"ok": true, "account": acct})
			return

		case "/api/local/accounts/health-all":
			if r.Method != http.MethodPost {
				writeJSON(w, r, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": "POST required"})
				return
			}
			var discard map[string]any
			if !readJSON(w, r, &discard) {
				return
			}
			list := vault.ListAccounts(false)
			var wg sync.WaitGroup
			sem := make(chan struct{}, 5)
			var aliveCnt, bannedCnt, kickedCnt, valCnt, revokedCnt int64
			for _, item := range list {
				wg.Add(1)
				go func(id, tierTag string) {
					defer wg.Done()
					sem <- struct{}{}
					defer func() { <-sem }()
					full, ok := vault.GetAccount(id)
					if !ok || full.Deleted || full.RefreshToken == "" {
						return
					}
					snap := agCheckAccountHealthLocal(full.RefreshToken, tierTag, *proxy, true)
					_, _ = vault.UpdateAccountHealth(id, snap)
					switch snap.LivenessStatus {
					case "alive", "exhausted_5h", "exhausted_weekly":
						atomic.AddInt64(&aliveCnt, 1)
					case "banned":
						atomic.AddInt64(&bannedCnt, 1)
					case "kicked_from_family":
						atomic.AddInt64(&kickedCnt, 1)
					case "validation_required":
						atomic.AddInt64(&valCnt, 1)
					case "revoked":
						atomic.AddInt64(&revokedCnt, 1)
					}
				}(item.ID, item.TierTag)
			}
			wg.Wait()
			writeJSON(w, r, http.StatusOK, map[string]any{
				"ok":                  true,
				"total":               len(list),
				"alive":               aliveCnt,
				"banned":              bannedCnt,
				"kicked_from_family":  kickedCnt,
				"validation_required": valCnt,
				"revoked":             revokedCnt,
			})
			return

		case "/api/local/accounts/refresh-all":
			if r.Method != http.MethodPost {
				writeJSON(w, r, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": "POST required"})
				return
			}
			var discard map[string]any
			if !readJSON(w, r, &discard) {
				return
			}
			list := vault.ListAccounts(false)
			var wg sync.WaitGroup
			sem := make(chan struct{}, 5)
			var validCnt, failCnt int64
			for _, item := range list {
				wg.Add(1)
				go func(id string) {
					defer wg.Done()
					sem <- struct{}{}
					defer func() { <-sem }()
					full, ok := vault.GetAccount(id)
					if !ok || full.Deleted || full.RefreshToken == "" {
						return
					}
					res := agRtToAtLocal(full.RefreshToken, *proxy)
					nowStr := time.Now().UTC().Format(time.RFC3339)
					if res.OK {
						atomic.AddInt64(&validCnt, 1)
						_, _ = vault.UpdateAccount(id, map[string]string{
							"status":          "valid",
							"last_refresh_at": nowStr,
							"last_error":      "",
						})
					} else {
						atomic.AddInt64(&failCnt, 1)
						st := "error"
						if res.Revoked {
							st = "revoked"
						}
						_, _ = vault.UpdateAccount(id, map[string]string{
							"status":     st,
							"last_error": res.Error,
						})
					}
				}(item.ID)
			}
			wg.Wait()
			writeJSON(w, r, http.StatusOK, map[string]any{
				"ok":     true,
				"total":  len(list),
				"valid":  validCnt,
				"failed": failCnt,
			})
			return

		case "/api/local/accounts/cleanup-revoked":
			if r.Method != http.MethodPost {
				writeJSON(w, r, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": "POST required"})
				return
			}
			var discard map[string]any
			if !readJSON(w, r, &discard) {
				return
			}
			removed, skippedLocked, emails, err := vault.CleanupRevokedAccounts()
			if err != nil {
				writeJSON(w, r, http.StatusInternalServerError, map[string]any{"ok": false, "error": err.Error()})
				return
			}
			writeJSON(w, r, http.StatusOK, map[string]any{"ok": true, "removed": removed, "skipped_locked": skippedLocked, "emails": emails})
			return

		case "/api/local/accounts/purge":
			if r.Method != http.MethodPost {
				writeJSON(w, r, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": "POST required"})
				return
			}
			var body struct {
				ID                  string `json:"id"`
				ConfirmParentDelete bool   `json:"confirm_parent_delete"`
				ConfirmEmail        string `json:"confirm_email"`
			}
			if !readJSON(w, r, &body) {
				return
			}
			purged, blocked, acctEmail, err := vault.PurgeAccountProtected(strings.TrimSpace(body.ID), body.ConfirmParentDelete, body.ConfirmEmail)
			if err != nil {
				writeJSON(w, r, http.StatusInternalServerError, map[string]any{"ok": false, "error": err.Error()})
				return
			}
			if blocked {
				writeJSON(w, r, http.StatusConflict, map[string]any{
					"ok":           false,
					"locked":       true,
					"need_confirm": true,
					"email":        acctEmail,
					"error":        "该归档账号曾为锁定母账号，彻底清除需完成二次确认（输入邮箱确认）",
				})
				return
			}
			writeJSON(w, r, http.StatusOK, map[string]any{"ok": true, "purged": purged})
			return
		}

		// Dynamic account routes: /api/local/accounts/<id> and /api/local/accounts/<id>/<action>
		if strings.HasPrefix(r.URL.Path, "/api/local/accounts/") {
			rest := strings.TrimPrefix(r.URL.Path, "/api/local/accounts/")
			parts := strings.Split(strings.Trim(rest, "/"), "/")
			if len(parts) == 1 && parts[0] != "" {
				id := parts[0]
				if r.Method == http.MethodPut {
					var patch map[string]string
					if !readJSON(w, r, &patch) {
						return
					}
					acct, err := vault.UpdateAccount(id, patch)
					if err != nil {
						writeJSON(w, r, http.StatusInternalServerError, map[string]any{"ok": false, "error": err.Error()})
						return
					}
					if acct == nil {
						writeJSON(w, r, http.StatusNotFound, map[string]any{"ok": false, "error": "账号不存在"})
						return
					}
					writeJSON(w, r, http.StatusOK, map[string]any{"ok": true, "account": acct})
					return
				}
				if r.Method == http.MethodDelete {
					var delBody struct {
						ConfirmParentDelete bool   `json:"confirm_parent_delete"`
						ConfirmEmail        string `json:"confirm_email"`
					}
					if r.Body != nil {
						raw, _ := io.ReadAll(io.LimitReader(r.Body, 8<<10))
						if len(strings.TrimSpace(string(raw))) > 0 {
							_ = json.Unmarshal(raw, &delBody)
						}
					}
					okDel, blocked, acctEmail, acctRole, bs, err := vault.SoftDeleteAccountProtected(id, delBody.ConfirmParentDelete, delBody.ConfirmEmail)
					if err != nil {
						writeJSON(w, r, http.StatusInternalServerError, map[string]any{"ok": false, "error": err.Error()})
						return
					}
					if blocked {
						writeJSON(w, r, http.StatusConflict, map[string]any{
							"ok":           false,
							"locked":       true,
							"need_confirm": true,
							"account_role": acctRole,
							"email":        acctEmail,
							"error":        "该账号为已锁定的母账号，禁止直接移除！请完成二次确认（勾选确认并输入母账号邮箱）后再移除。",
						})
						return
					}
					if !okDel {
						writeJSON(w, r, http.StatusNotFound, map[string]any{"ok": false, "error": "账号不存在"})
						return
					}
					if bs != "" {
						_, _ = mgr.Destroy(bs)
					}
					_, _ = mgr.Destroy("acct_" + id)
					_, _ = mgr.Destroy("unlock_" + id)
					writeJSON(w, r, http.StatusOK, map[string]any{"ok": true, "deleted": true})
					return
				}
				writeJSON(w, r, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": "PUT or DELETE required"})
				return
			}
			if len(parts) == 2 && parts[0] != "" {
				if r.Method != http.MethodPost {
					writeJSON(w, r, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": "POST required"})
					return
				}
				id, action := parts[0], parts[1]
				acct, exists := vault.GetAccount(id)
				if !exists {
					writeJSON(w, r, http.StatusNotFound, map[string]any{"ok": false, "error": "账号不存在"})
					return
				}
				switch action {
				case "role":
					var body struct {
						AccountRole   string `json:"account_role"`
						ConfirmUnlock bool   `json:"confirm_unlock"`
					}
					if !readJSON(w, r, &body) {
						return
					}
					updated, needConfirm, err := vault.SetAccountRole(id, body.AccountRole, body.ConfirmUnlock)
					if err != nil {
						st := http.StatusBadRequest
						if needConfirm {
							st = http.StatusConflict
						}
						writeJSON(w, r, st, map[string]any{
							"ok":           false,
							"locked":       needConfirm,
							"need_confirm": needConfirm,
							"email":        acct.Email,
							"error":        err.Error(),
						})
						return
					}
					if updated == nil {
						writeJSON(w, r, http.StatusNotFound, map[string]any{"ok": false, "error": "账号不存在"})
						return
					}
					autoListing, listCnt := false, 0
					if updated.AccountRole == "child" && !updated.Locked {
						autoListing, listCnt = supplier.TriggerAutoListChildrenAsync([]string{updated.ID})
					}
					writeJSON(w, r, http.StatusOK, map[string]any{
						"ok":            true,
						"account":       updated,
						"auto_listing":  autoListing,
						"listing_count": listCnt,
					})
					return

				case "assign-children":
					var body struct {
						ChildIDs    []string `json:"child_ids"`
						OnlyUnnoted bool     `json:"only_unnoted"`
					}
					if !readJSON(w, r, &body) {
						return
					}
					assigned, skipped, aErr := vault.AssignChildrenToParent(id, body.ChildIDs, body.OnlyUnnoted)
					if aErr != nil {
						writeJSON(w, r, http.StatusBadRequest, map[string]any{
							"ok":      false,
							"error":   aErr.Error(),
							"skipped": skipped,
						})
						return
					}
					assignedIDs := make([]string, 0, len(assigned))
					for _, x := range assigned {
						assignedIDs = append(assignedIDs, x.ID)
					}
					autoListing, listCnt := supplier.TriggerAutoListChildrenAsync(assignedIDs)
					writeJSON(w, r, http.StatusOK, map[string]any{
						"ok":            true,
						"assigned":      assigned,
						"count":         len(assigned),
						"skipped":       skipped,
						"auto_listing":  autoListing,
						"listing_count": listCnt,
					})
					return

				case "supplier-list":
					var body struct {
						Force bool `json:"force"`
					}
					if !readJSON(w, r, &body) {
						return
					}
					res := supplier.ImportAccounts([]string{id}, true)
					st := http.StatusOK
					if !res.OK && res.Listed == 0 && res.Error != "" {
						st = http.StatusBadGateway
					}
					writeJSON(w, r, st, res)
					return

				case "detach-parent":
					var body struct {
						ClearRole bool `json:"clear_role"`
					}
					if !readJSON(w, r, &body) {
						return
					}
					updated, dErr := vault.DetachChildFromParent(id, body.ClearRole)
					if dErr != nil {
						writeJSON(w, r, http.StatusBadRequest, map[string]any{"ok": false, "error": dErr.Error()})
						return
					}
					writeJSON(w, r, http.StatusOK, map[string]any{"ok": true, "account": updated})
					return

				case "token":
					var discard map[string]any
					if !readJSON(w, r, &discard) {
						return
					}
					if acct.Deleted || acct.RefreshToken == "" {
						writeJSON(w, r, http.StatusBadRequest, map[string]any{"ok": false, "error": "该账号已移除，无可用 RT"})
						return
					}
					res := agRtToAtLocal(acct.RefreshToken, *proxy)
					if !res.OK {
						if res.Revoked {
							_, _ = vault.UpdateAccount(id, map[string]string{"status": "revoked", "last_error": res.Error})
						}
						writeJSON(w, r, http.StatusBadRequest, map[string]any{"ok": false, "error": res.Error})
						return
					}
					writeJSON(w, r, http.StatusOK, map[string]any{
						"ok":            true,
						"refresh_token": acct.RefreshToken,
						"access_token":  res.AccessToken,
						"expires_in":    res.ExpiresIn,
					})
					return

				case "refresh":
					var discard map[string]any
					if !readJSON(w, r, &discard) {
						return
					}
					if acct.Deleted || acct.RefreshToken == "" {
						writeJSON(w, r, http.StatusBadRequest, map[string]any{"ok": false, "error": "该账号已移除"})
						return
					}
					res := agRtToAtLocal(acct.RefreshToken, *proxy)
					if !res.OK {
						st := "error"
						if res.Revoked {
							st = "revoked"
						}
						_, _ = vault.UpdateAccount(id, map[string]string{"status": st, "last_error": res.Error})
						writeJSON(w, r, http.StatusBadRequest, map[string]any{"ok": false, "error": res.Error})
						return
					}
					_, _ = vault.UpdateAccount(id, map[string]string{
						"status":          "valid",
						"last_refresh_at": time.Now().UTC().Format(time.RFC3339),
						"last_error":      "",
					})
					writeJSON(w, r, http.StatusOK, map[string]any{"ok": true, "expires_in": res.ExpiresIn})
					return

				case "models":
					var body struct {
						Mode   string   `json:"mode"`
						Models []string `json:"models"`
					}
					if !readJSON(w, r, &body) {
						return
					}
					if acct.Deleted || acct.RefreshToken == "" {
						writeJSON(w, r, http.StatusBadRequest, map[string]any{"ok": false, "error": "该账号已移除"})
						return
					}
					vRes := agVerifyModelsLocal(acct.RefreshToken, body.Models, body.Mode, *proxy)
					if vRes.OK {
						_ = vault.AddModelVerification(id, LocalModelVerification{
							ID:         randomHexID("mv_", 5),
							At:         vRes.At,
							DurationMs: vRes.DurationMs,
							Tested:     vRes.Tested,
							Usable:     vRes.Usable,
							FastMode:   vRes.FastMode,
							Results:    vRes.Results,
						})
					}
					writeJSON(w, r, http.StatusOK, vRes)
					return

				case "history":
					var discard map[string]any
					if !readJSON(w, r, &discard) {
						return
					}
					hist := acct.ModelVerifications
					if hist == nil {
						hist = []LocalModelVerification{}
					}
					writeJSON(w, r, http.StatusOK, map[string]any{"ok": true, "history": hist})
					return

				case "open-browser":
					var body struct {
						Target string `json:"target"`
					}
					if !readJSON(w, r, &body) {
						return
					}
					sessView, reopenedExisting, hasSaved, msg, oErr := mgr.OpenAccountBrowser(id, body.Target)
					if oErr != nil {
						writeJSON(w, r, http.StatusBadRequest, map[string]any{"ok": false, "error": oErr.Error()})
						return
					}
					writeJSON(w, r, http.StatusOK, map[string]any{
						"ok":                true,
						"reopened_existing": reopenedExisting,
						"has_saved_session": hasSaved,
						"message":           msg,
						"session":           sessView,
					})
					return

				case "unlock-validation":
					var discard map[string]any
					if !readJSON(w, r, &discard) {
						return
					}
					alreadyUnlocked, snap, sessView, msg, err := mgr.UnlockAccountValidation(id)
					if err != nil {
						writeJSON(w, r, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
						return
					}
					writeJSON(w, r, http.StatusOK, map[string]any{
						"ok":               true,
						"already_unlocked": alreadyUnlocked,
						"health":           snap,
						"session":          sessView,
						"message":          msg,
					})
					return

				case "health":
					var discard map[string]any
					if !readJSON(w, r, &discard) {
						return
					}
					if acct.Deleted || acct.RefreshToken == "" {
						writeJSON(w, r, http.StatusBadRequest, map[string]any{"ok": false, "error": "该账号已移除"})
						return
					}
					snap := agCheckAccountHealthLocal(acct.RefreshToken, acct.TierTag, *proxy, true)
					_, _ = vault.UpdateAccountHealth(id, snap)
					writeJSON(w, r, http.StatusOK, snap)
					return

				case "quota":
					var discard map[string]any
					if !readJSON(w, r, &discard) {
						return
					}
					if acct.Deleted || acct.RefreshToken == "" {
						writeJSON(w, r, http.StatusBadRequest, map[string]any{"ok": false, "error": "该账号已移除"})
						return
					}
					writeJSON(w, r, http.StatusOK, agCollectQuotaLocal(acct.RefreshToken, *proxy))
					return
				}
			}
			writeJSON(w, r, http.StatusNotFound, map[string]any{"ok": false, "error": "not found"})
			return
		}

		// ---------- Core Local Session & Engine Endpoints ----------
		switch r.URL.Path {
		case "/health":
			_, active := mgr.List()
			px := *proxy
			if px == "" {
				px = "direct"
			}
			writeJSON(w, r, http.StatusOK, map[string]any{
				"ok":                    true,
				"engine":                "go-helper",
				"mode":                  "standalone-local",
				"license":               "MIT-open-source-unlimited",
				"version":               HelperVersion,
				"desktop_gui":           !*headless,
				"device_name":           dev.DeviceName,
				"os_info":               dev.OSInfo,
				"active_count":          active,
				"max_concurrent":        mgr.MaxConcurrent(),
				"unlimited_concurrency": mgr.MaxConcurrent() == 0,
				"timeout_sec":           int(timeout.Seconds()),
				"proxy":                 px,
				"chain_proxy":           detectLocalChainProxy(*proxy),
			})
			return

		case "/ui/focus":
			if r.Method != http.MethodPost {
				writeJSON(w, r, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": "POST required"})
				return
			}
			// Strictly local process-to-process call only (never callable from any web page / browser fetch).
			if r.Header.Get("Origin") != "" || r.Header.Get("Sec-Fetch-Site") != "" || r.Header.Get("Sec-Fetch-Mode") != "" {
				writeJSON(w, r, http.StatusForbidden, map[string]any{"ok": false, "error": "forbidden"})
				return
			}
			dw := desktopWinPtr.Load()
			focused := dw != nil && dw.Focus()
			writeJSON(w, r, http.StatusOK, map[string]any{"ok": true, "focused": focused})
			return

		case "/sessions":
			if strings.EqualFold(strings.TrimSpace(r.Header.Get("Sec-Fetch-Mode")), "navigate") {
				writeJSON(w, r, http.StatusForbidden, map[string]any{"ok": false, "error": "禁止浏览器直接导航读取会话接口"})
				return
			}
			list, active := mgr.List()
			writeJSON(w, r, http.StatusOK, map[string]any{
				"ok":                    true,
				"active_count":          active,
				"max_concurrent":        mgr.MaxConcurrent(),
				"unlimited_concurrency": mgr.MaxConcurrent() == 0,
				"timeout_sec":           int(timeout.Seconds()),
				"sessions":              list,
			})
			return

		case "/session/prepare":
			if r.Method != http.MethodPost {
				writeJSON(w, r, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": "POST required"})
				return
			}
			var body struct {
				AutoOpen        *bool  `json:"auto_open"`
				Note            string `json:"note"`
				TierTag         string `json:"tier_tag"`
				AccountEmail    string `json:"account_email"`
				AccountPassword string `json:"account_password"`
				AccountTOTP     string `json:"account_totp"`
			}
			if !readJSON(w, r, &body) {
				return
			}
			autoOpen := true
			if body.AutoOpen != nil {
				autoOpen = *body.AutoOpen
			}
			note := strings.TrimSpace(body.Note)
			if len(note) > 120 {
				note = note[:120]
			}
			tierTag := strings.TrimSpace(body.TierTag)
			if len(tierTag) > 32 {
				tierTag = tierTag[:32]
			}
			var creds *SessionCredentials
			if body.AccountEmail != "" || body.AccountPassword != "" || body.AccountTOTP != "" {
				creds = &SessionCredentials{
					Email:      body.AccountEmail,
					Password:   body.AccountPassword,
					TOTPSecret: body.AccountTOTP,
				}
			}
			v, active, err := mgr.Prepare(autoOpen, note, tierTag, creds)
			if err != nil {
				writeJSON(w, r, http.StatusTooManyRequests, map[string]any{
					"ok":             false,
					"error":          err.Error(),
					"active_count":   active,
					"max_concurrent": mgr.MaxConcurrent(),
				})
				return
			}
			writeJSON(w, r, http.StatusOK, map[string]any{
				"ok":             true,
				"session_id":     v.ID,
				"slot":           v.Slot,
				"port":           v.Port,
				"deadline_at":    v.DeadlineAt,
				"remaining_sec":  v.RemainingSec,
				"active_count":   active,
				"max_concurrent": mgr.MaxConcurrent(),
			})
			return

		case "/session/launch":
			if r.Method != http.MethodPost {
				writeJSON(w, r, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": "POST required"})
				return
			}
			var body struct {
				SessionID     string             `json:"session_id"`
				AuthURL       string             `json:"auth_url"`
				AutoOpen      *bool              `json:"auto_open"`
				AutoPilot     *bool              `json:"auto_pilot"`
				Proxy         string             `json:"proxy"`
				UpstreamProxy *UpstreamProxySpec `json:"upstream_proxy"`
				FlowMode      string             `json:"flow_mode"`
			}
			if !readJSON(w, r, &body) {
				return
			}
			autoOpen := true
			if body.AutoOpen != nil {
				autoOpen = *body.AutoOpen
			}
			autoPilot := true
			if body.AutoPilot != nil {
				autoPilot = *body.AutoPilot
			}
			v, err := mgr.Launch(body.SessionID, body.AuthURL, autoOpen, body.Proxy, body.FlowMode, autoPilot, body.UpstreamProxy)
			if err != nil {
				writeJSON(w, r, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
				return
			}
			writeJSON(w, r, http.StatusOK, map[string]any{
				"ok":      true,
				"session": v,
			})
			return

		case "/session/open-validation":
			if r.Method != http.MethodPost {
				writeJSON(w, r, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": "POST required"})
				return
			}
			var body struct {
				SessionID string `json:"session_id"`
			}
			if !readJSON(w, r, &body) {
				return
			}
			v, msg, err := mgr.OpenValidationURL(strings.TrimSpace(body.SessionID))
			if err != nil {
				writeJSON(w, r, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
				return
			}
			writeJSON(w, r, http.StatusOK, map[string]any{"ok": true, "message": msg, "session": v})
			return

		case "/session/reopen":
			if r.Method != http.MethodPost {
				writeJSON(w, r, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": "POST required"})
				return
			}
			var body struct {
				SessionID string `json:"session_id"`
				Mode      string `json:"mode"` // browser|reauth
			}
			if !readJSON(w, r, &body) {
				return
			}
			v, msg, err := mgr.ReopenSession(strings.TrimSpace(body.SessionID), body.Mode)
			if err != nil {
				writeJSON(w, r, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
				return
			}
			writeJSON(w, r, http.StatusOK, map[string]any{
				"ok":      true,
				"message": msg,
				"session": v,
			})
			return

		case "/session/role":
			if r.Method != http.MethodPost {
				writeJSON(w, r, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": "POST required"})
				return
			}
			var body struct {
				SessionID     string `json:"session_id"`
				AccountRole   string `json:"account_role"`
				ConfirmUnlock bool   `json:"confirm_unlock"`
			}
			if !readJSON(w, r, &body) {
				return
			}
			v, err := mgr.SetSessionRole(strings.TrimSpace(body.SessionID), body.AccountRole, body.ConfirmUnlock)
			if err != nil {
				writeJSON(w, r, http.StatusConflict, map[string]any{"ok": false, "error": err.Error()})
				return
			}
			writeJSON(w, r, http.StatusOK, map[string]any{"ok": true, "session": v})
			return

		case "/session/step":
			if r.Method != http.MethodPost {
				writeJSON(w, r, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": "POST required"})
				return
			}
			var body struct {
				SessionID string `json:"session_id"`
				Target    string `json:"target"`
			}
			if !readJSON(w, r, &body) {
				return
			}
			v, err := mgr.AdvanceStep(body.SessionID, body.Target, false)
			if err != nil {
				writeJSON(w, r, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
				return
			}
			writeJSON(w, r, http.StatusOK, map[string]any{
				"ok":      true,
				"session": v,
			})
			return

		case "/session/autofill":
			if r.Method != http.MethodPost {
				writeJSON(w, r, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": "POST required"})
				return
			}
			var body struct {
				SessionID  string `json:"session_id"`
				Field      string `json:"field"`
				PressEnter *bool  `json:"press_enter"`
			}
			if !readJSON(w, r, &body) {
				return
			}
			enter := true
			if body.PressEnter != nil {
				enter = *body.PressEnter
			}
			msg, err := mgr.AutoFill(body.SessionID, body.Field, enter)
			if err != nil {
				writeJSON(w, r, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
				return
			}
			writeJSON(w, r, http.StatusOK, map[string]any{"ok": true, "message": msg})
			return

		case "/session/autopilot":
			if r.Method != http.MethodPost {
				writeJSON(w, r, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": "POST required"})
				return
			}
			var body struct {
				SessionID string `json:"session_id"`
				Enabled   bool   `json:"enabled"`
			}
			if !readJSON(w, r, &body) {
				return
			}
			v, err := mgr.SetAutoPilot(body.SessionID, body.Enabled)
			if err != nil {
				writeJSON(w, r, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
				return
			}
			writeJSON(w, r, http.StatusOK, map[string]any{"ok": true, "session": v})
			return

		case "/session/stage":
			if r.Method != http.MethodPost {
				writeJSON(w, r, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": "POST required"})
				return
			}
			var body struct {
				SessionID string `json:"session_id"`
				Stage     string `json:"stage"`
			}
			if !readJSON(w, r, &body) {
				return
			}
			ok := mgr.UpdateStage(body.SessionID, body.Stage)
			writeJSON(w, r, http.StatusOK, map[string]any{"ok": ok})
			return

		case "/session/finish":
			if r.Method != http.MethodPost {
				writeJSON(w, r, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": "POST required"})
				return
			}
			var body struct {
				SessionID   string `json:"session_id"`
				KeepProfile *bool  `json:"keep_profile"`
			}
			if !readJSON(w, r, &body) {
				return
			}
			keep := false
			if body.KeepProfile != nil {
				keep = *body.KeepProfile
			}
			ok, msg := mgr.Finish(body.SessionID, keep)
			code := http.StatusOK
			if !ok {
				code = http.StatusBadRequest
			}
			writeJSON(w, r, code, map[string]any{"ok": ok, "error": msg})
			return

		case "/session/cancel":
			if r.Method != http.MethodPost {
				writeJSON(w, r, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": "POST required"})
				return
			}
			var body struct {
				SessionID string `json:"session_id"`
			}
			if !readJSON(w, r, &body) {
				return
			}
			ok := mgr.Cancel(body.SessionID)
			writeJSON(w, r, http.StatusOK, map[string]any{"ok": ok})
			return

		case "/session/destroy", "/destroy-session":
			if r.Method != http.MethodPost {
				writeJSON(w, r, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": "POST required"})
				return
			}
			var body struct {
				SessionID string `json:"session_id"`
				Session   string `json:"session"`
			}
			if !readJSON(w, r, &body) {
				return
			}
			sid := body.SessionID
			if sid == "" {
				sid = body.Session
			}
			ok, detail := mgr.Destroy(sid)
			code := http.StatusOK
			if !ok {
				code = http.StatusBadRequest
			}
			writeJSON(w, r, code, map[string]any{"ok": ok, "removed": detail})
			return
		}

		writeJSON(w, r, http.StatusNotFound, map[string]any{"ok": false, "error": "not found"})
	})

	srv := &http.Server{
		Addr:              addr,
		Handler:           mux,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      120 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    16 << 10,
	}

	var shutdownOnce sync.Once
	shutdownAll := func() {
		shutdownOnce.Do(func() {
			pm.Stop()
			if dw := desktopWinPtr.Load(); dw != nil {
				dw.Close()
			}
			mgr.ShutdownAll()
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			_ = srv.Shutdown(ctx)
			cancel()
		})
	}
	triggerUpdateShutdown = shutdownAll

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
	go func() {
		<-sigCh
		if *headless {
			fmt.Println("\n正在关闭 google转发管理 并清理运行中的隔离浏览器进程与临时缓存...")
		}
		shutdownAll()
	}()

	if *headless {
		browserPath := findBrowserExe()
		browserDesc := browserPath
		if browserDesc == "" {
			browserDesc = "未检测到 Chrome/Edge（仍可使用手动复制链接免粘贴回调模式）"
		}
		concDesc := "∞ 无限制自动并发窗口（--max-windows 可选限流）"
		if mc := mgr.MaxConcurrent(); mc > 0 {
			concDesc = fmt.Sprintf("%d 个授权窗口同时运行（设 0 即无限并发）", mc)
		}
		fmt.Println("============================================================")
		fmt.Printf("  google转发管理 v%s (开源免费无限版 · 零限制纯本地)\n", HelperVersion)
		fmt.Println("============================================================")
		fmt.Printf("  本地控制台 : %s\n", localConsoleURL)
		fmt.Printf("  加密账号库 : %s\n", vault.path)
		fmt.Printf("  受控浏览器 : %s\n", browserDesc)
		fmt.Printf("  并发窗口   : %s\n", concDesc)
		fmt.Printf("  代理接入   : 支持直连 HTTP/SOCKS5/账密 IP + 自定义 IP 池 + Webshare 去重\n")
		fmt.Printf("  提取额度   : 无限次免费提取（零登录 / 零卡密 / 零设备绑定）\n")
		fmt.Printf("  超时回收   : %d 秒（超时自动关窗口、杀进程、删缓存并释放席位）\n", int(timeout.Seconds()))
		fmt.Printf("  请保持此窗口运行，直接在浏览器打开：%s\n", localConsoleURL)
		fmt.Println("============================================================")
		if err := srv.Serve(ln); err != nil && err != http.ErrServerClosed {
			fmt.Printf("✗ 服务异常退出: %v\n", err)
			pauseIfInteractive()
			log.Fatalf("启动失败: %v", err)
		}
		return
	}

	// Desktop GUI mode (default when double-clicked):
	//  1. Serve embedded local HTML workstation at http://127.0.0.1:<port>/ silently in background.
	//  2. Launch standalone frameless dark-titlebar desktop app window pointing directly to http://127.0.0.1:<port>/.
	//  3. When user closes the main window, automatically clean up ALL OAuth Chrome Job Objects, temp profiles & exit.
	srvErrCh := make(chan error, 1)
	go func() {
		srvErrCh <- srv.Serve(ln)
	}()

	uiURL := validateDesktopUIURL(*uiURLFlag, *port, *devMode)
	dw, err := launchDesktopAppWindow(uiURL, "")
	if err != nil {
		shutdownAll()
		showMessageBox(
			"google转发管理 — 启动桌面窗口失败",
			fmt.Sprintf("无法打开独立桌面界面：%v\n\n请确认已安装 Google Chrome 或 Microsoft Edge 浏览器。", err),
			mbOK|mbIconError,
		)
		os.Exit(1)
	}
	desktopWinPtr.Store(dw)

	dw.Wait()
	shutdownAll()
	if err := <-srvErrCh; err != nil && err != http.ErrServerClosed {
		showMessageBox("google转发管理 — 异常退出", fmt.Sprintf("本地服务异常退出：%v", err), mbOK|mbIconError)
		os.Exit(1)
	}
}

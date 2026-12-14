//go:build windows

package main

import (
	"bufio"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

const (
	webshareAPIBase      = "https://proxy.webshare.io/api/v2"
	webshareBackboneHost = "p.webshare.io"
	webshareBackbonePort = 80
)

type webshareConfigInfo struct {
	Username    string `json:"username"`
	Password    string `json:"password"`
	Mode        string `json:"mode"`
	CountryCode string `json:"country_code"`
	USPoolCount int    `json:"us_pool_count"`
	State       string `json:"state"`
}

type webshareProbeResult struct {
	OK          bool   `json:"ok"`
	ExitIP      string `json:"exit_ip"`
	CountryCode string `json:"country_code"`
	Region      string `json:"region"`
	Org         string `json:"org"`
	LatencyMs   int64  `json:"latency_ms"`
	Error       string `json:"error,omitempty"`
}

func newLocalOutboundHTTPClient(cliProxy string, timeout time.Duration) *http.Client {
	tr := &http.Transport{
		TLSHandshakeTimeout:   12 * time.Second,
		ResponseHeaderTimeout: timeout,
		IdleConnTimeout:       30 * time.Second,
		DisableKeepAlives:     false,
	}
	if chain := detectLocalChainProxy(cliProxy); chain != "" {
		if u, err := url.Parse("http://" + chain); err == nil {
			tr.Proxy = func(req *http.Request) (*url.URL, error) {
				if req != nil && req.URL != nil {
					h := strings.ToLower(req.URL.Hostname())
					if h == "127.0.0.1" || h == "localhost" || h == "::1" {
						return nil, nil
					}
				}
				return u, nil
			}
		}
	} else {
		tr.Proxy = http.ProxyFromEnvironment
	}
	return &http.Client{Transport: tr, Timeout: timeout}
}

func webshareAPIGet(pathname, apiKey, cliProxy string) (int, []byte, error) {
	token := strings.TrimSpace(apiKey)
	if token == "" {
		return 0, nil, fmt.Errorf("Webshare API 密钥不能为空")
	}
	client := newLocalOutboundHTTPClient(cliProxy, 18*time.Second)
	req, err := http.NewRequest(http.MethodGet, webshareAPIBase+pathname, nil)
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Authorization", "Token "+token)
	req.Header.Set("Accept", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	return resp.StatusCode, body, err
}

func fetchWebshareConfigLocal(apiKey, cliProxy string) (*webshareConfigInfo, error) {
	status, body, err := webshareAPIGet("/proxy/config/", apiKey, cliProxy)
	if err != nil {
		return nil, fmt.Errorf("连接 Webshare API 失败: %v", err)
	}
	if status < 200 || status >= 300 {
		msg := strings.TrimSpace(string(body))
		if len(msg) > 160 {
			msg = msg[:160]
		}
		return nil, fmt.Errorf("Webshare API 密钥校验失败 (HTTP %d): %s", status, msg)
	}
	var parsed struct {
		Username  string         `json:"username"`
		Password  string         `json:"password"`
		State     string         `json:"state"`
		Countries map[string]int `json:"countries"`
	}
	if err := json.Unmarshal(body, &parsed); err != nil {
		return nil, fmt.Errorf("解析 Webshare 配置失败: %v", err)
	}
	if strings.TrimSpace(parsed.Username) == "" || strings.TrimSpace(parsed.Password) == "" {
		return nil, fmt.Errorf("Webshare 返回的代理凭据不完整")
	}

	mode := "backbone"
	if st, b, err := webshareAPIGet("/proxy/list/?mode=backbone&country_code__in=US&page=1&page_size=1", apiKey, cliProxy); err == nil && st == 200 {
		var lr struct {
			Count int `json:"count"`
		}
		if json.Unmarshal(b, &lr) == nil && lr.Count > 0 {
			mode = "backbone"
		}
	} else if st2, b2, err2 := webshareAPIGet("/proxy/list/?mode=direct&country_code__in=US&page=1&page_size=1", apiKey, cliProxy); err2 == nil && st2 == 200 {
		var lr struct {
			Count int `json:"count"`
		}
		if json.Unmarshal(b2, &lr) == nil && lr.Count > 0 {
			mode = "direct"
		}
	}

	return &webshareConfigInfo{
		Username:    strings.TrimSpace(parsed.Username),
		Password:    strings.TrimSpace(parsed.Password),
		Mode:        mode,
		CountryCode: "US",
		USPoolCount: parsed.Countries["US"],
		State:       parsed.State,
	}, nil
}

type webshareDirectItem struct {
	ProxyAddress string `json:"proxy_address"`
	Port         int    `json:"port"`
	Username     string `json:"username"`
	Password     string `json:"password"`
	CountryCode  string `json:"country_code"`
	CityName     string `json:"city_name"`
	ASNName      string `json:"asn_name"`
	Valid        bool   `json:"valid"`
}

func fetchWebshareDirectUSListLocal(apiKey string, page int, cliProxy string) ([]webshareDirectItem, error) {
	st, body, err := webshareAPIGet(fmt.Sprintf("/proxy/list/?mode=direct&country_code__in=US&page=%d&page_size=100", page), apiKey, cliProxy)
	if err != nil || st < 200 || st >= 300 {
		return nil, fmt.Errorf("读取 Webshare 静态美国列表失败")
	}
	var out struct {
		Results []webshareDirectItem `json:"results"`
	}
	if err := json.Unmarshal(body, &out); err != nil {
		return nil, err
	}
	return out.Results, nil
}

func httpsGetViaUpstreamProxy(spec *UpstreamProxySpec, targetHost, targetPath, cliProxy string, timeout time.Duration) (string, int64, error) {
	t0 := time.Now()
	upstreamAddr := net.JoinHostPort(spec.Host, strconv.Itoa(spec.Port))
	chainAddr := detectLocalChainProxy(cliProxy)
	if spec.Host == "127.0.0.1" || spec.Host == "localhost" || spec.Host == "::1" {
		chainAddr = ""
	}

	fwdTmp := &sessionProxyForwarder{
		upstreamAddr: upstreamAddr,
		chainAddr:    chainAddr,
	}
	upConn, err := fwdTmp.dialUpstream()
	if err != nil {
		return "", 0, err
	}
	defer upConn.Close()
	_ = upConn.SetDeadline(time.Now().Add(timeout))

	scheme := strings.ToLower(strings.TrimSpace(spec.Scheme))
	if scheme == "socks5" || scheme == "socks5h" {
		if err := dialTargetViaSOCKS5(upConn, targetHost, 443, spec.Username, spec.Password, timeout); err != nil {
			return "", 0, fmt.Errorf("SOCKS5 节点不可用: %v", err)
		}
		_ = upConn.SetDeadline(time.Now().Add(timeout))
	} else {
		var connectReq string
		if spec.Username != "" || spec.Password != "" {
			auth := "Basic " + base64.StdEncoding.EncodeToString([]byte(spec.Username+":"+spec.Password))
			connectReq = fmt.Sprintf("CONNECT %s:443 HTTP/1.1\r\nHost: %s:443\r\nProxy-Authorization: %s\r\n\r\n", targetHost, targetHost, auth)
		} else {
			connectReq = fmt.Sprintf("CONNECT %s:443 HTTP/1.1\r\nHost: %s:443\r\n\r\n", targetHost, targetHost)
		}
		if _, err := upConn.Write([]byte(connectReq)); err != nil {
			return "", 0, err
		}
		br := bufio.NewReader(upConn)
		statusLine, err := br.ReadString('\n')
		if err != nil {
			return "", 0, err
		}
		for {
			line, err := br.ReadString('\n')
			if err != nil {
				return "", 0, err
			}
			if line == "\r\n" || line == "\n" {
				break
			}
		}
		if !strings.Contains(statusLine, " 200") {
			return "", 0, fmt.Errorf("上游节点不可用: %s", strings.TrimSpace(statusLine))
		}
	}

	tlsConn := tls.Client(upConn, &tls.Config{ServerName: targetHost, MinVersion: tls.VersionTLS12})
	if err := tlsConn.Handshake(); err != nil {
		return "", 0, err
	}
	httpReq := fmt.Sprintf("GET %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: curl/8.5\r\nAccept: application/json,text/plain\r\nConnection: close\r\n\r\n", targetPath, targetHost)
	if _, err := tlsConn.Write([]byte(httpReq)); err != nil {
		return "", 0, err
	}
	resp, err := http.ReadResponse(bufio.NewReader(tlsConn), nil)
	if err != nil {
		return "", 0, err
	}
	defer resp.Body.Close()
	rawBody, err := io.ReadAll(io.LimitReader(resp.Body, 256<<10))
	if err != nil {
		return "", 0, err
	}
	return strings.TrimSpace(string(rawBody)), time.Since(t0).Milliseconds(), nil
}

// probeCustomProxyLocal verifies connectivity & real exit IP for ANY user-supplied HTTP/SOCKS5 proxy (any country).
func probeCustomProxyLocal(spec *UpstreamProxySpec, cliProxy string, timeout time.Duration) webshareProbeResult {
	if timeout <= 0 {
		timeout = 8 * time.Second
	}
	body, ms, err := httpsGetViaUpstreamProxy(spec, "ipinfo.io", "/json", cliProxy, timeout)
	if err == nil {
		var geo struct {
			IP      string `json:"ip"`
			Country string `json:"country"`
			Region  string `json:"region"`
			City    string `json:"city"`
			Org     string `json:"org"`
		}
		if json.Unmarshal([]byte(body), &geo) == nil {
			ip := strings.TrimSpace(geo.IP)
			if parsed := net.ParseIP(ip); parsed != nil {
				country := strings.ToUpper(strings.TrimSpace(geo.Country))
				if country == "" {
					country = "DIRECT"
				}
				region := strings.TrimSpace(geo.Region)
				if geo.City != "" {
					if region != "" {
						region += " / " + strings.TrimSpace(geo.City)
					} else {
						region = strings.TrimSpace(geo.City)
					}
				}
				return webshareProbeResult{
					OK:          true,
					ExitIP:      ip,
					CountryCode: country,
					Region:      region,
					Org:         strings.TrimSpace(geo.Org),
					LatencyMs:   ms,
				}
			}
		}
	}

	// Fallback IP echo service
	body2, ms2, err2 := httpsGetViaUpstreamProxy(spec, "api.ipify.org", "/", cliProxy, timeout)
	if err2 != nil {
		errMsg := err2.Error()
		if err != nil {
			errMsg = err.Error()
		}
		return webshareProbeResult{OK: false, Error: errMsg}
	}
	ip2 := strings.TrimSpace(body2)
	if parsed := net.ParseIP(ip2); parsed == nil {
		return webshareProbeResult{OK: false, Error: "代理未返回有效出口 IP"}
	}
	return webshareProbeResult{
		OK:          true,
		ExitIP:      ip2,
		CountryCode: "DIRECT",
		Region:      "直连自定义代理",
		Org:         strings.ToUpper(spec.Scheme),
		LatencyMs:   ms2,
	}
}

func probeWebshareSlotLocal(spec *UpstreamProxySpec, cliProxy string) webshareProbeResult {
	body, ms, err := httpsGetViaUpstreamProxy(spec, "ipinfo.io", "/json", cliProxy, 10*time.Second)
	if err == nil {
		var geo struct {
			IP      string `json:"ip"`
			Country string `json:"country"`
			Region  string `json:"region"`
			City    string `json:"city"`
			Org     string `json:"org"`
		}
		if json.Unmarshal([]byte(body), &geo) == nil {
			ip := strings.TrimSpace(geo.IP)
			country := strings.ToUpper(strings.TrimSpace(geo.Country))
			if parsed := net.ParseIP(ip); parsed != nil && parsed.To4() != nil {
				if country != "" && country != "US" {
					return webshareProbeResult{
						OK:          false,
						ExitIP:      ip,
						CountryCode: country,
						Error:       fmt.Sprintf("出口地区为 %s，非美国节点，已自动跳过", country),
					}
				}
				region := strings.TrimSpace(geo.Region)
				if geo.City != "" {
					if region != "" {
						region += " / " + strings.TrimSpace(geo.City)
					} else {
						region = strings.TrimSpace(geo.City)
					}
				}
				if country == "" {
					country = "US"
				}
				return webshareProbeResult{
					OK:          true,
					ExitIP:      ip,
					CountryCode: country,
					Region:      region,
					Org:         strings.TrimSpace(geo.Org),
					LatencyMs:   ms,
				}
			}
		}
	} else if strings.Contains(err.Error(), "上游节点不可用") || strings.Contains(err.Error(), "502") || strings.Contains(err.Error(), "503") || strings.Contains(err.Error(), "timeout") {
		return webshareProbeResult{OK: false, Error: err.Error()}
	}

	// Fallback: official Webshare IPv4 echo endpoint
	body2, ms2, err2 := httpsGetViaUpstreamProxy(spec, "ipv4.webshare.io", "/", cliProxy, 10*time.Second)
	if err2 != nil {
		return webshareProbeResult{OK: false, Error: err2.Error()}
	}
	ip2 := strings.TrimSpace(body2)
	if parsed := net.ParseIP(ip2); parsed == nil || parsed.To4() == nil {
		return webshareProbeResult{OK: false, Error: "未返回有效 IPv4 出口地址"}
	}
	return webshareProbeResult{
		OK:          true,
		ExitIP:      ip2,
		CountryCode: "US",
		Region:      "United States",
		Org:         "Webshare US",
		LatencyMs:   ms2,
	}
}

type allocatedUSProxyResult struct {
	Enabled   bool               `json:"enabled"`
	OK        bool               `json:"ok"`
	Proxy     *UpstreamProxySpec `json:"proxy,omitempty"`
	LatencyMs int64              `json:"latency_ms,omitempty"`
	Attempts  int                `json:"attempts,omitempty"`
	Error     string             `json:"error,omitempty"`
}

// allocateUniqueUSProxyLocal allocates a LIVE, US-only, globally deduplicated Webshare proxy directly from Go.
func allocateUniqueUSProxyLocal(vault *LocalVault, sessionID, accountEmail, cliProxy string, recordUsage bool, probeFn func(*UpstreamProxySpec, string) webshareProbeResult) allocatedUSProxyResult {
	if vault == nil {
		return allocatedUSProxyResult{Enabled: false, OK: true}
	}
	cfg := vault.GetProxyConfigSecret()
	if !cfg.Enabled || cfg.ProxyUsername == "" || cfg.ProxyPassword == "" {
		return allocatedUSProxyResult{Enabled: false, OK: true}
	}
	if probeFn == nil {
		probeFn = probeWebshareSlotLocal
	}

	lastErr := "暂无可用美国去重节点"
	if cfg.Mode == "direct" && cfg.APIKey != "" {
		usedMap := map[string]bool{}
		for _, r := range vault.ListUsedProxyIPs(50000) {
			usedMap[r.ExitIP] = true
		}
		for page := 1; page <= 5; page++ {
			items, err := fetchWebshareDirectUSListLocal(cfg.APIKey, page, cliProxy)
			if err != nil || len(items) == 0 {
				break
			}
			for _, it := range items {
				ip := strings.TrimSpace(it.ProxyAddress)
				if !it.Valid || !strings.EqualFold(it.CountryCode, "US") || ip == "" || it.Port <= 0 || usedMap[ip] {
					continue
				}
				u := it.Username
				if u == "" {
					u = cfg.ProxyUsername
				}
				p := it.Password
				if p == "" {
					p = cfg.ProxyPassword
				}
				spec := &UpstreamProxySpec{
					Provider:    "webshare",
					Host:        ip,
					Port:        it.Port,
					Username:    u,
					Password:    p,
					CountryCode: "US",
					Slot:        fmt.Sprintf("%s:%d", ip, it.Port),
				}
				pr := probeFn(spec, cliProxy)
				if !pr.OK || pr.CountryCode != "US" {
					lastErr = pr.Error
					continue
				}
				spec.ExitIP = pr.ExitIP
				spec.Region = pr.Region
				spec.Org = pr.Org
				if recordUsage {
					okRes, _, _ := vault.ReserveUniqueExitIP(UsedProxyIPRecord{
						ExitIP:       pr.ExitIP,
						ProxySlot:    spec.Slot,
						CountryCode:  "US",
						Region:       pr.Region,
						Org:          pr.Org,
						SessionID:    sessionID,
						AccountEmail: accountEmail,
					})
					if !okRes {
						usedMap[pr.ExitIP] = true
						lastErr = fmt.Sprintf("出口 IP %s 已使用，已自动去重跳过", pr.ExitIP)
						continue
					}
				}
				return allocatedUSProxyResult{Enabled: true, OK: true, Proxy: spec, LatencyMs: pr.LatencyMs, Attempts: 1}
			}
			if len(items) < 100 {
				break
			}
		}
		return allocatedUSProxyResult{Enabled: true, OK: false, Error: "Webshare 美国静态 IP 池均已用尽或离线: " + lastErr}
	}

	// Backbone residential US mode: atomic unique slot + live US exit-IP probe + atomic UNIQUE exit_ip reservation!
	for attempt := 1; attempt <= 12; attempt++ {
		slotNum := vault.NextProxySlot()
		slotLabel := fmt.Sprintf("US-%d", slotNum)
		spec := &UpstreamProxySpec{
			Provider:    "webshare",
			Host:        webshareBackboneHost,
			Port:        webshareBackbonePort,
			Username:    cfg.ProxyUsername + "-" + slotLabel,
			Password:    cfg.ProxyPassword,
			CountryCode: "US",
			Slot:        slotLabel,
		}
		pr := probeFn(spec, cliProxy)
		if !pr.OK {
			lastErr = slotLabel + ": " + pr.Error
			continue
		}
		if pr.CountryCode != "US" {
			lastErr = fmt.Sprintf("%s: 非美国出口 (%s)", slotLabel, pr.CountryCode)
			continue
		}
		spec.ExitIP = pr.ExitIP
		spec.Region = pr.Region
		spec.Org = pr.Org
		if recordUsage {
			okRes, _, _ := vault.ReserveUniqueExitIP(UsedProxyIPRecord{
				ExitIP:       pr.ExitIP,
				ProxySlot:    slotLabel,
				CountryCode:  "US",
				Region:       pr.Region,
				Org:          pr.Org,
				SessionID:    sessionID,
				AccountEmail: accountEmail,
			})
			if !okRes {
				lastErr = fmt.Sprintf("%s 出口 IP %s 与历史/并发窗口重复，已自动换线去重", slotLabel, pr.ExitIP)
				continue
			}
		}
		return allocatedUSProxyResult{
			Enabled:   true,
			OK:        true,
			Proxy:     spec,
			LatencyMs: pr.LatencyMs,
			Attempts:  attempt,
		}
	}
	return allocatedUSProxyResult{
		Enabled: true,
		OK:      false,
		Error:   "连续尝试 12 个 Webshare 美国住宅槽位均未获取到新的唯一美国 IP（" + lastErr + "）",
	}
}

// allocateCustomPoolProxyLocal allocates a live, deduplicated proxy from the user's DPAPI-encrypted custom HTTP/SOCKS5 IP list.
func allocateCustomPoolProxyLocal(vault *LocalVault, sessionID, accountEmail, cliProxy string, recordUsage bool, probeFn func(*UpstreamProxySpec, string) webshareProbeResult) allocatedUSProxyResult {
	if vault == nil {
		return allocatedUSProxyResult{Enabled: false, OK: true}
	}
	cfg := vault.GetProxyConfigSecret()
	if !cfg.Enabled || len(cfg.CustomProxies) == 0 {
		return allocatedUSProxyResult{Enabled: false, OK: true}
	}
	if probeFn == nil {
		probeFn = func(spec *UpstreamProxySpec, cp string) webshareProbeResult {
			return probeCustomProxyLocal(spec, cp, 8*time.Second)
		}
	}

	total := len(cfg.CustomProxies)
	maxTry := total
	if maxTry > 20 {
		maxTry = 20
	}
	lastErr := "自定义代理池暂无可用节点"
	for attempt := 1; attempt <= maxTry; attempt++ {
		idx := vault.NextCustomProxyIndex(total)
		raw := cfg.CustomProxies[idx]
		spec, err := parseDirectProxySpec(raw)
		if err != nil {
			lastErr = err.Error()
			continue
		}
		pr := probeFn(spec, cliProxy)
		if !pr.OK {
			lastErr = fmt.Sprintf("%s:%d 不可达: %s", spec.Host, spec.Port, pr.Error)
			continue
		}
		spec.ExitIP = pr.ExitIP
		spec.CountryCode = pr.CountryCode
		spec.Region = pr.Region
		spec.Org = pr.Org
		if recordUsage {
			okRes, _, _ := vault.ReserveUniqueExitIP(UsedProxyIPRecord{
				ExitIP:       pr.ExitIP,
				ProxySlot:    spec.Slot,
				CountryCode:  pr.CountryCode,
				Region:       pr.Region,
				Org:          pr.Org,
				SessionID:    sessionID,
				AccountEmail: accountEmail,
			})
			if !okRes {
				lastErr = fmt.Sprintf("出口 IP %s 已使用，已自动去重跳过", pr.ExitIP)
				continue
			}
		}
		return allocatedUSProxyResult{
			Enabled:   true,
			OK:        true,
			Proxy:     spec,
			LatencyMs: pr.LatencyMs,
			Attempts:  attempt,
		}
	}
	return allocatedUSProxyResult{
		Enabled: true,
		OK:      false,
		Error:   "自定义代理 IP 池未找到新的可用去重节点（" + lastErr + "）",
	}
}

// allocateSessionProxyLocal chooses between custom proxy IP pool and Webshare US pool based on user config.
func allocateSessionProxyLocal(vault *LocalVault, sessionID, accountEmail, cliProxy string, recordUsage bool) allocatedUSProxyResult {
	if vault == nil {
		return allocatedUSProxyResult{Enabled: false, OK: true}
	}
	cfg := vault.GetProxyConfigSecret()
	if !cfg.Enabled {
		return allocatedUSProxyResult{Enabled: false, OK: true}
	}
	hasCustom := len(cfg.CustomProxies) > 0
	hasWS := cfg.ProxyUsername != "" && cfg.ProxyPassword != ""
	switch cfg.ProxySource {
	case "custom":
		if hasCustom {
			return allocateCustomPoolProxyLocal(vault, sessionID, accountEmail, cliProxy, recordUsage, nil)
		}
		return allocatedUSProxyResult{Enabled: false, OK: true}
	case "webshare":
		if hasWS {
			return allocateUniqueUSProxyLocal(vault, sessionID, accountEmail, cliProxy, recordUsage, nil)
		}
		return allocatedUSProxyResult{Enabled: false, OK: true}
	default: // "auto": prefer custom proxy pool when configured, otherwise Webshare US pool
		if hasCustom {
			return allocateCustomPoolProxyLocal(vault, sessionID, accountEmail, cliProxy, recordUsage, nil)
		}
		if hasWS {
			return allocateUniqueUSProxyLocal(vault, sessionID, accountEmail, cliProxy, recordUsage, nil)
		}
		return allocatedUSProxyResult{Enabled: false, OK: true}
	}
}

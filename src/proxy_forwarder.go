//go:build windows

package main

import (
	"bufio"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"
)

const hkeyCurrentUser = 0x80000001

// UpstreamProxySpec holds an upstream HTTP/SOCKS5 proxy (Webshare or user direct custom IP) allocated for ONE session.
// Credentials remain strictly in Go RAM and are wiped on session close/cancel/timeout.
type UpstreamProxySpec struct {
	Provider    string `json:"provider"`
	Scheme      string `json:"scheme,omitempty"` // http|socks5 (defaults to http)
	Host        string `json:"host"`
	Port        int    `json:"port"`
	Username    string `json:"username"`
	Password    string `json:"password"`
	ExitIP      string `json:"exit_ip,omitempty"`
	CountryCode string `json:"country_code,omitempty"`
	Region      string `json:"region,omitempty"`
	Org         string `json:"org,omitempty"`
	Slot        string `json:"slot,omitempty"`
}

func (u *UpstreamProxySpec) Wipe() {
	if u == nil {
		return
	}
	u.Username = ""
	u.Password = ""
}

func isPublicIPv4(ip net.IP) bool {
	v4 := ip.To4()
	if v4 == nil {
		return false
	}
	if v4.IsLoopback() || v4.IsPrivate() || v4.IsLinkLocalUnicast() || v4.IsLinkLocalMulticast() || v4.IsMulticast() || v4.IsUnspecified() {
		return false
	}
	// Block CGNAT 100.64.0.0/10 and 0.0.0.0/8
	if v4[0] == 0 || (v4[0] == 100 && v4[1] >= 64 && v4[1] <= 127) {
		return false
	}
	return true
}

func isBlockedMetadataOrMulticastIP(ip net.IP) bool {
	if ip == nil {
		return false
	}
	if ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified() {
		return true
	}
	if v4 := ip.To4(); v4 != nil && v4[0] == 0 {
		return true
	}
	return false
}

// parseDirectProxySpec parses any user-supplied direct proxy string into a validated custom UpstreamProxySpec.
// Supported formats:
//   - ip:port
//   - ip:port:user:pass
//   - user:pass@ip:port
//   - http://[user:pass@]host:port
//   - https://[user:pass@]host:port
//   - socks5://[user:pass@]host:port
//   - socks5h://[user:pass@]host:port
func parseDirectProxySpec(raw string) (*UpstreamProxySpec, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return nil, fmt.Errorf("代理地址不能为空")
	}
	if len(s) > 512 || hasControlOrSpace(s) {
		return nil, fmt.Errorf("代理地址过长或包含非法空白/控制字符")
	}

	scheme := "http"
	var host, user, pass string
	var port int

	if strings.Contains(s, "://") {
		u, err := url.Parse(s)
		if err != nil {
			return nil, fmt.Errorf("代理 URL 格式无效: %v", err)
		}
		sc := strings.ToLower(strings.TrimSpace(u.Scheme))
		switch sc {
		case "http", "https":
			scheme = "http"
		case "socks5", "socks5h":
			scheme = "socks5"
		default:
			return nil, fmt.Errorf("不支持的代理协议 %q（仅支持 http / https / socks5 / socks5h）", sc)
		}
		host = strings.TrimSpace(u.Hostname())
		p, err := strconv.Atoi(strings.TrimSpace(u.Port()))
		if err != nil || p < 1 || p > 65535 {
			return nil, fmt.Errorf("代理端口无效（需为 1-65535）")
		}
		port = p
		if u.User != nil {
			user = u.User.Username()
			pass, _ = u.User.Password()
		}
	} else if strings.Contains(s, "@") {
		// user:pass@host:port
		u, err := url.Parse("http://" + s)
		if err != nil {
			return nil, fmt.Errorf("代理格式无效（示例：user:pass@1.2.3.4:8080）")
		}
		host = strings.TrimSpace(u.Hostname())
		p, err := strconv.Atoi(strings.TrimSpace(u.Port()))
		if err != nil || p < 1 || p > 65535 {
			return nil, fmt.Errorf("代理端口无效（需为 1-65535）")
		}
		port = p
		if u.User != nil {
			user = u.User.Username()
			pass, _ = u.User.Password()
		}
	} else if !strings.HasPrefix(s, "[") && strings.Count(s, ":") >= 3 {
		// host:port:user:pass (password may contain ':')
		parts := strings.SplitN(s, ":", 4)
		host = strings.TrimSpace(parts[0])
		p, err := strconv.Atoi(strings.TrimSpace(parts[1]))
		if err != nil || p < 1 || p > 65535 {
			return nil, fmt.Errorf("代理端口无效（格式应为 ip:port:user:pass）")
		}
		port = p
		user = parts[2]
		pass = parts[3]
	} else {
		// host:port (including [::1]:port)
		h, pStr, err := net.SplitHostPort(s)
		if err != nil {
			return nil, fmt.Errorf("代理格式无效，支持 ip:port、ip:port:user:pass、http://... 或 socks5://...")
		}
		p, err := strconv.Atoi(strings.TrimSpace(pStr))
		if err != nil || p < 1 || p > 65535 {
			return nil, fmt.Errorf("代理端口无效（需为 1-65535）")
		}
		host = strings.TrimSpace(h)
		port = p
	}

	spec := &UpstreamProxySpec{
		Provider:    "custom",
		Scheme:      scheme,
		Host:        strings.ToLower(host),
		Port:        port,
		Username:    user,
		Password:    pass,
		CountryCode: "DIRECT",
		Slot:        fmt.Sprintf("%s://%s:%d", scheme, strings.ToLower(host), port),
	}
	if err := validateUpstreamProxySpec(spec); err != nil {
		return nil, err
	}
	return spec, nil
}

// validateUpstreamProxySpec strictly enforces allowlist + anti-SSRF / anti-CRLF-injection guards.
// Supports both "webshare" (strict US residential allowlist) and "custom" (user direct HTTP/SOCKS5 IP).
func validateUpstreamProxySpec(spec *UpstreamProxySpec) error {
	if spec == nil {
		return nil
	}
	prov := strings.ToLower(strings.TrimSpace(spec.Provider))
	if prov != "webshare" && prov != "custom" {
		return fmt.Errorf("安全拦截：upstream_proxy 仅允许 webshare 或 custom 代理提供商")
	}

	scheme := strings.ToLower(strings.TrimSpace(spec.Scheme))
	if scheme == "" || scheme == "https" {
		scheme = "http"
	} else if scheme == "socks5h" {
		scheme = "socks5"
	}
	if scheme != "http" && scheme != "socks5" {
		return fmt.Errorf("upstream_proxy 协议无效: %q", spec.Scheme)
	}

	host := strings.ToLower(strings.TrimSpace(spec.Host))
	if host == "" || len(host) > 253 || hasControlOrSpace(host) {
		return fmt.Errorf("upstream_proxy 主机地址无效")
	}
	if spec.Port < 1 || spec.Port > 65535 {
		return fmt.Errorf("upstream_proxy 端口无效")
	}

	if prov == "webshare" {
		allowedHost := host == "p.webshare.io" || strings.HasSuffix(host, ".webshare.io")
		if !allowedHost {
			if parsedIP := net.ParseIP(host); parsedIP != nil && isPublicIPv4(parsedIP) {
				allowedHost = true
			}
		}
		if !allowedHost {
			return fmt.Errorf("安全拦截：upstream_proxy 主机 %q 不在允许列表（仅允许 *.webshare.io 或公网 IPv4）", host)
		}
		if spec.Username == "" || spec.Password == "" || len(spec.Username) > 128 || len(spec.Password) > 128 {
			return fmt.Errorf("upstream_proxy 认证凭据缺失或超长")
		}
		if hasControlOrSpace(spec.Username) || hasControlOrSpace(spec.Password) {
			return fmt.Errorf("upstream_proxy 凭据包含非法控制字符")
		}
		if spec.CountryCode != "" && !strings.EqualFold(strings.TrimSpace(spec.CountryCode), "US") {
			return fmt.Errorf("安全策略限制：仅允许使用美国（US）节点")
		}
		spec.Host = host
		spec.Provider = "webshare"
		spec.Scheme = "http"
		if spec.CountryCode == "" {
			spec.CountryCode = "US"
		}
		return nil
	}

	// prov == "custom": direct user-supplied HTTP / SOCKS5 proxy IP or hostname
	if parsedIP := net.ParseIP(host); parsedIP != nil {
		if isBlockedMetadataOrMulticastIP(parsedIP) {
			return fmt.Errorf("安全拦截：禁止连接云元数据或链路本地/组播地址 %q", host)
		}
	} else {
		// Basic hostname sanity check
		for i := 0; i < len(host); i++ {
			c := host[i]
			if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '.' || c == '-') {
				return fmt.Errorf("代理主机名包含非法字符: %q", host)
			}
		}
	}
	if len(spec.Username) > 256 || len(spec.Password) > 256 {
		return fmt.Errorf("代理认证凭据超长")
	}
	if hasControlOrSpace(spec.Username) || hasControlOrSpace(spec.Password) {
		return fmt.Errorf("代理凭据包含非法控制字符")
	}
	spec.Host = host
	spec.Provider = "custom"
	spec.Scheme = scheme
	if spec.CountryCode == "" {
		spec.CountryCode = "DIRECT"
	}
	if spec.Slot == "" {
		spec.Slot = fmt.Sprintf("%s://%s:%d", scheme, host, spec.Port)
	}
	return nil
}

func readHKCUString(subKey, valueName string) string {
	subPtr, err := syscall.UTF16PtrFromString(subKey)
	if err != nil {
		return ""
	}
	valPtr, err := syscall.UTF16PtrFromString(valueName)
	if err != nil {
		return ""
	}
	var hKey uintptr
	r1, _, _ := procRegOpenKeyExW.Call(
		uintptr(hkeyCurrentUser),
		uintptr(unsafe.Pointer(subPtr)),
		0,
		uintptr(keyRead),
		uintptr(unsafe.Pointer(&hKey)),
	)
	if r1 != 0 || hKey == 0 {
		return ""
	}
	defer procRegCloseKey.Call(hKey)
	var dataType uint32
	var bufSize uint32 = 1024
	buf := make([]uint16, bufSize/2)
	r2, _, _ := procRegQueryValueExW.Call(
		hKey,
		uintptr(unsafe.Pointer(valPtr)),
		0,
		uintptr(unsafe.Pointer(&dataType)),
		uintptr(unsafe.Pointer(&buf[0])),
		uintptr(unsafe.Pointer(&bufSize)),
	)
	if r2 != 0 || bufSize < 2 {
		return ""
	}
	return strings.TrimSpace(syscall.UTF16ToString(buf[:bufSize/2]))
}

func readHKCUDword(subKey, valueName string) (uint32, bool) {
	subPtr, err := syscall.UTF16PtrFromString(subKey)
	if err != nil {
		return 0, false
	}
	valPtr, err := syscall.UTF16PtrFromString(valueName)
	if err != nil {
		return 0, false
	}
	var hKey uintptr
	r1, _, _ := procRegOpenKeyExW.Call(
		uintptr(hkeyCurrentUser),
		uintptr(unsafe.Pointer(subPtr)),
		0,
		uintptr(keyRead),
		uintptr(unsafe.Pointer(&hKey)),
	)
	if r1 != 0 || hKey == 0 {
		return 0, false
	}
	defer procRegCloseKey.Call(hKey)
	var dataType uint32
	var val uint32
	var bufSize uint32 = 4
	r2, _, _ := procRegQueryValueExW.Call(
		hKey,
		uintptr(unsafe.Pointer(valPtr)),
		0,
		uintptr(unsafe.Pointer(&dataType)),
		uintptr(unsafe.Pointer(&val)),
		uintptr(unsafe.Pointer(&bufSize)),
	)
	if r2 != 0 {
		return 0, false
	}
	return val, true
}

func extractLoopbackAddr(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	// Handle Windows ProxyServer format: "http=127.0.0.1:7890;https=127.0.0.1:7890" or "127.0.0.1:7890"
	for _, seg := range strings.Split(s, ";") {
		seg = strings.TrimSpace(seg)
		if seg == "" {
			continue
		}
		if eq := strings.IndexByte(seg, '='); eq > 0 {
			prefix := strings.ToLower(strings.TrimSpace(seg[:eq]))
			if prefix != "http" && prefix != "https" {
				continue
			}
			seg = strings.TrimSpace(seg[eq+1:])
		}
		if !strings.Contains(seg, "://") {
			seg = "http://" + seg
		}
		u, err := url.Parse(seg)
		if err != nil {
			continue
		}
		h := strings.ToLower(u.Hostname())
		p, err := strconv.Atoi(u.Port())
		if err == nil && (h == "127.0.0.1" || h == "localhost") && p > 0 && p <= 65535 {
			return fmt.Sprintf("127.0.0.1:%d", p)
		}
	}
	return ""
}

// detectLocalChainProxy finds a local loopback HTTP proxy (CLI --proxy, Windows System Proxy, or env)
// used automatically when direct TCP access to p.webshare.io is blocked on mainland networks.
func detectLocalChainProxy(cliProxy string) string {
	if addr := extractLoopbackAddr(cliProxy); addr != "" {
		return addr
	}
	if en, ok := readHKCUDword(`Software\Microsoft\Windows\CurrentVersion\Internet Settings`, "ProxyEnable"); ok && en == 1 {
		if ps := readHKCUString(`Software\Microsoft\Windows\CurrentVersion\Internet Settings`, "ProxyServer"); ps != "" {
			if addr := extractLoopbackAddr(ps); addr != "" {
				return addr
			}
		}
	}
	for _, envKey := range []string{"HTTPS_PROXY", "HTTP_PROXY", "https_proxy", "http_proxy"} {
		if addr := extractLoopbackAddr(os.Getenv(envKey)); addr != "" {
			return addr
		}
	}
	return ""
}

type routeDecision struct {
	useChain  bool
	checkedAt time.Time
}

var (
	proxyRouteMu    sync.Mutex
	proxyRouteCache = map[string]routeDecision{}
)

// sessionProxyForwarder runs an exclusive loopback HTTP/CONNECT proxy on 127.0.0.1:<ephemeralPort>
// that transparently bridges ANY upstream HTTP/HTTPS or SOCKS5 proxy (with or without username/password,
// and auto-chaining via local system proxy when needed). Chrome sees a plain local proxy with
// ZERO authentication popups, ZERO extensions, and 100% isolated per-session exit IP!
type sessionProxyForwarder struct {
	ln           net.Listener
	localAddr    string
	scheme       string // "http" (default) | "socks5"
	upstreamHost string
	upstreamAddr string
	username     string
	password     string
	authHeader   string
	chainAddr    string
	mu           sync.Mutex
	closed       bool
}

func startSessionProxyForwarder(spec *UpstreamProxySpec, cliProxy string) (*sessionProxyForwarder, error) {
	if err := validateUpstreamProxySpec(spec); err != nil {
		return nil, err
	}
	ln, err := listenLoopbackExclusive(0)
	if err != nil {
		return nil, fmt.Errorf("启动本地认证代理转发监听失败: %v", err)
	}
	authHeader := ""
	if spec.Username != "" || spec.Password != "" {
		rawAuth := base64.StdEncoding.EncodeToString([]byte(spec.Username + ":" + spec.Password))
		authHeader = "Basic " + rawAuth
	}
	chainAddr := detectLocalChainProxy(cliProxy)
	// Never chain a loopback upstream proxy through another loopback proxy (avoids self-loop)
	if spec.Host == "127.0.0.1" || spec.Host == "localhost" || spec.Host == "::1" {
		chainAddr = ""
	}
	fwd := &sessionProxyForwarder{
		ln:           ln,
		localAddr:    ln.Addr().String(),
		scheme:       spec.Scheme,
		upstreamHost: spec.Host,
		upstreamAddr: net.JoinHostPort(spec.Host, strconv.Itoa(spec.Port)),
		username:     spec.Username,
		password:     spec.Password,
		authHeader:   authHeader,
		chainAddr:    chainAddr,
	}
	go fwd.serve()
	return fwd, nil
}

func (f *sessionProxyForwarder) LocalProxyURL() string {
	if f == nil || f.localAddr == "" {
		return ""
	}
	return "http://" + f.localAddr
}

func (f *sessionProxyForwarder) Close() {
	if f == nil {
		return
	}
	f.mu.Lock()
	if f.closed {
		f.mu.Unlock()
		return
	}
	f.closed = true
	f.authHeader = ""
	f.username = ""
	f.password = ""
	ln := f.ln
	f.ln = nil
	f.mu.Unlock()
	if ln != nil {
		_ = ln.Close()
	}
}

func (f *sessionProxyForwarder) getCreds() (closed bool, scheme, authHeader, user, pass string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	sc := f.scheme
	if sc == "" {
		sc = "http"
	}
	return f.closed, sc, f.authHeader, f.username, f.password
}

// dialTargetViaSOCKS5 performs RFC 1928 + RFC 1929 SOCKS5 CONNECT handshake over an established TCP connection
// to the upstream SOCKS5 proxy. Uses ATYP=DOMAINNAME for hostnames to avoid local DNS leaks (socks5h semantics).
func dialTargetViaSOCKS5(upConn net.Conn, targetHost string, targetPort int, user, pass string, timeout time.Duration) error {
	if targetPort < 1 || targetPort > 65535 {
		return fmt.Errorf("SOCKS5 目标端口无效: %d", targetPort)
	}
	_ = upConn.SetDeadline(time.Now().Add(timeout))
	defer func() { _ = upConn.SetDeadline(time.Time{}) }()

	var greet []byte
	if user != "" || pass != "" {
		greet = []byte{0x05, 0x02, 0x00, 0x02}
	} else {
		greet = []byte{0x05, 0x01, 0x00}
	}
	if _, err := upConn.Write(greet); err != nil {
		return fmt.Errorf("SOCKS5 握手发送失败: %v", err)
	}
	var methodResp [2]byte
	if _, err := io.ReadFull(upConn, methodResp[:]); err != nil {
		return fmt.Errorf("SOCKS5 握手响应失败: %v", err)
	}
	if methodResp[0] != 0x05 {
		return fmt.Errorf("上游非 SOCKS5 协议 (ver=%d)", methodResp[0])
	}
	switch methodResp[1] {
	case 0x00:
		// No authentication required
	case 0x02:
		// RFC 1929 username/password auth
		if len(user) > 255 || len(pass) > 255 {
			return fmt.Errorf("SOCKS5 账号密码超长 (>255)")
		}
		buf := make([]byte, 0, 3+len(user)+len(pass))
		buf = append(buf, 0x01, byte(len(user)))
		buf = append(buf, []byte(user)...)
		buf = append(buf, byte(len(pass)))
		buf = append(buf, []byte(pass)...)
		if _, err := upConn.Write(buf); err != nil {
			return fmt.Errorf("SOCKS5 鉴权发送失败: %v", err)
		}
		var authResp [2]byte
		if _, err := io.ReadFull(upConn, authResp[:]); err != nil {
			return fmt.Errorf("SOCKS5 鉴权响应失败: %v", err)
		}
		if authResp[1] != 0x00 {
			return fmt.Errorf("SOCKS5 用户名或密码认证失败 (status=%d)", authResp[1])
		}
	default:
		return fmt.Errorf("SOCKS5 代理不支持当前认证方式 (method=0x%02x)", methodResp[1])
	}

	req := make([]byte, 0, 7+len(targetHost))
	req = append(req, 0x05, 0x01, 0x00)
	if ip := net.ParseIP(targetHost); ip != nil {
		if v4 := ip.To4(); v4 != nil {
			req = append(req, 0x01)
			req = append(req, v4...)
		} else {
			req = append(req, 0x04)
			req = append(req, ip.To16()...)
		}
	} else {
		if len(targetHost) == 0 || len(targetHost) > 255 {
			return fmt.Errorf("SOCKS5 目标域名无效")
		}
		req = append(req, 0x03, byte(len(targetHost)))
		req = append(req, []byte(targetHost)...)
	}
	req = append(req, byte(targetPort>>8), byte(targetPort&0xff))
	if _, err := upConn.Write(req); err != nil {
		return fmt.Errorf("SOCKS5 CONNECT 发送失败: %v", err)
	}

	var repHdr [4]byte
	if _, err := io.ReadFull(upConn, repHdr[:]); err != nil {
		return fmt.Errorf("SOCKS5 CONNECT 响应读取失败: %v", err)
	}
	if repHdr[0] != 0x05 || repHdr[1] != 0x00 {
		return fmt.Errorf("SOCKS5 代理连接目标失败 (rep=0x%02x)", repHdr[1])
	}
	var skipLen int
	switch repHdr[3] {
	case 0x01:
		skipLen = 4 + 2
	case 0x04:
		skipLen = 16 + 2
	case 0x03:
		var dlen [1]byte
		if _, err := io.ReadFull(upConn, dlen[:]); err != nil {
			return err
		}
		skipLen = int(dlen[0]) + 2
	default:
		return fmt.Errorf("SOCKS5 返回未知地址类型 0x%02x", repHdr[3])
	}
	discard := make([]byte, skipLen)
	if _, err := io.ReadFull(upConn, discard); err != nil {
		return err
	}
	return nil
}

func splitTargetHostPort(hostPort string, defaultPort int) (string, int, error) {
	hp := strings.TrimSpace(hostPort)
	if hp == "" {
		return "", 0, fmt.Errorf("empty target host")
	}
	if h, pStr, err := net.SplitHostPort(hp); err == nil {
		p, err := strconv.Atoi(pStr)
		if err != nil || p < 1 || p > 65535 {
			return "", 0, fmt.Errorf("invalid port %q", pStr)
		}
		return h, p, nil
	}
	return strings.Trim(hp, "[]"), defaultPort, nil
}

func dialViaChain(chainAddr, upstreamAddr string, timeout time.Duration) (net.Conn, error) {
	conn, err := net.DialTimeout("tcp", chainAddr, timeout)
	if err != nil {
		return nil, err
	}
	_ = conn.SetDeadline(time.Now().Add(timeout))
	req := fmt.Sprintf("CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", upstreamAddr, upstreamAddr)
	if _, err := conn.Write([]byte(req)); err != nil {
		_ = conn.Close()
		return nil, err
	}
	br := bufio.NewReader(conn)
	statusLine, err := br.ReadString('\n')
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			_ = conn.Close()
			return nil, err
		}
		if line == "\r\n" || line == "\n" {
			break
		}
	}
	if !strings.Contains(statusLine, " 200") {
		_ = conn.Close()
		return nil, fmt.Errorf("chain proxy CONNECT rejected: %s", strings.TrimSpace(statusLine))
	}
	_ = conn.SetDeadline(time.Time{})
	return conn, nil
}

func (f *sessionProxyForwarder) dialUpstream() (net.Conn, error) {
	const dialTimeout = 10 * time.Second
	const directProbeTimeout = 2500 * time.Millisecond

	useChain := false
	cached := false
	if f.chainAddr != "" {
		proxyRouteMu.Lock()
		if dec, ok := proxyRouteCache[f.upstreamAddr]; ok && time.Since(dec.checkedAt) < 5*time.Minute {
			useChain = dec.useChain
			cached = true
		}
		proxyRouteMu.Unlock()
	}

	if cached && useChain && f.chainAddr != "" {
		return dialViaChain(f.chainAddr, f.upstreamAddr, dialTimeout)
	}

	// Try direct connection first (fast on overseas PCs; on China PCs falls back to local system proxy & caches!)
	directTimeout := dialTimeout
	if f.chainAddr != "" && !cached {
		directTimeout = directProbeTimeout
	}
	conn, err := net.DialTimeout("tcp", f.upstreamAddr, directTimeout)
	if err == nil {
		if f.chainAddr != "" {
			proxyRouteMu.Lock()
			proxyRouteCache[f.upstreamAddr] = routeDecision{useChain: false, checkedAt: time.Now()}
			proxyRouteMu.Unlock()
		}
		return conn, nil
	}

	if f.chainAddr != "" {
		c2, err2 := dialViaChain(f.chainAddr, f.upstreamAddr, dialTimeout)
		if err2 == nil {
			proxyRouteMu.Lock()
			proxyRouteCache[f.upstreamAddr] = routeDecision{useChain: true, checkedAt: time.Now()}
			proxyRouteMu.Unlock()
			return c2, nil
		}
		return nil, err2
	}
	return nil, err
}

func (f *sessionProxyForwarder) serve() {
	for {
		f.mu.Lock()
		ln := f.ln
		closed := f.closed
		f.mu.Unlock()
		if closed || ln == nil {
			return
		}
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		go f.handleConn(conn)
	}
}

func (f *sessionProxyForwarder) handleConn(clientConn net.Conn) {
	defer clientConn.Close()
	_ = clientConn.SetReadDeadline(time.Now().Add(30 * time.Second))
	br := bufio.NewReader(clientConn)
	req, err := http.ReadRequest(br)
	if err != nil {
		return
	}
	_ = clientConn.SetReadDeadline(time.Time{})

	closed, scheme, auth, user, pass := f.getCreds()
	if closed {
		_, _ = clientConn.Write([]byte("HTTP/1.1 503 Service Unavailable\r\nConnection: close\r\n\r\n"))
		return
	}

	upConn, err := f.dialUpstream()
	if err != nil {
		_, _ = clientConn.Write([]byte("HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n"))
		return
	}
	defer upConn.Close()

	if scheme == "socks5" {
		if strings.EqualFold(req.Method, http.MethodConnect) {
			tHost, tPort, err := splitTargetHostPort(req.Host, 443)
			if err != nil {
				_, _ = clientConn.Write([]byte("HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n"))
				return
			}
			if err := dialTargetViaSOCKS5(upConn, tHost, tPort, user, pass, 15*time.Second); err != nil {
				_, _ = clientConn.Write([]byte("HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n"))
				return
			}
			if _, err := clientConn.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n")); err != nil {
				return
			}
			var wg sync.WaitGroup
			wg.Add(2)
			go func() {
				defer wg.Done()
				_, _ = io.Copy(upConn, br)
				if tc, ok := upConn.(*net.TCPConn); ok {
					_ = tc.CloseWrite()
				}
			}()
			go func() {
				defer wg.Done()
				_, _ = io.Copy(clientConn, upConn)
				if tc, ok := clientConn.(*net.TCPConn); ok {
					_ = tc.CloseWrite()
				}
			}()
			wg.Wait()
			return
		}
		// Plain HTTP request forwarded through SOCKS5 tunnel
		hostPort := req.Host
		if hostPort == "" && req.URL != nil {
			hostPort = req.URL.Host
		}
		tHost, tPort, err := splitTargetHostPort(hostPort, 80)
		if err != nil {
			_, _ = clientConn.Write([]byte("HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n"))
			return
		}
		if err := dialTargetViaSOCKS5(upConn, tHost, tPort, user, pass, 15*time.Second); err != nil {
			_, _ = clientConn.Write([]byte("HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n"))
			return
		}
		req.Header.Del("Proxy-Connection")
		req.Header.Del("Proxy-Authorization")
		req.Header.Set("Connection", "close")
		req.RequestURI = ""
		if req.URL != nil {
			req.URL.Scheme = ""
			req.URL.Host = ""
		}
		if err := req.Write(upConn); err != nil {
			_, _ = clientConn.Write([]byte("HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n"))
			return
		}
		_, _ = io.Copy(clientConn, upConn)
		return
	}

	if strings.EqualFold(req.Method, http.MethodConnect) {
		target := req.Host
		if !strings.Contains(target, ":") {
			target += ":443"
		}
		_ = upConn.SetDeadline(time.Now().Add(15 * time.Second))
		var connectReq string
		if auth != "" {
			connectReq = fmt.Sprintf(
				"CONNECT %s HTTP/1.1\r\nHost: %s\r\nProxy-Authorization: %s\r\nProxy-Connection: Keep-Alive\r\n\r\n",
				target, target, auth,
			)
		} else {
			connectReq = fmt.Sprintf(
				"CONNECT %s HTTP/1.1\r\nHost: %s\r\nProxy-Connection: Keep-Alive\r\n\r\n",
				target, target,
			)
		}
		if _, err := upConn.Write([]byte(connectReq)); err != nil {
			_, _ = clientConn.Write([]byte("HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n"))
			return
		}
		upReader := bufio.NewReader(upConn)
		statusLine, err := upReader.ReadString('\n')
		if err != nil {
			_, _ = clientConn.Write([]byte("HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n"))
			return
		}
		for {
			line, err := upReader.ReadString('\n')
			if err != nil {
				_, _ = clientConn.Write([]byte("HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n"))
				return
			}
			if line == "\r\n" || line == "\n" {
				break
			}
		}
		_ = upConn.SetDeadline(time.Time{})
		if !strings.Contains(statusLine, " 200") {
			_, _ = clientConn.Write([]byte("HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n"))
			return
		}
		if _, err := clientConn.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n")); err != nil {
			return
		}

		// Pipe bidirectionally (draining any already-buffered bytes from both bufio.Readers!)
		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			_, _ = io.Copy(upConn, br)
			if tc, ok := upConn.(*net.TCPConn); ok {
				_ = tc.CloseWrite()
			}
		}()
		go func() {
			defer wg.Done()
			_, _ = io.Copy(clientConn, upReader)
			if tc, ok := clientConn.(*net.TCPConn); ok {
				_ = tc.CloseWrite()
			}
		}()
		wg.Wait()
		return
	}

	// Plain HTTP proxy forwarding (e.g. GET http://...)
	req.Header.Del("Proxy-Connection")
	if auth != "" {
		req.Header.Set("Proxy-Authorization", auth)
	} else {
		req.Header.Del("Proxy-Authorization")
	}
	req.Header.Set("Connection", "close")
	if err := req.WriteProxy(upConn); err != nil {
		_, _ = clientConn.Write([]byte("HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n"))
		return
	}
	_, _ = io.Copy(clientConn, upConn)
}

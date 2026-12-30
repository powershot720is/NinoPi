package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

var supportedLanguages = map[string]bool{
	"ru": true, "en": true, "zh": true, "es": true, "de": true,
	"fr": true, "pt": true, "it": true, "tr": true, "ja": true,
}

type VPNProfile struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	URI       string `json:"uri"`
	Protocol  string `json:"protocol"`
	Host      string `json:"host"`
	Port      int    `json:"port"`
	UUID      string `json:"uuid,omitempty"`
	Password  string `json:"password,omitempty"`
	Method    string `json:"method,omitempty"`
	Transport string `json:"transport"`
	Security  string `json:"security"`
	SNI       string `json:"sni,omitempty"`
	PBK       string `json:"pbk,omitempty"`
	SID       string `json:"sid,omitempty"`
	FP        string `json:"fp,omitempty"`
	Flow      string `json:"flow,omitempty"`
	Path      string `json:"path,omitempty"`
	Engine    string `json:"engine"`
	PingMS    int    `json:"ping_ms"`
	PingOK    bool   `json:"ping_ok"`
	AutoStart bool   `json:"auto_start"`
	Enabled   bool   `json:"enabled"`
}

type VPNSubscription struct {
	ID       string       `json:"id"`
	Name     string       `json:"name"`
	URL      string       `json:"url"`
	SyncedAt string       `json:"synced_at"`
	Status   string       `json:"status"`
	Nodes    []VPNProfile `json:"nodes"`
}

type RouteProfile struct {
	ID       string           `json:"id"`
	Name     string           `json:"name"`
	Final    string           `json:"final"`
	Direct   string           `json:"direct"`
	Proxy    string           `json:"proxy"`
	Block    string           `json:"block"`
	Advanced []map[string]any `json:"advanced"`
}

type VPNClientSettings struct {
	Engine          string `json:"engine"`
	RouteLAN        bool   `json:"route_lan"`
	DNSHijack       bool   `json:"dns_hijack"`
	RouteScope      string `json:"route_scope"`
	SocksPort       int    `json:"socks_port"`
	HTTPPort        int    `json:"http_port"`
	TProxyPort      int    `json:"tproxy_port"`
	DNSPort         int    `json:"dns_port"`
	DomainStrategy  string `json:"domain_strategy"`
	PrivateOutbound string `json:"private_outbound"`
	DNSServers      string `json:"dns_servers"`
	DNSQuery        string `json:"dns_query"`
	DomainResolver  string `json:"domain_resolver"`
	AutoDetectIface bool   `json:"auto_detect_iface"`
	TUNStack        string `json:"tun_stack"`
	TUNMTU          int    `json:"tun_mtu"`
	TUNStrictRoute  bool   `json:"tun_strict_route"`
}

type ZapretStrategy struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	Desc string `json:"desc"`
	Args string `json:"args"`
}

type ZapretConfig struct {
	Enabled          bool             `json:"enabled"`
	AutoStart        bool             `json:"auto_start"`
	ApplyFW          bool             `json:"apply_fw"`
	DisableIPv6      bool             `json:"disable_ipv6"`
	FilterICMP       bool             `json:"filter_icmp"`
	FlowOffload      string           `json:"flow_offload"`
	ModeFilter       string           `json:"mode_filter"`
	TCPPorts         string           `json:"tcp_ports"`
	UDPPorts         string           `json:"udp_ports"`
	ActiveStrategy   string           `json:"active_strategy"`
	Favorites        []string         `json:"favorites"`
	CustomStrategies []ZapretStrategy `json:"custom_strategies"`
	HostsUser        []string         `json:"hosts_user"`
	HostsExclude     []string         `json:"hosts_exclude"`
	IpsetUser        []string         `json:"ipset_user"`
}

type VPNClientStore struct {
	ManualProfiles  []VPNProfile      `json:"manual_profiles"`
	Subscriptions   []VPNSubscription `json:"subscriptions"`
	RouteProfiles   []RouteProfile    `json:"route_profiles"`
	ActiveRouteID   string            `json:"active_route_id"`
	ActiveProfileID string            `json:"active_profile_id"`
	Settings        VPNClientSettings `json:"settings"`
	Zapret          ZapretConfig      `json:"zapret"`
}

func defaultVPNClientStore() VPNClientStore {
	return VPNClientStore{
		ManualProfiles: []VPNProfile{},
		Subscriptions:  []VPNSubscription{},
		RouteProfiles: []RouteProfile{
			{
				ID:       "default",
				Name:     "Default",
				Final:    "proxy",
				Direct:   "domain_suffix:.ru\ndomain_suffix:.local",
				Proxy:    "",
				Block:    "",
				Advanced: []map[string]any{},
			},
		},
		ActiveRouteID: "default",
		Settings: VPNClientSettings{
			Engine:          "sing-box",
			RouteLAN:        false,
			DNSHijack:       true,
			RouteScope:      "shared",
			SocksPort:       10808,
			HTTPPort:        10809,
			TProxyPort:      12345,
			DNSPort:         1053,
			DomainStrategy:  "IPIfNonMatch",
			PrivateOutbound: "direct",
			DNSServers:      "1.1.1.1, 8.8.8.8",
			DNSQuery:        "UseIPv4",
			DomainResolver:  "dns-direct",
			AutoDetectIface: true,
			TUNStack:        "system",
			TUNMTU:          1500,
			TUNStrictRoute:  false,
		},
		Zapret: ZapretConfig{
			AutoStart:        false,
			ApplyFW:          true,
			DisableIPv6:      true,
			FilterICMP:       true,
			FlowOffload:      "donttouch",
			ModeFilter:       "hostlist",
			TCPPorts:         "80,443",
			UDPPorts:         "443",
			ActiveStrategy:   "general",
			Favorites:        []string{"general"},
			CustomStrategies: []ZapretStrategy{},
			HostsUser:        []string{},
			HostsExclude:     []string{},
			IpsetUser:        []string{},
		},
	}
}

func (s *Server) vpnStorePath() string {
	return filepath.Join(filepath.Dir(s.cfgPath), "vpn-client.json")
}

func (s *Server) loadVPNStoreLocked() VPNClientStore {
	st := defaultVPNClientStore()
	data, err := os.ReadFile(s.vpnStorePath())
	if err != nil {
		return st
	}
	if err := json.Unmarshal(data, &st); err != nil {
		return defaultVPNClientStore()
	}
	if st.ManualProfiles == nil {
		st.ManualProfiles = []VPNProfile{}
	}
	if st.Subscriptions == nil {
		st.Subscriptions = []VPNSubscription{}
	}
	if len(st.RouteProfiles) == 0 {
		st.RouteProfiles = defaultVPNClientStore().RouteProfiles
		st.ActiveRouteID = "default"
	}
	if st.ActiveRouteID == "" {
		st.ActiveRouteID = st.RouteProfiles[0].ID
	}
	if st.Settings.Engine == "" {
		st.Settings.Engine = "sing-box"
	}
	if st.Settings.SocksPort <= 0 {
		st.Settings.SocksPort = 10808
	}
	if st.Settings.HTTPPort <= 0 {
		st.Settings.HTTPPort = 10809
	}
	if st.Settings.TProxyPort <= 0 {
		st.Settings.TProxyPort = 12345
	}
	if st.Settings.DNSPort <= 0 {
		st.Settings.DNSPort = 1053
	}
	if st.Settings.TUNMTU <= 0 {
		st.Settings.TUNMTU = 1500
	}
	if st.Zapret.Favorites == nil {
		st.Zapret.Favorites = []string{}
	}
	if st.Zapret.CustomStrategies == nil {
		st.Zapret.CustomStrategies = []ZapretStrategy{}
	}
	if st.Zapret.HostsUser == nil {
		st.Zapret.HostsUser = []string{}
	}
	if st.Zapret.HostsExclude == nil {
		st.Zapret.HostsExclude = []string{}
	}
	if st.Zapret.IpsetUser == nil {
		st.Zapret.IpsetUser = []string{}
	}
	return st
}

func (s *Server) saveVPNStoreLocked(st VPNClientStore) error {
	p := s.vpnStorePath()
	if err := os.MkdirAll(filepath.Dir(p), 0700); err != nil {
		return err
	}
	b, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	tmp := p + ".tmp"
	if err := os.WriteFile(tmp, append(b, '\n'), 0600); err != nil {
		return err
	}
	return os.Rename(tmp, p)
}

func decodeBase64Flexible(s string) ([]byte, error) {
	s = strings.TrimSpace(s)
	s = strings.ReplaceAll(s, "\n", "")
	s = strings.ReplaceAll(s, "\r", "")
	for _, enc := range []*base64.Encoding{
		base64.StdEncoding,
		base64.RawStdEncoding,
		base64.URLEncoding,
		base64.RawURLEncoding,
	} {
		if b, err := enc.DecodeString(s); err == nil {
			return b, nil
		}
	}
	return nil, errors.New("invalid base64")
}

func newProfileID() string {
	id, err := randomHex(6)
	if err != nil {
		return strconv.FormatInt(time.Now().UnixNano(), 16)
	}
	return id
}

func parseVPNURI(rawURI, fallbackName string) (VPNProfile, error) {
	rawURI = strings.TrimSpace(rawURI)
	if rawURI == "" {
		return VPNProfile{}, errors.New("empty URI")
	}

	if strings.HasPrefix(strings.ToLower(rawURI), "vmess://") {
		payload, err := decodeBase64Flexible(rawURI[len("vmess://"):])
		if err != nil {
			return VPNProfile{}, errors.New("invalid vmess base64")
		}
		var m map[string]any
		if err := json.Unmarshal(payload, &m); err != nil {
			return VPNProfile{}, errors.New("invalid vmess json")
		}
		str := func(k string) string {
			if v, ok := m[k]; ok {
				return strings.TrimSpace(fmt.Sprint(v))
			}
			return ""
		}
		port, _ := strconv.Atoi(str("port"))
		host := str("add")
		if host == "" || port <= 0 {
			return VPNProfile{}, errors.New("vmess missing host/port")
		}
		name := str("ps")
		if name == "" {
			name = fallbackName
		}
		if name == "" {
			name = host
		}
		trans := str("net")
		if trans == "" {
			trans = "tcp"
		}
		sec := str("tls")
		if sec == "" {
			sec = "none"
		}
		return VPNProfile{
			ID:        newProfileID(),
			Name:      name,
			URI:       rawURI,
			Protocol:  "vmess",
			Host:      host,
			Port:      port,
			UUID:      str("id"),
			Transport: trans,
			Security:  sec,
			SNI:       str("sni"),
			Path:      str("path"),
			Engine:    "sing-box",
			Enabled:   true,
		}, nil
	}

	if strings.HasPrefix(strings.ToLower(rawURI), "ss://") {
		rest := rawURI[len("ss://"):]
		frag := ""
		if idx := strings.IndexByte(rest, '#'); idx >= 0 {
			frag, _ = url.QueryUnescape(rest[idx+1:])
			rest = rest[:idx]
		}
		method, pass, host := "", "", ""
		port := 0
		if at := strings.LastIndexByte(rest, '@'); at >= 0 {
			userinfo := rest[:at]
			hostPort := rest[at+1:]
			if q := strings.IndexByte(hostPort, '?'); q >= 0 {
				hostPort = hostPort[:q]
			}
			if dec, err := decodeBase64Flexible(userinfo); err == nil {
				userinfo = string(dec)
			}
			if col := strings.IndexByte(userinfo, ':'); col >= 0 {
				method = userinfo[:col]
				pass = userinfo[col+1:]
			}
			h, pStr, err := net.SplitHostPort(hostPort)
			if err != nil {
				return VPNProfile{}, errors.New("invalid ss host:port")
			}
			host = h
			port, _ = strconv.Atoi(pStr)
		} else {
			if q := strings.IndexByte(rest, '?'); q >= 0 {
				rest = rest[:q]
			}
			dec, err := decodeBase64Flexible(rest)
			if err != nil {
				return VPNProfile{}, errors.New("invalid ss base64")
			}
			s := string(dec)
			at := strings.LastIndexByte(s, '@')
			if at < 0 {
				return VPNProfile{}, errors.New("invalid ss format")
			}
			userinfo := s[:at]
			if col := strings.IndexByte(userinfo, ':'); col >= 0 {
				method = userinfo[:col]
				pass = userinfo[col+1:]
			}
			h, pStr, err := net.SplitHostPort(s[at+1:])
			if err != nil {
				return VPNProfile{}, errors.New("invalid ss host:port")
			}
			host = h
			port, _ = strconv.Atoi(pStr)
		}
		if host == "" || port <= 0 {
			return VPNProfile{}, errors.New("ss missing host/port")
		}
		name := strings.TrimSpace(frag)
		if name == "" {
			name = fallbackName
		}
		if name == "" {
			name = host
		}
		return VPNProfile{
			ID:        newProfileID(),
			Name:      name,
			URI:       rawURI,
			Protocol:  "shadowsocks",
			Host:      host,
			Port:      port,
			Method:    method,
			Password:  pass,
			Transport: "tcp",
			Security:  "none",
			Engine:    "sing-box",
			Enabled:   true,
		}, nil
	}

	u, err := url.Parse(rawURI)
	if err != nil {
		return VPNProfile{}, err
	}
	scheme := strings.ToLower(u.Scheme)
	proto := scheme
	switch scheme {
	case "vless", "trojan":
	case "hysteria2", "hy2":
		proto = "hysteria2"
	default:
		return VPNProfile{}, fmt.Errorf("unsupported scheme: %s", scheme)
	}
	host := u.Hostname()
	portStr := u.Port()
	port, _ := strconv.Atoi(portStr)
	if port <= 0 {
		port = 443
	}
	if host == "" {
		return VPNProfile{}, errors.New("missing host")
	}
	q := u.Query()
	trans := q.Get("type")
	if trans == "" {
		if proto == "hysteria2" {
			trans = "udp"
		} else {
			trans = "tcp"
		}
	}
	sec := q.Get("security")
	if sec == "" {
		if proto == "trojan" || proto == "hysteria2" {
			sec = "tls"
		} else {
			sec = "none"
		}
	}
	name := strings.TrimSpace(u.Fragment)
	if name == "" {
		name = strings.TrimSpace(fallbackName)
	}
	if name == "" {
		name = host
	}
	p := VPNProfile{
		ID:        newProfileID(),
		Name:      name,
		URI:       rawURI,
		Protocol:  proto,
		Host:      host,
		Port:      port,
		Transport: trans,
		Security:  sec,
		SNI:       q.Get("sni"),
		PBK:       q.Get("pbk"),
		SID:       q.Get("sid"),
		FP:        q.Get("fp"),
		Flow:      q.Get("flow"),
		Path:      q.Get("path"),
		Engine:    "sing-box",
		Enabled:   true,
	}
	if proto == "vless" {
		p.UUID = u.User.Username()
	} else {
		p.Password = u.User.Username()
		if pw, ok := u.User.Password(); ok && pw != "" {
			p.Password = u.User.Username() + ":" + pw
		}
	}
	return p, nil
}

func parseNodesFromText(text string) []VPNProfile {
	lines := strings.Split(text, "\n")
	out := make([]VPNProfile, 0)
	for _, ln := range lines {
		ln = strings.TrimSpace(ln)
		if ln == "" {
			continue
		}
		if p, err := parseVPNURI(ln, ""); err == nil {
			out = append(out, p)
		}
	}
	return out
}

func fetchSubscriptionNodes(rawURL string) ([]VPNProfile, error) {
	rawURL = strings.TrimSpace(rawURL)
	if strings.HasPrefix(strings.ToLower(rawURL), "happ://add/") {
		rawURL = strings.TrimSpace(rawURL[len("happ://add/"):])
	}
	if p, err := parseVPNURI(rawURL, ""); err == nil {
		return []VPNProfile{p}, nil
	}
	if strings.HasPrefix(rawURL, "http://") || strings.HasPrefix(rawURL, "https://") {
		client := &http.Client{Timeout: 15 * time.Second}
		req, err := http.NewRequest("GET", rawURL, nil)
		if err != nil {
			return nil, err
		}
		req.Header.Set("User-Agent", "v2rayNG/1.8.23")
		resp, err := client.Do(req)
		if err != nil {
			return nil, err
		}
		defer resp.Body.Close()
		if resp.StatusCode >= 400 {
			return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
		}
		body, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
		if err != nil {
			return nil, err
		}
		txt := strings.TrimSpace(string(body))
		nodes := parseNodesFromText(txt)
		if len(nodes) > 0 {
			return nodes, nil
		}
		if dec, err := decodeBase64Flexible(txt); err == nil {
			nodes = parseNodesFromText(string(dec))
		}
		if len(nodes) == 0 {
			return nil, errors.New("no supported VPN nodes found in subscription")
		}
		return nodes, nil
	}
	if dec, err := decodeBase64Flexible(rawURL); err == nil {
		nodes := parseNodesFromText(string(dec))
		if len(nodes) > 0 {
			return nodes, nil
		}
	}
	return nil, errors.New("unsupported subscription URL or format")
}

func tcpPingHost(host string, port int) (int, bool) {
	if host == "" || port <= 0 {
		return 0, false
	}
	t0 := time.Now()
	conn, err := net.DialTimeout("tcp", net.JoinHostPort(host, strconv.Itoa(port)), 3*time.Second)
	if err != nil {
		return 0, false
	}
	_ = conn.Close()
	ms := int(time.Since(t0).Milliseconds())
	if ms < 1 {
		ms = 1
	}
	return ms, true
}

func splitRuleEntries(raw string) (domains, suffixes, keywords, regexes, cidrs []string) {
	for _, ln := range strings.Split(raw, "\n") {
		s := strings.TrimSpace(ln)
		if s == "" || strings.HasPrefix(s, "#") {
			continue
		}
		low := strings.ToLower(s)
		switch {
		case strings.HasPrefix(low, "domain_suffix:"):
			suffixes = append(suffixes, strings.TrimSpace(s[len("domain_suffix:"):]))
		case strings.HasPrefix(low, "domain_keyword:"):
			keywords = append(keywords, strings.TrimSpace(s[len("domain_keyword:"):]))
		case strings.HasPrefix(low, "domain_regex:"):
			regexes = append(regexes, strings.TrimSpace(s[len("domain_regex:"):]))
		case strings.HasPrefix(low, "domain:"):
			domains = append(domains, strings.TrimSpace(s[len("domain:"):]))
		case strings.HasPrefix(low, "ip:"):
			v := strings.TrimSpace(s[len("ip:"):])
			if !strings.Contains(v, "/") && net.ParseIP(v) != nil {
				if net.ParseIP(v).To4() != nil {
					v += "/32"
				} else {
					v += "/128"
				}
			}
			cidrs = append(cidrs, v)
		case strings.Contains(s, "/"):
			if _, _, err := net.ParseCIDR(s); err == nil {
				cidrs = append(cidrs, s)
			}
		case net.ParseIP(s) != nil:
			if net.ParseIP(s).To4() != nil {
				cidrs = append(cidrs, s+"/32")
			} else {
				cidrs = append(cidrs, s+"/128")
			}
		default:
			domains = append(domains, s)
		}
	}
	return
}

func makeListRouteRule(outbound, raw string) []map[string]any {
	domains, suffixes, keywords, regexes, cidrs := splitRuleEntries(raw)
	if len(domains)+len(suffixes)+len(keywords)+len(regexes)+len(cidrs) == 0 {
		return nil
	}
	rule := map[string]any{}
	if outbound == "block" {
		rule["action"] = "reject"
	} else {
		rule["outbound"] = outbound
	}
	if len(domains) > 0 {
		rule["domain"] = domains
	}
	if len(suffixes) > 0 {
		rule["domain_suffix"] = suffixes
	}
	if len(keywords) > 0 {
		rule["domain_keyword"] = keywords
	}
	if len(regexes) > 0 {
		rule["domain_regex"] = regexes
	}
	if len(cidrs) > 0 {
		rule["ip_cidr"] = cidrs
	}
	return []map[string]any{rule}
}

func buildSingBoxConfig(p VPNProfile, rp RouteProfile, st VPNClientSettings) ([]byte, error) {
	if p.Host == "" || p.Port <= 0 {
		return nil, errors.New("profile missing host/port")
	}
	proxyOut := map[string]any{
		"tag":         "proxy",
		"server":      p.Host,
		"server_port": p.Port,
	}
	switch p.Protocol {
	case "vless":
		proxyOut["type"] = "vless"
		proxyOut["uuid"] = p.UUID
		if p.Flow != "" {
			proxyOut["flow"] = p.Flow
		}
	case "trojan":
		proxyOut["type"] = "trojan"
		proxyOut["password"] = p.Password
	case "shadowsocks":
		proxyOut["type"] = "shadowsocks"
		proxyOut["method"] = p.Method
		proxyOut["password"] = p.Password
	case "hysteria2":
		proxyOut["type"] = "hysteria2"
		proxyOut["password"] = p.Password
	case "vmess":
		proxyOut["type"] = "vmess"
		proxyOut["uuid"] = p.UUID
		proxyOut["security"] = "auto"
	default:
		return nil, fmt.Errorf("unsupported protocol for sing-box: %s", p.Protocol)
	}

	if p.Security == "tls" || p.Security == "reality" {
		tlsObj := map[string]any{"enabled": true}
		if p.SNI != "" {
			tlsObj["server_name"] = p.SNI
		}
		if p.FP != "" {
			tlsObj["utls"] = map[string]any{"enabled": true, "fingerprint": p.FP}
		}
		if p.Security == "reality" {
			tlsObj["reality"] = map[string]any{
				"enabled":    true,
				"public_key": p.PBK,
				"short_id":   p.SID,
			}
		}
		proxyOut["tls"] = tlsObj
	}

	switch p.Transport {
	case "ws":
		t := map[string]any{"type": "ws"}
		if p.Path != "" {
			t["path"] = p.Path
		}
		proxyOut["transport"] = t
	case "grpc":
		t := map[string]any{"type": "grpc"}
		if p.Path != "" {
			t["service_name"] = p.Path
		}
		proxyOut["transport"] = t
	case "httpupgrade":
		t := map[string]any{"type": "httpupgrade"}
		if p.Path != "" {
			t["path"] = p.Path
		}
		proxyOut["transport"] = t
	}

	socksPort := st.SocksPort
	if socksPort <= 0 {
		socksPort = 10808
	}
	httpPort := st.HTTPPort
	if httpPort <= 0 {
		httpPort = 10809
	}
	inbounds := []map[string]any{
		{
			"type":        "socks",
			"tag":         "socks-in",
			"listen":      "0.0.0.0",
			"listen_port": socksPort,
		},
		{
			"type":        "http",
			"tag":         "http-in",
			"listen":      "0.0.0.0",
			"listen_port": httpPort,
		},
	}
	if st.RouteLAN {
		stack := st.TUNStack
		if stack != "gvisor" && stack != "mixed" {
			stack = "system"
		}
		mtu := st.TUNMTU
		if mtu <= 0 {
			mtu = 1500
		}
		inbounds = append(inbounds, map[string]any{
			"type":           "tun",
			"tag":            "tun-in",
			"interface_name": "tun0",
			"address":        []string{"172.19.0.1/30"},
			"mtu":            mtu,
			"auto_route":     true,
			"strict_route":   st.TUNStrictRoute,
			"stack":          stack,
		})
	}

	rules := []map[string]any{}
	if st.RouteLAN {
		rules = append(rules, map[string]any{"action": "sniff"})
		if st.DNSHijack {
			rules = append(rules, map[string]any{"protocol": "dns", "action": "hijack-dns"})
		}
	}
	if st.PrivateOutbound == "block" {
		rules = append(rules, map[string]any{
			"ip_is_private": true,
			"action":        "reject",
		})
	} else if st.PrivateOutbound == "direct" || st.PrivateOutbound == "proxy" {
		rules = append(rules, map[string]any{
			"ip_is_private": true,
			"outbound":      st.PrivateOutbound,
		})
	}
	// Order matches src.rar: Block -> Direct -> Proxy -> Advanced
	rules = append(rules, makeListRouteRule("block", rp.Block)...)
	rules = append(rules, makeListRouteRule("direct", rp.Direct)...)
	rules = append(rules, makeListRouteRule("proxy", rp.Proxy)...)
	for _, adv := range rp.Advanced {
		if len(adv) > 0 {
			ruleCopy := map[string]any{}
			for k, v := range adv {
				if k == "name" {
					continue
				}
				ruleCopy[k] = v
			}
			// sing-box 1.13+/1.14 removed legacy "block" outbound in favor of action:"reject"
			if ob, ok := ruleCopy["outbound"].(string); ok && ob == "block" {
				delete(ruleCopy, "outbound")
				ruleCopy["action"] = "reject"
			}
			rules = append(rules, ruleCopy)
		}
	}

	finalOut := rp.Final
	if finalOut == "block" {
		rules = append(rules, map[string]any{"action": "reject"})
		finalOut = "direct"
	} else if finalOut != "direct" {
		finalOut = "proxy"
	}

	dnsList := []string{}
	for _, d := range strings.Split(st.DNSServers, ",") {
		d = strings.TrimSpace(d)
		if d != "" {
			dnsList = append(dnsList, d)
		}
	}
	dnsAddr := "1.1.1.1"
	if len(dnsList) > 0 {
		dnsAddr = dnsList[0]
	}
	dnsStrategy := ""
	switch st.DNSQuery {
	case "UseIPv4":
		dnsStrategy = "ipv4_only"
	case "UseIPv6":
		dnsStrategy = "ipv6_only"
	case "PreferIPv4":
		dnsStrategy = "prefer_ipv4"
	case "PreferIPv6":
		dnsStrategy = "prefer_ipv6"
	}
	dnsServers := []map[string]any{
		{
			"type":        "https",
			"tag":         "dns-remote",
			"server":      dnsAddr,
			"server_port": 443,
			"path":        "/dns-query",
			"detour":      "proxy",
		},
		{
			"type":        "udp",
			"tag":         "dns-direct",
			"server":      dnsAddr,
			"server_port": 53,
			"detour":      "direct",
		},
	}
	for i := 1; i < len(dnsList) && i < 4; i++ {
		dnsServers = append(dnsServers, map[string]any{
			"type":        "udp",
			"tag":         fmt.Sprintf("dns-direct-%d", i+1),
			"server":      dnsList[i],
			"server_port": 53,
			"detour":      "direct",
		})
	}
	dnsObj := map[string]any{
		"servers": dnsServers,
		"final":   "dns-remote",
	}
	if dnsStrategy != "" {
		dnsObj["strategy"] = dnsStrategy
	}
	defaultResolver := "dns-direct"
	if st.DomainResolver == "dns-remote" {
		defaultResolver = "dns-remote"
	}

	cfg := map[string]any{
		"log": map[string]any{"level": "warn"},
		"dns": dnsObj,
		"inbounds": inbounds,
		"outbounds": []map[string]any{
			proxyOut,
			{"type": "direct", "tag": "direct"},
		},
		"route": map[string]any{
			"auto_detect_interface":   st.AutoDetectIface,
			"default_domain_resolver": defaultResolver,
			"rules":                   rules,
			"final":                   finalOut,
		},
	}
	return json.MarshalIndent(cfg, "", "  ")
}

func (s *Server) connectVPNProfileLocked(st *VPNClientStore, p VPNProfile) error {
	var rp RouteProfile
	if len(st.RouteProfiles) > 0 {
		rp = st.RouteProfiles[0]
		for _, r := range st.RouteProfiles {
			if r.ID == st.ActiveRouteID {
				rp = r
				break
			}
		}
	}
	cfgBytes, err := buildSingBoxConfig(p, rp, st.Settings)
	if err != nil {
		return err
	}
	if err := os.MkdirAll("/etc/sing-box", 0700); err != nil {
		return err
	}
	if err := os.WriteFile("/etc/sing-box/config.json", append(cfgBytes, '\n'), 0600); err != nil {
		return err
	}
	if _, err := runCmd(20*time.Second, "/usr/local/sbin/r28s-vpnctl", "singbox-start"); err != nil {
		return err
	}
	st.ActiveProfileID = p.ID
	return s.saveVPNStoreLocked(*st)
}

func detectCmdVersion(bin string, args ...string) (bool, string) {
	path, err := exec.LookPath(bin)
	if err != nil || path == "" {
		return false, ""
	}
	out, err := runCmd(4*time.Second, bin, args...)
	if err != nil && len(out) == 0 {
		return true, "installed"
	}
	first := strings.TrimSpace(strings.Split(string(bytes.TrimSpace(out)), "\n")[0])
	if len(first) > 64 {
		first = first[:64]
	}
	return true, first
}

func (s *Server) handleVPNClientState(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	st := s.loadVPNStoreLocked()
	s.mu.Unlock()

	_, sbErr := runCmd(2*time.Second, "pgrep", "-x", "sing-box")
	sbRunning := sbErr == nil
	_, wgErr := runCmd(2*time.Second, "ip", "link", "show", "wg0")
	wgRunning := wgErr == nil
	_, awgErr := runCmd(2*time.Second, "ip", "link", "show", "awg0")
	awgRunning := awgErr == nil
	_, ovpnErr := runCmd(2*time.Second, "pgrep", "-x", "openvpn")
	ovpnRunning := ovpnErr == nil
	_, ocErr := runCmd(2*time.Second, "pgrep", "-x", "openconnect")
	ocRunning := ocErr == nil

	sbOK, sbVer := detectCmdVersion("sing-box", "version")
	wgOK, wgVer := detectCmdVersion("wg", "--version")
	awgOK, awgVer := detectCmdVersion("awg", "--version")
	ovpnOK, ovpnVer := detectCmdVersion("openvpn", "--version")
	ocOK, ocVer := detectCmdVersion("openconnect", "--version")
	nfqOK, nfqVer := detectCmdVersion("nfqws2", "--version")

	activeName := ""
	activeHost := ""
	if st.ActiveProfileID != "" {
		for _, p := range st.ManualProfiles {
			if p.ID == st.ActiveProfileID {
				activeName = p.Name
				activeHost = fmt.Sprintf("%s:%d", p.Host, p.Port)
				break
			}
		}
		if activeName == "" {
			for _, sub := range st.Subscriptions {
				for _, n := range sub.Nodes {
					if n.ID == st.ActiveProfileID {
						activeName = n.Name
						activeHost = fmt.Sprintf("%s:%d", n.Host, n.Port)
						break
					}
				}
			}
		}
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"store":       st,
		"running":     sbRunning,
		"active_name": activeName,
		"active_host": activeHost,
		"cores": []map[string]any{
			{"id": "sing-box", "name": "sing-box-extended (VLESS / Reality / Hysteria2 / XHTTP)", "installed": sbOK, "version": sbVer, "running": sbRunning},
			{"id": "wireguard", "name": "WireGuard", "installed": wgOK, "version": wgVer, "running": wgRunning},
			{"id": "amneziawg", "name": "AmneziaWG", "installed": awgOK, "version": awgVer, "running": awgRunning},
			{"id": "openvpn", "name": "OpenVPN", "installed": ovpnOK, "version": ovpnVer, "running": ovpnRunning},
			{"id": "openconnect", "name": "OpenConnect (AnyConnect / GP / Pulse / Fortinet)", "installed": ocOK, "version": ocVer, "running": ocRunning},
		},
		"zapret_installed": nfqOK,
		"zapret_version":   nfqVer,
	})
}

func (s *Server) handleVPNClientManual(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Action string `json:"action"`
		ID     string `json:"id"`
		Name   string `json:"name"`
		URI    string `json:"uri"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 64*1024)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid json"})
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	st := s.loadVPNStoreLocked()

	switch req.Action {
	case "add":
		p, err := parseVPNURI(req.URI, req.Name)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
			return
		}
		if strings.TrimSpace(req.Name) != "" {
			p.Name = strings.TrimSpace(req.Name)
		}
		st.ManualProfiles = append(st.ManualProfiles, p)
		if err := s.saveVPNStoreLocked(st); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "profile": p})
	case "edit":
		idx := -1
		for i := range st.ManualProfiles {
			if st.ManualProfiles[i].ID == req.ID {
				idx = i
				break
			}
		}
		if idx < 0 {
			writeJSON(w, http.StatusNotFound, map[string]any{"error": "profile not found"})
			return
		}
		p, err := parseVPNURI(req.URI, req.Name)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
			return
		}
		p.ID = st.ManualProfiles[idx].ID
		p.AutoStart = st.ManualProfiles[idx].AutoStart
		if strings.TrimSpace(req.Name) != "" {
			p.Name = strings.TrimSpace(req.Name)
		}
		st.ManualProfiles[idx] = p
		_ = s.saveVPNStoreLocked(st)
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "profile": p})
	case "duplicate":
		for _, p := range st.ManualProfiles {
			if p.ID == req.ID {
				cp := p
				cp.ID = newProfileID()
				cp.Name = p.Name + " (copy)"
				cp.AutoStart = false
				st.ManualProfiles = append(st.ManualProfiles, cp)
				_ = s.saveVPNStoreLocked(st)
				writeJSON(w, http.StatusOK, map[string]any{"ok": true, "profile": cp})
				return
			}
		}
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "profile not found"})
	case "remove":
		out := make([]VPNProfile, 0, len(st.ManualProfiles))
		for _, p := range st.ManualProfiles {
			if p.ID != req.ID {
				out = append(out, p)
			}
		}
		st.ManualProfiles = out
		if st.ActiveProfileID == req.ID {
			st.ActiveProfileID = ""
		}
		_ = s.saveVPNStoreLocked(st)
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	case "autostart":
		for i := range st.ManualProfiles {
			if st.ManualProfiles[i].ID == req.ID {
				st.ManualProfiles[i].AutoStart = !st.ManualProfiles[i].AutoStart
			} else {
				st.ManualProfiles[i].AutoStart = false
			}
		}
		_ = s.saveVPNStoreLocked(st)
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	case "ping":
		for i := range st.ManualProfiles {
			if st.ManualProfiles[i].ID == req.ID {
				ms, ok := tcpPingHost(st.ManualProfiles[i].Host, st.ManualProfiles[i].Port)
				st.ManualProfiles[i].PingMS = ms
				st.ManualProfiles[i].PingOK = ok
				_ = s.saveVPNStoreLocked(st)
				writeJSON(w, http.StatusOK, map[string]any{"ok": true, "ping_ms": ms, "ping_ok": ok})
				return
			}
		}
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "profile not found"})
	case "connect":
		for _, p := range st.ManualProfiles {
			if p.ID == req.ID {
				if err := s.connectVPNProfileLocked(&st, p); err != nil {
					writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
					return
				}
				writeJSON(w, http.StatusOK, map[string]any{"ok": true})
				return
			}
		}
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "profile not found"})
	case "disconnect":
		_, _ = runCmd(15*time.Second, "/usr/local/sbin/r28s-vpnctl", "singbox-stop")
		st.ActiveProfileID = ""
		_ = s.saveVPNStoreLocked(st)
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	default:
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "unknown action"})
	}
}

func (s *Server) handleVPNClientSub(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Action string `json:"action"`
		SubID  string `json:"sub_id"`
		NodeID string `json:"node_id"`
		Name   string `json:"name"`
		URL    string `json:"url"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 64*1024)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid json"})
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	st := s.loadVPNStoreLocked()

	switch req.Action {
	case "add":
		nodes, err := fetchSubscriptionNodes(req.URL)
		status := "active"
		if err != nil {
			status = "error: " + err.Error()
			nodes = []VPNProfile{}
		}
		name := strings.TrimSpace(req.Name)
		if name == "" {
			if u, e := url.Parse(req.URL); e == nil && u.Hostname() != "" {
				name = u.Hostname()
			} else {
				name = "Subscription"
			}
		}
		sub := VPNSubscription{
			ID:       newProfileID(),
			Name:     name,
			URL:      strings.TrimSpace(req.URL),
			SyncedAt: time.Now().UTC().Format("2006-01-02 15:04 UTC"),
			Status:   status,
			Nodes:    nodes,
		}
		st.Subscriptions = append(st.Subscriptions, sub)
		_ = s.saveVPNStoreLocked(st)
		writeJSON(w, http.StatusOK, map[string]any{"ok": err == nil, "subscription": sub, "error": func() string {
			if err != nil {
				return err.Error()
			}
			return ""
		}()})
	case "sync":
		for i := range st.Subscriptions {
			if st.Subscriptions[i].ID == req.SubID {
				nodes, err := fetchSubscriptionNodes(st.Subscriptions[i].URL)
				st.Subscriptions[i].SyncedAt = time.Now().UTC().Format("2006-01-02 15:04 UTC")
				if err != nil {
					st.Subscriptions[i].Status = "error: " + err.Error()
					_ = s.saveVPNStoreLocked(st)
					writeJSON(w, http.StatusBadGateway, map[string]any{"error": err.Error()})
					return
				}
				st.Subscriptions[i].Status = "active"
				st.Subscriptions[i].Nodes = nodes
				_ = s.saveVPNStoreLocked(st)
				writeJSON(w, http.StatusOK, map[string]any{"ok": true, "nodes": len(nodes)})
				return
			}
		}
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "subscription not found"})
	case "remove":
		out := make([]VPNSubscription, 0, len(st.Subscriptions))
		for _, sub := range st.Subscriptions {
			if sub.ID != req.SubID {
				out = append(out, sub)
			}
		}
		st.Subscriptions = out
		_ = s.saveVPNStoreLocked(st)
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	case "ping-node":
		for i := range st.Subscriptions {
			if st.Subscriptions[i].ID == req.SubID {
				for j := range st.Subscriptions[i].Nodes {
					if st.Subscriptions[i].Nodes[j].ID == req.NodeID {
						ms, ok := tcpPingHost(st.Subscriptions[i].Nodes[j].Host, st.Subscriptions[i].Nodes[j].Port)
						st.Subscriptions[i].Nodes[j].PingMS = ms
						st.Subscriptions[i].Nodes[j].PingOK = ok
						_ = s.saveVPNStoreLocked(st)
						writeJSON(w, http.StatusOK, map[string]any{"ok": true, "ping_ms": ms, "ping_ok": ok})
						return
					}
				}
			}
		}
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "node not found"})
	case "connect-node":
		for _, sub := range st.Subscriptions {
			if sub.ID == req.SubID {
				for _, n := range sub.Nodes {
					if n.ID == req.NodeID {
						if err := s.connectVPNProfileLocked(&st, n); err != nil {
							writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
							return
						}
						writeJSON(w, http.StatusOK, map[string]any{"ok": true})
						return
					}
				}
			}
		}
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "node not found"})
	case "disconnect":
		_, _ = runCmd(15*time.Second, "/usr/local/sbin/r28s-vpnctl", "singbox-stop")
		st.ActiveProfileID = ""
		_ = s.saveVPNStoreLocked(st)
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	default:
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "unknown action"})
	}
}

func (s *Server) handleVPNClientSettings(w http.ResponseWriter, r *http.Request) {
	var settings VPNClientSettings
	if err := json.NewDecoder(io.LimitReader(r.Body, 32*1024)).Decode(&settings); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid json"})
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	st := s.loadVPNStoreLocked()
	st.Settings = settings
	if err := s.saveVPNStoreLocked(st); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleVPNClientRoutes(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Action  string       `json:"action"`
		ID      string       `json:"id"`
		Name    string       `json:"name"`
		Profile RouteProfile `json:"profile"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 256*1024)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid json"})
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	st := s.loadVPNStoreLocked()

	switch req.Action {
	case "create":
		name := strings.TrimSpace(req.Name)
		if name == "" {
			name = "Profile"
		}
		rp := RouteProfile{
			ID:       newProfileID(),
			Name:     name,
			Final:    "proxy",
			Advanced: []map[string]any{},
		}
		st.RouteProfiles = append(st.RouteProfiles, rp)
		_ = s.saveVPNStoreLocked(st)
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "profile": rp})
	case "save":
		for i := range st.RouteProfiles {
			if st.RouteProfiles[i].ID == req.Profile.ID {
				if req.Profile.Advanced == nil {
					req.Profile.Advanced = []map[string]any{}
				}
				st.RouteProfiles[i] = req.Profile
				_ = s.saveVPNStoreLocked(st)
				writeJSON(w, http.StatusOK, map[string]any{"ok": true})
				return
			}
		}
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "route profile not found"})
	case "activate":
		for _, rp := range st.RouteProfiles {
			if rp.ID == req.ID {
				st.ActiveRouteID = rp.ID
				_ = s.saveVPNStoreLocked(st)
				writeJSON(w, http.StatusOK, map[string]any{"ok": true})
				return
			}
		}
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "route profile not found"})
	case "remove":
		if len(st.RouteProfiles) <= 1 {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "cannot delete last profile"})
			return
		}
		out := make([]RouteProfile, 0, len(st.RouteProfiles))
		for _, rp := range st.RouteProfiles {
			if rp.ID != req.ID {
				out = append(out, rp)
			}
		}
		st.RouteProfiles = out
		if st.ActiveRouteID == req.ID {
			st.ActiveRouteID = out[0].ID
		}
		_ = s.saveVPNStoreLocked(st)
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	default:
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "unknown action"})
	}
}

func (s *Server) handleVPNClientZapret(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Action   string         `json:"action"`
		Config   ZapretConfig   `json:"config"`
		Entry    string         `json:"entry"`
		List     string         `json:"list"`
		Strategy ZapretStrategy `json:"strategy"`
		ID       string         `json:"id"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 128*1024)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid json"})
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	st := s.loadVPNStoreLocked()

	removeStr := func(arr []string, target string) []string {
		out := make([]string, 0, len(arr))
		for _, v := range arr {
			if v != target {
				out = append(out, v)
			}
		}
		return out
	}

	switch req.Action {
	case "save-main":
		st.Zapret.AutoStart = req.Config.AutoStart
		st.Zapret.ApplyFW = req.Config.ApplyFW
		st.Zapret.DisableIPv6 = req.Config.DisableIPv6
		st.Zapret.FilterICMP = req.Config.FilterICMP
		st.Zapret.FlowOffload = req.Config.FlowOffload
		st.Zapret.TCPPorts = req.Config.TCPPorts
		st.Zapret.UDPPorts = req.Config.UDPPorts
	case "save-settings":
		st.Zapret.ModeFilter = req.Config.ModeFilter
	case "add-host":
		e := strings.TrimSpace(req.Entry)
		if e != "" {
			if req.List == "exclude" {
				st.Zapret.HostsExclude = append(removeStr(st.Zapret.HostsExclude, e), e)
			} else {
				st.Zapret.HostsUser = append(removeStr(st.Zapret.HostsUser, e), e)
			}
		}
	case "del-host":
		if req.List == "exclude" {
			st.Zapret.HostsExclude = removeStr(st.Zapret.HostsExclude, req.Entry)
		} else {
			st.Zapret.HostsUser = removeStr(st.Zapret.HostsUser, req.Entry)
		}
	case "add-ip":
		e := strings.TrimSpace(req.Entry)
		if e != "" {
			st.Zapret.IpsetUser = append(removeStr(st.Zapret.IpsetUser, e), e)
		}
	case "del-ip":
		st.Zapret.IpsetUser = removeStr(st.Zapret.IpsetUser, req.Entry)
	case "strat-select":
		st.Zapret.ActiveStrategy = req.ID
	case "strat-fav":
		found := false
		for _, f := range st.Zapret.Favorites {
			if f == req.ID {
				found = true
				break
			}
		}
		if found {
			st.Zapret.Favorites = removeStr(st.Zapret.Favorites, req.ID)
		} else {
			st.Zapret.Favorites = append(st.Zapret.Favorites, req.ID)
		}
	case "strat-create":
		cs := req.Strategy
		if strings.TrimSpace(cs.Name) == "" {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "strategy name required"})
			return
		}
		cs.ID = "custom-" + newProfileID()
		st.Zapret.CustomStrategies = append(st.Zapret.CustomStrategies, cs)
	case "strat-delete":
		out := make([]ZapretStrategy, 0, len(st.Zapret.CustomStrategies))
		for _, cs := range st.Zapret.CustomStrategies {
			if cs.ID != req.ID {
				out = append(out, cs)
			}
		}
		st.Zapret.CustomStrategies = out
	default:
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "unknown action"})
		return
	}
	if err := s.saveVPNStoreLocked(st); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	nfqOK, _ := detectCmdVersion("nfqws2", "--version")
	resp := map[string]any{"ok": true, "zapret": st.Zapret}
	if !nfqOK {
		resp["warning"] = "nfqws2 не установлен в образе R28S-OS — настройки сохранены, но движок не запущен"
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) startAutostartVPN() {
	time.Sleep(6 * time.Second)
	s.mu.Lock()
	defer s.mu.Unlock()
	st := s.loadVPNStoreLocked()
	if _, err := runCmd(2*time.Second, "pgrep", "-x", "sing-box"); err == nil {
		return
	}
	for _, p := range st.ManualProfiles {
		if p.AutoStart {
			log.Printf("autostarting VPN profile %q (%s:%d)", p.Name, p.Host, p.Port)
			if err := s.connectVPNProfileLocked(&st, p); err != nil {
				log.Printf("autostart VPN profile %q failed: %v", p.Name, err)
			}
			return
		}
	}
}

func (s *Server) readConfigMap() map[string]any {
	b, err := os.ReadFile(s.cfgPath)
	if err != nil {
		b, _ = os.ReadFile("/etc/r28s/config.default.json")
	}
	m := map[string]any{}
	if len(b) > 0 {
		_ = json.Unmarshal(b, &m)
	}
	return m
}

func (s *Server) handleLanguageGet(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	m := s.readConfigMap()
	s.mu.Unlock()
	lang := "ru"
	if v, ok := m["language"].(string); ok && supportedLanguages[v] {
		lang = v
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"language":  lang,
		"supported": []string{"ru", "en", "zh", "es", "de", "fr", "pt", "it", "tr", "ja"},
	})
}

func (s *Server) handleLanguagePost(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Language string `json:"language"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid json"})
		return
	}
	if !supportedLanguages[req.Language] {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "unsupported language"})
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	m := s.readConfigMap()
	m["language"] = req.Language
	if err := os.MkdirAll(filepath.Dir(s.cfgPath), 0700); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	pretty, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	tmp := s.cfgPath + ".tmp"
	if err := os.WriteFile(tmp, append(pretty, '\n'), 0600); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	if err := os.Rename(tmp, s.cfgPath); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "language": req.Language})
}

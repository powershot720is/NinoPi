package main

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const (
	maxAPKUploadBytes = 256 << 20 // 256 MiB
	maxCfgUploadBytes = 32 << 20  // 32 MiB
)

var (
	rePkgName   = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9._]{1,127}$`)
	reHostname  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9-]{0,62}$`)
	reIface     = regexp.MustCompile(`^[A-Za-z0-9._-]{1,20}$`)
	reHostOrIP  = regexp.MustCompile(`^[A-Za-z0-9.-]{1,128}$`)
	reMAC       = regexp.MustCompile(`^([0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}$`)
	reSafeText  = regexp.MustCompile(`^[A-Za-z0-9._:/@%+\-=, ]{1,128}$`)
	reImageName = regexp.MustCompile(`^[A-Za-z0-9._:/-]{1,160}$`)
	reKeyCode   = regexp.MustCompile(`^(HOME|BACK|APP_SWITCH|ENTER|DEL|POWER|WAKEUP|MENU|VOLUME_UP|VOLUME_DOWN|[0-9]{1,3})$`)
)

func isValidIPv4(s string) bool {
	ip := net.ParseIP(strings.TrimSpace(s))
	return ip != nil && ip.To4() != nil
}

func isValidCIDRorIPv4(s string) bool {
	s = strings.TrimSpace(s)
	if s == "" {
		return true
	}
	if _, _, err := net.ParseCIDR(s); err == nil {
		return true
	}
	return isValidIPv4(s)
}

func isValidPackage(s string) bool {
	return rePkgName.MatchString(s) && !strings.Contains(s, "..")
}

func runCmd(timeout time.Duration, name string, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	return cmd.CombinedOutput()
}

func runCmdStdin(timeout time.Duration, stdin string, name string, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Stdin = strings.NewReader(stdin)
	return cmd.CombinedOutput()
}

func runCmdStdout(timeout time.Duration, name string, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	var out, errBuf bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &errBuf
	if err := cmd.Run(); err != nil {
		return errBuf.Bytes(), err
	}
	return out.Bytes(), nil
}

func writeRawJSON(w http.ResponseWriter, status int, data []byte) {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || !json.Valid(trimmed) {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": string(trimmed)})
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_, _ = w.Write(trimmed)
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	ip := clientIPFromReq(r)
	if locked, mins := s.checkLoginLocked(ip); locked {
		writeJSON(w, http.StatusTooManyRequests, map[string]any{"error": fmt.Sprintf("Слишком много попыток входа. Повторите через %d мин.", mins)})
		return
	}
	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid json"})
		return
	}
	s.mu.Lock()
	a := s.auth
	s.mu.Unlock()
	gotHash := hashPassword(a.SaltHex, req.Password)
	userOK := subtle.ConstantTimeCompare([]byte(req.Username), []byte(a.Username)) == 1
	passOK := subtle.ConstantTimeCompare([]byte(gotHash), []byte(a.HashHex)) == 1
	if !userOK || !passOK {
		s.recordLoginFailure(ip)
		time.Sleep(300 * time.Millisecond)
		writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "invalid credentials"})
		return
	}
	s.recordLoginSuccess(ip)
	exp := time.Now().Add(sessionTTL).Unix()
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    s.signToken(a.Username, exp),
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   int(sessionTTL.Seconds()),
	})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "username": a.Username})
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		MaxAge:   -1,
	})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleMe(w http.ResponseWriter, r *http.Request) {
	if !s.isAuthed(r) {
		writeJSON(w, http.StatusUnauthorized, map[string]any{"authenticated": false})
		return
	}
	s.mu.Lock()
	u := s.auth.Username
	s.mu.Unlock()
	writeJSON(w, http.StatusOK, map[string]any{"authenticated": true, "username": u})
}

func (s *Server) handlePassword(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Current string `json:"current"`
		Next    string `json:"next"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid json"})
		return
	}
	if len(req.Next) < 6 {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "Пароль должен быть не короче 6 символов"})
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if subtle.ConstantTimeCompare([]byte(hashPassword(s.auth.SaltHex, req.Current)), []byte(s.auth.HashHex)) != 1 {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "Неверный текущий пароль"})
		return
	}
	salt, err := randomHex(16)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	s.auth.SaltHex = salt
	s.auth.HashHex = hashPassword(salt, req.Next)
	if err := saveAuth(s.authPath, s.auth); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleSysinfo(w http.ResponseWriter, r *http.Request) {
	out, err := runCmdStdout(10*time.Second, "/usr/local/sbin/r28s-sysinfo")
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": string(out)})
		return
	}
	writeRawJSON(w, http.StatusOK, out)
}

func (s *Server) handleLogs(w http.ResponseWriter, r *http.Request) {
	src := r.URL.Query().Get("source")
	allowed := map[string]string{
		"webui":    "/var/log/r28s/webui.err",
		"security": "/var/log/r28s/security.log",
		"hostapd":  "/var/log/r28s/hostapd.log",
		"netapply": "/var/log/r28s/netapply.log",
		"fwapply":  "/var/log/r28s/fwapply.log",
		"dnsmasq":  "/var/log/r28s/dnsmasq.log",
		"singbox":     "/var/log/r28s/sing-box.log",
		"openvpn":     "/var/log/r28s/openvpn.log",
		"openconnect": "/var/log/r28s/openconnect.log",
		"docker":   "/var/log/docker.log",
		"microg":   "/var/log/r28s/microg-install.log",
		"dmesg":    "__dmesg__",
	}
	path, ok := allowed[src]
	if !ok {
		path = "__dmesg__"
	}
	if path == "__dmesg__" {
		out, _ := runCmdStdout(5*time.Second, "dmesg")
		lines := strings.Split(string(out), "\n")
		if len(lines) > 160 {
			lines = lines[len(lines)-160:]
		}
		writeJSON(w, http.StatusOK, map[string]any{"source": "dmesg", "text": strings.Join(lines, "\n")})
		return
	}
	b, err := os.ReadFile(path)
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{"source": src, "text": "(лог пока пуст)"})
		return
	}
	lines := strings.Split(string(b), "\n")
	if len(lines) > 200 {
		lines = lines[len(lines)-200:]
	}
	writeJSON(w, http.StatusOK, map[string]any{"source": src, "text": strings.Join(lines, "\n")})
}

func (s *Server) handleConntrack(w http.ResponseWriter, r *http.Request) {
	out, err := runCmdStdout(5*time.Second, "conntrack", "-L")
	if err != nil {
		// Fallback to /proc/net/nf_conntrack
		if b, e2 := os.ReadFile("/proc/net/nf_conntrack"); e2 == nil {
			out = b
		}
	}
	lines := strings.Split(string(out), "\n")
	if len(lines) > 120 {
		lines = lines[:120]
	}
	writeJSON(w, http.StatusOK, map[string]any{"text": strings.Join(lines, "\n")})
}

func (s *Server) handleSystemAction(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Action  string `json:"action"`
		Service string `json:"service"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid json"})
		return
	}
	switch req.Action {
	case "reboot":
		go func() {
			time.Sleep(500 * time.Millisecond)
			_ = exec.Command("reboot").Run()
		}()
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "message": "Перезагрузка..."})
	case "poweroff":
		go func() {
			time.Sleep(500 * time.Millisecond)
			_ = exec.Command("poweroff").Run()
		}()
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "message": "Выключение..."})
	case "restart-service":
		allowedSvc := map[string]bool{
			"r28s-network": true, "r28s-firewall": true, "r28s-vpn-watch": true,
			"dnsmasq": true, "sshd": true, "chronyd": true, "docker": true,
		}
		if !allowedSvc[req.Service] {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "service not allowed"})
			return
		}
		out, err := runCmd(30*time.Second, "rc-service", req.Service, "restart")
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": string(out)})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	default:
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "unknown action"})
	}
}

func (s *Server) handleGetConfig(w http.ResponseWriter, r *http.Request) {
	b, err := os.ReadFile(s.cfgPath)
	if err != nil {
		b, err = os.ReadFile("/etc/r28s/config.default.json")
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "config missing"})
			return
		}
	}
	writeRawJSON(w, http.StatusOK, b)
}

func (s *Server) handleSaveConfig(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(io.LimitReader(r.Body, 256*1024))
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "read failed"})
		return
	}
	var cfg map[string]any
	if err := json.Unmarshal(body, &cfg); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid json"})
		return
	}
	if h, ok := cfg["hostname"].(string); ok && h != "" && !reHostname.MatchString(h) {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "Некорректный hostname"})
		return
	}
	for _, k := range []string{"wan_if", "lan_if", "wifi_if"} {
		if v, ok := cfg[k].(string); ok && v != "" && !reIface.MatchString(v) {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "Некорректный интерфейс: " + k})
			return
		}
	}
	for _, k := range []string{"lan_ip", "dhcp_start", "dhcp_end", "wan_gw"} {
		if v, ok := cfg[k].(string); ok && v != "" && !isValidIPv4(v) {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "Некорректный IPv4: " + k})
			return
		}
	}
	if v, ok := cfg["wan_ip"].(string); ok && !isValidCIDRorIPv4(v) {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "Некорректный wan_ip"})
		return
	}
	// Validate fine-grained Wi-Fi settings
	if v, ok := cfg["wifi_band"].(string); ok && v != "" && v != "2.4g" && v != "5g" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "Некорректный диапазон Wi-Fi (2.4g / 5g)"})
		return
	}
	if v, ok := cfg["wifi_standard"].(string); ok && v != "" {
		switch v {
		case "n", "ac", "ax", "legacy":
		default:
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "Некорректный стандарт Wi-Fi"})
			return
		}
	}
	if v, ok := cfg["wifi_width"].(float64); ok && v != 0 {
		switch int(v) {
		case 20, 40, 80, 160:
		default:
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "Некорректная ширина канала Wi-Fi"})
			return
		}
	}
	if v, ok := cfg["wifi_country"].(string); ok && v != "" {
		up := strings.ToUpper(strings.TrimSpace(v))
		if len(up) != 2 || !reHostname.MatchString(up) {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "Код страны Wi-Fi должен состоять из 2 символов"})
			return
		}
		cfg["wifi_country"] = up
	}
	if v, ok := cfg["wifi_security"].(string); ok && v != "" {
		switch v {
		case "open", "wpa2", "wpa2_wpa3", "wpa3":
		default:
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "Некорректный тип шифрования Wi-Fi"})
			return
		}
	}
	if v, ok := cfg["wifi_pmf"].(string); ok && v != "" {
		switch v {
		case "disabled", "optional", "required":
		default:
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "Некорректное значение PMF"})
			return
		}
	}
	if v, ok := cfg["wifi_mac_mode"].(string); ok && v != "" {
		switch v {
		case "disabled", "allow", "deny":
		default:
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "Некорректный режим MAC-фильтра"})
			return
		}
	}
	if rawList, ok := cfg["wifi_mac_list"].([]any); ok {
		clean := make([]string, 0, len(rawList))
		for _, item := range rawList {
			ms, _ := item.(string)
			ms = strings.TrimSpace(ms)
			if ms == "" {
				continue
			}
			if !reMAC.MatchString(ms) {
				writeJSON(w, http.StatusBadRequest, map[string]any{"error": "Некорректный MAC в фильтре: " + ms})
				return
			}
			clean = append(clean, strings.ToUpper(ms))
		}
		cfg["wifi_mac_list"] = clean
	}
	if v, ok := cfg["wifi_ssid"].(string); ok {
		if strings.ContainsAny(v, "\r\n") || len(v) > 32 {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "SSID должен быть не длиннее 32 байт и без переносов строк"})
			return
		}
	}
	if en, _ := cfg["wifi_enabled"].(bool); en {
		sec, _ := cfg["wifi_security"].(string)
		if sec == "" {
			sec = "wpa2"
		}
		pw, _ := cfg["wifi_pass"].(string)
		if sec != "open" && len(pw) < 8 {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "Пароль Wi-Fi должен быть не короче 8 символов"})
			return
		}
	}
	checkRange := func(key string, min, max int, label string) bool {
		if v, ok := cfg[key].(float64); ok {
			if int(v) < min || int(v) > max {
				writeJSON(w, http.StatusBadRequest, map[string]any{"error": fmt.Sprintf("%s: допустимо %d–%d", label, min, max)})
				return false
			}
		}
		return true
	}
	if !checkRange("wifi_channel", 0, 165, "Канал Wi-Fi") ||
		!checkRange("wifi_txpower", 0, 30, "Мощность Wi-Fi") ||
		!checkRange("wifi_max_sta", 1, 128, "Макс. клиентов Wi-Fi") ||
		!checkRange("wifi_beacon_int", 50, 1000, "Beacon interval") ||
		!checkRange("wifi_dtim", 1, 10, "DTIM") {
		return
	}
	if err := os.MkdirAll(filepath.Dir(s.cfgPath), 0700); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	pretty, _ := json.MarshalIndent(cfg, "", "  ")
	tmp := s.cfgPath + ".tmp"
	if err := os.WriteFile(tmp, append(pretty, '\n'), 0600); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	if err := os.Rename(tmp, s.cfgPath); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	out1, err1 := runCmd(30*time.Second, "/usr/local/sbin/r28s-netapply")
	out2, err2 := runCmd(20*time.Second, "/usr/local/sbin/r28s-fwapply")
	if err1 != nil || err2 != nil {
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":      true,
			"warning": strings.TrimSpace(string(out1) + "\n" + string(out2)),
		})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleAdblockGet(w http.ResponseWriter, r *http.Request) {
	out, err := runCmdStdout(10*time.Second, "/usr/local/sbin/r28s-adblock", "status")
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": string(out)})
		return
	}
	writeRawJSON(w, http.StatusOK, out)
}

func (s *Server) handleAdblockPost(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Action string `json:"action"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid json"})
		return
	}
	switch req.Action {
	case "enable", "disable", "update":
	default:
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid action"})
		return
	}
	out, err := runCmdStdout(90*time.Second, "/usr/local/sbin/r28s-adblock", req.Action)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": string(out)})
		return
	}
	writeRawJSON(w, http.StatusOK, out)
}

func (s *Server) handleVPNGet(w http.ResponseWriter, r *http.Request) {
	out, err := runCmdStdout(10*time.Second, "/usr/local/sbin/r28s-vpnctl", "status")
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": string(out)})
		return
	}
	writeRawJSON(w, http.StatusOK, out)
}

func (s *Server) handleVPNPost(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Action  string `json:"action"`
		Content string `json:"content"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 512*1024)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid json"})
		return
	}
	allowed := map[string]bool{
		"wg-save": true, "wg-up": true, "wg-down": true,
		"awg-save": true, "awg-up": true, "awg-down": true,
		"singbox-save": true, "singbox-start": true, "singbox-stop": true,
		"ovpn-save": true, "ovpn-start": true, "ovpn-stop": true,
		"oc-save": true, "oc-start": true, "oc-stop": true,
	}
	if !allowed[req.Action] {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid vpn action"})
		return
	}
	var (
		out []byte
		err error
	)
	if strings.HasSuffix(req.Action, "-save") {
		out, err = runCmdStdin(15*time.Second, req.Content, "/usr/local/sbin/r28s-vpnctl", req.Action)
	} else {
		out, err = runCmd(30*time.Second, "/usr/local/sbin/r28s-vpnctl", req.Action)
	}
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": strings.TrimSpace(string(out))})
		return
	}
	st, _ := runCmdStdout(10*time.Second, "/usr/local/sbin/r28s-vpnctl", "status")
	writeRawJSON(w, http.StatusOK, st)
}

func (s *Server) handleDockerStatus(w http.ResponseWriter, r *http.Request) {
	out, err := runCmdStdout(15*time.Second, "/usr/local/sbin/r28s-dockerctl", "status")
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": strings.TrimSpace(string(out))})
		return
	}
	writeRawJSON(w, http.StatusOK, out)
}

func (s *Server) handleDockerAction(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Action string `json:"action"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid json"})
		return
	}
	switch req.Action {
	case "start", "stop", "restart", "autostart-on", "autostart-off", "prune":
	default:
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid docker action"})
		return
	}
	out, err := runCmdStdout(60*time.Second, "/usr/local/sbin/r28s-dockerctl", req.Action)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": strings.TrimSpace(string(out))})
		return
	}
	writeRawJSON(w, http.StatusOK, out)
}

func (s *Server) handleAndroidStatus(w http.ResponseWriter, r *http.Request) {
	out, err := runCmdStdout(15*time.Second, "/usr/local/sbin/r28s-androidctl", "status")
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": string(out)})
		return
	}
	writeRawJSON(w, http.StatusOK, out)
}

func (s *Server) handleAndroidAction(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Action string `json:"action"`
		Image  string `json:"image"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid json"})
		return
	}
	args := []string{}
	timeout := 120 * time.Second
	switch req.Action {
	case "start":
		args = append(args, "start")
		if req.Image != "" {
			if !reImageName.MatchString(req.Image) {
				writeJSON(w, http.StatusBadRequest, map[string]any{"error": "Некорректное имя образа"})
				return
			}
			args = append(args, req.Image)
		}
		timeout = 5 * time.Minute
	case "stop", "restart", "reset":
		args = append(args, req.Action)
	case "install-microg":
		args = append(args, "install-microg")
		timeout = 4 * time.Minute
	default:
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid action"})
		return
	}
	out, err := runCmdStdout(timeout, "/usr/local/sbin/r28s-androidctl", args...)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": strings.TrimSpace(string(out))})
		return
	}
	writeRawJSON(w, http.StatusOK, out)
}

func (s *Server) handleAndroidAPKUpload(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxAPKUploadBytes)
	if err := r.ParseMultipartForm(16 << 20); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "Ошибка загрузки файла: " + err.Error()})
		return
	}
	file, header, err := r.FormFile("apk")
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "Не найден файл apk"})
		return
	}
	defer file.Close()

	if !strings.HasSuffix(strings.ToLower(header.Filename), ".apk") {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "Поддерживаются только файлы .apk"})
		return
	}
	tmpDir := "/var/lib/r28s/apks"
	_ = os.MkdirAll(tmpDir, 0700)
	tmpFile, err := os.CreateTemp(tmpDir, "upload-*.apk")
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	tmpPath := tmpFile.Name()
	defer os.Remove(tmpPath)

	if _, err := io.Copy(tmpFile, file); err != nil {
		tmpFile.Close()
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	tmpFile.Close()

	out, err := runCmd(3*time.Minute, "/usr/local/sbin/r28s-androidctl", "install-apk", tmpPath)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": strings.TrimSpace(string(out))})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "output": strings.TrimSpace(string(out))})
}

func (s *Server) handleAndroidApp(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Action  string `json:"action"`
		Package string `json:"package"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid json"})
		return
	}
	if !isValidPackage(req.Package) {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "Некорректное имя пакета"})
		return
	}
	var cmdArg string
	switch req.Action {
	case "launch":
		cmdArg = "launch-apk"
	case "uninstall":
		cmdArg = "uninstall-apk"
	default:
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid action"})
		return
	}
	out, err := runCmd(30*time.Second, "/usr/local/sbin/r28s-androidctl", cmdArg, req.Package)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": strings.TrimSpace(string(out))})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleAndroidScreen(w http.ResponseWriter, r *http.Request) {
	png, err := runCmdStdout(10*time.Second, "/usr/local/sbin/r28s-androidctl", "screencap")
	if err != nil || len(png) < 8 {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"error": "экран недоступен"})
		return
	}
	w.Header().Set("Content-Type", "image/png")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(png)
}

func (s *Server) handleAndroidInput(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Action string `json:"action"`
		X      int    `json:"x"`
		Y      int    `json:"y"`
		X2     int    `json:"x2"`
		Y2     int    `json:"y2"`
		Dur    int    `json:"dur"`
		Text   string `json:"text"`
		Key    string `json:"key"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid json"})
		return
	}
	var args []string
	switch req.Action {
	case "tap":
		if req.X < 0 || req.Y < 0 || req.X > 4096 || req.Y > 4096 {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid coords"})
			return
		}
		args = []string{"input", "tap", strconv.Itoa(req.X), strconv.Itoa(req.Y)}
	case "swipe":
		dur := req.Dur
		if dur <= 0 || dur > 5000 {
			dur = 250
		}
		args = []string{
			"input", "swipe",
			strconv.Itoa(req.X), strconv.Itoa(req.Y),
			strconv.Itoa(req.X2), strconv.Itoa(req.Y2),
			strconv.Itoa(dur),
		}
	case "text":
		if !reSafeText.MatchString(req.Text) {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "Разрешены только латиница, цифры и базовые символы"})
			return
		}
		args = []string{"input", "text", req.Text}
	case "key":
		if !reKeyCode.MatchString(req.Key) {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid key"})
			return
		}
		args = []string{"input", "key", req.Key}
	default:
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid input action"})
		return
	}
	out, err := runCmd(10*time.Second, "/usr/local/sbin/r28s-androidctl", args...)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": strings.TrimSpace(string(out))})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleAndroidRoute(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Enabled bool     `json:"enabled"`
		Mode    string   `json:"mode"`
		IPs     []string `json:"ips"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 8192)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid json"})
		return
	}
	if !req.Enabled {
		out, err := runCmdStdout(20*time.Second, "/usr/local/sbin/r28s-androidctl", "route-disable")
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": string(out)})
			return
		}
		writeRawJSON(w, http.StatusOK, out)
		return
	}
	mode := req.Mode
	if mode != "ips" {
		mode = "all"
	}
	cleanIPs := make([]string, 0, len(req.IPs))
	for _, raw := range req.IPs {
		ip := strings.TrimSpace(raw)
		if ip == "" {
			continue
		}
		if !isValidIPv4(ip) {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "Некорректный IP: " + ip})
			return
		}
		cleanIPs = append(cleanIPs, ip)
	}
	out, err := runCmdStdout(20*time.Second, "/usr/local/sbin/r28s-androidctl", "route-enable", mode, strings.Join(cleanIPs, ","))
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": string(out)})
		return
	}
	writeRawJSON(w, http.StatusOK, out)
}

func (s *Server) handleDiag(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Tool   string `json:"tool"`
		Target string `json:"target"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid json"})
		return
	}
	var (
		out []byte
		err error
	)
	switch req.Tool {
	case "ping":
		if !reHostOrIP.MatchString(req.Target) {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "Некорректный адрес"})
			return
		}
		out, err = runCmd(15*time.Second, "ping", "-c", "4", "-W", "2", req.Target)
	case "traceroute":
		if !reHostOrIP.MatchString(req.Target) {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "Некорректный адрес"})
			return
		}
		out, err = runCmd(25*time.Second, "mtr", "-r", "-c", "3", req.Target)
	case "dns":
		if !reHostOrIP.MatchString(req.Target) {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "Некорректный домен"})
			return
		}
		out, err = runCmd(10*time.Second, "dig", "+short", req.Target)
	case "wol":
		if !reMAC.MatchString(req.Target) {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "Некорректный MAC-адрес"})
			return
		}
		out, err = runCmd(5*time.Second, "busybox", "ether-wake", "-i", "br-lan", req.Target)
	case "lsusb":
		out, err = runCmd(10*time.Second, "sh", "-c", "lsusb -t 2>&1; echo '---'; lsusb 2>&1")
	case "lsblk":
		out, err = runCmd(10*time.Second, "lsblk", "-o", "NAME,SIZE,FSTYPE,MOUNTPOINT,MODEL,TRAN")
	case "dmesg_hw":
		out, err = runCmd(10*time.Second, "sh", "-c", "dmesg 2>&1 | grep -iE 'gmac|stmmac|mdio|phy|aic8800|sdio|mmc|usb|oom|error|fail' | tail -n 160")
	case "rc_status":
		out, err = runCmd(10*time.Second, "rc-status", "-a")
	case "ip_info":
		out, err = runCmd(10*time.Second, "sh", "-c", "ip -br addr 2>&1; echo '--- routes ---'; ip route 2>&1; echo '--- rules ---'; ip rule 2>&1")
	case "nft_rules":
		out, err = runCmd(10*time.Second, "sh", "-c", "nft list table inet r28s 2>&1 | head -n 160")
	case "singbox_check":
		out, err = runCmd(10*time.Second, "sh", "-c", "sing-box version 2>&1; echo '--- check ---'; if [ -s /etc/sing-box/config.json ]; then sing-box check -c /etc/sing-box/config.json 2>&1 && echo 'OK'; else echo 'config.json missing'; fi")
	case "vpn_status":
		out, err = runCmd(10*time.Second, "sh", "-c", "echo '--- lsmod ---'; lsmod 2>&1 | grep -E 'aic8800|amneziawg|wireguard' || echo '(none)'; echo '--- wg ---'; wg show 2>&1 || true; echo '--- awg ---'; awg show 2>&1 || true")
	case "mem_info":
		out, err = runCmd(10*time.Second, "sh", "-c", "free -m 2>&1; echo '--- swap ---'; cat /proc/swaps 2>&1; echo '--- ps ---'; ps aux 2>&1 | head -n 40 || ps 2>&1 | head -n 40")
	default:
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "unknown tool"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": err == nil, "output": string(out)})
}

func (s *Server) handleBackupExport(w http.ResponseWriter, r *http.Request) {
	data, err := runCmdStdout(30*time.Second, "/usr/local/sbin/r28s-backup", "export", "-")
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": string(data)})
		return
	}
	fname := fmt.Sprintf("r28s-backup-%s.tar.gz", time.Now().UTC().Format("20060102-150405"))
	w.Header().Set("Content-Type", "application/gzip")
	w.Header().Set("Content-Disposition", "attachment; filename=\""+fname+"\"")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(data)
}

func (s *Server) handleBackupRestore(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxCfgUploadBytes)
	if err := r.ParseMultipartForm(4 << 20); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	file, _, err := r.FormFile("backup")
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "Файл backup не найден"})
		return
	}
	defer file.Close()
	tmpFile, err := os.CreateTemp("/tmp", "r28s-restore-*.tar.gz")
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	tmpPath := tmpFile.Name()
	defer os.Remove(tmpPath)
	if _, err := io.Copy(tmpFile, file); err != nil {
		tmpFile.Close()
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	tmpFile.Close()
	out, err := runCmd(30*time.Second, "/usr/local/sbin/r28s-backup", "restore", tmpPath)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": strings.TrimSpace(string(out))})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

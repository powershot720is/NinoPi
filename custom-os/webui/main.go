package main

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"embed"
	"encoding/hex"
	"encoding/json"
	"flag"
	"io/fs"
	"log"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

//go:embed ui/*
var embeddedUI embed.FS

const (
	sessionCookieName = "r28s_session"
	sessionTTL        = 24 * time.Hour
	defaultUser       = "admin"
	defaultPass       = "r28s-admin"
)

type AuthStore struct {
	Username string `json:"username"`
	SaltHex  string `json:"salt_hex"`
	HashHex  string `json:"hash_hex"`
	Secret   string `json:"secret"`
}

type Server struct {
	cfgPath  string
	authPath string
	mu       sync.Mutex
	auth     AuthStore
	lg       *loginGuard
	mux      *http.ServeMux
}

func hashPassword(saltHex, password string) string {
	h := sha256.New()
	h.Write([]byte(saltHex))
	h.Write([]byte(":"))
	h.Write([]byte(password))
	return hex.EncodeToString(h.Sum(nil))
}

func randomHex(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

func loadOrInitAuth(path string) (AuthStore, error) {
	data, err := os.ReadFile(path)
	if err == nil {
		var a AuthStore
		if json.Unmarshal(data, &a) == nil && a.Username != "" && a.SaltHex != "" && a.HashHex != "" && a.Secret != "" {
			return a, nil
		}
	}
	salt, err := randomHex(16)
	if err != nil {
		return AuthStore{}, err
	}
	secret, err := randomHex(32)
	if err != nil {
		return AuthStore{}, err
	}
	a := AuthStore{
		Username: defaultUser,
		SaltHex:  salt,
		HashHex:  hashPassword(salt, defaultPass),
		Secret:   secret,
	}
	if err := saveAuth(path, a); err != nil {
		return AuthStore{}, err
	}
	return a, nil
}

func saveAuth(path string, a AuthStore) error {
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}
	b, err := json.MarshalIndent(a, "", "  ")
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, append(b, '\n'), 0600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func (s *Server) signToken(username string, expUnix int64) string {
	payload := username + "." + strconv.FormatInt(expUnix, 10)
	mac := hmac.New(sha256.New, []byte(s.auth.Secret))
	mac.Write([]byte(payload))
	return payload + "." + hex.EncodeToString(mac.Sum(nil))
}

func (s *Server) verifyToken(token string) bool {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return false
	}
	user, expStr, sigHex := parts[0], parts[1], parts[2]
	exp, err := strconv.ParseInt(expStr, 10, 64)
	if err != nil || time.Now().Unix() > exp {
		return false
	}
	s.mu.Lock()
	expectedUser := s.auth.Username
	secret := s.auth.Secret
	s.mu.Unlock()
	if subtle.ConstantTimeCompare([]byte(user), []byte(expectedUser)) != 1 {
		return false
	}
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(user + "." + expStr))
	want := hex.EncodeToString(mac.Sum(nil))
	return subtle.ConstantTimeCompare([]byte(sigHex), []byte(want)) == 1
}

func (s *Server) isAuthed(r *http.Request) bool {
	c, err := r.Cookie(sessionCookieName)
	if err != nil || c.Value == "" {
		return false
	}
	return s.verifyToken(c.Value)
}

func (s *Server) requireAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !s.isAuthed(r) {
			writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "unauthorized"})
			return
		}
		next(w, r)
	}
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func newServer(cfgPath, authPath string) (*Server, error) {
	a, err := loadOrInitAuth(authPath)
	if err != nil {
		return nil, err
	}
	s := &Server{
		cfgPath:  cfgPath,
		authPath: authPath,
		auth:     a,
		lg:       newLoginGuard(),
		mux:      http.NewServeMux(),
	}
	s.registerRoutes()
	return s, nil
}

func (s *Server) registerRoutes() {
	// Auth
	s.mux.HandleFunc("POST /api/login", s.handleLogin)
	s.mux.HandleFunc("POST /api/logout", s.handleLogout)
	s.mux.HandleFunc("GET /api/me", s.handleMe)
	s.mux.HandleFunc("POST /api/password", s.requireAuth(s.handlePassword))

	// Telemetry / System
	s.mux.HandleFunc("GET /api/sysinfo", s.requireAuth(s.handleSysinfo))
	s.mux.HandleFunc("GET /api/logs", s.requireAuth(s.handleLogs))
	s.mux.HandleFunc("GET /api/conntrack", s.requireAuth(s.handleConntrack))
	s.mux.HandleFunc("POST /api/system/action", s.requireAuth(s.handleSystemAction))

	// Router Config / AdBlock / VPN / Language
	s.mux.HandleFunc("GET /api/config", s.requireAuth(s.handleGetConfig))
	s.mux.HandleFunc("POST /api/config", s.requireAuth(s.handleSaveConfig))
	s.mux.HandleFunc("GET /api/language", s.handleLanguageGet)
	s.mux.HandleFunc("POST /api/language", s.requireAuth(s.handleLanguagePost))
	s.mux.HandleFunc("GET /api/adblock", s.requireAuth(s.handleAdblockGet))
	s.mux.HandleFunc("POST /api/adblock", s.requireAuth(s.handleAdblockPost))
	s.mux.HandleFunc("GET /api/vpn", s.requireAuth(s.handleVPNGet))
	s.mux.HandleFunc("POST /api/vpn", s.requireAuth(s.handleVPNPost))

	// VPN Client (vless / subscriptions / routing profiles / zapret)
	s.mux.HandleFunc("GET /api/vpnclient/state", s.requireAuth(s.handleVPNClientState))
	s.mux.HandleFunc("POST /api/vpnclient/manual", s.requireAuth(s.handleVPNClientManual))
	s.mux.HandleFunc("POST /api/vpnclient/sub", s.requireAuth(s.handleVPNClientSub))
	s.mux.HandleFunc("POST /api/vpnclient/settings", s.requireAuth(s.handleVPNClientSettings))
	s.mux.HandleFunc("POST /api/vpnclient/routes", s.requireAuth(s.handleVPNClientRoutes))
	s.mux.HandleFunc("POST /api/vpnclient/zapret", s.requireAuth(s.handleVPNClientZapret))

	// Docker daemon management
	s.mux.HandleFunc("GET /api/docker/status", s.requireAuth(s.handleDockerStatus))
	s.mux.HandleFunc("POST /api/docker/action", s.requireAuth(s.handleDockerAction))

	// Android APK Sandbox & microG
	s.mux.HandleFunc("GET /api/android/status", s.requireAuth(s.handleAndroidStatus))
	s.mux.HandleFunc("POST /api/android/action", s.requireAuth(s.handleAndroidAction))
	s.mux.HandleFunc("POST /api/android/apk", s.requireAuth(s.handleAndroidAPKUpload))
	s.mux.HandleFunc("POST /api/android/app", s.requireAuth(s.handleAndroidApp))
	s.mux.HandleFunc("GET /api/android/screen", s.requireAuth(s.handleAndroidScreen))
	s.mux.HandleFunc("POST /api/android/input", s.requireAuth(s.handleAndroidInput))
	s.mux.HandleFunc("POST /api/android/route", s.requireAuth(s.handleAndroidRoute))

	// Security / IPS / Brute-force & Wi-Fi Scanner
	s.mux.HandleFunc("GET /api/security/status", s.requireAuth(s.handleSecurityStatus))
	s.mux.HandleFunc("POST /api/security/config", s.requireAuth(s.handleSecurityConfig))
	s.mux.HandleFunc("POST /api/security/ban", s.requireAuth(s.handleSecurityBan))
	s.mux.HandleFunc("POST /api/security/ssh", s.requireAuth(s.handleSecuritySSH))
	s.mux.HandleFunc("POST /api/security/feeds", s.requireAuth(s.handleSecurityFeeds))
	s.mux.HandleFunc("GET /api/wifi/status", s.requireAuth(s.handleWiFiStatus))
	s.mux.HandleFunc("POST /api/wifi/scan", s.requireAuth(s.handleWiFiScan))

	// Diagnostics & Backup
	s.mux.HandleFunc("POST /api/diag", s.requireAuth(s.handleDiag))
	s.mux.HandleFunc("GET /api/backup", s.requireAuth(s.handleBackupExport))
	s.mux.HandleFunc("POST /api/backup", s.requireAuth(s.handleBackupRestore))

	// Embedded SPA static files
	uiFS, err := fs.Sub(embeddedUI, "ui")
	if err != nil {
		panic(err)
	}
	s.mux.Handle("/", http.FileServer(http.FS(uiFS)))
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Referrer-Policy", "same-origin")
	s.mux.ServeHTTP(w, r)
}

func main() {
	listenAddr := flag.String("listen", ":80", "HTTP listen address")
	cfgPath := flag.String("config", "/etc/r28s/config.json", "Router config JSON path")
	authPath := flag.String("auth", "/etc/r28s/auth.json", "Auth store JSON path")
	flag.Parse()

	srv, err := newServer(*cfgPath, *authPath)
	if err != nil {
		log.Fatalf("init failed: %v", err)
	}

	httpSrv := &http.Server{
		Addr:              *listenAddr,
		Handler:           srv,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       5 * time.Minute,
		WriteTimeout:      5 * time.Minute,
		IdleTimeout:       60 * time.Second,
	}

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		<-stop
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = httpSrv.Shutdown(ctx)
	}()

	go srv.startAutostartVPN()

	log.Printf("r28s-webui listening on %s (config=%s)", *listenAddr, *cfgPath)
	if err := httpSrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		log.Fatalf("server error: %v", err)
	}
}

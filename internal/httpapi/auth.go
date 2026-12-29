package httpapi

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	DefaultAdminUser     = "admin"
	DefaultAdminPassword = "eagle3"
	sessionCookieName    = "eagle3_sid"
	sessionTTL           = 24 * time.Hour
	pbkdf2Iterations     = 60000
	pbkdf2KeyLen         = 32
)

// AuthConfig is persisted in /etc/eagle3-bridge.json.
type AuthConfig struct {
	AdminUser          string `json:"admin_user"`
	PasswordHash       string `json:"password_hash"`
	MustChangePassword bool   `json:"must_change_password"`
	LegacyAPIUser      string `json:"legacy_api_user"`
	LegacyAPIPass      string `json:"legacy_api_pass"`
}

// pbkdf2SHA256 implements RFC 2898 PBKDF2 with HMAC-SHA256 using Go stdlib only.
func pbkdf2SHA256(password, salt []byte, iter, keyLen int) []byte {
	prf := hmac.New(sha256.New, password)
	hashLen := prf.Size()
	numBlocks := (keyLen + hashLen - 1) / hashLen
	dk := make([]byte, 0, numBlocks*hashLen)
	var blockBuf [4]byte
	u := make([]byte, hashLen)
	for block := 1; block <= numBlocks; block++ {
		prf.Reset()
		prf.Write(salt)
		blockBuf[0] = byte(block >> 24)
		blockBuf[1] = byte(block >> 16)
		blockBuf[2] = byte(block >> 8)
		blockBuf[3] = byte(block)
		prf.Write(blockBuf[:])
		dk = prf.Sum(dk)
		t := dk[len(dk)-hashLen:]
		copy(u, t)
		for i := 2; i <= iter; i++ {
			prf.Reset()
			prf.Write(u)
			u = prf.Sum(u[:0])
			for j := range t {
				t[j] ^= u[j]
			}
		}
	}
	return dk[:keyLen]
}

// HashPassword computes a PBKDF2-HMAC-SHA256 password hash ("pbkdf2$<iter>$<salt_hex>$<hash_hex>").
func HashPassword(password string) string {
	var salt [16]byte
	_, _ = rand.Read(salt[:])
	dk := pbkdf2SHA256([]byte(password), salt[:], pbkdf2Iterations, pbkdf2KeyLen)
	return fmt.Sprintf("pbkdf2$%d$%s$%s", pbkdf2Iterations, hex.EncodeToString(salt[:]), hex.EncodeToString(dk))
}

func hashLegacyWithSalt(salt []byte, password string) string {
	h := sha256.New()
	h.Write(salt)
	h.Write([]byte(password))
	return hex.EncodeToString(salt) + "$" + hex.EncodeToString(h.Sum(nil))
}

// VerifyPassword checks a plaintext password against PBKDF2 ("pbkdf2$<iter>$<salt>$<hash>")
// or legacy salted SHA-256 ("<salt>$<hash>") hashes.
func VerifyPassword(stored, password string) bool {
	if strings.HasPrefix(stored, "pbkdf2$") {
		parts := strings.Split(stored, "$")
		if len(parts) != 4 {
			return false
		}
		iter, err := strconv.Atoi(parts[1])
		if err != nil || iter < 1000 || iter > 2000000 {
			return false
		}
		salt, err := hex.DecodeString(parts[2])
		if err != nil || len(salt) < 8 {
			return false
		}
		want, err := hex.DecodeString(parts[3])
		if err != nil || len(want) != pbkdf2KeyLen {
			return false
		}
		got := pbkdf2SHA256([]byte(password), salt, iter, len(want))
		return subtle.ConstantTimeCompare(got, want) == 1
	}
	parts := strings.SplitN(stored, "$", 2)
	if len(parts) != 2 {
		return false
	}
	salt, err := hex.DecodeString(parts[0])
	if err != nil || len(salt) < 8 {
		return false
	}
	expected := hashLegacyWithSalt(salt, password)
	return subtle.ConstantTimeCompare([]byte(stored), []byte(expected)) == 1
}

// AuthManager handles Web UI sessions, forced first-boot password change, rate limiting, and legacy API auth.
type AuthManager struct {
	mu       sync.RWMutex
	cfg      AuthConfig
	secret   [32]byte
	onSave   func(AuthConfig) error
	failMu   sync.Mutex
	failures map[string][]time.Time
}

func NewAuthManager(cfg AuthConfig, onSave func(AuthConfig) error) *AuthManager {
	if cfg.AdminUser == "" {
		cfg.AdminUser = DefaultAdminUser
	}
	if cfg.PasswordHash == "" {
		cfg.PasswordHash = HashPassword(DefaultAdminPassword)
		cfg.MustChangePassword = true
	}
	am := &AuthManager{
		cfg:      cfg,
		onSave:   onSave,
		failures: make(map[string][]time.Time),
	}
	_, _ = rand.Read(am.secret[:])
	return am
}

func remoteIP(remoteAddr string) string {
	if h, _, err := net.SplitHostPort(remoteAddr); err == nil {
		return h
	}
	return remoteAddr
}

// AllowLoginAttempt enforces a per-IP brute-force limit (max 5 failed attempts per minute).
func (a *AuthManager) AllowLoginAttempt(remoteAddr string) bool {
	host := remoteIP(remoteAddr)
	cutoff := time.Now().Add(-time.Minute)
	a.failMu.Lock()
	defer a.failMu.Unlock()
	recent := a.failures[host][:0]
	for _, ts := range a.failures[host] {
		if ts.After(cutoff) {
			recent = append(recent, ts)
		}
	}
	if len(recent) == 0 {
		delete(a.failures, host)
		return true
	}
	a.failures[host] = recent
	return len(recent) < 5
}

func (a *AuthManager) RecordLoginFailure(remoteAddr string) {
	host := remoteIP(remoteAddr)
	a.failMu.Lock()
	defer a.failMu.Unlock()
	if len(a.failures) > 64 {
		clear(a.failures)
	}
	a.failures[host] = append(a.failures[host], time.Now())
}

func (a *AuthManager) Config() AuthConfig {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return a.cfg
}

func (a *AuthManager) MustChange() bool {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return a.cfg.MustChangePassword
}

func (a *AuthManager) CheckLogin(user, pass string) bool {
	a.mu.RLock()
	adminUser := a.cfg.AdminUser
	storedHash := a.cfg.PasswordHash
	a.mu.RUnlock()

	if subtle.ConstantTimeCompare([]byte(user), []byte(adminUser)) != 1 {
		return false
	}
	if !VerifyPassword(storedHash, pass) {
		return false
	}
	// Transparently upgrade legacy salted SHA-256 hashes to PBKDF2-HMAC-SHA256 on login
	if !strings.HasPrefix(storedHash, "pbkdf2$") {
		newHash := HashPassword(pass)
		a.mu.Lock()
		if a.cfg.PasswordHash == storedHash {
			a.cfg.PasswordHash = newHash
			next := a.cfg
			a.mu.Unlock()
			if a.onSave != nil {
				_ = a.onSave(next)
			}
		} else {
			a.mu.Unlock()
		}
	}
	return true
}

func (a *AuthManager) ChangePassword(currentPass, newPass string) error {
	if len(newPass) < 8 {
		return errors.New("new password must be at least 8 characters")
	}
	if newPass == DefaultAdminPassword {
		return errors.New("new password must not be the default password")
	}
	a.mu.Lock()
	if !VerifyPassword(a.cfg.PasswordHash, currentPass) {
		a.mu.Unlock()
		return errors.New("current password is incorrect")
	}
	next := a.cfg
	next.PasswordHash = HashPassword(newPass)
	next.MustChangePassword = false
	a.cfg = next
	a.mu.Unlock()

	if a.onSave != nil {
		return a.onSave(next)
	}
	return nil
}

func (a *AuthManager) SetLegacyAuth(user, pass string) error {
	a.mu.Lock()
	next := a.cfg
	next.LegacyAPIUser = strings.TrimSpace(user)
	if pass != "" || next.LegacyAPIUser == "" {
		next.LegacyAPIPass = pass
	}
	a.cfg = next
	a.mu.Unlock()
	if a.onSave != nil {
		return a.onSave(next)
	}
	return nil
}

func (a *AuthManager) CheckLegacyRequest(r *http.Request) bool {
	a.mu.RLock()
	u, p := a.cfg.LegacyAPIUser, a.cfg.LegacyAPIPass
	a.mu.RUnlock()
	if u == "" && p == "" {
		return true
	}
	gotU, gotP, ok := r.BasicAuth()
	if !ok {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(gotU), []byte(u)) == 1 &&
		subtle.ConstantTimeCompare([]byte(gotP), []byte(p)) == 1
}

func (a *AuthManager) signToken(user string, exp int64) string {
	mac := hmac.New(sha256.New, a.secret[:])
	fmt.Fprintf(mac, "%s|%d", user, exp)
	return fmt.Sprintf("%s.%d.%s", user, exp, hex.EncodeToString(mac.Sum(nil)))
}

func (a *AuthManager) IssueSessionCookie(w http.ResponseWriter, r *http.Request, user string) {
	exp := time.Now().Add(sessionTTL).Unix()
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    a.signToken(user, exp),
		Path:     "/",
		HttpOnly: true,
		Secure:   r != nil && r.TLS != nil,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   int(sessionTTL.Seconds()),
	})
}

func (a *AuthManager) ClearSessionCookie(w http.ResponseWriter, r *http.Request) {
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		Secure:   r != nil && r.TLS != nil,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   -1,
	})
}

// Authenticate returns (user, true) if the request carries a valid session cookie OR valid Admin Basic Auth.
func (a *AuthManager) Authenticate(r *http.Request) (string, bool) {
	if c, err := r.Cookie(sessionCookieName); err == nil && c.Value != "" {
		parts := strings.Split(c.Value, ".")
		if len(parts) == 3 {
			user := parts[0]
			exp, err := strconv.ParseInt(parts[1], 10, 64)
			if err == nil && time.Now().Unix() < exp {
				expected := a.signToken(user, exp)
				if subtle.ConstantTimeCompare([]byte(c.Value), []byte(expected)) == 1 {
					return user, true
				}
			}
		}
	}
	if u, p, ok := r.BasicAuth(); ok && a.CheckLogin(u, p) {
		return u, true
	}
	return "", false
}

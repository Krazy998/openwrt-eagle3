package httpapi

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"eagle3-bridge/internal/zcl"
)

func TestAuthForcedPasswordChangeAndLegacyXML(t *testing.T) {
	snap := Snapshot{
		DeviceMAC: "0x0011223344556677",
		MeterMAC:  "0x0013500000000001",
		Channel:   25,
		NCPReady:  true,
		Meter: zcl.MeterState{
			Multiplier:            1,
			Divisor:               1000,
			RawDemand:             1250,
			DemandWatts:           1250,
			DeliveredKWh:          4321.5,
			ReceivedKWh:           123.4,
			RawSummationDelivered: 4321500,
			RawSummationReceived:  123400,
			HasDemand:             true,
			HasSummation:          true,
			HasDelivered:          true,
			HasReceived:           true,
			HasFormatting:         true,
			LastUpdate:            time.Now(),
		},
	}
	auth := NewAuthManager(AuthConfig{}, nil)
	srv := NewServer(auth, func() Snapshot { return snap }, func(string, bool) error { return nil }, func(bool) error { return nil }, nil)
	srv.SetSSHKeyPath(filepath.Join(t.TempDir(), "authorized_keys"))
	h := srv.Handler()

	// 1. Unauthenticated /api/status must be 401
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "/api/status", nil))
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", rr.Code)
	}

	// 2. Login with default admin/eagle3 succeeds with must_change_password=true
	rr = httptest.NewRecorder()
	h.ServeHTTP(rr, httptest.NewRequest(http.MethodPost, "/api/auth/login", strings.NewReader(`{"username":"admin","password":"eagle3"}`)))
	if rr.Code != 200 || len(rr.Result().Cookies()) == 0 {
		t.Fatalf("login failed: code=%d", rr.Code)
	}
	cookie := rr.Result().Cookies()[0]

	// 3. Modifying /api/ssh-keys is blocked (403) while must_change_password=true
	req := httptest.NewRequest(http.MethodPost, "/api/ssh-keys", strings.NewReader(`{"keys":"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITest user@host"}`))
	req.AddCookie(cookie)
	rr = httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	if rr.Code != http.StatusForbidden {
		t.Fatalf("expected 403 before password change, got %d", rr.Code)
	}

	// 4. Change password unlocks config endpoints
	req = httptest.NewRequest(http.MethodPost, "/api/auth/password", strings.NewReader(`{"current_password":"eagle3","new_password":"supersecure123"}`))
	req.AddCookie(cookie)
	rr = httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	if rr.Code != 200 {
		t.Fatalf("password change failed: code=%d body=%s", rr.Code, rr.Body.String())
	}

	// 5. Now /api/ssh-keys works
	req = httptest.NewRequest(http.MethodPost, "/api/ssh-keys", strings.NewReader(`{"keys":"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITest user@host"}`))
	req.AddCookie(cookie)
	rr = httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	if rr.Code != 200 {
		t.Fatalf("ssh-keys write failed: code=%d body=%s", rr.Code, rr.Body.String())
	}

	// 6. /api/status returns JSON
	req = httptest.NewRequest(http.MethodGet, "/api/status", nil)
	req.AddCookie(cookie)
	rr = httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	var got Snapshot
	if err := json.Unmarshal(rr.Body.Bytes(), &got); err != nil || got.Meter.DemandWatts != 1250 {
		t.Fatalf("bad status json: err=%v got=%+v", err, got)
	}

	// 7. Legacy /cgi-bin/post_manager works without Admin session for HA backwards compatibility
	rr = httptest.NewRecorder()
	h.ServeHTTP(rr, httptest.NewRequest(http.MethodPost, "/cgi-bin/post_manager", strings.NewReader(`<Command><Name>device_query</Name></Command>`)))
	if rr.Code != 200 || !strings.Contains(rr.Body.String(), "1.250") || !strings.Contains(rr.Body.String(), "4321.500") {
		t.Fatalf("legacy post_manager failed: code=%d body=%s", rr.Code, rr.Body.String())
	}

	// 8. When HasSummation/HasDemand/HasFormatting == false, all XML endpoints must refuse false zeros
	emptySrv := NewServer(nil, func() Snapshot { return Snapshot{MeterMAC: "0x1", NCPReady: true} }, nil, nil, nil)
	rr = httptest.NewRecorder()
	emptySrv.Handler().ServeHTTP(rr, httptest.NewRequest(http.MethodPost, "/cgi-bin/post_manager", strings.NewReader(`<Command><Name>device_query</Name></Command>`)))
	if rr.Code != 200 || strings.Contains(rr.Body.String(), "CurrentSummationDelivered") || strings.Contains(rr.Body.String(), "InstantaneousDemand") {
		t.Fatalf("expected unpopulated meter variables to be omitted, got: %s", rr.Body.String())
	}
	for _, cmd := range []string{"get_instantaneous_demand", "get_current_summation"} {
		rr = httptest.NewRecorder()
		emptySrv.Handler().ServeHTTP(rr, httptest.NewRequest(http.MethodPost, "/cgi-bin/post_manager", strings.NewReader(`<Command><Name>`+cmd+`</Name></Command>`)))
		if rr.Code != http.StatusServiceUnavailable {
			t.Fatalf("expected 503 for unpopulated %s, got %d: %s", cmd, rr.Code, rr.Body.String())
		}
	}

	// 9. Cross-site POST with Sec-Fetch-Site: cross-site is rejected (403)
	req = httptest.NewRequest(http.MethodPost, "/api/ssh-keys", strings.NewReader(`{"keys":""}`))
	req.Header.Set("Sec-Fetch-Site", "cross-site")
	req.AddCookie(cookie)
	rr = httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	if rr.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for cross-site POST, got %d", rr.Code)
	}
}

func TestSysupgradeUploadValidateCancelApply(t *testing.T) {
	auth := NewAuthManager(AuthConfig{}, nil)
	srv := NewServer(auth, func() Snapshot { return Snapshot{} }, func(string, bool) error { return nil }, func(bool) error { return nil }, nil)
	fwPath := filepath.Join(t.TempDir(), "fw.bin")

	var (
		mu          sync.Mutex
		validMode   = false
		appliedPath string
		appliedKeep bool
		appliedDone = make(chan struct{}, 1)
	)
	srv.SetSysupgradeHooks(
		fwPath,
		func(p string) (string, error) {
			mu.Lock()
			ok := validMode
			mu.Unlock()
			if !ok {
				return "Image check failed.", errors.New("exit status 1")
			}
			return "", nil
		},
		func(p string, keep bool) error {
			mu.Lock()
			appliedPath = p
			appliedKeep = keep
			mu.Unlock()
			appliedDone <- struct{}{}
			return nil
		},
	)
	h := srv.Handler()

	// Login & change default password
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, httptest.NewRequest(http.MethodPost, "/api/auth/login", strings.NewReader(`{"username":"admin","password":"eagle3"}`)))
	cookie := rr.Result().Cookies()[0]
	req := httptest.NewRequest(http.MethodPost, "/api/auth/password", strings.NewReader(`{"current_password":"eagle3","new_password":"supersecure123"}`))
	req.AddCookie(cookie)
	rr = httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	if rr.Code != 200 {
		t.Fatalf("password change failed: %d", rr.Code)
	}

	// 1. Invalid image is rejected and deleted
	payload := "fake-openwrt-image-bytes"
	req = httptest.NewRequest(http.MethodPost, "/api/sysupgrade/upload", strings.NewReader(payload))
	req.Header.Set("X-Filename", "bad.bin")
	req.AddCookie(cookie)
	rr = httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	if rr.Code != http.StatusBadRequest || !strings.Contains(rr.Body.String(), "Image check failed.") {
		t.Fatalf("expected 400 validation failure, got %d: %s", rr.Code, rr.Body.String())
	}
	if _, err := os.Stat(fwPath); !os.IsNotExist(err) {
		t.Fatalf("expected invalid firmware file to be deleted")
	}

	// 2. Valid image is staged with exact SHA-256
	mu.Lock()
	validMode = true
	mu.Unlock()
	req = httptest.NewRequest(http.MethodPost, "/api/sysupgrade/upload", strings.NewReader(payload))
	req.Header.Set("X-Filename", "openwrt-eagle3.bin")
	req.AddCookie(cookie)
	rr = httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	if rr.Code != 200 {
		t.Fatalf("expected 200 valid upload, got %d: %s", rr.Code, rr.Body.String())
	}
	wantSum := sha256.Sum256([]byte(payload))
	var upResp struct {
		OK       bool   `json:"ok"`
		Filename string `json:"filename"`
		Size     int64  `json:"size"`
		SHA256   string `json:"sha256"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &upResp); err != nil || !upResp.OK || upResp.SHA256 != hex.EncodeToString(wantSum[:]) || upResp.Size != int64(len(payload)) {
		t.Fatalf("unexpected upload response: %+v", upResp)
	}

	// 3. Cancel removes staged file and blocks apply
	req = httptest.NewRequest(http.MethodPost, "/api/sysupgrade/cancel", nil)
	req.AddCookie(cookie)
	rr = httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	if rr.Code != 200 {
		t.Fatalf("cancel failed: %d", rr.Code)
	}
	if _, err := os.Stat(fwPath); !os.IsNotExist(err) {
		t.Fatalf("expected cancelled firmware file to be deleted")
	}
	req = httptest.NewRequest(http.MethodPost, "/api/sysupgrade/apply", strings.NewReader(`{"keep_settings":true}`))
	req.AddCookie(cookie)
	rr = httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 apply after cancel, got %d", rr.Code)
	}

	// 4. Re-upload and apply with keep_settings=false
	req = httptest.NewRequest(http.MethodPost, "/api/sysupgrade/upload", strings.NewReader(payload))
	req.Header.Set("X-Filename", "openwrt-eagle3.bin")
	req.AddCookie(cookie)
	rr = httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	if rr.Code != 200 {
		t.Fatalf("re-upload failed: %d", rr.Code)
	}
	req = httptest.NewRequest(http.MethodPost, "/api/sysupgrade/apply", strings.NewReader(`{"keep_settings":false}`))
	req.AddCookie(cookie)
	rr = httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	if rr.Code != 200 {
		t.Fatalf("apply failed: %d %s", rr.Code, rr.Body.String())
	}
	select {
	case <-appliedDone:
		mu.Lock()
		gotPath, gotKeep := appliedPath, appliedKeep
		mu.Unlock()
		if gotPath != fwPath || gotKeep != false {
			t.Fatalf("unexpected apply args: path=%s keep=%v", gotPath, gotKeep)
		}
	case <-time.After(3 * time.Second):
		t.Fatalf("timed out waiting for sysupgrade apply hook")
	}

	// 5. Low-RAM guard blocks upload with 507 Insufficient Storage
	srv2 := NewServer(auth, func() Snapshot { return Snapshot{} }, func(string, bool) error { return nil }, func(bool) error { return nil }, nil)
	srv2.SetSysupgradeHooks(fwPath, func(string) (string, error) { return "", nil }, nil)
	srv2.SetMemAvailFunc(func() (int64, error) { return 4 << 20, nil }) // 4 MiB < 10 MiB minimum
	req = httptest.NewRequest(http.MethodPost, "/api/sysupgrade/upload", strings.NewReader(payload))
	req.AddCookie(cookie)
	rr = httptest.NewRecorder()
	srv2.Handler().ServeHTTP(rr, req)
	if rr.Code != http.StatusInsufficientStorage {
		t.Fatalf("expected 507 on low RAM, got %d: %s", rr.Code, rr.Body.String())
	}
}

func TestPBKDF2UpgradeAndHTTPSRedirect(t *testing.T) {
	// Legacy salted SHA-256 hash should verify and transparently upgrade to pbkdf2$ on login
	legacyHash := hashLegacyWithSalt([]byte("0123456789abcdef"), "oldpass123")
	var saved AuthConfig
	am := NewAuthManager(AuthConfig{
		AdminUser:    "admin",
		PasswordHash: legacyHash,
	}, func(next AuthConfig) error {
		saved = next
		return nil
	})
	if !am.CheckLogin("admin", "oldpass123") {
		t.Fatalf("expected legacy hash login to succeed")
	}
	if !strings.HasPrefix(saved.PasswordHash, "pbkdf2$") {
		t.Fatalf("expected transparent upgrade to pbkdf2$, got %q", saved.PasswordHash)
	}
	if !VerifyPassword(saved.PasswordHash, "oldpass123") || VerifyPassword(saved.PasswordHash, "wrong") {
		t.Fatalf("upgraded pbkdf2 hash verification failed")
	}

	// Self-signed ECDSA P-256 cert generation + reload
	dir := t.TempDir()
	crtPath := filepath.Join(dir, "tls.crt")
	keyPath := filepath.Join(dir, "tls.key")
	c1, err := EnsureSelfSignedCert(crtPath, keyPath, "eagle3-test")
	if err != nil || len(c1.Certificate) == 0 {
		t.Fatalf("EnsureSelfSignedCert generate failed: %v", err)
	}
	c2, err := EnsureSelfSignedCert(crtPath, keyPath, "eagle3-test")
	if err != nil || string(c1.Certificate[0]) != string(c2.Certificate[0]) {
		t.Fatalf("EnsureSelfSignedCert reload did not reuse existing cert: %v", err)
	}

	// HTTPToHTTPSHandler keeps /cgi-bin/post_manager on HTTP and redirects UI to HTTPS
	srv := NewServer(nil, func() Snapshot { return Snapshot{MeterMAC: "0x1234"} }, nil, nil, nil)
	h := HTTPToHTTPSHandler(":443", srv.Handler())

	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "http://eagle3.local/", nil))
	if rr.Code != http.StatusFound || rr.Header().Get("Location") != "https://eagle3.local/" {
		t.Fatalf("expected 302 redirect to https, got %d loc=%q", rr.Code, rr.Header().Get("Location"))
	}

	rr = httptest.NewRecorder()
	h.ServeHTTP(rr, httptest.NewRequest(http.MethodPost, "http://eagle3.local/cgi-bin/post_manager", strings.NewReader(`<Command><Name>device_list</Name></Command>`)))
	if rr.Code != 200 || !strings.Contains(rr.Body.String(), "0x1234") {
		t.Fatalf("expected /cgi-bin/post_manager on HTTP to succeed, got %d body=%s", rr.Code, rr.Body.String())
	}
}

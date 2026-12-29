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
	if rr.Code != 200 || !strings.Contains(rr.Body.String(), "1.250") {
		t.Fatalf("legacy post_manager failed: code=%d body=%s", rr.Code, rr.Body.String())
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
}

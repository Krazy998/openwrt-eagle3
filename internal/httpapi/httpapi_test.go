package httpapi

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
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

package httpapi

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

const (
	defaultSysupgradePath = "/tmp/fw.bin"
	maxFirmwareBytes      = 16 << 20 // 16 MiB cap to protect 58 MB RAM tmpfs
	minSysupgradeMemAvail = 10 << 20 // require >= 10 MiB MemAvailable before staging into /tmp
)

type stagedFirmware struct {
	Staged   bool   `json:"staged"`
	Filename string `json:"filename,omitempty"`
	Size     int64  `json:"size,omitempty"`
	SHA256   string `json:"sha256,omitempty"`
	Flashing bool   `json:"flashing,omitempty"`
}

func (s *Server) fwFilePath() string {
	if s.fwPath != "" {
		return s.fwPath
	}
	return defaultSysupgradePath
}

func defaultSysupgradeTest(path string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "/sbin/sysupgrade", "-T", path).CombinedOutput()
	return strings.TrimSpace(string(out)), err
}

func defaultSysupgradeApply(path string, keepSettings bool) error {
	args := []string{"-v"}
	if !keepSettings {
		args = append(args, "-n")
	}
	args = append(args, path)
	log.Printf("sysupgrade: launching /sbin/sysupgrade %s", strings.Join(args, " "))
	cmd := exec.Command("/sbin/sysupgrade", args...)
	if out, err := cmd.CombinedOutput(); err != nil {
		log.Printf("sysupgrade exit: %v (%s)", err, strings.TrimSpace(string(out)))
		return err
	}
	return nil
}

func readMemAvailableBytes() (int64, error) {
	b, err := os.ReadFile("/proc/meminfo")
	if err != nil {
		return 0, err
	}
	for _, line := range strings.Split(string(b), "\n") {
		if strings.HasPrefix(line, "MemAvailable:") {
			fields := strings.Fields(line)
			if len(fields) >= 2 {
				var kb int64
				if _, err := fmt.Sscanf(fields[1], "%d", &kb); err == nil {
					return kb * 1024, nil
				}
			}
		}
	}
	return 0, fmt.Errorf("MemAvailable not found in /proc/meminfo")
}

// SetSysupgradeHooks overrides the firmware path and commands (used for testing).
func (s *Server) SetSysupgradeHooks(path string, testFn func(string) (string, error), applyFn func(string, bool) error) {
	s.fwMu.Lock()
	defer s.fwMu.Unlock()
	s.fwPath = path
	s.sysupgradeTest = testFn
	s.sysupgradeApply = applyFn
}

// SetMemAvailFunc overrides the /proc/meminfo reader (used for testing).
func (s *Server) SetMemAvailFunc(fn func() (int64, error)) {
	s.fwMu.Lock()
	defer s.fwMu.Unlock()
	s.memAvailFn = fn
}

func sanitizeFilename(raw string) string {
	raw = filepath.Base(strings.TrimSpace(raw))
	if raw == "" || raw == "." || raw == "/" {
		return "firmware.bin"
	}
	if len(raw) > 128 {
		raw = raw[:128]
	}
	return raw
}

func (s *Server) handleSysupgradeUpload(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	// Extend deadlines for streaming upload + sysupgrade -T validation
	rc := http.NewResponseController(w)
	_ = rc.SetReadDeadline(time.Now().Add(180 * time.Second))
	_ = rc.SetWriteDeadline(time.Now().Add(180 * time.Second))

	s.fwMu.Lock()
	if s.fwState.Flashing {
		s.fwMu.Unlock()
		http.Error(w, "firmware flash already in progress", http.StatusConflict)
		return
	}
	fwPath := s.fwFilePath()
	testFn := s.sysupgradeTest
	if testFn == nil {
		testFn = defaultSysupgradeTest
	}
	memFn := s.memAvailFn
	if memFn == nil {
		memFn = readMemAvailableBytes
	}
	s.fwMu.Unlock()

	if avail, err := memFn(); err == nil && avail < minSysupgradeMemAvail {
		http.Error(w, fmt.Sprintf("insufficient free RAM for web upgrade (%.1f MB available, need at least %.1f MB) — disable Wi-Fi or reboot first",
			float64(avail)/(1024*1024), float64(minSysupgradeMemAvail)/(1024*1024)), http.StatusInsufficientStorage)
		return
	}

	partPath := fwPath + ".part"
	_ = os.Remove(partPath)
	_ = os.Remove(fwPath)

	f, err := os.OpenFile(partPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0600)
	if err != nil {
		http.Error(w, "failed to create temp firmware file: "+err.Error(), http.StatusInternalServerError)
		return
	}

	hasher := sha256.New()
	limited := http.MaxBytesReader(w, r.Body, maxFirmwareBytes)
	buf := make([]byte, 32*1024)
	n, copyErr := io.CopyBuffer(io.MultiWriter(f, hasher), limited, buf)
	syncErr := f.Sync()
	closeErr := f.Close()

	if copyErr != nil {
		_ = os.Remove(partPath)
		http.Error(w, "upload failed (max 16 MiB): "+copyErr.Error(), http.StatusBadRequest)
		return
	}
	if syncErr != nil || closeErr != nil {
		_ = os.Remove(partPath)
		http.Error(w, "failed writing firmware to /tmp", http.StatusInternalServerError)
		return
	}
	if n == 0 {
		_ = os.Remove(partPath)
		http.Error(w, "empty firmware file", http.StatusBadRequest)
		return
	}

	if err := os.Rename(partPath, fwPath); err != nil {
		_ = os.Remove(partPath)
		http.Error(w, "failed staging firmware file: "+err.Error(), http.StatusInternalServerError)
		return
	}

	// Validate image compatibility & integrity using OpenWrt's sysupgrade -T
	if out, err := testFn(fwPath); err != nil {
		_ = os.Remove(fwPath)
		s.fwMu.Lock()
		s.fwState = stagedFirmware{}
		s.fwMu.Unlock()
		msg := "firmware validation failed (sysupgrade -T)"
		if out != "" {
			msg += ": " + out
		}
		http.Error(w, msg, http.StatusBadRequest)
		return
	}

	sum := hex.EncodeToString(hasher.Sum(nil))
	fname := sanitizeFilename(r.Header.Get("X-Filename"))

	s.fwMu.Lock()
	s.fwState = stagedFirmware{
		Staged:   true,
		Filename: fname,
		Size:     n,
		SHA256:   sum,
	}
	st := s.fwState
	s.fwMu.Unlock()

	log.Printf("sysupgrade: staged valid firmware %s (%d bytes, sha256=%s)", fname, n, sum)

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"ok":       true,
		"filename": st.Filename,
		"size":     st.Size,
		"sha256":   st.SHA256,
	})
}

func (s *Server) handleSysupgradeCancel(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	s.fwMu.Lock()
	if s.fwState.Flashing {
		s.fwMu.Unlock()
		http.Error(w, "cannot cancel while flashing is in progress", http.StatusConflict)
		return
	}
	fwPath := s.fwFilePath()
	s.fwState = stagedFirmware{}
	s.fwMu.Unlock()

	_ = os.Remove(fwPath)
	_ = os.Remove(fwPath + ".part")

	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write([]byte(`{"ok":true}` + "\n"))
}

func (s *Server) handleSysupgradeApply(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		KeepSettings *bool `json:"keep_settings"`
	}
	_ = json.NewDecoder(io.LimitReader(r.Body, 512)).Decode(&req)
	keep := true
	if req.KeepSettings != nil {
		keep = *req.KeepSettings
	}

	s.fwMu.Lock()
	if s.fwState.Flashing {
		s.fwMu.Unlock()
		http.Error(w, "firmware flash already in progress", http.StatusConflict)
		return
	}
	if !s.fwState.Staged {
		s.fwMu.Unlock()
		http.Error(w, "no validated firmware image staged", http.StatusBadRequest)
		return
	}
	fwPath := s.fwFilePath()
	if _, err := os.Stat(fwPath); err != nil {
		s.fwState = stagedFirmware{}
		s.fwMu.Unlock()
		http.Error(w, "staged firmware file missing; please re-upload", http.StatusBadRequest)
		return
	}
	applyFn := s.sysupgradeApply
	if applyFn == nil {
		applyFn = defaultSysupgradeApply
	}
	s.fwState.Flashing = true
	s.fwMu.Unlock()

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"ok":            true,
		"flashing":      true,
		"keep_settings": keep,
	})
	if f, ok := w.(http.Flusher); ok {
		f.Flush()
	}

	go func() {
		time.Sleep(1 * time.Second)
		if err := applyFn(fwPath, keep); err != nil {
			s.fwMu.Lock()
			s.fwState.Flashing = false
			s.fwMu.Unlock()
			log.Printf("sysupgrade apply error: %v", err)
		}
	}()
}

// Keep fmt imported cleanly if needed in future; validate formatting helper.
var _ = fmt.Sprintf

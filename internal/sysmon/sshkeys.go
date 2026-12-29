package sysmon

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

var allowedKeyPrefixes = []string{
	"ssh-ed25519 ",
	"ssh-rsa ",
	"ecdsa-sha2-nistp256 ",
	"ecdsa-sha2-nistp384 ",
	"ecdsa-sha2-nistp521 ",
	"sk-ssh-ed25519@openssh.com ",
	"sk-ecdsa-sha2-nistp256@openssh.com ",
}

const defaultSSHKeysPath = "/etc/dropbear/authorized_keys"

// ReadSSHKeys returns the current authorized_keys content (empty if absent).
func ReadSSHKeys(path string) string {
	if path == "" {
		path = defaultSSHKeysPath
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	return string(b)
}

// WriteSSHKeys validates each non-empty, non-comment line as an OpenSSH public key
// and writes authorized_keys with Dropbear-safe permissions (dir 0700, file 0600).
func WriteSSHKeys(path, raw string) error {
	if path == "" {
		path = defaultSSHKeysPath
	}
	var clean []string
	for i, line := range strings.Split(strings.ReplaceAll(raw, "\r\n", "\n"), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		valid := false
		for _, pfx := range allowedKeyPrefixes {
			if strings.HasPrefix(line, pfx) && len(strings.Fields(line)) >= 2 {
				valid = true
				break
			}
		}
		if !valid {
			return fmt.Errorf("line %d is not a valid OpenSSH public key", i+1)
		}
		clean = append(clean, line)
	}

	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return fmt.Errorf("mkdir %s: %w", dir, err)
	}
	_ = os.Chmod(dir, 0700)

	content := ""
	if len(clean) > 0 {
		content = strings.Join(clean, "\n") + "\n"
	}
	return WriteFileAtomic(path, []byte(content), 0600)
}

// WriteFileAtomic writes data to a unique temporary sibling file, fsyncs it, and atomically
// renames it into place so a sudden power cut on JFFS2 never leaves a truncated file.
func WriteFileAtomic(path string, data []byte, perm os.FileMode) error {
	f, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return fmt.Errorf("create temp for %s: %w", path, err)
	}
	tmp := f.Name()
	if err := f.Chmod(perm); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return fmt.Errorf("chmod %s: %w", tmp, err)
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return fmt.Errorf("write %s: %w", tmp, err)
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return fmt.Errorf("sync %s: %w", tmp, err)
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("rename %s -> %s: %w", tmp, path, err)
	}
	return nil
}

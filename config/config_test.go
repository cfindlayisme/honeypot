package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeConfig(t *testing.T, content string) string {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "config.ini")
	if err := os.WriteFile(path, []byte(content), 0644); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestDefaultConfig(t *testing.T) {
	cfg := DefaultConfig()
	if cfg.SSH.ListenAddr != ":2222" {
		t.Errorf("SSH.ListenAddr = %q", cfg.SSH.ListenAddr)
	}
	if cfg.SSH.SessionLogFile != "ssh_sessions.log" {
		t.Errorf("SSH.SessionLogFile = %q", cfg.SSH.SessionLogFile)
	}
	if cfg.SMTP.ListenAddr != ":2525" {
		t.Errorf("SMTP.ListenAddr = %q", cfg.SMTP.ListenAddr)
	}
	if !cfg.SMTP.Enabled {
		t.Error("SMTP.Enabled should default to true")
	}
	if cfg.SMTP.Domain != "honeypot.local" {
		t.Errorf("SMTP.Domain = %q", cfg.SMTP.Domain)
	}
	if cfg.SSH.Hostname != "mx1" {
		t.Errorf("SSH.Hostname = %q, want mx1", cfg.SSH.Hostname)
	}
}

func TestLoadConfigFileNotFound(t *testing.T) {
	cfg, err := LoadConfig("/nonexistent/path/config.ini")
	if err != nil {
		t.Fatalf("missing file should return defaults, got error: %v", err)
	}
	if cfg.SSH.ListenAddr != ":2222" {
		t.Errorf("SSH.ListenAddr = %q", cfg.SSH.ListenAddr)
	}
}

func TestLoadConfigValidFile(t *testing.T) {
	path := writeConfig(t, `
[ssh]
listen_addr = :3333
host_key_path = /etc/honeypot/host_key
log_file = /var/log/ssh.log

[smtp]
enabled = false
listen_addr = :25
domain = mail.example.com
log_file = /var/log/smtp.log
mail_dir = /var/mail/honeypot/
`)
	cfg, err := LoadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.SSH.ListenAddr != ":3333" {
		t.Errorf("SSH.ListenAddr = %q", cfg.SSH.ListenAddr)
	}
	if cfg.SSH.HostKeyPath != "/etc/honeypot/host_key" {
		t.Errorf("SSH.HostKeyPath = %q", cfg.SSH.HostKeyPath)
	}
	if cfg.SSH.LogFile != "/var/log/ssh.log" {
		t.Errorf("SSH.LogFile = %q", cfg.SSH.LogFile)
	}
	if cfg.SMTP.Enabled {
		t.Error("SMTP.Enabled should be false")
	}
	if cfg.SMTP.ListenAddr != ":25" {
		t.Errorf("SMTP.ListenAddr = %q", cfg.SMTP.ListenAddr)
	}
	if cfg.SMTP.Domain != "mail.example.com" {
		t.Errorf("SMTP.Domain = %q", cfg.SMTP.Domain)
	}
	if cfg.SMTP.MailDir != "/var/mail/honeypot/" {
		t.Errorf("SMTP.MailDir = %q", cfg.SMTP.MailDir)
	}
}

func TestLoadConfigPartialFile(t *testing.T) {
	path := writeConfig(t, `
[ssh]
listen_addr = :4444
`)
	cfg, err := LoadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.SSH.ListenAddr != ":4444" {
		t.Errorf("SSH.ListenAddr = %q", cfg.SSH.ListenAddr)
	}
	// Defaults should remain for unspecified keys.
	if cfg.SSH.HostKeyPath != "host_key" {
		t.Errorf("SSH.HostKeyPath should default: %q", cfg.SSH.HostKeyPath)
	}
	if !cfg.SMTP.Enabled {
		t.Error("SMTP.Enabled should default to true")
	}
}

func TestLoadConfigComments(t *testing.T) {
	path := writeConfig(t, `
# This is a comment
; This is also a comment
[ssh]
# listen_addr = :9999
listen_addr = :5555
`)
	cfg, err := LoadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.SSH.ListenAddr != ":5555" {
		t.Errorf("SSH.ListenAddr = %q", cfg.SSH.ListenAddr)
	}
}

func TestLoadConfigBoolVariants(t *testing.T) {
	variants := []struct {
		value    string
		expected bool
	}{
		{"true", true},
		{"True", true},
		{"TRUE", true},
		{"1", true},
		{"yes", true},
		{"Yes", true},
		{"false", false},
		{"False", false},
		{"FALSE", false},
		{"0", false},
		{"no", false},
		{"No", false},
	}
	for _, tt := range variants {
		path := writeConfig(t, "[smtp]\nenabled = "+tt.value)
		cfg, err := LoadConfig(path)
		if err != nil {
			t.Errorf("enabled=%q: %v", tt.value, err)
			continue
		}
		if cfg.SMTP.Enabled != tt.expected {
			t.Errorf("enabled=%q: got %v, want %v", tt.value, cfg.SMTP.Enabled, tt.expected)
		}
	}
}

func TestLoadConfigInvalidBool(t *testing.T) {
	path := writeConfig(t, "[smtp]\nenabled = maybe")
	_, err := LoadConfig(path)
	if err == nil {
		t.Error("expected error for invalid bool")
	}
}

func TestLoadConfigUnknownSection(t *testing.T) {
	path := writeConfig(t, "[unknown]\nkey = value")
	_, err := LoadConfig(path)
	if err == nil {
		t.Error("expected error for unknown section")
	}
}

func TestLoadConfigUnknownKey(t *testing.T) {
	path := writeConfig(t, "[ssh]\nunknown_key = value")
	_, err := LoadConfig(path)
	if err == nil {
		t.Error("expected error for unknown key")
	}
}

func TestLoadConfigMissingEquals(t *testing.T) {
	path := writeConfig(t, "[ssh]\nlisten_addr")
	_, err := LoadConfig(path)
	if err == nil {
		t.Error("expected error for missing equals")
	}
}

func TestLoadConfigUnterminatedSection(t *testing.T) {
	path := writeConfig(t, "[ssh\nlisten_addr = :2222")
	_, err := LoadConfig(path)
	if err == nil {
		t.Error("expected error for unterminated section")
	}
}

func TestLoadConfigDomainTooLong(t *testing.T) {
	path := writeConfig(t, "[smtp]\ndomain = "+strings.Repeat("a", 254))
	_, err := LoadConfig(path)
	if err == nil {
		t.Error("expected error for domain too long")
	}
}

func TestLoadConfigSpecialCharsInValues(t *testing.T) {
	// These should be accepted as literal values without interpretation.
	specials := []string{
		"[ssh]\nlisten_addr = :2222; rm -rf /",
		"[ssh]\nlisten_addr = :2222 && echo pwned",
		"[ssh]\nlog_file = $(whoami).log",
		"[ssh]\nlog_file = `id`.log",
		"[smtp]\ndomain = evil.com\x00.safe.com",
	}
	for _, content := range specials {
		path := writeConfig(t, content)
		cfg, err := LoadConfig(path)
		if err != nil {
			t.Errorf("unexpected error for %q: %v", content, err)
			continue
		}
		// Values should be stored as-is (literal, never interpreted).
		_ = cfg
	}
}

func TestLoadConfigOverlongLine(t *testing.T) {
	// Line exceeding the 4096-byte scanner buffer should cause an error.
	longValue := strings.Repeat("A", 5000)
	path := writeConfig(t, "[ssh]\nlisten_addr = "+longValue)
	_, err := LoadConfig(path)
	if err == nil {
		t.Error("expected error for overlong line")
	}
}

func TestLoadConfigSessionLogFile(t *testing.T) {
	path := writeConfig(t, `
[ssh]
session_log_file = /var/log/sessions.log
`)
	cfg, err := LoadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.SSH.SessionLogFile != "/var/log/sessions.log" {
		t.Errorf("SSH.SessionLogFile = %q", cfg.SSH.SessionLogFile)
	}
	// Other defaults should remain.
	if cfg.SSH.ListenAddr != ":2222" {
		t.Errorf("SSH.ListenAddr = %q", cfg.SSH.ListenAddr)
	}
}

func TestLoadConfigEmptyFile(t *testing.T) {
	path := writeConfig(t, "")
	cfg, err := LoadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	// Should return all defaults.
	if cfg.SSH.ListenAddr != ":2222" {
		t.Errorf("SSH.ListenAddr = %q", cfg.SSH.ListenAddr)
	}
}

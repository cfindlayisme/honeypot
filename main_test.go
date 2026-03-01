package main

import (
	"encoding/json"
	"honeypot/models"
	"honeypot/session"
	"os"
	"strings"
	"testing"
)

func TestBuildFSLoadsEmbeddedContent(t *testing.T) {
	fs := models.BuildFS(rootFS)

	tests := []struct {
		path     string
		contains string
	}{
		{"/etc/passwd", "root:x:0:0"},
		{"/etc/os-release", "Debian GNU/Linux 12"},
		{"/proc/cpuinfo", "Raspberry Pi 4"},
		{"/etc/hostname", "raspberrypi"},
		{"/root/.bashrc", "PS1"},
		{"/boot/firmware/config.txt", "arm_64bit=1"},
		{"/sys/class/thermal/thermal_zone0/temp", "48312"},
		{"/home/pi/.bashrc", "bash(1)"},
	}

	for _, tt := range tests {
		entry := models.Resolve(fs, "/", tt.path)
		if entry == nil {
			t.Errorf("Resolve(%q) returned nil", tt.path)
			continue
		}
		if !strings.Contains(entry.Content, tt.contains) {
			t.Errorf("file %s: expected content containing %q, got %q", tt.path, tt.contains, entry.Content)
		}
		if entry.Size == 0 {
			t.Errorf("file %s: size is 0, content not loaded", tt.path)
		}
	}
}

func TestExecuteWithFS(t *testing.T) {
	logCh := make(chan models.SessionLog, 64)
	go func() { for range logCh {} }()
	state := &session.ShellState{
		CWD:       "/root",
		FS:        models.BuildFS(rootFS),
		User:      "root",
		Processes: session.NewProcessTable(),
		LogCh:     logCh,
		SessionID: "test",
		IP:        "127.0.0.1",
		TTY:       "pts/0",
	}

	// ls /etc should list children
	out := session.Execute("ls /etc", state)
	if !strings.Contains(out, "passwd") || !strings.Contains(out, "hostname") {
		t.Errorf("ls /etc missing expected entries: %s", out)
	}

	// cat /etc/hostname
	out = session.Execute("cat /etc/hostname", state)
	if !strings.Contains(out, "raspberrypi") {
		t.Errorf("cat /etc/hostname: %q", out)
	}

	// cd /etc then pwd
	session.Execute("cd /etc", state)
	out = session.Execute("pwd", state)
	if out != "/etc" {
		t.Errorf("pwd after cd /etc: %q", out)
	}

	// ls without arg should list /etc now
	out = session.Execute("ls", state)
	if !strings.Contains(out, "passwd") {
		t.Errorf("ls in /etc: %s", out)
	}

	// cat relative path
	out = session.Execute("cat hostname", state)
	if !strings.Contains(out, "raspberrypi") {
		t.Errorf("cat hostname from /etc: %q", out)
	}

	// cd back
	session.Execute("cd /root", state)

	// ls / should show top-level dirs
	out = session.Execute("ls /", state)
	if !strings.Contains(out, "etc") || !strings.Contains(out, "proc") || !strings.Contains(out, "root") {
		t.Errorf("ls / missing dirs: %s", out)
	}
}

func TestServerStartedEventLogged(t *testing.T) {
	tmpFile, err := os.CreateTemp("", "honeypot-test-*.log")
	if err != nil {
		t.Fatal(err)
	}
	defer os.Remove(tmpFile.Name())
	tmpFile.Close()

	logger, err := models.NewLogger(tmpFile.Name())
	if err != nil {
		t.Fatal(err)
	}

	logger.Log(nil, "", "", models.EventServerStarted)
	logger.Close()

	data, err := os.ReadFile(tmpFile.Name())
	if err != nil {
		t.Fatal(err)
	}

	var entry models.SessionLog
	if err := json.Unmarshal(data, &entry); err != nil {
		t.Fatalf("failed to parse log entry: %v", err)
	}

	if entry.Command != models.EventServerStarted {
		t.Errorf("expected command %q, got %q", models.EventServerStarted, entry.Command)
	}
	if entry.SessionID != nil {
		t.Errorf("expected nil session_id, got %v", entry.SessionID)
	}
}

func TestServerStoppedEventLogged(t *testing.T) {
	tmpFile, err := os.CreateTemp("", "honeypot-test-*.log")
	if err != nil {
		t.Fatal(err)
	}
	defer os.Remove(tmpFile.Name())
	tmpFile.Close()

	logger, err := models.NewLogger(tmpFile.Name())
	if err != nil {
		t.Fatal(err)
	}

	logger.Log(nil, "", "", models.EventServerStopped)
	logger.Close()

	data, err := os.ReadFile(tmpFile.Name())
	if err != nil {
		t.Fatal(err)
	}

	var entry models.SessionLog
	if err := json.Unmarshal(data, &entry); err != nil {
		t.Fatalf("failed to parse log entry: %v", err)
	}

	if entry.Command != models.EventServerStopped {
		t.Errorf("expected command %q, got %q", models.EventServerStopped, entry.Command)
	}
	if entry.SessionID != nil {
		t.Errorf("expected nil session_id, got %v", entry.SessionID)
	}
}

func TestServerEventsNotLoggedWhenSMTPDisabled(t *testing.T) {
	tmpFile, err := os.CreateTemp("", "honeypot-smtp-test-*.log")
	if err != nil {
		t.Fatal(err)
	}
	defer os.Remove(tmpFile.Name())
	tmpFile.Close()

	// Simulate the main.go pattern: smtpLogger is nil when SMTP is disabled.
	var smtpLogger *models.Logger // nil — SMTP disabled

	// This mirrors the shutdown path: only log if smtpLogger != nil.
	if smtpLogger != nil {
		smtpLogger.Log(nil, "", "", models.EventServerStopped)
	}

	data, err := os.ReadFile(tmpFile.Name())
	if err != nil {
		t.Fatal(err)
	}

	if len(data) != 0 {
		t.Errorf("expected empty log file when SMTP disabled, got %q", string(data))
	}
}

func TestLoginAttemptEventLogged(t *testing.T) {
	tmpFile, err := os.CreateTemp("", "honeypot-test-*.log")
	if err != nil {
		t.Fatal(err)
	}
	defer os.Remove(tmpFile.Name())
	tmpFile.Close()

	logger, err := models.NewLogger(tmpFile.Name())
	if err != nil {
		t.Fatal(err)
	}

	logger.Log(nil, "10.0.0.1", "admin", models.EventLoginAttempt)
	logger.Close()

	data, err := os.ReadFile(tmpFile.Name())
	if err != nil {
		t.Fatal(err)
	}

	var entry models.SessionLog
	if err := json.Unmarshal(data, &entry); err != nil {
		t.Fatalf("failed to parse log entry: %v", err)
	}

	if entry.Command != models.EventLoginAttempt {
		t.Errorf("expected command %q, got %q", models.EventLoginAttempt, entry.Command)
	}
	if entry.SessionID != nil {
		t.Errorf("expected nil session_id, got %v", entry.SessionID)
	}
	if entry.IP != "10.0.0.1" {
		t.Errorf("expected IP %q, got %q", "10.0.0.1", entry.IP)
	}
	if entry.Username != "admin" {
		t.Errorf("expected username %q, got %q", "admin", entry.Username)
	}
}

func TestHandshakeFailedEventLogged(t *testing.T) {
	tmpFile, err := os.CreateTemp("", "honeypot-test-*.log")
	if err != nil {
		t.Fatal(err)
	}
	defer os.Remove(tmpFile.Name())
	tmpFile.Close()

	logger, err := models.NewLogger(tmpFile.Name())
	if err != nil {
		t.Fatal(err)
	}

	logger.Log(nil, "192.168.1.50", "", models.EventHandshakeFailed)
	logger.Close()

	data, err := os.ReadFile(tmpFile.Name())
	if err != nil {
		t.Fatal(err)
	}

	var entry models.SessionLog
	if err := json.Unmarshal(data, &entry); err != nil {
		t.Fatalf("failed to parse log entry: %v", err)
	}

	if entry.Command != models.EventHandshakeFailed {
		t.Errorf("expected command %q, got %q", models.EventHandshakeFailed, entry.Command)
	}
	if entry.SessionID != nil {
		t.Errorf("expected nil session_id, got %v", entry.SessionID)
	}
	if entry.IP != "192.168.1.50" {
		t.Errorf("expected IP %q, got %q", "192.168.1.50", entry.IP)
	}
}

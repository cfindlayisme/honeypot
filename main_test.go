package main

import (
	"honeypot/models"
	"honeypot/session"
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

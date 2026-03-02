package models

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// ==========================================================================
// SSHSession construction and basic operations
// ==========================================================================

func TestNewSSHSession(t *testing.T) {
	before := time.Now().UTC()
	s := NewSSHSession("1.2.3.4", "attacker.example.com", "root", "root", "test-id")
	after := time.Now().UTC()

	if s.IP != "1.2.3.4" {
		t.Errorf("IP = %q", s.IP)
	}
	if s.RDNS != "attacker.example.com" {
		t.Errorf("RDNS = %q", s.RDNS)
	}
	if s.User != "root" {
		t.Errorf("User = %q", s.User)
	}
	if s.Password != "root" {
		t.Errorf("Password = %q", s.Password)
	}
	if s.SessionID != "test-id" {
		t.Errorf("SessionID = %q", s.SessionID)
	}
	if s.Timestamp.SessionStart.Before(before) || s.Timestamp.SessionStart.After(after) {
		t.Errorf("SessionStart out of range: %v", s.Timestamp.SessionStart)
	}
	if !s.Timestamp.SessionEnd.IsZero() {
		t.Errorf("SessionEnd should be zero: %v", s.Timestamp.SessionEnd)
	}
	if len(s.Commands) != 0 {
		t.Errorf("Commands should be empty: %d", len(s.Commands))
	}
}

func TestNewSSHSessionEmptyRDNS(t *testing.T) {
	s := NewSSHSession("1.2.3.4", "", "root", "root", "test-id")
	if s.RDNS != "" {
		t.Errorf("RDNS should be empty: %q", s.RDNS)
	}
}

// ==========================================================================
// AddCommand
// ==========================================================================

func TestAddCommand(t *testing.T) {
	s := NewSSHSession("1.2.3.4", "", "root", "root", "test-id")
	before := time.Now().UTC()
	s.AddCommand("ls -la")
	after := time.Now().UTC()

	if len(s.Commands) != 1 {
		t.Fatalf("expected 1 command, got %d", len(s.Commands))
	}
	cmd := s.Commands[0]
	if cmd.Command != "ls -la" {
		t.Errorf("Command = %q", cmd.Command)
	}
	if cmd.Timestamp.Before(before) || cmd.Timestamp.After(after) {
		t.Errorf("Timestamp out of range: %v", cmd.Timestamp)
	}
}

func TestAddCommandMultiple(t *testing.T) {
	s := NewSSHSession("1.2.3.4", "", "root", "root", "test-id")
	cmds := []string{"whoami", "id", "uname -a", "cat /etc/passwd"}
	for _, c := range cmds {
		s.AddCommand(c)
	}
	if len(s.Commands) != len(cmds) {
		t.Fatalf("expected %d commands, got %d", len(cmds), len(s.Commands))
	}
	for i, c := range cmds {
		if s.Commands[i].Command != c {
			t.Errorf("Command[%d] = %q, want %q", i, s.Commands[i].Command, c)
		}
	}
}

func TestAddCommandMaxLimit(t *testing.T) {
	s := NewSSHSession("1.2.3.4", "", "root", "root", "test-id")
	for i := 0; i < MaxSessionCommands+100; i++ {
		s.AddCommand("cmd")
	}
	if len(s.Commands) != MaxSessionCommands {
		t.Errorf("expected %d commands, got %d", MaxSessionCommands, len(s.Commands))
	}
}

func TestAddCommandConcurrent(t *testing.T) {
	s := NewSSHSession("1.2.3.4", "", "root", "root", "test-id")
	var wg sync.WaitGroup
	for i := 0; i < 100; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 50; j++ {
				s.AddCommand("ls")
			}
		}()
	}
	wg.Wait()
	if len(s.Commands) != 5000 {
		t.Errorf("expected 5000 commands, got %d", len(s.Commands))
	}
}

// ==========================================================================
// Finalize
// ==========================================================================

func TestFinalize(t *testing.T) {
	s := NewSSHSession("1.2.3.4", "", "root", "root", "test-id")
	if !s.Timestamp.SessionEnd.IsZero() {
		t.Fatal("SessionEnd should be zero before finalize")
	}

	before := time.Now().UTC()
	s.Finalize()
	after := time.Now().UTC()

	if s.Timestamp.SessionEnd.Before(before) || s.Timestamp.SessionEnd.After(after) {
		t.Errorf("SessionEnd out of range: %v", s.Timestamp.SessionEnd)
	}
}

// ==========================================================================
// JSON serialization
// ==========================================================================

func TestSSHSessionJSON(t *testing.T) {
	s := NewSSHSession("1.2.3.4", "host.example.com", "root", "toor", "uuid-1234")
	s.AddCommand("ls")
	s.AddCommand("cat /etc/passwd")
	s.Finalize()

	data, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}

	var parsed map[string]interface{}
	if err := json.Unmarshal(data, &parsed); err != nil {
		t.Fatal(err)
	}

	if parsed["ip"] != "1.2.3.4" {
		t.Errorf("ip = %v", parsed["ip"])
	}
	if parsed["rdns"] != "host.example.com" {
		t.Errorf("rdns = %v", parsed["rdns"])
	}
	if parsed["user"] != "root" {
		t.Errorf("user = %v", parsed["user"])
	}
	if parsed["password"] != "toor" {
		t.Errorf("password = %v", parsed["password"])
	}
	if parsed["session_id"] != "uuid-1234" {
		t.Errorf("session_id = %v", parsed["session_id"])
	}

	ts, ok := parsed["timestamp"].(map[string]interface{})
	if !ok {
		t.Fatal("timestamp is not an object")
	}
	if _, ok := ts["session_start"]; !ok {
		t.Error("missing session_start")
	}
	if _, ok := ts["session_end"]; !ok {
		t.Error("missing session_end")
	}

	cmds, ok := parsed["commands"].([]interface{})
	if !ok {
		t.Fatal("commands is not an array")
	}
	if len(cmds) != 2 {
		t.Errorf("expected 2 commands, got %d", len(cmds))
	}
}

// ==========================================================================
// Security: malicious data in session fields
// ==========================================================================

func TestSSHSessionMaliciousCommandJSON(t *testing.T) {
	s := NewSSHSession("1.2.3.4", "", "root", "root", "test-id")

	// Commands containing JSON-breaking characters, injection attempts, etc.
	malicious := []string{
		`"; DROP TABLE sessions; --`,
		`<script>alert('xss')</script>`,
		"cmd\x00with\x00nulls",
		"cmd\nwith\nnewlines",
		`{"injected": true}`,
		string(make([]byte, 1024)),
		strings.Repeat("A", 10000),
		"echo `whoami`",
		"echo $(cat /etc/shadow)",
		"\x1b[2J\x1b[Hfakelogin",
	}

	for _, cmd := range malicious {
		s.AddCommand(cmd)
	}

	// Must serialize without error — json.Encoder must handle all of these.
	data, err := json.Marshal(s)
	if err != nil {
		t.Fatalf("JSON marshal failed: %v", err)
	}

	// Must be valid JSON.
	var parsed map[string]interface{}
	if err := json.Unmarshal(data, &parsed); err != nil {
		t.Fatalf("JSON unmarshal failed: %v", err)
	}

	cmds, _ := parsed["commands"].([]interface{})
	if len(cmds) != len(malicious) {
		t.Errorf("expected %d commands, got %d", len(malicious), len(cmds))
	}
}

func TestSSHSessionMaliciousIPAndUser(t *testing.T) {
	// Ensure malicious data in IP/user/password fields doesn't break JSON.
	maliciousValues := []string{
		`"; DROP TABLE --`,
		"\x00\x01\x02",
		strings.Repeat("A", 10000),
		"<script>alert(1)</script>",
		`{"inject": true}`,
	}

	for _, v := range maliciousValues {
		s := NewSSHSession(v, v, v, v, "test-id")
		s.AddCommand("ls")
		s.Finalize()

		data, err := json.Marshal(s)
		if err != nil {
			t.Fatalf("marshal with malicious %q failed: %v", v, err)
		}
		var parsed map[string]interface{}
		if err := json.Unmarshal(data, &parsed); err != nil {
			t.Fatalf("unmarshal with malicious %q failed: %v", v, err)
		}
	}
}

// ==========================================================================
// SessionLogger
// ==========================================================================

func TestSessionLoggerWritesJSON(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "sessions.log")

	logger, err := NewSessionLogger(path)
	if err != nil {
		t.Fatal(err)
	}

	s := NewSSHSession("10.0.0.1", "host.local.", "root", "password123", "session-abc")
	s.AddCommand("whoami")
	s.AddCommand("cat /etc/passwd")
	s.Finalize()

	if err := logger.LogSession(s); err != nil {
		t.Fatal(err)
	}
	logger.Close()

	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}

	// Should be valid JSON.
	var parsed SSHSession
	if err := json.Unmarshal(data, &parsed); err != nil {
		t.Fatalf("invalid JSON: %v\ndata: %s", err, data)
	}
	if parsed.IP != "10.0.0.1" {
		t.Errorf("IP = %q", parsed.IP)
	}
	if parsed.SessionID != "session-abc" {
		t.Errorf("SessionID = %q", parsed.SessionID)
	}
	if len(parsed.Commands) != 2 {
		t.Errorf("Commands count = %d", len(parsed.Commands))
	}
}

func TestSessionLoggerMultipleSessions(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "sessions.log")

	logger, err := NewSessionLogger(path)
	if err != nil {
		t.Fatal(err)
	}

	for i := 0; i < 5; i++ {
		s := NewSSHSession("10.0.0.1", "", "root", "root", "session")
		s.AddCommand("ls")
		s.Finalize()
		if err := logger.LogSession(s); err != nil {
			t.Fatal(err)
		}
	}
	logger.Close()

	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}

	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	if len(lines) != 5 {
		t.Errorf("expected 5 lines, got %d", len(lines))
	}

	// Each line should be valid JSON.
	for i, line := range lines {
		var s SSHSession
		if err := json.Unmarshal([]byte(line), &s); err != nil {
			t.Errorf("line %d invalid JSON: %v", i, err)
		}
	}
}

func TestSessionLoggerConcurrentWrites(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "sessions.log")

	logger, err := NewSessionLogger(path)
	if err != nil {
		t.Fatal(err)
	}

	var wg sync.WaitGroup
	for i := 0; i < 50; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			s := NewSSHSession("10.0.0.1", "", "root", "root", "session")
			s.AddCommand("ls")
			s.Finalize()
			logger.LogSession(s)
		}()
	}
	wg.Wait()
	logger.Close()

	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}

	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	if len(lines) != 50 {
		t.Errorf("expected 50 lines, got %d", len(lines))
	}
}

// ==========================================================================
// MaxSessionCommands constant validation
// ==========================================================================

func TestMaxSessionCommandsReasonable(t *testing.T) {
	if MaxSessionCommands < 100 {
		t.Errorf("MaxSessionCommands too small: %d", MaxSessionCommands)
	}
	if MaxSessionCommands > 1_000_000 {
		t.Errorf("MaxSessionCommands too large: %d", MaxSessionCommands)
	}
}

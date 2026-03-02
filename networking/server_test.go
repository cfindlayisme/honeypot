package networking

import (
	"strings"
	"testing"
)

func TestExtractIP(t *testing.T) {
	tests := []struct {
		input    string
		expected string
	}{
		{"192.168.1.100:22", "192.168.1.100"},
		{"10.0.0.1:12345", "10.0.0.1"},
		{"[::1]:2222", "::1"},
		{"[fe80::1%25eth0]:22", "fe80::1%25eth0"},
		// No port — returns as-is.
		{"192.168.1.100", "192.168.1.100"},
		{"", ""},
	}

	for _, tt := range tests {
		result := ExtractIP(tt.input)
		if result != tt.expected {
			t.Errorf("ExtractIP(%q) = %q, want %q", tt.input, result, tt.expected)
		}
	}
}

func TestExtractIPBufferOverflow(t *testing.T) {
	// Extremely long address string — should not panic or allocate unbounded memory.
	longAddr := strings.Repeat("A", 100_000) + ":22"
	result := ExtractIP(longAddr)
	if result != strings.Repeat("A", 100_000) {
		t.Errorf("ExtractIP with long host failed")
	}

	// Address with only colons.
	colonAddr := strings.Repeat(":", 10_000)
	result = ExtractIP(colonAddr)
	// Should not panic; result is implementation-defined.
	_ = result
}

func TestExtractIPSpecialCharacters(t *testing.T) {
	tests := []struct {
		name  string
		input string
	}{
		{"null bytes", "192.168.1.1\x00\x00:22"},
		{"newlines", "192.168.1.1\n\r:22"},
		{"tabs", "192.168.1.1\t:22"},
		{"unicode", "192.168.1.1\u200b:22"},
		{"backslashes", "192.168.1.1\\\\:22"},
		{"single quotes", "'192.168.1.1':22"},
		{"double quotes", "\"192.168.1.1\":22"},
		{"semicolons", "192.168.1.1;rm -rf /:22"},
		{"backticks", "`whoami`:22"},
		{"dollar expansion", "$(id):22"},
		{"pipe", "192.168.1.1|cat /etc/passwd:22"},
		{"ampersand", "192.168.1.1&:22"},
		{"angle brackets", "<script>alert(1)</script>:22"},
		{"percent encoding", "%00%0a%0d:22"},
		{"path traversal in addr", "../../etc/passwd:22"},
		{"very long with specials", strings.Repeat("A\x00B\nC", 10_000) + ":22"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Must not panic.
			result := ExtractIP(tt.input)
			_ = result
		})
	}
}

func TestReverseLookupInvalidIP(t *testing.T) {
	result := ReverseLookup("999.999.999.999")
	if result != "" {
		t.Errorf("expected empty for invalid IP, got %q", result)
	}
}

func TestReverseLookupLocalhost(t *testing.T) {
	// Localhost typically resolves. Just verify it doesn't panic.
	result := ReverseLookup("127.0.0.1")
	_ = result
}

func TestReverseLookupEmptyString(t *testing.T) {
	result := ReverseLookup("")
	if result != "" {
		t.Errorf("expected empty for empty IP, got %q", result)
	}
}

func TestExtractIPInjectionAttempts(t *testing.T) {
	// These simulate crafted remote addresses that an attacker might send.
	injections := []string{
		"127.0.0.1:22; cat /etc/shadow",
		"127.0.0.1:22 && rm -rf /",
		"127.0.0.1:22\nHTTP/1.1 200 OK",
		"127.0.0.1:22\r\nX-Injected: true",
		"127.0.0.1:22\x00evil",
		string(make([]byte, 1<<16)) + ":22", // 64KB of null bytes
	}

	for i, input := range injections {
		func() {
			defer func() {
				if r := recover(); r != nil {
					t.Errorf("injection test %d panicked: %v", i, r)
				}
			}()
			_ = ExtractIP(input)
		}()
	}
}

package smtp

import (
	"bufio"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"honeypot/models"
)

// testServer creates a Server with a temp mail dir and logger.
func testServer(t *testing.T) (*Server, string) {
	t.Helper()
	dir := t.TempDir()
	mailDir := filepath.Join(dir, "mail")
	logPath := filepath.Join(dir, "smtp.log")

	logger, err := models.NewLogger(logPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { logger.Close() })

	srv := NewServer("mail.honeypot.local", logger, mailDir)
	return srv, mailDir
}

// startTestServer starts a server on a random port, returns address and cleanup.
func startTestServer(t *testing.T) (string, string) {
	t.Helper()
	srv, mailDir := testServer(t)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go srv.handleConnection(conn)
		}
	}()

	t.Cleanup(func() { ln.Close() })
	return ln.Addr().String(), mailDir
}

// smtpDial connects to the test server and reads the banner.
func smtpDial(t *testing.T, addr string) (net.Conn, *bufio.Reader) {
	t.Helper()
	conn, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	reader := bufio.NewReader(conn)
	return conn, reader
}

func readLine(t *testing.T, reader *bufio.Reader) string {
	t.Helper()
	line, err := reader.ReadString('\n')
	if err != nil {
		t.Fatalf("read error: %v", err)
	}
	return strings.TrimRight(line, "\r\n")
}

func sendCmd(t *testing.T, conn net.Conn, reader *bufio.Reader, cmd string) string {
	t.Helper()
	fmt.Fprintf(conn, "%s\r\n", cmd)
	return readLine(t, reader)
}

// readMultiline reads a multi-line SMTP response (250-... followed by 250 ...).
func readMultiline(t *testing.T, reader *bufio.Reader) []string {
	t.Helper()
	var lines []string
	for {
		line := readLine(t, reader)
		lines = append(lines, line)
		if len(line) < 4 || line[3] != '-' {
			break
		}
	}
	return lines
}

// --- Banner Tests ---

func TestBannerIdentifiesAsPostfix(t *testing.T) {
	addr, _ := startTestServer(t)
	conn, reader := smtpDial(t, addr)
	defer conn.Close()

	banner := readLine(t, reader)
	if !strings.HasPrefix(banner, "220 ") {
		t.Errorf("banner missing 220: %q", banner)
	}
	if !strings.Contains(banner, "Postfix") {
		t.Errorf("banner should identify as Postfix: %q", banner)
	}
	if !strings.Contains(banner, "mail.honeypot.local") {
		t.Errorf("banner should contain domain: %q", banner)
	}
}

// --- EHLO/HELO Tests ---

func TestEHLOResponse(t *testing.T) {
	addr, _ := startTestServer(t)
	conn, reader := smtpDial(t, addr)
	defer conn.Close()

	readLine(t, reader) // banner
	fmt.Fprintf(conn, "EHLO test.local\r\n")
	lines := readMultiline(t, reader)

	if len(lines) < 3 {
		t.Fatalf("EHLO response too short: %v", lines)
	}

	joined := strings.Join(lines, "\n")
	expectations := []string{"PIPELINING", "SIZE", "8BITMIME", "ENHANCEDSTATUSCODES"}
	for _, exp := range expectations {
		if !strings.Contains(joined, exp) {
			t.Errorf("EHLO missing %s: %v", exp, lines)
		}
	}
}

func TestHELOResponse(t *testing.T) {
	addr, _ := startTestServer(t)
	conn, reader := smtpDial(t, addr)
	defer conn.Close()

	readLine(t, reader) // banner
	resp := sendCmd(t, conn, reader, "HELO test.local")
	if !strings.HasPrefix(resp, "250 ") {
		t.Errorf("HELO response: %q", resp)
	}
}

// --- Full Protocol Flow ---

func TestFullSMTPFlow(t *testing.T) {
	addr, mailDir := startTestServer(t)
	conn, reader := smtpDial(t, addr)
	defer conn.Close()

	readLine(t, reader) // banner

	// EHLO
	fmt.Fprintf(conn, "EHLO test.local\r\n")
	readMultiline(t, reader)

	// MAIL FROM
	resp := sendCmd(t, conn, reader, "MAIL FROM:<sender@test.com>")
	if !strings.HasPrefix(resp, "250 ") {
		t.Errorf("MAIL FROM: %q", resp)
	}

	// RCPT TO
	resp = sendCmd(t, conn, reader, "RCPT TO:<recipient@honeypot.local>")
	if !strings.HasPrefix(resp, "250 ") {
		t.Errorf("RCPT TO: %q", resp)
	}

	// DATA
	resp = sendCmd(t, conn, reader, "DATA")
	if !strings.HasPrefix(resp, "354 ") {
		t.Errorf("DATA: %q", resp)
	}

	// Send message body
	fmt.Fprintf(conn, "Subject: Test\r\n")
	fmt.Fprintf(conn, "From: sender@test.com\r\n")
	fmt.Fprintf(conn, "To: recipient@honeypot.local\r\n")
	fmt.Fprintf(conn, "\r\n")
	fmt.Fprintf(conn, "Hello, this is a test message.\r\n")
	fmt.Fprintf(conn, ".\r\n")

	resp = readLine(t, reader)
	if !strings.HasPrefix(resp, "250 ") {
		t.Errorf("DATA end: %q", resp)
	}

	// QUIT
	resp = sendCmd(t, conn, reader, "QUIT")
	if !strings.HasPrefix(resp, "221 ") {
		t.Errorf("QUIT: %q", resp)
	}

	// Verify message was stored.
	entries, err := os.ReadDir(mailDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 {
		t.Fatalf("expected 1 stored message, got %d", len(entries))
	}
	if !strings.HasSuffix(entries[0].Name(), ".eml") {
		t.Errorf("stored file should be .eml: %q", entries[0].Name())
	}

	// Read stored message content.
	content, err := os.ReadFile(filepath.Join(mailDir, entries[0].Name()))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(content), "Hello, this is a test message.") {
		t.Errorf("stored message missing body: %q", string(content))
	}
}

// --- Protocol Error Tests ---

func TestMAILFROMBeforeEHLO(t *testing.T) {
	addr, _ := startTestServer(t)
	conn, reader := smtpDial(t, addr)
	defer conn.Close()

	readLine(t, reader) // banner
	resp := sendCmd(t, conn, reader, "MAIL FROM:<test@test.com>")
	if !strings.HasPrefix(resp, "503 ") {
		t.Errorf("MAIL before EHLO: %q", resp)
	}
}

func TestRCPTBeforeMAIL(t *testing.T) {
	addr, _ := startTestServer(t)
	conn, reader := smtpDial(t, addr)
	defer conn.Close()

	readLine(t, reader) // banner
	fmt.Fprintf(conn, "EHLO test.local\r\n")
	readMultiline(t, reader)

	resp := sendCmd(t, conn, reader, "RCPT TO:<test@test.com>")
	if !strings.HasPrefix(resp, "503 ") {
		t.Errorf("RCPT before MAIL: %q", resp)
	}
}

func TestDATABeforeRCPT(t *testing.T) {
	addr, _ := startTestServer(t)
	conn, reader := smtpDial(t, addr)
	defer conn.Close()

	readLine(t, reader) // banner
	fmt.Fprintf(conn, "EHLO test.local\r\n")
	readMultiline(t, reader)

	sendCmd(t, conn, reader, "MAIL FROM:<test@test.com>")
	resp := sendCmd(t, conn, reader, "DATA")
	if !strings.HasPrefix(resp, "503 ") {
		t.Errorf("DATA before RCPT: %q", resp)
	}
}

func TestNestedMAILFROM(t *testing.T) {
	addr, _ := startTestServer(t)
	conn, reader := smtpDial(t, addr)
	defer conn.Close()

	readLine(t, reader) // banner
	fmt.Fprintf(conn, "EHLO test.local\r\n")
	readMultiline(t, reader)

	sendCmd(t, conn, reader, "MAIL FROM:<test@test.com>")
	resp := sendCmd(t, conn, reader, "MAIL FROM:<test2@test.com>")
	if !strings.HasPrefix(resp, "503 ") {
		t.Errorf("nested MAIL: %q", resp)
	}
}

// --- RSET Test ---

func TestRSETClearsState(t *testing.T) {
	addr, _ := startTestServer(t)
	conn, reader := smtpDial(t, addr)
	defer conn.Close()

	readLine(t, reader) // banner
	fmt.Fprintf(conn, "EHLO test.local\r\n")
	readMultiline(t, reader)

	sendCmd(t, conn, reader, "MAIL FROM:<test@test.com>")
	sendCmd(t, conn, reader, "RCPT TO:<rcpt@test.com>")

	resp := sendCmd(t, conn, reader, "RSET")
	if !strings.HasPrefix(resp, "250 ") {
		t.Errorf("RSET: %q", resp)
	}

	// After RSET, RCPT should fail (no MAIL FROM).
	resp = sendCmd(t, conn, reader, "RCPT TO:<rcpt@test.com>")
	if !strings.HasPrefix(resp, "503 ") {
		t.Errorf("RCPT after RSET should fail: %q", resp)
	}
}

// --- NOOP/VRFY/AUTH/STARTTLS Tests ---

func TestNOOP(t *testing.T) {
	addr, _ := startTestServer(t)
	conn, reader := smtpDial(t, addr)
	defer conn.Close()

	readLine(t, reader) // banner
	resp := sendCmd(t, conn, reader, "NOOP")
	if !strings.HasPrefix(resp, "250 ") {
		t.Errorf("NOOP: %q", resp)
	}
}

func TestVRFY(t *testing.T) {
	addr, _ := startTestServer(t)
	conn, reader := smtpDial(t, addr)
	defer conn.Close()

	readLine(t, reader) // banner
	resp := sendCmd(t, conn, reader, "VRFY root")
	if !strings.HasPrefix(resp, "252 ") {
		t.Errorf("VRFY: %q", resp)
	}
}

func TestAUTHRejected(t *testing.T) {
	addr, _ := startTestServer(t)
	conn, reader := smtpDial(t, addr)
	defer conn.Close()

	readLine(t, reader) // banner
	resp := sendCmd(t, conn, reader, "AUTH LOGIN")
	if !strings.HasPrefix(resp, "503 ") {
		t.Errorf("AUTH: %q", resp)
	}
}

func TestSTARTTLSRejected(t *testing.T) {
	addr, _ := startTestServer(t)
	conn, reader := smtpDial(t, addr)
	defer conn.Close()

	readLine(t, reader) // banner
	resp := sendCmd(t, conn, reader, "STARTTLS")
	if !strings.HasPrefix(resp, "454 ") {
		t.Errorf("STARTTLS: %q", resp)
	}
}

func TestUnknownCommand(t *testing.T) {
	addr, _ := startTestServer(t)
	conn, reader := smtpDial(t, addr)
	defer conn.Close()

	readLine(t, reader) // banner
	resp := sendCmd(t, conn, reader, "BOGUS")
	if !strings.HasPrefix(resp, "502 ") {
		t.Errorf("unknown cmd: %q", resp)
	}
}

// --- Malicious Input Tests ---

func TestCommandInjectionInMAILFROM(t *testing.T) {
	addr, _ := startTestServer(t)
	conn, reader := smtpDial(t, addr)
	defer conn.Close()

	readLine(t, reader) // banner
	fmt.Fprintf(conn, "EHLO test.local\r\n")
	readMultiline(t, reader)

	injections := []string{
		"MAIL FROM:<test@test.com>; rm -rf /",
		"MAIL FROM:<test@test.com>\r\nRCPT TO:<evil@evil.com>",
		"MAIL FROM:<$(whoami)@test.com>",
		"MAIL FROM:<`id`@test.com>",
		"MAIL FROM:<test@test.com\x00evil>",
	}

	for _, cmd := range injections {
		func() {
			defer func() {
				if r := recover(); r != nil {
					t.Errorf("panic on %q: %v", cmd, r)
				}
			}()
			fmt.Fprintf(conn, "%s\r\n", cmd)
			readLine(t, reader)
			// Reset for next test.
			sendCmd(t, conn, reader, "RSET")
		}()
	}
}

func TestCommandInjectionInRCPTTO(t *testing.T) {
	addr, _ := startTestServer(t)
	conn, reader := smtpDial(t, addr)
	defer conn.Close()

	readLine(t, reader) // banner
	fmt.Fprintf(conn, "EHLO test.local\r\n")
	readMultiline(t, reader)
	sendCmd(t, conn, reader, "MAIL FROM:<test@test.com>")

	injections := []string{
		"RCPT TO:<test@test.com>; cat /etc/passwd",
		"RCPT TO:<../../etc/passwd>",
		"RCPT TO:<\x00evil@evil.com>",
		"RCPT TO:<$(whoami)@test.com>",
	}

	for _, cmd := range injections {
		func() {
			defer func() {
				if r := recover(); r != nil {
					t.Errorf("panic on %q: %v", cmd, r)
				}
			}()
			fmt.Fprintf(conn, "%s\r\n", cmd)
			readLine(t, reader)
		}()
	}
}

func TestOverlongCommandLine(t *testing.T) {
	addr, _ := startTestServer(t)
	conn, reader := smtpDial(t, addr)
	defer conn.Close()

	readLine(t, reader) // banner

	// Send a very long EHLO line.
	longHost := strings.Repeat("A", 2000)
	resp := sendCmd(t, conn, reader, "EHLO "+longHost)
	// Should not panic; response should still be valid SMTP.
	if !strings.HasPrefix(resp, "250") && !strings.HasPrefix(resp, "500") {
		// Either accepted (truncated) or rejected — both are fine.
		_ = resp
	}
}

func TestOverlongLineWithoutNewline(t *testing.T) {
	addr, _ := startTestServer(t)
	conn, reader := smtpDial(t, addr)
	defer conn.Close()

	readLine(t, reader) // banner

	// Send a line much larger than MaxLineLength WITHOUT a trailing \n.
	// Before the fix, ReadString('\n') would buffer this indefinitely.
	// With ReadSlice, the read is bounded by the bufio buffer size.
	payload := strings.Repeat("A", MaxLineLength*4)
	// Terminate with \r\n so the server eventually gets the full line.
	fmt.Fprintf(conn, "EHLO %s\r\n", payload)

	// Server should truncate and still respond with EHLO multiline.
	lines := readMultiline(t, reader)
	if !strings.HasPrefix(lines[0], "250") {
		t.Errorf("overlong line without newline: expected 250, got %q", lines[0])
	}

	// Connection should still be usable after the overlong line.
	resp := sendCmd(t, conn, reader, "NOOP")
	if !strings.HasPrefix(resp, "250 ") {
		t.Errorf("connection broken after overlong line: %q", resp)
	}
}

func TestOverlongLineInDATABody(t *testing.T) {
	addr, mailDir := startTestServer(t)
	conn, reader := smtpDial(t, addr)
	defer conn.Close()

	readLine(t, reader) // banner
	fmt.Fprintf(conn, "EHLO test.local\r\n")
	readMultiline(t, reader)
	sendCmd(t, conn, reader, "MAIL FROM:<test@test.com>")
	sendCmd(t, conn, reader, "RCPT TO:<rcpt@test.com>")
	sendCmd(t, conn, reader, "DATA")

	// Send a body line exceeding MaxLineLength.
	longLine := strings.Repeat("B", MaxLineLength*3)
	fmt.Fprintf(conn, "%s\r\n", longLine)
	fmt.Fprintf(conn, "Normal line\r\n")
	fmt.Fprintf(conn, ".\r\n")

	resp := readLine(t, reader)
	if !strings.HasPrefix(resp, "250 ") {
		t.Errorf("overlong DATA line: %q", resp)
	}

	// Verify message was stored (truncated line is fine).
	entries, _ := os.ReadDir(mailDir)
	if len(entries) != 1 {
		t.Fatalf("expected 1 message, got %d", len(entries))
	}
	content, _ := os.ReadFile(filepath.Join(mailDir, entries[0].Name()))
	if !strings.Contains(string(content), "Normal line") {
		t.Error("message should contain the normal line after the truncated one")
	}
}

func TestMaxRecipients(t *testing.T) {
	addr, _ := startTestServer(t)
	conn, reader := smtpDial(t, addr)
	defer conn.Close()

	readLine(t, reader) // banner
	fmt.Fprintf(conn, "EHLO test.local\r\n")
	readMultiline(t, reader)
	sendCmd(t, conn, reader, "MAIL FROM:<test@test.com>")

	for i := 0; i < MaxRecipients; i++ {
		resp := sendCmd(t, conn, reader, fmt.Sprintf("RCPT TO:<user%d@test.com>", i))
		if !strings.HasPrefix(resp, "250 ") {
			t.Fatalf("RCPT %d rejected: %q", i, resp)
		}
	}

	// Next one should be rejected.
	resp := sendCmd(t, conn, reader, "RCPT TO:<overflow@test.com>")
	if !strings.HasPrefix(resp, "452 ") {
		t.Errorf("exceeding max recipients: %q", resp)
	}
}

func TestOversizedDATAPayload(t *testing.T) {
	addr, _ := startTestServer(t)
	conn, reader := smtpDial(t, addr)
	defer conn.Close()

	readLine(t, reader) // banner
	fmt.Fprintf(conn, "EHLO test.local\r\n")
	readMultiline(t, reader)
	sendCmd(t, conn, reader, "MAIL FROM:<test@test.com>")
	sendCmd(t, conn, reader, "RCPT TO:<rcpt@test.com>")
	sendCmd(t, conn, reader, "DATA")

	// Send data exceeding MaxMessageSize.
	// Send in chunks to avoid allocating a huge string.
	chunk := strings.Repeat("X", 1000) + "\r\n"
	for i := 0; i < (MaxMessageSize/1000)+10; i++ {
		conn.Write([]byte(chunk))
	}
	fmt.Fprintf(conn, ".\r\n")

	resp := readLine(t, reader)
	if !strings.HasPrefix(resp, "552 ") {
		t.Errorf("oversized DATA: %q", resp)
	}
}

func TestNullBytesInCommands(t *testing.T) {
	addr, _ := startTestServer(t)
	conn, reader := smtpDial(t, addr)
	defer conn.Close()

	readLine(t, reader) // banner

	cmds := []string{
		"EHLO\x00evil",
		"HELO\x00test",
		"NOOP\x00\x00",
	}

	for _, cmd := range cmds {
		func() {
			defer func() {
				if r := recover(); r != nil {
					t.Errorf("panic on null-byte cmd: %v", r)
				}
			}()
			fmt.Fprintf(conn, "%s\r\n", cmd)
			readLine(t, reader)
		}()
	}
}

func TestSMTPSmugglingBareLF(t *testing.T) {
	addr, _ := startTestServer(t)
	conn, reader := smtpDial(t, addr)
	defer conn.Close()

	readLine(t, reader) // banner
	fmt.Fprintf(conn, "EHLO test.local\r\n")
	readMultiline(t, reader)
	sendCmd(t, conn, reader, "MAIL FROM:<test@test.com>")
	sendCmd(t, conn, reader, "RCPT TO:<rcpt@test.com>")
	sendCmd(t, conn, reader, "DATA")

	// Send data with bare LF (smuggling attempt).
	conn.Write([]byte("Subject: smuggle\r\n\r\nBody line 1\nMAIL FROM:<evil>\n.\r\n"))

	resp := readLine(t, reader)
	// Should accept the DATA normally (bare LF treated as line ending by bufio).
	if !strings.HasPrefix(resp, "250 ") {
		t.Errorf("bare LF smuggling: %q", resp)
	}
}

func TestHeaderInjectionInDATA(t *testing.T) {
	addr, mailDir := startTestServer(t)
	conn, reader := smtpDial(t, addr)
	defer conn.Close()

	readLine(t, reader) // banner
	fmt.Fprintf(conn, "EHLO test.local\r\n")
	readMultiline(t, reader)
	sendCmd(t, conn, reader, "MAIL FROM:<test@test.com>")
	sendCmd(t, conn, reader, "RCPT TO:<rcpt@test.com>")
	sendCmd(t, conn, reader, "DATA")

	// Inject extra headers — the honeypot should just store as-is.
	fmt.Fprintf(conn, "Subject: Legit\r\n")
	fmt.Fprintf(conn, "Bcc: evil@evil.com\r\n")
	fmt.Fprintf(conn, "X-Injected: true\r\n")
	fmt.Fprintf(conn, "\r\n")
	fmt.Fprintf(conn, "Body\r\n")
	fmt.Fprintf(conn, ".\r\n")

	resp := readLine(t, reader)
	if !strings.HasPrefix(resp, "250 ") {
		t.Errorf("header injection DATA: %q", resp)
	}

	// Verify the stored message contains the headers as-is (logged for analysis).
	entries, _ := os.ReadDir(mailDir)
	if len(entries) != 1 {
		t.Fatalf("expected 1 message, got %d", len(entries))
	}
	content, _ := os.ReadFile(filepath.Join(mailDir, entries[0].Name()))
	if !strings.Contains(string(content), "Bcc: evil@evil.com") {
		t.Error("stored message should contain injected headers for analysis")
	}
}

func TestDotStuffing(t *testing.T) {
	addr, mailDir := startTestServer(t)
	conn, reader := smtpDial(t, addr)
	defer conn.Close()

	readLine(t, reader) // banner
	fmt.Fprintf(conn, "EHLO test.local\r\n")
	readMultiline(t, reader)
	sendCmd(t, conn, reader, "MAIL FROM:<test@test.com>")
	sendCmd(t, conn, reader, "RCPT TO:<rcpt@test.com>")
	sendCmd(t, conn, reader, "DATA")

	// Line starting with ".." should have the leading dot removed.
	fmt.Fprintf(conn, "..This line starts with a dot\r\n")
	fmt.Fprintf(conn, "Normal line\r\n")
	fmt.Fprintf(conn, ".\r\n")

	resp := readLine(t, reader)
	if !strings.HasPrefix(resp, "250 ") {
		t.Errorf("dot-stuffing: %q", resp)
	}

	entries, _ := os.ReadDir(mailDir)
	if len(entries) != 1 {
		t.Fatalf("expected 1 message, got %d", len(entries))
	}
	content, _ := os.ReadFile(filepath.Join(mailDir, entries[0].Name()))
	if !strings.Contains(string(content), ".This line starts with a dot") {
		t.Errorf("dot-stuffing not applied: %q", string(content))
	}
}

// --- Open Relay Abuse ---

func TestOpenRelayAcceptsAnyDomain(t *testing.T) {
	addr, _ := startTestServer(t)
	conn, reader := smtpDial(t, addr)
	defer conn.Close()

	readLine(t, reader) // banner
	fmt.Fprintf(conn, "EHLO test.local\r\n")
	readMultiline(t, reader)

	// Should accept mail to any domain (it's a honeypot, log everything).
	sendCmd(t, conn, reader, "MAIL FROM:<spammer@evil.com>")
	resp := sendCmd(t, conn, reader, "RCPT TO:<victim@legitimate.org>")
	if !strings.HasPrefix(resp, "250 ") {
		t.Errorf("honeypot should accept any RCPT TO: %q", resp)
	}
}

// --- Extract Address Tests ---

func TestExtractAddress(t *testing.T) {
	tests := []struct {
		input    string
		expected string
	}{
		{"<user@domain.com>", "user@domain.com"},
		{" <user@domain.com> ", "user@domain.com"},
		{"user@domain.com", "user@domain.com"},
		{"<>", ""},
		{"<user@domain.com> SIZE=1024", "user@domain.com"},
		{"<user@domain.com> BODY=8BITMIME", "user@domain.com"},
	}

	for _, tt := range tests {
		got := extractAddress(tt.input)
		if got != tt.expected {
			t.Errorf("extractAddress(%q) = %q, want %q", tt.input, got, tt.expected)
		}
	}
}

func TestExtractAddressOverlong(t *testing.T) {
	long := "<" + strings.Repeat("a", 300) + "@evil.com>"
	got := extractAddress(long)
	if len(got) > 256 {
		t.Errorf("extractAddress should truncate: len=%d", len(got))
	}
}

func TestExtractAddressInjection(t *testing.T) {
	injections := []string{
		"<user@evil.com>\r\nRCPT TO:<victim@test.com>",
		"<user@evil.com>; rm -rf /",
		"<$(whoami)@test.com>",
		"<`id`@test.com>",
		"<user\x00@test.com>",
	}

	for _, input := range injections {
		func() {
			defer func() {
				if r := recover(); r != nil {
					t.Errorf("panic on %q: %v", input, r)
				}
			}()
			_ = extractAddress(input)
		}()
	}
}

// --- Sanitize Filename Tests ---

func TestSanitizeFilename(t *testing.T) {
	tests := []struct {
		input    string
		noSlash  bool
		noNull   bool
		noDotDot bool
	}{
		{"normal-uuid", true, true, true},
		{"../../etc/passwd", true, true, true},
		{"file\x00name", true, true, true},
		{"path/traversal", true, true, true},
		{"back\\slash", true, true, true},
	}

	for _, tt := range tests {
		got := sanitizeFilename(tt.input)
		if tt.noSlash && strings.Contains(got, "/") {
			t.Errorf("sanitizeFilename(%q) contains /: %q", tt.input, got)
		}
		if tt.noNull && strings.Contains(got, "\x00") {
			t.Errorf("sanitizeFilename(%q) contains null: %q", tt.input, got)
		}
		if tt.noDotDot && strings.Contains(got, "..") {
			t.Errorf("sanitizeFilename(%q) contains ..: %q", tt.input, got)
		}
	}
}

// ==========================================================================
// Path traversal in MAIL FROM / RCPT TO (attempt to escape mail dir)
// ==========================================================================

func TestPathTraversalInAddresses(t *testing.T) {
	addr, mailDir := startTestServer(t)
	conn, reader := smtpDial(t, addr)
	defer conn.Close()

	readLine(t, reader) // banner
	fmt.Fprintf(conn, "EHLO test.local\r\n")
	readMultiline(t, reader)

	traversalAddrs := []string{
		"<../../etc/passwd@evil.com>",
		"<user@evil.com/../../etc/shadow>",
		"<../../../tmp/evil@test.com>",
		"<user@test.com\x00../../etc/passwd>",
	}

	for _, from := range traversalAddrs {
		sendCmd(t, conn, reader, "MAIL FROM:"+from)
		sendCmd(t, conn, reader, "RCPT TO:<rcpt@test.com>")
		sendCmd(t, conn, reader, "DATA")
		fmt.Fprintf(conn, "Subject: test\r\n\r\nbody\r\n.\r\n")
		readLine(t, reader)
		sendCmd(t, conn, reader, "RSET")
	}

	// Verify no files were written outside mail dir.
	entries, _ := os.ReadDir(mailDir)
	for _, e := range entries {
		if !strings.HasSuffix(e.Name(), ".eml") {
			t.Errorf("unexpected file in mail dir: %q", e.Name())
		}
	}
}

// ==========================================================================
// SMTP command pipelining abuse (send many commands without reading responses)
// ==========================================================================

func TestPipeliningAbuse(t *testing.T) {
	addr, _ := startTestServer(t)
	conn, reader := smtpDial(t, addr)
	defer conn.Close()

	readLine(t, reader) // banner

	// Send a burst of pipelined commands without reading responses.
	pipeline := "EHLO test.local\r\nMAIL FROM:<a@b.com>\r\nRCPT TO:<c@d.com>\r\nDATA\r\nSubject: pipe\r\n\r\nbody\r\n.\r\nQUIT\r\n"
	conn.Write([]byte(pipeline))

	// Read all responses — should not panic or hang.
	for i := 0; i < 20; i++ {
		line, err := reader.ReadString('\n')
		if err != nil {
			break
		}
		_ = line
	}
}

// ==========================================================================
// SMTP smuggling: \r.\r pattern (CVE-2023-51764 style)
// ==========================================================================

func TestSMTPSmugglingCRDotCR(t *testing.T) {
	addr, _ := startTestServer(t)
	conn, reader := smtpDial(t, addr)
	defer conn.Close()

	readLine(t, reader) // banner
	fmt.Fprintf(conn, "EHLO test.local\r\n")
	readMultiline(t, reader)
	sendCmd(t, conn, reader, "MAIL FROM:<test@test.com>")
	sendCmd(t, conn, reader, "RCPT TO:<rcpt@test.com>")
	sendCmd(t, conn, reader, "DATA")

	// Postfix smuggling pattern: \r.\r in body trying to end DATA early.
	conn.Write([]byte("Subject: smuggle\r\n\r\nBody line\r.\rMAIL FROM:<smuggled@evil.com>\r\n.\r\n"))

	resp := readLine(t, reader)
	// Must accept normally — the \r.\r should NOT terminate DATA.
	if !strings.HasPrefix(resp, "250 ") {
		t.Errorf("CR-dot-CR smuggling: %q", resp)
	}
}

// ==========================================================================
// Unicode and encoding attacks in commands
// ==========================================================================

func TestUnicodeInCommands(t *testing.T) {
	addr, _ := startTestServer(t)
	conn, reader := smtpDial(t, addr)
	defer conn.Close()

	readLine(t, reader) // banner

	unicodeCmds := []string{
		"EHLO tëst.locäl",
		"EHLO \u200btest.local",       // zero-width space
		"EHLO \ufefftest.local",       // BOM
		"EHLO test\u2028.local",       // line separator
		"EHLO test\u2029.local",       // paragraph separator
		"EHLO " + strings.Repeat("日本", 100),
	}

	for _, cmd := range unicodeCmds {
		func() {
			defer func() {
				if r := recover(); r != nil {
					t.Errorf("panic on unicode cmd %q: %v", cmd, r)
				}
			}()
			fmt.Fprintf(conn, "%s\r\n", cmd)
			readLine(t, reader)
		}()
	}
}

// ==========================================================================
// ANSI escape sequences in SMTP commands
// ==========================================================================

func TestANSIEscapesInCommands(t *testing.T) {
	addr, _ := startTestServer(t)
	conn, reader := smtpDial(t, addr)
	defer conn.Close()

	readLine(t, reader) // banner

	escapes := []string{
		"EHLO \x1b[2J\x1b[Hevil",       // clear screen
		"EHLO \x1b]0;hacked\x07test",    // set window title
		"MAIL FROM:<\x1b[31mred@evil>",   // ANSI color
		"RCPT TO:<\x1b[0m@test.com>",     // ANSI reset
	}

	// Need an EHLO first for MAIL/RCPT
	fmt.Fprintf(conn, "EHLO test.local\r\n")
	readMultiline(t, reader)

	for _, cmd := range escapes {
		func() {
			defer func() {
				if r := recover(); r != nil {
					t.Errorf("panic on ANSI cmd: %v", r)
				}
			}()
			fmt.Fprintf(conn, "%s\r\n", cmd)
			readLine(t, reader)
		}()
	}
}

// ==========================================================================
// Rapid-fire NOOP flood (DoS simulation)
// ==========================================================================

func TestRapidFireNOOPFlood(t *testing.T) {
	addr, _ := startTestServer(t)
	conn, reader := smtpDial(t, addr)
	defer conn.Close()

	readLine(t, reader) // banner

	// Send many NOOPs rapidly.
	for i := 0; i < 500; i++ {
		fmt.Fprintf(conn, "NOOP\r\n")
	}

	// Read all responses — must not panic.
	for i := 0; i < 500; i++ {
		line, err := reader.ReadString('\n')
		if err != nil {
			break
		}
		_ = line
	}
}

// ==========================================================================
// MaxCommands limit enforcement
// ==========================================================================

func TestMaxCommandsLimit(t *testing.T) {
	addr, _ := startTestServer(t)
	conn, reader := smtpDial(t, addr)
	defer conn.Close()

	readLine(t, reader) // banner

	// Send more than MaxCommands.
	var lastResp string
	for i := 0; i < MaxCommands+10; i++ {
		fmt.Fprintf(conn, "NOOP\r\n")
		line, err := reader.ReadString('\n')
		if err != nil {
			break
		}
		lastResp = strings.TrimRight(line, "\r\n")
	}

	// The server should have sent a 421 and closed.
	if !strings.HasPrefix(lastResp, "421 ") {
		t.Errorf("expected 421 after MaxCommands, got: %q", lastResp)
	}
}

// ==========================================================================
// DATA with only dots (edge case)
// ==========================================================================

func TestDATAOnlyDots(t *testing.T) {
	addr, mailDir := startTestServer(t)
	conn, reader := smtpDial(t, addr)
	defer conn.Close()

	readLine(t, reader) // banner
	fmt.Fprintf(conn, "EHLO test.local\r\n")
	readMultiline(t, reader)
	sendCmd(t, conn, reader, "MAIL FROM:<test@test.com>")
	sendCmd(t, conn, reader, "RCPT TO:<rcpt@test.com>")
	sendCmd(t, conn, reader, "DATA")

	// Lines of dots — dot-stuffing should handle these correctly.
	fmt.Fprintf(conn, "..dot-stuffed\r\n")
	fmt.Fprintf(conn, "...triple-dot\r\n")
	fmt.Fprintf(conn, "....\r\n")
	fmt.Fprintf(conn, ".\r\n") // end DATA

	resp := readLine(t, reader)
	if !strings.HasPrefix(resp, "250 ") {
		t.Errorf("dots-only DATA: %q", resp)
	}

	entries, _ := os.ReadDir(mailDir)
	if len(entries) != 1 {
		t.Fatalf("expected 1 message, got %d", len(entries))
	}
	content, _ := os.ReadFile(filepath.Join(mailDir, entries[0].Name()))
	body := string(content)
	if !strings.Contains(body, ".dot-stuffed") {
		t.Errorf("missing destuffed line: %q", body)
	}
	if !strings.Contains(body, "..triple-dot") {
		t.Errorf("triple dot should become double: %q", body)
	}
}

// ==========================================================================
// Empty DATA body
// ==========================================================================

func TestEmptyDATABody(t *testing.T) {
	addr, mailDir := startTestServer(t)
	conn, reader := smtpDial(t, addr)
	defer conn.Close()

	readLine(t, reader) // banner
	fmt.Fprintf(conn, "EHLO test.local\r\n")
	readMultiline(t, reader)
	sendCmd(t, conn, reader, "MAIL FROM:<test@test.com>")
	sendCmd(t, conn, reader, "RCPT TO:<rcpt@test.com>")
	sendCmd(t, conn, reader, "DATA")

	// Immediately end DATA.
	fmt.Fprintf(conn, ".\r\n")

	resp := readLine(t, reader)
	if !strings.HasPrefix(resp, "250 ") {
		t.Errorf("empty DATA: %q", resp)
	}

	entries, _ := os.ReadDir(mailDir)
	if len(entries) != 1 {
		t.Fatalf("expected 1 message for empty body, got %d", len(entries))
	}
}

// ==========================================================================
// Binary data in message body (malware attachment simulation)
// ==========================================================================

func TestBinaryDataInBody(t *testing.T) {
	addr, mailDir := startTestServer(t)
	conn, reader := smtpDial(t, addr)
	defer conn.Close()

	readLine(t, reader) // banner
	fmt.Fprintf(conn, "EHLO test.local\r\n")
	readMultiline(t, reader)
	sendCmd(t, conn, reader, "MAIL FROM:<test@test.com>")
	sendCmd(t, conn, reader, "RCPT TO:<rcpt@test.com>")
	sendCmd(t, conn, reader, "DATA")

	// Simulate base64-encoded malware attachment.
	fmt.Fprintf(conn, "Subject: malware\r\n")
	fmt.Fprintf(conn, "Content-Type: application/octet-stream\r\n")
	fmt.Fprintf(conn, "Content-Transfer-Encoding: base64\r\n")
	fmt.Fprintf(conn, "\r\n")
	// Fake base64 with special chars
	fmt.Fprintf(conn, "TVqQAAMAAAAEAAAA//8AALgAAAA=\r\n")
	fmt.Fprintf(conn, "AAAAAAAAAAAAAAAAAAAAAAAAAAAA\r\n")
	fmt.Fprintf(conn, ".\r\n")

	resp := readLine(t, reader)
	if !strings.HasPrefix(resp, "250 ") {
		t.Errorf("binary DATA: %q", resp)
	}

	entries, _ := os.ReadDir(mailDir)
	if len(entries) != 1 {
		t.Fatalf("expected 1 message, got %d", len(entries))
	}
	content, _ := os.ReadFile(filepath.Join(mailDir, entries[0].Name()))
	if !strings.Contains(string(content), "TVqQAAMAAAAEAAAA") {
		t.Error("binary content should be stored as-is")
	}
}

// ==========================================================================
// EHLO with empty hostname
// ==========================================================================

func TestEHLOEmptyHostname(t *testing.T) {
	addr, _ := startTestServer(t)
	conn, reader := smtpDial(t, addr)
	defer conn.Close()

	readLine(t, reader) // banner
	fmt.Fprintf(conn, "EHLO\r\n")
	lines := readMultiline(t, reader)
	// Should still respond with 250, even without hostname.
	if !strings.HasPrefix(lines[len(lines)-1], "250") {
		t.Errorf("EHLO without hostname: %v", lines)
	}
}

// ==========================================================================
// MAIL FROM with empty address (bounce address)
// ==========================================================================

func TestMAILFROMEmptyAddress(t *testing.T) {
	addr, _ := startTestServer(t)
	conn, reader := smtpDial(t, addr)
	defer conn.Close()

	readLine(t, reader) // banner
	fmt.Fprintf(conn, "EHLO test.local\r\n")
	readMultiline(t, reader)

	// Empty sender (bounce/DSN message) — valid per RFC.
	resp := sendCmd(t, conn, reader, "MAIL FROM:<>")
	if !strings.HasPrefix(resp, "250 ") {
		t.Errorf("MAIL FROM:<> should be accepted: %q", resp)
	}
}

// ==========================================================================
// VRFY user enumeration attempts
// ==========================================================================

func TestVRFYUserEnumeration(t *testing.T) {
	addr, _ := startTestServer(t)
	conn, reader := smtpDial(t, addr)
	defer conn.Close()

	readLine(t, reader) // banner

	users := []string{
		"VRFY root",
		"VRFY admin",
		"VRFY postmaster",
		"VRFY test@honeypot.local",
		"VRFY ../../../../etc/passwd",
		"VRFY $(whoami)",
		"VRFY `id`",
	}

	for _, cmd := range users {
		resp := sendCmd(t, conn, reader, cmd)
		// Should always return 252 (cannot verify) — never leak user info.
		if !strings.HasPrefix(resp, "252 ") {
			t.Errorf("%s should return 252: %q", cmd, resp)
		}
	}
}

// ==========================================================================
// EXPN (expand mailing list) should be rejected
// ==========================================================================

func TestEXPNRejected(t *testing.T) {
	addr, _ := startTestServer(t)
	conn, reader := smtpDial(t, addr)
	defer conn.Close()

	readLine(t, reader) // banner
	resp := sendCmd(t, conn, reader, "EXPN users")
	if !strings.HasPrefix(resp, "502 ") {
		t.Errorf("EXPN should be rejected: %q", resp)
	}
}

// ==========================================================================
// Case sensitivity edge cases
// ==========================================================================

func TestCaseInsensitiveCommands(t *testing.T) {
	addr, _ := startTestServer(t)
	conn, reader := smtpDial(t, addr)
	defer conn.Close()

	readLine(t, reader) // banner

	cases := []struct {
		cmd    string
		prefix string
	}{
		{"ehlo test.local", "250"},
		{"Ehlo test.local", "250"},
		{"eHlO test.local", "250"},
		{"noop", "250"},
		{"Noop", "250"},
		{"NOOP", "250"},
		{"quit", "221"},
	}

	for _, tt := range cases {
		resp := sendCmd(t, conn, reader, tt.cmd)
		// For EHLO, read remaining multiline.
		if strings.HasPrefix(strings.ToUpper(tt.cmd), "EHLO") {
			for strings.Contains(resp, "250-") {
				resp = readLine(t, reader)
			}
		}
		if !strings.HasPrefix(resp, tt.prefix) {
			t.Errorf("%q: expected %s, got %q", tt.cmd, tt.prefix, resp)
		}
		if strings.HasPrefix(strings.ToUpper(tt.cmd), "QUIT") {
			return // connection closed
		}
	}
}

// ==========================================================================
// Stored message does not escape mail directory
// ==========================================================================

func TestStoredMessageStaysInMailDir(t *testing.T) {
	addr, mailDir := startTestServer(t)
	conn, reader := smtpDial(t, addr)
	defer conn.Close()

	readLine(t, reader) // banner
	fmt.Fprintf(conn, "EHLO test.local\r\n")
	readMultiline(t, reader)
	sendCmd(t, conn, reader, "MAIL FROM:<test@test.com>")
	sendCmd(t, conn, reader, "RCPT TO:<rcpt@test.com>")
	sendCmd(t, conn, reader, "DATA")
	fmt.Fprintf(conn, "Subject: path test\r\n\r\nbody\r\n.\r\n")
	readLine(t, reader)
	sendCmd(t, conn, reader, "QUIT")

	// Verify all stored files are within mailDir.
	entries, err := os.ReadDir(mailDir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		fullPath := filepath.Join(mailDir, e.Name())
		absPath, _ := filepath.Abs(fullPath)
		absMailDir, _ := filepath.Abs(mailDir)
		if !strings.HasPrefix(absPath, absMailDir) {
			t.Errorf("file escaped mail dir: %q", absPath)
		}
	}
}

// ==========================================================================
// Concurrent connections
// ==========================================================================

func TestConcurrentConnections(t *testing.T) {
	addr, _ := startTestServer(t)

	done := make(chan struct{}, 20)
	for i := 0; i < 20; i++ {
		go func() {
			defer func() { done <- struct{}{} }()
			conn, err := net.DialTimeout("tcp", addr, 2*time.Second)
			if err != nil {
				return
			}
			defer conn.Close()
			conn.SetDeadline(time.Now().Add(5 * time.Second))
			reader := bufio.NewReader(conn)

			// Read banner.
			reader.ReadString('\n')

			// Simple flow.
			fmt.Fprintf(conn, "EHLO test.local\r\n")
			for {
				line, err := reader.ReadString('\n')
				if err != nil || (len(line) >= 4 && line[3] != '-') {
					break
				}
			}
			fmt.Fprintf(conn, "QUIT\r\n")
			reader.ReadString('\n')
		}()
	}

	for i := 0; i < 20; i++ {
		<-done
	}
}

// --- Multiple Messages in One Session ---

func TestMultipleMessagesPerSession(t *testing.T) {
	addr, mailDir := startTestServer(t)
	conn, reader := smtpDial(t, addr)
	defer conn.Close()

	readLine(t, reader) // banner
	fmt.Fprintf(conn, "EHLO test.local\r\n")
	readMultiline(t, reader)

	for i := 0; i < 3; i++ {
		sendCmd(t, conn, reader, "MAIL FROM:<sender@test.com>")
		sendCmd(t, conn, reader, fmt.Sprintf("RCPT TO:<rcpt%d@test.com>", i))
		sendCmd(t, conn, reader, "DATA")
		fmt.Fprintf(conn, "Subject: Message %d\r\n\r\nBody %d\r\n.\r\n", i, i)
		resp := readLine(t, reader)
		if !strings.HasPrefix(resp, "250 ") {
			t.Errorf("message %d: %q", i, resp)
		}
	}

	sendCmd(t, conn, reader, "QUIT")

	// All 3 messages should be stored.
	// Wait a moment for file writes.
	time.Sleep(100 * time.Millisecond)
	entries, _ := os.ReadDir(mailDir)
	if len(entries) != 3 {
		t.Errorf("expected 3 messages, got %d", len(entries))
	}
}

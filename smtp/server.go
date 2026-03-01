package smtp

import (
	"bufio"
	"fmt"
	"log"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"

	"honeypot/models"
	"honeypot/translations"

	"github.com/google/uuid"
)

const (
	// MaxLineLength is the maximum length of an SMTP command line (RFC 5321 §4.5.3.1.4).
	MaxLineLength = 1024

	// MaxMessageSize is the maximum size of a DATA payload (10 MB).
	MaxMessageSize = 10 * 1024 * 1024

	// MaxRecipients is the maximum number of RCPT TO commands per message.
	MaxRecipients = 100

	// ConnectionTimeout is the idle timeout for an SMTP connection.
	ConnectionTimeout = 5 * time.Minute

	// MaxCommands is the maximum number of commands accepted per connection
	// before forcibly disconnecting. Prevents infinite-loop abuse.
	MaxCommands = 1000
)

// Server holds the SMTP honeypot server configuration.
type Server struct {
	domain  string
	logger  *models.Logger
	mailDir string
}

// NewServer creates a new SMTP honeypot server.
func NewServer(domain string, logger *models.Logger, mailDir string) *Server {
	return &Server{
		domain:  domain,
		logger:  logger,
		mailDir: mailDir,
	}
}

// ListenAndServe starts the SMTP server on the given address.
func (s *Server) ListenAndServe(addr string) error {
	listener, err := net.Listen("tcp", addr)
	if err != nil {
		return fmt.Errorf("smtp listen on %s: %w", addr, err)
	}
	log.Println(translations.T("smtp.listening", addr))

	for {
		conn, err := listener.Accept()
		if err != nil {
			log.Println(translations.T("smtp.accept_failed", err))
			continue
		}
		go s.handleConnection(conn)
	}
}

// session holds per-connection SMTP state.
type session struct {
	conn      net.Conn
	reader    *bufio.Reader
	sessionID string
	remoteIP  string
	domain    string
	logCh     chan models.SessionLog
	mailDir   string

	// Envelope state (reset between messages).
	ehloName string
	mailFrom string
	rcptTo   []string

	// Command counter to prevent infinite-loop abuse.
	cmdCount int
}

func (s *Server) handleConnection(conn net.Conn) {
	defer conn.Close()

	remoteIP := extractIP(conn.RemoteAddr().String())
	sessionID := uuid.New().String()

	// Per-connection log channel with a drain goroutine, matching the SSH pattern.
	logCh := make(chan models.SessionLog, 64)
	go drainLogs(logCh, s.logger)

	sess := &session{
		conn:      conn,
		reader:    bufio.NewReaderSize(conn, MaxLineLength+2),
		sessionID: sessionID,
		remoteIP:  remoteIP,
		domain:    s.domain,
		logCh:     logCh,
		mailDir:   s.mailDir,
	}
	defer close(logCh)

	sess.log(models.EventConnected)

	// Send banner.
	sess.writeLine(models.SMTPBanner, sess.domain)

	for {
		conn.SetDeadline(time.Now().Add(ConnectionTimeout))

		line, err := sess.readLine()
		if err != nil {
			sess.log(models.EventDisconnected)
			return
		}

		if len(line) == 0 {
			continue
		}

		sess.cmdCount++
		if sess.cmdCount > MaxCommands {
			sess.writeLine(models.SMTPTooManyCommands)
			sess.log(models.EventTooManyCommands)
			return
		}

		sess.log(line)

		// Parse command (case-insensitive).
		upper := strings.ToUpper(line)

		switch {
		case strings.HasPrefix(upper, models.SMTPCmdEHLO):
			sess.handleEHLO(line)
		case strings.HasPrefix(upper, models.SMTPCmdHELO):
			sess.handleHELO(line)
		case strings.HasPrefix(upper, models.SMTPCmdMAILFROM):
			sess.handleMAILFROM(line)
		case strings.HasPrefix(upper, models.SMTPCmdRCPTTO):
			sess.handleRCPTTO(line)
		case upper == models.SMTPCmdDATA:
			sess.handleDATA()
		case upper == models.SMTPCmdRSET:
			sess.handleRSET()
		case upper == models.SMTPCmdNOOP:
			sess.writeLine(models.SMTPOk)
		case upper == models.SMTPCmdQUIT:
			sess.writeLine(models.SMTPBye)
			sess.log(models.EventDisconnected)
			return
		case strings.HasPrefix(upper, models.SMTPCmdVRFY):
			sess.writeLine(models.SMTPVrfy)
		case strings.HasPrefix(upper, models.SMTPCmdAUTH):
			sess.writeLine(models.SMTPAuthNotEnabled)
		case strings.HasPrefix(upper, models.SMTPCmdSTARTTLS):
			sess.writeLine(models.SMTPStartTLSReject)
		default:
			sess.writeLine(models.SMTPCmdNotRecognized)
		}
	}
}

func (sess *session) handleEHLO(line string) {
	parts := strings.Fields(line)
	if len(parts) >= 2 {
		sess.ehloName = parts[1]
	}
	sess.resetEnvelope()
	sess.writeLine(models.SMTPEhloStart, sess.domain)
	sess.writeLine(models.SMTPEhloPipelining)
	sess.writeLine(models.SMTPEhloSize, MaxMessageSize)
	sess.writeLine(models.SMTPEhloETRN)
	sess.writeLine(models.SMTPEhloEnhanced)
	sess.writeLine(models.SMTPEhlo8Bit)
	sess.writeLine(models.SMTPEhloDSN)
	sess.writeLine(models.SMTPEhloSMTPUTF8)
}

func (sess *session) handleHELO(line string) {
	parts := strings.Fields(line)
	if len(parts) >= 2 {
		sess.ehloName = parts[1]
	}
	sess.resetEnvelope()
	sess.writeLine(models.SMTPHelo, sess.domain)
}

func (sess *session) handleMAILFROM(line string) {
	if sess.ehloName == "" {
		sess.writeLine(models.SMTPNeedHelo)
		return
	}
	if sess.mailFrom != "" {
		sess.writeLine(models.SMTPNestedMail)
		return
	}
	// Extract address after "MAIL FROM:"
	addr := extractAddress(line[10:])
	sess.mailFrom = addr
	sess.writeLine(models.SMTPMailOk)
}

func (sess *session) handleRCPTTO(line string) {
	if sess.mailFrom == "" {
		sess.writeLine(models.SMTPNeedMail)
		return
	}
	if len(sess.rcptTo) >= MaxRecipients {
		sess.writeLine(models.SMTPTooManyRcpt)
		return
	}
	addr := extractAddress(line[8:])
	sess.rcptTo = append(sess.rcptTo, addr)
	sess.writeLine(models.SMTPRcptOk)
}

func (sess *session) handleDATA() {
	if sess.mailFrom == "" {
		sess.writeLine(models.SMTPNeedMail)
		return
	}
	if len(sess.rcptTo) == 0 {
		sess.writeLine(models.SMTPNeedRcpt)
		return
	}

	sess.writeLine(models.SMTPStartData)

	var msg strings.Builder
	totalSize := 0

	for {
		sess.conn.SetDeadline(time.Now().Add(ConnectionTimeout))

		line, err := sess.readLine()
		if err != nil {
			sess.log(models.EventDisconnected)
			return
		}

		// End of DATA.
		if line == "." {
			break
		}

		// Dot-stuffing: remove leading dot if line starts with ".."
		if strings.HasPrefix(line, ".") {
			line = line[1:]
		}

		totalSize += len(line) + 2 // +2 for \r\n
		if totalSize > MaxMessageSize {
			sess.writeLine(models.SMTPMessageTooLarge)
			sess.log(models.EventDataTooLarge)
			// Drain remaining data until the terminator.
			for {
				dline, derr := sess.readLine()
				if derr != nil || dline == "." {
					break
				}
			}
			sess.resetEnvelope()
			return
		}

		msg.WriteString(line)
		msg.WriteString("\r\n")
	}

	// Store the message.
	if err := sess.storeMessage(msg.String()); err != nil {
		log.Printf("smtp: failed to store message: %v", err)
	}

	sess.log(fmt.Sprintf("%s from=<%s> to=%v size=%d", models.EventMailReceived, sess.mailFrom, sess.rcptTo, totalSize))
	sess.writeLine(models.SMTPQueued, sess.sessionID)
	sess.resetEnvelope()
}

func (sess *session) handleRSET() {
	sess.resetEnvelope()
	sess.writeLine(models.SMTPOk)
}

func (sess *session) resetEnvelope() {
	sess.mailFrom = ""
	sess.rcptTo = nil
}

func (sess *session) storeMessage(body string) error {
	if sess.mailDir == "" {
		return nil
	}

	if err := os.MkdirAll(sess.mailDir, 0750); err != nil {
		return fmt.Errorf("create mail dir: %w", err)
	}

	// Use a unique ID per message to avoid collisions within a session.
	msgID := uuid.New().String()
	safeID := sanitizeFilename(msgID)
	ts := time.Now().UTC().Format("20060102-150405")
	filename := fmt.Sprintf("%s_%s.eml", ts, safeID)
	path := filepath.Join(sess.mailDir, filename)

	return os.WriteFile(path, []byte(body), 0640)
}

func (sess *session) readLine() (string, error) {
	// ReadSlice is bounded by the bufio buffer size (MaxLineLength+2),
	// preventing unbounded memory allocation from lines without \n.
	slice, err := sess.reader.ReadSlice('\n')

	if err == bufio.ErrBufferFull {
		// Line exceeds buffer: keep the truncated portion, drain the rest.
		line := strings.TrimRight(string(slice), "\r\n")
		if len(line) > MaxLineLength {
			line = line[:MaxLineLength]
		}
		// Discard remaining bytes until \n or error.
		for err == bufio.ErrBufferFull {
			_, err = sess.reader.ReadSlice('\n')
		}
		return line, nil
	}
	if err != nil {
		return "", err
	}

	line := strings.TrimRight(string(slice), "\r\n")
	if len(line) > MaxLineLength {
		line = line[:MaxLineLength]
	}
	return line, nil
}

func (sess *session) writeLine(format string, args ...interface{}) {
	msg := fmt.Sprintf(format, args...)
	sess.conn.Write([]byte(msg + "\r\n"))
}

func (sess *session) log(command string) {
	if sess.logCh != nil {
		sess.logCh <- models.SessionLog{
			Timestamp: time.Now().UTC(),
			SessionID: models.StringPtr(sess.sessionID),
			IP:        sess.remoteIP,
			Command:   command,
		}
	}
}

// drainLogs reads log entries from a session's channel and writes them
// to the shared logger. It returns when the channel is closed.
func drainLogs(ch <-chan models.SessionLog, logger *models.Logger) {
	for entry := range ch {
		logger.LogEntry(entry)
	}
}

// extractAddress extracts an email address from an SMTP parameter like
// "<user@domain>" or "user@domain".
func extractAddress(s string) string {
	s = strings.TrimSpace(s)

	// Remove ESMTP parameters (everything after the closing >).
	if idx := strings.IndexByte(s, '>'); idx >= 0 {
		s = s[:idx+1]
	}

	s = strings.TrimPrefix(s, "<")
	s = strings.TrimSuffix(s, ">")
	s = strings.TrimSpace(s)

	// Limit length to prevent abuse.
	if len(s) > 256 {
		s = s[:256]
	}

	return s
}

// sanitizeFilename removes path separators and null bytes from a string
// to prevent path traversal in filenames.
func sanitizeFilename(s string) string {
	s = strings.ReplaceAll(s, "/", "_")
	s = strings.ReplaceAll(s, "\\", "_")
	s = strings.ReplaceAll(s, "\x00", "")
	s = strings.ReplaceAll(s, "..", "_")
	return s
}

// extractIP extracts the IP from a host:port string.
func extractIP(addr string) string {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return addr
	}
	return host
}

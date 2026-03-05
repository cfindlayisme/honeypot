package networking

import (
	"fmt"
	"io/fs"
	"log"
	"net"
	"path/filepath"
	"sync"

	"honeypot/models"
	"honeypot/session"
	"honeypot/translations"

	"github.com/google/uuid"
	"golang.org/x/crypto/ssh"
)

// Server holds the SSH server configuration and dependencies.
type Server struct {
	config        *ssh.ServerConfig
	logger        *models.Logger
	sessionLogger *models.SessionLogger
	hostname      string
	sessionDir    string
	downloadDir   string
	embedFS       fs.FS
	// baseFS is the template filesystem built once at startup.
	// Each session gets a deep clone via models.CloneFS.
	baseFS *models.FSEntry

	// dlManager handles delayed post-session URL downloads.
	dlManager *DownloadManager

	// acceptedPasswords stores passwords from successful PasswordCallback
	// invocations, keyed by remote address. Entries are consumed in
	// HandleConnection after the handshake completes.
	acceptedPasswords sync.Map
}

// NewServer creates a new SSH honeypot server.
func NewServer(hostKey ssh.Signer, logger *models.Logger, sessionLogger *models.SessionLogger, hostname, sessionDir, downloadDir string, embedFS fs.FS) *Server {
	s := &Server{
		logger:        logger,
		sessionLogger: sessionLogger,
		hostname:      hostname,
		sessionDir:    sessionDir,
		downloadDir:   downloadDir,
		embedFS:       embedFS,
		baseFS:        models.BuildFS(embedFS),
		dlManager:     NewDownloadManager(),
	}

	config := &ssh.ServerConfig{
		PasswordCallback: func(conn ssh.ConnMetadata, password []byte) (*ssh.Permissions, error) {
			remoteIP := ExtractIP(conn.RemoteAddr().String())
			if conn.User() == "root" && string(password) == "root" {
				log.Println(translations.T("server.login_accepted", conn.RemoteAddr(), conn.User()))
				s.acceptedPasswords.Store(conn.RemoteAddr().String(), string(password))
				return nil, nil
			}
			log.Println(translations.T("server.login_rejected", conn.RemoteAddr(), conn.User()))
			s.logger.Log(nil, remoteIP, conn.User(), models.EventLoginAttempt)
			return nil, fmt.Errorf("password rejected for %q", conn.User())
		},
		ServerVersion: models.SSHServerVersion,
	}
	config.AddHostKey(hostKey)
	s.config = config

	return s
}

// ListenAndServe starts the SSH server on the given address.
func (s *Server) ListenAndServe(addr string) error {
	listener, err := net.Listen("tcp", addr)
	if err != nil {
		return fmt.Errorf("failed to listen on %s: %w", addr, err)
	}
	log.Println(translations.T("server.listening", addr))

	for {
		tcpConn, err := listener.Accept()
		if err != nil {
			log.Println(translations.T("server.accept_failed", err))
			continue
		}
		go s.HandleConnection(tcpConn)
	}
}

// HandleConnection processes a single TCP connection through the SSH handshake
// and dispatches session channels. Each channel gets its own goroutine with an
// independent filesystem clone, process table, and log channel.
func (s *Server) HandleConnection(tcpConn net.Conn) {
	defer tcpConn.Close()

	remoteIP := ExtractIP(tcpConn.RemoteAddr().String())
	sessionID := uuid.New().String()

	sshConn, chans, reqs, err := ssh.NewServerConn(tcpConn, s.config)
	if err != nil {
		log.Println(translations.T("server.handshake_failed", remoteIP, err))
		s.logger.Log(nil, remoteIP, "", models.EventHandshakeFailed)
		return
	}
	defer sshConn.Close()

	// Retrieve and clean up the accepted password.
	password := ""
	if pw, ok := s.acceptedPasswords.LoadAndDelete(tcpConn.RemoteAddr().String()); ok {
		password, _ = pw.(string)
	}

	// Reverse DNS lookup (best-effort, non-blocking for session start).
	rdns := ReverseLookup(remoteIP)

	s.logger.Log(models.StringPtr(sessionID), remoteIP, sshConn.User(), models.EventConnected)
	go ssh.DiscardRequests(reqs)

	// Build the session document that will be populated during the connection.
	sshSession := models.NewSSHSession(remoteIP, rdns, sshConn.User(), password, sessionID)

	ttyCounter := 0
	for newChan := range chans {
		if newChan.ChannelType() != "session" {
			newChan.Reject(ssh.UnknownChannelType, "unsupported channel type")
			continue
		}
		channel, requests, err := newChan.Accept()
		if err != nil {
			log.Println(translations.T("server.channel_error", err))
			return
		}

		tty := fmt.Sprintf("pts/%d", ttyCounter)
		ttyCounter++

		// Per-session log channel with a drain goroutine.
		logCh := make(chan models.SessionLog, 64)
		go drainLogs(logCh, s.logger)

		state := &session.ShellState{
			CWD:        "/root",
			FS:         models.CloneFS(s.baseFS),
			User:       sshConn.User(),
			Hostname:   s.hostname,
			Processes:  session.NewProcessTable(),
			LogCh:      logCh,
			SessionID:  sessionID,
			IP:         remoteIP,
			TTY:        tty,
			SSHSession: sshSession,
		}
		go func() {
			session.HandleSession(channel, requests, state)
			close(logCh)
		}()
	}

	// All channels have closed — finalize and persist the session document.
	// Only log sessions that had at least one command (skip probes/immediate disconnects).
	sshSession.Finalize()

	// Diff the session FS against the base FS and write changed files to disk.
	if sshSession.SessionFS != nil && s.sessionDir != "" {
		outputDir := filepath.Join(s.sessionDir, sessionID)
		result, err := models.DiffFS(s.baseFS, sshSession.SessionFS, outputDir, int64(models.MaxFSWriteBytes))
		if err != nil {
			log.Println(translations.T("server.session_diff_error", err))
		}
		if result != nil {
			sshSession.CreatedFiles = result.CreatedFiles
			sshSession.ModifiedFiles = result.ModifiedFiles
			sshSession.DeletedFiles = result.DeletedFiles
		}
	}

	// Schedule post-session URL downloads.
	if len(sshSession.URLs) > 0 && s.downloadDir != "" {
		dlDir := filepath.Join(s.downloadDir, sessionID)
		s.dlManager.ScheduleDownloads(sshSession.URLs, dlDir)
	}

	if s.sessionLogger != nil && len(sshSession.Commands) > 0 {
		if err := s.sessionLogger.LogSession(sshSession); err != nil {
			log.Println(translations.T("server.session_log_error", err))
		}
	}
}

// Shutdown waits for all pending post-session downloads to complete.
func (s *Server) Shutdown() {
	log.Println(translations.T("download.shutdown_wait"))
	s.dlManager.Shutdown()
}

// drainLogs reads log entries from a session's channel and writes them
// to the shared logger. It returns when the channel is closed.
func drainLogs(ch <-chan models.SessionLog, logger *models.Logger) {
	for entry := range ch {
		logger.LogEntry(entry)
	}
}

// ExtractIP extracts the IP address from a host:port string.
// Returns the input unchanged if parsing fails.
func ExtractIP(addr string) string {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return addr
	}
	return host
}

// ReverseLookup performs a reverse DNS lookup for the given IP.
// Returns the first PTR record, or an empty string on failure.
func ReverseLookup(ip string) string {
	names, err := net.LookupAddr(ip)
	if err != nil || len(names) == 0 {
		return ""
	}
	return names[0]
}

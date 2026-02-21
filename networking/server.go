package networking

import (
	"fmt"
	"io/fs"
	"log"
	"net"

	"honeypot/models"
	"honeypot/session"
	"honeypot/translations"

	"github.com/google/uuid"
	"golang.org/x/crypto/ssh"
)

// Server holds the SSH server configuration and dependencies.
type Server struct {
	config  *ssh.ServerConfig
	logger  *models.Logger
	embedFS fs.FS
}

// NewServer creates a new SSH honeypot server.
func NewServer(hostKey ssh.Signer, logger *models.Logger, embedFS fs.FS) *Server {
	config := &ssh.ServerConfig{
		PasswordCallback: func(conn ssh.ConnMetadata, password []byte) (*ssh.Permissions, error) {
			if conn.User() == "root" && string(password) == "root" {
				log.Println(translations.T("server.login_accepted", conn.RemoteAddr(), conn.User()))
				return nil, nil
			}
			log.Println(translations.T("server.login_rejected", conn.RemoteAddr(), conn.User()))
			return nil, fmt.Errorf("password rejected for %q", conn.User())
		},
		ServerVersion: "SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u3",
	}
	config.AddHostKey(hostKey)

	return &Server{
		config:  config,
		logger:  logger,
		embedFS: embedFS,
	}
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
// and dispatches session channels.
func (s *Server) HandleConnection(tcpConn net.Conn) {
	defer tcpConn.Close()

	remoteIP := ExtractIP(tcpConn.RemoteAddr().String())
	sessionID := uuid.New().String()

	sshConn, chans, reqs, err := ssh.NewServerConn(tcpConn, s.config)
	if err != nil {
		log.Println(translations.T("server.handshake_failed", remoteIP, err))
		return
	}
	defer sshConn.Close()

	s.logger.Log(sessionID, remoteIP, sshConn.User(), "<connected>")
	go ssh.DiscardRequests(reqs)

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

		state := &session.ShellState{
			CWD:  "/root",
			FS:   models.BuildFS(s.embedFS),
			User: sshConn.User(),
		}
		go session.HandleSession(channel, requests, sessionID, remoteIP, sshConn.User(), s.logger, state)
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

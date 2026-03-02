package models

import (
	"sync"
	"time"
)

// MaxSessionCommands is the maximum number of commands recorded per session.
// This prevents unbounded memory growth from long-running or automated sessions.
const MaxSessionCommands = 10000

// SessionTimestamp holds the start and end times of an SSH session.
type SessionTimestamp struct {
	SessionStart time.Time `json:"session_start"`
	SessionEnd   time.Time `json:"session_end,omitempty"`
}

// SessionCommand records a single command with its timestamp.
type SessionCommand struct {
	Timestamp time.Time `json:"timestamp"`
	Command   string    `json:"command"`
}

// SSHSession accumulates data over the lifetime of an SSH connection
// and is written to the session log file when the session ends.
type SSHSession struct {
	mu        sync.Mutex       `json:"-"`
	IP        string           `json:"ip"`
	RDNS      string           `json:"rdns"`
	User      string           `json:"user"`
	Password  string           `json:"password"`
	SessionID string           `json:"session_id"`
	Timestamp SessionTimestamp `json:"timestamp"`
	Commands  []SessionCommand `json:"commands"`
}

// NewSSHSession creates a new session with the start timestamp set to now.
func NewSSHSession(ip, rdns, user, password, sessionID string) *SSHSession {
	return &SSHSession{
		IP:        ip,
		RDNS:      rdns,
		User:      user,
		Password:  password,
		SessionID: sessionID,
		Timestamp: SessionTimestamp{
			SessionStart: time.Now().UTC(),
		},
		Commands: []SessionCommand{},
	}
}

// AddCommand appends a command to the session log. Commands beyond
// MaxSessionCommands are silently dropped.
func (s *SSHSession) AddCommand(command string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.Commands) >= MaxSessionCommands {
		return
	}
	s.Commands = append(s.Commands, SessionCommand{
		Timestamp: time.Now().UTC(),
		Command:   command,
	})
}

// Finalize sets the session end timestamp. It should be called once
// when the session is being torn down.
func (s *SSHSession) Finalize() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.Timestamp.SessionEnd = time.Now().UTC()
}

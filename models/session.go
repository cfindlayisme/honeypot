package models

import (
	"regexp"
	"sync"
	"time"
)

// MaxSessionCommands is the maximum number of commands recorded per session.
// This prevents unbounded memory growth from long-running or automated sessions.
const MaxSessionCommands = 10000

// MaxCommandOutputBytes is the maximum number of bytes stored for a single
// command's output. Longer output is truncated to prevent memory exhaustion
// from commands that produce large responses (e.g. cat on big files).
const MaxCommandOutputBytes = 16 * 1024

// MaxSessionURLs is the maximum number of unique URLs stored per session.
// This prevents unbounded memory growth from sessions with many URL references.
const MaxSessionURLs = 1000

// MaxURLLength is the maximum length of a single URL that will be recorded.
// URLs longer than this are truncated to prevent memory abuse.
const MaxURLLength = 2048

// urlPattern matches http, https, and ftp URLs in command strings.
var urlPattern = regexp.MustCompile(`(?i)\b((?:https?|ftp)://[^\s"'\x60<>{}\x00-\x1f\x7f]+)`)

// SessionTimestamp holds the start and end times of an SSH session.
type SessionTimestamp struct {
	SessionStart time.Time `json:"session_start"`
	SessionEnd   time.Time `json:"session_end,omitempty"`
}

// SessionCommand records a single command with its timestamp, output, and
// execution duration.
type SessionCommand struct {
	Timestamp  time.Time `json:"timestamp"`
	Command    string    `json:"command"`
	Output     string    `json:"output,omitempty"`
	DurationMs int64     `json:"duration_ms"`
}

// SSHSession accumulates data over the lifetime of an SSH connection
// and is written to the session log file when the session ends.
type SSHSession struct {
	mu        sync.Mutex       `json:"-"`
	urlSet    map[string]bool  `json:"-"`
	SessionFS *FSEntry         `json:"-"`
	IP        string           `json:"ip"`
	RDNS      string           `json:"rdns"`
	User      string           `json:"user"`
	Password  string           `json:"password"`
	SessionID string           `json:"session_id"`
	Timestamp SessionTimestamp `json:"timestamp"`
	Commands  []SessionCommand `json:"commands"`
	URLs      []string         `json:"urls,omitempty"`
	CreatedFiles  []string     `json:"created_files,omitempty"`
	ModifiedFiles []string     `json:"modified_files,omitempty"`
	DeletedFiles  []string     `json:"deleted_files,omitempty"`
}

// NewSSHSession creates a new session with the start timestamp set to now.
func NewSSHSession(ip, rdns, user, password, sessionID string) *SSHSession {
	return &SSHSession{
		urlSet:    make(map[string]bool),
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
// MaxSessionCommands are silently dropped. The output is truncated to
// MaxCommandOutputBytes to prevent unbounded memory growth. Any URLs
// found in the command string are extracted and stored in the URLs field.
func (s *SSHSession) AddCommand(command, output string, durationMs int64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.Commands) >= MaxSessionCommands {
		return
	}
	if len(output) > MaxCommandOutputBytes {
		output = output[:MaxCommandOutputBytes]
	}
	s.Commands = append(s.Commands, SessionCommand{
		Timestamp:  time.Now().UTC(),
		Command:    command,
		Output:     output,
		DurationMs: durationMs,
	})
	s.extractURLs(command)
}

// extractURLs finds URLs in the given string and adds unique ones to
// the session's URL list. Must be called with s.mu held.
func (s *SSHSession) extractURLs(text string) {
	matches := urlPattern.FindAllString(text, -1)
	for _, u := range matches {
		if len(s.URLs) >= MaxSessionURLs {
			return
		}
		if len(u) > MaxURLLength {
			u = u[:MaxURLLength]
		}
		if !s.urlSet[u] {
			s.urlSet[u] = true
			s.URLs = append(s.URLs, u)
		}
	}
}

// Finalize sets the session end timestamp. It should be called once
// when the session is being torn down.
func (s *SSHSession) Finalize() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.Timestamp.SessionEnd = time.Now().UTC()
}

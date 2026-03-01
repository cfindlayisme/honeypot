package models

import (
	"encoding/json"
	"log"
	"os"
	"sync"
	"time"
)

// SessionLog records a single command executed by an attacker.
type SessionLog struct {
	Timestamp time.Time `json:"timestamp"`
	SessionID string    `json:"session_id"`
	IP        string    `json:"ip"`
	Username  string    `json:"username"`
	Command   string    `json:"command"`
}

// Logger writes session logs to a JSON-lines file.
type Logger struct {
	mu   sync.Mutex
	file *os.File
	enc  *json.Encoder
}

// NewLogger opens (or creates) the given log file for appending.
func NewLogger(path string) (*Logger, error) {
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0644)
	if err != nil {
		return nil, err
	}
	return &Logger{
		file: f,
		enc:  json.NewEncoder(f),
	}, nil
}

// Log writes a single session event.
func (l *Logger) Log(sessionID, ip, username, command string) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	entry := SessionLog{
		Timestamp: time.Now().UTC(),
		SessionID: sessionID,
		IP:        ip,
		Username:  username,
		Command:   command,
	}
	printToConsole(entry)
	return l.enc.Encode(entry)
}

// LogEntry writes a pre-built SessionLog entry. This is used by the
// log-drain goroutine that reads from a session's log channel.
func (l *Logger) LogEntry(entry SessionLog) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	printToConsole(entry)
	return l.enc.Encode(entry)
}

// printToConsole outputs a log entry to stdout via the standard logger.
func printToConsole(entry SessionLog) {
	if entry.Username != "" {
		log.Printf("[%s] %s %s@%s: %s", entry.SessionID[:8], entry.Timestamp.Format(time.RFC3339), entry.Username, entry.IP, entry.Command)
	} else {
		log.Printf("[%s] %s %s: %s", entry.SessionID[:8], entry.Timestamp.Format(time.RFC3339), entry.IP, entry.Command)
	}
}

// Close closes the underlying log file.
func (l *Logger) Close() error {
	return l.file.Close()
}

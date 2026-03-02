package models

import (
	"encoding/json"
	"os"
	"sync"
)

// SessionLogger writes completed SSHSession documents as JSON-lines
// to a dedicated log file.
type SessionLogger struct {
	mu   sync.Mutex
	file *os.File
	enc  *json.Encoder
}

// NewSessionLogger opens (or creates) the given file for appending
// session documents.
func NewSessionLogger(path string) (*SessionLogger, error) {
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0644)
	if err != nil {
		return nil, err
	}
	return &SessionLogger{
		file: f,
		enc:  json.NewEncoder(f),
	}, nil
}

// LogSession writes a finalized session document as a single JSON line.
func (sl *SessionLogger) LogSession(session *SSHSession) error {
	sl.mu.Lock()
	defer sl.mu.Unlock()
	return sl.enc.Encode(session)
}

// Close closes the underlying log file.
func (sl *SessionLogger) Close() error {
	return sl.file.Close()
}

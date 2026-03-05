package session

import (
	"io"
	"strings"
	"time"

	"honeypot/models"

	"golang.org/x/crypto/ssh"
)

// IdleTimeout is the maximum duration a session can be idle before being
// automatically disconnected.
const IdleTimeout = 10 * time.Minute

// MaxLineLength is the maximum number of bytes the shell will buffer for a
// single input line. Beyond this limit further bytes are silently dropped,
// preventing an attacker from exhausting memory by sending data without
// newlines.
const MaxLineLength = 64 * 1024

// motd reads /etc/motd from the virtual filesystem and converts line endings for PTY output.
func motd(state *ShellState) string {
	entry := models.Resolve(state.FS, "/", "/etc/motd")
	if entry == nil || entry.Content == "" {
		return ""
	}
	return strings.ReplaceAll(entry.Content, "\n", "\r\n")
}

// HandleSession dispatches SSH session requests (pty-req, shell, exec).
// It no longer takes a logger; logging goes through state.LogCh.
func HandleSession(channel ssh.Channel, requests <-chan *ssh.Request, state *ShellState) {
	defer cleanupSession(channel, state)

	for req := range requests {
		switch req.Type {
		case "pty-req", "window-change":
			req.Reply(true, nil)
		case "env":
			req.Reply(true, nil)
		case "shell":
			req.Reply(true, nil)
			ServeShell(channel, state)
			return
		case "exec":
			req.Reply(true, nil)
			if len(req.Payload) > 4 {
				cmd := string(req.Payload[4:])
				state.SendLog(cmd)
				start := time.Now()
				response := Execute(cmd, state)
				durationMs := time.Since(start).Milliseconds()
				state.RecordCommand(cmd, response, durationMs)
				if response != "" {
					io.WriteString(channel, response+"\n")
				}
			}
			return
		default:
			req.Reply(false, nil)
		}
	}
}

// cleanupSession handles orderly teardown: removes the shell process from
// the process table, saves the session FS for diffing, logs the disconnect,
// and closes the channel.
func cleanupSession(channel ssh.Channel, state *ShellState) {
	if state.ShellPID > 0 && state.Processes != nil {
		state.Processes.Remove(state.ShellPID)
	}
	// Save the session's FS clone for post-session diffing.
	if state.SSHSession != nil {
		state.SSHSession.SessionFS = state.FS
	}
	state.SendLog(models.EventDisconnected)
	channel.Close()
}

// ServeShell runs an interactive PTY shell session, reading raw bytes.
// It enforces an idle timeout of IdleTimeout.
func ServeShell(channel ssh.Channel, state *ShellState) {
	// Register the shell process.
	if state.Processes != nil {
		pid, err := state.Processes.Add(state.User, state.TTY, "Ss", "09:22", "-bash")
		if err == nil {
			state.ShellPID = pid
		}
	}

	io.WriteString(channel, motd(state))
	io.WriteString(channel, state.Prompt())

	// Read raw bytes — PTY mode sends one keystroke at a time.
	var lineBuf []byte
	buf := make([]byte, 1)

	// readCh delivers bytes or errors from a background reader goroutine.
	type readResult struct {
		b   byte
		err error
	}
	readCh := make(chan readResult, 1)

	go func() {
		for {
			n, err := channel.Read(buf)
			if err != nil {
				readCh <- readResult{err: err}
				return
			}
			if n > 0 {
				readCh <- readResult{b: buf[0]}
			}
		}
	}()

	timer := time.NewTimer(IdleTimeout)
	defer timer.Stop()

	for {
		select {
		case <-timer.C:
			state.SendLog(models.EventIdleTimeout)
			io.WriteString(channel, "\r\nConnection timed out.\r\n")
			return

		case res := <-readCh:
			if res.err != nil {
				return
			}
			// Reset idle timer on any input.
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}
			timer.Reset(IdleTimeout)

			b := res.b

			switch {
			case b == '\r' || b == '\n':
				io.WriteString(channel, "\r\n")

				line := strings.TrimSpace(string(lineBuf))
				lineBuf = lineBuf[:0]

				if line == "" {
					io.WriteString(channel, state.Prompt())
					continue
				}

				state.SendLog(line)

				if line == "exit" || line == "logout" {
					io.WriteString(channel, "logout\r\n")
					return
				}

				start := time.Now()
				response := Execute(line, state)
				durationMs := time.Since(start).Milliseconds()
				state.RecordCommand(line, response, durationMs)
				if response != "" {
					response = strings.ReplaceAll(response, "\n", "\r\n")
					io.WriteString(channel, response+"\r\n")
				}
				io.WriteString(channel, state.Prompt())

			case b == 127 || b == '\b':
				if len(lineBuf) > 0 {
					lineBuf = lineBuf[:len(lineBuf)-1]
					io.WriteString(channel, "\b \b")
				}

			case b == 3:
				lineBuf = lineBuf[:0]
				io.WriteString(channel, "^C\r\n"+state.Prompt())

			case b == 4:
				state.SendLog(models.EventCtrlD)
				io.WriteString(channel, "logout\r\n")
				return

			case b == 21:
				for range lineBuf {
					io.WriteString(channel, "\b \b")
				}
				lineBuf = lineBuf[:0]

			case b >= 32:
				if len(lineBuf) < MaxLineLength {
					lineBuf = append(lineBuf, b)
					channel.Write([]byte{b})
				}
			}
		}
	}
}

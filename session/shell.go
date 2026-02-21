package session

import (
	"io"
	"strings"

	"honeypot/models"

	"golang.org/x/crypto/ssh"
)

const Banner = "" +
	"Linux raspberrypi 6.1.0-rpi7-rpi-v8 #1 SMP PREEMPT Debian 1:6.1.63-1+rpt1 (2023-11-24) aarch64\r\n" +
	"\r\n" +
	"The programs included with the Debian GNU/Linux system are free software;\r\n" +
	"the exact distribution terms for each program are described in the\r\n" +
	"individual files in /usr/share/doc/*/copyright.\r\n" +
	"\r\n" +
	"Debian GNU/Linux comes with ABSOLUTELY NO WARRANTY, to the extent\r\n" +
	"permitted by applicable law.\r\n" +
	"Last login: Sat Feb 14 09:22:17 2026 from 192.168.1.5\r\n"

// HandleSession dispatches SSH session requests (pty-req, shell, exec).
func HandleSession(channel ssh.Channel, requests <-chan *ssh.Request, sessionID, ip, user string, logger *models.Logger, state *ShellState) {
	defer channel.Close()

	for req := range requests {
		switch req.Type {
		case "pty-req", "window-change":
			req.Reply(true, nil)
		case "env":
			req.Reply(true, nil)
		case "shell":
			req.Reply(true, nil)
			ServeShell(channel, sessionID, ip, state, logger)
			return
		case "exec":
			req.Reply(true, nil)
			if len(req.Payload) > 4 {
				cmd := string(req.Payload[4:])
				logger.Log(sessionID, ip, state.User, cmd)
				response := Execute(cmd, state)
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

// ServeShell runs an interactive PTY shell session, reading raw bytes.
func ServeShell(channel ssh.Channel, sessionID, ip string, state *ShellState, logger *models.Logger) {
	io.WriteString(channel, Banner)
	io.WriteString(channel, state.Prompt())

	// Read raw bytes — PTY mode sends one keystroke at a time.
	var lineBuf []byte
	buf := make([]byte, 1)

	for {
		n, err := channel.Read(buf)
		if err != nil {
			return
		}
		if n == 0 {
			continue
		}
		b := buf[0]

		switch {
		case b == '\r' || b == '\n':
			io.WriteString(channel, "\r\n")

			line := strings.TrimSpace(string(lineBuf))
			lineBuf = lineBuf[:0]

			if line == "" {
				io.WriteString(channel, state.Prompt())
				continue
			}

			logger.Log(sessionID, ip, state.User, line)

			if line == "exit" || line == "logout" {
				io.WriteString(channel, "logout\r\n")
				return
			}

			response := Execute(line, state)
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
			logger.Log(sessionID, ip, state.User, "<ctrl-d>")
			io.WriteString(channel, "logout\r\n")
			return

		case b == 21:
			for range lineBuf {
				io.WriteString(channel, "\b \b")
			}
			lineBuf = lineBuf[:0]

		case b >= 32:
			lineBuf = append(lineBuf, b)
			channel.Write([]byte{b})
		}
	}
}

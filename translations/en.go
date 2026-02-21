package translations

var en = map[string]string{
	"hostkey.not_found":       "host key not found at %s, generating new ed25519 key",
	"hostkey.written":         "wrote new host key to %s",
	"server.listening":        "honeypot listening on %s",
	"server.accept_failed":    "failed to accept connection: %v",
	"server.handshake_failed": "ssh handshake failed from %s: %v",
	"server.channel_error":    "could not accept channel: %v",
	"server.login_accepted":   "login accepted from %s (user=%s)",
	"server.login_rejected":   "login rejected from %s (user=%s)",
	"main.log_file_error":     "failed to open log file: %v",
	"main.hostkey_error":      "host key error: %v",
}

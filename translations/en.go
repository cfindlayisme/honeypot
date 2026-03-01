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
	"cmd.not_found":           "-bash: %s: command not found",
	"cmd.no_such_file":        "-bash: %s: No such file or directory",
	"cmd.is_directory":        "-bash: %s: Is a directory",
	"cmd.permission_denied":   "-bash: %s: Permission denied",
	"cmd.whereis_no_name":     "whereis: no command name specified",
	"smtp.listening":          "smtp honeypot listening on %s",
	"smtp.accept_failed":      "smtp: failed to accept connection: %v",
	"main.config_error":       "failed to load config: %v",
	"main.smtp_log_error":     "failed to open smtp log file: %v",
}

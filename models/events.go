package models

// Session lifecycle event constants used in log entries.
const (
	EventConnected       = "<connected>"
	EventDisconnected    = "<disconnected>"
	EventIdleTimeout     = "<idle-timeout>"
	EventCtrlD           = "<ctrl-d>"
	EventTooManyCommands = "<too-many-commands>"
	EventDataTooLarge    = "<data-too-large>"
	EventLineTooLong     = "<line-too-long>"
	EventMailReceived    = "<mail-received>"
	EventServerStarted   = "<server-started>"
	EventServerStopped   = "<server-stopped>"
	EventLoginAttempt    = "<login-attempt>"
	EventHandshakeFailed = "<handshake-failed>"
)

// SSH protocol constants.
const (
	SSHServerVersion = "SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u3"
)

// SMTP command prefixes used for parsing client input.
const (
	SMTPCmdEHLO     = "EHLO"
	SMTPCmdHELO     = "HELO"
	SMTPCmdMAILFROM = "MAIL FROM:"
	SMTPCmdRCPTTO   = "RCPT TO:"
	SMTPCmdDATA     = "DATA"
	SMTPCmdRSET     = "RSET"
	SMTPCmdNOOP     = "NOOP"
	SMTPCmdQUIT     = "QUIT"
	SMTPCmdVRFY     = "VRFY"
	SMTPCmdAUTH     = "AUTH"
	SMTPCmdSTARTTLS = "STARTTLS"
)

// SMTP response templates. Format-string variants use %s/%d placeholders.
const (
	SMTPBanner          = "220 %s ESMTP Postfix (Debian/GNU)"
	SMTPBye             = "221 2.0.0 Bye"
	SMTPOk              = "250 2.0.0 Ok"
	SMTPHelo            = "250 %s"
	SMTPEhloStart       = "250-%s"
	SMTPEhloPipelining  = "250-PIPELINING"
	SMTPEhloSize        = "250-SIZE %d"
	SMTPEhloETRN        = "250-ETRN"
	SMTPEhloEnhanced    = "250-ENHANCEDSTATUSCODES"
	SMTPEhlo8Bit        = "250-8BITMIME"
	SMTPEhloDSN         = "250-DSN"
	SMTPEhloSMTPUTF8    = "250 SMTPUTF8"
	SMTPMailOk          = "250 2.1.0 Ok"
	SMTPRcptOk          = "250 2.1.5 Ok"
	SMTPQueued          = "250 2.0.0 Ok: queued as %s"
	SMTPVrfy            = "252 2.5.2 Cannot VRFY user; try RCPT TO"
	SMTPStartData       = "354 End data with <CR><LF>.<CR><LF>"
	SMTPTooManyCommands = "421 4.7.0 Too many commands, closing connection"
	SMTPTooManyRcpt     = "452 4.5.3 Error: too many recipients"
	SMTPStartTLSReject  = "454 4.7.0 TLS not available due to local problem"
	SMTPCmdNotRecognized = "502 5.5.2 Error: command not recognized"
	SMTPAuthNotEnabled  = "503 5.5.1 Error: authentication not enabled"
	SMTPNeedHelo        = "503 5.5.1 Error: send HELO/EHLO first"
	SMTPNestedMail      = "503 5.5.1 Error: nested MAIL command"
	SMTPNeedMail        = "503 5.5.1 Error: need MAIL command"
	SMTPNeedRcpt        = "503 5.5.1 Error: need RCPT command"
	SMTPLineTooLong     = "500 5.5.2 Error: line too long"
	SMTPMessageTooLarge = "552 5.3.4 Error: message too large"
)

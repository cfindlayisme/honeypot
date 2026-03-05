package config

import (
	"bufio"
	"fmt"
	"os"
	"strings"
)

// SSHConfig holds SSH honeypot settings.
type SSHConfig struct {
	ListenAddr     string
	HostKeyPath    string
	LogFile        string
	SessionLogFile string
	SessionDir     string
	DownloadDir    string
	Hostname       string
}

// SMTPConfig holds SMTP honeypot settings.
type SMTPConfig struct {
	Enabled    bool
	ListenAddr string
	Domain     string
	LogFile    string
	MailDir    string
}

// Config holds the full honeypot configuration.
type Config struct {
	SSH  SSHConfig
	SMTP SMTPConfig
}

// DefaultConfig returns a Config with sensible defaults.
func DefaultConfig() *Config {
	return &Config{
		SSH: SSHConfig{
			ListenAddr:     ":2222",
			HostKeyPath:    "host_key",
			LogFile:        "honeypot.log",
			SessionLogFile: "ssh_sessions.log",
			SessionDir:     "ssh_sessions",
			DownloadDir:    "ssh_downloads",
			Hostname:       "mx1",
		},
		SMTP: SMTPConfig{
			Enabled:    true,
			ListenAddr: ":2525",
			Domain:     "honeypot.local",
			LogFile:    "smtp.log",
			MailDir:    "mail/",
		},
	}
}

// LoadConfig reads an INI-style config file and returns the parsed Config.
// Missing keys retain their default values. If the file does not exist,
// defaults are returned with no error.
func LoadConfig(path string) (*Config, error) {
	cfg := DefaultConfig()

	f, err := os.Open(path)
	if err != nil {
		if os.IsNotExist(err) {
			return cfg, nil
		}
		return nil, fmt.Errorf("open config: %w", err)
	}
	defer f.Close()

	section := ""
	scanner := bufio.NewScanner(f)
	// Limit line length to prevent memory exhaustion from malformed files.
	scanner.Buffer(make([]byte, 0, 4096), 4096)
	lineNum := 0

	for scanner.Scan() {
		lineNum++
		line := strings.TrimSpace(scanner.Text())

		// Skip empty lines and comments.
		if line == "" || line[0] == '#' || line[0] == ';' {
			continue
		}

		// Section header.
		if line[0] == '[' {
			end := strings.IndexByte(line, ']')
			if end < 0 {
				return nil, fmt.Errorf("config line %d: unterminated section header", lineNum)
			}
			section = strings.TrimSpace(line[1:end])
			continue
		}

		// Key = value.
		eq := strings.IndexByte(line, '=')
		if eq < 0 {
			return nil, fmt.Errorf("config line %d: missing '='", lineNum)
		}
		key := strings.TrimSpace(line[:eq])
		value := strings.TrimSpace(line[eq+1:])

		if err := cfg.set(section, key, value); err != nil {
			return nil, fmt.Errorf("config line %d: %w", lineNum, err)
		}
	}

	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("reading config: %w", err)
	}

	return cfg, nil
}

func (c *Config) set(section, key, value string) error {
	switch section {
	case "ssh":
		switch key {
		case "listen_addr":
			c.SSH.ListenAddr = value
		case "host_key_path":
			c.SSH.HostKeyPath = value
		case "log_file":
			c.SSH.LogFile = value
		case "session_log_file":
			c.SSH.SessionLogFile = value
		case "session_dir":
			c.SSH.SessionDir = value
		case "download_dir":
			c.SSH.DownloadDir = value
		case "hostname":
			if len(value) > 253 {
				return fmt.Errorf("hostname too long (max 253 chars)")
			}
			c.SSH.Hostname = value
		default:
			return fmt.Errorf("unknown ssh key %q", key)
		}
	case "smtp":
		switch key {
		case "enabled":
			switch strings.ToLower(value) {
			case "true", "1", "yes":
				c.SMTP.Enabled = true
			case "false", "0", "no":
				c.SMTP.Enabled = false
			default:
				return fmt.Errorf("invalid bool for smtp.enabled: %q", value)
			}
		case "listen_addr":
			c.SMTP.ListenAddr = value
		case "domain":
			if len(value) > 253 {
				return fmt.Errorf("domain too long (max 253 chars)")
			}
			c.SMTP.Domain = value
		case "log_file":
			c.SMTP.LogFile = value
		case "mail_dir":
			c.SMTP.MailDir = value
		default:
			return fmt.Errorf("unknown smtp key %q", key)
		}
	default:
		return fmt.Errorf("unknown section [%s]", section)
	}
	return nil
}

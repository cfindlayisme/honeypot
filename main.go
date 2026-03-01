package main

import (
	"log"

	"honeypot/config"
	"honeypot/models"
	"honeypot/networking"
	"honeypot/smtp"
	"honeypot/translations"
	"honeypot/utils"
)

func main() {
	cfg, err := config.LoadConfig("config.ini")
	if err != nil {
		log.Fatal(translations.T("main.config_error", err))
	}

	sshLogger, err := models.NewLogger(cfg.SSH.LogFile)
	if err != nil {
		log.Fatal(translations.T("main.log_file_error", err))
	}
	defer sshLogger.Close()

	hostKey, err := utils.LoadOrGenerateHostKey(cfg.SSH.HostKeyPath)
	if err != nil {
		log.Fatal(translations.T("main.hostkey_error", err))
	}

	server := networking.NewServer(hostKey, sshLogger, rootFS)

	if cfg.SMTP.Enabled {
		smtpLogger, err := models.NewLogger(cfg.SMTP.LogFile)
		if err != nil {
			log.Fatal(translations.T("main.smtp_log_error", err))
		}
		defer smtpLogger.Close()

		smtpServer := smtp.NewServer(cfg.SMTP.Domain, smtpLogger, cfg.SMTP.MailDir)
		go func() {
			log.Fatal(smtpServer.ListenAndServe(cfg.SMTP.ListenAddr))
		}()
	}

	log.Fatal(server.ListenAndServe(cfg.SSH.ListenAddr))
}

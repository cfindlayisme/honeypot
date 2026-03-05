package main

import (
	"log"
	"os"
	"os/signal"
	"syscall"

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

	sessionLogger, err := models.NewSessionLogger(cfg.SSH.SessionLogFile)
	if err != nil {
		log.Fatal(translations.T("main.session_log_error", err))
	}
	defer sessionLogger.Close()

	hostKey, err := utils.LoadOrGenerateHostKey(cfg.SSH.HostKeyPath)
	if err != nil {
		log.Fatal(translations.T("main.hostkey_error", err))
	}

	server := networking.NewServer(hostKey, sshLogger, sessionLogger, cfg.SSH.Hostname, cfg.SSH.SessionDir, cfg.SSH.DownloadDir, rootFS)

	sshLogger.Log(nil, "", "", models.EventServerStarted)
	log.Println(translations.T("main.ssh_started", cfg.SSH.ListenAddr))

	var smtpLogger *models.Logger

	if cfg.SMTP.Enabled {
		smtpLogger, err = models.NewLogger(cfg.SMTP.LogFile)
		if err != nil {
			log.Fatal(translations.T("main.smtp_log_error", err))
		}
		defer smtpLogger.Close()

		smtpServer := smtp.NewServer(cfg.SMTP.Domain, smtpLogger, cfg.SMTP.MailDir)
		go func() {
			log.Fatal(smtpServer.ListenAndServe(cfg.SMTP.ListenAddr))
		}()

		smtpLogger.Log(nil, "", "", models.EventServerStarted)
		log.Println(translations.T("main.smtp_started", cfg.SMTP.ListenAddr))
	}

	// Handle graceful shutdown to log server stop events.
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)

	go func() {
		<-sigCh
		log.Println(translations.T("main.shutting_down"))

		// Wait for pending post-session downloads to finish.
		server.Shutdown()

		sshLogger.Log(nil, "", "", models.EventServerStopped)
		if smtpLogger != nil {
			smtpLogger.Log(nil, "", "", models.EventServerStopped)
		}

		os.Exit(0)
	}()

	log.Fatal(server.ListenAndServe(cfg.SSH.ListenAddr))
}

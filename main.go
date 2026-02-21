package main

import (
	"log"

	"honeypot/models"
	"honeypot/networking"
	"honeypot/translations"
	"honeypot/utils"
)

const (
	listenAddr  = ":2222"
	hostKeyPath = "host_key"
	logFilePath = "honeypot.log"
)

func main() {
	logger, err := models.NewLogger(logFilePath)
	if err != nil {
		log.Fatal(translations.T("main.log_file_error", err))
	}
	defer logger.Close()

	hostKey, err := utils.LoadOrGenerateHostKey(hostKeyPath)
	if err != nil {
		log.Fatal(translations.T("main.hostkey_error", err))
	}

	server := networking.NewServer(hostKey, logger, rootFS)
	log.Fatal(server.ListenAndServe(listenAddr))
}

package main

import (
	"log"

	"honeypot/models"
	"honeypot/networking"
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
		log.Fatalf("failed to open log file: %v", err)
	}
	defer logger.Close()

	hostKey, err := utils.LoadOrGenerateHostKey(hostKeyPath)
	if err != nil {
		log.Fatalf("host key error: %v", err)
	}

	server := networking.NewServer(hostKey, logger, rootFS)
	log.Fatal(server.ListenAndServe(listenAddr))
}

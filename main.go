package main

import (
	"log"
	"os"

	"honeypot/models"
	"honeypot/networking"

	"golang.org/x/crypto/ssh"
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

	keyBytes, err := os.ReadFile(hostKeyPath)
	if err != nil {
		log.Fatalf("failed to read host key %s: %v\nGenerate one with: ssh-keygen -t ed25519 -f host_key -N ''", hostKeyPath, err)
	}
	hostKey, err := ssh.ParsePrivateKey(keyBytes)
	if err != nil {
		log.Fatalf("failed to parse host key: %v", err)
	}

	server := networking.NewServer(hostKey, logger, rootFS)
	log.Fatal(server.ListenAndServe(listenAddr))
}

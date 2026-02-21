package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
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

	hostKey, err := loadOrGenerateHostKey(hostKeyPath)
	if err != nil {
		log.Fatalf("host key error: %v", err)
	}

	server := networking.NewServer(hostKey, logger, rootFS)
	log.Fatal(server.ListenAndServe(listenAddr))
}

// loadOrGenerateHostKey reads an existing host key from path, or generates
// a new ed25519 key, writes it to disk, and returns the parsed signer.
func loadOrGenerateHostKey(path string) (ssh.Signer, error) {
	keyBytes, err := os.ReadFile(path)
	if err == nil {
		return ssh.ParsePrivateKey(keyBytes)
	}

	if !os.IsNotExist(err) {
		return nil, err
	}

	log.Printf("host key not found at %s, generating new ed25519 key", path)

	_, privKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}

	marshaledKey, err := x509.MarshalPKCS8PrivateKey(privKey)
	if err != nil {
		return nil, err
	}

	pemBlock := pem.EncodeToMemory(&pem.Block{
		Type:  "PRIVATE KEY",
		Bytes: marshaledKey,
	})

	if err := os.WriteFile(path, pemBlock, 0600); err != nil {
		return nil, err
	}

	log.Printf("wrote new host key to %s", path)
	return ssh.ParsePrivateKey(pemBlock)
}

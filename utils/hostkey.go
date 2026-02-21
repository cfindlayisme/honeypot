package utils

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"log"
	"os"

	"honeypot/translations"

	"golang.org/x/crypto/ssh"
)

// LoadOrGenerateHostKey reads an existing host key from path, or generates
// a new ed25519 key, writes it to disk, and returns the parsed signer.
func LoadOrGenerateHostKey(path string) (ssh.Signer, error) {
	keyBytes, err := os.ReadFile(path)
	if err == nil {
		return ssh.ParsePrivateKey(keyBytes)
	}

	if !os.IsNotExist(err) {
		return nil, err
	}

	log.Println(translations.T("hostkey.not_found", path))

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

	log.Println(translations.T("hostkey.written", path))
	return ssh.ParsePrivateKey(pemBlock)
}

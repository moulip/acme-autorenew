package keycreate

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"log"
	"os"
)

func LoadingOrCreatingAccountKey(keyPath string) (crypto.Signer, error) {
	pemBytes, err := os.ReadFile(keyPath)

	if err == nil {
		block, _ := pem.Decode(pemBytes)
		if block == nil {
			return nil, errors.New("failed to decode account key")
		}
		if block.Type != "EC PRIVATE KEY" {
			return nil, fmt.Errorf("PEM key type not correct: %s", block.Type)
		}

		key, err := x509.ParseECPrivateKey(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("key DER parsing failed : %w", err)
		}

		return key, nil

	} else if errors.Is(err, os.ErrNotExist) {
		log.Println("No ACME Account found. Creating a new key...")

		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return nil, fmt.Errorf("failed to create the key : %w", err)
		}

		derBytes, err := x509.MarshalECPrivateKey(key)
		if err != nil {
			return nil, fmt.Errorf("key DER marshaling failed : %w", err)
		}

		pemBlock := &pem.Block{
			Type:  "EC PRIVATE KEY",
			Bytes: derBytes,
		}
		pemBytes := pem.EncodeToMemory(pemBlock)

		if err := os.WriteFile(keyPath, pemBytes, 0600); err != nil {
			return nil, fmt.Errorf("failed to write the new key : %w", err)
		}

		log.Printf("New ACME key created and stored at: %s", keyPath)
		return key, nil

	} else {
		return nil, fmt.Errorf("unknown error with the key: %w", err)
	}
}

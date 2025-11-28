package confparser

import (
	"fmt"
	"log"

	"gopkg.in/ini.v1"
)

type Config struct {
	DNSZone           string
	Domains           string
	ScwAccessKey      string
	ScwSecretKey      string
	CertFolderPath    string
	PrivkeyFolderPath string
	LetEncryptEnv     string
	Email             string
}

func Parsing(filepath string) (*Config, error) {
	cfg, err := ini.Load(filepath)
	if err != nil {
		finalErr := fmt.Errorf("error loading config file: %w", err)
		log.Println(finalErr)
		return nil, finalErr
	}
	config := &Config{
		DNSZone:           cfg.Section("cert-renew").Key("dnszone").String(),
		Domains:           cfg.Section("cert-renew").Key("domains").String(),
		ScwAccessKey:      cfg.Section("cert-renew").Key("access_key").String(),
		ScwSecretKey:      cfg.Section("cert-renew").Key("secret_key").String(),
		CertFolderPath:    cfg.Section("cert-renew").Key("certs_folder").String(),
		PrivkeyFolderPath: cfg.Section("cert-renew").Key("privkeys_folder").String(),
		LetEncryptEnv:     cfg.Section("cert-renew").Key("env").String(),
		Email:             cfg.Section("cert-renew").Key("email").String(),
	}
	return config, nil
}

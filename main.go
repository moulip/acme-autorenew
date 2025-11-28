package main

import (
	"context"
	"log"
	"strings"

	"github.com/moulip/acme-autorenew/acmeclient"
	"github.com/moulip/acme-autorenew/confparser"
	"github.com/moulip/acme-autorenew/keycreate"
	"github.com/moulip/acme-autorenew/scwclient"
)

func main() {
	ctx := context.Background()

	acctKey, err := keycreate.LoadingOrCreatingAccountKey("/root/acme_key")
	if err != nil {
		log.Fatalf("Critical error loading account key: %v", err)
	}

	confFile := "./conf.ini"
	globalConfig, err := confparser.Parsing(confFile)
	if err != nil {
		log.Fatalf("Error loading configuration: %v", err)
	}

	dnsZone := globalConfig.DNSZone
	rawList := strings.Split(globalConfig.Domains, ",")
	var fqdnList []string

	for _, s := range rawList {
		cleanPart := strings.TrimSpace(s)
		if cleanPart == "" {
			continue
		}

		var fqdn string
		if strings.HasSuffix(cleanPart, dnsZone) {
			fqdn = cleanPart
		} else {
			fqdn = cleanPart + "." + dnsZone
		}

		fqdnList = append(fqdnList, fqdn)
	}

	if len(fqdnList) == 0 {
		log.Fatal("No valid domains found in configuration.")
	}

	acmeEnv := globalConfig.LetEncryptEnv
	email := globalConfig.Email

	certBaseDir := globalConfig.CertFolderPath
	keyBaseDir := globalConfig.PrivkeyFolderPath

	scwAccessKey := globalConfig.ScwAccessKey
	scwSecretKey := globalConfig.ScwSecretKey

	scwClient, err := scwclient.NewClient(scwAccessKey, scwSecretKey)
	if err != nil {
		log.Fatalf("Error creating Scaleway client: %v", err)
	}

	acmeClient := acmeclient.New(
		acctKey,
		certBaseDir,
		keyBaseDir,
		acmeEnv,
		dnsZone,
		email,
		scwClient,
	)

	log.Printf("Starting check for: %v", fqdnList)

	for _, domain := range fqdnList {
		log.Printf("Processing domain: %s", domain)

		err = acmeClient.CheckCertificate(ctx, []string{domain})

		if err != nil {
			log.Fatalf("Process FAILED for %s: %v", domain, err)
		}
	}

	log.Println("SUCCESS: Process finished without errors.")
}

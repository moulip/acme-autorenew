package acmeclient

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"log"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/moulip/acme-autorenew/dnsprovider"

	"golang.org/x/crypto/acme"
)

type AcmeClient struct {
	client      *acme.Client
	accountKey  crypto.Signer
	Registrar   dnsprovider.DnsProvider
	CertBaseDir string
	KeyBaseDir  string
	dnsZone     string
	email       string
}

func New(accountKey crypto.Signer, certBaseDir, keyBaseDir, dirUrl, dnsZone, email string, provider dnsprovider.DnsProvider) *AcmeClient {
	var acmeEnv string

	switch dirUrl {
	case "production":
		acmeEnv = acme.LetsEncryptURL
	case "staging":
		acmeEnv = "https://acme-staging-v02.api.letsencrypt.org/directory"
	default:
		if dirUrl == "" {
			acmeEnv = "https://acme-staging-v02.api.letsencrypt.org/directory"
		} else {
			acmeEnv = dirUrl
		}
	}

	client := &acme.Client{
		Key:          accountKey,
		DirectoryURL: acmeEnv,
	}

	return &AcmeClient{
		client:      client,
		accountKey:  accountKey,
		Registrar:   provider,
		CertBaseDir: certBaseDir,
		KeyBaseDir:  keyBaseDir,
		dnsZone:     dnsZone,
		email:       email,
	}
}

func (c *AcmeClient) getPathsForDomain(domain string) (string, string, error) {
	certDir := filepath.Join(c.CertBaseDir, domain)
	keyDir := filepath.Join(c.KeyBaseDir, domain)

	if err := os.MkdirAll(certDir, 0755); err != nil {
		return "", "", fmt.Errorf("failed to create cert dir: %w", err)
	}
	if err := os.MkdirAll(keyDir, 0700); err != nil {
		return "", "", fmt.Errorf("failed to create key dir: %w", err)
	}

	certFile := filepath.Join(certDir, "fullchain.pem")
	keyFile := filepath.Join(keyDir, "privkey.pem")

	return certFile, keyFile, nil
}

func (c *AcmeClient) CheckCertificate(ctx context.Context, subDomains []string) error {
	if len(subDomains) == 0 {
		return errors.New("domain list is empty")
	}

	primaryDomain := subDomains[0]

	certPath, keyPath, err := c.getPathsForDomain(primaryDomain)
	if err != nil {
		return fmt.Errorf("error preparing paths: %w", err)
	}

	readCert, err := os.ReadFile(certPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			log.Printf("Certificate not found for %s at %s, creating...", primaryDomain, certPath)
			return c.CreateOrRenewCertificate(ctx, subDomains, certPath, keyPath)
		}
		return fmt.Errorf("error reading certificate: %w", err)
	}

	block, _ := pem.Decode(readCert)
	if block == nil {
		log.Println("Invalid PEM file, forcing renewal.")
		return c.CreateOrRenewCertificate(ctx, subDomains, certPath, keyPath)
	}

	parsedCert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return fmt.Errorf("error parsing certificate: %w", err)
	}

	if time.Until(parsedCert.NotAfter) < 30*24*time.Hour {
		log.Printf("Certificate for %s expires on %s. Renewing...", primaryDomain, parsedCert.NotAfter)
		return c.CreateOrRenewCertificate(ctx, subDomains, certPath, keyPath)
	}

	log.Printf("Certificate for %s is valid until %s. No renewal needed.", primaryDomain, parsedCert.NotAfter)
	return nil
}

func (c *AcmeClient) CreateOrRenewCertificate(ctx context.Context, subDomains []string, certPath, keyPath string) error {
	if err := c.RegisterAcc(ctx); err != nil {
		return err
	}

	order, err := c.CertOrder(ctx, subDomains)
	if err != nil {
		return err
	}

	if err := c.ManageAuth(ctx, order.AuthzURLs); err != nil {
		return err
	}

	if err := c.finalizeAndSave(ctx, order.FinalizeURL, subDomains, certPath, keyPath); err != nil {
		return err
	}

	log.Println("Success! New certificate installed.")
	return nil
}

func (c *AcmeClient) RegisterAcc(ctx context.Context) error {
	var contact []string
	if c.email != "" {
		contact = []string{"mailto:" + c.email}
	}

	account := &acme.Account{
		Contact: contact,
	}

	_, err := c.client.Register(ctx, account, acme.AcceptTOS)
	if err != nil {
		var acmeErr *acme.Error
		if errors.As(err, &acmeErr) && acmeErr.StatusCode == 409 {
			log.Println("Info: ACME account already exists (409). Continuing.")
			return nil
		}
		if strings.Contains(err.Error(), "account already exists") {
			log.Println("Info: ACME account already exists. Continuing.")
			return nil
		}
		return fmt.Errorf("error registering account: %w", err)
	}

	log.Println("Success: New ACME account registered.")
	return nil
}

func (c *AcmeClient) CertOrder(ctx context.Context, domains []string) (*acme.Order, error) {
	authzIDs := make([]acme.AuthzID, len(domains))
	for i, domain := range domains {
		authzIDs[i] = acme.AuthzID{
			Type:  "dns",
			Value: domain,
		}
	}

	authOrder, err := c.client.AuthorizeOrder(ctx, authzIDs)
	if err != nil {
		return nil, fmt.Errorf("error creating order: %w", err)
	}
	return authOrder, nil
}

func (c *AcmeClient) ManageAuth(ctx context.Context, authzUrls []string) error {
	for _, url := range authzUrls {
		if err := c.ValidateAuth(ctx, url); err != nil {
			return fmt.Errorf("failure for URL %s : %w", url, err)
		}
	}
	return nil
}

func (c *AcmeClient) ValidateAuth(ctx context.Context, url string) error {
	auth, err := c.client.GetAuthorization(ctx, url)
	if err != nil {
		return fmt.Errorf("error getting authorization: %w", err)
	}

	var dnschallenge *acme.Challenge
	for _, ch := range auth.Challenges {
		if ch.Type == "dns-01" {
			dnschallenge = ch
			break
		}
	}
	if dnschallenge == nil {
		return errors.New("no dns-01 challenge found")
	}

	txtvalue, err := c.client.DNS01ChallengeRecord(dnschallenge.Token)
	if err != nil {
		return err
	}

	fqdn := "_acme-challenge." + auth.Identifier.Value
	log.Printf("Setting up DNS challenge: %s -> %s", fqdn, txtvalue)

	cleanup, err := c.Registrar.AddRecord(c.dnsZone, fqdn, txtvalue)
	if err != nil {
		return fmt.Errorf("error adding DNS record: %w", err)
	}
	defer cleanup()

	if err := c.WaitPropagation(ctx, fqdn, txtvalue); err != nil {
		return fmt.Errorf("error propagating dns record: %w", err)
	}

	_, err = c.client.Accept(ctx, dnschallenge)
	if err != nil {
		return fmt.Errorf("error accepting challenge: %w", err)
	}

	_, err = c.client.WaitAuthorization(ctx, url)
	if err != nil {
		return fmt.Errorf("authorization invalid: %w", err)
	}

	return nil
}

func (c *AcmeClient) finalizeAndSave(ctx context.Context, finalizeURL string, domains []string, certPath, keyPath string) error {
	certKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return fmt.Errorf("error generating certificate key: %w", err)
	}

	csrReq := &x509.CertificateRequest{
		DNSNames: domains,
		Subject:  pkix.Name{CommonName: domains[0]},
	}
	csrBytes, err := x509.CreateCertificateRequest(rand.Reader, csrReq, certKey)
	if err != nil {
		return fmt.Errorf("error creating CSR: %w", err)
	}

	derChain, _, err := c.client.CreateOrderCert(ctx, finalizeURL, csrBytes, true)
	if err != nil {
		return fmt.Errorf("error creating order cert: %w", err)
	}

	return c.saveToDisk(certKey, derChain, certPath, keyPath)
}

func (c *AcmeClient) saveToDisk(privKey *ecdsa.PrivateKey, certs [][]byte, certPath, keyPath string) error {
	keyBytes, _ := x509.MarshalECPrivateKey(privKey)
	keyPem := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyBytes})

	if err := os.WriteFile(keyPath, keyPem, 0600); err != nil {
		return fmt.Errorf("error saving private key to %s: %w", keyPath, err)
	}

	var fullChain []byte
	for _, b := range certs {
		fullChain = append(fullChain, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: b})...)
	}

	if err := os.WriteFile(certPath, fullChain, 0644); err != nil {
		return fmt.Errorf("error saving certificate chain to %s: %w", certPath, err)
	}

	log.Printf("Saved certificate to %s and key to %s", certPath, keyPath)
	return nil
}

func (c *AcmeClient) WaitPropagation(ctx context.Context, fqdn, expectedValue string) error {
	resolver := &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
			d := net.Dialer{Timeout: time.Second * 5}
			return d.DialContext(ctx, "udp", "8.8.8.8:53")
		},
	}

	ctxTimeout, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()

	ticker := time.NewTicker(10 * time.Second)
	defer ticker.Stop()

	log.Printf("Waiting for DNS propagation for %s...", fqdn)

	for {
		select {
		case <-ctxTimeout.Done():
			return errors.New("timeout : DNS propagation took too much time")

		case <-ticker.C:
			txts, err := resolver.LookupTXT(ctxTimeout, fqdn)
			if err != nil {
				continue
			}

			if slices.Contains(txts, expectedValue) {
				log.Println("DNS Propagation done")
				return nil
			}
			log.Println("Record found but incorrect or too old value, waiting ...")
		}
	}
}

# acme-autorenew

A lightweight, robust Go tool to automate Let's Encrypt certificate renewals using the DNS-01 challenge.

### Overview

acme-autorenew is designed to handle the lifecycle of SSL/TLS certificates without requiring open ports (HTTP-01) or stopping your web server. It uses the ACME v2 protocol and interacts directly with your DNS provider to prove domain ownership.

It automatically checks the expiration date of your certificates and renews them only when necessary (default: < 30 days before expiration).

### Key Features

DNS-01 Challenge: Issue wildcard certificates (*.example.com) and certificates for servers behind firewalls without exposing port 80.

Smart Renewal: Checks certificate expiration locally before contacting Let's Encrypt, preventing rate-limiting issues.

Multi-Domain Support: Generates separate certificate folders for each requested domain.

Modular Architecture: Designed with a flexible interface, making it registrar-agnostic.

Scaleway Support: Comes with a built-in implementation for the Scaleway DNS API.

🏗 Architecture & Extensibility

The core strength of acme-autorenew lies in its modular design. The ACME logic is completely decoupled from the DNS provider logic using a Go Interface.

The Interface (dnsprovider):

type DnsProvider interface {
    // AddRecord creates the TXT record and returns a cleanup function
    AddRecord(zoneName, recordName, recordData string) (DelRecordFunc, error)
}


Supported Providers

Scaleway: Fully implemented and ready to use.

Adding a New Provider

Want to use Cloudflare, AWS Route53, or OVH? You don't need to rewrite the ACME logic. Simply implement the DnsProvider interface in a new package and inject it into the main client. Contributions are welcome!

### Installation

#### Prerequisites

Go 1.20 or higher.

A Scaleway account with API keys (Access Key & Secret Key).

Write permissions on the folders where certificates will be stored.

Build from source

# Clone the repository
git clone [https://github.com/moulip/acme-autorenew.git](https://github.com/moulip/acme-autorenew.git)
cd acme-autorenew

# Install dependencies
go mod tidy

# Build the binary
go build -o acme-autorenew main.go


### Configuration

Create a conf.ini file in the same directory as the binary. You can use the conf.ini.example provided in the repo.

[cert-renew]
# Environment: "staging" (for testing) or "production"
env = staging

# Your DNS Zone (root domain)
dnszone = example.com

# Comma-separated list of domains to secure
domains = sub1,sub2,sub3

# Email used for Let's Encrypt account registration/recovery
email = admin@example.com

# Absolute paths to store certificates and keys
# The tool will create subfolders for each domain (e.g., /opt/certs/[example.com/](https://example.com/))
certs_folder = /opt/letsencrypt/certs
privkeys_folder = /opt/letsencrypt/keys

[scaleway]
# Your Scaleway API Credentials
access_key = SCWXXXXXXXXXXXXXXXXX
secret_key = xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx

### Usage

Manual Run

Run the binary manually to check your certificates:

./acme-autorenew


### Automation (Cron)

To ensure your certificates never expire, set up a cron job to run the tool daily.

Open your crontab:

crontab -e


Add the following line (runs every day at 4:00 AM and reloads Nginx if successful):

0 4 * * * /path/to/acme-autorenew >> /var/log/acme-autorenew.log 2>&1 && systemctl reload nginx


### Security Note

This tool handles private keys and API credentials.

Ensure conf.ini is readable only by the user running the tool.

Ensure the output folders (privkey_folder) have strict permissions (e.g., 0700 or 0600).

Never commit your real conf.ini or .pem files to version control.

### Contributing

Fork the repository.

Create your feature branch (git checkout -b feature/amazing-feature).

Commit your changes (git commit -m 'Add some amazing feature').

Push to the branch (git push origin feature/amazing-feature).

Open a Pull Request.

### License

Distributed under the MIT License. See LICENSE for more information.
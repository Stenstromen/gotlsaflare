<!-- markdownlint-disable MD051 -->
# GoTLSAFlare

![GoTLSAFlare](./gotlsaflare.webp)

- [GoTLSAFlare](#gotlsaflare)
  - [Description](#description)
  - [Generate Cloudflare API Token](#generate-cloudflare-api-token)
  - [Installation via Homebrew (MacOS/Linux - x86\_64/arm64)](#installation-via-homebrew-macoslinux---x86_64arm64)
  - [Download and Run Binary](#download-and-run-binary)
  - [Build and Run Binary](#build-and-run-binary)
  - [DANE-EE(3) vs DANE-TA(2)](#dane-ee3-vs-dane-ta2)
  - [Example Usage](#example-usage)
  - [Verify TLSA Records](#verify-tlsa-records)
  - [Practical Usage](#practical-usage)
    - [Create TLSA Record, DANE-EE (3 1 1) only (default, recommended)](#create-tlsa-record-dane-ee-3-1-1-only-default-recommended)
    - [Create TLSA Record, DANE-EE (3 1 1) and DANE-TA (2 0 1) (discouraged)](#create-tlsa-record-dane-ee-3-1-1-and-dane-ta-2-0-1-discouraged)
    - [Create TLSA Record, DANE-TA (2 0 1) only (discouraged)](#create-tlsa-record-dane-ta-2-0-1-only-discouraged)
    - [Create TLSA Record with SHA2-512 matching type](#create-tlsa-record-with-sha2-512-matching-type)
    - [Create TLSA Record with SHA2-512 matching type for both DANE-EE and DANE-TA](#create-tlsa-record-with-sha2-512-matching-type-for-both-dane-ee-and-dane-ta)
    - [LetsEncrypt Certbot renewal hook](#letsencrypt-certbot-renewal-hook)
    - [LetsEncrypt Certbot renewal hook with rolling update](#letsencrypt-certbot-renewal-hook-with-rolling-update)
  - [Random Notes](#random-notes)
    - [Generate DANE-EE Publickey SHA256 (3 1 1) TLSA Record](#generate-dane-ee-publickey-sha256-3-1-1-tlsa-record)
    - [Generate DANE-EE Publickey SHA512 (3 1 2) TLSA Record](#generate-dane-ee-publickey-sha512-3-1-2-tlsa-record)
    - [POST TLSA UPDATE](#post-tlsa-update)

## Description

Go binary for updating TLSA DANE record on cloudflare from x509 Certificate

## Generate Cloudflare API Token

1. Visit [https://dash.cloudflare.com/profile/api-tokens](https://dash.cloudflare.com/profile/api-tokens)
2. Create Token
3. "Edit Zone DNS" Template
4. "Zone Resources" Include > Specific Zone > example.com

## Installation via Homebrew (MacOS/Linux - x86_64/arm64)

```bash
brew install stenstromen/tap/gotlsaflare
```

## Download and Run Binary

- For **MacOS** and **Linux**: Checkout and download the latest binary from [Releases page](https://github.com/Stenstromen/gotlsaflare/releases/latest/)
- For **Windows**: Build the binary yourself.

## Build and Run Binary

```bash
go build
./gotlsaflare
```

## DANE-EE(3) vs DANE-TA(2)

> [!WARNING]
> **Prefer `DANE-EE(3)` (the default) over `DANE-TA(2)`.** `DANE-TA(2)` is supported for advanced setups, but it carries significant operational and security pitfalls under [RFC 7672](https://datatracker.ietf.org/doc/html/rfc7672).

Key caveats with `DANE-TA(2)` for SMTP:

1. **Full chain transmission required ([RFC 7672 §3.1.2](https://datatracker.ietf.org/doc/html/rfc7672#section-3.1.2)):** SMTP clients are not expected to carry public CA trust anchor lists. Your server must transmit the full certificate chain up to and including the pinned trust anchor (even if it is a self-signed root CA).
2. **Name-set validation pitfalls ([RFC 7672 §3.2.2](https://datatracker.ietf.org/doc/html/rfc7672#section-3.2.2), [§3.2.3](https://datatracker.ietf.org/doc/html/rfc7672#section-3.2.3), [§2.2.2](https://datatracker.ietf.org/doc/html/rfc7672#section-2.2.2)):** Unlike `DANE-EE(3)`, `DANE-TA(2)` requires hostname checks whose allowed name set depends on how the MX host was resolved, which is subtle around DNSSEC/non-DNSSEC domains and mail relays.
3. **Revocation does not work reliably:** SMTP clients are not required to check CRLs or OCSP. If a leaf certificate is compromised and revoked, it remains valid under `DANE-TA(2)` until it expires unless you temporarily replace the record with `DANE-EE(3)`.
4. **Combining `DANE-EE(3)` and `DANE-TA(2)` weakens revocation:** Because only one published TLSA record needs to match, adding `DANE-TA(2)` alongside `DANE-EE(3)` allows any other valid (or revoked) certificate issued by that CA to be accepted. A CA compromise also lets an attacker issue accepted certificates, whereas `DANE-EE(3)` pins only your certificate's key.
5. **Which CA certificate gets pinned:** `gotlsaflare` hashes the **last** certificate in the provided PEM or presented TLS chain. In typical ACME/Let's Encrypt `fullchain.pem` files, the last certificate is an **intermediate CA** (such as E7 or E8) rather than a root CA. Because ACME clients cannot pick which intermediate CA issues a renewal, pinning an intermediate still forces DNS updates on renewal while inheriting all `DANE-TA(2)` revocation caveats. `DANE-TA(2)` is mainly useful when intentionally pinning a stable root CA across a clustered fleet of SMTP servers.
6. **Selectors and matching types:** `gotlsaflare` only supports hashed matching types `SHA2-256 (1)` and `SHA2-512 (2)` (avoiding `Full(0)` matching type per RFC 7672 §3.1.3). With `DANE-TA(2)`, prefer selector `0` (full certificate, the default for `--dane-ta`) rather than `SPKI(1)`, since clients cannot reliably augment a missing chain from a bare public key.

## Example Usage

```bash
# Set Cloudflare API TOKEN
export TOKEN="# Cloudflare API TOKEN"

# Create TLSA Record, DANE-EE (3 1 1)
./gotlsaflare create --url example.com --subdomain email --tcp25 --cert path/to/certificate.pem

# Update TLSA Record, DANE-EE (3 1 1)
./gotlsaflare update --url example.com --subdomain email --tcp25 --cert path/to/certificate.pem

# Create TLSA Record, DANE-TA (2 0 1) only
./gotlsaflare create --url example.com --subdomain email --tcp25 --dane-ta --no-dane-ee --cert path/to/fullchain.pem

# Create TLSA Record, both DANE-EE (3 1 1) and DANE-TA (2 0 1)
./gotlsaflare create --url example.com --subdomain email --tcp25 --dane-ta --cert path/to/fullchain.pem

# Create TLSA Record, DANE-EE (3 1 1) only (default)
./gotlsaflare create --url example.com --subdomain email --tcp25 --no-dane-ta --cert path/to/certificate.pem

# Update TLSA Record, both DANE-EE (3 1 1) and DANE-TA (2 0 1)
./gotlsaflare update --url example.com --subdomain email --tcp25 --dane-ta --cert path/to/fullchain.pem

# Update TLSA Record, both DANE-EE (3 1 1) and DANE-TA (2 0 1) with rolling update (keeps old record for TTL seconds, then deletes it)
./gotlsaflare update --url example.com --subdomain email --tcp25 --dane-ta --cert path/to/fullchain.pem --rollover

# Update TLSA Record, both DANE-EE (3 1 1) and DANE-TA (2 0 1) with custom TCP port
./gotlsaflare update --url example.com --subdomain www --tcp-port 443 --dane-ta --cert path/to/fullchain.pem

# Create TLSA Record with explicit selector (overrides defaults)
./gotlsaflare create --url example.com --subdomain email --tcp25 --cert path/to/certificate.pem --selector 0

# Create TLSA Record with explicit selector for both DANE-EE and DANE-TA (overrides defaults)
./gotlsaflare create --url example.com --subdomain email --tcp25 --dane-ta --cert path/to/certificate.pem --selector 0

# Create TLSA Record with SHA2-512 matching type (default is SHA2-256)
./gotlsaflare create --url example.com --subdomain email --tcp25 --cert path/to/certificate.pem --matching-type 2

# Create TLSA Record with SHA2-512 matching type for both DANE-EE and DANE-TA
./gotlsaflare create --url example.com --subdomain email --tcp25 --dane-ta --cert path/to/certificate.pem --matching-type 2

# Verify DANE-EE (3 1 1) by connecting (SMTP STARTTLS on port 25)
./gotlsaflare verify --url example.com --subdomain email --tcp25

# Verify DANE-EE (3 1 1) and DANE-TA (2 0 1) from a local full chain
./gotlsaflare verify --url example.com --subdomain email --tcp25 --dane-ta --cert path/to/fullchain.pem

# Verify DANE-TA (2 0 1) only against the live endpoint
./gotlsaflare verify --url example.com --subdomain email --tcp25 --dane-ta --no-dane-ee
```

```bash
Usage of ./gotlsaflare
Go binary for updating TLSA DANE record on Cloudflare from x509 Certificate.

Usage:
  gotlsaflare [command]

Available Commands:
  completion  Generate the autocompletion script for the specified shell
  create      Create TLSA DNS Record
  help        Help about any command
  update      Update TLSA DNS Record
  verify      Verify TLSA DNS records against a certificate

Flags:
  -h, --help   help for gotlsaflare

Use "gotlsaflare [command] --help" for more information about a command.
```

## Verify TLSA Records

`verify` hashes a certificate and compares it to the TLSA records published at `_port._tcp.subdomain.domain`. A check passes when any record of that usage, selector, and matching type matches, including a record kept during rollover.

Omit `--cert` to connect to `subdomain.domain`. Ports 25 and 587 use SMTP STARTTLS. Other ports use TLS. Pass `--starttls smtp` or `--starttls tls` to override that.

DANE-EE (3 1 1) is the SHA2-256 hash of the end-entity SubjectPublicKeyInfo. DANE-TA (2 0 1) is the SHA2-256 hash of the last certificate in the chain.

```bash
# Same check as: openssl s_client -starttls smtp | openssl x509 -pubkey | openssl pkey -pubin -outform DER | openssl dgst -sha256
# and: dig tlsa +short _25._tcp.email.example.com
gotlsaflare verify --url example.com --subdomain email --tcp25

# Same check from the PEM used to publish the records
gotlsaflare verify --url example.com --subdomain email --tcp25 --dane-ta --cert path/to/fullchain.pem
```

## Practical Usage

### Create TLSA Record, DANE-EE (3 1 1) only (default, recommended)

```bash
export TOKEN="# Cloudflare API TOKEN"
gotlsaflare create --url example.com --subdomain email --tcp25 --cert path/to/certificate.pem
```

### Create TLSA Record, DANE-EE (3 1 1) and DANE-TA (2 0 1) (discouraged)

> **Note:** Combining `DANE-TA(2)` with `DANE-EE(3)` carries the caveats described in [DANE-EE(3) vs DANE-TA(2)](#dane-ee3-vs-dane-ta2).

```bash
export TOKEN="# Cloudflare API TOKEN"
gotlsaflare create --url example.com --subdomain email --tcp25 --dane-ta --cert path/to/fullchain.pem
```

### Create TLSA Record, DANE-TA (2 0 1) only (discouraged)

> **Note:** Review the RFC 7672 caveats in [DANE-EE(3) vs DANE-TA(2)](#dane-ee3-vs-dane-ta2) before using `DANE-TA(2)`.

```bash
export TOKEN="# Cloudflare API TOKEN"
gotlsaflare create --url example.com --subdomain email --tcp25 --dane-ta --no-dane-ee --cert path/to/fullchain.pem
```

### Create TLSA Record with SHA2-512 matching type

```bash
export TOKEN="# Cloudflare API TOKEN"
gotlsaflare create --url example.com --subdomain email --tcp25 --cert path/to/certificate.pem --matching-type 2
```

### Create TLSA Record with SHA2-512 matching type for both DANE-EE and DANE-TA

```bash
export TOKEN="# Cloudflare API TOKEN"
gotlsaflare create --url example.com --subdomain email --tcp25 --dane-ta --cert path/to/fullchain.pem --matching-type 2
```

### LetsEncrypt Certbot renewal hook

```bash
# Update TLSA Record, DANE-EE (3 1 1)
echo "TOKEN='Cloudflare API TOKEN' gotlsaflare update --url example.com --subdomain email --tcp25 --cert path/to/fullchain.pem" >> /etc/letsencrypt/renewal-hooks/post/update-tlsa.sh

# Restart Postfix service
echo 'systemctl restart postfix.service' >> /etc/letsencrypt/renewal-hooks/post/update-tlsa.sh

# Make script executable
chmod +x /etc/letsencrypt/renewal-hooks/post/update-tlsa.sh

# Restart Certbot service
systemctl restart certbot.service
```

### LetsEncrypt Certbot renewal hook with rolling update

```bash
# Update TLSA Record, DANE-EE (3 1 1)  with rolling update
echo "TOKEN='Cloudflare API TOKEN' gotlsaflare update --url example.com --subdomain email --tcp25 --dane-ta --cert path/to/fullchain.pem --rollover" >> /etc/letsencrypt/renewal-hooks/post/update-tlsa.sh

# Restart Postfix service
echo 'systemctl restart postfix.service' >> /etc/letsencrypt/renewal-hooks/post/update-tlsa.sh

# Make script executable
chmod +x /etc/letsencrypt/renewal-hooks/post/update-tlsa.sh

# Restart Certbot service
systemctl restart certbot.service
```

## Random Notes

### Generate DANE-EE Publickey SHA256 (3 1 1) TLSA Record

```bash
openssl x509 -noout -pubkey -in fullchain.pem | openssl rsa -pubin -outform DER 2>/dev/null | sha256sum
```

### Generate DANE-EE Publickey SHA512 (3 1 2) TLSA Record

```bash
openssl x509 -noout -pubkey -in fullchain.pem | openssl rsa -pubin -outform DER 2>/dev/null | sha512sum
```

### POST TLSA UPDATE

`https://api.cloudflare.com/client/v4/zones/:identifier/dns_records`

```json
{
    "type":"TLSA",
    "name":"_25._tcp.test",
    "data":
        {
        "usage":3,
        "selector":1,
        "matching_type":1,
        "certificate":"SHA256SUM"
        },
    "ttl":3600,
    "priority":10,
    "proxied":false,
    "comment":"This is a comment"
}
```

Example with SHA2-512:

```json
{
    "type":"TLSA",
    "name":"_25._tcp.test",
    "data":
        {
        "usage":3,
        "selector":1,
        "matching_type":2,
        "certificate":"SHA512SUM"
        },
    "ttl":3600,
    "priority":10,
    "proxied":false,
    "comment":"This is a comment"
}
```

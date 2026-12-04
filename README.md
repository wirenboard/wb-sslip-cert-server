# wb-sslip-cert-server

This services handles certificate generation and renewal through an ACME CA
(ZeroSSL and/or Let's Encrypt).

* It takes requests from PLCs (signed with the PLC hardware crypto module)
* Then it generates a certificate request to the CA
* It passes DNS challenge text to the sslip's wildcard-dns-http-server service
* After DNS challenge is complete, it obtains the signed certificate from the CA and returns it to the PLC

It's deployed as a Docker container, see **infra** repository for details.

## Configuration

Everything is configured through environment variables; a `.env` file next to
`main.py` is read as well.

| Variable | Default | Meaning |
| --- | --- | --- |
| `EMAIL` | — | **Required.** ACME account e-mail, shared by all CAs |
| `DOMAIN_SUFFIX` | — | **Required.** Zone the PLC domains live under, e.g. `example.com`. A PLC with serial `ABC` gets `abc.<suffix>` and `*.abc.<suffix>` |
| `CA_ORDER` | `zerossl,letsencrypt` | Ordered list of CAs to try, see below |
| `ZEROSSL_ACME_URL` | `https://acme.zerossl.com/v2/DV90` | ZeroSSL ACME directory |
| `ZEROSSL_EAB_KID` / `ZEROSSL_EAB_HMAC_KEY` | unset | **Required** when `zerossl` is in `CA_ORDER`, which it is by default |
| `LETSENCRYPT_ACME_URL` | `https://acme-v02.api.letsencrypt.org/directory` | Let's Encrypt ACME directory; point at `https://acme-staging-v02.api.letsencrypt.org/directory` for testing |
| `LETSENCRYPT_EAB_KID` / `LETSENCRYPT_EAB_HMAC_KEY` | unset | Optional; Let's Encrypt does not need EAB |
| `DNS_AUTH_URL` | `http://localhost:8080/update` | Where to publish the DNS-01 TXT record |
| `DNS_AUTH_PROPAGATION_DELAY` | `5` | Seconds to wait after publishing the record before telling the CA to check it |
| `ISSUING_TIMEOUT` | `120` | Deadline **per CA attempt**, in seconds |
| `DB_FILE_NAME` | `database.db` | SQLite file holding the cached ACME accounts and the issued certificates. Relative paths resolve against `/app` in the container |
| `CERT_REUSE_ENABLED` | `true` | Answer a repeat request with the certificate already issued for it, see below |
| `CERT_REUSE_MIN_REMAINING_FRACTION` | `0.5` | Hand a stored certificate out again only while more than this fraction of its lifetime is left |
| `LOG_LEVEL` | `DEBUG` | Root logger level |

`ACME_URL`, `EAB_KID` and `EAB_HMAC_KEY` are the older names of the three
`LETSENCRYPT_*` variables and still work.

`ISSUING_TIMEOUT` is per attempt, so one issuance takes at most
`ISSUING_TIMEOUT × len(CA_ORDER)`. A request may wait longer than that: a
request for a serial whose issuance is already running with a different key
first waits for that issuance to end (see below). Keep the PLC-side HTTP timeout
above `ISSUING_TIMEOUT × len(CA_ORDER)`; a PLC that gives up earlier and retries
with the same key is answered from the running issuance or the stored
certificate, one that retries with a new key starts an issuance of its own.

### Repeat requests

At most one issuance per PLC serial runs at a time. Two issuances for one name
side by side would publish different TXT values for the same `_acme-challenge`
name, and the CA may hand both the same order, so they would break each other.

* A request with the same key and names as the running issuance joins it and
  gets its result, a failure included. A PLC that retries during a CA outage
  therefore doesn't start one CA attempt per retry.
* A request with a different key waits until the running issuance has ended,
  then starts its own.
* The issuance is not tied to the request that started it: it finishes, and its
  certificate is stored, even if the PLC has disconnected.

This bookkeeping lives in the process. **Run the service as a single worker in a
single container**; with several, each keeps its own and overlapping issuances
come back.

Every issued certificate is stored with a fingerprint of the CSR's public key
and names. A request with the same fingerprint gets the stored certificate back,
without contacting a CA, while more than `CERT_REUSE_MIN_REMAINING_FRACTION` of
its lifetime is left (by default: during the first half). A PLC that retries
after a timeout, or re-requests on a timer, then costs no CA quota (Let's
Encrypt allows 5 identical certificates per week). A request with a new key
always gets a new certificate.

To make PLCs get fresh certificates — after a CA revoked certificates, or after
`CA_ORDER` was changed away from a CA — delete the stored ones from the database
file `DB_FILE_NAME` points at, all of them or by CA. The image has no `sqlite3`,
so run it on the host against the file on the volume; the service may keep
running. With the compose example below that is the `cert-server-db` volume's
`database.db`; in the infra deployment it is `acme/db/database.db` next to the
compose file:

```
sqlite3 acme/db/database.db "DELETE FROM issuedcertificate WHERE ca_name = 'zerossl';"
```

`CERT_REUSE_ENABLED=false` is no substitute: it invalidates nothing. It only
makes requests that arrive while it is set get a new certificate — PLCs that
don't ask in that window get the stored one again once reuse is back on — and
meanwhile every repeat request costs CA quota again.

### The DNS-01 side

For every challenge the service sends this to `DNS_AUTH_URL` and expects `200`:

```json
{"domain": "_acme-challenge.abc.example.com.", "txt": "<validation value>"}
```

Anything else — a non-200, or an unreachable host — answers the PLC with `503`
and does **not** try the next CA, since the next CA would need the same record.

## Certificate authorities

`CA_ORDER` is a comma-separated, ordered list of CAs. The first one is the
primary; the rest are fallbacks, tried only when the preceding CA fails to
issue. Falling back covers a CA-side problem — an outage, a rate limit, a
rejected order — so that one CA having a bad day doesn't stop issuance.

The default is ZeroSSL first, Let's Encrypt as the fallback:

```
CA_ORDER=zerossl,letsencrypt
```

**ZeroSSL requires EAB credentials, so `ZEROSSL_EAB_KID` and
`ZEROSSL_EAB_HMAC_KEY` are mandatory under the default `CA_ORDER`** — the
service refuses to start without them. A deployment that wants Let's Encrypt
only must say so explicitly:

```
CA_ORDER=letsencrypt
```

Failures that are *not* the CA's fault do not trigger a fallback:

* an invalid or out-of-scope CSR is rejected once, up front, with `422`
* a failure to publish the DNS-01 record is our own DNS side, so it returns
  `503` immediately — another CA would hit the same wall

When every configured CA fails, the response is `502` with the last CA's error.

Unknown CA names, duplicates, and a ZeroSSL entry without EAB credentials are
rejected at startup, not on the first request.

ZeroSSL's EAB KID and HMAC key come from the "Developer" section of the ZeroSSL
dashboard. An ACME account is registered separately per CA and cached in the
database, keyed by directory URL, e-mail and EAB credentials.

## Deployment

The **infra** repository is the source of truth for the real deployment. The
compose file below is a self-contained illustration of how the pieces fit
together and spells out every environment variable the service reads.

```yaml
services:
  cert-server:
    image: ghcr.io/wirenboard/wb-sslip-cert-server:main
    restart: unless-stopped
    depends_on:
      - wildcard-dns
    volumes:
      # ACME accounts and issued certificates live here — see "Persist the database" below
      - cert-server-db:/app/data
    environment:
      # --- required ---
      EMAIL: acme@example.com
      DOMAIN_SUFFIX: example.com

      # --- certificate authorities ---
      CA_ORDER: zerossl,letsencrypt
      ZEROSSL_ACME_URL: https://acme.zerossl.com/v2/DV90
      ZEROSSL_EAB_KID: ${ZEROSSL_EAB_KID:?set it in .env}
      ZEROSSL_EAB_HMAC_KEY: ${ZEROSSL_EAB_HMAC_KEY:?set it in .env}
      LETSENCRYPT_ACME_URL: https://acme-v02.api.letsencrypt.org/directory
      # Let's Encrypt needs no EAB, so these stay unset:
      # LETSENCRYPT_EAB_KID: ""
      # LETSENCRYPT_EAB_HMAC_KEY: ""

      # --- DNS-01 challenge ---
      DNS_AUTH_URL: http://wildcard-dns:8080/update
      DNS_AUTH_PROPAGATION_DELAY: "5"

      # --- misc ---
      DB_FILE_NAME: /app/data/database.db
      ISSUING_TIMEOUT: "120"
      CERT_REUSE_ENABLED: "true"
      CERT_REUSE_MIN_REMAINING_FRACTION: "0.5"
      LOG_LEVEL: INFO
    labels:
      traefik.enable: "true"
      traefik.http.routers.cert-server.rule: Host(`cert.example.com`)
      traefik.http.routers.cert-server.entrypoints: websecure
      traefik.http.routers.cert-server.tls: "true"
      # TLSOption with clientAuth: requireAndVerifyClientCert + the WB CA,
      # defined in Traefik's dynamic configuration
      traefik.http.routers.cert-server.tls.options: wb-mtls@file
      traefik.http.routers.cert-server.middlewares: pass-client-cert
      traefik.http.middlewares.pass-client-cert.passtlsclientcert.info.subject.commonname: "true"
      traefik.http.services.cert-server.loadbalancer.server.port: "8000"

  wildcard-dns:
    # Whatever image the infra repo uses for sslip's wildcard-dns-http-server;
    # it has to answer POST /update as described in "The DNS-01 side" above
    image: wildcard-dns-http-server:latest
    restart: unless-stopped
    ports:
      - "53:53/udp"

  traefik:
    image: traefik:v3
    restart: unless-stopped
    ports:
      - "443:443"
    volumes:
      - /var/run/docker.sock:/var/run/docker.sock:ro
      - ./traefik:/etc/traefik:ro

volumes:
  cert-server-db:
```

Secrets go in a `.env` file next to the compose file rather than into the
compose file itself:

```
ZEROSSL_EAB_KID=...
ZEROSSL_EAB_HMAC_KEY=...
```

### Never expose the service directly

Authorisation is entirely based on the `X-Forwarded-Tls-Client-Cert-Info`
header: the PLC serial is parsed out of the client certificate's CN, and that
serial decides which domains the CSR may cover. The service trusts the header
as it arrives, so whoever can reach it directly can forge the header and get a
certificate for **any** PLC serial in the zone.

Only the reverse proxy that actually verified the client certificate may reach
port 8000. Do not publish it with `ports:`.

### Persist the database

`DB_FILE_NAME` points at the SQLite file caching the registered ACME accounts
and the issued certificates.
Left on the container filesystem it is lost whenever the container is recreated,
and the service then registers a brand-new ACME account on the next request —
which walks straight into the CA's new-account rate limits after a few deploys.
It also forgets the issued certificates, so every PLC's next repeat request is
issued anew and costs CA quota. Keep it on a volume, as above.

## Tests

```
pip install -r requirements.txt -r requirements-dev.txt
pytest
```

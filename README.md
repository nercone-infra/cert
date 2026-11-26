# Cert

The certificate authority of Conet, in two Docker images.

| Image | Stage | Runs |
|---|---|---|
| `ghcr.io/nercone-infra/cert` | `cert` | `conet_cert.server`: the Conet CA (EC P-384, SHA-384), which also serves the Let's Encrypt certificate to the members allowed to have it |
| `ghcr.io/nercone-infra/cert-agent` | `agent` | `conet_cert.agent`: obtains a host's certificates from the CA |

`docker-compose.yml` runs the CA behind a Conet agent, with certbot renewing the Let's
Encrypt certificate (`letsencrypt/`).

## Running

```bash
cp .env.example .env
docker compose up -d
```

`.env.example` describes every variable.

## Developing

The Python package is `src/conet_cert`; it needs only the standard library and the
`openssl` command. The tests need pytest and cryptography:

```bash
uv run pytest
```

They run against OpenSSL 3.5, the version of the images (Debian trixie).

## Building

The images are built for linux/amd64 and linux/arm64 on every push to `main` and every
day, and published as `latest` and `sha-COMMIT`. The workflows in `.github/workflows/`
call the shared workflows of [nercone-dev/workflows](https://github.com/nercone-dev/workflows).

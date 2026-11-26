# syntax=docker/dockerfile:1

# Debian trixie: Python 3.13 and OpenSSL 3.5 (ML-KEM key exchange groups).
FROM debian:trixie-slim AS base

# Changes when the Debian archive changes, so a rebuild picks up updates.
ARG TRIXIE_PACKAGES_VERSION

RUN apt-get update && apt-get install -y --no-install-recommends python3 openssl \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd -r -g 999 cert && useradd -r -u 999 -g cert -s /usr/sbin/nologin -d /nonexistent cert

COPY share/openssl.cnf /etc/conet-cert/openssl.cnf
COPY src/conet_cert /usr/local/lib/conet-cert/conet_cert
COPY bin/entrypoint /usr/local/bin/entrypoint

ENV OPENSSL_CONF=/etc/conet-cert/openssl.cnf \
    PYTHONPATH=/usr/local/lib/conet-cert \
    PYTHONDONTWRITEBYTECODE=1

STOPSIGNAL SIGTERM

ENTRYPOINT ["/usr/local/bin/entrypoint"]

FROM base AS cert

ENV CERT_COMMAND=conet_cert.server \
    CERT_WRITABLE="/var/lib/ca /etc/certs"

CMD ["main"]

FROM base AS agent

ENV CERT_COMMAND=conet_cert.agent \
    CERT_WRITABLE="/etc/certs"

CMD ["main"]

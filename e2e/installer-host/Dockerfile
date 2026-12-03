# A plain Linux host for the thin-installer e2e (e2e/installer.py): Debian with curl, GNU wget and
# OpenSSL, NO systemd, run without --privileged. The install script runs here with --root/--dry-run.
#
#   docker build -t openedr/installer-host:<tag> e2e/installer-host
FROM debian:bookworm-slim@sha256:7ff6ba31527b9e336162fa061746c366c4b2032f4d2cff2078bea43f78efe3f8
RUN apt-get update \
 && apt-get install -y --no-install-recommends curl wget openssl ca-certificates \
 && rm -rf /var/lib/apt/lists/*
CMD ["sleep", "infinity"]

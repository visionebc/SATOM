# SATOM — container image (development and production).
#
# The image carries the APPLICATION ONLY. Everything SATOM normally installs on
# its host -- PostgreSQL, Redis, VictoriaMetrics, nginx, the systemd units --
# lives in sibling containers or in front of the stack. See deploy/docker/.
#
# Two stages so the runtime layer never carries a compiler. Most of the pinned
# set (cryptography, psycopg[binary], Pillow via pdfplumber) ships manylinux
# wheels, but pyrad/ldap3/reportlab have historically fallen back to a source
# build on a slim base, and a missing gcc there fails the build at minute six
# instead of minute zero.
#
# Python 3.11 on purpose: it is what the HA nodes run (verified 3.11.2 on
# satom-node-1), so the container and the host installs execute the same
# interpreter minor. A container that passes tests on 3.13 tells you nothing
# about the appliance.

# ---------------------------------------------------------------------------
# Stage 1 — build the virtualenv
# ---------------------------------------------------------------------------
FROM python:3.11-slim-bookworm AS builder

ENV PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

RUN apt-get update && apt-get install -y --no-install-recommends \
        build-essential \
        libpq-dev \
        libffi-dev \
        libssl-dev \
        libldap2-dev \
        libsasl2-dev \
    && rm -rf /var/lib/apt/lists/*

RUN python -m venv /opt/venv
ENV PATH="/opt/venv/bin:$PATH"

COPY requirements.txt /tmp/requirements.txt
RUN pip install --upgrade pip setuptools wheel \
    && pip install -r /tmp/requirements.txt

# ---------------------------------------------------------------------------
# Stage 2 — runtime
# ---------------------------------------------------------------------------
FROM python:3.11-slim-bookworm AS runtime

# libpq5      psycopg runtime
# curl        HEALTHCHECK below and the entrypoint's readiness probes
# postgresql-client  entrypoint waits on pg_isready; bundle restore uses pg_restore
# git         the app shells out to git for the revision banner; the *updater*
#             is disabled here (app/runtime.py) but reading a SHA is not
# ca-certificates / tzdata  outbound TLS to appliances, and local timestamps
# lua5.4      luac5.4: the syntax check of Lua Studio (Lint & analyse)
# bubblewrap  the only place uploaded diagrams and operator Python run. The
#             engine must also allow it: docs/docker-compose.md §6.2
# bind9-dnsutils  dig, for DNS & LB Lookup (without it every answer is "timeout")
# iputils-ping / traceroute  Test Connection on an appliance
# tshark      reads captures: Packet capture and Response times
RUN apt-get update && apt-get install -y --no-install-recommends \
        libpq5 \
        curl \
        postgresql-client \
        git \
        ca-certificates \
        tzdata \
        lua5.4 \
        bubblewrap \
        bind9-dnsutils \
        iputils-ping \
        traceroute \
        tshark \
    && rm -rf /var/lib/apt/lists/*

# uid/gid 999 matches the `satom` service account on the host installs, so a
# data/ directory rsynced from a node keeps its ownership instead of arriving
# as a pile of files the app cannot write.
#
# WITH a home directory that exists and the account owns. It used to be
# created with -M, so $HOME was /home/satom and did not exist: gunicorn (>= 25)
# puts its control socket under $HOME/.gunicorn/ and logged "Failed to start
# control socket: Permission denied: '/home/satom'" on every boot, and anything
# else that keeps per-user state under ~ (the operator CLI's history in
# `docker compose exec web satom`) failed the same way. On a host install the
# account's home is the app directory, which it owns.
RUN groupadd -g 999 satom \
    && useradd -u 999 -g 999 -m -d /home/satom -s /usr/sbin/nologin satom

COPY --from=builder /opt/venv /opt/venv
ENV PATH="/opt/venv/bin:$PATH" \
    PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1

WORKDIR /opt/satom

# Explicit COPY list, never `COPY . .`: the build context is a live appliance
# checkout that contains venv/, .git/ and ~1.4 GB of data/ (firmware images,
# system backups, SoT blobs). .dockerignore covers it, but an allowlist here
# means a new top-level directory does not silently enter the image.
COPY app/            ./app/
COPY migrations/     ./migrations/
# The WHOLE deploy/ tree, not just deploy/docker/.
# app/services/update_package_service.py loads deploy/update_package.py BY PATH
# at import time, and app/views/self_update.py imports it -- so without this the
# application does not start at all: gunicorn boot-loops on FileNotFoundError.
# deploy/ is ~1.3 MB of text (unit templates, generators, the CLI); the point of
# the allowlist is keeping data/ and venv/ out, not shaving kilobytes.
COPY deploy/         ./deploy/
COPY scripts/        ./scripts/
# pytest.ini and tests/ are internal (2026-10-08): the release payload drops
# them (export-ignore), so the image never COPYs them.
COPY wsgi.py VERSION requirements.txt babel.cfg ./
COPY acme_providers.yaml ./
COPY LICENSE NOTICE README.md CHANGELOG.md ./
# The helpers SATOM sends to a Linux server over SSH (services/wsm_transport.py)
COPY hostctl/        ./hostctl/
# The manual every node serves at /manual/ (app/views/manual.py): generated
# pages and the Documentation Center's public build. Without them the links
# fall back to the public site, which an isolated container cannot reach.
COPY site/           ./site/
COPY docs-center/    ./docs-center/

# Runtime state lives on volumes. Created here so the container starts writable
# even when an operator forgets a mount (dev), instead of failing at first use.
RUN mkdir -p /opt/satom/data /opt/satom/instance /opt/satom/state \
             /opt/satom/reports /var/log/satom \
    && chown -R satom:satom /opt/satom/data /opt/satom/instance \
             /opt/satom/state /opt/satom/reports /var/log/satom

# THE declaration that subtracts the host-only capabilities. app/runtime.py
# explains why this is an env var and not autodetection: the HA nodes are LXC
# containers, so any /proc-based probe answers True there too and would disable
# self-update on production.
#
# SATOM_ADMIN_PASSWORD_FILE: with no $SATOM_ADMIN_PASSWORD the first start
# generates the admin password and writes it ONLY to this file (0600). The
# default is the app root, which in the image is root-owned and not writable
# by uid 999 -- so the write failed, no admin was created, and every restart
# retried and failed again: a stack with no way in. The instance volume is the
# account's own and survives image replacement. Read it with
#   docker compose exec web cat /opt/satom/instance/initial-admin-password
ENV SATOM_RUNTIME=container \
    FLASK_APP=wsgi.py \
    FLASK_ENV=production \
    SATOM_ROLE=web \
    SATOM_ADMIN_PASSWORD_FILE=/opt/satom/instance/initial-admin-password

ENTRYPOINT ["/opt/satom/deploy/docker/entrypoint.sh"]

EXPOSE 8000

# start-period is generous because the app factory runs db.create_all() on
# first boot against an empty database; on a cold volume that is not instant.
HEALTHCHECK --interval=30s --timeout=5s --start-period=90s --retries=3 \
    CMD curl -fsS http://127.0.0.1:8000/healthz || exit 1

USER satom

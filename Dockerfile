# SPDX-License-Identifier: Apache-2.0
# Copyright 2022-2026 Kaan Gültekin
# Repeatable build policy (see docs/BUILDING.md):
#  * The base image is pinned by tag AND multi-arch index digest, and every
#    Alpine package in the image by exact version. Refresh them together with:
#    python scripts/update_base_image.py
#  * Python dependencies are installed from requirements-locked.txt, which is
#    generated from poetry.lock and carries artifact hashes (--require-hashes).
#  * Pass --build-arg SOURCE_DATE_EPOCH=<unix time> together with BuildKit's
#    rewrite-timestamp output option to make layer timestamps deterministic.
# Pins updated: 2026-12-27
ARG BASE_IMAGE=python:3.13-alpine3.25@sha256:2dafa4c95926379dcc636436837cce19e084c7c42cf65f141e011529febca06e
FROM ${BASE_IMAGE}

# Every package of the image: the base image's own ones, which it can have in older versions with known vulnerabilities,
# Nmap and what Nmap needs. Alpine keeps only the newest version, so the build fails once one is replaced, until a refresh.
ARG ALPINE_PACKAGES="alpine-baselayout=3.8.0-r0 alpine-baselayout-data=3.8.0-r0 alpine-keys=2.6-r0 alpine-release=3.25.1-r0 apk-tools=3.0.15-r0 busybox=1.38.0-r13 busybox-binsh=1.38.0-r13 ca-certificates=20261020-r0 ca-certificates-bundle=20261020-r0 gdbm=1.26-r0 libapk=3.0.15-r0 libbz2=1.0.8-r6 libcrypto3=3.5.10-r0 libffi=3.8.3-r0 libgcc=15.2.0-r9 libncursesw=6.6_p20261114-r0 libpanelw=6.6_p20261114-r0 libpcap=1.11.1-r0 libssh2=1.11.1-r4 libssl3=3.5.10-r0 libstdc++=15.2.0-r9 libuuid=2.42.4-r3 lua5.4-libs=5.4.9-r0 musl=1.2.6-r7 musl-utils=1.2.6-r7 ncurses-terminfo-base=6.6_p20261114-r0 nmap=7.992-r0 nmap-nselibs=7.992-r0 nmap-scripts=7.992-r0 readline=8.3.3-r1 scanelf=1.3.11-r0 sqlite-libs=3.54.1-r1 ssl_client=1.38.0-r13 tzdata=2026f-r0 xz-libs=5.8.5-r0 zlib=1.4-r0"
# Intentionally has no default: BuildKit uses it for rewrite-timestamp, and an
# unset value is simply absent from the build environment.
ARG SOURCE_DATE_EPOCH

ENV PYTHONDONTWRITEBYTECODE=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /app

RUN set -eux; \
    apk add --no-cache ${ALPINE_PACKAGES}; \
    rm -f /var/log/apk.log; \
    echo "${ALPINE_PACKAGES}" | tr ' =' '\n-' | sort > /tmp/pinned; \
    apk info -v | grep -v '^\.python-rundeps' | sort | diff /tmp/pinned -; \
    rm /tmp/pinned

# Nmap 7.992 fails to run most scripts of its version detection (https://github.com/nmap/nmap/issues/3557, fixed in
# 7.993), because they look for a global that it no longer sets. This sets it; other versions are left alone. The
# comment it writes is the notice of the change that Nmap's license asks for.
RUN set -eux; \
    if apk info -v | grep -q '^nmap-7\.992-'; then \
      sed -i 's/^local nmap = require "nmap";$/&\n-- Changed on 2026-12-27 for the AutoPWN Suite image: the next line works around nmap issue 3557.\n_G.nmap = nmap;/' /usr/share/nmap/nse_main.lua; \
      grep -q '^_G\.nmap = nmap;$' /usr/share/nmap/nse_main.lua; \
    fi

# Hash-checked, wheel-only, no bytecode compilation (pyc files embed install
# time and would make the layer differ between builds). Nothing in the image needs
# pip afterwards, and scanners report the packages it bundles.
COPY requirements-locked.txt .
RUN pip install --no-compile --require-hashes --only-binary=:all: -r requirements-locked.txt \
    && pip uninstall --yes pip

COPY . .

# Inside a container the dashboard must listen on the container interface so that
# a published port can reach it. -p 127.0.0.1:8080:8080 keeps that port off the network,
# but a bridge-published port reaches the dashboard from the bridge gateway, which is not
# loopback, so sign-in over plain HTTP is refused. For plain-HTTP sign-in use host networking
# and override this with AUTOPWN_WEB_HOST=127.0.0.1 (as docker-compose.yml does), or put a
# TLS reverse proxy that keeps the Host header in front and set AUTOPWN_WEB_SECURE_COOKIE=1.
ENV AUTOPWN_WEB_HOST=0.0.0.0
ENV AUTOPWN_WEB_PORT=8080

EXPOSE ${AUTOPWN_WEB_PORT}

ENTRYPOINT ["python", "autopwn.py"]
CMD ["--web"]

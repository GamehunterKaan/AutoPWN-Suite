# SPDX-License-Identifier: Apache-2.0
# Copyright 2022-2026 Kaan Gültekin
# Pinned by digest; Dependabot proposes the newer digests of the v1 tag.
FROM gcr.io/oss-fuzz-base/base-builder-python:v1@sha256:1acf413501a9ade1fcce38e141845912d816a63c5397a2fa50b279c211ef5151
COPY . $SRC/autopwn-suite
WORKDIR $SRC/autopwn-suite
COPY .clusterfuzzlite/build.sh $SRC/

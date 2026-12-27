# SPDX-License-Identifier: Apache-2.0
# Copyright 2022-2026 Kaan Gültekin
# Pinned by digest; Dependabot proposes the newer digests of the v1 tag.
FROM gcr.io/oss-fuzz-base/base-builder-python:v1@sha256:21f6fab17ace4dc76e1c56de91ee95d3d03da021df94b41056ba036f6c6f55e9
COPY . $SRC/autopwn-suite
WORKDIR $SRC/autopwn-suite
COPY .clusterfuzzlite/build.sh $SRC/

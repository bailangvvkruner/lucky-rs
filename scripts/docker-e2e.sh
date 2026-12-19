#!/bin/bash
# Build the e2e image and run both suites inside Docker (core: 248 without a Docker socket, 255 with one; HTTP/3: 30).
set -euo pipefail
cd "$(dirname "$0")/.."
export DOCKER_HOST="${DOCKER_HOST:-unix:///var/run/docker.sock}"
TAG="${LUCKY_E2E_IMAGE:-lucky-rs-e2e:local}"
docker build --target e2e -t "$TAG" .
docker run --rm "$TAG"

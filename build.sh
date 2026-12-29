#!/usr/bin/env bash
# Builds the program for every system into out/. The names follow uname.
set -euo pipefail
cd "$(dirname "$0")"
v=${1:?usage: build.sh VERSION}
mkdir -p out
one() { CGO_ENABLED=0 GOOS=$1 GOARCH=$2 go build -trimpath -ldflags "-s -w -X main.version=$v" -o "out/kallembi-scan-$3" .; echo "$3"; }
one linux amd64 Linux-x86_64
one linux arm64 Linux-aarch64
one darwin arm64 Darwin-arm64
one darwin amd64 Darwin-x86_64
one windows amd64 Windows-x86_64.exe
cd out && sha256sum kallembi-scan-* > SHA256SUMS

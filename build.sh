#!/usr/bin/env sh
set -eu

cd "$(dirname "$0")"

if ! command -v go >/dev/null 2>&1; then
  echo "go toolchain not found in PATH" >&2
  exit 1
fi

CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o ddos .
echo "built ./ddos"
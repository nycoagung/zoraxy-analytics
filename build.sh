#!/bin/sh
# Builds the plugin for the Zoraxy host. Needs Docker (Go itself is not required).
#   ./build.sh            linux/amd64 and linux/arm64 into dist/
#   ./build.sh test       run the unit tests
set -eu
cd "$(dirname "$0")"
IMAGE=golang:1.23-alpine
run() { docker run --rm -v "$PWD":/src -w /src -e CGO_ENABLED=0 -e GOFLAGS=-buildvcs=false "$@"; }
if [ "${1:-}" = "test" ]; then
  run "$IMAGE" sh -c 'go vet ./... && go test ./...'
  exit 0
fi
mkdir -p dist
for target in ${TARGETS:-linux/amd64 linux/arm64}; do
  os=${target%/*}; arch=${target#*/}
  out="dist/trafficanalytics_${os}_${arch}"
  run -e GOOS="$os" -e GOARCH="$arch" "$IMAGE" go build -trimpath -ldflags "-s -w" -o "$out" .
  echo "built $out"
done
( cd dist && shasum -a 256 trafficanalytics_* > SHA256SUMS && cat SHA256SUMS )

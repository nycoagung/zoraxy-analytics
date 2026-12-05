#!/bin/sh
# Builds the plugin for the Zoraxy host. Needs Docker (Go itself is not required).
#   ./build.sh            linux/amd64 and linux/arm64 into dist/
#   ./build.sh test       run go vet and the unit tests
# A release build runs the tests first. IMAGE is a fixed Go release so that two
# builds of the same commit give the same files; override it to try another.
set -eu
cd "$(dirname "$0")"
IMAGE=${IMAGE:-golang:1.23.12-alpine3.22}
run() { docker run --rm -v "$PWD":/src -w /src -e CGO_ENABLED=0 -e GOFLAGS=-buildvcs=false "$@"; }
run "$IMAGE" sh -c 'test -z "$(gofmt -l .)" || { echo "gofmt needed:"; gofmt -l .; exit 1; }; go vet ./... && go test ./...'
if [ "${1:-}" = "test" ]; then
  exit 0
fi
mkdir -p dist
for target in ${TARGETS:-linux/amd64 linux/arm64}; do
  os=${target%/*}; arch=${target#*/}
  out="dist/trafficanalytics_${os}_${arch}"
  run -e GOOS="$os" -e GOARCH="$arch" "$IMAGE" go build -trimpath -ldflags "-s -w" -o "$out" .
  echo "built $out"
done
sum() { if command -v sha256sum >/dev/null 2>&1; then sha256sum "$@"; else shasum -a 256 "$@"; fi; }
( cd dist && sum trafficanalytics_* > SHA256SUMS && cat SHA256SUMS )

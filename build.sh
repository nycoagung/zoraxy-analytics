#!/bin/sh
# Builds the plugin for the Zoraxy host. Needs Docker (Go itself is not required).
#   ./build.sh            linux/amd64 and linux/arm64 into dist/
#   ./build.sh test       run gofmt, go vet and the unit tests
#   ./build.sh fuzz       let the fuzzer try each reader of outside input
#                         (FUZZTIME for each, default 30s)
# A release build runs the tests first. IMAGE is one fixed Go image, named by
# its digest, so that two builds of the same commit give the same files and a
# tag that is moved later cannot change what is built; override it to try
# another.
set -eu
cd "$(dirname "$0")"
IMAGE=${IMAGE:-golang:1.27.4-alpine3.24@sha256:70bd7ddea8b6cbe5d6943cde279d6b67feb10cc924fb9100d1d8757c1575b280}
run() { docker run --rm -v "$PWD":/src -w /src -e CGO_ENABLED=0 -e GOFLAGS=-buildvcs=false "$@"; }
if [ "${1:-}" = "fuzz" ]; then
  # A failing input is written to testdata/fuzz/, where `go test` then repeats it.
  # Making inputs smaller is kept short: by default it may take a minute each, and nothing new is tried meanwhile.
  # One container for all of them, so the tests are compiled once.
  targets=$(grep -ho '^func Fuzz[A-Za-z0-9_]*' ./*_test.go | cut -c6- | tr '\n' ' ')
  run -e FUZZ_TARGETS="$targets" -e FUZZTIME="${FUZZTIME:-30s}" "$IMAGE" sh -c \
    'for t in $FUZZ_TARGETS; do go test -run "^\$" -fuzz "^$t\$" -fuzztime "$FUZZTIME" -fuzzminimizetime 10x . || exit 1; done'
  exit 0
fi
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

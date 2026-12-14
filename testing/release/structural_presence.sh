#!/usr/bin/env bash
set -euo pipefail

mode="${1:-standard}"
case "$mode" in
standard | linux) ;;
*)
	echo "usage: $0 [standard|linux]" >&2
	exit 2
	;;
esac

# Every build and test below matches the release: http2legacy keeps x/net's
# HTTP/2 connection pool (XTLS/Xray-core#6797).
export GOFLAGS="${GOFLAGS:+${GOFLAGS} }-tags=http2legacy"

GOFUMPT_VERSION=v0.11.0
if ! command -v gofumpt >/dev/null 2>&1 || [[ "$(gofumpt -version 2>/dev/null)" != "${GOFUMPT_VERSION} "* ]]; then
	go install "mvdan.cc/gofumpt@${GOFUMPT_VERSION}"
fi
go run ./infra/vformat/main.go -mode check -pwd ./
go vet ./...
go test -timeout 2h ./...
go test -timeout 2h -race ./...
go test -timeout 2h -gcflags=all=-d=checkptr=2 ./...
go test -timeout 10m -tags 'integration http2legacy' ./common/singmux -run '^TestFreeTCPUDPPort' -count=1
go test -timeout 10m -tags 'integration http2legacy' ./common/singmux \
	-run '^(TestSMUXProcessInteropMatrix|TestH2MUXProcessInteropMatrix|TestVLESSTCPProcessMatrix|TestVLESSTCPHeaderSharesTLSRecordWithFirstPayload)$' -count=3 -v
go test -timeout 10m -tags 'integration http2legacy' ./testing/scenarios \
	-run '^(TestDirectVersionSkew|TestLegacyMuxVersionSkew|TestXUDPVersionSkew|TestReverseVersionSkew|TestWireGuardVersionSkew)$' -count=1 -v
go test -timeout 10m -race ./testing/presence -run '^(TestSevenThousandExactOwnersEndAtZero|TestProductionPresenceOwnershipSourceAudit)$' -count=3
go test -timeout 10m -race ./proxy/vless/multiplex -run '^TestXUDPThousandRebindsEndAtZero$' -count=3
go test -timeout 10m -race ./proxy/vless/reverse -run '^TestRVSThousandSlotsEndAtZero$' -count=3
go test -timeout 10m -race ./proxy/wireguard -run '^TestWireGuardPresenceThousandHandoffsEndAtZero$' -count=3

if [[ "$mode" != linux ]]; then
	exit 0
fi
if [[ "$(go env GOOS)/$(go env GOARCH)" != "linux/amd64" ]]; then
	echo "linux release gate requires linux/amd64" >&2
	exit 1
fi
: "${XRAY_E2E_YT_INTERFACE:?XRAY_E2E_YT_INTERFACE is required}"
: "${XRAY_E2E_YT_IPV6:?XRAY_E2E_YT_IPV6 is required}"
: "${XRAY_STRUCTURAL_SOAK_SECONDS:?XRAY_STRUCTURAL_SOAK_SECONDS is required}"
: "${XRAY_NATIVE_LINUX_RELEASE:?XRAY_NATIVE_LINUX_RELEASE is required}"
if [[ "$XRAY_NATIVE_LINUX_RELEASE" != 1 ]]; then
	echo "XRAY_NATIVE_LINUX_RELEASE must be 1" >&2
	exit 1
fi
if [[ "$XRAY_E2E_YT_INTERFACE" != yt ]]; then
	echo "XRAY_E2E_YT_INTERFACE must be yt" >&2
	exit 1
fi
if ((XRAY_STRUCTURAL_SOAK_SECONDS < 1800)); then
	echo "XRAY_STRUCTURAL_SOAK_SECONDS must be at least 1800" >&2
	exit 1
fi

XRAY_SMUX_STRESS_CYCLES= XRAY_SMUX_STRESS_TCP_STREAMS= go test -timeout=45m -tags 'integration stress http2legacy' ./common/singmux \
	-run '^TestSMUXProcessStressAndReconnect$' -count=1 -v
XRAY_SMUX_STRESS_CYCLES=50 XRAY_SMUX_STRESS_TCP_STREAMS=16 go test -timeout=45m -tags 'integration stress http2legacy' ./common/singmux \
	-run '^TestSMUXProcessStressAndReconnect$' -count=1 -v
go test -timeout=45m -tags 'integration stress performance http2legacy' ./common/singmux \
	-run '^TestCandidatePerformanceAgainstPreviousRelease$' -count=3 -v
go test -timeout 10m -tags 'integration remnanode_release http2legacy' ./common/singmux \
	-run '^(TestRemnaNodeLinuxReleaseEnvironment|TestRemnaNodeProductionConfigContract|TestRemnaNodeConfigRejectsLiteralNoneFlow|TestRemnaNodeConfigProcessE2E)$' -count=1 -v

deadline=$((SECONDS + XRAY_STRUCTURAL_SOAK_SECONDS))
cycles=0
while ((SECONDS < deadline)); do
	echo "mixed-path soak cycle $((cycles + 1))"
	go test -timeout 10m -tags 'integration http2legacy' ./common/singmux \
		-run '^(TestSMUXProcessInteropMatrix|TestH2MUXProcessInteropMatrix)$' -count=1
	go test -timeout 10m -tags 'integration http2legacy' ./testing/scenarios \
		-run '^(TestDirectVersionSkew|TestLegacyMuxVersionSkew|TestXUDPVersionSkew|TestReverseVersionSkew|TestWireGuardVersionSkew)$' -count=1
	go test -timeout 10m -race ./testing/presence -run '^TestSevenThousandExactOwnersEndAtZero$' -count=1
	go test -timeout 10m -race ./proxy/vless/multiplex -run '^TestXUDPThousandRebindsEndAtZero$' -count=1
	go test -timeout 10m -race ./proxy/vless/reverse -run '^TestRVSThousandSlotsEndAtZero$' -count=1
	go test -timeout 10m -race ./proxy/wireguard -run '^TestWireGuardPresenceThousandHandoffsEndAtZero$' -count=1
	cycles=$((cycles + 1))
done
if ((cycles == 0)); then
	echo "structural lifecycle soak executed zero cycles" >&2
	exit 1
fi

artifact="${RUNNER_TEMP:-/tmp}/xray-linux-amd64"
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 GOAMD64=v1 go build -trimpath -buildvcs=false \
	-ldflags='-s -w -buildid=' -o "$artifact" ./main
"$artifact" version
file "$artifact"
sha256sum "$artifact"
go version -m "$artifact"

#!/bin/sh
set -eu
umask 077
cd "$(dirname "$0")/.."
: "${1:?supply a private release directory containing static/management.html and plugins/expiring-quota-first.dylib}"
out=$1
policy=github.com/router-for-me/CLIProxyAPI/v8/internal/localpolicy
hash() { shasum -a 256 "$1" | cut -d' ' -f1; }
panel=$(hash "$out/static/management.html")
plugin=$(hash "$out/plugins/expiring-quota-first.dylib")
test "${#panel}" = 64 && test "${#plugin}" = 64 || exit 1
mkdir -p "$out/bin"
go build -trimpath -mod=readonly -ldflags="-X main.Version=8.1.23-local -X main.Commit=$(git rev-parse --short HEAD) -X main.DefaultConfigPath=$HOME/.config/cliproxyapi/config.yaml -X $policy.Desktop=yes -X $policy.PanelSHA256=$panel -X $policy.PluginSHA256=$plugin" -o "$out/bin/cliproxyapi" ./cmd/server
(cd "$out" && shasum -a 256 bin/cliproxyapi static/management.html plugins/expiring-quota-first.dylib > SHA256SUMS)

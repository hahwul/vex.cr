#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

curl -fsSL --retry 3 "https://raw.githubusercontent.com/openvex/spec/93139bd2c65390b504e47f82f11c50451289f93a/openvex_json_schema.json" -o "$tmp/schema.json"
crystal run examples/producer.cr -- --json > "$tmp/output.json"
check-jsonschema --schemafile "$tmp/schema.json" "$tmp/output.json"

#!/usr/bin/env bash
# Renamed: ipsec.service is no longer enabled by default (0.3.0-a2).
exec "$(cd "$(dirname "$0")" && pwd)/ipsec-default-gate.sh" "$@"

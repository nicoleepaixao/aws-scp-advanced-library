#!/usr/bin/env bash
# Regenerates the geo-restriction policy from the LACNIC and ARIN delegation files.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
exec python3 "$here/../../automation/geo-updater/src/geo_updater.py" "$here/deny-access-from-non-allowed-countries.json"

#!/usr/bin/env bash
set -euo pipefail
cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.."
exec "${CF_V2_PYTHON:-.venv/bin/python}" -m cf_v2

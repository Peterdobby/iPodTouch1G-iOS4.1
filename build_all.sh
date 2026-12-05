#!/usr/bin/env bash
set -euo pipefail
# N45AP is the target of this fork; upstream build scripts remain importable.
exec "$(cd "$(dirname "$0")" && pwd)/build_n45.sh" "$@"

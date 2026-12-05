#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
if [[ "${1:-}" == "--help" ]]; then
  echo "Usage: ./build_all.sh (N45 offline build + verification; never flashes a device)"
  exit 0
fi
[[ $# -eq 0 ]] || { echo "Unknown arguments: $*" >&2; exit 2; }
PYTHON="${PYTHON:-$PWD/.venv/bin/python}"
if [[ ! -x "$PYTHON" ]]; then
  python3 -m venv .venv
  PYTHON="$PWD/.venv/bin/python"
fi
"$PYTHON" -m pip install -r requirements-n45.txt
for step in prepare_n45 build_n45_dt build_n45_boot build_n45_ramdisk build_n45_rootfs build_n45_ipsw verify_n45; do
  mkdir -p "${WORK_DIR:-work}"
  "$PYTHON" -u "scripts/$step.py" 2>&1 | tee "${WORK_DIR:-work}/$step.log"
done

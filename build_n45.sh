#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"

WITH_JB=0
NO_OPENSSH=0
STASHING=0
WITH_UNTETHER=0
WITH_WALLPAPER=0

usage() {
  cat <<EOF
Usage: ./build_all.sh [OPTIONS]

Builds and offline-verifies real iOS 4.1 (8B117) for iPod touch 1G (iPod1,1 / N45AP).
Never flashes a device or modifies NOR.

Options:
  --jailbreak              Also build ARMv6 jailbroken kernelcache, RootFS (Cydia/APT/dpkg/
                           Melder/MobileSubstrate/rw fstab + OpenSSH), and custom_ipsw_4.1_n45ap_jb/
  --homescreen-wallpaper   Enable homescreen-wallpaper in SpringBoard N45AP.plist (off by default)
  --no-openssh             With --jailbreak: omit OpenSSH/OpenSSL from the jailbroken RootFS
  --stashing               With --jailbreak: enable Cydia first-run stashing (omit /.cydia_no_stash)
  --untethered             Also build & audit S5L8900 untethered NOR bootchain candidates and
                           compile OpeniBoot N45AP fallback (staged only; never flashes NOR)
  -h, --help               Show this help
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --jailbreak)            WITH_JB=1; shift ;;
    --homescreen-wallpaper) WITH_WALLPAPER=1; shift ;;
    --no-openssh)           NO_OPENSSH=1; shift ;;
    --stashing)             STASHING=1; shift ;;
    --untethered)           WITH_UNTETHER=1; shift ;;
    -h|--help)              usage; exit 0 ;;
    *) echo "Unknown arguments: $*" >&2; usage >&2; exit 2 ;;
  esac
done

PYTHON="${PYTHON:-$PWD/.venv/bin/python}"
if [[ ! -x "$PYTHON" ]]; then
  python3 -m venv .venv
  PYTHON="$PWD/.venv/bin/python"
fi
"$PYTHON" -m pip install -r requirements-n45.txt
mkdir -p "${WORK_DIR:-work}"

for step in prepare_n45 build_n45_dt build_n45_boot build_n45_ramdisk build_n45_rootfs build_n45_ipsw; do
  step_args=()
  if [[ "$step" == "build_n45_rootfs" && "$WITH_WALLPAPER" -eq 1 ]]; then
    step_args+=(--homescreen-wallpaper)
  fi
  "$PYTHON" -u "scripts/$step.py" ${step_args[@]+"${step_args[@]}"} 2>&1 | tee "${WORK_DIR:-work}/$step.log"
done

if [[ "$WITH_JB" -eq 1 ]]; then
  jb_args=()
  [[ "$NO_OPENSSH" -eq 1 ]] && jb_args+=(--no-openssh)
  [[ "$STASHING" -eq 1 ]] && jb_args+=(--stashing)
  "$PYTHON" -u scripts/build_n45_jb.py ${jb_args[@]+"${jb_args[@]}"} 2>&1 | tee "${WORK_DIR:-work}/build_n45_jb.log"
fi

if [[ "$WITH_UNTETHER" -eq 1 ]]; then
  ut_args=()
  [[ "$WITH_JB" -eq 1 ]] && ut_args+=(--jb)
  "$PYTHON" -u scripts/build_n45_untethered.py ${ut_args[@]+"${ut_args[@]}"} 2>&1 | tee "${WORK_DIR:-work}/build_n45_untethered.log"
  if command -v /opt/local/bin/arm-none-eabi-gcc >/dev/null 2>&1 || command -v arm-none-eabi-gcc >/dev/null 2>&1; then
    "$PYTHON" -u scripts/build_openiboot_n45.py 2>&1 | tee "${WORK_DIR:-work}/build_openiboot_n45.log"
  else
    echo "[WARN] arm-none-eabi-gcc not found; skipping OpeniBoot N45AP compilation."
  fi
fi

"$PYTHON" -u scripts/verify_n45.py 2>&1 | tee "${WORK_DIR:-work}/verify_n45.log"

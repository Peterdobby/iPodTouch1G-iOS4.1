#!/usr/bin/env bash
set -euo pipefail

# End-to-end reproducible build script for iPhone 2G (M68AP) -> iOS 4.1 (8B117)
# Usage:
#   ./build_all.sh [--diag-variants] [--skip-sha]

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
IPSW_DIR="${IPSW_DIR:-${REPO_ROOT}/ipsw}"
WORK_DIR="${WORK_DIR:-${REPO_ROOT}/work}"
OUT_DIR="${OUT_DIR:-${REPO_ROOT}/out}"
TOOLS_DIR="${TOOLS_DIR:-${REPO_ROOT}/tools/macos}"

DIAG_FLAG=""
SKIP_SHA=0
while [[ $# -gt 0 ]]; do
  case "$1" in
    --diag-variants)
      DIAG_FLAG="--diag-variants"
      shift
      ;;
    --skip-sha)
      SKIP_SHA=1
      shift
      ;;
    -h|--help)
      echo "Usage: $0 [--diag-variants] [--skip-sha]"
      exit 0
      ;;
    *)
      echo "Unknown option: $1" >&2
      exit 1
      ;;
  esac
done

IPSW_313="${IPSW_DIR}/iPhone1,1_3.1.3_7E18_Restore.ipsw"
IPSW_41="${IPSW_DIR}/iPhone1,2_4.1_8B117_Restore.ipsw"
SHA_313="ae27cb853cb57ba679f576400bee71ffe689ccd55763383ec8b9c6f422874e4e"
SHA_41="c3b82ba016c633bfe3b52b6758e3c208135c32bbd33c54790c84d37d21dee3e9"

echo "=== [0/6] Checking build prerequisites ==="
command -v python3 >/dev/null 2>&1 || { echo "Error: python3 not found" >&2; exit 1; }
python3 -c "from Crypto.Cipher import AES" 2>/dev/null || {
  echo "Error: pycryptodome missing. Run: pip3 install -r requirements.txt" >&2
  exit 1
}

if [[ ! -x "/Library/Developer/CommandLineTools/usr/bin/objdump" ]] && ! command -v objdump >/dev/null 2>&1; then
  echo "Error: objdump not found. Install Xcode Command Line Tools: xcode-select --install" >&2
  exit 1
fi

for tool in xpwntool hfsplus dmg irecovery idevicerestore idevicesyslog usbmuxd; do
  if [[ ! -x "${TOOLS_DIR}/${tool}" ]]; then
    echo "Error: missing executable tool ${TOOLS_DIR}/${tool}" >&2
    exit 1
  fi
done

for f in "$IPSW_313" "$IPSW_41"; do
  if [[ ! -f "$f" ]]; then
    echo "Error: missing IPSW: $f (see ipsw/README.md)" >&2
    exit 1
  fi
done

if [[ "$SKIP_SHA" -eq 0 ]]; then
  echo "Verifying stock IPSW SHA-256 checksums..."
  got_313="$(shasum -a 256 "$IPSW_313" | awk '{print $1}')"
  got_41="$(shasum -a 256 "$IPSW_41" | awk '{print $1}')"
  if [[ "$got_313" != "$SHA_313" ]]; then
    echo "Error: SHA-256 mismatch for $IPSW_313 ($got_313 != $SHA_313)" >&2
    exit 1
  fi
  if [[ "$got_41" != "$SHA_41" ]]; then
    echo "Error: SHA-256 mismatch for $IPSW_41 ($got_41 != $SHA_41)" >&2
    exit 1
  fi
  echo "[OK] Both IPSW checksums verified."
fi

export IPSW_DIR WORK_DIR OUT_DIR TOOLS_DIR

echo ""
echo "=== [1/6] Unpacking stock IPSW images ==="
python3 "${REPO_ROOT}/scripts/unpack_ipsw.py"

echo ""
echo "=== [2/6] Decrypting RootFS DMGs and Restore Ramdisk ==="
python3 "${REPO_ROOT}/scripts/decrypt_and_audit_fs.py"

echo ""
echo "=== [3/6] Building hybrid M68AP 4.1 DeviceTree ==="
python3 "${REPO_ROOT}/scripts/build_hybrid_dt.py"

echo ""
echo "=== [4/6] Patching bootchain and 4.1 kernelcache ==="
python3 "${REPO_ROOT}/scripts/patch_bootchain.py" ${DIAG_FLAG}

echo ""
echo "=== [5/6] Patching 4.1 Restore Ramdisk ==="
python3 "${REPO_ROOT}/scripts/patch_ramdisk_usb.py"

echo ""
echo "=== [6/6] Building custom iOS 4.1 M68AP RootFS & IPSW directory ==="
python3 "${REPO_ROOT}/scripts/build_custom_ipsw.py"

echo ""
echo "=== Build complete! Outputs in ${OUT_DIR} ==="
ls -lh "${OUT_DIR}"
echo "Next step: follow FLASHING.md (or FLASHING.zh-CN.md) to boot the Ramdisk, flash RootFS, and tethered-boot iOS 4.1."

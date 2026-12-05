#!/usr/bin/env bash
set -euo pipefail

# Safe, ZERO-NOR-WRITE RAM test harness for N45AP untethered boot candidates:
#   1. --iboot-fsboot : Loads patched untethered iBoot into RAM (0x18000000) via iBSS -> go,
#                       loads hybrid DeviceTree, and runs 'fsboot' to boot kernelcache directly
#                       from NAND HFSX (validates native untethered iBoot path before any NOR write).
#   2. --openiboot    : Loads compiled OpeniBoot N45AP IMG3 into RAM via iBSS -> go
#                       (for live NOR layout inspection / chainload fallback testing, zero NOR write).
#   3. --nor-audit    : Prints offline S5L8900 1 MiB CFI NOR budget audit.
#   4. --dry-run      : Prints exact irecovery commands without accessing USB.
#
# NEVER writes to NOR or calls saveenv.

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
OUT_DIR="${OUT_DIR:-${REPO_ROOT}/out}"
TOOLS_DIR="${TOOLS_DIR:-${REPO_ROOT}/tools/macos}"
UNTETHER_DIR="${OUT_DIR}/untethered_n45ap"

WTF_PWNED="${OUT_DIR}/WTF.s5l8900xall.pwned.dfu"
IBSS="${OUT_DIR}/iBSS.n45ap.4.1.dfu"
DT="${OUT_DIR}/DeviceTree.n45ap.4.1.img3"
IBOOT_RAM="${UNTETHER_DIR}/iBoot.n45ap.4.1.untether.ram.dfu"
OPENIBOOT_IMG3="${UNTETHER_DIR}/openiboot.n45ap.img3"
NOR_AUDIT="${UNTETHER_DIR}/nor-layout-audit.json"
IRECOVERY="${TOOLS_DIR}/irecovery"

MODE="iboot-fsboot"
DRY_RUN=0

usage() {
  cat <<EOF
Usage: $0 [--iboot-fsboot | --openiboot | --nor-audit] [--dry-run]

Non-destructive RAM test harness for iPod touch 1G (iPod1,1 / N45AP) untethered boot candidates.
NEVER writes to NOR flash and NEVER calls saveenv.
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --iboot-fsboot) MODE="iboot-fsboot"; shift ;;
    --openiboot)    MODE="openiboot"; shift ;;
    --nor-audit)    MODE="nor-audit"; shift ;;
    --dry-run)      DRY_RUN=1; shift ;;
    -h|--help)      usage; exit 0 ;;
    *) echo "Unknown option: $1" >&2; usage >&2; exit 1 ;;
  esac
done

if [[ "$MODE" == "nor-audit" ]]; then
  if [[ ! -f "$NOR_AUDIT" ]]; then
    echo "Missing $NOR_AUDIT (run .venv/bin/python scripts/build_n45_untethered.py first)" >&2
    exit 1
  fi
  cat "$NOR_AUDIT"
  exit 0
fi

for f in "$IBSS" "$IRECOVERY"; do
  [[ -e "$f" ]] || { echo "Missing required file: $f" >&2; exit 1; }
done
if [[ "$MODE" == "iboot-fsboot" ]]; then
  for f in "$IBOOT_RAM" "$DT"; do
    [[ -f "$f" ]] || { echo "Missing required file: $f (run scripts/build_n45_untethered.py)" >&2; exit 1; }
  done
else
  [[ -f "$OPENIBOOT_IMG3" ]] || { echo "Missing $OPENIBOOT_IMG3 (run scripts/build_openiboot_n45.py)" >&2; exit 1; }
fi

if [[ "$DRY_RUN" -eq 1 ]]; then
  echo "=== Untethered RAM Test Dry-Run (${MODE}, ZERO NOR WRITE) ==="
  echo "  0. (If in WTF 0x1222) Pwnage 2.0 via: \"$IRECOVERY\" -v -f \"$WTF_PWNED\""
  echo "  1. \"$IRECOVERY\" -v -f \"$IBSS\""
  if [[ "$MODE" == "iboot-fsboot" ]]; then
    echo "  2. \"$IRECOVERY\" -v -f \"$IBOOT_RAM\""
    echo "  3. \"$IRECOVERY\" -c \"go\""
    echo "  4. \"$IRECOVERY\" -f \"$DT\""
    echo "  5. \"$IRECOVERY\" -c \"devicetree load\""
    echo "  6. \"$IRECOVERY\" -c \"fsboot\""
  else
    echo "  2. \"$IRECOVERY\" -v -f \"$OPENIBOOT_IMG3\""
    echo "  3. \"$IRECOVERY\" -c \"go\""
  fi
  echo "Dry-run complete (no USB access, zero NOR writes)."
  exit 0
fi

# Reuse tethered_boot.sh --pwn if device is currently in WTF Mode (0x1222)
DEV_MODE="$("$IRECOVERY" -m 2>/dev/null || true)"
if [[ "$DEV_MODE" == *"WTF"* ]]; then
  echo "[INFO] Device in WTF Mode (0x1222); running Pwnage 2.0 first..."
  "${SCRIPT_DIR}/tethered_boot.sh" --pwn
  DEV_MODE="$("$IRECOVERY" -m 2>/dev/null || true)"
fi

QUERY_OUT="$("$IRECOVERY" -q 2>/dev/null || true)"
if [[ "$QUERY_OUT" != *"CPID: 0x8900"* || ( "$QUERY_OUT" != *"MODEL: n45ap"* && "$QUERY_OUT" != *"BDID: 0x02"* && "$QUERY_OUT" != *"BDID: 0x2"* ) ]]; then
  echo "Error: Safety check failed — expected iPod touch 1G (CPID: 0x8900, BDID: 0x02, MODEL: n45ap) in Pwned DFU or Recovery." >&2
  exit 1
fi

if [[ "$DEV_MODE" == *"DFU"* ]]; then
  echo "[1/3] Uploading patched N45AP iBSS ($IBSS)..."
  "$IRECOVERY" -v -f "$IBSS"
  sleep 3
  DEV_MODE="$("$IRECOVERY" -m 2>/dev/null || true)"
  if [[ "$DEV_MODE" != *"Recovery"* ]]; then
    echo "[FAIL] Device did not enter Recovery after patched iBSS; enter Pwned DFU first." >&2
    exit 1
  fi
fi

if [[ "$MODE" == "iboot-fsboot" ]]; then
  echo "[2/3] Uploading untethered-candidate iBoot to RAM ($IBOOT_RAM) and executing 'go'..."
  "$IRECOVERY" -v -f "$IBOOT_RAM"
  "$IRECOVERY" -c "go"
  echo "[2/3] Waiting up to 25s for RAM-loaded iBoot to finish Apple logo/FTL init and enumerate Recovery (0x1281)..."
  FOUND_REC=0
  for i in $(seq 1 25); do
    sleep 1
    q="$("$IRECOVERY" -q 2>/dev/null || true)"
    if [[ "$q" == *"MODE: Recovery"* && "$q" == *"SRNM:"* && "$q" != *"SRNM: N/A"* ]]; then
      echo "[OK] RAM iBoot enumerated in Recovery Mode (0x1281, SRNM present) at ${i}s!"
      FOUND_REC=1
      break
    fi
  done
  if [[ "$FOUND_REC" -ne 1 ]]; then
    echo "[FAIL] Timed out waiting 25s for RAM-loaded iBoot to enter Recovery Mode." >&2
    exit 1
  fi
  sleep 1
  echo "[3/3] Loading hybrid DeviceTree ($DT) and running 'fsboot' (reads kernelcache from NAND HFSX)..."
  "$IRECOVERY" -f "$DT"
  sleep 1
  # Note: Apple iBoot-636.66.33 do_devicetree (0x1800ec34) dereferences argv[1].str without checking
  # argc > 1, panicking if invoked with 0 args. Passing a dummy argument ("load") avoids the bug.
  "$IRECOVERY" -c "devicetree load"
  sleep 1
  # Capture live iBoot startup + GPT + DeviceTree console lines via irecovery -s before invoking fsboot
  python3 - "$IRECOVERY" <<'PY'
import os, pty, select, subprocess, sys, time
master, slave = pty.openpty()
p = subprocess.Popen([sys.argv[1], "-s"], stdin=slave, stdout=slave, stderr=slave, close_fds=True)
os.close(slave)
buf = b""
t0 = time.time()
while time.time() - t0 < 1.8:
    r, _, _ = select.select([master], [], [], 0.1)
    if r:
        try:
            d = os.read(master, 4096)
            if not d:
                break
            buf += d
        except OSError:
            break
p.kill()
p.wait()
os.close(master)
print("--- Live iBoot Console (before fsboot) ---")
print(buf.decode("latin1", errors="replace").strip())
print("--- End Live iBoot Console ---")
PY
  "$IRECOVERY" -c "fsboot"
  echo "[OK] fsboot sent! Watch screen to confirm iBoot mounts NAND HFSX and boots 4.1 directly without USB kernel upload."
else
  echo "[2/2] Uploading compiled OpeniBoot N45AP ($OPENIBOOT_IMG3) to RAM and executing 'go'..."
  "$IRECOVERY" -v -f "$OPENIBOOT_IMG3"
  "$IRECOVERY" -c "go"
  echo "[OK] OpeniBoot RAM payload launched! Observe OpeniBoot boot menu / console on the iPod touch 1G screen."
fi

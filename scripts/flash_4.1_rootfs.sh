#!/usr/bin/env bash
set -euo pipefail

# Flash custom iOS 4.1 (8B117) RootFS to iPod touch 1G (iPod1,1 / N45AP / S5L8900) NAND
# Prerequisite: boot the 4.1 Restore Ramdisk first via ./scripts/tethered_boot.sh --ramdisk
#               and confirm USB enumeration PID=0x1291 via ./scripts/tethered_boot.sh --usb-check.
#
# Safety guarantees:
#   - Verifies CUSTOM_IPSW matches iPod1,1 / N45AP (ChipID 0x8900, BoardID 0x02, iOS 4.1 8B117)
#   - Aborts immediately if ANY .bbfw file is found inside CUSTOM_IPSW
#   - Invokes idevicerestore with -e -c -x -R (erase restore, strictly excluding NOR/baseband via -x)
#   - Defaults to system /var/run/usbmuxd; requires explicit --ecid <ECID> (or --no-ecid)
#   - Saves full verbose restore log under work/flash_n45_*.log
#
# Usage:
#   ./scripts/flash_4.1_rootfs.sh --ecid 0x<YOUR_ECID>
#   ./scripts/flash_4.1_rootfs.sh --ecid 0x<YOUR_ECID> --exclusive-usb
#   ./scripts/flash_4.1_rootfs.sh --ecid 0x<YOUR_ECID> --stop-system-usbmuxd
#   ./scripts/flash_4.1_rootfs.sh --probe-only
#   ./scripts/flash_4.1_rootfs.sh --ecid 0x<YOUR_ECID> --dry-run

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
OUT_DIR="${OUT_DIR:-${REPO_ROOT}/out}"
WORK_DIR="${WORK_DIR:-${REPO_ROOT}/work}"
TOOLS_DIR="${TOOLS_DIR:-${REPO_ROOT}/tools/macos}"

CUSTOM_IPSW="${CUSTOM_IPSW:-${OUT_DIR}/custom_ipsw_4.1_n45ap}"
IDEVICERESTORE=""
USBMUXD=""

SYS_USBMUXD_PLIST="/Library/Apple/System/Library/LaunchDaemons/com.apple.usbmuxd.plist"
SYS_DEVIF_PLIST="/Library/Apple/System/Library/PrivateFrameworks/DeviceInterface.framework/Support/com.apple.deviceinterfaced.plist"

PROBE_ONLY=0
STOP_SYSTEM_USBMUXD=0
USE_SYSTEM_USBMUXD=1
EXCLUSIVE_USB=0
EXPLICIT_SYSTEM=0
EXPLICIT_PRIVATE=0
NO_ECID=0
NO_USB_PREFLIGHT=0
SKIP_VERIFY_CHECK=0
DRY_RUN=0
TARGET_ECID=""
FLASH_LOG=""

usage() {
  cat >&2 <<EOF
Usage: $0 (--ecid <ECID> | --no-ecid) [OPTIONS]

Options:
  --ecid <ECID>           Target device ECID from 'tethered_boot.sh --check' / 'irecovery -q'
  --no-ecid               Omit -i <ECID> when invoking idevicerestore
  --ipsw <DIR>            Override custom IPSW directory (default: out/custom_ipsw_4.1_n45ap)
  --system-usbmuxd        Use macOS system /var/run/usbmuxd (default)
  --exclusive-usb         Pass idevicerestore --exclusive-usb (prevents deviceinterfaced conflicts)
  --private-usbmuxd       Spawn bundled tools/macos/usbmuxd on a private Unix socket
  --stop-system-usbmuxd   Temporarily unload macOS usbmuxd & deviceinterfaced (sudo; auto-restored)
  --root-usbmuxd          Alias for --stop-system-usbmuxd
  --probe-only            Probe private usbmuxd USB discovery only (no flashing)
  --no-usb-preflight      Skip pre-flash ioreg check for PID=0x1291
  --skip-verify-check     Skip checking out/offline-verification.json status
  --log <PATH>            Write verbose restore output to PATH (default: work/flash_n45_<ts>.log)
  --dry-run               Validate IPSW & safety checks and print idevicerestore command (no USB)
  -h, --help              Show this help
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --ecid)
      if [[ $# -lt 2 || -z "$2" ]]; then
        echo "Error: --ecid requires a value." >&2
        usage
        exit 1
      fi
      TARGET_ECID="$2"
      shift 2
      ;;
    --ecid=*)
      TARGET_ECID="${1#*=}"
      if [[ -z "$TARGET_ECID" ]]; then
        echo "Error: --ecid= requires a non-empty value." >&2
        usage
        exit 1
      fi
      shift
      ;;
    --no-ecid)
      NO_ECID=1
      TARGET_ECID=""
      shift
      ;;
    --ipsw)
      if [[ $# -lt 2 || -z "$2" ]]; then
        echo "Error: --ipsw requires a directory path." >&2
        usage
        exit 1
      fi
      CUSTOM_IPSW="$2"
      shift 2
      ;;
    --probe-only)
      PROBE_ONLY=1
      USE_SYSTEM_USBMUXD=0
      EXPLICIT_PRIVATE=1
      shift
      ;;
    --private-usbmuxd)
      USE_SYSTEM_USBMUXD=0
      EXPLICIT_PRIVATE=1
      shift
      ;;
    --stop-system-usbmuxd|--root-usbmuxd)
      USE_SYSTEM_USBMUXD=0
      STOP_SYSTEM_USBMUXD=1
      EXPLICIT_PRIVATE=1
      shift
      ;;
    --system-usbmuxd)
      USE_SYSTEM_USBMUXD=1
      EXPLICIT_SYSTEM=1
      shift
      ;;
    --exclusive-usb)
      EXCLUSIVE_USB=1
      shift
      ;;
    --no-usb-preflight)
      NO_USB_PREFLIGHT=1
      shift
      ;;
    --skip-verify-check)
      SKIP_VERIFY_CHECK=1
      shift
      ;;
    --log)
      if [[ $# -lt 2 || -z "$2" ]]; then
        echo "Error: --log requires a file path." >&2
        usage
        exit 1
      fi
      FLASH_LOG="$2"
      shift 2
      ;;
    --dry-run)
      DRY_RUN=1
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "Unknown option: $1" >&2
      usage
      exit 1
      ;;
  esac
done

if [[ "$EXPLICIT_SYSTEM" -eq 1 && "$EXPLICIT_PRIVATE" -eq 1 ]]; then
  echo "Error: --system-usbmuxd cannot be combined with --private-usbmuxd, --stop-system-usbmuxd, --root-usbmuxd, or --probe-only." >&2
  exit 1
fi

if [[ "$PROBE_ONLY" -eq 0 && -z "$TARGET_ECID" && "$NO_ECID" -eq 0 ]]; then
  echo "Error: device ECID is required (pass --ecid <ECID> from 'tethered_boot.sh --check' / 'irecovery -q', or --no-ecid to omit -i)." >&2
  usage
  exit 1
fi

if [[ -n "$TARGET_ECID" && ! "$TARGET_ECID" =~ ^(0[xX][0-9a-fA-F]+|[0-9]+)$ ]]; then
  echo "Error: invalid ECID format: $TARGET_ECID (expected hex like 0x00000123456789ab or decimal)" >&2
  exit 1
fi

for cand in "${TOOLS_DIR}/idevicerestore" "${SCRIPT_DIR}/idevicerestore" "$(command -v idevicerestore 2>/dev/null || true)"; do
  if [[ -n "$cand" && -x "$cand" ]] && "$cand" --help >/dev/null 2>&1; then
    IDEVICERESTORE="$cand"
    break
  fi
done

if [[ -z "$IDEVICERESTORE" ]]; then
  echo "Error: working 'idevicerestore' binary not found." >&2
  exit 1
fi

if [[ "$USE_SYSTEM_USBMUXD" -eq 0 && "$DRY_RUN" -eq 0 ]]; then
  for cand in "${TOOLS_DIR}/usbmuxd" "${SCRIPT_DIR}/usbmuxd" "$(command -v usbmuxd 2>/dev/null || true)"; do
    if [[ -n "$cand" && -x "$cand" ]] && "$cand" --help >/dev/null 2>&1; then
      USBMUXD="$cand"
      break
    fi
  done
  if [[ -z "$USBMUXD" ]]; then
    echo "Error: working 'usbmuxd' binary not found (checked tools/macos/usbmuxd, PATH)." >&2
    exit 1
  fi
fi

if [[ ! -d "$CUSTOM_IPSW" ]]; then
  echo "Error: custom IPSW directory not found: $CUSTOM_IPSW" >&2
  echo "Generate it from existing build artifacts via: .venv/bin/python scripts/build_n45_ipsw.py (or ./build_all.sh)" >&2
  exit 1
fi

if [[ ! -f "${CUSTOM_IPSW}/Restore.plist" || ! -f "${CUSTOM_IPSW}/BuildManifest.plist" ]]; then
  echo "Error: $CUSTOM_IPSW is missing Restore.plist or BuildManifest.plist." >&2
  exit 1
fi

if find "$CUSTOM_IPSW" -type f -iname "*.bbfw" | grep -q .; then
  echo "SAFETY ABORT: baseband firmware (.bbfw) found inside $CUSTOM_IPSW!" >&2
  exit 1
fi

if [[ "$SKIP_VERIFY_CHECK" -eq 0 ]]; then
  VERIFY_JSON="${OUT_DIR}/offline-verification.json"
  if [[ ! -f "$VERIFY_JSON" ]] || ! grep -q '"offline_checks_passed"' "$VERIFY_JSON"; then
    echo "Error: offline verification report missing or not passed ($VERIFY_JSON)." >&2
    echo "Run '.venv/bin/python scripts/verify_n45.py' first, or pass --skip-verify-check." >&2
    exit 1
  fi
fi

IPSW_INFO="$("$IDEVICERESTORE" --ipsw-info "$CUSTOM_IPSW" 2>&1 || true)"
if [[ "$IPSW_INFO" != *"Product Version: 4.1"* || "$IPSW_INFO" != *"Build: 8B117"* || "$IPSW_INFO" != *"iPod1,1"* || "$IPSW_INFO" != *"ChipID: 8900"* || "$IPSW_INFO" != *"BoardID: 02"* || "$IPSW_INFO" != *"Model: n45ap"* ]]; then
  echo "SAFETY ABORT: custom IPSW identity check failed! Expected iPod1,1 / N45AP (ChipID 8900, BoardID 02, iOS 4.1 8B117)." >&2
  echo "--- idevicerestore --ipsw-info output ---" >&2
  echo "$IPSW_INFO" >&2
  exit 1
fi

RESTORE_ARGS=(-e -c -x -R -d -d -d -y)
if [[ "$EXCLUSIVE_USB" -eq 1 ]]; then
  RESTORE_ARGS+=(--exclusive-usb)
fi
if [[ -n "$TARGET_ECID" ]]; then
  RESTORE_ARGS=(-i "$TARGET_ECID" "${RESTORE_ARGS[@]}")
fi
RESTORE_ARGS+=("$CUSTOM_IPSW")

if [[ "$DRY_RUN" -eq 1 ]]; then
  echo "=== Dry-Run Verification PASSED (iPod touch 1G / iPod1,1 / N45AP) ==="
  echo "$IPSW_INFO"
  echo "--------------------------------------------------------------------"
  echo "Zero .bbfw check:     OK"
  echo "Using idevicerestore: $IDEVICERESTORE"
  echo "Target custom IPSW:   $CUSTOM_IPSW"
  echo "Target ECID:          ${TARGET_ECID:-(none)}"
  echo "Command:              $IDEVICERESTORE ${RESTORE_ARGS[*]}"
  echo "(NOR and baseband updates excluded via -x; dry-run did not access USB.)"
  exit 0
fi

if [[ "$PROBE_ONLY" -eq 0 && "$NO_USB_PREFLIGHT" -eq 0 ]]; then
  echo "Checking macOS IOUSB for iPod touch 1G Restore Mode (VID=0x05ac PID=0x1291)..."
  IOREG_OUT="$(/usr/sbin/ioreg -p IOUSB -l -w 0 2>/dev/null || true)"
  if ! printf '%s\n' "$IOREG_OUT" | grep -q '"idProduct" = 4753'; then
    echo "" >&2
    echo "Error: iPod touch 1G (PID=0x1291 / 4753) not detected in Restore/Normal Mode on USB!" >&2
    echo "Make sure you ran Step 2 first:" >&2
    echo "  ${SCRIPT_DIR}/tethered_boot.sh --ramdisk" >&2
    echo "And confirmed PID=0x1291 via:" >&2
    echo "  ${SCRIPT_DIR}/tethered_boot.sh --usb-check" >&2
    echo "(If the device is already in Restore Mode but hidden from ioreg, re-run with --no-usb-preflight.)" >&2
    exit 1
  fi
  echo "[OK] Detected iPod touch 1G USB device (PID=0x1291)."
fi

USBMUX_DIR=""
USBMUX_PIDFILE=""
USBMUXD_PID=""
USBMUXD_USE_SUDO=0
USBMUXD_BOOTED_OUT=0
DEVIF_BOOTED_OUT=0

cleanup() {
  if [[ "$USBMUXD_USE_SUDO" -eq 1 ]]; then
    if [[ -n "$USBMUX_PIDFILE" && -f "$USBMUX_PIDFILE" ]]; then
      sudo kill "$(cat "$USBMUX_PIDFILE")" 2>/dev/null || true
    fi
    if [[ -n "$USBMUXD_PID" ]]; then
      sudo kill "$USBMUXD_PID" 2>/dev/null || true
      wait "$USBMUXD_PID" 2>/dev/null || true
    fi
  elif [[ -n "$USBMUXD_PID" ]]; then
    kill "$USBMUXD_PID" 2>/dev/null || true
    wait "$USBMUXD_PID" 2>/dev/null || true
  fi

  if [[ "$USBMUXD_BOOTED_OUT" -eq 1 && -f "$SYS_USBMUXD_PLIST" ]]; then
    echo "Restoring system com.apple.usbmuxd..."
    sudo /bin/launchctl bootstrap system "$SYS_USBMUXD_PLIST" 2>/dev/null || true
    sudo /bin/launchctl kickstart system/com.apple.usbmuxd 2>/dev/null || true
  fi

  if [[ "$DEVIF_BOOTED_OUT" -eq 1 && -f "$SYS_DEVIF_PLIST" ]]; then
    echo "Restoring system com.apple.deviceinterfaced..."
    sudo /bin/launchctl bootstrap system "$SYS_DEVIF_PLIST" 2>/dev/null || true
    sudo /bin/launchctl kickstart system/com.apple.deviceinterfaced 2>/dev/null || true
  fi

  if [[ -n "$USBMUX_DIR" && -d "$USBMUX_DIR" ]]; then
    if [[ "$USBMUXD_USE_SUDO" -eq 1 ]]; then
      sudo rm -rf "$USBMUX_DIR" 2>/dev/null || rm -rf "$USBMUX_DIR" 2>/dev/null || true
    else
      rm -rf "$USBMUX_DIR" 2>/dev/null || true
    fi
  fi
}
trap cleanup EXIT

if [[ "$USE_SYSTEM_USBMUXD" -eq 0 ]]; then
  USBMUX_DIR="$(mktemp -d /tmp/usbmuxd_n45ap.XXXXXX)"
  USBMUX_SOCK="${USBMUX_DIR}/usbmuxd.sock"
  USBMUX_CFG="${USBMUX_DIR}/lockdown"
  USBMUX_LOG="${USBMUX_DIR}/usbmuxd.log"
  USBMUX_PIDFILE="${USBMUX_DIR}/usbmuxd.pid"
  mkdir -p "$USBMUX_CFG"

  if [[ "$STOP_SYSTEM_USBMUXD" -eq 1 ]]; then
    echo "Requesting sudo credentials to unload system usbmuxd & deviceinterfaced..."
    sudo -v
    sudo killall -CONT usbmuxd 2>/dev/null || true

    if sudo /bin/launchctl print system/com.apple.usbmuxd >/dev/null 2>&1 || [[ -f "$SYS_USBMUXD_PLIST" ]]; then
      echo "Unloading system com.apple.usbmuxd via launchctl bootout (will restore on exit)..."
      sudo /bin/launchctl bootout system/com.apple.usbmuxd 2>/dev/null || true
      USBMUXD_BOOTED_OUT=1
    fi

    if sudo /bin/launchctl print system/com.apple.deviceinterfaced >/dev/null 2>&1 || [[ -f "$SYS_DEVIF_PLIST" ]]; then
      echo "Unloading system com.apple.deviceinterfaced via launchctl bootout (will restore on exit)..."
      sudo /bin/launchctl bootout system/com.apple.deviceinterfaced 2>/dev/null || true
      DEVIF_BOOTED_OUT=1
    fi

    for _ in 1 2 3 4 5 6; do
      if ! pgrep -x usbmuxd >/dev/null 2>&1 && ! pgrep -x deviceinterfaced >/dev/null 2>&1; then
        break
      fi
      sleep 0.5
    done

    chmod 755 "$USBMUX_DIR"
    USBMUXD_USE_SUDO=1
    echo "Using private usbmuxd (sudo): $USBMUXD"
    echo "Private socket:               $USBMUX_SOCK"
    sudo "$USBMUXD" -f -v -v -p -C "$USBMUX_CFG" -S "$USBMUX_SOCK" -P "$USBMUX_PIDFILE" >"$USBMUX_LOG" 2>&1 &
    USBMUXD_PID=$!
  else
    echo "Using private usbmuxd: $USBMUXD"
    echo "Private socket:        $USBMUX_SOCK"
    "$USBMUXD" -f -v -v -p -C "$USBMUX_CFG" -S "$USBMUX_SOCK" -P "$USBMUX_PIDFILE" >"$USBMUX_LOG" 2>&1 &
    USBMUXD_PID=$!
  fi

  echo "Waiting up to 8s for private usbmuxd socket and USB discovery..."
  INIT_SEEN=0
  for _ in 1 2 3 4 5 6 7 8; do
    sleep 1
    if ! kill -0 "$USBMUXD_PID" 2>/dev/null; then
      echo "Error: private usbmuxd exited prematurely." >&2
      [[ -f "$USBMUX_LOG" ]] && cat "$USBMUX_LOG" >&2
      exit 1
    fi
    if [[ -S "$USBMUX_SOCK" && -f "$USBMUX_LOG" ]]; then
      if [[ "$USBMUXD_USE_SUDO" -eq 1 ]]; then
        sudo chmod 666 "$USBMUX_SOCK" 2>/dev/null || true
      fi
      if grep -qiE "Connected to v|Finished|Could not claim|exclusive access|LIBUSB_ERROR_ACCESS|Cannot find device entry" "$USBMUX_LOG" 2>/dev/null; then
        sleep 1
        break
      fi
      if [[ "$INIT_SEEN" -eq 1 ]]; then
        sleep 1
        break
      fi
      if grep -qi "Initialization complete" "$USBMUX_LOG" 2>/dev/null; then
        INIT_SEEN=1
      fi
    fi
  done

  if [[ ! -S "$USBMUX_SOCK" ]]; then
    echo "Error: private usbmuxd socket did not appear at $USBMUX_SOCK." >&2
    [[ -f "$USBMUX_LOG" ]] && cat "$USBMUX_LOG" >&2
    exit 1
  fi

  if [[ "$USBMUXD_USE_SUDO" -eq 1 ]]; then
    sudo chmod 666 "$USBMUX_SOCK" 2>/dev/null || true
  fi

  echo "=== Private usbmuxd discovery log (key lines) ==="
  grep -iE "device|interface|config|mux|claim|exclusive|access|error|warn|connected|finished|detach|entitlement|root privilege" "$USBMUX_LOG" 2>/dev/null | head -n 40 || true
  echo "================================================="

  if grep -qiE "exclusive access|Could not claim interface|LIBUSB_ERROR_ACCESS|darwin_detach_kernel_driver|root privilege" "$USBMUX_LOG" 2>/dev/null; then
    echo "" >&2
    echo "[WARN] USBInterfaceOpen failed because macOS usbmuxd/deviceinterfaced holds exclusive access to interface 0!" >&2
    if [[ "$USBMUXD_USE_SUDO" -eq 0 ]]; then
      echo "Re-run with --stop-system-usbmuxd (or try --exclusive-usb with system usbmuxd)." >&2
    fi
    if [[ "$PROBE_ONLY" -eq 1 ]]; then
      echo "=== Full usbmuxd log ==="
      cat "$USBMUX_LOG"
      exit 1
    fi
  fi

  if [[ "$PROBE_ONLY" -eq 1 ]]; then
    echo "=== Full usbmuxd log ==="
    cat "$USBMUX_LOG"
    exit 0
  fi

  export USBMUXD_SOCKET_ADDRESS="UNIX:${USBMUX_SOCK}"
else
  unset USBMUXD_SOCKET_ADDRESS
  echo "Using system /var/run/usbmuxd"
fi

if [[ -z "$FLASH_LOG" ]]; then
  mkdir -p "$WORK_DIR"
  FLASH_LOG="${WORK_DIR}/flash_n45_$(date +%Y%m%d_%H%M%S).log"
else
  mkdir -p "$(dirname "$FLASH_LOG")"
fi

echo "Target device:        iPod touch 1G (iPod1,1 / N45AP / BDID=0x02)"
echo "Target ECID:          ${TARGET_ECID:-(none)}"
echo "Using idevicerestore: $IDEVICERESTORE"
echo "Target custom IPSW:   $CUSTOM_IPSW"
echo "Restore log file:     $FLASH_LOG"
echo "Running: ${USBMUXD_SOCKET_ADDRESS:+USBMUXD_SOCKET_ADDRESS=$USBMUXD_SOCKET_ADDRESS }$IDEVICERESTORE ${RESTORE_ARGS[*]}"
echo "(NOR and Baseband updates are strictly excluded via -x; existing NAND data will be erased.)"
echo ""

set +e
if [[ -x /usr/bin/script ]]; then
  /usr/bin/script -q "$FLASH_LOG" "$IDEVICERESTORE" "${RESTORE_ARGS[@]}"
  RESTORE_RC=$?
else
  "$IDEVICERESTORE" "${RESTORE_ARGS[@]}" 2>&1 | tee "$FLASH_LOG"
  RESTORE_RC="${PIPESTATUS[0]}"
fi
set -e

if [[ "$RESTORE_RC" -ne 0 ]]; then
  echo "" >&2
  echo "idevicerestore exited with code $RESTORE_RC. Full log saved to: $FLASH_LOG" >&2
  if [[ -n "${USBMUX_LOG:-}" && -f "${USBMUX_LOG:-}" ]]; then
    echo "=== Private usbmuxd log ===" >&2
    cat "$USBMUX_LOG" >&2
    echo "===========================" >&2
  fi
  exit "$RESTORE_RC"
fi

echo ""
echo "====================================================================="
echo "RootFS restore complete! Full log saved to: $FLASH_LOG"
echo "Because NOR retains stock 3.1.3 bootloaders:"
echo "1. Enter Pwned DFU directly on macOS via Pwnage 2.0 (WTF -> Pwned DFU):"
echo "   ${SCRIPT_DIR}/tethered_boot.sh --pwn"
echo "2. Boot iOS 4.1 tethered:"
echo "   ${SCRIPT_DIR}/tethered_boot.sh"
echo "====================================================================="

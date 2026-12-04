#!/usr/bin/env bash
set -euo pipefail

# Flash custom iOS 4.1 (8B117) RootFS to iPhone 2G (M68AP) NAND
# Safety guarantees:
#   - Invokes idevicerestore with -e -c -x -R (erase restore, strictly excluding NOR and Baseband updates via -x)
#   - Aborts immediately if ANY .bbfw file is found inside CUSTOM_IPSW
#   - Defaults to system /var/run/usbmuxd; requires explicit --ecid <ECID> (or --no-ecid) so wrong devices are never targeted
#
# Usage:
#   ./flash_4.1_rootfs.sh --ecid 0x<YOUR_ECID>
#   ./flash_4.1_rootfs.sh --no-ecid
#   ./flash_4.1_rootfs.sh --ecid 0x<YOUR_ECID> --stop-system-usbmuxd
#   ./flash_4.1_rootfs.sh --probe-only

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
OUT_DIR="${OUT_DIR:-${REPO_ROOT}/out}"
TOOLS_DIR="${TOOLS_DIR:-${REPO_ROOT}/tools/macos}"

CUSTOM_IPSW="${OUT_DIR}/custom_ipsw_4.1_m68ap"
IDEVICERESTORE=""
USBMUXD=""

SYS_USBMUXD_PLIST="/Library/Apple/System/Library/LaunchDaemons/com.apple.usbmuxd.plist"
SYS_DEVIF_PLIST="/Library/Apple/System/Library/PrivateFrameworks/DeviceInterface.framework/Support/com.apple.deviceinterfaced.plist"

PROBE_ONLY=0
STOP_SYSTEM_USBMUXD=0
USE_SYSTEM_USBMUXD=1
EXPLICIT_SYSTEM=0
EXPLICIT_PRIVATE=0
NO_ECID=0
TARGET_ECID=""

usage() {
  echo "Usage: $0 (--ecid <ECID> | --no-ecid) [--system-usbmuxd | --private-usbmuxd | --stop-system-usbmuxd | --root-usbmuxd] [--probe-only]" >&2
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
  echo "Error: device ECID is required (pass --ecid <ECID> from 'tethered_boot.sh' / 'irecovery -q', or --no-ecid to omit -i)." >&2
  usage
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

if [[ "$USE_SYSTEM_USBMUXD" -eq 0 ]]; then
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
  echo "Error: custom IPSW directory not found: $CUSTOM_IPSW (run ./build_all.sh first)" >&2
  exit 1
fi

if find "$CUSTOM_IPSW" -type f -iname "*.bbfw" | grep -q .; then
  echo "SAFETY ABORT: baseband firmware (.bbfw) found inside $CUSTOM_IPSW!" >&2
  exit 1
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
  USBMUX_DIR="$(mktemp -d /tmp/usbmuxd_m68ap.XXXXXX)"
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
      echo "Re-run with --stop-system-usbmuxd." >&2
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

RESTORE_ARGS=(-e -c -x -R -d -d -d -y "$CUSTOM_IPSW")
if [[ -n "$TARGET_ECID" ]]; then
  RESTORE_ARGS=(-i "$TARGET_ECID" "${RESTORE_ARGS[@]}")
  echo "Target ECID:          $TARGET_ECID"
else
  echo "Target ECID:          (none)"
fi

echo "Using idevicerestore: $IDEVICERESTORE"
echo "Target custom IPSW:   $CUSTOM_IPSW"
echo "Running: ${USBMUXD_SOCKET_ADDRESS:+USBMUXD_SOCKET_ADDRESS=$USBMUXD_SOCKET_ADDRESS }$IDEVICERESTORE ${RESTORE_ARGS[*]}"
echo "(NOR and Baseband updates are excluded; existing NAND data will be erased.)"
echo ""

set +e
"$IDEVICERESTORE" "${RESTORE_ARGS[@]}"
RESTORE_RC=$?
set -e

if [[ "$RESTORE_RC" -ne 0 ]]; then
  echo "" >&2
  echo "idevicerestore exited with code $RESTORE_RC." >&2
  if [[ -n "${USBMUX_LOG:-}" && -f "${USBMUX_LOG:-}" ]]; then
    echo "=== Private usbmuxd log ===" >&2
    cat "$USBMUX_LOG" >&2
    echo "===========================" >&2
  fi
  exit "$RESTORE_RC"
fi

echo ""
echo "====================================================================="
echo "RootFS restore complete! Because NOR retains stock 3.1.3 bootloaders:"
echo "1. Re-enter Pwned DFU mode on your iPhone 2G"
echo "2. Boot iOS 4.1 tethered:"
echo "   ${SCRIPT_DIR}/tethered_boot.sh"
echo "====================================================================="

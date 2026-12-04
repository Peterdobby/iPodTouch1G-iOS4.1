#!/usr/bin/env bash
set -euo pipefail

# Lossless tethered boot script for iPhone 2G (M68AP) -> iOS 4.1 (8B117)
# Prerequisite: device must already be in Pwned DFU mode (e.g. via iREB iPhone 2G mode).
# Usage:
#   ./tethered_boot.sh             # Run Pwned DFU check, then load 4.1 DeviceTree + Kernel
#   ./tethered_boot.sh --ramdisk   # Load 4.1 Restore Ramdisk and probe macOS USB enumeration
#   ./tethered_boot.sh --usb-debug # Combine with --ramdisk for verbose USB/PMU kernel logs
#   ./tethered_boot.sh --check     # Only perform Pwned DFU / Recovery preflight check
#   ./tethered_boot.sh --usb-check # Inspect currently attached Apple USB devices on macOS
#   ./tethered_boot.sh --diag      # Compare patched iBSS vs stock iBSS.m68ap.stock.dfu
#   ./tethered_boot.sh --kc PATH   # Tethered boot with a custom kernelcache IMG3

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
OUT_DIR="${OUT_DIR:-${REPO_ROOT}/out}"
TOOLS_DIR="${TOOLS_DIR:-${REPO_ROOT}/tools/macos}"

IBSS="${OUT_DIR}/iBSS.m68ap.pwned.dfu"
IBSS_STOCK="${OUT_DIR}/iBSS.m68ap.stock.dfu"
IBEC="${OUT_DIR}/iBEC.m68ap.4.1.dfu"
DT="${OUT_DIR}/DeviceTree.m68ap.4.1.img3"
KC="${OUT_DIR}/kernelcache.m68ap.4.1.img3"
RD="${OUT_DIR}/ramdisk_4.1_restore.img3"

WITH_RAMDISK=0
USB_DEBUG=0
USB_CHECK_ONLY=0
DIAG_MODE=0
CHECK_ONLY=0

usage() {
  echo "Usage: $0 [--ramdisk] [--usb-debug] [--usb-check] [--check] [--diag] [--kc <path>]"
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --ramdisk)
      WITH_RAMDISK=1
      shift
      ;;
    --usb-debug)
      USB_DEBUG=1
      shift
      ;;
    --usb-check)
      USB_CHECK_ONLY=1
      shift
      ;;
    --diag)
      DIAG_MODE=1
      shift
      ;;
    --check)
      CHECK_ONLY=1
      shift
      ;;
    --kc)
      if [[ $# -lt 2 ]]; then
        echo "Missing path for --kc" >&2
        exit 1
      fi
      KC="$2"
      shift 2
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "Unknown option: $1" >&2
      usage >&2
      exit 1
      ;;
  esac
done

probe_usb_devices() {
  local py_bin=""
  local cand_py
  cand_py="$(command -v python3 2>/dev/null || true)"
  if [[ -n "$cand_py" && "$cand_py" != "/usr/bin/python3" ]] && "$cand_py" -c 'import sys' >/dev/null 2>&1; then
    py_bin="$cand_py"
  fi

  if [[ -n "$py_bin" ]]; then
    "$py_bin" - <<'PY'
import re, shutil, subprocess, sys

pid_labels = {
    0x1222: "WTF Mode",
    0x1227: "DFU Mode",
    0x1281: "Recovery Mode",
    0x1290: "iPhone 2G Normal/Restore Mode",
    0x1292: "iPhone 3G Normal/Restore Mode",
}

def pid_desc(pid):
    if pid in pid_labels:
        return pid_labels[pid]
    if 0x1290 <= pid <= 0x12AF:
        return "iOS Normal/Restore Mode"
    return "Apple USB Device"

ioreg_out = ""
try:
    ioreg_out = subprocess.check_output(
        ["/usr/sbin/ioreg", "-p", "IOUSB", "-l", "-w", "0"],
        text=True,
        stderr=subprocess.DEVNULL,
    )
except Exception:
    ioreg_out = ""

entries = []
cur = None
for line in ioreg_out.splitlines():
    m = re.search(r"\+-o\s+(.+?)\s+<class\s+([^,>]+)", line)
    if m:
        if cur is not None:
            entries.append(cur)
        cur = {"node": m.group(1).strip(), "class": m.group(2).strip()}
        continue
    if cur is None:
        continue
    mv = re.search(r'"idVendor"\s*=\s*(\d+)', line)
    if mv:
        cur["vid"] = int(mv.group(1))
    mp = re.search(r'"idProduct"\s*=\s*(\d+)', line)
    if mp:
        cur["pid"] = int(mp.group(1))
    mn = re.search(r'"USB Product Name"\s*=\s*"([^"]*)"', line)
    if mn:
        cur["name"] = mn.group(1)
    ms = re.search(r'"USB Serial Number"\s*=\s*"([^"]*)"', line)
    if ms:
        cur["serial"] = ms.group(1)
if cur is not None:
    entries.append(cur)

apple_devs = [e for e in entries if e.get("vid") == 1452]
ios_pids = {0x1222, 0x1227, 0x1281} | set(range(0x1290, 0x12B0))
ios_devs = [
    e for e in apple_devs
    if e.get("pid") in ios_pids
    or any(k in (e.get("name", "") + " " + e["node"]).lower() for k in ("iphone", "ipad", "ipod", "apple mobile"))
]

if not ios_devs:
    for e in entries:
        nm = e["node"].lower()
        if any(k in nm for k in ("iphone", "apple mobile")):
            ios_devs.append(e)

restore_detected = False
print("=== macOS USB Probe (ioreg IOUSB) ===")
if ios_devs:
    for d in ios_devs:
        name = d.get("name") or d["node"]
        pid = d.get("pid")
        ser = d.get("serial", "N/A")
        if pid is not None:
            label = pid_desc(pid)
            if 0x1290 <= pid <= 0x12AF:
                restore_detected = True
            print(f"  * {name} | VID=0x05ac PID=0x{pid:04x} ({label}) | Serial={ser}")
        else:
            print(f"  * {name} | (USB properties restricted by sandbox; node present)")
else:
    if apple_devs:
        print("  (No iPhone/iOS device matched; other Apple USB devices on bus:)")
        for d in apple_devs:
            name = d.get("name") or d["node"]
            pid = d.get("pid", 0)
            print(f"  - {name} (PID=0x{pid:04x})")
    else:
        print("  (No iPhone/iOS USB device detected on IOUSB bus)")

if shutil.which("idevice_id"):
    try:
        ids = subprocess.check_output(["idevice_id", "-l"], text=True, stderr=subprocess.DEVNULL).strip()
        if ids:
            print(f"  idevice_id -l: {ids}")
    except Exception:
        pass

sys.exit(10 if restore_detected else 0)
PY
    return $?
  fi

  # Pure ioreg + awk fallback (works on clean macOS without Python / Xcode CLT)
  /usr/sbin/ioreg -p IOUSB -l -w 0 2>/dev/null | /usr/bin/awk '
    function pid_label(p) {
      if (p == 4642) return "WTF Mode"
      if (p == 4647) return "DFU Mode"
      if (p == 4737) return "Recovery Mode"
      if (p == 4752) return "iPhone 2G Normal/Restore Mode"
      if (p == 4754) return "iPhone 3G Normal/Restore Mode"
      if (p >= 4752 && p <= 4783) return "iOS Normal/Restore Mode"
      return "Apple USB Device"
    }
    function is_ios_pid(p) {
      return (p == 4642 || p == 4647 || p == 4737 || (p >= 4752 && p <= 4783))
    }
    function flush_dev(    low, lbl, nm) {
      if (node == "") return
      nm = (pname != "" ? pname : node)
      low = tolower(nm " " node)
      if (vid == 1452) {
        apple_cnt++
        apple_name[apple_cnt] = nm
        apple_pid[apple_cnt] = pid
        if (is_ios_pid(pid) || low ~ /(iphone|ipad|ipod|apple mobile)/) {
          ios_cnt++
          ios_name[ios_cnt] = nm
          ios_pid[ios_cnt] = pid
          ios_has_pid[ios_cnt] = has_pid
          ios_serial[ios_cnt] = (serial != "" ? serial : "N/A")
        }
      } else if (low ~ /(iphone|apple mobile)/) {
        ios_cnt++
        ios_name[ios_cnt] = nm
        ios_pid[ios_cnt] = pid
        ios_has_pid[ios_cnt] = has_pid
        ios_serial[ios_cnt] = (serial != "" ? serial : "N/A")
      }
    }
    /\+-o .*<class / {
      flush_dev()
      line = $0
      sub(/^.*\+-o[[:space:]]+/, "", line)
      sub(/[[:space:]]+<class .*$/, "", line)
      node = line; vid = -1; pid = 0; has_pid = 0; pname = ""; serial = ""
      next
    }
    /"idVendor"[[:space:]]*=[[:space:]]*[0-9]+/ {
      v = $0; sub(/^.*=[[:space:]]*/, "", v); sub(/[^0-9].*$/, "", v)
      vid = v + 0; next
    }
    /"idProduct"[[:space:]]*=[[:space:]]*[0-9]+/ {
      v = $0; sub(/^.*=[[:space:]]*/, "", v); sub(/[^0-9].*$/, "", v)
      pid = v + 0; has_pid = 1; next
    }
    /"USB Product Name"[[:space:]]*=[[:space:]]*"/ {
      v = $0; sub(/^.*=[[:space:]]*"/, "", v); sub(/".*$/, "", v)
      pname = v; next
    }
    /"USB Serial Number"[[:space:]]*=[[:space:]]*"/ {
      v = $0; sub(/^.*=[[:space:]]*"/, "", v); sub(/".*$/, "", v)
      serial = v; next
    }
    END {
      flush_dev()
      restore_detected = 0
      print "=== macOS USB Probe (ioreg IOUSB) ==="
      if (ios_cnt > 0) {
        for (i = 1; i <= ios_cnt; i++) {
          if (ios_has_pid[i]) {
            if (ios_pid[i] >= 4752 && ios_pid[i] <= 4783) restore_detected = 1
            printf "  * %s | VID=0x05ac PID=0x%04x (%s) | Serial=%s\n", ios_name[i], ios_pid[i], pid_label(ios_pid[i]), ios_serial[i]
          } else {
            printf "  * %s | (USB properties restricted by sandbox; node present)\n", ios_name[i]
          }
        }
      } else if (apple_cnt > 0) {
        print "  (No iPhone/iOS device matched; other Apple USB devices on bus:)"
        for (i = 1; i <= apple_cnt; i++) {
          printf "  - %s (PID=0x%04x)\n", apple_name[i], apple_pid[i]
        }
      } else {
        print "  (No iPhone/iOS USB device detected on IOUSB bus)"
      }
      exit (restore_detected ? 10 : 0)
    }
  '
}

if [[ "$USB_CHECK_ONLY" -eq 1 ]]; then
  set +e
  probe_usb_devices
  RC=$?
  set -e
  if [[ "$RC" -eq 10 ]]; then
    echo "=> Normal/Restore Mode USB device detected!"
  fi
  exit 0
fi

for f in "$IBSS" "$IBEC" "$DT" "$KC"; do
  if [[ ! -f "$f" ]]; then
    echo "Missing required file: $f (run ./build_all.sh first)" >&2
    exit 1
  fi
done
if [[ "$DIAG_MODE" -eq 1 && ! -f "$IBSS_STOCK" ]]; then
  echo "Missing required diagnostic file: $IBSS_STOCK" >&2
  exit 1
fi

IRECOVERY=""
for cand in "${TOOLS_DIR}/irecovery" "${SCRIPT_DIR}/irecovery" "$(command -v irecovery 2>/dev/null || true)"; do
  if [[ -n "$cand" && -x "$cand" ]] && "$cand" --help >/dev/null 2>&1; then
    IRECOVERY="$cand"
    break
  fi
done

if [[ -z "$IRECOVERY" ]]; then
  echo "Error: no working 'irecovery' binary found (checked tools/macos/irecovery, PATH)." >&2
  exit 1
fi

echo "Using irecovery: $IRECOVERY"
echo "=== Device Info ==="
QUERY_OUT="$("$IRECOVERY" -q 2>&1 || true)"
echo "$QUERY_OUT"
echo "==================="

if [[ -z "$QUERY_OUT" || "$QUERY_OUT" != *"CPID:"* ]]; then
  echo "Error: No iOS device detected in DFU/Recovery mode." >&2
  exit 1
fi

if [[ "$QUERY_OUT" != *"CPID: 0x8900"* || "$QUERY_OUT" != *"MODEL: m68ap"* ]]; then
  echo "Error: Safety check failed — expected iPhone 2G (CPID: 0x8900, MODEL: m68ap)." >&2
  exit 1
fi

MODE="$("$IRECOVERY" -m 2>&1 || true)"
echo "Detected device mode: ${MODE:-unknown}"

if [[ "$DIAG_MODE" -eq 1 ]]; then
  if [[ "$MODE" == *"WTF"* ]]; then
    echo "[DIAG] Device is in WTF Mode (0x1222), not DFU Mode (0x1227)."
    exit 0
  elif [[ "$MODE" == *"Recovery"* ]]; then
    echo "[DIAG] Device is already in Recovery Mode."
    exit 0
  elif [[ "$MODE" != *"DFU"* ]]; then
    echo "[DIAG] Error: device is not in DFU/WTF/Recovery mode (mode: ${MODE:-none})." >&2
    exit 1
  fi

  echo "[DIAG 1/2] Sending patched iBSS with verbose logs ($IBSS)..."
  set +e
  "$IRECOVERY" -v -f "$IBSS"
  RC_PATCHED=$?
  set -e
  echo "[DIAG 1/2] irecovery exit code: $RC_PATCHED"
  sleep 3

  MODE_AFTER_PATCHED="$("$IRECOVERY" -m 2>&1 || true)"
  echo "[DIAG 1/2] Device mode after patched iBSS: ${MODE_AFTER_PATCHED:-unknown}"
  if [[ "$MODE_AFTER_PATCHED" == *"Recovery"* ]]; then
    echo "[DIAG RESULT] Patched iBSS succeeded and entered Recovery Mode!"
    "$IRECOVERY" -q 2>&1 || true
    exit 0
  fi

  echo "[DIAG 2/2] Patched iBSS stayed in DFU. Sending stock Apple-signed iBSS with verbose logs ($IBSS_STOCK)..."
  set +e
  "$IRECOVERY" -v -f "$IBSS_STOCK"
  RC_STOCK=$?
  set -e
  echo "[DIAG 2/2] irecovery exit code: $RC_STOCK"
  sleep 3

  MODE_AFTER_STOCK="$("$IRECOVERY" -m 2>&1 || true)"
  echo "[DIAG 2/2] Device mode after stock iBSS: ${MODE_AFTER_STOCK:-unknown}"
  echo "=== Device Info After Diagnostic ==="
  "$IRECOVERY" -q 2>&1 || true
  echo "===================================="

  if [[ "$MODE_AFTER_STOCK" == *"Recovery"* ]]; then
    echo "[DIAG CONCLUSION] Stock iBSS entered Recovery Mode while patched iBSS did NOT (bootloader still enforcing IMG3 signatures)."
  else
    echo "[DIAG CONCLUSION] Stock Apple-signed iBSS ALSO stayed in DFU Mode."
  fi
  exit 0
fi

echo "[0/5] Running Pwned DFU / Pwned Recovery preflight check..."
IBEC_LOADED=0

if [[ "$MODE" == *"WTF"* ]]; then
  echo "[FAIL] Device is in raw WTF mode (0x1222), NOT Pwned DFU." >&2
  exit 1
elif [[ "$MODE" == *"DFU"* ]]; then
  if printf '%s\n' "$QUERY_OUT" | grep -q "PWND:"; then
    echo "[OK] Pwned DFU tag detected in USB serial."
  else
    echo "[INFO] No USB PWND tag (legacy S5L8900 tools like iREB/redsn0w often omit it); probing Pwned DFU with patched iBSS..."
  fi

  echo "[1/5] Sending in-place patched iBSS ($IBSS)..."
  set +e
  "$IRECOVERY" -v -f "$IBSS"
  RC_IBSS=$?
  set -e
  echo "irecovery -v -f exit code: $RC_IBSS"
  sleep 3

  MODE_AFTER="$("$IRECOVERY" -m 2>&1 || true)"
  echo "Device mode after iBSS: ${MODE_AFTER:-unknown}"
  if [[ "$MODE_AFTER" != *"Recovery"* ]]; then
    echo "[FAIL] Pwned DFU check FAILED: device stayed in DFU Mode after patched iBSS." >&2
    echo "Please enter genuine Pwned DFU first (e.g. iREB iPhone 2G mode), or run '${SCRIPT_DIR}/$(basename "$0") --diag' to verify." >&2
    exit 1
  fi
  echo "[OK] Pwned DFU check PASSED: patched iBSS booted into Recovery Mode."
  if [[ "$CHECK_ONLY" -eq 1 ]]; then
    echo "[CHECK] Preflight complete (--check specified); exiting cleanly."
    exit 0
  fi
elif [[ "$MODE" == *"Recovery"* ]]; then
  echo "[INFO] Device is already in Recovery Mode; probing whether current iBSS/iBoot accepts unsigned iBEC..."
  "$IRECOVERY" -c "setenv pwn_probe 1" || true
  echo "[2/5] Sending patched iBEC ($IBEC) and jumping with 'go'..."
  "$IRECOVERY" -v -f "$IBEC"
  "$IRECOVERY" -c "go"
  sleep 3

  PROBE_VAL="$("$IRECOVERY" -c "getenv pwn_probe" 2>&1 || true)"
  if [[ "$PROBE_VAL" == *"1"* ]]; then
    echo "[FAIL] Pwned Recovery check FAILED: unsigned iBEC was rejected. Reboot into Pwned DFU first." >&2
    exit 1
  fi

  MODE_AFTER_IBEC="$("$IRECOVERY" -m 2>&1 || true)"
  if [[ "$MODE_AFTER_IBEC" != *"Recovery"* ]]; then
    echo "[FAIL] Pwned Recovery check FAILED: device left Recovery Mode unexpectedly (${MODE_AFTER_IBEC:-unknown})." >&2
    exit 1
  fi
  echo "[OK] Pwned Recovery check PASSED: patched iBEC is running."
  IBEC_LOADED=1
  if [[ "$CHECK_ONLY" -eq 1 ]]; then
    echo "[CHECK] Preflight complete (--check specified); exiting cleanly."
    exit 0
  fi
else
  echo "Error: device is neither in DFU, WTF, nor Recovery mode (mode: ${MODE:-none})." >&2
  exit 1
fi

if [[ "$IBEC_LOADED" -eq 0 ]]; then
  echo "[2/5] Sending patched iBEC ($IBEC) and jumping with 'go'..."
  "$IRECOVERY" -v -f "$IBEC"
  "$IRECOVERY" -c "go"
  sleep 3
fi

FINAL_MODE="$("$IRECOVERY" -m 2>&1 || true)"
if [[ "$FINAL_MODE" != *"Recovery"* ]]; then
  echo "Error: device did NOT stay in Recovery Mode after iBEC (current mode: ${FINAL_MODE:-unknown})." >&2
  "$IRECOVERY" -q 2>&1 || true
  exit 1
fi

echo "[3/5] Setting verbose boot-args and loading hybrid DeviceTree ($DT)..."
if [[ "$WITH_RAMDISK" -eq 1 ]]; then
  if [[ "$USB_DEBUG" -eq 1 ]]; then
    "$IRECOVERY" -c "setenv boot-args rd=md0 -v debug=0x14e amfi=0xff pmu-debug=1 usb-device-debug=1 debug-usb=0x1"
  else
    "$IRECOVERY" -c "setenv boot-args -v debug=0x14e amfi=0xff"
  fi
else
  if [[ "$USB_DEBUG" -eq 1 ]]; then
    "$IRECOVERY" -c "setenv boot-args -v debug=0x14e amfi_get_out_of_my_way=1 cs_enforcement_disable=1 pmu-debug=1 usb-device-debug=1 debug-usb=0x1"
  else
    "$IRECOVERY" -c "setenv boot-args -v debug=0x14e amfi_get_out_of_my_way=1 cs_enforcement_disable=1"
  fi
fi
"$IRECOVERY" -f "$DT"
"$IRECOVERY" -c "devicetree"

if [[ "$WITH_RAMDISK" -eq 1 ]]; then
  if [[ ! -f "$RD" ]]; then
    echo "Missing ramdisk file: $RD" >&2
    exit 1
  fi
  echo "[4/5] Loading 4.1 Restore Ramdisk ($RD)..."
  if [[ "$USB_DEBUG" -eq 1 ]]; then
    "$IRECOVERY" -c "setenv boot-args rd=md0 -v debug=0x14e amfi=0xff pmu-debug=1 usb-device-debug=1 debug-usb=0x1"
  else
    "$IRECOVERY" -c "setenv boot-args rd=md0 -v debug=0x14e amfi=0xff"
  fi
  "$IRECOVERY" -f "$RD"
  "$IRECOVERY" -c "ramdisk"
else
  echo "[4/5] Skipping ramdisk (booting rootfs on NAND)..."
fi

echo "[5/5] Loading 4.1 Kernelcache ($KC) and executing bootx..."
"$IRECOVERY" -f "$KC"
"$IRECOVERY" -c "bootx"

echo "Done! Observe verbose kernel boot logs on the iPhone 2G screen."

if [[ "$WITH_RAMDISK" -eq 1 ]]; then
  echo ""
  echo "Waiting up to 30s for Restore Mode USB enumeration (0x05ac:0x1290)..."
  USB_ENUM_OK=0
  for i in 1 2 3 4 5 6 7 8 9 10; do
    sleep 3
    echo "--- USB poll ${i}/10 (${i}x3s) ---"
    set +e
    probe_usb_devices
    PROBE_RC=$?
    set -e
    if [[ "$PROBE_RC" -eq 10 ]]; then
      USB_ENUM_OK=1
      echo ""
      echo "[OK] Restore Mode USB enumerated cleanly! Run ${SCRIPT_DIR}/flash_4.1_rootfs.sh --ecid <YOUR_ECID> to flash RootFS."
      break
    fi
  done
  if [[ "$USB_ENUM_OK" -eq 0 ]]; then
    echo ""
    echo "[WARN] Restore/Normal USB PID (0x1290/0x1292) did not appear within 30s."
    echo "Diagnostic hints:"
    echo "  1. Try unplugging and re-plugging the 30-pin USB cable ONCE while the Ramdisk stays running, then run:"
    echo "     ${SCRIPT_DIR}/$(basename "$0") --usb-check"
    echo "  2. If still absent, reboot into Pwned DFU and run with USB debug logs:"
    echo "     ${SCRIPT_DIR}/$(basename "$0") --ramdisk --usb-debug"
  fi
fi

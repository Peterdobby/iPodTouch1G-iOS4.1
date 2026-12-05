#!/usr/bin/env bash
set -euo pipefail

# Lossless tethered boot, native macOS Pwnage 2.0 (WTF -> Pwned DFU), and ramdisk loader
# for iPod touch 1G (iPod1,1 / N45AP / S5L8900) -> iOS 4.1 (8B117)
# Never writes to NOR or NAND (never calls saveenv).
#
# Usage:
#   ./scripts/tethered_boot.sh --pwn       # Pause macOS Finder agents, wait for WTF (0x1222), send Pwnage 2.0 -> Pwned DFU
#   ./scripts/tethered_boot.sh --check     # Verify Pwned DFU / Recovery (auto-pwns if in WTF) & print ECID
#   ./scripts/tethered_boot.sh --ramdisk   # Load 4.1 Restore Ramdisk (auto-pwns if in WTF) and poll for PID=0x1291
#   ./scripts/tethered_boot.sh             # Tethered boot iOS 4.1 from NAND (auto-pwns if in WTF)
#   ./scripts/tethered_boot.sh --usb-debug # Combine with --ramdisk or NAND boot for verbose USB/PMU logs
#   ./scripts/tethered_boot.sh --usb-check # Inspect currently attached Apple USB devices on macOS
#   ./scripts/tethered_boot.sh --diag      # Compare patched iBSS vs stock iBSS.n45ap.stock.dfu
#   ./scripts/tethered_boot.sh --kc PATH   # Tethered boot with a custom kernelcache IMG3
#   ./scripts/tethered_boot.sh --dry-run   # Verify files and print command sequence without touching USB

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
OUT_DIR="${OUT_DIR:-${REPO_ROOT}/out}"
TOOLS_DIR="${TOOLS_DIR:-${REPO_ROOT}/tools/macos}"

WTF_PWNED="${OUT_DIR}/WTF.s5l8900xall.pwned.dfu"
IBSS="${OUT_DIR}/iBSS.n45ap.4.1.dfu"
IBSS_STOCK="${OUT_DIR}/iBSS.n45ap.stock.dfu"
IBEC="${OUT_DIR}/iBEC.n45ap.4.1.dfu"
DT="${OUT_DIR}/DeviceTree.n45ap.4.1.img3"
KC="${OUT_DIR}/kernelcache.n45ap.4.1.img3"
KC_JB="${OUT_DIR}/kernelcache.n45ap.4.1.jb.img3"
RD="${OUT_DIR}/ramdisk.n45ap.4.1.img3"

PWN_ONLY=0
WITH_RAMDISK=0
USE_JB=0
USB_DEBUG=0
USB_CHECK_ONLY=0
DIAG_MODE=0
CHECK_ONLY=0
DRY_RUN=0
FINDER_PAUSED=0

usage() {
  echo "Usage: $0 [--pwn] [--check] [--ramdisk] [--jb] [--usb-debug] [--usb-check] [--diag] [--kc <path>] [--dry-run]"
}

pause_finder_agents() {
  # Modeled after Legacy-iOS-Kit: suspend macOS Finder device agents so they do not
  # upload stock Apple WTF to 0x1222 and kick S5L8900 into unpwned DFU.
  killall -STOP AMPDevicesAgent AMPDeviceDiscoveryAgent MobileDeviceUpdater 2>/dev/null || true
  FINDER_PAUSED=1
}

resume_finder_agents() {
  if [[ "${KEEP_FINDER_PAUSED:-0}" -eq 1 ]]; then
    return 0
  fi
  if [[ "$FINDER_PAUSED" -eq 1 ]]; then
    killall -CONT AMPDevicesAgent AMPDeviceDiscoveryAgent MobileDeviceUpdater 2>/dev/null || true
    FINDER_PAUSED=0
  fi
}
trap resume_finder_agents EXIT

while [[ $# -gt 0 ]]; do
  case "$1" in
    --pwn)
      PWN_ONLY=1
      shift
      ;;
    --ramdisk)
      WITH_RAMDISK=1
      shift
      ;;
    --jb|--jailbreak)
      USE_JB=1
      KC="$KC_JB"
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
    --dry-run)
      DRY_RUN=1
      shift
      ;;
    --kc)
      if [[ $# -lt 2 || -z "$2" ]]; then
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
  for cand_py in "${REPO_ROOT}/.venv/bin/python" "$(command -v python3 2>/dev/null || true)"; do
    if [[ -n "$cand_py" && -x "$cand_py" && "$cand_py" != "/usr/bin/python3" ]] && "$cand_py" -c 'import sys' >/dev/null 2>&1; then
      py_bin="$cand_py"
      break
    fi
  done

  if [[ -n "$py_bin" ]]; then
    "$py_bin" - "$TOOLS_DIR" <<'PY'
import os, re, shutil, subprocess, sys

tools_dir = sys.argv[1] if len(sys.argv) > 1 else ""

pid_labels = {
    0x1222: "WTF Mode",
    0x1227: "DFU Mode",
    0x1281: "Recovery Mode",
    0x1290: "iPhone 2G Normal/Restore Mode",
    0x1291: "iPod touch 1G Normal/Restore Mode",
    0x1292: "iPhone 3G Normal/Restore Mode",
    0x1293: "iPod touch 2G Normal/Restore Mode",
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
    or any(k in (e.get("name", "") + " " + e["node"]).lower() for k in ("ipod", "iphone", "ipad", "apple mobile"))
]

if not ios_devs:
    for e in entries:
        nm = e["node"].lower()
        if any(k in nm for k in ("ipod", "iphone", "apple mobile")):
            ios_devs.append(e)

n45_restore_detected = False
other_restore_detected = False
print("=== macOS USB Probe (ioreg IOUSB) ===")
if ios_devs:
    for d in ios_devs:
        name = d.get("name") or d["node"]
        pid = d.get("pid")
        ser = d.get("serial", "N/A")
        if pid is not None:
            label = pid_desc(pid)
            if pid == 0x1291:
                n45_restore_detected = True
            elif 0x1290 <= pid <= 0x12AF:
                other_restore_detected = True
            print(f"  * {name} | VID=0x05ac PID=0x{pid:04x} ({label}) | Serial={ser}")
        else:
            print(f"  * {name} | (USB properties restricted by sandbox; node present)")
else:
    if apple_devs:
        print("  (No iPod/iOS device matched; other Apple USB devices on bus:)")
        for d in apple_devs:
            name = d.get("name") or d["node"]
            pid = d.get("pid", 0)
            print(f"  - {name} (PID=0x{pid:04x})")
    else:
        print("  (No iPod/iOS USB device detected on IOUSB bus)")

if shutil.which("idevice_id"):
    try:
        ids = subprocess.check_output(["idevice_id", "-l"], text=True, stderr=subprocess.DEVNULL).strip()
        if ids:
            print(f"  idevice_id -l: {ids}")
    except Exception:
        pass
else:
    info_bin = os.path.join(tools_dir, "ideviceinfo")
    if os.path.isfile(info_bin) and os.access(info_bin, os.X_OK):
        try:
            res = subprocess.run([info_bin, "-k", "ProductType"], capture_output=True, text=True, timeout=2)
            if res.returncode == 0 and res.stdout.strip():
                print(f"  ideviceinfo ProductType: {res.stdout.strip()}")
        except Exception:
            pass

if n45_restore_detected:
    sys.exit(10)
if other_restore_detected:
    sys.exit(11)
sys.exit(0)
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
      if (p == 4753) return "iPod touch 1G Normal/Restore Mode"
      if (p == 4754) return "iPhone 3G Normal/Restore Mode"
      if (p == 4755) return "iPod touch 2G Normal/Restore Mode"
      if (p >= 4752 && p <= 4783) return "iOS Normal/Restore Mode"
      return "Apple USB Device"
    }
    function is_ios_pid(p) {
      return (p == 4642 || p == 4647 || p == 4737 || (p >= 4752 && p <= 4783))
    }
    function flush_dev(    low, nm) {
      if (node == "") return
      nm = (pname != "" ? pname : node)
      low = tolower(nm " " node)
      if (vid == 1452) {
        apple_cnt++
        apple_name[apple_cnt] = nm
        apple_pid[apple_cnt] = pid
        if (is_ios_pid(pid) || low ~ /(ipod|iphone|ipad|apple mobile)/) {
          ios_cnt++
          ios_name[ios_cnt] = nm
          ios_pid[ios_cnt] = pid
          ios_has_pid[ios_cnt] = has_pid
          ios_serial[ios_cnt] = (serial != "" ? serial : "N/A")
        }
      } else if (low ~ /(ipod|iphone|apple mobile)/) {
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
      n45_detected = 0
      other_detected = 0
      print "=== macOS USB Probe (ioreg IOUSB) ==="
      if (ios_cnt > 0) {
        for (i = 1; i <= ios_cnt; i++) {
          if (ios_has_pid[i]) {
            if (ios_pid[i] == 4753) n45_detected = 1
            else if (ios_pid[i] >= 4752 && ios_pid[i] <= 4783) other_detected = 1
            printf "  * %s | VID=0x05ac PID=0x%04x (%s) | Serial=%s\n", ios_name[i], ios_pid[i], pid_label(ios_pid[i]), ios_serial[i]
          } else {
            printf "  * %s | (USB properties restricted by sandbox; node present)\n", ios_name[i]
          }
        }
      } else if (apple_cnt > 0) {
        print "  (No iPod/iOS device matched; other Apple USB devices on bus:)"
        for (i = 1; i <= apple_cnt; i++) {
          printf "  - %s (PID=0x%04x)\n", apple_name[i], apple_pid[i]
        }
      } else {
        print "  (No iPod/iOS USB device detected on IOUSB bus)"
      }
      if (n45_detected) exit 10
      if (other_detected) exit 11
      exit 0
    }
  '
}

if [[ "$USB_CHECK_ONLY" -eq 1 ]]; then
  set +e
  probe_usb_devices
  RC=$?
  set -e
  if [[ "$RC" -eq 10 ]]; then
    echo "=> iPod touch 1G (N45AP, PID=0x1291) Normal/Restore Mode USB device detected!"
  elif [[ "$RC" -eq 11 ]]; then
    echo "=> Another iOS Normal/Restore Mode device detected (NOT iPod touch 1G PID=0x1291)."
  fi
  exit 0
fi

if [[ "$PWN_ONLY" -eq 1 ]]; then
  if [[ ! -f "$WTF_PWNED" ]]; then
    echo "Missing Pwnage 2.0 WTF payload: $WTF_PWNED (run .venv/bin/python scripts/build_n45_ipsw.py first)" >&2
    exit 1
  fi
else
  for f in "$IBSS" "$IBEC" "$DT" "$KC"; do
    if [[ ! -f "$f" ]]; then
      echo "Missing required file: $f (run ./build_all.sh first)" >&2
      exit 1
    fi
  done
  if [[ "$WITH_RAMDISK" -eq 1 && ! -f "$RD" ]]; then
    echo "Missing required ramdisk file: $RD (run ./build_all.sh first)" >&2
    exit 1
  fi
  if [[ "$DIAG_MODE" -eq 1 && ! -f "$IBSS_STOCK" ]]; then
    echo "Missing required diagnostic file: $IBSS_STOCK" >&2
    exit 1
  fi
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

if [[ "$WITH_RAMDISK" -eq 1 ]]; then
  BOOT_ARGS="rd=md0 -v debug=0x14e amfi=0xff"
else
  BOOT_ARGS="-v debug=0x14e amfi=0xff amfi_get_out_of_my_way=1 cs_enforcement_disable=1"
fi
if [[ "$USB_DEBUG" -eq 1 ]]; then
  BOOT_ARGS="${BOOT_ARGS} pmu-debug=1 usb-device-debug=1 debug-usb=0x1"
fi

if [[ "$DRY_RUN" -eq 1 ]]; then
  echo "=== Dry-Run Plan (iPod touch 1G / iPod1,1 / N45AP / CPID=0x8900 / BDID=0x02) ==="
  echo "Using irecovery: $IRECOVERY"
  if [[ "$PWN_ONLY" -eq 1 ]]; then
    echo "Mode: Native macOS S5L8900 Pwnage 2.0 (WTF 0x1222 -> Pwned DFU 0x1227)"
    echo "  1. Pause Finder agents: killall -STOP AMPDevicesAgent AMPDeviceDiscoveryAgent MobileDeviceUpdater"
    echo "  2. Wait for WTF Mode (0x1222) and send: \"$IRECOVERY\" -v -f \"$WTF_PWNED\""
    echo "  3. Wait for DFU Mode (0x1227) and verify: SRTG=iBoot-636.66.3x, CPID=0x8900, BDID=0x02 (n45ap)"
    echo "  4. Resume Finder agents on exit: killall -CONT ..."
  else
    echo "Mode: $( [[ "$WITH_RAMDISK" -eq 1 ]] && echo "Restore Ramdisk (PID=0x1291)" || echo "NAND Tethered Boot" )"
    echo "  0. (If in WTF Mode 0x1222) Auto-pwn via \"$IRECOVERY\" -v -f \"$WTF_PWNED\" -> SRTG=iBoot-636.66.3x"
    echo "  1. \"$IRECOVERY\" -v -f \"$IBSS\""
    echo "  2. \"$IRECOVERY\" -v -f \"$IBEC\""
    echo "  3. \"$IRECOVERY\" -c \"go\""
    echo "  4. \"$IRECOVERY\" -c \"setenv boot-args ${BOOT_ARGS}\""
    echo "  5. \"$IRECOVERY\" -f \"$DT\""
    echo "  6. \"$IRECOVERY\" -c \"devicetree\""
    if [[ "$WITH_RAMDISK" -eq 1 ]]; then
      echo "  7. \"$IRECOVERY\" -f \"$RD\""
      echo "  8. \"$IRECOVERY\" -c \"ramdisk\""
      echo "  9. \"$IRECOVERY\" -f \"$KC\""
      echo " 10. \"$IRECOVERY\" -c \"bootx\""
    else
      echo "  7. \"$IRECOVERY\" -f \"$KC\""
      echo "  8. \"$IRECOVERY\" -c \"bootx\""
    fi
  fi
  echo "Dry-run complete (no USB access performed)."
  exit 0
fi

verify_n45_target() {
  if [[ -z "$QUERY_OUT" || "$QUERY_OUT" != *"CPID:"* ]]; then
    echo "Error: No iOS/iPod device detected in DFU/Recovery mode." >&2
    exit 1
  fi
  if [[ "$QUERY_OUT" != *"CPID: 0x8900"* ]]; then
    echo "Error: Safety check failed — expected S5L8900 (CPID: 0x8900)." >&2
    exit 1
  fi
  if [[ "$QUERY_OUT" != *"MODEL: n45ap"* && "$QUERY_OUT" != *"BDID: 0x02"* && "$QUERY_OUT" != *"BDID: 0x2"* ]]; then
    echo "Error: Safety check failed — expected iPod touch 1G (CPID: 0x8900, BDID: 0x02, MODEL: n45ap)." >&2
    echo "Refusing to send N45AP 96 KiB bootloaders to a non-N45 device." >&2
    exit 1
  fi
  DETECTED_ECID="$(printf '%s\n' "$QUERY_OUT" | awk '/^ECID:/ {print $2; exit}')"
  if [[ -n "$DETECTED_ECID" ]]; then
    echo "Detected ECID: ${DETECTED_ECID}"
  fi
}

pwn_s5l8900_from_wtf() {
  if [[ ! -f "$WTF_PWNED" ]]; then
    echo "Error: missing Pwnage 2.0 WTF payload: $WTF_PWNED" >&2
    echo "Run '.venv/bin/python scripts/build_n45_ipsw.py' to generate it." >&2
    exit 1
  fi
  pause_finder_agents
  echo "[PWN] Sending Pwnage 2.0 patched WTF.s5l8900xall ($WTF_PWNED)..."
  "$IRECOVERY" -v -f "$WTF_PWNED"
  echo "* Tip (S5L8900 on macOS): If DFU fails to enumerate, switch to a simple USB-C-to-USB-A dongle instead of a multi-port dock/hub."
  echo "[PWN] Waiting up to 20s for Pwned DFU Mode (0x1227)..."

  local found_dfu=0
  local i m q
  for i in $(seq 1 20); do
    sleep 1
    m="$("$IRECOVERY" -m 2>/dev/null || true)"
    if [[ "$m" == *"DFU"* && "$m" != *"WTF"* ]]; then
      q="$("$IRECOVERY" -q 2>/dev/null || true)"
      if [[ "$q" == *"CPID:"* ]]; then
        MODE="$m"
        QUERY_OUT="$q"
        found_dfu=1
        break
      fi
    fi
  done

  if [[ "$found_dfu" -ne 1 ]]; then
    echo "[FAIL] Timed out waiting for DFU Mode (0x1227) after sending patched WTF." >&2
    echo "Try unplugging/replugging once or switching to a simple USB-C-to-USB-A adapter, then re-run '$0 --pwn'." >&2
    exit 1
  fi

  echo "=== Device Info After Pwnage 2.0 ==="
  echo "$QUERY_OUT"
  echo "===================================="
  local srtg
  srtg="$(printf '%s\n' "$QUERY_OUT" | awk '/^SRTG:/ {print $2; exit}')"
  if [[ "$srtg" == "iBoot-636.66.3x" ]]; then
    echo "[OK] Pwnage 2.0 succeeded! Device is in Pwned DFU (SRTG: ${srtg})."
  else
    echo "[FAIL] Device entered DFU Mode but SRTG is '${srtg:-unknown}' (expected 'iBoot-636.66.3x')." >&2
    echo "macOS Finder may have sent stock WTF before --pwn ran. Keep --pwn running, force-restart (Power + Home 10s), and re-enter WTF Mode." >&2
    exit 1
  fi
}

echo "Using irecovery: $IRECOVERY"

if [[ "$PWN_ONLY" -eq 1 ]]; then
  echo "[PWN] Pausing macOS Finder device agents (AMPDevicesAgent / AMPDeviceDiscoveryAgent / MobileDeviceUpdater)..."
  echo "[PWN] They will be resumed automatically when this script exits."
  pause_finder_agents

  MODE="$("$IRECOVERY" -m 2>/dev/null || true)"
  QUERY_OUT="$("$IRECOVERY" -q 2>/dev/null || true)"
  SRTG="$(printf '%s\n' "$QUERY_OUT" | awk '/^SRTG:/ {print $2; exit}')"

  if [[ "$MODE" == *"DFU"* && "$MODE" != *"WTF"* && "$SRTG" == "iBoot-636.66.3x" ]]; then
    echo "=== Device Info ==="
    echo "$QUERY_OUT"
    echo "==================="
    echo "[OK] Device is ALREADY in Pwned DFU (Pwnage 2.0, SRTG: ${SRTG})!"
    verify_n45_target
    exit 0
  fi

  if [[ "$MODE" != *"WTF"* ]]; then
    if [[ "$MODE" == *"DFU"* ]]; then
      echo "[WARN] S5L8900 is currently in normal unpwned DFU (SRTG: ${SRTG:-unknown}). WTF Mode (0x1222) is required!"
    else
      echo "[INFO] No device in WTF Mode (0x1222) yet (current mode: ${MODE:-none})."
    fi
    echo ""
    echo "While Finder agents are paused, put your iPod touch 1G into WTF/DFU Mode NOW:"
    echo "  1. Hold Power (Top) + Home together for ~10 seconds until the screen turns black (hold 2s more)."
    echo "  2. Release Power (Top), keep holding Home for ~10 seconds until WTF Mode (0x1222) is detected."
    echo "  * Tip: On macOS, connect S5L8900 via a simple USB-C-to-USB-A dongle rather than a multi-port dock."
    echo ""
    echo "Waiting up to 60s for WTF Mode (0x1222)..."

    FOUND_WTF=0
    for i in $(seq 1 60); do
      pause_finder_agents
      MODE="$("$IRECOVERY" -m 2>/dev/null || true)"
      if [[ "$MODE" == *"WTF"* ]]; then
        echo "[OK] Detected WTF Mode (0x1222) at ${i}s!"
        FOUND_WTF=1
        break
      elif [[ "$MODE" == *"DFU"* ]]; then
        QUERY_OUT="$("$IRECOVERY" -q 2>/dev/null || true)"
        SRTG="$(printf '%s\n' "$QUERY_OUT" | awk '/^SRTG:/ {print $2; exit}')"
        if [[ "$SRTG" == "iBoot-636.66.3x" ]]; then
          echo "[OK] Detected Pwned DFU (SRTG: ${SRTG}) at ${i}s!"
          verify_n45_target
          exit 0
        fi
      fi
      sleep 1
    done

    if [[ "$FOUND_WTF" -ne 1 ]]; then
      echo "[FAIL] Timed out waiting for WTF Mode (0x1222)." >&2
      exit 1
    fi
  fi

  pwn_s5l8900_from_wtf
  verify_n45_target
  echo ""
  echo "Ready! Next steps:"
  echo "  * Verify patched iBSS preflight:  ${SCRIPT_DIR}/$(basename "$0") --check"
  echo "  * Boot 4.1 Restore Ramdisk:       ${SCRIPT_DIR}/$(basename "$0") --ramdisk"
  echo "  * Tethered boot installed 4.1:    ${SCRIPT_DIR}/$(basename "$0")"
  exit 0
fi

MODE="$("$IRECOVERY" -m 2>&1 || true)"
QUERY_OUT="$("$IRECOVERY" -q 2>&1 || true)"
echo "=== Device Info ==="
echo "$QUERY_OUT"
echo "==================="
echo "Detected device mode: ${MODE:-unknown}"

if [[ "$MODE" == *"WTF"* ]]; then
  if [[ "$DIAG_MODE" -eq 1 ]]; then
    echo "[DIAG] Device is in WTF Mode (0x1222), not DFU Mode (0x1227)."
    echo "[DIAG] Run '$0 --pwn' to enter Pwned DFU (Pwnage 2.0) directly on macOS."
    exit 0
  fi
  echo "[INFO] Detected S5L8900 in WTF Mode (0x1222) — running native macOS Pwnage 2.0 automatically..."
  pwn_s5l8900_from_wtf
fi

DETECTED_ECID=""
verify_n45_target

if [[ "$DIAG_MODE" -eq 1 ]]; then
  if [[ "$MODE" == *"Recovery"* ]]; then
    echo "[DIAG] Device is already in Recovery Mode."
    exit 0
  elif [[ "$MODE" != *"DFU"* ]]; then
    echo "[DIAG] Error: device is not in DFU/WTF/Recovery mode (mode: ${MODE:-none})." >&2
    exit 1
  fi

  echo "[DIAG 1/2] Sending patched N45AP iBSS with verbose logs ($IBSS)..."
  set +e
  "$IRECOVERY" -v -f "$IBSS"
  RC_PATCHED=$?
  set -e
  echo "[DIAG 1/2] irecovery exit code: $RC_PATCHED"
  sleep 3

  MODE_AFTER_PATCHED="$("$IRECOVERY" -m 2>&1 || true)"
  echo "[DIAG 1/2] Device mode after patched iBSS: ${MODE_AFTER_PATCHED:-unknown}"
  if [[ "$MODE_AFTER_PATCHED" == *"Recovery"* ]]; then
    echo "[DIAG RESULT] Patched N45AP iBSS succeeded and entered Recovery Mode!"
    "$IRECOVERY" -q 2>&1 || true
    exit 0
  fi

  echo "[DIAG 2/2] Patched iBSS stayed in DFU. Sending stock Apple-signed N45AP iBSS ($IBSS_STOCK)..."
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
    echo "Run '$0 --pwn' while entering WTF Mode (0x1222) on macOS to apply Pwnage 2.0."
  else
    echo "[DIAG CONCLUSION] Stock Apple-signed iBSS ALSO stayed in DFU Mode (check USB cable/dongle/DFU state)."
  fi
  exit 0
fi

echo "[0/5] Running Pwned DFU / Pwned Recovery preflight check (iPod1,1 / N45AP)..."
IBEC_LOADED=0

if [[ "$MODE" == *"DFU"* ]]; then
  SRTG="$(printf '%s\n' "$QUERY_OUT" | awk '/^SRTG:/ {print $2; exit}')"
  if [[ "$SRTG" == "iBoot-636.66.3x" ]]; then
    echo "[OK] Pwnage 2.0 Pwned DFU confirmed (SRTG: ${SRTG})."
  elif printf '%s\n' "$QUERY_OUT" | grep -q "PWND:"; then
    echo "[OK] Pwned DFU tag detected in USB serial."
  else
    echo "[INFO] No Pwnage 2.0 SRTG/PWND tag (SRTG=${SRTG:-unknown}); probing Pwned DFU with patched N45AP iBSS..."
  fi

  echo "[1/5] Sending in-place patched N45AP iBSS ($IBSS)..."
  set +e
  "$IRECOVERY" -v -f "$IBSS"
  RC_IBSS=$?
  set -e
  echo "irecovery -v -f exit code: $RC_IBSS"
  sleep 3

  MODE_AFTER="$("$IRECOVERY" -m 2>&1 || true)"
  echo "Device mode after iBSS: ${MODE_AFTER:-unknown}"
  if [[ "$MODE_AFTER" != *"Recovery"* ]]; then
    echo "[FAIL] Pwned DFU check FAILED: device stayed in DFU Mode after patched N45AP iBSS." >&2
    echo "Run '${SCRIPT_DIR}/$(basename "$0") --pwn' on macOS to enter Pwned DFU from WTF Mode (0x1222), or '--diag' to inspect." >&2
    exit 1
  fi
  echo "[OK] Pwned DFU check PASSED: patched N45AP iBSS booted into Recovery Mode."
  if [[ "$CHECK_ONLY" -eq 1 ]]; then
    if [[ -n "$DETECTED_ECID" ]]; then
      echo "[CHECK] Save this ECID for Step 3 flashing: --ecid ${DETECTED_ECID}"
    fi
    echo "[CHECK] Preflight complete (--check specified); exiting cleanly."
    exit 0
  fi
elif [[ "$MODE" == *"Recovery"* ]]; then
  echo "[INFO] Device is already in Recovery Mode; probing whether current iBSS/iBoot accepts unsigned N45AP iBEC..."
  "$IRECOVERY" -c "setenv pwn_probe 1" || true
  echo "[2/5] Sending patched N45AP iBEC ($IBEC) and jumping with 'go'..."
  "$IRECOVERY" -v -f "$IBEC"
  "$IRECOVERY" -c "go"
  sleep 3

  PROBE_VAL="$("$IRECOVERY" -c "getenv pwn_probe" 2>&1 || true)"
  if [[ "$PROBE_VAL" == *"1"* ]]; then
    echo "[FAIL] Pwned Recovery check FAILED: unsigned N45AP iBEC was rejected. Run '$0 --pwn' from WTF Mode first." >&2
    exit 1
  fi

  MODE_AFTER_IBEC="$("$IRECOVERY" -m 2>&1 || true)"
  if [[ "$MODE_AFTER_IBEC" != *"Recovery"* ]]; then
    echo "[FAIL] Pwned Recovery check FAILED: device left Recovery Mode unexpectedly (${MODE_AFTER_IBEC:-unknown})." >&2
    exit 1
  fi
  echo "[OK] Pwned Recovery check PASSED: patched N45AP iBEC is running."
  IBEC_LOADED=1
  if [[ "$CHECK_ONLY" -eq 1 ]]; then
    if [[ -n "$DETECTED_ECID" ]]; then
      echo "[CHECK] Save this ECID for Step 3 flashing: --ecid ${DETECTED_ECID}"
    fi
    echo "[CHECK] Preflight complete (--check specified); exiting cleanly."
    exit 0
  fi
else
  echo "Error: device is neither in DFU, WTF, nor Recovery mode (mode: ${MODE:-none})." >&2
  exit 1
fi

if [[ "$IBEC_LOADED" -eq 0 ]]; then
  echo "[2/5] Sending patched N45AP iBEC ($IBEC) and jumping with 'go'..."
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

echo "[3/5] Setting verbose boot-args and loading hybrid N45AP DeviceTree ($DT)..."
"$IRECOVERY" -c "setenv boot-args ${BOOT_ARGS}"
"$IRECOVERY" -f "$DT"
"$IRECOVERY" -c "devicetree"

if [[ "$WITH_RAMDISK" -eq 1 ]]; then
  echo "[4/5] Loading 4.1 N45AP Restore Ramdisk ($RD)..."
  "$IRECOVERY" -c "setenv boot-args ${BOOT_ARGS}"
  "$IRECOVERY" -f "$RD"
  "$IRECOVERY" -c "ramdisk"
else
  echo "[4/5] Skipping ramdisk (booting iOS 4.1 RootFS on NAND)..."
fi

echo "[5/5] Loading 4.1 Kernelcache ($KC) and executing bootx..."
"$IRECOVERY" -f "$KC"
"$IRECOVERY" -c "bootx"

echo "Done! Observe verbose kernel boot logs on the iPod touch 1G screen."

if [[ "$WITH_RAMDISK" -eq 1 ]]; then
  echo ""
  echo "Waiting up to 30s for iPod touch 1G Restore Mode USB enumeration (0x05ac:0x1291)..."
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
      if [[ -n "$DETECTED_ECID" ]]; then
        echo "[OK] iPod touch 1G Restore Mode USB (0x05ac:0x1291) enumerated cleanly!"
        echo "Next step — flash custom iOS 4.1 RootFS to NAND:"
        echo "  ${SCRIPT_DIR}/flash_4.1_rootfs.sh --ecid ${DETECTED_ECID}"
      else
        echo "[OK] iPod touch 1G Restore Mode USB (0x05ac:0x1291) enumerated cleanly!"
        echo "Next step — flash custom iOS 4.1 RootFS to NAND:"
        echo "  ${SCRIPT_DIR}/flash_4.1_rootfs.sh --ecid <YOUR_ECID>"
      fi
      break
    fi
  done
  if [[ "$USB_ENUM_OK" -eq 0 ]]; then
    echo ""
    echo "[WARN] iPod touch 1G Restore/Normal USB PID (0x1291) did not appear within 30s."
    echo "Diagnostic hints:"
    echo "  1. Unplug and re-plug the 30-pin USB cable ONCE while the Ramdisk stays running, then run:"
    echo "     ${SCRIPT_DIR}/$(basename "$0") --usb-check"
    echo "  2. If still absent, reboot into WTF/Pwned DFU and run with USB debug logs:"
    echo "     ${SCRIPT_DIR}/$(basename "$0") --ramdisk --usb-debug"
  fi
fi

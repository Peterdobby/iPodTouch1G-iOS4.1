#!/usr/bin/env bash
set -euo pipefail

# Interactive macOS Build, Flashing & Tethered Boot Kit for iPod touch 1G (iPod1,1 / N45AP / S5L8900)
# Modeled after Legacy-iOS-Kit: keeps macOS Finder device agents suspended for the ENTIRE
# interactive session so Finder never hijacks WTF Mode (0x1222) or disrupts transitions
# between Pwnage 2.0 -> Ramdisk -> RootFS Flash -> Tethered Boot.
#
# Usage:
#   ./flash_n45.sh                 # Launch interactive English CLI kit (Finder shielded until exit)
#   ./flash_n45.sh --no-finder     # Keep Finder device agents paused even after exiting
#   ./flash_n45.sh --resume-finder # Resume Finder device agents immediately and exit
#   ./flash_n45.sh --dry-run       # Offline check of scripts/artifacts without pausing Finder or touching USB

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SCRIPT_DIR="${REPO_ROOT}/scripts"
OUT_DIR="${OUT_DIR:-${REPO_ROOT}/out}"
WORK_DIR="${WORK_DIR:-${REPO_ROOT}/work}"
TOOLS_DIR="${TOOLS_DIR:-${REPO_ROOT}/tools/macos}"
IPSW_DIR="${IPSW_DIR:-${REPO_ROOT}/ipsw}"

TETHERED_SH="${SCRIPT_DIR}/tethered_boot.sh"
FLASH_SH="${SCRIPT_DIR}/flash_4.1_rootfs.sh"
BUILD_SH="${REPO_ROOT}/build_all.sh"
IRECOVERY="${TOOLS_DIR}/irecovery"
IDEVICERESTORE="${TOOLS_DIR}/idevicerestore"
IDEVICEINFO="${TOOLS_DIR}/ideviceinfo"
IDEVICESYSLOG="${TOOLS_DIR}/idevicesyslog"
STOCK_313_IPSW="${IPSW_DIR}/iPod1,1_3.1.3_7E18_Restore.ipsw"
CUSTOM_IPSW="${OUT_DIR}/custom_ipsw_4.1_n45ap"
WTF_PWNED="${OUT_DIR}/WTF.s5l8900xall.pwned.dfu"

NO_FINDER_RESUME=0
RESUME_ONLY=0
DRY_RUN=0
FINDER_SHIELD_ACTIVE=0
SAVED_ECID=""

if [[ -t 1 ]]; then
  C_BOLD=$'\033[1m'
  C_RED=$'\033[31m'
  C_GREEN=$'\033[32m'
  C_YELLOW=$'\033[33m'
  C_CYAN=$'\033[36m'
  C_DIM=$'\033[2m'
  C_RESET=$'\033[0m'
else
  C_BOLD="" C_RED="" C_GREEN="" C_YELLOW="" C_CYAN="" C_DIM="" C_RESET=""
fi

usage() {
  cat <<EOF
Usage: $0 [--no-finder | --resume-finder | --dry-run | -h]

Interactive CLI kit for building, flashing, and tethered-booting real iOS 4.1 (8B117)
on iPod touch 1G (iPod1,1 / N45AP / S5L8900). Suspends macOS Finder device agents
(AMPDevicesAgent, AMPDeviceDiscoveryAgent, MobileDeviceUpdater) for the entire
session and automatically resumes them on exit.

Options:
  --no-finder      Keep Finder device agents paused even after exiting this kit
  --resume-finder  Resume Finder device agents immediately and exit
  --dry-run        Verify all required scripts & N45AP artifacts offline (no USB/Finder changes)
  -h, --help       Show this help
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --no-finder)
      NO_FINDER_RESUME=1
      shift
      ;;
    --resume-finder)
      RESUME_ONLY=1
      shift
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
      usage >&2
      exit 1
      ;;
  esac
done

pause_finder_shield() {
  killall -STOP AMPDevicesAgent AMPDeviceDiscoveryAgent MobileDeviceUpdater 2>/dev/null || true
  FINDER_SHIELD_ACTIVE=1
}

resume_finder_shield() {
  killall -CONT AMPDevicesAgent AMPDeviceDiscoveryAgent MobileDeviceUpdater 2>/dev/null || true
  FINDER_SHIELD_ACTIVE=0
}

if [[ "$RESUME_ONLY" -eq 1 ]]; then
  resume_finder_shield
  echo "${C_GREEN}[OK] Resumed macOS Finder device agents (AMPDevicesAgent / AMPDeviceDiscoveryAgent / MobileDeviceUpdater).${C_RESET}"
  exit 0
fi

for req in "$TETHERED_SH" "$FLASH_SH" "$IRECOVERY" "$IDEVICERESTORE"; do
  if [[ ! -x "$req" ]]; then
    echo "Error: missing or non-executable tool/script: $req" >&2
    exit 1
  fi
done

if [[ "$DRY_RUN" -eq 1 ]]; then
  echo "=== flash_n45.sh Dry-Run Check (iPod touch 1G / iPod1,1 / N45AP) ==="
  for artifact in \
    "$WTF_PWNED" \
    "${OUT_DIR}/iBSS.n45ap.4.1.dfu" \
    "${OUT_DIR}/iBEC.n45ap.4.1.dfu" \
    "${OUT_DIR}/DeviceTree.n45ap.4.1.img3" \
    "${OUT_DIR}/ramdisk.n45ap.4.1.img3" \
    "${OUT_DIR}/kernelcache.n45ap.4.1.img3" \
    "${CUSTOM_IPSW}/Restore.plist" \
    "${CUSTOM_IPSW}/BuildManifest.plist"; do
    if [[ ! -f "$artifact" ]]; then
      echo "Missing required artifact: $artifact" >&2
      exit 1
    fi
  done
  "$TETHERED_SH" --pwn --dry-run >/dev/null
  "$TETHERED_SH" --ramdisk --dry-run >/dev/null
  "$TETHERED_SH" --dry-run >/dev/null
  flash_dry_args=(--ecid 0x00000123456789ab --dry-run)
  if [[ "${SKIP_VERIFY_CHECK:-0}" -eq 1 ]]; then
    flash_dry_args+=(--skip-verify-check)
  fi
  "$FLASH_SH" "${flash_dry_args[@]}" >/dev/null
  echo "[OK] Interactive kit scripts, Pwnage 2.0 WTF, custom IPSW, and dry-run subcommands verified."
  echo "(Dry-run did not pause Finder or touch USB.)"
  exit 0
fi

cleanup_on_exit() {
  echo ""
  if [[ "$NO_FINDER_RESUME" -eq 1 ]]; then
    echo "${C_YELLOW}[INFO] --no-finder was set; Finder device agents remain paused.${C_RESET}"
    echo "       Run './flash_n45.sh --resume-finder' later to restore them."
  elif [[ "$FINDER_SHIELD_ACTIVE" -eq 1 ]]; then
    resume_finder_shield
    echo "${C_GREEN}[OK] Resumed macOS Finder device agents.${C_RESET}"
  fi
}
trap cleanup_on_exit EXIT

# Prevent child scripts from waking Finder between steps
export KEEP_FINDER_PAUSED=1
pause_finder_shield

ensure_artifacts() {
  if [[ ! -f "$WTF_PWNED" || ! -f "${CUSTOM_IPSW}/BuildManifest.plist" ]]; then
    echo "${C_YELLOW}[INFO] Pwnage 2.0 WTF or custom IPSW missing; assembling from built artifacts...${C_RESET}"
    local py="${REPO_ROOT}/.venv/bin/python"
    [[ -x "$py" ]] || py="python3"
    "$py" "${SCRIPT_DIR}/build_n45_ipsw.py"
  fi
}

press_enter() {
  echo ""
  read -r -p "${C_DIM}Press Enter to continue...${C_RESET}" _ || true
}

STATUS_SUMMARY="No iPod touch 1G detected"
STATUS_MODE="NONE"
OTHER_IOS_WARN=""

refresh_device_status() {
  pause_finder_shield
  STATUS_SUMMARY="No iPod touch 1G detected"
  STATUS_MODE="NONE"
  OTHER_IOS_WARN=""

  local m q srtg cpid model bdid ecid ioreg_out
  m="$("$IRECOVERY" -m 2>/dev/null || true)"
  if [[ -n "$m" ]]; then
    q="$("$IRECOVERY" -q 2>/dev/null || true)"
    srtg="$(printf '%s\n' "$q" | awk '/^SRTG:/ {print $2; exit}')"
    cpid="$(printf '%s\n' "$q" | awk '/^CPID:/ {print $2; exit}')"
    model="$(printf '%s\n' "$q" | awk '/^MODEL:/ {print $2; exit}')"
    bdid="$(printf '%s\n' "$q" | awk '/^BDID:/ {print $2; exit}')"
    ecid="$(printf '%s\n' "$q" | awk '/^ECID:/ {print $2; exit}')"

    if [[ "$m" == *"WTF"* ]]; then
      STATUS_MODE="WTF"
      STATUS_SUMMARY="${C_YELLOW}WTF Mode (0x1222) — Ready for Pwnage 2.0${C_RESET}"
    elif [[ "$m" == *"DFU"* ]]; then
      if [[ "$cpid" == "0x8900" && ( "$model" == "n45ap" || "$bdid" == "0x02" || "$bdid" == "0x2" ) ]]; then
        [[ -n "$ecid" ]] && SAVED_ECID="$ecid"
        if [[ "$srtg" == "iBoot-636.66.3x" ]]; then
          STATUS_MODE="PWNED_DFU"
          STATUS_SUMMARY="${C_GREEN}iPod touch 1G (n45ap) Pwned DFU (Pwnage 2.0, SRTG=${srtg})${C_RESET}"
        else
          STATUS_MODE="NORMAL_DFU"
          STATUS_SUMMARY="${C_YELLOW}iPod touch 1G (n45ap) Normal DFU (SRTG=${srtg:-unknown}; re-enter WTF)${C_RESET}"
        fi
      else
        STATUS_MODE="OTHER_DFU"
        STATUS_SUMMARY="${C_RED}Other DFU device (CPID=${cpid:-?} MODEL=${model:-?} BDID=${bdid:-?})${C_RESET}"
      fi
    elif [[ "$m" == *"Recovery"* ]]; then
      if [[ "$cpid" == "0x8900" && ( "$model" == "n45ap" || "$bdid" == "0x02" || "$bdid" == "0x2" ) ]]; then
        [[ -n "$ecid" ]] && SAVED_ECID="$ecid"
        STATUS_MODE="RECOVERY"
        STATUS_SUMMARY="${C_CYAN}iPod touch 1G (n45ap) Recovery Mode (0x1281)${C_RESET}"
      else
        STATUS_MODE="OTHER_RECOVERY"
        STATUS_SUMMARY="${C_RED}Other Recovery device (CPID=${cpid:-?} MODEL=${model:-?})${C_RESET}"
      fi
    fi
  fi

  ioreg_out="$(/usr/sbin/ioreg -p IOUSB -l -w 0 2>/dev/null || true)"
  if [[ "$STATUS_MODE" == "NONE" ]] && printf '%s\n' "$ioreg_out" | grep -q '"idProduct" = 4753'; then
    STATUS_MODE="N45_RESTORE_OR_NORMAL"
    STATUS_SUMMARY="${C_GREEN}iPod touch 1G Restore/Normal Mode (VID=0x05ac PID=0x1291)${C_RESET}"
  fi
  if printf '%s\n' "$ioreg_out" | grep -qE '"idProduct" = (4752|4754|4755|4756|4757|4758|4759|4760|4761|4762|4763|4764|4765|4766|4767|4768|4769|4770|4771|4772|4773|4774|4775|4776)'; then
    OTHER_IOS_WARN="${C_YELLOW}[Note] Another iPhone/iPad/iPod is attached; unplugging other iOS devices during flashing is recommended.${C_RESET}"
  fi
}

print_banner() {
  refresh_device_status
  echo ""
  echo "${C_BOLD}${C_CYAN}======================================================================${C_RESET}"
  echo "${C_BOLD}   iPod touch 1G (iPod1,1 / N45AP / S5L8900) — iOS 4.1 (8B117) Kit${C_RESET}"
  echo "${C_BOLD}${C_CYAN}======================================================================${C_RESET}"
  echo "  Finder Shield : ${C_GREEN}ACTIVE${C_RESET} (AMPDevicesAgent / AMPDeviceDiscoveryAgent / MobileDeviceUpdater paused)"
  echo "  Device Status : ${STATUS_SUMMARY}"
  echo "  Captured ECID : ${SAVED_ECID:-${C_DIM}(none yet — auto-captured in Pwned DFU)${C_RESET}}"
  if [[ -n "$OTHER_IOS_WARN" ]]; then
    echo "  ${OTHER_IOS_WARN}"
  fi
  echo "${C_CYAN}----------------------------------------------------------------------${C_RESET}"
}

prompt_ecid() {
  if [[ -n "$SAVED_ECID" ]]; then
    echo "Auto-captured ECID: ${C_GREEN}${SAVED_ECID}${C_RESET}"
    read -r -p "Press Enter to use this ECID, type another ECID, or enter 'none' to omit -i: " input_ecid || true
    if [[ -z "$input_ecid" ]]; then
      return 0
    elif [[ "$input_ecid" == "none" ]]; then
      SAVED_ECID=""
      return 0
    else
      SAVED_ECID="$input_ecid"
      return 0
    fi
  else
    read -r -p "Enter iPod touch 1G ECID (e.g. 0x00000123456789ab, or leave blank for --no-ecid): " input_ecid || true
    SAVED_ECID="$input_ecid"
  fi
}

run_flash_step_with_retry() {
  prompt_ecid
  while true; do
    pause_finder_shield
    echo ""
    echo "${C_BOLD}Select USB transport mode for idevicerestore:${C_RESET}"
    echo "  [1] System /var/run/usbmuxd (recommended first)"
    echo "  [2] idevicerestore --exclusive-usb (prevents deviceinterfaced conflicts; may prompt for sudo)"
    echo "  [3] Temporarily stop system usbmuxd/deviceinterfaced & use bundled private usbmuxd (sudo; auto-restored)"
    echo "  [4] Run --probe-only with private usbmuxd (diagnostics only, no flashing)"
    echo "  [0] Cancel and go back"
    read -r -p "Choose [1-4/0, default 1]: " usb_choice || true
    usb_choice="${usb_choice:-1}"

    local args=()
    if [[ -n "$SAVED_ECID" ]]; then
      args+=(--ecid "$SAVED_ECID")
    else
      args+=(--no-ecid)
    fi

    case "$usb_choice" in
      1) ;;
      2) args+=(--exclusive-usb) ;;
      3) args+=(--stop-system-usbmuxd) ;;
      4)
        set +e
        "$FLASH_SH" --probe-only
        set -e
        continue
        ;;
      0) return 1 ;;
      *) echo "Invalid option."; continue ;;
    esac

    echo ""
    echo "${C_YELLOW}About to erase iPod touch 1G NAND and flash custom iOS 4.1 (8B117) RootFS (-e -c -x -R; NOR untouched).${C_RESET}"
    read -r -p "Proceed with NAND erase & flash? [y/N]: " confirm || true
    if [[ ! "$confirm" =~ ^[Yy]$ ]]; then
      echo "Flash canceled."
      return 1
    fi

    set +e
    "$FLASH_SH" "${args[@]}"
    local rc=$?
    set -e
    pause_finder_shield

    if [[ "$rc" -eq 0 ]]; then
      return 0
    fi

    echo ""
    echo "${C_RED}[WARN] idevicerestore exited with code ${rc} (if the Ramdisk is still running, you can retry with another USB mode).${C_RESET}"
    read -r -p "Retry with another USB transport mode? [Y/n]: " retry_ans || true
    if [[ "$retry_ans" =~ ^[Nn]$ ]]; then
      return "$rc"
    fi
  done
}

run_pwn_step() {
  pause_finder_shield
  set +e
  "$TETHERED_SH" --pwn
  local rc=$?
  set -e
  pause_finder_shield
  refresh_device_status
  return "$rc"
}

run_ramdisk_step() {
  local extra_args=("--ramdisk")
  read -r -p "Enable --usb-debug (extra PMU/USB kernel logs on screen)? [y/N]: " dbg || true
  if [[ "$dbg" =~ ^[Yy]$ ]]; then
    extra_args+=("--usb-debug")
  fi

  pause_finder_shield
  set +e
  "$TETHERED_SH" "${extra_args[@]}"
  local rc=$?
  set -e
  pause_finder_shield
  if [[ "$rc" -ne 0 ]]; then
    return "$rc"
  fi

  while true; do
    local ioreg_out
    ioreg_out="$(/usr/sbin/ioreg -p IOUSB -l -w 0 2>/dev/null || true)"
    if printf '%s\n' "$ioreg_out" | grep -q '"idProduct" = 4753'; then
      echo "${C_GREEN}[OK] Confirmed iPod touch 1G Restore Mode (VID=0x05ac PID=0x1291)!${C_RESET}"
      return 0
    fi
    echo ""
    echo "${C_YELLOW}[Hint] PID=0x1291 not detected yet. Keep the Ramdisk running and unplug/re-plug the 30-pin cable ONCE.${C_RESET}"
    read -r -p "Press Enter to re-check USB, or 'q' to abort: " ans || true
    if [[ "$ans" == "q" || "$ans" == "Q" ]]; then
      return 1
    fi
    "$TETHERED_SH" --usb-check || true
  done
}

run_nand_boot_step() {
  refresh_device_status
  if [[ "$STATUS_MODE" != "PWNED_DFU" && "$STATUS_MODE" != "RECOVERY" && "$STATUS_MODE" != "WTF" ]]; then
    echo "${C_CYAN}[Step 1/2] Entering Pwned DFU via Pwnage 2.0 (Finder shield active)...${C_RESET}"
    run_pwn_step || return 1
  fi
  echo "${C_CYAN}[Step 2/2] Tethered-booting iOS 4.1 (8B117) from NAND...${C_RESET}"
  pause_finder_shield
  set +e
  "$TETHERED_SH"
  local rc=$?
  set -e
  pause_finder_shield
  return "$rc"
}

wizard_full_install() {
  echo ""
  echo "${C_BOLD}${C_CYAN}========== Guided Full iOS 4.1 (8B117) Install Wizard ==========${C_RESET}"
  echo "Finder device agents stay suspended for the entire workflow:"
  echo "  Step 1/4: WTF (0x1222) -> Pwnage 2.0 -> Pwned DFU (auto-captures ECID)"
  echo "  Step 2/4: Boot 4.1 Restore Ramdisk -> confirm USB PID=0x1291"
  echo "  Step 3/4: Erase & flash custom 4.1 RootFS (-e -c -x -R; NOR untouched)"
  echo "  Step 4/4: Re-enter WTF -> Pwnage 2.0 -> tethered-boot iOS 4.1"
  echo ""
  read -r -p "Press Enter to begin Step 1/4, or 'q' to return to main menu: " go_ans || true
  [[ "$go_ans" == "q" || "$go_ans" == "Q" ]] && return 0

  echo ""
  echo "${C_BOLD}>>> [Step 1/4] Enter Pwned DFU (Pwnage 2.0) <<<${C_RESET}"
  if ! run_pwn_step; then
    echo "${C_RED}[FAIL] Step 1/4 did not complete; returning to main menu.${C_RESET}"
    press_enter
    return 0
  fi

  echo ""
  echo "${C_BOLD}>>> [Step 2/4] Boot 4.1 Restore Ramdisk <<<${C_RESET}"
  if ! run_ramdisk_step; then
    echo "${C_RED}[FAIL] Step 2/4 did not detect PID=0x1291; returning to main menu.${C_RESET}"
    press_enter
    return 0
  fi

  echo ""
  echo "${C_BOLD}>>> [Step 3/4] Flash Custom 4.1 RootFS to NAND <<<${C_RESET}"
  if ! run_flash_step_with_retry; then
    echo "${C_RED}[FAIL] Step 3/4 did not complete; returning to main menu.${C_RESET}"
    press_enter
    return 0
  fi

  echo ""
  echo "${C_GREEN}${C_BOLD}>>> [Step 3/4 Complete] RootFS flashed! Device is rebooting to stock 3.1.3 NOR <<<${C_RESET}"
  read -r -p "Continue to Step 4/4 (re-enter WTF -> Pwnage 2.0 -> tethered-boot iOS 4.1)? [Y/n]: " boot_now || true
  if [[ "$boot_now" =~ ^[Nn]$ ]]; then
    press_enter
    return 0
  fi

  echo ""
  echo "${C_BOLD}>>> [Step 4/4] Tethered Boot iOS 4.1 (8B117) <<<${C_RESET}"
  if run_nand_boot_step; then
    echo ""
    echo "${C_GREEN}${C_BOLD}[DONE] bootx sent! Watch verbose kernel logs on your iPod touch 1G screen.${C_RESET}"
    echo "Use option [6] in the main menu to inspect ideviceinfo / capture live idevicesyslog."
  fi
  press_enter
}

menu_diagnostics() {
  while true; do
    pause_finder_shield
    echo ""
    echo "${C_BOLD}--- Diagnostics & Log Capture (Finder Shield Still Active) ---${C_RESET}"
    echo "  [1] Run Pwned DFU / Recovery preflight (tethered_boot.sh --check)"
    echo "  [2] Compare patched iBSS vs stock iBSS (tethered_boot.sh --diag)"
    echo "  [3] Inspect macOS IOUSB devices (tethered_boot.sh --usb-check)"
    echo "  [4] Probe private usbmuxd discovery (flash_4.1_rootfs.sh --probe-only)"
    echo "  [5] Query Normal Mode device info (tools/macos/ideviceinfo)"
    echo "  [6] Capture live syslog to work/n45_syslog_<ts>.txt (Ctrl+C to stop)"
    echo "  [7] Tethered boot with custom kernelcache (--kc <path>)"
    echo "  [0] Back to main menu"
    read -r -p "Select [0-7]: " dch || true

    case "$dch" in
      1) set +e; "$TETHERED_SH" --check; set -e; refresh_device_status; press_enter ;;
      2) set +e; "$TETHERED_SH" --diag; set -e; press_enter ;;
      3) set +e; "$TETHERED_SH" --usb-check; set -e; press_enter ;;
      4) set +e; "$FLASH_SH" --probe-only; set -e; press_enter ;;
      5)
        if [[ -x "$IDEVICEINFO" ]]; then
          set +e; "$IDEVICEINFO"; set -e
        else
          echo "Missing $IDEVICEINFO"
        fi
        press_enter
        ;;
      6)
        if [[ -x "$IDEVICESYSLOG" ]]; then
          mkdir -p "$WORK_DIR"
          local slog="${WORK_DIR}/n45_syslog_$(date +%Y%m%d_%H%M%S).txt"
          echo "Recording syslog to: $slog (press Ctrl+C to stop and return)..."
          trap ':' INT
          set +e
          "$IDEVICESYSLOG" | tee "$slog"
          set -e
          trap - INT
          echo ""
          echo "Syslog saved to: $slog"
        else
          echo "Missing $IDEVICESYSLOG"
        fi
        press_enter
        ;;
      7)
        read -r -p "Enter path to custom kernelcache IMG3: " kc_path || true
        if [[ -n "$kc_path" && -f "$kc_path" ]]; then
          set +e; "$TETHERED_SH" --kc "$kc_path"; set -e
        else
          echo "File not found: $kc_path"
        fi
        press_enter
        ;;
      0) return 0 ;;
      *) echo "Invalid option." ;;
    esac
  done
}

restore_stock_313() {
  echo ""
  echo "${C_BOLD}--- Restore Stock Apple iOS 3.1.3 (7E18) ---${C_RESET}"
  if [[ ! -f "$STOCK_313_IPSW" ]]; then
    echo "${C_RED}Missing stock IPSW: $STOCK_313_IPSW${C_RESET}"
    press_enter
    return 0
  fi
  echo "IPSW path: $STOCK_313_IPSW"
  echo "Make sure your iPod touch 1G is in standard DFU or Recovery Mode (hold Power + Home for 10s)."
  read -r -p "Confirm erase & restore to stock iOS 3.1.3? [y/N]: " ans || true
  if [[ ! "$ans" =~ ^[Yy]$ ]]; then
    echo "Canceled."
    press_enter
    return 0
  fi
  pause_finder_shield
  set +e
  "$IDEVICERESTORE" -e "$STOCK_313_IPSW"
  local rc=$?
  set -e
  pause_finder_shield
  if [[ "$rc" -eq 0 ]]; then
    echo "${C_GREEN}[OK] Stock iOS 3.1.3 restore complete!${C_RESET}"
  else
    echo "${C_RED}[FAIL] idevicerestore exited with code $rc.${C_RESET}"
  fi
  press_enter
}

menu_build_firmware() {
  local py="${REPO_ROOT}/.venv/bin/python"
  [[ -x "$py" ]] || py="python3"
  echo ""
  echo "${C_BOLD}--- Custom Firmware Build & Verification ---${C_RESET}"
  echo "  [1] Full custom firmware build from stock IPSWs (./build_all.sh)"
  echo "  [2] Rebuild RootFS + custom IPSW + verify (build_n45_rootfs + build_n45_ipsw + verify_n45)"
  echo "  [3] Repack custom IPSW + Pwnage 2.0 WTF + verify (build_n45_ipsw + verify_n45)"
  echo "  [0] Back to main menu"
  read -r -p "Select [0-3]: " bch || true
  case "$bch" in
    1) set +e; "$BUILD_SH"; set -e; press_enter ;;
    2) set +e; "$py" "${SCRIPT_DIR}/build_n45_rootfs.py" && "$py" "${SCRIPT_DIR}/build_n45_ipsw.py" && "$py" "${SCRIPT_DIR}/verify_n45.py"; set -e; press_enter ;;
    3) set +e; "$py" "${SCRIPT_DIR}/build_n45_ipsw.py" && "$py" "${SCRIPT_DIR}/verify_n45.py"; set -e; press_enter ;;
    0) return 0 ;;
    *) echo "Invalid option." ;;
  esac
}

ensure_artifacts

while true; do
  print_banner
  echo "  ${C_BOLD}[1]${C_RESET} Guided Full Install (WTF Pwn -> Ramdisk -> Flash RootFS -> Tethered Boot)"
  echo "  ${C_BOLD}[2]${C_RESET} Tethered Boot iOS 4.1 (Auto WTF Pwn + NAND Boot)"
  echo "  ${C_BOLD}[3]${C_RESET} Enter Pwned DFU Only (WTF 0x1222 -> Pwnage 2.0) & Capture ECID"
  echo "  ${C_BOLD}[4]${C_RESET} Boot 4.1 Restore Ramdisk Only & Verify USB (PID=0x1291)"
  echo "  ${C_BOLD}[5]${C_RESET} Flash Custom 4.1 RootFS to NAND Only (Requires Ramdisk PID=0x1291)"
  echo "  ${C_BOLD}[6]${C_RESET} Diagnostics / USB Probe / Live Syslog Capture"
  echo "  ${C_BOLD}[7]${C_RESET} Restore Stock Apple iOS 3.1.3 (iPod1,1_3.1.3_7E18_Restore.ipsw)"
  echo "  ${C_BOLD}[8]${C_RESET} Build / Repack Custom Firmware & Run Offline Verification"
  echo "  ${C_BOLD}[r]${C_RESET} Refresh Device Status"
  echo "  ${C_BOLD}[0]${C_RESET} Exit (and Automatically Resume Finder Agents)"
  echo ""
  read -r -p "Select an option [0-8/r]: " choice || break

  case "$choice" in
    1) wizard_full_install ;;
    2)
      set +e; run_nand_boot_step; set -e
      press_enter
      ;;
    3)
      set +e; run_pwn_step; set -e
      press_enter
      ;;
    4)
      set +e; run_ramdisk_step; set -e
      press_enter
      ;;
    5)
      set +e; run_flash_step_with_retry; set -e
      press_enter
      ;;
    6) menu_diagnostics ;;
    7) restore_stock_313 ;;
    8) menu_build_firmware ;;
    r|R|"") ;;
    0|q|Q) break ;;
    *) echo "Invalid option: $choice"; sleep 1 ;;
  esac
done

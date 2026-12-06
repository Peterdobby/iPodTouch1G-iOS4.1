#!/usr/bin/env bash
set -euo pipefail

# Interactive macOS Build, Flashing & Untethered/Tethered Kit for iPod touch 1G (iPod1,1 / N45AP / S5L8900)
# Modeled after Legacy-iOS-Kit: suspends macOS Finder device agents immediately on launch and
# automatically resumes them on exit so Finder never hijacks WTF (0x1222) or Restore (0x1291).
#
# Usage:
#   ./flash_n45.sh                 # Launch interactive CLI kit (Finder shielded until exit)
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
UNTETHER_RAM_SH="${SCRIPT_DIR}/test_untethered_ram.sh"
BUILD_SH="${REPO_ROOT}/build_n45.sh"
IRECOVERY="${TOOLS_DIR}/irecovery"
IDEVICERESTORE="${TOOLS_DIR}/idevicerestore"
IDEVICEINFO="${TOOLS_DIR}/ideviceinfo"
IDEVICESYSLOG="${TOOLS_DIR}/idevicesyslog"

STOCK_313_IPSW="${IPSW_DIR}/iPod1,1_3.1.3_7E18_Restore.ipsw"
STOCK_41_N82_IPSW="${IPSW_DIR}/iPhone1,2_4.1_8B117_Restore.ipsw"
STOCK_41_N72_IPSW="${IPSW_DIR}/iPod2,1_4.1_8B117_Restore.ipsw"

URL_41_N82="http://appldnld.apple.com/iPhone4/061-7932.20100908.3fgt5/iPhone1,2_4.1_8B117_Restore.ipsw"
URL_41_N72="http://appldnld.apple.com/iPhone4/061-7937.20100908.ghj4f/iPod2,1_4.1_8B117_Restore.ipsw"
SHA1_313_N45="5f897990f19d2f093b35e0813d7d77806404fb1f"
SHA1_41_N82="d87bab469dd1146ab83ddcc23f03b3164d7e09d4"
SHA1_41_N72="97abde6207660bd876fd476275dd526d0dcf3d19"

CUSTOM_IPSW="${OUT_DIR}/custom_ipsw_4.1_n45ap"
CUSTOM_IPSW_JB="${OUT_DIR}/custom_ipsw_4.1_n45ap_jb"
NOR_IPSW_STD="${OUT_DIR}/untethered_n45ap/custom_ipsw_4.1_n45ap_nor_staging"
NOR_IPSW_JB="${OUT_DIR}/untethered_n45ap/custom_ipsw_4.1_n45ap_jb_nor_staging"
NOR_KC="${OUT_DIR}/untethered_n45ap/kernelcache.n45ap.4.1.norflash.img3"
JB_KC="${OUT_DIR}/kernelcache.n45ap.4.1.jb.img3"
WTF_PWNED="${OUT_DIR}/WTF.s5l8900xall.pwned.dfu"

NO_FINDER_RESUME=0
RESUME_ONLY=0
DRY_RUN=0
FINDER_SHIELD_ACTIVE=0
SAVED_ECID=""
USE_JB_VARIANT=0
[[ -d "$CUSTOM_IPSW_JB" ]] && USE_JB_VARIANT=1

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

Interactive CLI kit for building and flashing real iOS 4.1 (8B117) on iPod touch 1G
(iPod1,1 / N45AP / S5L8900), with optional Jailbreak (Cydia/APT/dpkg/MobileSubstrate/OpenSSH)
and Untethered Cold Boot (native patched LLB + GPT iBoot + hybrid DeviceTree in NOR).

Suspends macOS Finder device agents (AMPDevicesAgent, AMPDeviceDiscoveryAgent,
MobileDeviceUpdater) immediately on start and automatically resumes them on exit.

Options:
  --no-finder      Keep Finder device agents paused even after exiting this kit
  --resume-finder  Resume Finder device agents immediately and exit
  --dry-run        Verify all required scripts & N45AP artifacts offline (no USB/Finder changes)
  -h, --help       Show this help
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --no-finder)     NO_FINDER_RESUME=1; shift ;;
    --resume-finder) RESUME_ONLY=1; shift ;;
    --dry-run)       DRY_RUN=1; shift ;;
    -h|--help)       usage; exit 0 ;;
    *) echo "Unknown option: $1" >&2; usage >&2; exit 1 ;;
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

# Pause Finder device agents IMMEDIATELY on launch and always resume on exit/interrupt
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
trap 'exit 130' INT TERM HUP

export KEEP_FINDER_PAUSED=1
pause_finder_shield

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

firmware_badge() {
  local label="$1" path="$2"
  if [[ -f "$path" ]]; then
    printf "%s %s[OK]%s" "$label" "$C_GREEN" "$C_RESET"
  else
    printf "%s %s[Not Built]%s" "$label" "$C_DIM" "$C_RESET"
  fi
}

print_banner() {
  refresh_device_status
  echo ""
  echo "${C_BOLD}${C_CYAN}======================================================================${C_RESET}"
  echo "${C_BOLD}   iPod touch 1G (iPod1,1 / N45AP / S5L8900) — iOS 4.1 (8B117) Kit${C_RESET}"
  echo "${C_BOLD}${C_CYAN}======================================================================${C_RESET}"
  echo "  Finder Shield : ${C_GREEN}ACTIVE${C_RESET} (Finder device agents paused until exit)"
  echo "  Device Status : ${STATUS_SUMMARY}"
  echo "  Captured ECID : ${SAVED_ECID:-${C_DIM}(auto-captured in Pwned DFU)${C_RESET}}"
  echo "  Built Firmware: $(firmware_badge "Standard" "${CUSTOM_IPSW}/BuildManifest.plist") | $(firmware_badge "Jailbreak" "${CUSTOM_IPSW_JB}/BuildManifest.plist") | $(firmware_badge "Untethered NOR" "${NOR_IPSW_STD}/BuildManifest.plist")"
  if [[ -n "$OTHER_IOS_WARN" ]]; then
    echo "  ${OTHER_IOS_WARN}"
  fi
  echo "${C_CYAN}----------------------------------------------------------------------${C_RESET}"
}

download_ipsw() {
  local name="$1" url="$2" expected_sha1="$3" dest="${IPSW_DIR}/${1}"
  mkdir -p "$IPSW_DIR"
  if [[ -f "$dest" ]]; then
    echo "${C_GREEN}[OK] Found ${name}${C_RESET}"
    return 0
  fi
  echo "${C_CYAN}Downloading ${name} from Apple CDN...${C_RESET}"
  local tmp="${dest}.part"
  rm -f "$tmp"
  if ! curl -fL --progress-bar -o "$tmp" "$url"; then
    rm -f "$tmp"
    echo "${C_RED}[FAIL] Failed to download ${name}.${C_RESET}"
    return 1
  fi
  local got_sha1
  got_sha1="$(shasum "$tmp" | awk '{print $1}')"
  if [[ "$got_sha1" != "$expected_sha1" ]]; then
    rm -f "$tmp"
    echo "${C_RED}[FAIL] SHA-1 mismatch for ${name}: got ${got_sha1}, expected ${expected_sha1}.${C_RESET}"
    return 1
  fi
  mv "$tmp" "$dest"
  echo "${C_GREEN}[OK] Verified and saved ${dest}${C_RESET}"
}

ensure_stock_ipsws() {
  mkdir -p "$IPSW_DIR"
  echo ""
  echo "${C_BOLD}--- Stock IPSW Check (${IPSW_DIR}) ---${C_RESET}"

  local missing_auto=0
  [[ ! -f "$STOCK_41_N82_IPSW" ]] && missing_auto=1
  [[ ! -f "$STOCK_41_N72_IPSW" ]] && missing_auto=1

  if [[ "$missing_auto" -eq 1 ]]; then
    echo "Missing Apple 4.1 IPSW(s):"
    [[ ! -f "$STOCK_41_N82_IPSW" ]] && echo "  * iPhone1,2_4.1_8B117_Restore.ipsw (auto-downloadable)"
    [[ ! -f "$STOCK_41_N72_IPSW" ]] && echo "  * iPod2,1_4.1_8B117_Restore.ipsw   (auto-downloadable)"
    read -r -p "Auto-download missing iOS 4.1 IPSWs from Apple CDN now? [Y/n]: " dl_ans || true
    if [[ ! "$dl_ans" =~ ^[Nn]$ ]]; then
      download_ipsw "iPhone1,2_4.1_8B117_Restore.ipsw" "$URL_41_N82" "$SHA1_41_N82" || return 1
      download_ipsw "iPod2,1_4.1_8B117_Restore.ipsw"   "$URL_41_N72" "$SHA1_41_N72" || return 1
    else
      echo "${C_YELLOW}Please place both 4.1 IPSWs into ${IPSW_DIR}/ and retry.${C_RESET}"
      return 1
    fi
  else
    echo "${C_GREEN}[OK] Found iPhone1,2_4.1_8B117_Restore.ipsw & iPod2,1_4.1_8B117_Restore.ipsw${C_RESET}"
  fi

  # iPod1,1 3.1.3 (7E18) was a paid Apple upgrade and must be supplied by the user
  while [[ ! -f "$STOCK_313_IPSW" ]]; do
    echo ""
    echo "${C_YELLOW}[Action Required] Missing iPod touch 1G stock 3.1.3 IPSW:${C_RESET}"
    echo "  Expected path: ${STOCK_313_IPSW}"
    echo "  (Apple does not publicly host iPod1,1 3.1.3 directly because it was a paid upgrade.)"
    echo "  Copy 'iPod1,1_3.1.3_7E18_Restore.ipsw' into ${IPSW_DIR}/, OR drag-and-drop the file here:"
    read -r -p "Drag IPSW path here (or press Enter after copying, or 'q' to cancel): " user_path || true
    if [[ "$user_path" == "q" || "$user_path" == "Q" ]]; then
      return 1
    fi
    if [[ -n "$user_path" ]]; then
      # Strip surrounding quotes / trailing spaces from macOS drag-and-drop
      user_path="${user_path#"${user_path%%[![:space:]]*}"}"
      user_path="${user_path%"${user_path##*[![:space:]]}"}"
      user_path="${user_path#\'}" ; user_path="${user_path%\'}"
      user_path="${user_path#\"}" ; user_path="${user_path%\"}"
      user_path="${user_path//\\ / }"
      if [[ -f "$user_path" ]]; then
        cp "$user_path" "$STOCK_313_IPSW"
      else
        echo "${C_RED}[WARN] File not found: ${user_path}${C_RESET}"
        continue
      fi
    fi
    if [[ -f "$STOCK_313_IPSW" ]]; then
      local got_313
      got_313="$(shasum "$STOCK_313_IPSW" | awk '{print $1}')"
      if [[ "$got_313" != "$SHA1_313_N45" ]]; then
        echo "${C_YELLOW}[WARN] SHA-1 (${got_313}) differs from standard iPod1,1_3.1.3_7E18 (${SHA1_313_N45}); proceeding anyway.${C_RESET}"
      else
        echo "${C_GREEN}[OK] Verified iPod1,1_3.1.3_7E18_Restore.ipsw${C_RESET}"
      fi
    fi
  done
  echo "${C_GREEN}[OK] Found iPod1,1_3.1.3_7E18_Restore.ipsw${C_RESET}"
  return 0
}

wizard_build_firmware() {
  echo ""
  echo "${C_BOLD}${C_CYAN}=== [1] Build Custom iOS 4.1 (8B117) Firmware for iPod touch 1G ===${C_RESET}"
  if ! ensure_stock_ipsws; then
    echo "${C_YELLOW}Build canceled (missing required stock IPSWs).${C_RESET}"
    press_enter
    return 0
  fi

  echo ""
  read -r -p "Include Jailbreak (Cydia, APT, dpkg, MobileSubstrate, OpenSSH)? [Y/n]: " jb_ans || true
  local build_args=(--untethered)
  if [[ ! "$jb_ans" =~ ^[Nn]$ ]]; then
    build_args+=(--jailbreak)
    USE_JB_VARIANT=1
  else
    USE_JB_VARIANT=0
  fi

  read -r -p "Enable Home Screen Wallpaper in N45AP.plist (off by default like stock 4.1)? [y/N]: " wp_ans || true
  if [[ "$wp_ans" =~ ^[Yy]$ ]]; then
    build_args+=(--homescreen-wallpaper)
  fi

  echo "${C_GREEN}-> Building iOS 4.1 (${build_args[*]})...${C_RESET}"
  echo ""

  set +e
  "$BUILD_SH" "${build_args[@]}"
  local rc=$?
  set -e
  pause_finder_shield

  if [[ "$rc" -eq 0 ]]; then
    echo ""
    echo "${C_GREEN}${C_BOLD}[OK] Firmware build & offline verification complete!${C_RESET}"
    echo "     Select [2] from the main menu to flash your iPod touch 1G."
  else
    echo ""
    echo "${C_RED}[FAIL] Build failed with exit code ${rc}. Check logs under ${WORK_DIR}/.${C_RESET}"
  fi
  press_enter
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
    read -r -p "Enter iPod touch 1G ECID (e.g. 0x00000123456789ab, or press Enter for --no-ecid): " input_ecid || true
    SAVED_ECID="$input_ecid"
  fi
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
  if [[ "$#" -gt 0 ]]; then
    extra_args=("$@" "--ramdisk")
  elif [[ "$USE_JB_VARIANT" -eq 1 ]]; then
    extra_args=("--jb" "--ramdisk")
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
    echo "${C_YELLOW}Please put your iPod touch 1G into DFU Mode (hold Power + Home for 10s, release Power, keep holding Home for 10s).${C_RESET}"
    read -r -p "Press Enter once in DFU Mode (or 'q' to cancel): " ans || true
    if [[ "$ans" == "q" || "$ans" == "Q" ]]; then
      return 1
    fi
    refresh_device_status
  fi

  if [[ "$STATUS_MODE" == "WTF" ]]; then
    echo "${C_CYAN}[Auto] Detected WTF Mode (0x1222); running Pwnage 2.0 first...${C_RESET}"
    if ! run_pwn_step; then
      echo "${C_RED}[FAIL] Pwnage 2.0 failed; please re-enter DFU and try again.${C_RESET}"
      return 1
    fi
  fi

  pause_finder_shield
  local boot_args=()
  [[ "$USE_JB_VARIANT" -eq 1 ]] && boot_args+=(--jb)
  set +e
  "$TETHERED_SH" "${boot_args[@]}"
  local rc=$?
  set -e
  pause_finder_shield
  return "$rc"
}

run_flash_with_usb_retry() {
  # Usage: run_flash_with_usb_retry <untethered:0|1> <jb:0|1>
  local is_untether="$1" is_jb="$2"
  prompt_ecid
  while true; do
    pause_finder_shield
    echo ""
    echo "${C_BOLD}Select USB transport mode for idevicerestore:${C_RESET}"
    echo "  [1] System /var/run/usbmuxd (recommended)"
    echo "  [2] idevicerestore --exclusive-usb (may prompt for sudo)"
    echo "  [3] Temporarily stop system usbmuxd/deviceinterfaced & use bundled private usbmuxd (sudo; auto-restored)"
    echo "  [0] Cancel"
    read -r -p "Choose [1-3/0, default 1]: " usb_choice || true
    usb_choice="${usb_choice:-1}"

    local fargs=()
    [[ "$is_untether" -eq 1 ]] && fargs+=(--write-nor-untethered --confirm-nor-write)
    [[ "$is_jb" -eq 1 ]] && fargs+=(--jb)
    if [[ -n "$SAVED_ECID" ]]; then
      fargs+=(--ecid "$SAVED_ECID")
    else
      fargs+=(--no-ecid)
    fi

    case "$usb_choice" in
      1) ;;
      2) fargs+=(--exclusive-usb) ;;
      3) fargs+=(--stop-system-usbmuxd) ;;
      0) return 1 ;;
      *) echo "Invalid option."; continue ;;
    esac

    set +e
    "$FLASH_SH" "${fargs[@]}"
    local rc=$?
    set -e
    pause_finder_shield

    if [[ "$rc" -eq 0 ]]; then
      return 0
    fi

    echo ""
    echo "${C_RED}[WARN] idevicerestore exited with code ${rc}.${C_RESET}"
    read -r -p "Retry with another USB transport mode? [Y/n]: " retry_ans || true
    if [[ "$retry_ans" =~ ^[Nn]$ ]]; then
      return "$rc"
    fi
  done
}

wizard_flash_ios41() {
  echo ""
  echo "${C_BOLD}${C_CYAN}=== [2] Flash Custom iOS 4.1 (8B117) to iPod touch 1G ===${C_RESET}"

  if [[ ! -f "${CUSTOM_IPSW}/BuildManifest.plist" && ! -f "${CUSTOM_IPSW_JB}/BuildManifest.plist" ]]; then
    echo "${C_YELLOW}[WARN] No built custom iOS 4.1 firmware found under ${OUT_DIR}/.${C_RESET}"
    echo "       Run option [1] Build Custom iOS 4.1 Firmware first."
    press_enter
    return 0
  fi

  local flash_jb=0
  if [[ -f "${CUSTOM_IPSW_JB}/BuildManifest.plist" && -f "${CUSTOM_IPSW}/BuildManifest.plist" ]]; then
    read -r -p "Flash Jailbroken iOS 4.1 (Cydia/APT/dpkg/MobileSubstrate/OpenSSH)? [Y/n]: " jb_ch || true
    [[ ! "$jb_ch" =~ ^[Nn]$ ]] && flash_jb=1
  elif [[ -f "${CUSTOM_IPSW_JB}/BuildManifest.plist" ]]; then
    flash_jb=1
    echo "Selected variant: ${C_GREEN}Jailbroken iOS 4.1${C_RESET}"
  else
    flash_jb=0
    echo "Selected variant: Standard iOS 4.1"
  fi
  USE_JB_VARIANT="$flash_jb"

  local want_untether=1
  local target_nor_dir="$NOR_IPSW_STD"
  [[ "$flash_jb" -eq 1 ]] && target_nor_dir="$NOR_IPSW_JB"

  echo ""
  read -r -p "Install Untethered Cold Boot (writes patched LLB/iBoot/DeviceTree to NOR)? [Y/n]: " ut_ch || true
  if [[ "$ut_ch" =~ ^[Nn]$ ]]; then
    want_untether=0
  fi

  if [[ "$want_untether" -eq 1 ]]; then
    if [[ ! -f "${target_nor_dir}/BuildManifest.plist" ]]; then
      echo "${C_YELLOW}[INFO] Untethered NOR staging IPSW not built yet; generating it now...${C_RESET}"
      local py="${REPO_ROOT}/.venv/bin/python"
      [[ -x "$py" ]] || py="python3"
      "$py" "${SCRIPT_DIR}/build_n45_untethered.py" || { press_enter; return 1; }
    fi
    echo ""
    echo "${C_YELLOW}${C_BOLD}[Untethered NOR Notice]${C_RESET}"
    echo "  * Flashes verified LLB + GPT-patched iBoot + hybrid DeviceTree to NOR (641,396 B, -4,464 B vs stock)."
    echo "  * Erases NAND and installs iOS 4.1 (8B117) ($([[ "$flash_jb" -eq 1 ]] && echo "Jailbroken" || echo "Standard"))."
    echo "  * Risk: Modifies NOR flash. S5L8900 BootROM is immutable — holding Power + Home for 10s"
    echo "    always enters DFU Mode to restore stock 3.1.3 or tethered boot if needed."
    echo ""
    read -r -p "Press Enter to begin Untethered install (or Ctrl+C to cancel)... " _ || return 0
  else
    echo ""
    echo "${C_CYAN}[Tethered Mode] NOR will NOT be touched (-x); tethered boot via USB will be required after power-off.${C_RESET}"
    read -r -p "Press Enter to begin Tethered install (or Ctrl+C to cancel)... " _ || return 0
  fi

  # Step 1 & 2: Ensure Pwned DFU + Restore Ramdisk
  refresh_device_status
  if [[ "$STATUS_MODE" != "N45_RESTORE_OR_NORMAL" ]]; then
    if [[ "$STATUS_MODE" != "PWNED_DFU" ]]; then
      echo ""
      echo "${C_BOLD}>>> [Step 1/3] Enter Pwned DFU (Pwnage 2.0) <<<${C_RESET}"
      echo "Put your iPod touch 1G into DFU Mode:"
      echo "  Hold Power + Home for 10s (screen goes black) -> release Power, keep holding Home for 10s."
      read -r -p "Press Enter when device is in DFU Mode... " _ || return 0
      if ! run_pwn_step; then
        echo "${C_RED}[FAIL] Pwnage 2.0 failed; re-enter DFU and try again.${C_RESET}"
        press_enter
        return 1
      fi
    else
      echo "${C_GREEN}[OK] Device already in Pwned DFU (Pwnage 2.0).${C_RESET}"
    fi

    echo ""
    echo "${C_BOLD}>>> [Step 2/3] Boot 4.1 Restore Ramdisk (PID=0x1291) <<<${C_RESET}"
    local rd_flags=()
    if [[ "$want_untether" -eq 1 ]]; then
      if [[ -f "$JB_KC" ]]; then
        rd_flags=(--jb)
      elif [[ -f "$NOR_KC" ]]; then
        rd_flags=(--kc "$NOR_KC")
      fi
    elif [[ "$flash_jb" -eq 1 ]]; then
      rd_flags=(--jb)
    fi
    if ! run_ramdisk_step "${rd_flags[@]}"; then
      echo "${C_RED}[FAIL] Restore Ramdisk failed to enumerate PID=0x1291.${C_RESET}"
      press_enter
      return 1
    fi
  else
    echo "${C_YELLOW}[Note] Detected PID=0x1291 (Restore or Normal Mode).${C_RESET}"
    read -r -p "Is the device ALREADY booted into our 4.1 Restore Ramdisk? [y/N]: " rd_ok || true
    if [[ ! "$rd_ok" =~ ^[Yy]$ ]]; then
      echo "Please enter DFU Mode (Power + Home 10s -> Home 10s) and re-select [2]."
      press_enter
      return 0
    fi
  fi

  # Step 3: Flash via idevicerestore
  echo ""
  if [[ "$want_untether" -eq 1 ]]; then
    echo "${C_BOLD}>>> [Step 3/3] Flash Untethered NOR + iOS 4.1 RootFS <<<${C_RESET}"
  else
    echo "${C_BOLD}>>> [Step 3/3] Flash iOS 4.1 RootFS to NAND (-x, NOR untouched) <<<${C_RESET}"
  fi

  if ! run_flash_with_usb_retry "$want_untether" "$flash_jb"; then
    echo "${C_RED}[FAIL] Flash did not complete.${C_RESET}"
    press_enter
    return 1
  fi

  if [[ "$want_untether" -eq 1 ]]; then
    echo ""
    echo "${C_GREEN}${C_BOLD}[SUCCESS] Untethered iOS 4.1 (8B117) installed!${C_RESET}"
    echo "          Your iPod touch 1G will now cold-boot directly into iOS 4.1 without USB."
  else
    echo ""
    echo "${C_BOLD}>>> [Step 4/4] Tethered Boot iOS 4.1 <<<${C_RESET}"
    echo "RootFS restore finished! Enter DFU Mode (Power + Home 10s -> Home 10s) to boot iOS 4.1."
    read -r -p "Press Enter when device is in DFU Mode... " _ || true
    if run_nand_boot_step; then
      echo "${C_GREEN}${C_BOLD}[SUCCESS] Tethered boot launched! Watch your iPod touch 1G screen.${C_RESET}"
    else
      echo "${C_RED}[WARN] Tethered boot failed; you can retry anytime from Advanced -> [1].${C_RESET}"
    fi
  fi
  press_enter
}

menu_diagnostics() {
  while true; do
    pause_finder_shield
    echo ""
    echo "${C_BOLD}--- Diagnostics & USB Tools ---${C_RESET}"
    echo "  [1] Run patched iBSS preflight check (tethered_boot.sh --check)"
    echo "  [2] Inspect current USB enumeration (tethered_boot.sh --usb-check)"
    echo "  [3] Probe private usbmuxd logs (flash_4.1_rootfs.sh --probe-only)"
    echo "  [4] Query Normal Mode device info (ideviceinfo)"
    echo "  [5] Stream live device syslog (idevicesyslog; Ctrl+C to stop)"
    echo "  [0] Back"
    read -r -p "Select [0-5]: " dch || true
    case "$dch" in
      1) set +e; "$TETHERED_SH" --check; set -e; press_enter ;;
      2) set +e; "$TETHERED_SH" --usb-check; set -e; press_enter ;;
      3) set +e; "$FLASH_SH" --probe-only; set -e; press_enter ;;
      4)
        if [[ -x "$IDEVICEINFO" ]]; then
          set +e; "$IDEVICEINFO"; set -e
        else
          echo "ideviceinfo not found."
        fi
        press_enter
        ;;
      5)
        if [[ -x "$IDEVICESYSLOG" ]]; then
          echo "Streaming syslog (press Ctrl+C to stop)..."
          set +e; "$IDEVICESYSLOG"; set -e
        else
          echo "idevicesyslog not found."
        fi
        press_enter
        ;;
      0) return 0 ;;
      *) echo "Invalid option." ;;
    esac
  done
}

menu_untethered_lab() {
  while true; do
    pause_finder_shield
    echo ""
    echo "${C_BOLD}--- Untethered Boot Lab (RAM Tests & NOR Audit, ZERO NOR Writes) ---${C_RESET}"
    echo "  [1] RAM Test: Load patched GPT iBoot -> hybrid DeviceTree -> 'fsboot'"
    echo "  [2] RAM Test: Load compiled OpeniBoot N45AP IMG3"
    echo "  [3] View S5L8900 1 MiB CFI NOR budget audit (nor-layout-audit.json)"
    echo "  [0] Back"
    read -r -p "Select [0-3]: " uch || true
    case "$uch" in
      1) set +e; "$UNTETHER_RAM_SH" --iboot-fsboot; set -e; press_enter ;;
      2) set +e; "$UNTETHER_RAM_SH" --openiboot; set -e; press_enter ;;
      3) set +e; "$UNTETHER_RAM_SH" --nor-audit; set -e; press_enter ;;
      0) return 0 ;;
      *) echo "Invalid option." ;;
    esac
  done
}

restore_stock_313() {
  echo ""
  echo "${C_BOLD}--- Restore Stock Apple iOS 3.1.3 (Recovery / Unbrick) ---${C_RESET}"
  if [[ ! -f "$STOCK_313_IPSW" ]]; then
    echo "${C_RED}Missing stock 3.1.3 IPSW: $STOCK_313_IPSW${C_RESET}"
    press_enter
    return 0
  fi
  echo "IPSW: $STOCK_313_IPSW"
  echo "Put your iPod touch 1G into DFU or Recovery Mode (hold Power + Home 10s)."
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

menu_advanced() {
  local py="${REPO_ROOT}/.venv/bin/python"
  [[ -x "$py" ]] || py="python3"
  while true; do
    pause_finder_shield
    echo ""
    echo "${C_BOLD}--- [3] Advanced Options ---${C_RESET}"
    echo "  Active Standalone Variant: $([[ "$USE_JB_VARIANT" -eq 1 ]] && echo "${C_GREEN}Jailbroken 4.1 (--jb)${C_RESET}" || echo "Standard 4.1")"
    echo "  [1] Tethered Boot iOS 4.1 (Auto WTF Pwn + NAND Boot)"
    echo "  [2] Enter Pwned DFU Only (WTF 0x1222 -> Pwnage 2.0) & Capture ECID"
    echo "  [3] Boot 4.1 Restore Ramdisk Only & Verify USB (PID=0x1291)"
    echo "  [4] Flash Custom 4.1 RootFS Only (Requires Ramdisk PID=0x1291, -x no NOR)"
    echo "  [5] Untethered Boot Lab (RAM iBoot fsboot / OpeniBoot RAM / NOR Audit)"
    echo "  [6] Diagnostics / USB Probe / Live Syslog Capture"
    echo "  [7] Restore Stock Apple iOS 3.1.3 (Recovery / Unbrick)"
    echo "  [8] Compile OpeniBoot N45AP Fallback (requires arm-none-eabi-gcc)"
    echo "  [9] Toggle Active Standalone Variant (Standard <-> Jailbreak)"
    echo "  [0] Back to Main Menu"
    read -r -p "Select [0-9]: " ach || true
    case "$ach" in
      1) set +e; run_nand_boot_step; set -e; press_enter ;;
      2) set +e; run_pwn_step; set -e; press_enter ;;
      3)
        read -r -p "Enable --usb-debug? [y/N]: " dbg || true
        set +e
        if [[ "$dbg" =~ ^[Yy]$ ]]; then
          run_ramdisk_step --usb-debug
        else
          run_ramdisk_step
        fi
        set -e
        press_enter
        ;;
      4) set +e; run_flash_with_usb_retry 0 "$USE_JB_VARIANT"; set -e; press_enter ;;
      5) menu_untethered_lab ;;
      6) menu_diagnostics ;;
      7) restore_stock_313 ;;
      8) set +e; "$py" "${SCRIPT_DIR}/build_openiboot_n45.py" && "$py" "${SCRIPT_DIR}/verify_n45.py"; set -e; press_enter ;;
      9)
        if [[ "$USE_JB_VARIANT" -eq 0 ]]; then
          if [[ ! -d "$CUSTOM_IPSW_JB" ]]; then
            echo "${C_YELLOW}[WARN] Jailbroken IPSW not built yet; build it via Main Menu [1].${C_RESET}"
            press_enter
          else
            USE_JB_VARIANT=1
          fi
        else
          USE_JB_VARIANT=0
        fi
        ;;
      0) return 0 ;;
      *) echo "Invalid option." ;;
    esac
  done
}

while true; do
  print_banner
  echo "  ${C_BOLD}[1]${C_RESET} Build Custom iOS 4.1 Firmware (Auto-download + iPod1,1 3.1.3, Jailbreak [Y/n])"
  echo "  ${C_BOLD}[2]${C_RESET} Flash iOS 4.1 to iPod touch 1G (Untethered Cold Boot [Y/n])"
  echo "  ${C_BOLD}[3]${C_RESET} Advanced Options (Tethered Boot / Standalone Steps / RAM Lab / Stock 3.1.3)"
  echo "  ${C_BOLD}[r]${C_RESET} Refresh Device Status"
  echo "  ${C_BOLD}[0]${C_RESET} Exit (Auto-Resume Finder Agents)"
  echo ""
  read -r -p "Select an option [1-3/r/0]: " choice || break

  case "$choice" in
    1) wizard_build_firmware ;;
    2) wizard_flash_ios41 ;;
    3) menu_advanced ;;
    r|R|"") ;;
    0|q|Q) break ;;
    *) echo "Invalid option: $choice"; sleep 1 ;;
  esac
done

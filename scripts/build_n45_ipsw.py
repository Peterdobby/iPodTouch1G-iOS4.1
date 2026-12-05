#!/usr/bin/env python3
"""Assemble an idevicerestore-compatible Custom IPSW directory for iPod touch 1G (iPod1,1 / N45AP).

Uses the already-built N45AP 4.1 components in out/ plus stock 3.1.3 N45AP
non-flashed artwork/WTF/bootloader assets. Safety guarantees:
  - Zero baseband firmware (.bbfw) files
  - Keeps stock Apple-signed 3.1.3 LLB/iBoot inside all_flash.n45ap.production/
    as defense-in-depth (NOR is also excluded at restore time via idevicerestore -x)
  - Sets MinimumSystemPartition=800 and SystemPartitionPadding for 8/16/32 GB NAND
  - Validates the resulting IPSW directory with bundled idevicerestore --ipsw-info
"""

import hashlib
import os
import plistlib
import shutil
import struct
import subprocess
import zipfile
from pathlib import Path

from Crypto.Cipher import AES
from prepare_n45 import A, IPSW, OUT, TOOLS

OUT_IPSW_DIR = OUT / "custom_ipsw_4.1_n45ap"
PWNED_WTF_OUT = OUT / "WTF.s5l8900xall.pwned.dfu"
STOCK_WTF_SHA1 = "cb96954185a91712c47f20adb519db45a318c30f"
PWNED_WTF_SHA256 = "46208102527414183a8f307cbc17ad20893028267c753f3e528de8450d599605"
KEY_837 = bytes.fromhex("188458A6D15034DFE386F23B61D43774")
ROOTFS_SRC = OUT / "candidate_4.1_n45ap" / "rootfs_4.1_n45ap.dmg"
ROOTFS_IPSW_NAME = "018-7058-113.dmg"
RAMDISK_IPSW_NAME = "018-7079-079.dmg"
KERNEL_IPSW_NAME = "kernelcache.release.s5l8900x"
MIN_SYSTEM_PARTITION_MIB = 800
SYSTEM_PARTITION_PADDING = {"4": 128, "8": 128, "16": 128, "32": 128}


def build_pwned_wtf_s5l8900xall(ipsw_313: Path) -> Path:
    """Build Pwnage 2.0 patched WTF.s5l8900xall.pwned.dfu for macOS WTF (0x1222) -> Pwned DFU (0x1227).

    Matches Legacy-iOS-Kit's device_s5l8900xall() Pwnage 2.0 payload byte-for-byte
    (SRTG: iBoot-636.66.3x, IMG3/8900 signature check bypassed).
    """
    with zipfile.ZipFile(ipsw_313) as z3:
        raw = z3.read("Firmware/dfu/WTF.s5l8900xall.RELEASE.dfu")
    assert len(raw) == 62602, f"Unexpected WTF.s5l8900xall size: {len(raw)}"
    assert hashlib.sha1(raw).hexdigest() == STOCK_WTF_SHA1, "Unexpected WTF.s5l8900xall SHA-1"

    buf = bytearray(raw)
    # 1. Extend 8900 cert_len by 0x54 (84 bytes) for Pwnage 2.0 X.509 stack overflow
    assert struct.unpack_from("<I", buf, 0x18)[0] == 0x0C0A
    struct.pack_into("<I", buf, 0x18, 0x0C5E)
    # 2. Mark SRTG string iBoot-636.66.33 -> iBoot-636.66.3x
    assert buf[0x00A80:0x00A8F] == b"iBoot-636.66.33"
    buf[0x00A8E] = ord("x")
    # 3. Bypass signature check failure in loaded WTF (negs r0, r0 -> movs r0, #0)
    assert buf[0x080FC:0x080FE] == bytes.fromhex("4042")
    buf[0x080FC:0x080FE] = bytes.fromhex("0020")
    # 4. Adjust ASN.1 DER certificate lengths by +0x54 and append 84-byte Pwnage 2.0 tail
    assert buf[0x0F13E] == 0x4B and buf[0x0F388] == 0x01
    buf[0x0F13E] = 0x9F
    buf[0x0F388] = 0x55
    tail = b"\x00" * 48 + struct.pack("<I", 1) + b"\x00" * 28 + struct.pack("<I", 0x200057EC)
    assert len(tail) == 0x54
    buf.extend(tail)
    # 5. Recompute 8900 header signature (AES-CBC Key 837 over SHA-1(header[:0x40])[:16])
    hdr_sig = AES.new(KEY_837, AES.MODE_CBC, b"\x00" * 16).encrypt(
        hashlib.sha1(buf[:0x40]).digest()[:16]
    )
    buf[0x40:0x50] = hdr_sig

    out_bytes = bytes(buf)
    got_sha256 = hashlib.sha256(out_bytes).hexdigest()
    assert got_sha256 == PWNED_WTF_SHA256, f"Pwned WTF SHA-256 mismatch: {got_sha256}"
    PWNED_WTF_OUT.parent.mkdir(parents=True, exist_ok=True)
    PWNED_WTF_OUT.write_bytes(out_bytes)
    print(f"[WTF/Pwnage 2.0] Built {PWNED_WTF_OUT} ({len(out_bytes)} B, SHA-256: {got_sha256})")
    return PWNED_WTF_OUT


def build_n45_custom_ipsw() -> Path:
    ipsw_313 = IPSW / "iPod1,1_3.1.3_7E18_Restore.ipsw"
    ipsw_41_n82 = IPSW / "iPhone1,2_4.1_8B117_Restore.ipsw"

    required = [
        ipsw_313,
        ipsw_41_n82,
        ROOTFS_SRC,
        OUT / "ramdisk.n45ap.4.1.img3",
        OUT / "kernelcache.n45ap.4.1.img3",
        OUT / "DeviceTree.n45ap.4.1.img3",
        OUT / "iBSS.n45ap.4.1.dfu",
        OUT / "iBEC.n45ap.4.1.dfu",
    ]
    for path in required:
        if not path.is_file():
            raise FileNotFoundError(f"Missing required build input: {path} (run ./build_all.sh first)")

    # 0. Build Pwnage 2.0 patched WTF.s5l8900xall for native macOS WTF -> Pwned DFU
    build_pwned_wtf_s5l8900xall(ipsw_313)

    if OUT_IPSW_DIR.exists():
        shutil.rmtree(OUT_IPSW_DIR)

    dfu_dir = OUT_IPSW_DIR / "Firmware" / "dfu"
    flash_dir = OUT_IPSW_DIR / "Firmware" / "all_flash" / "all_flash.n45ap.production"
    dfu_dir.mkdir(parents=True, exist_ok=True)
    flash_dir.mkdir(parents=True, exist_ok=True)

    # 1. Copy built 4.1 N45AP components
    shutil.copy2(ROOTFS_SRC, OUT_IPSW_DIR / ROOTFS_IPSW_NAME)
    shutil.copy2(OUT / "ramdisk.n45ap.4.1.img3", OUT_IPSW_DIR / RAMDISK_IPSW_NAME)
    shutil.copy2(OUT / "kernelcache.n45ap.4.1.img3", OUT_IPSW_DIR / KERNEL_IPSW_NAME)
    shutil.copy2(OUT / "iBSS.n45ap.4.1.dfu", dfu_dir / "iBSS.n45ap.RELEASE.dfu")
    shutil.copy2(OUT / "iBEC.n45ap.4.1.dfu", dfu_dir / "iBEC.n45ap.RELEASE.dfu")

    # 2. Populate stock 3.1.3 N45AP WTF and all_flash assets.
    #    Keep stock signed 3.1.3 LLB/iBoot in all_flash as defense-in-depth since
    #    NOR flashing is strictly excluded via idevicerestore -x.
    with zipfile.ZipFile(ipsw_313) as z3:
        for fn in ("WTF.n45ap.RELEASE.dfu", "WTF.s5l8900xall.RELEASE.dfu"):
            (dfu_dir / fn).write_bytes(z3.read(f"Firmware/dfu/{fn}"))

        prefix3 = "Firmware/all_flash/all_flash.n45ap.production/"
        for info in z3.infolist():
            if info.filename.startswith(prefix3) and not info.is_dir():
                rel = info.filename[len(prefix3):]
                if rel == "DeviceTree.n45ap.img3":
                    continue
                (flash_dir / rel).write_bytes(z3.read(info.filename))

        r3_pl = plistlib.loads(z3.read("Restore.plist"))

    # Replace DeviceTree with the built hybrid 4.1 N45AP DeviceTree
    shutil.copy2(OUT / "DeviceTree.n45ap.4.1.img3", flash_dir / "DeviceTree.n45ap.img3")

    # 3. Write Restore.plist for iPod1,1 / N45AP / 4.1 (8B117)
    r4_pl = dict(r3_pl)
    r4_pl["DeviceClass"] = "iPod"
    r4_pl["ProductVersion"] = "4.1"
    r4_pl["ProductBuildVersion"] = "8B117"
    r4_pl["ProductType"] = "iPod1,1"
    r4_pl["SupportedProductTypes"] = ["iPod1,1"]
    r4_pl["DeviceMap"] = [
        {
            "BDID": 2,
            "BoardConfig": "n45ap",
            "CPID": 35072,
            "Platform": "s5l8900x",
            "SCEP": 5,
        }
    ]
    r4_pl["FirmwareDirectory"] = "Firmware"
    r4_pl["SystemRestoreImages"] = {"User": ROOTFS_IPSW_NAME}
    r4_pl["RestoreRamDisks"] = {"User": RAMDISK_IPSW_NAME, "Update": RAMDISK_IPSW_NAME}
    r4_pl["RamDisksByPlatform"] = {
        "s5l8900x": {"User": RAMDISK_IPSW_NAME, "Update": RAMDISK_IPSW_NAME}
    }
    r4_pl["RestoreKernelCaches"] = {"Release": KERNEL_IPSW_NAME}
    r4_pl["KernelCachesByPlatform"] = {"s5l8900x": {"Release": KERNEL_IPSW_NAME}}
    r4_pl["KernelCachesByTarget"] = {"n45": {"Release": KERNEL_IPSW_NAME}}
    r4_pl["MinimumSystemPartition"] = MIN_SYSTEM_PARTITION_MIB
    r4_pl["SystemPartitionPadding"] = dict(SYSTEM_PARTITION_PADDING)
    with open(OUT_IPSW_DIR / "Restore.plist", "wb") as f:
        plistlib.dump(r4_pl, f, fmt=plistlib.FMT_XML)

    # 4. Write BuildManifest.plist (required by idevicerestore for iOS 4.x)
    with zipfile.ZipFile(ipsw_41_n82) as z4:
        bm4 = plistlib.loads(z4.read("BuildManifest.plist"))

    bi0 = next(
        bi for bi in bm4["BuildIdentities"] if bi.get("Info", {}).get("RestoreBehavior") == "Erase"
    )
    bi0["ApBoardID"] = "0x02"
    bi0["ApChipID"] = "0x8900"
    bi0["ApSecurityDomain"] = "0x01"
    bi0["Info"]["DeviceClass"] = "n45ap"
    bi0["Info"]["MinimumSystemPartition"] = MIN_SYSTEM_PARTITION_MIB

    manifest = bi0["Manifest"]
    for key, entry in list(manifest.items()):
        info = entry.get("Info", {})
        path = info.get("Path", "")
        if key == "OS":
            info["Path"] = ROOTFS_IPSW_NAME
        elif key == "RestoreRamDisk":
            info["Path"] = RAMDISK_IPSW_NAME
        elif path == "kernelcache.release.n82":
            info["Path"] = KERNEL_IPSW_NAME
        elif "all_flash.n82ap.production/" in path:
            info["Path"] = path.replace(
                "all_flash.n82ap.production/", "all_flash.n45ap.production/"
            ).replace("n82ap", "n45ap")
        elif "Firmware/dfu/" in path:
            info["Path"] = path.replace("n82ap", "n45ap")
        target_file = OUT_IPSW_DIR / info["Path"]
        assert target_file.is_file(), f"Missing BuildManifest component {key}: {info['Path']}"
        entry.pop("Digest", None)
        entry.pop("PartialDigest", None)

    bm_out = {
        "BuildIdentities": [bi0],
        "ManifestVersion": bm4.get("ManifestVersion", 0),
        "ProductBuildVersion": "8B117",
        "ProductVersion": "4.1",
        "SupportedProductTypeIDs": r3_pl["SupportedProductTypeIDs"],
        "SupportedProductTypes": ["iPod1,1"],
    }
    with open(OUT_IPSW_DIR / "BuildManifest.plist", "wb") as f:
        plistlib.dump(bm_out, f, fmt=plistlib.FMT_XML)

    # 5. Enforce zero baseband firmware files
    bbfw = [p for p in OUT_IPSW_DIR.rglob("*") if p.is_file() and p.suffix.lower() == ".bbfw"]
    assert not bbfw, f"Forbidden baseband firmware found: {bbfw}"

    # 6. Validate with bundled idevicerestore --ipsw-info
    idevicerestore = TOOLS / "idevicerestore"
    if idevicerestore.is_file() and os.access(idevicerestore, os.X_OK):
        res = subprocess.run(
            [str(idevicerestore), "--ipsw-info", str(OUT_IPSW_DIR)],
            capture_output=True,
            text=True,
            check=True,
        )
        out = res.stdout.strip()
        assert "Product Version: 4.1" in out and "Build: 8B117" in out, out
        assert "Supported Product Types: iPod1,1" in out, out
        assert "ChipID: 8900" in out and "BoardID: 02" in out and "Model: n45ap" in out, out
        print("[idevicerestore --ipsw-info]")
        for line in out.splitlines():
            print(" ", line)

    print(
        f"[DONE] Custom IPSW directory ready: {OUT_IPSW_DIR} "
        f"(iPod1,1 / N45AP, MinimumSystemPartition={MIN_SYSTEM_PARTITION_MIB} MiB, zero .bbfw verified)"
    )
    return OUT_IPSW_DIR


if __name__ == "__main__":
    build_n45_custom_ipsw()

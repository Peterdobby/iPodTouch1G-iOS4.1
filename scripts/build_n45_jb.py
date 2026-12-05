#!/usr/bin/env python3
"""Optional --jailbreak build for iPod touch 1G (iPod1,1 / N45AP) iOS 4.1 (8B117).

Reuses the already-verified N45AP 4.1 kernelcache and RootFS without modifying
the stable non-jailbreak outputs. Modeled after LukeZGD/Legacy-iOS-Kit's
iPhone 3G (iPhone1,2) iOS 4.1 (8B117) pre-jailbroken IPSW pipeline:
  1. Applies the 12 Legacy-iOS-Kit 8B117 ARMv6 kernel jailbreak patches
     (vm_map_enter, AMFI, cs_enforcement, task_for_pid(0), sandbox) on top of
     our verified N45AP kernel Mach-O -> out/kernelcache.n45ap.4.1.jb.img3.
  2. Integrates ARMv6 Cydia, APT, dpkg, Melder, MobileSubstrate, rw fstab,
     and optional OpenSSH into a copy of work/build/rootfs_4.1_n45ap.hfs ->
     out/candidate_4.1_n45ap_jb/rootfs_4.1_n45ap_jb.dmg.
  3. Runs fsck_hfs -fn + readback verification and assembles
     out/custom_ipsw_4.1_n45ap_jb/ (validated via idevicerestore --ipsw-info).
"""

import argparse
import gzip
import hashlib
import json
import os
import plistlib
import shutil
import subprocess
import urllib.request
import zipfile
from pathlib import Path

from build_custom_ipsw import run
from build_hybrid_dt import build_img3
from build_n45_ipsw import (
    KERNEL_IPSW_NAME,
    RAMDISK_IPSW_NAME,
    ROOTFS_IPSW_NAME,
    SYSTEM_PARTITION_PADDING,
    build_pwned_wtf_s5l8900xall,
)
from hfs_audit import HfsPlusVolume, UdifPartitionReader
from prepare_n45 import A, B, IPSW, OUT, TOOLS, WORK, digest
from unpack_ipsw import decompress_complzss, decrypt_aes_cbc, parse_img3_data

JB_CACHE = WORK / "jb_cache"
JB_HFS = B / "rootfs_4.1_n45ap_jb.hfs"
JB_KC_MACHO = B / "kernelcache_4.1_n45ap_jb.macho"
JB_KC_IMG3 = OUT / "kernelcache.n45ap.4.1.jb.img3"
JB_PACKAGE = OUT / "candidate_4.1_n45ap_jb"
JB_IPSW_DIR = OUT / "custom_ipsw_4.1_n45ap_jb"
JB_MIN_SYSTEM_PARTITION_MIB = 950

LIK_JB_BASE = "https://raw.githubusercontent.com/LukeZGD/Legacy-iOS-Kit/main/resources/jailbreak"

# Audited 12-region ARMv6 iOS 4.1 (8B117, iPhone1,2) jailbreak kernel patches
# from Legacy-iOS-Kit Down_iPhone1,2_4.1_8B117.bundle/kernelcache.release.patch.
# Zero overlap with N45AP UID AES (0x57ed00), Effaceable RAM (0x5d7000..0x5dce40),
# or AppleKeyStore D-key/sysbag (0x644b40..0x6472a0).
KERNEL_JB_PATCHES = [
    (0x0422C6, "33d4", "0028", "vm_map_enter max_prot / PROT_EXEC"),
    (0x24AAC4, "00", "01", "PE_i_can_has_debugger / debug flag"),
    (0x34C090, "00", "01", "mac_proc_enforce / cs enforcement"),
    (0x350372, "e0", "a0", "task_for_pid(0)"),
    (0x369F74, "79ffffeb04", "14009de500", "sandbox / vnode signature gate 1"),
    (0x369F7A, "10", "50", "sandbox / vnode signature gate 2"),
    (0x369F7F, "0a", "1a", "sandbox / vnode signature gate 3"),
    (0x5374C4, "fff716ff", "00200020", "AMFI code signature verify 1"),
    (0x5374F8, "fff7fcfe", "00200020", "AMFI code signature verify 2"),
    (0x5378C5, "28", "20", "AMFI evaluate trust"),
    (0x5378D0, "051e", "0025", "AMFI signature result"),
    (0x53850C, "ff", "00", "AMFI enforcement flag"),
]


def fetch_jb_asset(rel_name: str) -> Path:
    """Download and cache a Legacy-iOS-Kit ARMv6 jailbreak tarball under work/jb_cache/."""
    JB_CACHE.mkdir(parents=True, exist_ok=True)
    dst = JB_CACHE / rel_name
    if not dst.is_file() or dst.stat().st_size == 0:
        url = f"{LIK_JB_BASE}/{rel_name}"
        tmp = dst.with_suffix(dst.suffix + ".partial")
        print(f"[jb] Downloading {url} ...", flush=True)
        urllib.request.urlretrieve(url, tmp)
        tmp.replace(dst)
    if dst.suffix == ".gz":
        tar_path = dst.with_suffix("")
        if not tar_path.is_file() or tar_path.stat().st_mtime < dst.stat().st_mtime:
            with gzip.open(dst, "rb") as fin, open(tar_path, "wb") as fout:
                shutil.copyfileobj(fin, fout)
        return tar_path
    return dst


def build_jb_kernelcache() -> Path:
    """Apply audited 8B117 jailbreak patches on top of verified N45AP 4.1 kernel Mach-O."""
    base_macho_path = B / "kernelcache_4.1_n45ap.macho"
    if not base_macho_path.is_file():
        raise FileNotFoundError(f"Missing {base_macho_path}; run base build first.")

    orig_stock = (A / "kernelcache_4.1_n82ap.macho").read_bytes()
    buf = bytearray(base_macho_path.read_bytes())
    assert len(buf) == len(orig_stock) == 8015872

    for off, exp_hex, rep_hex, desc in KERNEL_JB_PATCHES:
        exp = bytes.fromhex(exp_hex)
        rep = bytes.fromhex(rep_hex)
        assert len(exp) == len(rep)
        actual = bytes(buf[off : off + len(exp)])
        assert actual == exp, f"JB kernel patch mismatch @ {off:#x} ({desc}): {actual.hex()} != {exp_hex}"
        buf[off : off + len(rep)] = rep

    patched = bytes(buf)
    # Confirm BasebandSPI/H5 regions remain completely untouched
    assert patched[0x297000:0x326000] == orig_stock[0x297000:0x326000]
    assert patched[0x3807A4:0x38624C] == orig_stock[0x3807A4:0x38624C]
    JB_KC_MACHO.write_bytes(patched)

    temp = B / "kernelcache-n45.img3.template"
    if not temp.is_file():
        with zipfile.ZipFile(IPSW / "iPhone1,2_4.1_8B117_Restore.ipsw") as z:
            template = z.read("kernelcache.release.n82")
        enc, sz = parse_img3_data(template)
        comp = decrypt_aes_cbc(
            enc, sz, "7238dcea75bf213eff209825a03add51", "0295d4ef87b9db687b44f54c8585d2b6"
        )
        temp.write_bytes(build_img3("krnl", comp, template))

    subprocess.run(
        [str(TOOLS / "xpwntool"), str(JB_KC_MACHO), str(JB_KC_IMG3), "-t", str(temp)],
        check=True,
    )
    payload, sz = parse_img3_data(JB_KC_IMG3.read_bytes())
    assert decompress_complzss(payload[:sz]) == patched, "JB kernelcache roundtrip mismatch"
    print(f"[jb] Built {JB_KC_IMG3} ({JB_KC_IMG3.stat().st_size} B, 12 JB patches roundtrip verified)")
    return JB_KC_IMG3


def hfs_jb(*args):
    return run([str(TOOLS / "hfsplus"), str(JB_HFS), *map(str, args)])


def fsck_virtual_hfs(hfs_path: Path, log_path: Path):
    attached = subprocess.check_output(
        [
            "/usr/bin/hdiutil",
            "attach",
            "-readonly",
            "-nomount",
            "-imagekey",
            "diskimage-class=CRawDiskImage",
            "-plist",
            str(hfs_path),
        ]
    )
    entities = plistlib.loads(attached)["system-entities"]
    dev = next(x["dev-entry"] for x in entities if x.get("volume-kind") == "hfs")
    assert dev.startswith("/dev/disk")
    try:
        fsck = subprocess.run(["/sbin/fsck_hfs", "-fn", dev], capture_output=True, text=True)
        log_path.write_text(fsck.stdout + fsck.stderr)
        assert fsck.returncode == 0 and "appears to be OK" in fsck.stdout, fsck.stdout + fsck.stderr
    finally:
        subprocess.run(["/usr/bin/hdiutil", "detach", dev], check=True, capture_output=True)


def build_jb_rootfs(include_openssh: bool = True, enable_stashing: bool = False) -> tuple[Path, list[dict]]:
    """Inject ARMv6 Cydia, APT, dpkg, Melder, MobileSubstrate, rw fstab & optional OpenSSH."""
    base_hfs = B / "rootfs_4.1_n45ap.hfs"
    if not base_hfs.is_file():
        raise FileNotFoundError(f"Missing {base_hfs}; run build_n45_rootfs.py first.")

    if JB_PACKAGE.exists():
        shutil.rmtree(JB_PACKAGE)
    JB_PACKAGE.mkdir(parents=True, exist_ok=True)
    if JB_HFS.exists():
        JB_HFS.unlink()

    shutil.copy2(base_hfs, JB_HFS)
    # Grow HFSX by +160 MiB to comfortably fit Cydia/APT/dpkg/Melder/Substrate/OpenSSH
    target_size = JB_HFS.stat().st_size + 160 * 1024 * 1024
    hfs_jb("grow", str(target_size))

    tar_specs = [
        "fstab_old.tar",
        "freeze.tar.gz",
        "melder.tar",
        "cydiasubstrate5.tar",
    ]
    if not enable_stashing:
        tar_specs.append("nostash.tar")
    if include_openssh:
        tar_specs.extend(["sshdeb.tar", "openssh.tar.gz", "openssl.tar.gz"])

    tar_records = []
    for rel in tar_specs:
        tar_path = fetch_jb_asset(rel)
        print(f"[jb] Untarring {tar_path.name} into {JB_HFS.name} ...", flush=True)
        hfs_jb("untar", str(tar_path), "/")
        tar_records.append(dict(asset=rel, tar=tar_path.name, sha256=digest(tar_path)))

    # Replace /System/Library/Caches/com.apple.kernelcaches/kernelcache with JB kernelcache
    kc_dst = "/System/Library/Caches/com.apple.kernelcaches/kernelcache"
    hfs_jb("rm", kc_dst)
    hfs_jb("add", str(JB_KC_IMG3), kc_dst)
    hfs_jb("chmod", "644", kc_dst)

    # Run fsck_hfs -fn on virtual read-only disk image BEFORE building UDIF DMG
    fsck_virtual_hfs(JB_HFS, WORK / "fsck-n45-jb.log")
    print("[jb] PASS fsck_hfs -fn on jailbroken HFSX volume")

    rootfs_dmg = JB_PACKAGE / "rootfs_4.1_n45ap_jb.dmg"
    run([str(TOOLS / "dmg"), "build", str(JB_HFS), str(rootfs_dmg)])

    # Independent UDIF/HFSX readback verification
    v = HfsPlusVolume(UdifPartitionReader(str(rootfs_dmg)))
    v.build_index()
    fstab = v.read_file("/private/etc/fstab").decode("latin1")
    assert "/dev/disk0s1 / hfs rw" in fstab, f"Unexpected fstab: {fstab!r}"
    assert v.read_file(kc_dst) == JB_KC_IMG3.read_bytes(), "JB kernelcache readback mismatch"
    assert len(v.read_file("/usr/bin/dpkg")) > 0
    assert len(v.read_file("/usr/bin/apt-key")) > 0
    assert len(v.read_file("/Applications/Cydia.app/Cydia")) > 0
    assert len(v.read_file("/private/var/root/Media/Cydia/AutoInstall/mobilesubstrate_fix.deb")) > 0
    if not enable_stashing:
        v.read_file("/.cydia_no_stash")
    if include_openssh:
        assert len(v.read_file("/usr/sbin/sshd")) > 0
        assert len(v.read_file("/Library/LaunchDaemons/com.openssh.sshd.plist")) > 0
    # Verify FactoryActivated lockdownd patch is still intact
    assert v.read_file("/usr/libexec/lockdownd")[0xD830:0xD834] == bytes.fromhex("5f0100ea")
    print("[jb] PASS UDIF/HFSX readback: rw fstab, Cydia, APT, dpkg, MobileSubstrate, JB kernelcache, FactoryActivated"
          + (", OpenSSH" if include_openssh else ""))
    return rootfs_dmg, tar_records


def build_jb_custom_ipsw(rootfs_dmg: Path) -> Path:
    """Assemble idevicerestore-compatible Custom IPSW directory in out/custom_ipsw_4.1_n45ap_jb/."""
    ipsw_313 = IPSW / "iPod1,1_3.1.3_7E18_Restore.ipsw"
    ipsw_41_n82 = IPSW / "iPhone1,2_4.1_8B117_Restore.ipsw"
    build_pwned_wtf_s5l8900xall(ipsw_313)

    if JB_IPSW_DIR.exists():
        shutil.rmtree(JB_IPSW_DIR)
    dfu_dir = JB_IPSW_DIR / "Firmware" / "dfu"
    flash_dir = JB_IPSW_DIR / "Firmware" / "all_flash" / "all_flash.n45ap.production"
    dfu_dir.mkdir(parents=True, exist_ok=True)
    flash_dir.mkdir(parents=True, exist_ok=True)

    shutil.copy2(rootfs_dmg, JB_IPSW_DIR / ROOTFS_IPSW_NAME)
    shutil.copy2(OUT / "ramdisk.n45ap.4.1.img3", JB_IPSW_DIR / RAMDISK_IPSW_NAME)
    shutil.copy2(JB_KC_IMG3, JB_IPSW_DIR / KERNEL_IPSW_NAME)
    shutil.copy2(OUT / "iBSS.n45ap.4.1.dfu", dfu_dir / "iBSS.n45ap.RELEASE.dfu")
    shutil.copy2(OUT / "iBEC.n45ap.4.1.dfu", dfu_dir / "iBEC.n45ap.RELEASE.dfu")

    with zipfile.ZipFile(ipsw_313) as z3:
        for fn in ("WTF.n45ap.RELEASE.dfu", "WTF.s5l8900xall.RELEASE.dfu"):
            (dfu_dir / fn).write_bytes(z3.read(f"Firmware/dfu/{fn}"))
        prefix3 = "Firmware/all_flash/all_flash.n45ap.production/"
        for info in z3.infolist():
            if info.filename.startswith(prefix3) and not info.is_dir():
                rel = info.filename[len(prefix3) :]
                if rel == "DeviceTree.n45ap.img3":
                    continue
                (flash_dir / rel).write_bytes(z3.read(info.filename))
        r3_pl = plistlib.loads(z3.read("Restore.plist"))

    shutil.copy2(OUT / "DeviceTree.n45ap.4.1.img3", flash_dir / "DeviceTree.n45ap.img3")

    r4_pl = dict(r3_pl)
    r4_pl.update(
        DeviceClass="iPod",
        ProductVersion="4.1",
        ProductBuildVersion="8B117",
        ProductType="iPod1,1",
        SupportedProductTypes=["iPod1,1"],
        DeviceMap=[
            {
                "BDID": 2,
                "BoardConfig": "n45ap",
                "CPID": 35072,
                "Platform": "s5l8900x",
                "SCEP": 5,
            }
        ],
        FirmwareDirectory="Firmware",
        SystemRestoreImages={"User": ROOTFS_IPSW_NAME},
        RestoreRamDisks={"User": RAMDISK_IPSW_NAME, "Update": RAMDISK_IPSW_NAME},
        RamDisksByPlatform={"s5l8900x": {"User": RAMDISK_IPSW_NAME, "Update": RAMDISK_IPSW_NAME}},
        RestoreKernelCaches={"Release": KERNEL_IPSW_NAME},
        KernelCachesByPlatform={"s5l8900x": {"Release": KERNEL_IPSW_NAME}},
        KernelCachesByTarget={"n45": {"Release": KERNEL_IPSW_NAME}},
        MinimumSystemPartition=JB_MIN_SYSTEM_PARTITION_MIB,
        SystemPartitionPadding=dict(SYSTEM_PARTITION_PADDING),
    )
    with open(JB_IPSW_DIR / "Restore.plist", "wb") as f:
        plistlib.dump(r4_pl, f, fmt=plistlib.FMT_XML)

    with zipfile.ZipFile(ipsw_41_n82) as z4:
        bm4 = plistlib.loads(z4.read("BuildManifest.plist"))
    bi0 = next(bi for bi in bm4["BuildIdentities"] if bi.get("Info", {}).get("RestoreBehavior") == "Erase")
    bi0["ApBoardID"] = "0x02"
    bi0["ApChipID"] = "0x8900"
    bi0["ApSecurityDomain"] = "0x01"
    bi0["Info"]["DeviceClass"] = "n45ap"
    bi0["Info"]["MinimumSystemPartition"] = JB_MIN_SYSTEM_PARTITION_MIB

    for key, entry in list(bi0["Manifest"].items()):
        info = entry.get("Info", {})
        path = info.get("Path", "")
        if key == "OS":
            info["Path"] = ROOTFS_IPSW_NAME
        elif key == "RestoreRamDisk":
            info["Path"] = RAMDISK_IPSW_NAME
        elif path == "kernelcache.release.n82":
            info["Path"] = KERNEL_IPSW_NAME
        elif "all_flash.n82ap.production/" in path:
            info["Path"] = path.replace("all_flash.n82ap.production/", "all_flash.n45ap.production/").replace("n82ap", "n45ap")
        elif "Firmware/dfu/" in path:
            info["Path"] = path.replace("n82ap", "n45ap")
        assert (JB_IPSW_DIR / info["Path"]).is_file(), f"Missing manifest component {key}: {info['Path']}"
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
    with open(JB_IPSW_DIR / "BuildManifest.plist", "wb") as f:
        plistlib.dump(bm_out, f, fmt=plistlib.FMT_XML)

    assert not list(JB_IPSW_DIR.rglob("*.bbfw")), "Forbidden .bbfw found in JB IPSW"
    info_out = subprocess.check_output(
        [str(TOOLS / "idevicerestore"), "--ipsw-info", str(JB_IPSW_DIR)], text=True
    )
    for token in ("Product Version: 4.1", "Build: 8B117", "iPod1,1", "ChipID: 8900", "BoardID: 02", "Model: n45ap"):
        assert token in info_out, info_out
    print(f"[jb] Custom JB IPSW ready: {JB_IPSW_DIR} (MinimumSystemPartition={JB_MIN_SYSTEM_PARTITION_MIB} MiB, zero .bbfw)")
    return JB_IPSW_DIR


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--no-openssh", action="store_true", help="Exclude OpenSSH/OpenSSL from the jailbroken RootFS")
    ap.add_argument("--stashing", action="store_true", help="Enable Cydia first-run stashing (omit /.cydia_no_stash)")
    args = ap.parse_args()

    build_jb_kernelcache()
    rootfs_dmg, tar_records = build_jb_rootfs(
        include_openssh=not args.no_openssh,
        enable_stashing=args.stashing,
    )
    build_jb_custom_ipsw(rootfs_dmg)

    manifest = {
        "target": "iPod1,1 / N45AP / 4.1 (8B117)",
        "openssh": not args.no_openssh,
        "stashing": args.stashing,
        "kernelcache": str(JB_KC_IMG3.relative_to(OUT)),
        "kernelcache_sha256": digest(JB_KC_IMG3),
        "kernel_patches": [dict(offset=hex(o), orig=e, patched=r, desc=d) for o, e, r, d in KERNEL_JB_PATCHES],
        "rootfs_dmg": str(rootfs_dmg.relative_to(OUT)),
        "rootfs_dmg_sha256": digest(rootfs_dmg),
        "custom_ipsw": str(JB_IPSW_DIR.relative_to(OUT)),
        "minimum_system_partition_mib": JB_MIN_SYSTEM_PARTITION_MIB,
        "tarballs": tar_records,
    }
    (OUT / "jb-manifest.json").write_text(json.dumps(manifest, indent=2) + "\n")
    print("[jb] Wrote out/jb-manifest.json — Jailbreak build & verification complete!")


if __name__ == "__main__":
    main()

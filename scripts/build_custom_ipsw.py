#!/usr/bin/env python3
"""
Build the iOS 4.1 (8B117) Custom RootFS and Custom IPSW directory in out/custom_ipsw_4.1_m68ap/
for iPhone 2G (M68AP / iPhone1,1) without modifying NOR or baseband.
"""

import os
import plistlib
import shutil
import subprocess
import sys
import zipfile

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
REPO_ROOT = os.path.dirname(SCRIPT_DIR)
IPSW_DIR = os.environ.get("IPSW_DIR", os.path.join(REPO_ROOT, "ipsw"))
WORK_DIR = os.environ.get("WORK_DIR", os.path.join(REPO_ROOT, "work"))
OUT_DIR = os.environ.get("OUT_DIR", os.path.join(REPO_ROOT, "out"))
TOOLS_DIR = os.environ.get("TOOLS_DIR", os.path.join(REPO_ROOT, "tools", "macos"))

DMG_BIN = os.path.join(TOOLS_DIR, "dmg")
HFSPLUS_BIN = os.path.join(TOOLS_DIR, "hfsplus")
OBJDUMP_BIN = (
    os.environ.get("OBJDUMP_BIN")
    or (
        "/Library/Developer/CommandLineTools/usr/bin/objdump"
        if os.path.isfile("/Library/Developer/CommandLineTools/usr/bin/objdump")
        else (shutil.which("objdump") or "objdump")
    )
)

IPSW_313 = os.path.join(IPSW_DIR, "iPhone1,1_3.1.3_7E18_Restore.ipsw")
IPSW_41 = os.path.join(IPSW_DIR, "iPhone1,2_4.1_8B117_Restore.ipsw")
ANALYSIS_DIR = os.path.join(WORK_DIR, "analysis")
BUILD_DIR = os.path.join(WORK_DIR, "build")
ROOTFS_313_DMG = os.path.join(BUILD_DIR, "rootfs_3.1.3_decrypted.dmg")
ROOTFS_41_DMG = os.path.join(BUILD_DIR, "rootfs_4.1_decrypted.dmg")
WORK_HFS = os.path.join(BUILD_DIR, "rootfs_4.1_m68ap_work.hfs")
STAGE_DIR = os.path.join(BUILD_DIR, "stage_m68ap")
OUT_IPSW_DIR = os.path.join(OUT_DIR, "custom_ipsw_4.1_m68ap")

sys.path.insert(0, SCRIPT_DIR)
from hfs_audit import HfsPlusVolume, UdifPartitionReader


def run(cmd):
    print("+", " ".join(cmd))
    res = subprocess.run(cmd, check=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    if res.stdout.strip():
        for line in res.stdout.strip().splitlines()[-8:]:
            print(" ", line)
    return res


def hfs_ls(hfs_path: str, target: str) -> str:
    res = subprocess.run(
        [HFSPLUS_BIN, hfs_path, "ls", target],
        check=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )
    return res.stdout


def patch_lockdownd_bytes(src_path: str, dst_path: str):
    data = bytearray(open(src_path, "rb").read())
    off = 0xD830
    va = 0xE830
    expected_830 = bytes.fromhex("2c209de5")  # ldr r2, [sp, #0x2c]
    expected_838 = bytes.fromhex("0400000a")  # beq 0xe850
    actual_830 = bytes(data[off : off + 4])
    actual_838 = bytes(data[off + 8 : off + 12])
    assert actual_830 == expected_830, f"Unexpected lockdownd @ {off:#x}: {actual_830.hex()} != {expected_830.hex()}"
    assert actual_838 == expected_838, f"Unexpected lockdownd @ {off+8:#x}: {actual_838.hex()} != {expected_838.hex()}"

    # Redirect lockdownd to FactoryActivated path when no activation record is stored
    data[off : off + 4] = bytes.fromhex("5f0100ea")
    open(dst_path, "wb").write(data)

    out = subprocess.check_output(
        [
            OBJDUMP_BIN,
            "-d",
            "--triple=armv6-apple-darwin",
            f"--start-address={va - 8:#x}",
            f"--stop-address={va + 20:#x}",
            dst_path,
        ],
        text=True,
    )
    print("[lockdownd] Disassembly verification:")
    ok = False
    for line in out.splitlines():
        if ":" in line:
            print(" ", line.strip())
            if "e830:" in line and "0xedb4" in line:
                ok = True
    assert ok, f"Disassembly check failed for lockdownd patch at {va:#x}:\n{out}"


def patch_virtualaudio_bytes(src_path: str, dst_path: str):
    data = bytearray(open(src_path, "rb").read())
    expected_tbl = b"K48\x00K66\x00N18\x00N72\x00N81\x00N82\x00N88\x00N90\x00N92\x00"
    off = 0x1C9D34
    actual_tbl = bytes(data[off : off + len(expected_tbl)])
    assert actual_tbl == expected_tbl, f"Unexpected VirtualAudio model table @ {off:#x}: {actual_tbl!r}"
    n82_off = 0x1C9D48
    assert bytes(data[n82_off : n82_off + 4]) == b"N82\x00"
    data[n82_off : n82_off + 4] = b"M68\x00"
    open(dst_path, "wb").write(data)
    print(f"[VirtualAudio] Patched model table entry @ {n82_off:#x}: N82 -> M68")


def generate_m68ap_springboard_plist(v4: HfsPlusVolume, dst_path: str):
    """Derive SpringBoard M68AP.plist cleanly from stock 4.1 N82AP.plist."""
    n82_raw = v4.read_file("/System/Library/CoreServices/SpringBoard.app/N82AP.plist")
    pl = plistlib.loads(n82_raw)
    caps = pl["capabilities"]
    caps["delay-sleep-for-headset-click"] = True
    caps["gps"] = False
    caps["marketing-name"] = "iPhone"
    caps["mms"] = False
    caps["peer-peer"] = False
    caps["telephony-maximum-generation"] = 2.5
    with open(dst_path, "wb") as f:
        plistlib.dump(pl, f, fmt=plistlib.FMT_BINARY)
    print(f"[stage] Generated SpringBoard M68AP.plist from 4.1 N82AP.plist ({len(n82_raw)} B -> {os.path.getsize(dst_path)} B)")


def stage_files():
    if os.path.exists(STAGE_DIR):
        shutil.rmtree(STAGE_DIR)
    os.makedirs(STAGE_DIR, exist_ok=True)

    r3 = UdifPartitionReader(ROOTFS_313_DMG)
    v3 = HfsPlusVolume(r3)
    v3.build_index()

    r4 = UdifPartitionReader(ROOTFS_41_DMG)
    v4 = HfsPlusVolume(r4)
    v4.build_index()

    # 1. SpringBoard M68AP.plist derived from stock 4.1 N82AP.plist
    sb_dst = os.path.join(STAGE_DIR, "M68AP.plist")
    generate_m68ap_springboard_plist(v4, sb_dst)

    # 2. Extract 3.1.3 bluetool scripts for iPhone1,1
    bt_dir = os.path.join(STAGE_DIR, "bluetool")
    os.makedirs(bt_dir, exist_ok=True)
    bt_scripts = []
    for name in ("iPhone1,1.boot.script", "iPhone1,1.deepsleep.script", "iPhone1,1.init.script"):
        raw = v3.read_file(f"/private/etc/bluetool/{name}")
        p = os.path.join(bt_dir, name)
        open(p, "wb").write(raw)
        bt_scripts.append((name, p))
    print(f"[stage] Extracted {len(bt_scripts)} bluetool scripts from 3.1.3 RootFS")

    # 3. Extract 4.1 Celestial/N82 plists and AVFoundation/N82 plists + LaunchDaemons + lockdownd
    cel_dir = os.path.join(STAGE_DIR, "Celestial_M68")
    avf_dir = os.path.join(STAGE_DIR, "AVFoundation_M68")
    ld_dir = os.path.join(STAGE_DIR, "LaunchDaemons")
    os.makedirs(cel_dir, exist_ok=True)
    os.makedirs(avf_dir, exist_ok=True)
    os.makedirs(ld_dir, exist_ok=True)

    cel_files = []
    for name, (kind, _, _) in v4.list_dir("/System/Library/PrivateFrameworks/Celestial.framework/N82"):
        if kind == "file":
            p = os.path.join(cel_dir, name)
            open(p, "wb").write(v4.read_file(f"/System/Library/PrivateFrameworks/Celestial.framework/N82/{name}"))
            cel_files.append((name, p))
    assert len(cel_files) == 12, f"Expected 12 Celestial plists, got {len(cel_files)}"

    avf_files = []
    for name in (
        "AVAssetExportPresets.plist",
        "AVCaptureSession.plist",
        "AVFoundationSupport.plist",
        "AVVideoComposition.plist",
    ):
        p = os.path.join(avf_dir, name)
        open(p, "wb").write(v4.read_file(f"/System/Library/Frameworks/AVFoundation.framework/N82/{name}"))
        avf_files.append((name, p))
    assert len(avf_files) == 4

    # LaunchDaemons: add iPhone1,1 to LimitLoadToHardware['machine']
    daemon_files = []
    for name in ("com.apple.fairplayd.N82.plist", "com.apple.securekeyvaultd.N82.plist"):
        raw = v4.read_file(f"/System/Library/LaunchDaemons/{name}")
        pl = plistlib.loads(raw)
        machines = pl.setdefault("LimitLoadToHardware", {}).setdefault("machine", [])
        if "iPhone1,1" not in machines:
            machines.append("iPhone1,1")
        p = os.path.join(ld_dir, name)
        with open(p, "wb") as f:
            plistlib.dump(pl, f, fmt=plistlib.FMT_BINARY)
        daemon_files.append((name, p))
        print(f"[stage] {name} LimitLoadToHardware.machine = {machines}")

    # Disable com.apple.fairplayd.default respawn loop by excluding iPhone1,1 via LimitLoadFromHardware
    fp_def_name = "com.apple.fairplayd.default.plist"
    fp_raw = v4.read_file(f"/System/Library/LaunchDaemons/{fp_def_name}")
    fp_pl = plistlib.loads(fp_raw)
    from_machines = fp_pl.setdefault("LimitLoadFromHardware", {}).setdefault("machine", [])
    if "iPhone1,1" not in from_machines:
        from_machines.append("iPhone1,1")
    fp_p = os.path.join(ld_dir, fp_def_name)
    with open(fp_p, "wb") as f:
        plistlib.dump(fp_pl, f, fmt=plistlib.FMT_BINARY)
    daemon_files.append((fp_def_name, fp_p))
    print(f"[stage] {fp_def_name} LimitLoadFromHardware.machine = {from_machines}")

    lock_orig = os.path.join(STAGE_DIR, "lockdownd.orig")
    lock_patched = os.path.join(STAGE_DIR, "lockdownd")
    run([HFSPLUS_BIN, WORK_HFS, "extract", "/usr/libexec/lockdownd", lock_orig])
    patch_lockdownd_bytes(lock_orig, lock_patched)

    va_orig = os.path.join(STAGE_DIR, "VirtualAudio.orig")
    va_patched = os.path.join(STAGE_DIR, "VirtualAudio")
    run([HFSPLUS_BIN, WORK_HFS, "extract", "/Library/Audio/Plug-Ins/HAL/VirtualAudio.plugin/VirtualAudio", va_orig])
    patch_virtualaudio_bytes(va_orig, va_patched)

    return {
        "sb_plist": sb_dst,
        "bluetool": bt_scripts,
        "celestial": cel_files,
        "avfoundation": avf_files,
        "launchdaemons": daemon_files,
        "lockdownd": lock_patched,
        "virtualaudio": va_patched,
    }


def inject_rootfs(staged):
    sb_target = "/System/Library/CoreServices/SpringBoard.app/M68AP.plist"
    run([HFSPLUS_BIN, WORK_HFS, "add", staged["sb_plist"], sb_target])
    run([HFSPLUS_BIN, WORK_HFS, "chmod", "644", sb_target])

    cel_root = "/System/Library/PrivateFrameworks/Celestial.framework/M68"
    run([HFSPLUS_BIN, WORK_HFS, "mkdir", cel_root])
    for name, p in staged["celestial"]:
        dst = f"{cel_root}/{name}"
        run([HFSPLUS_BIN, WORK_HFS, "add", p, dst])
        run([HFSPLUS_BIN, WORK_HFS, "chmod", "644", dst])

    avf_root = "/System/Library/Frameworks/AVFoundation.framework/M68"
    run([HFSPLUS_BIN, WORK_HFS, "mkdir", avf_root])
    for name, p in staged["avfoundation"]:
        dst = f"{avf_root}/{name}"
        run([HFSPLUS_BIN, WORK_HFS, "add", p, dst])
        run([HFSPLUS_BIN, WORK_HFS, "chmod", "644", dst])

    for name, p in staged["launchdaemons"]:
        dst = f"/System/Library/LaunchDaemons/{name}"
        run([HFSPLUS_BIN, WORK_HFS, "rm", dst])
        run([HFSPLUS_BIN, WORK_HFS, "add", p, dst])
        run([HFSPLUS_BIN, WORK_HFS, "chmod", "644", dst])

    lock_dst = "/usr/libexec/lockdownd"
    run([HFSPLUS_BIN, WORK_HFS, "rm", lock_dst])
    run([HFSPLUS_BIN, WORK_HFS, "add", staged["lockdownd"], lock_dst])
    run([HFSPLUS_BIN, WORK_HFS, "chmod", "755", lock_dst])

    va_dst = "/Library/Audio/Plug-Ins/HAL/VirtualAudio.plugin/VirtualAudio"
    run([HFSPLUS_BIN, WORK_HFS, "rm", va_dst])
    run([HFSPLUS_BIN, WORK_HFS, "add", staged["virtualaudio"], va_dst])
    run([HFSPLUS_BIN, WORK_HFS, "chmod", "755", va_dst])

    bt_root = "/private/etc/bluetool"
    run([HFSPLUS_BIN, WORK_HFS, "mkdir", bt_root])
    for name, p in staged["bluetool"]:
        dst = f"{bt_root}/{name}"
        run([HFSPLUS_BIN, WORK_HFS, "add", p, dst])
        run([HFSPLUS_BIN, WORK_HFS, "chmod", "644", dst])

    kc_src = os.path.join(OUT_DIR, "kernelcache.m68ap.4.1.img3")
    assert os.path.isfile(kc_src), f"Missing {kc_src}"
    kc_dst = "/System/Library/Caches/com.apple.kernelcaches/kernelcache"
    run([HFSPLUS_BIN, WORK_HFS, "add", kc_src, kc_dst])
    run([HFSPLUS_BIN, WORK_HFS, "chmod", "644", kc_dst])

    print("\n=== Verifying injected HFSX paths ===")
    assert "M68AP.plist" in hfs_ls(WORK_HFS, sb_target)
    cel_ls = hfs_ls(WORK_HFS, cel_root)
    for name, _ in staged["celestial"]:
        assert name in cel_ls, f"Missing {name} in {cel_root}"
    avf_ls = hfs_ls(WORK_HFS, avf_root)
    for name, _ in staged["avfoundation"]:
        assert name in avf_ls, f"Missing {name} in {avf_root}"
    for name, _ in staged["launchdaemons"]:
        assert name in hfs_ls(WORK_HFS, f"/System/Library/LaunchDaemons/{name}")
    assert "lockdownd" in hfs_ls(WORK_HFS, lock_dst)
    bt_ls = hfs_ls(WORK_HFS, bt_root)
    for name, _ in staged["bluetool"]:
        assert name in bt_ls, f"Missing {name} in {bt_root}"
    assert "kernelcache" in hfs_ls(WORK_HFS, kc_dst)
    print("All injected HFSX entries verified via hfsplus ls!")


def build_ipsw_directory():
    if os.path.exists(OUT_IPSW_DIR):
        shutil.rmtree(OUT_IPSW_DIR)
    dfu_dir = os.path.join(OUT_IPSW_DIR, "Firmware", "dfu")
    flash_dir = os.path.join(OUT_IPSW_DIR, "Firmware", "all_flash", "all_flash.m68ap.production")
    os.makedirs(dfu_dir, exist_ok=True)
    os.makedirs(flash_dir, exist_ok=True)

    if os.path.exists(WORK_HFS):
        os.remove(WORK_HFS)
    run([DMG_BIN, "extract", ROOTFS_41_DMG, WORK_HFS])
    hfs_sz = os.path.getsize(WORK_HFS)
    print(f"[dmg] Extracted {WORK_HFS}: {hfs_sz} B ({hfs_sz / 1024 / 1024:.1f} MB)")
    assert hfs_sz > 500 * 1024 * 1024

    staged = stage_files()
    inject_rootfs(staged)

    out_rootfs_dmg = os.path.join(OUT_IPSW_DIR, "018-7060-114.dmg")
    run([DMG_BIN, "build", WORK_HFS, out_rootfs_dmg])
    assert os.path.isfile(out_rootfs_dmg) and os.path.getsize(out_rootfs_dmg) > 100 * 1024 * 1024

    os.remove(WORK_HFS)
    print(f"[cleanup] Removed intermediate {WORK_HFS}")

    shutil.copy2(os.path.join(OUT_DIR, "ramdisk_4.1_restore.img3"), os.path.join(OUT_IPSW_DIR, "018-7079-079.dmg"))
    shutil.copy2(os.path.join(OUT_DIR, "kernelcache.m68ap.4.1.img3"), os.path.join(OUT_IPSW_DIR, "kernelcache.release.s5l8900x"))
    shutil.copy2(os.path.join(OUT_DIR, "iBSS.m68ap.pwned.dfu"), os.path.join(dfu_dir, "iBSS.m68ap.RELEASE.dfu"))
    shutil.copy2(os.path.join(OUT_DIR, "iBEC.m68ap.4.1.dfu"), os.path.join(dfu_dir, "iBEC.m68ap.RELEASE.dfu"))

    with zipfile.ZipFile(IPSW_313) as z3:
        for fn in ("WTF.m68ap.RELEASE.dfu", "WTF.s5l8900xall.RELEASE.dfu"):
            open(os.path.join(dfu_dir, fn), "wb").write(z3.read(f"Firmware/dfu/{fn}"))
        prefix3 = "Firmware/all_flash/all_flash.m68ap.production/"
        for info in z3.infolist():
            if info.filename.startswith(prefix3) and not info.is_dir():
                rel = info.filename[len(prefix3) :]
                if rel in ("DeviceTree.m68ap.img3", "LLB.m68ap.RELEASE.img3", "iBoot.m68ap.RELEASE.img3"):
                    continue
                open(os.path.join(flash_dir, rel), "wb").write(z3.read(info.filename))

    shutil.copy2(os.path.join(OUT_DIR, "DeviceTree.m68ap.4.1.img3"), os.path.join(flash_dir, "DeviceTree.m68ap.img3"))
    shutil.copy2(os.path.join(OUT_DIR, "LLB.m68ap.4.1.img3"), os.path.join(flash_dir, "LLB.m68ap.RELEASE.img3"))
    shutil.copy2(os.path.join(OUT_DIR, "iBoot.m68ap.4.1.img3"), os.path.join(flash_dir, "iBoot.m68ap.RELEASE.img3"))

    r3_pl = plistlib.load(open(os.path.join(ANALYSIS_DIR, "Restore_3.1.3.plist"), "rb"))
    r4_pl = dict(r3_pl)
    r4_pl["ProductVersion"] = "4.1"
    r4_pl["ProductBuildVersion"] = "8B117"
    r4_pl["ProductType"] = "iPhone1,1"
    r4_pl["SupportedProductTypes"] = ["iPhone1,1"]
    r4_pl["DeviceMap"] = [{"BDID": 0, "BoardConfig": "m68ap", "CPID": 35072, "Platform": "s5l8900x", "SCEP": 5}]
    r4_pl["SystemRestoreImages"] = {"User": "018-7060-114.dmg"}
    r4_pl["RestoreRamDisks"] = {"User": "018-7079-079.dmg", "Update": "018-7079-079.dmg"}
    r4_pl["RamDisksByPlatform"] = {"s5l8900x": {"User": "018-7079-079.dmg", "Update": "018-7079-079.dmg"}}
    r4_pl["RestoreKernelCaches"] = {"Release": "kernelcache.release.s5l8900x"}
    r4_pl["KernelCachesByPlatform"] = {"s5l8900x": {"Release": "kernelcache.release.s5l8900x"}}
    r4_pl["MinimumSystemPartition"] = 750
    r4_pl["SystemPartitionPadding"] = {"4": 128, "8": 128, "16": 128}
    with open(os.path.join(OUT_IPSW_DIR, "Restore.plist"), "wb") as f:
        plistlib.dump(r4_pl, f, fmt=plistlib.FMT_XML)

    with zipfile.ZipFile(IPSW_41) as z4:
        bm4 = plistlib.loads(z4.read("BuildManifest.plist"))
    bi0 = bm4["BuildIdentities"][0]
    bi0["ApBoardID"] = "0x00"
    bi0["Info"]["DeviceClass"] = "m68ap"
    bi0["Info"]["MinimumSystemPartition"] = 750
    manifest = bi0["Manifest"]
    for key, entry in list(manifest.items()):
        info = entry.get("Info", {})
        path = info.get("Path", "")
        if path == "kernelcache.release.n82":
            info["Path"] = "kernelcache.release.s5l8900x"
        elif "all_flash.n82ap.production/" in path:
            info["Path"] = path.replace("all_flash.n82ap.production/", "all_flash.m68ap.production/").replace("n82ap", "m68ap")
        elif "Firmware/dfu/" in path:
            info["Path"] = path.replace("n82ap", "m68ap")
        assert os.path.isfile(os.path.join(OUT_IPSW_DIR, info["Path"])), f"Missing manifest file for {key}: {info['Path']}"
        entry.pop("Digest", None)
        entry.pop("PartialDigest", None)

    bm_out = {
        "BuildIdentities": [bi0],
        "ManifestVersion": bm4.get("ManifestVersion", 0),
        "ProductBuildVersion": "8B117",
        "ProductVersion": "4.1",
        "SupportedProductTypeIDs": r3_pl["SupportedProductTypeIDs"],
        "SupportedProductTypes": ["iPhone1,1"],
    }
    with open(os.path.join(OUT_IPSW_DIR, "BuildManifest.plist"), "wb") as f:
        plistlib.dump(bm_out, f, fmt=plistlib.FMT_XML)

    bbfw = []
    for root, _, files in os.walk(OUT_IPSW_DIR):
        for fn in files:
            if fn.lower().endswith(".bbfw"):
                bbfw.append(os.path.join(root, fn))
    assert not bbfw, f"Forbidden baseband firmware found: {bbfw}"
    print(f"\n[DONE] Custom IPSW directory ready: {OUT_IPSW_DIR} (zero .bbfw verified)")


if __name__ == "__main__":
    build_ipsw_directory()

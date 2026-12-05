#!/usr/bin/env python3
"""Patch USBDeviceConfiguration.plist (standardMuxOnly) and /usr/sbin/asr inside the 4.1 Restore Ramdisk."""

import hashlib
import os
import plistlib
import shutil
import struct
import subprocess
import sys
import tempfile
import zipfile

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
REPO_ROOT = os.path.dirname(SCRIPT_DIR)
IPSW_DIR = os.environ.get("IPSW_DIR", os.path.join(REPO_ROOT, "ipsw"))
WORK_DIR = os.environ.get("WORK_DIR", os.path.join(REPO_ROOT, "work"))
OUT_DIR = os.environ.get("OUT_DIR", os.path.join(REPO_ROOT, "out"))
TOOLS_DIR = os.environ.get("TOOLS_DIR", os.path.join(REPO_ROOT, "tools", "macos"))

sys.path.insert(0, SCRIPT_DIR)
from build_hybrid_dt import build_img3
from unpack_ipsw import decrypt_aes_cbc, parse_img3_data

IPSW_41 = os.path.join(IPSW_DIR, "iPhone1,2_4.1_8B117_Restore.ipsw")
HFSPLUS = os.path.join(TOOLS_DIR, "hfsplus")

RD_DMG = os.path.join(WORK_DIR, "build", "ramdisk_4.1_restore.dmg")
RD_IMG3 = os.path.join(OUT_DIR, "ramdisk_4.1_restore.img3")
CUSTOM_IPSW_RD = os.path.join(OUT_DIR, "custom_ipsw_4.1_m68ap", "018-7079-079.dmg")

PLIST_IN_RD = "/System/Library/AppleUSBDevice/USBDeviceConfiguration.plist"
ASR_IN_RD = "/usr/sbin/asr"
RD_IV = "a0fc6ca4ef7ef305d975e7f881ddcc7f"
RD_KEY = "18eab1ba646ae018b013bc959001fbde"


def _parse_code_directory(buf: bytes) -> tuple[int, int, int, int]:
    """Return (cd_off, hash_off, hash_size, page_size) after validating CodeDirectory."""
    cd = buf.find(b"\xfa\xde\x0c\x02")
    assert cd != -1, "CSMAGIC_CODEDIRECTORY not found in asr"
    (
        _magic,
        _length,
        version,
        _flags,
        hash_off,
        _ident_off,
        _n_spec,
        _n_code,
        _code_lim,
        hash_size,
        hash_type,
        _spare1,
        page_size_log2,
    ) = struct.unpack_from(">IIIIIIIIIbBBB", buf, cd)
    page_size = 1 << page_size_log2
    assert version == 0x20100, f"Unexpected CodeDirectory version: {version:#x}"
    assert hash_size == 20 and hash_type == 1, f"Unexpected hash format: size={hash_size}, type={hash_type}"
    assert page_size == 4096, f"Unexpected pageSize: {page_size}"
    return cd, hash_off, hash_size, page_size


def patch_asr_binary(src_path: str, dst_path: str) -> bytes:
    """Bypass DMG signature verification in /usr/sbin/asr and update its CodeDirectory SHA-1 slot."""
    with open(src_path, "rb") as f:
        buf = bytearray(f.read())

    assert len(buf) == 181152, f"Unexpected stock asr length: {len(buf)}"
    assert buf[0x1344c:0x13454] == struct.pack("<II", 0x0001e6d4, 0x0001e6f8), (
        f"Unexpected asr literal pool pointers at 0x1344c: {buf[0x1344c:0x13454].hex()}"
    )
    assert buf[0x1340e:0x13410] == b"\x10\x48", (
        f"Unexpected Thumb-1 opcode at 0x1340e: {buf[0x1340e:0x13410].hex()}"
    )

    cd, hash_off, hash_size, page_size = _parse_code_directory(bytes(buf))
    pg = 0x1340e // page_size
    slot = cd + hash_off + pg * hash_size
    orig_page_hash = hashlib.sha1(buf[pg * page_size : (pg + 1) * page_size]).digest()
    assert buf[slot : slot + hash_size] == orig_page_hash, "Pre-patch CodeDirectory page 19 SHA-1 mismatch"

    buf[0x1340e:0x13410] = b"\xf5\xe7"
    new_page_hash = hashlib.sha1(buf[pg * page_size : (pg + 1) * page_size]).digest()
    buf[slot : slot + hash_size] = new_page_hash

    with open(dst_path, "wb") as f:
        f.write(buf)
    print(
        f"Patched /usr/sbin/asr @ 0x1340e (10 48 -> f5 e7) and CodeDirectory page {pg} SHA-1 "
        f"({orig_page_hash.hex()[:12]} -> {new_page_hash.hex()[:12]})"
    )
    return bytes(buf)


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while chunk := f.read(1 << 20):
            h.update(chunk)
    return h.hexdigest()


def run_hfsplus(*args: str):
    res = subprocess.run([HFSPLUS, RD_DMG, *args], capture_output=True, text=True)
    if res.returncode != 0:
        raise RuntimeError(
            f"hfsplus {' '.join(args)} failed (rc={res.returncode}):\n{res.stdout}\n{res.stderr}"
        )
    return res


def main(device="iPhone1,1", product_id=4752, output_path=None, sync_custom=True, system_partition_size=None):
    assert os.path.isfile(IPSW_41), f"Missing {IPSW_41}"
    assert os.path.isfile(HFSPLUS), f"Missing {HFSPLUS}"
    os.makedirs(os.path.dirname(RD_DMG), exist_ok=True)
    os.makedirs(OUT_DIR, exist_ok=True)

    with zipfile.ZipFile(IPSW_41) as z:
        rd_raw = z.read("018-7079-079.dmg")
    rd_enc, rd_sz = parse_img3_data(rd_raw)
    rd_dec = decrypt_aes_cbc(rd_enc, rd_sz, RD_IV, RD_KEY)
    assert rd_dec[0x400:0x402] in (b"H+", b"HX"), f"Bad HFS+ sig: {rd_dec[0x400:0x402]!r}"

    with open(RD_DMG, "wb") as f:
        f.write(rd_dec)
    print(f"Decrypted stock 4.1 ramdisk -> {RD_DMG} ({len(rd_dec)} bytes)")

    with tempfile.TemporaryDirectory(prefix="rd_usbfix_") as tmp:
        orig_plist = os.path.join(tmp, "orig.plist")
        patched_plist = os.path.join(tmp, "patched.plist")
        verify_plist = os.path.join(tmp, "verify.plist")
        orig_asr = os.path.join(tmp, "asr.orig")
        patched_asr = os.path.join(tmp, "asr.patched")
        verify_asr = os.path.join(tmp, "asr.verify")

        run_hfsplus("extract", PLIST_IN_RD, orig_plist)
        with open(orig_plist, "rb") as f:
            pl = plistlib.loads(f.read())

        old_cfg = pl["devices"][device]["ConfigurationDescriptors"]
        pl["devices"][device]["ConfigurationDescriptors"] = "standardMuxOnly"
        patched_bytes = plistlib.dumps(pl, fmt=plistlib.FMT_BINARY)
        with open(patched_plist, "wb") as f:
            f.write(patched_bytes)
        print(
            f"Patched {device} ConfigurationDescriptors: {old_cfg!r} -> 'standardMuxOnly' "
            f"({os.path.getsize(orig_plist)} B -> {len(patched_bytes)} B)"
        )

        run_hfsplus("extract", ASR_IN_RD, orig_asr)
        patch_asr_binary(orig_asr, patched_asr)

        new_rd_size = len(rd_dec) + 524288
        run_hfsplus("grow", str(new_rd_size))
        run_hfsplus("rm", PLIST_IN_RD)
        run_hfsplus("add", patched_plist, PLIST_IN_RD)
        run_hfsplus("chmod", "644", PLIST_IN_RD)

        run_hfsplus("rm", ASR_IN_RD)
        run_hfsplus("add", patched_asr, ASR_IN_RD)
        run_hfsplus("chmod", "755", ASR_IN_RD)

        if system_partition_size is not None:
            opts_in_rd = "/usr/local/share/restore/options.plist"
            orig_opts = os.path.join(tmp, "options.orig.plist")
            patched_opts = os.path.join(tmp, "options.patched.plist")
            verify_opts = os.path.join(tmp, "options.verify.plist")
            run_hfsplus("extract", opts_in_rd, orig_opts)
            with open(orig_opts, "rb") as f:
                opts = plistlib.loads(f.read())
            old_sz = opts.get("SystemPartitionSize")
            opts["SystemPartitionSize"] = int(system_partition_size)
            with open(patched_opts, "wb") as f:
                f.write(plistlib.dumps(opts, fmt=plistlib.FMT_XML))
            run_hfsplus("rm", opts_in_rd)
            run_hfsplus("add", patched_opts, opts_in_rd)
            run_hfsplus("chmod", "644", opts_in_rd)
            run_hfsplus("extract", opts_in_rd, verify_opts)
            with open(verify_opts, "rb") as f:
                ver_opts = plistlib.loads(f.read())
            assert ver_opts.get("SystemPartitionSize") == int(system_partition_size)
            print(f"[OK] Patched {opts_in_rd} SystemPartitionSize: {old_sz} -> {system_partition_size} MiB")

        run_hfsplus("extract", PLIST_IN_RD, verify_plist)
        with open(verify_plist, "rb") as f:
            pl_ver = plistlib.loads(f.read())
        assert pl_ver["devices"][device]["ConfigurationDescriptors"] == "standardMuxOnly"
        assert pl_ver["devices"][device]["productID"] == product_id
        print("[OK] Verified re-extracted USBDeviceConfiguration.plist inside ramdisk")

        run_hfsplus("extract", ASR_IN_RD, verify_asr)
        with open(verify_asr, "rb") as f:
            ver_asr = f.read()
        assert len(ver_asr) == 181152, f"Verified asr size mismatch: {len(ver_asr)}"
        assert ver_asr[0x1340e:0x13410] == b"\xf5\xe7", "Verified asr patch bytes mismatch"
        cd, hash_off, hash_size, page_size = _parse_code_directory(ver_asr)
        pg = 0x1340e // page_size
        slot = cd + hash_off + pg * hash_size
        assert ver_asr[slot : slot + hash_size] == hashlib.sha1(ver_asr[pg * page_size : (pg + 1) * page_size]).digest(), (
            "Verified asr CodeDirectory page 19 SHA-1 mismatch"
        )
        print("[OK] Verified re-extracted /usr/sbin/asr (bytes + CodeDirectory page 19 SHA-1)")

    with open(RD_DMG, "rb") as f:
        rd_patched = f.read()
    assert rd_patched[0x400:0x402] in (b"H+", b"HX"), "HFS+ header corrupted after patch!"

    img3_bytes = build_img3("rdsk", rd_patched, rd_raw)
    rd_output = output_path or RD_IMG3
    with open(rd_output, "wb") as f:
        f.write(img3_bytes)
    print(f"[OK] Built patched ramdisk IMG3 -> {rd_output} ({len(img3_bytes)} bytes)")

    if sync_custom and os.path.isdir(os.path.dirname(CUSTOM_IPSW_RD)):
        shutil.copy2(rd_output, CUSTOM_IPSW_RD)
        h1 = sha256_file(rd_output)
        h2 = sha256_file(CUSTOM_IPSW_RD)
        assert h1 == h2, f"SHA-256 mismatch: {h1} != {h2}"
        print(f"[OK] Synced to {CUSTOM_IPSW_RD}\nSHA-256: {h1}")


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""Decrypt 3.1.3 RootFS, 4.1 RootFS, and 4.1 Restore Ramdisk into work/build/."""

import os
import subprocess
import sys
import zipfile

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
REPO_ROOT = os.path.dirname(SCRIPT_DIR)
IPSW_DIR = os.environ.get("IPSW_DIR", os.path.join(REPO_ROOT, "ipsw"))
WORK_DIR = os.environ.get("WORK_DIR", os.path.join(REPO_ROOT, "work"))
BUILD_DIR = os.path.join(WORK_DIR, "build")

sys.path.insert(0, SCRIPT_DIR)
from build_hybrid_dt import build_img3
from unpack_ipsw import decrypt_aes_cbc, parse_img3_data
from vfdecrypt import decrypt_encrcdsa_stream

IPSW_313 = os.path.join(IPSW_DIR, "iPhone1,1_3.1.3_7E18_Restore.ipsw")
IPSW_41 = os.path.join(IPSW_DIR, "iPhone1,2_4.1_8B117_Restore.ipsw")


def verify_udif(path: str):
    sz = os.path.getsize(path)
    with open(path, "rb") as f:
        f.seek(sz - 512)
        trailer = f.read(512)
    assert trailer[:4] == b"koly", f"{path}: missing UDIF koly trailer (got {trailer[:16]!r})"
    print(f"[OK] {os.path.basename(path)}: {sz} bytes, valid UDIF koly trailer")


def main():
    os.makedirs(BUILD_DIR, exist_ok=True)

    out_313 = os.path.join(BUILD_DIR, "rootfs_3.1.3_decrypted.dmg")
    with zipfile.ZipFile(IPSW_313) as z, z.open("018-6482-014.dmg") as fin, open(out_313, "wb") as fout:
        n = decrypt_encrcdsa_stream(
            fin, fout, "3C0F821663316C08A0A059C2979ECF47D13B363DE3A44010D0DE0B0A5CF878CFE39D00C3"
        )
        print(f"Decrypted 3.1.3 RootFS: {n} bytes")
    verify_udif(out_313)

    out_41 = os.path.join(BUILD_DIR, "rootfs_4.1_decrypted.dmg")
    with zipfile.ZipFile(IPSW_41) as z, z.open("018-7060-114.dmg") as fin, open(out_41, "wb") as fout:
        n = decrypt_encrcdsa_stream(
            fin, fout, "4c3c83d3899ea9bef415b1c9c656aaef966b2362494d2c9093a9283d388257562a228c86"
        )
        print(f"Decrypted 4.1 RootFS: {n} bytes")
    verify_udif(out_41)

    with zipfile.ZipFile(IPSW_41) as z:
        rd_raw = z.read("018-7079-079.dmg")
    rd_enc, rd_sz = parse_img3_data(rd_raw)
    rd_dec = decrypt_aes_cbc(
        rd_enc, rd_sz, "a0fc6ca4ef7ef305d975e7f881ddcc7f", "18eab1ba646ae018b013bc959001fbde"
    )
    hfs_sig = rd_dec[0x400:0x402]
    assert hfs_sig in (b"H+", b"HX"), f"Unexpected HFS+ signature in ramdisk: {hfs_sig!r}"
    rd_dmg_path = os.path.join(BUILD_DIR, "ramdisk_4.1_restore.dmg")
    with open(rd_dmg_path, "wb") as f:
        f.write(rd_dec)
    print(f"[OK] ramdisk_4.1_restore.dmg: {len(rd_dec)} bytes (HFS+ sig={hfs_sig!r})")

    if os.path.isfile("/usr/bin/hdiutil"):
        res = subprocess.run(["/usr/bin/hdiutil", "imageinfo", out_41], capture_output=True, text=True)
        print("hdiutil imageinfo exit:", res.returncode)


if __name__ == "__main__":
    main()

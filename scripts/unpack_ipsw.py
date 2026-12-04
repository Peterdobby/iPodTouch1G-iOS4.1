#!/usr/bin/env python3
"""Extract, decrypt IMG3 payloads, and decompress complzss kernelcaches into work/analysis/."""

import os
import struct
import zipfile
import zlib
from Crypto.Cipher import AES

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
REPO_ROOT = os.path.dirname(SCRIPT_DIR)
IPSW_DIR = os.environ.get("IPSW_DIR", os.path.join(REPO_ROOT, "ipsw"))
WORK_DIR = os.environ.get("WORK_DIR", os.path.join(REPO_ROOT, "work"))
OUT_DIR = os.path.join(WORK_DIR, "analysis")

TARGETS = [
    {
        "ipsw": os.path.join(IPSW_DIR, "iPhone1,1_3.1.3_7E18_Restore.ipsw"),
        "files": {
            "kernelcache.release.s5l8900x": (
                "kernelcache_3.1.3_m68ap.macho",
                "31e711201cf4dcf47be5be2a5b1b87a1",
                "d0dfac22c03212f8a75fc9c69fe548b6",
                True,
            ),
            "Firmware/all_flash/all_flash.m68ap.production/DeviceTree.m68ap.img3": (
                "DeviceTree_3.1.3_m68ap.bin",
                "6b36a5f109ef5e6dc77f03ba3e8567c7",
                "29d6801ad7829e31c1f8c6b98fa076ef",
                False,
            ),
            "Firmware/all_flash/all_flash.m68ap.production/iBoot.m68ap.RELEASE.img3": (
                "iBoot_3.1.3_m68ap.bin",
                "768745fc3d6984e6d6938b819426a3cb",
                "57baddbdf7d64453e26c1dec97027f9e",
                False,
            ),
            "Restore.plist": ("Restore_3.1.3.plist", None, None, False),
        },
    },
    {
        "ipsw": os.path.join(IPSW_DIR, "iPhone1,2_4.1_8B117_Restore.ipsw"),
        "files": {
            "kernelcache.release.n82": (
                "kernelcache_4.1_n82ap.macho",
                "7238dcea75bf213eff209825a03add51",
                "0295d4ef87b9db687b44f54c8585d2b6",
                True,
            ),
            "Firmware/all_flash/all_flash.n82ap.production/DeviceTree.n82ap.img3": (
                "DeviceTree_4.1_n82ap.bin",
                "d2a6955e04292c50d284cdd373906685",
                "e4c91062bf999332ac53d251eaa671f6",
                False,
            ),
            "Firmware/all_flash/all_flash.n82ap.production/iBoot.n82ap.RELEASE.img3": (
                "iBoot_4.1_n82ap.bin",
                "4c8dd5528dcf283bec1ecd8d741aa540",
                "9b5a1fc8c62912cc1404a6bd5cc45685",
                False,
            ),
            "Restore.plist": ("Restore_4.1.plist", None, None, False),
        },
    },
]


def parse_img3_data(raw: bytes) -> tuple[bytes, int]:
    magic = raw[:4]
    if magic != b"3gmI":
        raise ValueError(f"Unexpected IMG3 magic: {magic!r}")
    pos = 20
    while pos + 12 <= len(raw):
        tag_rev, total_size, data_size = struct.unpack("<4sII", raw[pos : pos + 12])
        if total_size < 12:
            break
        tag = tag_rev[::-1].decode("latin1")
        if tag == "DATA":
            padded_len = ((data_size + 15) // 16) * 16
            avail = raw[pos + 12 : pos + total_size]
            if len(avail) >= padded_len:
                return avail[:padded_len], data_size
            return avail, data_size
        pos += total_size
    raise ValueError("DATA tag not found in IMG3")


def decrypt_aes_cbc(data: bytes, data_size: int, iv_hex: str, key_hex: str) -> bytes:
    iv = bytes.fromhex(iv_hex)
    key = bytes.fromhex(key_hex)
    aligned = len(data) - (len(data) % 16)
    dec = AES.new(key, AES.MODE_CBC, iv).decrypt(data[:aligned])
    if aligned < len(data):
        dec += data[aligned:]
    return dec[:data_size]


def decompress_complzss(blob: bytes) -> bytes:
    magic = blob[:8]
    if magic != b"complzss":
        raise ValueError(f"Unexpected complzss magic: {magic!r}")
    adler, uncomp_sz, comp_sz, _ver = struct.unpack(">IIII", blob[8:24])
    src = blob[0x180 : 0x180 + comp_sz]
    if len(src) != comp_sz:
        raise ValueError(f"Truncated compressed stream: {len(src)} != {comp_sz}")

    n = 4096
    f = 18
    threshold = 2
    ring = bytearray([0x20] * (n + f - 1))
    r = n - f
    out = bytearray()
    flags = 0
    idx = 0

    while idx < comp_sz:
        flags >>= 1
        if (flags & 0x100) == 0:
            flags = src[idx] | 0xFF00
            idx += 1
        if flags & 1:
            if idx >= comp_sz:
                break
            c = src[idx]
            idx += 1
            out.append(c)
            ring[r] = c
            r = (r + 1) & (n - 1)
        else:
            if idx + 1 >= comp_sz:
                break
            i = src[idx]
            j = src[idx + 1]
            idx += 2
            i |= (j & 0xF0) << 4
            j = (j & 0x0F) + threshold
            for k in range(j + 1):
                c = ring[(i + k) & (n - 1)]
                out.append(c)
                ring[r] = c
                r = (r + 1) & (n - 1)

    res = bytes(out)
    if len(res) != uncomp_sz:
        raise ValueError(f"Decompressed size mismatch: {len(res)} != {uncomp_sz}")
    calc_adler = zlib.adler32(res) & 0xFFFFFFFF
    if calc_adler != adler:
        raise ValueError(f"Adler32 mismatch: {calc_adler:#x} != {adler:#x}")
    return res


def main() -> None:
    os.makedirs(OUT_DIR, exist_ok=True)
    for entry in TARGETS:
        if not os.path.isfile(entry["ipsw"]):
            raise FileNotFoundError(f"Missing required IPSW: {entry['ipsw']}")
        with zipfile.ZipFile(entry["ipsw"]) as z:
            for src_path, (out_name, iv_hex, key_hex, is_lzss) in entry["files"].items():
                raw = z.read(src_path)
                if iv_hex and key_hex:
                    payload, data_size = parse_img3_data(raw)
                    dec = decrypt_aes_cbc(payload, data_size, iv_hex, key_hex)
                    if is_lzss:
                        out_data = decompress_complzss(dec)
                        assert out_data[:4] == b"\xce\xfa\xed\xfe", f"Bad Mach-O magic in {out_name}"
                    else:
                        out_data = dec
                else:
                    out_data = raw
                out_path = os.path.join(OUT_DIR, out_name)
                with open(out_path, "wb") as f:
                    f.write(out_data)
                print(f"Wrote {out_name}: {len(out_data)} bytes (magic={out_data[:8].hex()})")


if __name__ == "__main__":
    main()

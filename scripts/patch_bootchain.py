#!/usr/bin/env python3
"""Patch 3.1.3 M68AP bootchain (LLB, iBSS, iBEC, iBoot) and pack 4.1 kernelcache IMG3."""

import argparse
import hashlib
import os
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import zipfile

from Crypto.Cipher import AES

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
REPO_ROOT = os.path.dirname(SCRIPT_DIR)
IPSW_DIR = os.environ.get("IPSW_DIR", os.path.join(REPO_ROOT, "ipsw"))
WORK_DIR = os.environ.get("WORK_DIR", os.path.join(REPO_ROOT, "work"))
OUT_DIR = os.environ.get("OUT_DIR", os.path.join(REPO_ROOT, "out"))
TOOLS_DIR = os.environ.get("TOOLS_DIR", os.path.join(REPO_ROOT, "tools", "macos"))

sys.path.insert(0, SCRIPT_DIR)
from build_hybrid_dt import build_img3
from unpack_ipsw import decompress_complzss, decrypt_aes_cbc, parse_img3_data

ANALYSIS_DIR = os.path.join(WORK_DIR, "analysis")
IPSW_313 = os.path.join(IPSW_DIR, "iPhone1,1_3.1.3_7E18_Restore.ipsw")
IPSW_41 = os.path.join(IPSW_DIR, "iPhone1,2_4.1_8B117_Restore.ipsw")
KC_313_MACHO = os.path.join(ANALYSIS_DIR, "kernelcache_3.1.3_m68ap.macho")
KC_41_MACHO = os.path.join(ANALYSIS_DIR, "kernelcache_4.1_n82ap.macho")
XPWNTOOL = os.path.join(TOOLS_DIR, "xpwntool") if os.path.isfile(os.path.join(TOOLS_DIR, "xpwntool")) else (shutil.which("xpwntool") or "xpwntool")
OBJDUMP_BIN = (
    os.environ.get("OBJDUMP_BIN")
    or (
        "/Library/Developer/CommandLineTools/usr/bin/objdump"
        if os.path.isfile("/Library/Developer/CommandLineTools/usr/bin/objdump")
        else (shutil.which("objdump") or "objdump")
    )
)

SIG_CHECK_PREFIX = bytes.fromhex("ea68a74b9a4201d1012102e02b695907c90f1098")
SIG_ORIG_TAIL = bytes.fromhex("fff7abfd041e")  # bl image3_validate_signature; subs r4, r0, #0
SIG_PATCH_TAIL = bytes.fromhex("002408949ce0")  # movs r4, #0; str r4, [sp, #0x20]; b +0x138


def disasm_region(buf: bytes, base: int, start: int, end: int) -> str:
    hdr = struct.pack("<7I", 0xFEEDFACE, 12, 6, 2, 1, 124, 0)
    seg = struct.pack(
        "<II16s8I",
        1,
        124,
        b"__TEXT".ljust(16, b"\x00"),
        base - 0x1000,
        len(buf) + 0x1000,
        0,
        len(buf) + 0x1000,
        7,
        5,
        1,
        0,
    )
    sect = struct.pack(
        "<16s16s9I",
        b"__text".ljust(16, b"\x00"),
        b"__TEXT".ljust(16, b"\x00"),
        base + start,
        end - start,
        0x1000 + start,
        1,
        0,
        0,
        0x80000400,
        0,
        0,
    )
    with tempfile.TemporaryDirectory(prefix="disasm_") as tmpdir:
        tmp = os.path.join(tmpdir, "verify.macho")
        with open(tmp, "wb") as f:
            f.write(hdr + seg + sect + b"\x00" * (0x1000 - 152) + buf)
        res = subprocess.run(
            [OBJDUMP_BIN, "--triple=thumbv6-apple-darwin", "-d", tmp],
            capture_output=True,
            text=True,
            check=True,
        )
    return res.stdout


def patch_img3_sig(buf: bytearray, name: str, base: int) -> int:
    idx = buf.find(SIG_CHECK_PREFIX)
    assert idx != -1, f"{name}: SIG_CHECK_PREFIX not found"
    assert buf.find(SIG_CHECK_PREFIX, idx + 1) == -1, f"{name}: multiple SIG_CHECK_PREFIX matches"
    patch_off = idx + len(SIG_CHECK_PREFIX)
    orig = bytes(buf[patch_off : patch_off + 6])
    assert orig == SIG_ORIG_TAIL, f"{name}: unexpected bytes at {patch_off:#x}: {orig.hex()}"
    buf[patch_off : patch_off + 6] = SIG_PATCH_TAIL
    print(f"[{name}] Patched IMG3 sig check @ {patch_off:#x} ({base + patch_off:#x}): {orig.hex()} -> {SIG_PATCH_TAIL.hex()}")
    out = disasm_region(bytes(buf), base, patch_off - 4, patch_off + 12)
    for line in out.splitlines():
        if ":" in line and ("movs" in line or "str" in line or "b\t" in line or "ldr" in line):
            print("   ", line.strip())
    return patch_off


def patch_virtbase(buf: bytearray, name: str, base: int) -> int:
    # movs r3, #0xc0 (23c0); lsls r3, r3, #0x18 (061b); str r3, [r0, #0x4] (6043)
    pat = bytes.fromhex("c0231b064360")
    idx = buf.find(pat)
    assert idx != -1, f"{name}: virtBase 0xc0000000 pattern not found"
    assert buf.find(pat, idx + 1) == -1, f"{name}: multiple virtBase matches"
    buf[idx] = 0x80  # movs r3, #0x80 -> 0x80000000
    print(f"[{name}] Patched gBootArgs.virtBase @ {idx:#x} ({base + idx:#x}): 0xc0 -> 0x80 (0x80000000)")
    out = disasm_region(bytes(buf), base, idx, idx + 8)
    for line in out.splitlines():
        if ":" in line and ("movs" in line or "lsls" in line or "str" in line):
            print("   ", line.strip())
    return idx


def patch_kc_path(buf: bytearray, name: str):
    old = b"/System/Library/Caches/com.apple.kernelcaches/kernelcache.s5l8900x\x00"
    new = b"/System/Library/Caches/com.apple.kernelcaches/kernelcache\x00"
    idx = buf.find(old)
    assert idx != -1, f"{name}: kernelcache path not found"
    buf[idx : idx + len(old)] = new.ljust(len(old), b"\x00")
    print(f"[{name}] Patched kernelcache path @ {idx:#x} -> .../kernelcache")


def patch_ramdisk_phys(buf: bytearray, name: str, base: int):
    """Store physical address (instead of virtual) in /chosen/memory-map/RAMDisk for 4.1 ml_static_ptovirt."""
    pat = bytes.fromhex("59466368326882460868a168c91a5144")
    rep = bytes.fromhex("6368a168c91a09188a46584600683268")
    idx = buf.find(pat)
    assert idx != -1, f"{name}: RAMDisk virt->phys pattern not found"
    assert buf.find(pat, idx + 1) == -1, f"{name}: multiple RAMDisk virt->phys matches"
    buf[idx : idx + len(pat)] = rep
    print(f"[{name}] Patched RAMDisk virt->phys @ {idx:#x} ({base + idx:#x})")
    out = disasm_region(bytes(buf), base, idx, idx + 28)
    for line in out.splitlines():
        if ":" in line:
            print("   ", line.strip())
    return idx


def patch_ibec_normal_bootargs_and_debug(ibec: bytearray):
    """Redirect normal (non-ramdisk) boot-args in release iBEC and force /chosen/debug-enabled=1."""
    assert ibec[0x7bf0:0x7bf4] == struct.pack("<I", 0x18013684), (
        f"Unexpected iBEC normal boot-args literal @ 0x7bf0: {ibec[0x7bf0:0x7bf4].hex()}"
    )
    cert_marker = b"Reliance on this certificate"
    assert ibec[0x16be8 : 0x16be8 + len(cert_marker)] == cert_marker, (
        "Expected Apple CA CPS text slot @ 0x16be8 not found in iBEC"
    )
    normal_args = b"-v debug=0x14e amfi=0xff cs_enforcement_disable=1\x00"
    ibec[0x16be8 : 0x16be8 + len(normal_args)] = normal_args
    ibec[0x7bf0:0x7bf4] = struct.pack("<I", 0x18016be8)
    print(f"[iBEC] Patched normal boot-args literal @ 0x7bf0 -> 0x18016be8 ({normal_args[:-1].decode()})")

    assert ibec[0x7f3a:0x7f3e] == bytes.fromhex("03f0fdfc"), (
        f"Unexpected iBEC debug-enabled gate @ 0x7f3a: {ibec[0x7f3a:0x7f3e].hex()}"
    )
    ibec[0x7f3a:0x7f3e] = bytes.fromhex("01200120")
    print("[iBEC] Patched debug-enabled gate @ 0x7f3a (03f0fdfc -> 01200120)")


def thumb_ldr_pc(rt: int, insn_va: int, lit_va: int) -> int:
    """Encode a Thumb-1 16-bit literal load: ldr rt, [pc, #imm]."""
    base = (insn_va + 4) & ~3
    assert lit_va >= base and (lit_va - base) % 4 == 0, (
        f"Unaligned/negative PC-rel ldr @ {insn_va:#x} -> {lit_va:#x}"
    )
    imm = (lit_va - base) // 4
    assert 0 <= imm <= 255, f"PC-rel ldr out of range: {imm}"
    return 0x4800 | (rt << 8) | imm


def thumb_bl(src_va: int, dst_va: int) -> tuple[int, int]:
    """Encode a Thumb-1 32-bit BL (two 16-bit halfwords)."""
    off = dst_va - (src_va + 4)
    assert off % 2 == 0 and -0x400000 <= off < 0x400000, f"Thumb BL out of range: {src_va:#x} -> {dst_va:#x}"
    hi = 0xF000 | ((off >> 12) & 0x7FF)
    lo = 0xF800 | ((off >> 1) & 0x7FF)
    return hi, lo


def patch_kernel_effaceable_ram(buf: bytearray) -> tuple[bytes, bytes, bytes, bytes]:
    """Turn AppleEffaceableNOR/Storage into a mutable pure-RAM BAG1 store with zero NOR I/O."""
    assert buf[0x5D6000:0x5D6004] == bytes.fromhex("cefaedfe"), "Unexpected AppleEffaceable Mach-O magic @ 0x5d6000"

    simple_patches = [
        (0x5D9664, "80b500af", "02207047", "AppleEffaceableNOR::getGroupCount -> 2"),
        (0x5D967C, "80b500afa423", "012000037047", "AppleEffaceableNOR::getUnitSize -> 4096"),
        (0x5D9692, "f0b503af", "00207047", "AppleEffaceableNOR::eraseGroup -> 0"),
        (0x5D96BA, "f0b54646", "00207047", "AppleEffaceableNOR::writeUnit -> 0"),
        (0x5D96F4, "f0b54646", "00207047", "AppleEffaceableNOR::readUnit -> 0"),
        (0x5D7026, "5623c05c", "01207047", "AppleEffaceableStorage::isFormatted -> 1"),
        (0x5D702C, "90b501af", "00207047", "AppleEffaceableStorage::formatStorage -> 0"),
        (0x5D70C8, "f0b503af", "00207047", "AppleEffaceableStorage::effaceLocker -> 0"),
    ]
    for off, exp_hex, rep_hex, desc in simple_patches:
        exp = bytes.fromhex(exp_hex)
        rep = bytes.fromhex(rep_hex)
        assert len(exp) == len(rep)
        assert buf[off : off + len(exp)] == exp, (
            f"Expected stock {desc} @ {off:#x}: {exp_hex}, got {buf[off : off + len(exp)].hex()}"
        )
        buf[off : off + len(rep)] = rep

    def va_eff_to_fo(va: int) -> int:
        return va - 0x8060E000 + 0x5D7000

    # Verified 1024 B zero-filled RWX (prot=7/7) padding @ 0x80613c00..0x80614000
    assert buf[0x5DCC00:0x5DCE40] == b"\x00" * 0x240, "Expected zeroed AppleEffaceable RWX cave @ 0x5dcc00..0x5dce40"

    bag1_len_va = 0x80613DFC
    bag1_data_va = 0x80613E00
    struct.pack_into("<I", buf, va_eff_to_fo(bag1_len_va), 0x34)
    bag1_init = struct.pack("<I", 0x42414731) + bytes(range(4, 0x34)) + b"\x00" * 12
    assert len(bag1_init) == 0x40
    buf[va_eff_to_fo(bag1_data_va) : va_eff_to_fo(bag1_data_va) + 0x40] = bag1_init

    # getLocker_ram(this, typeId, buf, sizePtr) @ 0x80613C00
    gl_va = 0x80613C00
    get_ram = struct.pack(
        "<24H4I",
        0xB530,                                        # +0x00: push {r4, r5, lr}
        thumb_ldr_pc(4, gl_va + 0x02, gl_va + 0x30),   # +0x02: ldr r4, ='BAG1'
        0x42A1,                                        # +0x04: cmp r1, r4
        0xD001,                                        # +0x06: beq +0x0c
        thumb_ldr_pc(0, gl_va + 0x08, gl_va + 0x34),   # +0x08: ldr r0, =0xe00002f0
        0xBD30,                                        # +0x0a: pop {r4, r5, pc}
        thumb_ldr_pc(4, gl_va + 0x0C, gl_va + 0x38),   # +0x0c: ldr r4, =bag1_len_va
        0x6824,                                        # +0x0e: ldr r4, [r4]
        0x2B00,                                        # +0x10: cmp r3, #0
        0xD000,                                        # +0x12: beq +0x16
        0x601C,                                        # +0x14: str r4, [r3]
        0x2A00,                                        # +0x16: cmp r2, #0
        0xD008,                                        # +0x18: beq done (+0x2c)
        0x2C00,                                        # +0x1a: cmp r4, #0
        0xD006,                                        # +0x1c: beq done (+0x2c)
        thumb_ldr_pc(1, gl_va + 0x1E, gl_va + 0x3C),   # +0x1e: ldr r1, =bag1_data_va
        0x2300,                                        # +0x20: movs r3, #0
        0x5CCD,                                        # +0x22: ldrb r5, [r1, r3]
        0x54D5,                                        # +0x24: strb r5, [r2, r3]
        0x3301,                                        # +0x26: adds r3, #1
        0x42A3,                                        # +0x28: cmp r3, r4
        0xD3FA,                                        # +0x2a: blo +0x22
        0x2000,                                        # +0x2c: movs r0, #0
        0xBD30,                                        # +0x2e: pop {r4, r5, pc}
        0x42414731,                                    # +0x30: 'BAG1'
        0xE00002F0,                                    # +0x34: kIOReturnNotFound
        bag1_len_va,                                   # +0x38
        bag1_data_va,                                  # +0x3c
    )
    assert len(get_ram) == 0x40
    buf[va_eff_to_fo(gl_va) : va_eff_to_fo(gl_va) + len(get_ram)] = get_ram

    # setLocker_ram(this, typeId, buf, size) @ 0x80613C50
    sl_va = 0x80613C50
    set_ram = struct.pack(
        "<22H3I",
        0xB530,                                        # +0x00: push {r4, r5, lr}
        thumb_ldr_pc(4, sl_va + 0x02, sl_va + 0x2C),   # +0x02: ldr r4, ='BAG1'
        0x42A1,                                        # +0x04: cmp r1, r4
        0xD10F,                                        # +0x06: bne done (+0x28)
        0x2A00,                                        # +0x08: cmp r2, #0
        0xD00D,                                        # +0x0a: beq done (+0x28)
        0x2B40,                                        # +0x0c: cmp r3, #0x40
        0xD900,                                        # +0x0e: bls +0x12
        0x2340,                                        # +0x10: movs r3, #0x40
        thumb_ldr_pc(4, sl_va + 0x12, sl_va + 0x30),   # +0x12: ldr r4, =bag1_len_va
        0x6023,                                        # +0x14: str r3, [r4]
        0x2B00,                                        # +0x16: cmp r3, #0
        0xD006,                                        # +0x18: beq done (+0x28)
        thumb_ldr_pc(1, sl_va + 0x1A, sl_va + 0x34),   # +0x1a: ldr r1, =bag1_data_va
        0x2400,                                        # +0x1c: movs r4, #0
        0x5D15,                                        # +0x1e: ldrb r5, [r2, r4]
        0x550D,                                        # +0x20: strb r5, [r1, r4]
        0x3401,                                        # +0x22: adds r4, #1
        0x429C,                                        # +0x24: cmp r4, r3
        0xD3FA,                                        # +0x26: blo +0x1e
        0x2000,                                        # +0x28: movs r0, #0
        0xBD30,                                        # +0x2a: pop {r4, r5, pc}
        0x42414731,                                    # +0x2c: 'BAG1'
        bag1_len_va,                                   # +0x30
        bag1_data_va,                                  # +0x34
    )
    assert len(set_ram) == 0x38
    buf[va_eff_to_fo(sl_va) : va_eff_to_fo(sl_va) + len(set_ram)] = set_ram

    # Trampoline AppleEffaceableStorage::getLocker @ 0x8060E050 (fo 0x5D7050, 12B)
    assert buf[0x5D7050:0x5D705C] == bytes.fromhex("f0b503af82b0051c006d9146"), (
        f"Expected stock AppleEffaceableStorage::getLocker @ 0x5d7050, got {buf[0x5d7050:0x5d705c].hex()}"
    )
    get_locker_patch = struct.pack(
        "<4HI",
        0xB510,                                        # 0x8060e050: push {r4, lr}
        thumb_ldr_pc(4, 0x8060E052, 0x8060E058),       # 0x8060e052: ldr r4, [pc, #4]
        0x47A0,                                        # 0x8060e054: blx r4
        0xBD10,                                        # 0x8060e056: pop {r4, pc}
        gl_va | 1,                                     # 0x8060e058: getLocker_ram
    )
    assert len(get_locker_patch) == 12
    buf[0x5D7050:0x5D705C] = get_locker_patch

    # Trampoline AppleEffaceableStorage::setLocker @ 0x8060E07A (fo 0x5D707A, 14B; preserves >= 0x8060E0A2)
    assert buf[0x5D707A:0x5D7088] == bytes.fromhex("f0b503af82b09146041c079a006d"), (
        f"Expected stock AppleEffaceableStorage::setLocker @ 0x5d707a, got {buf[0x5d707a:0x5d7088].hex()}"
    )
    set_locker_patch = struct.pack(
        "<5HI",
        0xB510,                                        # 0x8060e07a: push {r4, lr}
        thumb_ldr_pc(4, 0x8060E07C, 0x8060E084),       # 0x8060e07c: ldr r4, [pc, #4]
        0x47A0,                                        # 0x8060e07e: blx r4
        0xBD10,                                        # 0x8060e080: pop {r4, pc}
        0x46C0,                                        # 0x8060e082: nop
        sl_va | 1,                                     # 0x8060e084: setLocker_ram
    )
    assert len(set_locker_patch) == 14
    buf[0x5D707A:0x5D7088] = set_locker_patch

    # Verify Thumb-1 disassembly of trampolines and mutable RAM routines
    eff_slice = bytes(buf[0x5D7000:0x5DD000])
    for name, s_va, e_va, reqs in [
        ("getLocker_tramp", 0x8060E050, 0x8060E058, ["push\t{r4, lr}", "blx\tr4", "pop\t{r4, pc}"]),
        ("setLocker_tramp", 0x8060E07A, 0x8060E084, ["push\t{r4, lr}", "blx\tr4", "pop\t{r4, pc}"]),
        ("getLocker_ram", gl_va, gl_va + 0x30, ["beq\t0x80613c0c", "beq\t0x80613c2c", "blo\t0x80613c22"]),
        ("setLocker_ram", sl_va, sl_va + 0x2C, ["bne\t0x80613c78", "beq\t0x80613c78", "blo\t0x80613c6e"]),
    ]:
        dis_e = disasm_region(eff_slice, 0x8060E000, s_va - 0x8060E000, e_va - 0x8060E000)
        assert "<unknown>" not in dis_e, f"Invalid opcode in {name}:\n{dis_e}"
        for req in reqs:
            assert req in dis_e, f"Missing {req!r} in {name} disassembly:\n{dis_e}"

    print("[kernelcache] Patched AppleEffaceableNOR/Storage -> mutable pure-RAM BAG1 store (zero NOR I/O, verified)")
    return get_locker_patch, set_locker_patch, get_ram, set_ram


def arm_b(src: int, dst: int, cond: int = 0xE, link: bool = False) -> int:
    """Encode an ARMv6 B/BL instruction word."""
    off = (dst - (src + 8)) >> 2
    assert -0x800000 <= off <= 0x7FFFFF, f"ARM branch out of range: {src:#x} -> {dst:#x}"
    op = 0xB if link else 0xA
    return (cond << 28) | (op << 24) | (off & 0xFFFFFF)


def patch_kernel_aks_dkey(
    kc_macho: bytes,
    enable_mux_h5: bool = True,
    force_mux_iolog: bool = False,
    h5_mode: str = "full",
    keep_console: bool = False,
    trace_cdev: bool = False,
) -> tuple[bytes, bytes, tuple[bytes, bytes, bytes, bytes], bytes]:
    """Populate deterministic D-key, force UID AES key, and bootstrap system keybag on demand."""
    buf = bytearray(kc_macho)
    assert buf[0x643000:0x643004] == bytes.fromhex("cefaedfe"), "Unexpected AppleKeyStore Mach-O magic @ 0x643000"
    assert buf[0x6476a8:0x6476b0] == bytes.fromhex("b0402de908708de2"), (
        f"Expected stock AppleKeyStoreUserClient::start @ 0x6476a8, got {buf[0x6476a8:0x6476b0].hex()}"
    )
    assert buf[0x644290:0x644294] == bytes.fromhex("90402de9"), (
        f"Expected stock waitForSystemKeyBag @ 0x644290, got {buf[0x644290:0x644294].hex()}"
    )
    assert buf[0x6465ec:0x6465fc] == bytes.fromhex("b0402de908708de210d04de20c308de2"), (
        f"Expected stock get_device_state @ 0x6465ec, got {buf[0x6465ec:0x6465fc].hex()}"
    )
    assert buf[0x647290:0x647294] == bytes.fromhex("dffaffeb"), (
        f"Expected stock sel14 bl @ 0x647290, got {buf[0x647290:0x647294].hex()}"
    )
    assert buf[0x644b40:0x644b50] == bytes.fromhex("0010a0e3b4319fe5b4019fe533ff2fe1"), (
        f"Expected stock load_effaceable_key @ 0x644b40, got {buf[0x644b40:0x644b50].hex()}"
    )
    assert buf[0x57ED00:0x57ED08] == bytes.fromhex("0030a0e3e938c4e5"), (
        f"Expected stock AppleS5L8900XAES::start uid-aes-key fallback @ 0x57ed00, got {buf[0x57ed00:0x57ed08].hex()}"
    )
    assert buf[0x64729C:0x6472A0] == bytes.fromhex("eb00001a"), (
        f"Expected stock sel14 bne @ 0x64729c, got {buf[0x64729c:0x6472a0].hex()}"
    )
    assert buf[0x644BA0:0x644BA8] == bytes.fromhex("33ff2fe174409de5"), (
        f"Expected stock dead cave @ 0x644ba0, got {buf[0x644ba0:0x644ba8].hex()}"
    )

    # 1. Force AppleS5L8900XAES::fHasUIDKey = 1 unconditionally
    buf[0x57ED00:0x57ED04] = bytes.fromhex("0130a0e3")  # mov r3, #1
    print("[kernelcache] Patched AppleS5L8900XAES::start @ 0x57ed00 (fHasUIDKey = 1)")

    # 2. Populate deterministic 32-byte D-key in AppleKeyStore::load_effaceable_key
    dkey_patch = struct.pack(
        "<22I",
        0xE2860058,  # 0x8067bb40: add   r0, r6, #0x58
        0xE59F102C,  # 0x8067bb44: ldr   r1, [pc, #0x2c]  @ 0x8067bb78
        0xE59F202C,  # 0x8067bb48: ldr   r2, [pc, #0x2c]  @ 0x8067bb7c
        0xE59F302C,  # 0x8067bb4c: ldr   r3, [pc, #0x2c]  @ 0x8067bb80
        0xE59F402C,  # 0x8067bb50: ldr   r4, [pc, #0x2c]  @ 0x8067bb84
        0xE8A0001E,  # 0x8067bb54: stmia r0!, {r1, r2, r3, r4}
        0xE59F1028,  # 0x8067bb58: ldr   r1, [pc, #0x28]  @ 0x8067bb88
        0xE59F2028,  # 0x8067bb5c: ldr   r2, [pc, #0x28]  @ 0x8067bb8c
        0xE59F3028,  # 0x8067bb60: ldr   r3, [pc, #0x28]  @ 0x8067bb90
        0xE59F4028,  # 0x8067bb64: ldr   r4, [pc, #0x28]  @ 0x8067bb94
        0xE8A0001E,  # 0x8067bb68: stmia r0!, {r1, r2, r3, r4}
        0xE3A03001,  # 0x8067bb6c: mov   r3, #1
        0xE5C63078,  # 0x8067bb70: strb  r3, [r6, #0x78]  @ fHaveDKey = true
        0xEA000057,  # 0x8067bb74: b     0x8067bcd8       @ fDKeyReady = 1; unlock; return
        0x4D363841, 0x505F444B, 0x45595F34, 0x2E315F38,
        0x42313137, 0x5F4B4559, 0x53544F52, 0x455F3031,
    )
    buf[0x644B40:0x644B98] = dkey_patch
    print("[kernelcache] Patched AppleKeyStore::load_effaceable_key @ 0x644b40 (32B deterministic D-key -> b 0x8067bcd8)")

    # 3. Auto-bootstrap in-memory system keybag when sel14 (aks_get_system_keybag) finds none
    buf[0x64729C:0x6472A0] = struct.pack("<I", arm_b(0x8067E29C, 0x8067BBA0, cond=1, link=False))
    sysbag_patch = struct.pack(
        "<30I",
        0xE24DD010,                                       # 0x8067bba0: sub   sp, sp, #16
        0xE3A02000,                                       # 0x8067bba4: mov   r2, #0
        0xE3A03000,                                       # 0x8067bba8: mov   r3, #0
        0xE58D2000,                                       # 0x8067bbac: str   r2, [sp, #0]
        0xE58D2008,                                       # 0x8067bbb0: str   r2, [sp, #8]
        0xE28D0008,                                       # 0x8067bbb4: add   r0, sp, #8
        0xE58D0004,                                       # 0x8067bbb8: str   r0, [sp, #4]
        0xE5950078,                                       # 0x8067bbbc: ldr   r0, [r5, #0x78]
        0xE1A01005,                                       # 0x8067bbc0: mov   r1, r5
        arm_b(0x8067BBC4, 0x8067D73C, cond=0xE, link=True),   # 0x8067bbc4: bl 0x8067d73c (create_keybag)
        0xE3500000,                                       # 0x8067bbc8: cmp   r0, #0
        arm_b(0x8067BBCC, 0x8067BC0C, cond=1, link=False),    # 0x8067bbcc: bne fail (0x8067bc0c)
        0xE5950078,                                       # 0x8067bbd0: ldr   r0, [r5, #0x78]
        0xE1A01005,                                       # 0x8067bbd4: mov   r1, r5
        0xE59D2008,                                       # 0x8067bbd8: ldr   r2, [sp, #8]
        arm_b(0x8067BBDC, 0x8067CD94, cond=0xE, link=True),   # 0x8067bbdc: bl 0x8067cd94 (set_system_keybag)
        0xE3500000,                                       # 0x8067bbe0: cmp   r0, #0
        arm_b(0x8067BBE4, 0x8067BC0C, cond=1, link=False),    # 0x8067bbe4: bne fail (0x8067bc0c)
        0xE5950084,                                       # 0x8067bbe8: ldr   r0, [r5, #0x84]
        0xE5951078,                                       # 0x8067bbec: ldr   r1, [r5, #0x78]
        0xE3A02000,                                       # 0x8067bbf0: mov   r2, #0
        0xE5903000,                                       # 0x8067bbf4: ldr   r3, [r0]
        0xE5933094,                                       # 0x8067bbf8: ldr   r3, [r3, #0x94]
        0xE12FFF33,                                       # 0x8067bbfc: blx   r3
        0xE28DD010,                                       # 0x8067bc00: add   sp, sp, #16
        0xE3A00000,                                       # 0x8067bc04: mov   r0, #0
        arm_b(0x8067BC08, 0x8067E2A0, cond=0xE, link=False),  # 0x8067bc08: b 0x8067e2a0
        0xE28DD010,                                       # 0x8067bc0c: add   sp, sp, #16
        0xE1A04000,                                       # 0x8067bc10: mov   r4, r0
        arm_b(0x8067BC14, 0x8067E650, cond=0xE, link=False),  # 0x8067bc14: b 0x8067e650
    )
    assert len(sysbag_patch) == 120
    buf[0x644BA0:0x644C18] = sysbag_patch
    print("[kernelcache] Patched AppleKeyStore sel14 auto-bootstrap @ 0x64729c -> 0x644ba0..0x644c18")

    eff_patches = patch_kernel_effaceable_ram(buf)
    if enable_mux_h5:
        patch_kernel_mux_h5_adapter(buf, trace_h5=force_mux_iolog, h5_mode=h5_mode, trace_cdev=trace_cdev)
        patch_kernel_sandbox_commcenter_h5(buf)
    if force_mux_iolog:
        assert buf[0x3172EC:0x3172EE] == bytes.fromhex("1ad1"), (
            f"Unexpected mux log gate @ 0x3172ec: {buf[0x3172EC:0x3172EE].hex()}"
        )
        buf[0x3172EC:0x3172EE] = bytes.fromhex("c046")  # nop -> always IOLog
        print("[kernelcache] Patched AppleSerialMultiplexer log gate @ 0x3172ec (1ad1 -> c046)")
    if keep_console:
        console_nops = [
            (0x8001BA6A, 0x1AA6A, "f7d1", "conslog_putc ignore disableConsoleOutput"),
            (0x8006D07A, 0x6C07A, "68d0", "vcputc ignore vc_enabled==0"),
            (0x8006C682, 0x6B682, "1a60", "vc_enable(0) skip disableConsoleOutput=1"),
            (0x8006C688, 0x6B688, "1d60", "vc_enable(0) skip vc_enabled=0"),
        ]
        for va, fo, exp_hex, desc in console_nops:
            exp = bytes.fromhex(exp_hex)
            got = bytes(buf[fo : fo + 2])
            assert got == exp, f"Unexpected {desc} bytes @ {va:#x} ({fo:#x}): {got.hex()} != {exp_hex}"
            buf[fo : fo + 2] = bytes.fromhex("c046")
            dis_c = disasm_region(bytes(buf[fo - 2 : fo + 4]), va - 2, 2, 4)
            assert ("nop" in dis_c or "mov\tr8, r8" in dis_c) and "<unknown>" not in dis_c, (
                f"Unexpected disassembly for {desc} @ {va:#x}:\n{dis_c}"
            )
        print("[kernelcache] Patched verbose framebuffer console persistence (keep_console, verified)")
    return bytes(buf), dkey_patch, eff_patches, sysbag_patch


def patch_kernel_mux_h5_adapter(
    buf: bytearray,
    trace_h5: bool = False,
    h5_mode: str = "full",
    trace_cdev: bool = False,
):
    """Transplant 3.1.3 MuxIOH5Adapter into 4.1 kernelcache via BasebandSPI dead code caves."""
    kc3 = open(KC_313_MACHO, "rb").read()

    def va3_to_off(va: int) -> int:
        return va - 0xC02CD000 + 0x28F000

    def va4_to_off(va: int) -> int:
        return va - 0x802CE000 + 0x297000

    code_start_3, code_end_3 = 0xC0610E18, 0xC0611C8C
    str_start_3, str_end_3 = 0xC061D554, 0xC061D988
    gap_a_4 = 0x803324E0
    gap_b_4 = 0x80333500

    code = bytearray(kc3[va3_to_off(code_start_3) : va3_to_off(code_end_3)])
    strings = kc3[va3_to_off(str_start_3) : va3_to_off(str_end_3)]
    assert len(code) == 0xE74 and len(strings) == 0x434

    # 1. Adjust 6 MuxBuffer struct field offsets (3.1.3 -> 4.1): fLength +0x28->+0x24, fMbuf +0x2c->+0x28
    muxbuf_patches = [
        (0xC06110EC, 0x6ADB, 0x6A9B),
        (0xC06112B0, 0x6A83, 0x6A43),
        (0xC06112B8, 0x6AC6, 0x6A86),
        (0xC06112BC, 0x6281, 0x6241),
        (0xC06113C4, 0x6A9A, 0x6A5A),
        (0xC06113D8, 0x6AD8, 0x6A98),
    ]
    for va, old_hw, new_hw in muxbuf_patches:
        off = va - code_start_3
        got = struct.unpack_from("<H", code, off)[0]
        assert got == old_hw, f"Unexpected halfword at {va:#x}: {got:#x} != {old_hw:#x}"
        struct.pack_into("<H", code, off, new_hw)

    # 2. Relocate literal pool words referenced by Thumb LDR [pc, #imm] inside code_start_3..code_end_3
    syms_313_to_41 = {
        # Kernel symbols
        0xC00298EF: 0x80023ACD,
        0xC006A44C: 0x800684B0,
        0xC0128479: 0x801556C1,
        0xC0128597: 0x801557DF,
        0xC0128AC5: 0x80155D0D,
        0xC0128BE1: 0x80155E29,
        0xC012C9D1: 0x80159E31,
        0xC012C9EB: 0x80159E4B,
        0xC012C9EF: 0x80159E4F,
        0xC012CA13: 0x80159E73,
        0xC012D26F: 0x8015A5C3,
        0xC012D375: 0x8015A6C9,
        0xC015984D: 0x8018A365,
        0xC0159E4D: 0x8018A915,
        0xC015A1D1: 0x8018AD89,
        0xC015A44D: 0x8018B039,
        0xC015A681: 0x8018B2B5,
        0xC015A701: 0x8018B335,
        # AppleReliableSerialLayer
        0xC04E3034: 0x80321034,
        0xC04E312C: 0x8032112C,
        0xC04E4610: 0x80322630,
        0xC04E547C: 0x803234C0,
        0xC04E6508: 0x80324550,
        0xC04E7E40: 0x80325E80,
        # AppleSerialMultiplexer internal
        0xC060C055: 0x803480C5,
        0xC060DA81: 0x80349C99,
        0xC060DF3D: 0x8034A241,
        0xC060E49D: 0x8034A5B5,
        0xC0610463: 0x8034C543,
        0xC06107B5: 0x8034C8AD,
        0xC06107E5: 0x8034C8DD,
        0xC06107FD: 0x8034C8F5,
        0xC0610B25: 0x8034CC19,
        0xC0613075: 0x8034E2B9,
        0xC0618835: 0x80353C55,
        0xC061943D: 0x8035485D,
        0xC0619EC9: (gap_b_4 + len(strings) + 16) | 1,  # getbuf shim -> 0x8034AE79
        0xC061AF5C: 0x80355FFC,
        0xC061AF70: 0x80356010,
        0xC061AF74: 0x80356014,
        0xC061B754: 0x80356808,
        0xC061C78C: 0x80357940,
        0xC0620560: 0x8035B274,
        0xC0620690: 0x8035B3A4,
        0xC0620698: 0x8035B3AC,
        0xC06206EC: 0x8035B400,
        0xC06211F0: 0x8035BD14,  # MuxRxBufferManager::metaClass
        0xC0622248: 0x8035C988,
        0xC0622260: 0x8035C9A0,
        # Member-ptr table relocated right after Gap B strings
        0xC06207A0: gap_b_4 + len(strings),
        0xC06207A8: gap_b_4 + len(strings) + 8,
    }

    def reloc_word(v: int) -> int:
        if code_start_3 <= v < code_end_3:
            return gap_a_4 + (v - code_start_3)
        if str_start_3 <= v < str_end_3:
            return gap_b_4 + (v - str_start_3)
        return syms_313_to_41.get(v, v)

    dis = disasm_region(bytes(code), code_start_3, 0, len(code))
    lit_vas = set()
    for line in dis.splitlines():
        m = re.search(r"^\s*([0-9a-f]+):.*\[pc,.*@\s*0x([0-9a-f]+)", line)
        if m:
            insn_va = int(m.group(1), 16)
            lit_va = int(m.group(2), 16)
            if not (0xC0611C18 <= insn_va < 0xC0611C74):
                lit_vas.add(lit_va)

    relocated_count = 0
    for lit_va in sorted(lit_vas):
        off = lit_va - code_start_3
        assert 0 <= off <= len(code) - 4, f"Literal VA {lit_va:#x} out of code slice bounds"
        val = struct.unpack_from("<I", code, off)[0]
        new_val = reloc_word(val)
        assert (new_val & 0xFF000000) != 0xC0000000, f"Unrelocated 0xc0 address @ {lit_va:#x}: {new_val:#x}"
        if new_val != val:
            struct.pack_into("<I", code, off, new_val)
            relocated_count += 1

    # 3. Write code -> Gap A, strings + 16B member-ptr table + 20B getbuf shim -> Gap B
    buf[va4_to_off(gap_a_4) : va4_to_off(gap_a_4) + len(code)] = code
    member_ptrs = struct.pack("<IIII", reloc_word(0xC0611329), 0, reloc_word(0xC06119A1), 0)
    getbuf_shim = struct.pack(
        "<8HI",
        0xB590,  # push {r4, r7, lr}
        0xAF01,  # add  r7, sp, #4
        0x68C2,  # ldr  r2, [r0, #0xc]  (fBufferSize)
        0x2301,  # movs r3, #1          (wait = 1)
        0x4C01,  # ldr  r4, [pc, #4]    (@ shim_va + 0x10)
        0x47A0,  # blx  r4
        0xBD90,  # pop  {r4, r7, pc}
        0x46C0,  # nop
        0x8034AE79,  # MuxBufferManager::getBuffer(this, outBuf, size, wait)
    )
    gap_b_blob = strings + member_ptrs + getbuf_shim
    buf[va4_to_off(gap_b_4) : va4_to_off(gap_b_4) + len(gap_b_blob)] = gap_b_blob

    # 4. Patch MuxIOSPIAdapter vtable @ 0x8035b400 -> MuxIOH5Adapter methods
    vt_3 = va3_to_off(0xC06206EC)
    vt_4 = va4_to_off(0x8035B400)
    override_slots = [
        0x00, 0x04, 0x1C, 0x48, 0x4C, 0x50, 0x5C, 0x60, 0x64, 0x68, 0x6C,
        0x74, 0x78, 0x7C, 0x80, 0x88, 0x8C, 0x90, 0x94, 0x98, 0xA0, 0xA4, 0xA8, 0xB4,
    ]
    for slot in override_slots:
        val3 = struct.unpack_from("<I", kc3, vt_3 + slot)[0]
        struct.pack_into("<I", buf, vt_4 + slot, reloc_word(val3))
    struct.pack_into("<I", buf, vt_4 + 0x70, 0x8034C575)
    struct.pack_into("<I", buf, vt_4 + 0xAC, 0x8034C579)

    # 5. Patch MuxIOAdapter::withProvider and MuxIOSPIAdapter::MetaClass size (0x80 -> 0x84)
    assert struct.unpack_from("<H", buf, va4_to_off(0x8034CD04))[0] == 0x2080
    struct.pack_into("<H", buf, va4_to_off(0x8034CD04), 0x2084)
    struct.pack_into("<I", buf, va4_to_off(0x8034CD74), 0x80325E80)
    struct.pack_into("<I", buf, va4_to_off(0x8034CD90), reloc_word(0xC06116B1))

    for mc_va in (0x8034D678, 0x8034D700):
        assert struct.unpack_from("<H", buf, va4_to_off(mc_va))[0] == 0x2380
        struct.pack_into("<H", buf, va4_to_off(mc_va), 0x2384)

    print(
        f"[kernelcache] Transplanted 3.1.3 MuxIOH5Adapter ({len(code)}B code @ {gap_a_4:#x}, "
        f"{len(strings)}B strings @ {gap_b_4:#x}, {relocated_count} literal words relocated, vtable @ 0x8035b400)"
    )

    # 6. Restore ASMIOCGETFLAGS (0x4004792c) and ASMIOCSETFLAGS (0xc0087936) in 4.1 AppleSerialMultiplexer
    gf_va = 0x80333960
    sf_va = 0x803339A0
    tr_va = 0x80333A20
    enable_h5_lit_va = sf_va + 0x50
    setflags_lit_va = tr_va + 0x0C
    enable_h5_va = reloc_word(0xC0611A39)

    assert buf[0x2F6000:0x2F6004] == bytes.fromhex("cefaedfe"), "Unexpected BasebandSPI Mach-O magic @ 0x2f6000"
    assert buf[va4_to_off(gf_va) : va4_to_off(gf_va) + 8] == bytes.fromhex("084b9847a06cb422"), (
        f"Unexpected BasebandSPI dead cave @ {gf_va:#x}"
    )

    gf_blob = struct.pack(
        "<26H2I",
        0xB510,
        0x1C0C,
        0x2386,
        0x005B,
        0x58C0,
        0x2800,
        0xD00D,
        thumb_ldr_pc(1, gf_va + 0x0E, gf_va + 0x34),
        0x6809,
        thumb_ldr_pc(3, gf_va + 0x12, gf_va + 0x38),
        0x4798,
        0x2800,
        0xD007,
        0x236C,
        0x5CC0,
        0x2800,
        0xD001,
        0x2303,
        0xE002,
        0x2301,
        0xE000,
        0x2300,
        0x6023,
        0x2000,
        0xBD10,
        0x46C0,
        0x8035B39C,
        0x8018A365,
    )
    assert len(gf_blob) == 0x3C
    buf[va4_to_off(gf_va) : va4_to_off(gf_va) + len(gf_blob)] = gf_blob

    sf_blob = struct.pack(
        "<36H5I",
        0xB530,
        0x1C04,
        0x1C0D,
        0x686B,
        0x2202,
        0x4213,
        0xD012,
        0x2386,
        0x005B,
        0x58E0,
        0x2800,
        0xD014,
        thumb_ldr_pc(1, sf_va + 0x18, sf_va + 0x48),
        0x6809,
        thumb_ldr_pc(3, sf_va + 0x1C, sf_va + 0x4C),
        0x4798,
        0x2800,
        0xD00E,
        0x6829,
        0x0849,
        0x2201,
        0x4011,
        thumb_ldr_pc(3, sf_va + 0x2C, enable_h5_lit_va),
        0x4798,
        0x2800,
        0xD107,
        0x2300,
        0x606B,
        0x1C20,
        0x1C29,
        thumb_ldr_pc(3, sf_va + 0x3C, sf_va + 0x54),
        0x4798,
        0xBD30,
        thumb_ldr_pc(0, sf_va + 0x42, sf_va + 0x58),
        0xBD30,
        0x46C0,
        0x8035B39C,
        0x8018A365,
        enable_h5_va,
        gf_va | 1,
        0xE00002E2,
    )
    assert len(sf_blob) == 0x5C
    buf[va4_to_off(sf_va) : va4_to_off(sf_va) + len(sf_blob)] = sf_blob

    tr_blob = struct.pack(
        "<6H2I",
        0x1C30,
        0x4651,
        thumb_ldr_pc(3, tr_va + 0x04, setflags_lit_va),
        0x4798,
        thumb_ldr_pc(3, tr_va + 0x08, tr_va + 0x10),
        0x4718,
        sf_va | 1,
        0x803484B9,
    )
    assert len(tr_blob) == 0x14
    buf[va4_to_off(tr_va) : va4_to_off(tr_va) + len(tr_blob)] = tr_blob

    gf_hook_off = va4_to_off(0x80348418)
    assert buf[gf_hook_off : gf_hook_off + 10] == bytes.fromhex("544600232360002064e0"), (
        f"Unexpected ASMIOCGETFLAGS bytes @ 0x80348418: {buf[gf_hook_off : gf_hook_off + 10].hex()}"
    )
    bl_gf_hi, bl_gf_lo = thumb_bl(0x8034841C, gf_va)
    buf[gf_hook_off : gf_hook_off + 10] = struct.pack("<5H", 0x1C30, 0x4651, bl_gf_hi, bl_gf_lo, 0xE04A)

    sf_hook_off = va4_to_off(0x80348422)
    assert buf[sf_hook_off : sf_hook_off + 4] == bytes.fromhex("574862e0"), (
        f"Unexpected ASMIOCSETFLAGS bytes @ 0x80348422: {buf[sf_hook_off : sf_hook_off + 4].hex()}"
    )
    bl_sf_hi, bl_sf_lo = thumb_bl(0x80348422, tr_va)
    buf[sf_hook_off : sf_hook_off + 4] = struct.pack("<2H", bl_sf_hi, bl_sf_lo)

    h5_flag_slice = bytes(buf[va4_to_off(gf_va) : va4_to_off(0x80333A40)])
    for name, s_va, e_va, reqs in [
        ("getFlags_41", gf_va, gf_va + 0x34, ["beq\t0x8033398a", "pop\t{r4, pc}"]),
        ("setFlags_41", sf_va, sf_va + 0x48, ["beq\t0x803339d4", "beq\t0x803339e2", "pop\t{r4, r5, pc}"]),
        ("setFlags_tramp", tr_va, tr_va + 0x0C, ["blx\tr3", "bx\tr3"]),
    ]:
        dis_f = disasm_region(h5_flag_slice, gf_va, s_va - gf_va, e_va - gf_va)
        assert "<unknown>" not in dis_f, f"Invalid opcode in {name}:\n{dis_f}"
        for req in reqs:
            assert req in dis_f, f"Missing {req!r} in {name}:\n{dis_f}"
    dis_ioctl = disasm_region(bytes(buf[gf_hook_off : gf_hook_off + 0x18]), 0x80348418, 0, 14)
    assert "bl\t0x80333960" in dis_ioctl and "b\t0x803484b8" in dis_ioctl and "bl\t0x80333a20" in dis_ioctl, (
        f"Unexpected bsdIoctl hook disassembly:\n{dis_ioctl}"
    )
    print("[kernelcache] Restored ASMIOCGETFLAGS / ASMIOCSETFLAGS in 4.1 bsdIoctl -> MuxIOH5Adapter::enableH5 (verified)")

    assert h5_mode in (
        "full",
        "noopen",
        "nothr",
        "nopm",
        "isolated",
        "regonly",
        "dopen_enxio",
    ), f"Unsupported h5_mode: {h5_mode}"
    if h5_mode in ("noopen", "nopm", "isolated", "regonly", "dopen_enxio"):
        open_off = va4_to_off(0x803331A8)
        assert buf[open_off : open_off + 4] == bytes.fromhex("f0b54646"), (
            f"Unexpected MuxIOH5Adapter::open prologue: {buf[open_off : open_off + 4].hex()}"
        )
        # ldr r0, [pc, #0]; bx lr; .word 0xe00002c7 (kIOReturnNotOpen / immediate failure)
        buf[open_off : open_off + 8] = struct.pack("<2HI", 0x4800, 0x4770, 0xE00002C7)
        dis_noopen = disasm_region(bytes(buf[open_off : open_off + 4]), 0x803331A8, 0, 4)
        assert "ldr\tr0," in dis_noopen and "bx\tlr" in dis_noopen and "<unknown>" not in dis_noopen, (
            f"Unexpected h5_noopen disassembly:\n{dis_noopen}"
        )
        print(f"[kernelcache] H5 bisect ({h5_mode}): stubbed MuxIOH5Adapter::open @ 0x803331a8 -> 0xe00002c7 (verified)")
        if h5_mode in ("nopm", "isolated", "regonly", "dopen_enxio"):
            pm_call_off = va4_to_off(0x80347DC8)
            assert buf[pm_call_off : pm_call_off + 4] == bytes.fromhex("fef7d0fe"), (
                f"Unexpected initPowerManagement call @ 0x80347dc8: {buf[pm_call_off : pm_call_off + 4].hex()}"
            )
            # Replace bl AppleSerialMultiplexer::initPowerManagement with: movs r0, #0; nop
            buf[pm_call_off : pm_call_off + 4] = struct.pack("<2H", 0x2000, 0x46C0)
            dis_nopm = disasm_region(bytes(buf[pm_call_off : pm_call_off + 4]), 0x80347DC8, 0, 4)
            assert (
                "movs\tr0, #0" in dis_nopm
                and ("nop" in dis_nopm or "mov\tr8, r8" in dis_nopm)
                and "<unknown>" not in dis_nopm
            ), f"Unexpected {h5_mode} initPowerManagement disassembly:\n{dis_nopm}"
            print(f"[kernelcache] H5 bisect ({h5_mode}): skipped initPowerManagement @ 0x80347dc8 -> 0 (verified)")
        if h5_mode in ("isolated", "regonly"):
            devfs_call_off = va4_to_off(0x80347CFC)
            assert buf[devfs_call_off : devfs_call_off + 2] == bytes.fromhex("a847"), (
                f"Unexpected devfs_make_node call @ 0x80347cfc: {buf[devfs_call_off : devfs_call_off + 2].hex()}"
            )
            # Replace blx r5 with: movs r0, #0 (fDevfsNode = NULL)
            buf[devfs_call_off : devfs_call_off + 2] = struct.pack("<H", 0x2000)
            dis_devfs = disasm_region(bytes(buf[devfs_call_off : devfs_call_off + 2]), 0x80347CFC, 0, 2)
            assert "movs\tr0, #0" in dis_devfs and "<unknown>" not in dis_devfs, (
                f"Unexpected {h5_mode} devfs_make_node disassembly:\n{dis_devfs}"
            )
            print(f"[kernelcache] H5 bisect ({h5_mode}): skipped devfs_make_node @ 0x80347cfc (verified)")
        if h5_mode == "isolated":
            reg_call_off = va4_to_off(0x80347DAC)
            assert buf[reg_call_off : reg_call_off + 2] == bytes.fromhex("9847"), (
                f"Unexpected registerService call @ 0x80347dac: {buf[reg_call_off : reg_call_off + 2].hex()}"
            )
            # Replace blx r3 with: nop
            buf[reg_call_off : reg_call_off + 2] = struct.pack("<H", 0x46C0)
            dis_reg = disasm_region(bytes(buf[reg_call_off : reg_call_off + 2]), 0x80347DAC, 0, 2)
            assert ("nop" in dis_reg or "mov\tr8, r8" in dis_reg) and "<unknown>" not in dis_reg, (
                f"Unexpected h5_isolated registerService disassembly:\n{dis_reg}"
            )
            print("[kernelcache] H5 bisect (isolated): skipped registerService @ 0x80347dac (verified)")
        if h5_mode == "dopen_enxio":
            dopen_off = va4_to_off(0x80346E08)
            assert buf[dopen_off : dopen_off + 4] == bytes.fromhex("f0b54646"), (
                f"Unexpected ASM::d_open prologue @ 0x80346e08: {buf[dopen_off : dopen_off + 4].hex()}"
            )
            # movs r0, #6; bx lr -> immediate ENXIO without entering fWorkLoop/fCommandGate/bsdOpen
            buf[dopen_off : dopen_off + 4] = struct.pack("<2H", 0x2006, 0x4770)
            dis_dopen = disasm_region(bytes(buf[dopen_off : dopen_off + 4]), 0x80346E08, 0, 4)
            assert (
                "movs\tr0," in dis_dopen
                and ("#0x6" in dis_dopen or "#6" in dis_dopen)
                and "bx\tlr" in dis_dopen
                and "<unknown>" not in dis_dopen
            ), f"Unexpected h5_dopen_enxio disassembly:\n{dis_dopen}"
            print("[kernelcache] H5 bisect (dopen_enxio): stubbed ASM::d_open @ 0x80346e08 -> ENXIO (6) (verified)")
    elif h5_mode == "nothr":
        start_thr_call_off = va4_to_off(0x803332CE)
        assert buf[start_thr_call_off : start_thr_call_off + 4] == bytes.fromhex("fff7f3fc"), (
            f"Unexpected startThreads call @ 0x803332ce: {buf[start_thr_call_off : start_thr_call_off + 4].hex()}"
        )
        # Replace bl MuxIOH5Adapter::startThreads with: movs r0, #0; nop
        buf[start_thr_call_off : start_thr_call_off + 4] = struct.pack("<2H", 0x2000, 0x46C0)
        dis_start_thr = disasm_region(bytes(buf[start_thr_call_off : start_thr_call_off + 4]), 0x803332CE, 0, 4)
        assert (
            "movs\tr0, #0" in dis_start_thr
            and ("nop" in dis_start_thr or "mov\tr8, r8" in dis_start_thr)
            and "<unknown>" not in dis_start_thr
        ), f"Unexpected h5_nothr startThreads disassembly:\n{dis_start_thr}"

        stop_thr_off = va4_to_off(0x80332B92)
        assert buf[stop_thr_off : stop_thr_off + 4] == bytes.fromhex("f0b503af"), (
            f"Unexpected MuxIOH5Adapter::stopThreads prologue @ 0x80332b92: {buf[stop_thr_off : stop_thr_off + 4].hex()}"
        )
        # movs r0, #0; bx lr
        buf[stop_thr_off : stop_thr_off + 4] = struct.pack("<2H", 0x2000, 0x4770)
        dis_stop_thr = disasm_region(bytes(buf[stop_thr_off : stop_thr_off + 4]), 0x80332B92, 0, 4)
        assert "movs\tr0, #0" in dis_stop_thr and "bx\tlr" in dis_stop_thr and "<unknown>" not in dis_stop_thr, (
            f"Unexpected h5_nothr stopThreads disassembly:\n{dis_stop_thr}"
        )
        print("[kernelcache] H5 bisect (nothr): stubbed startThreads @ 0x803332ce & stopThreads @ 0x80332b92 -> 0 (verified)")

    if trace_h5:
        _IOLOG = 0x801A61C1
        trace_base_va = 0x80333A80
        trace_limit_va = 0x803343A0
        cur_va = trace_base_va
        wrappers = []  # (name, w_va, code_len, orig_fn)

        def emit_str_pair(name: str) -> tuple[int, int]:
            nonlocal cur_va
            s_enter = f"H5>{name} %x\n\x00".encode("ascii")
            s_exit = f"H5<{name} %x\n\x00".encode("ascii")
            enter_va = cur_va
            buf[va4_to_off(enter_va) : va4_to_off(enter_va) + len(s_enter)] = s_enter
            cur_va += len(s_enter)
            exit_va = cur_va
            buf[va4_to_off(exit_va) : va4_to_off(exit_va) + len(s_exit)] = s_exit
            cur_va = (cur_va + len(s_exit) + 3) & ~3
            return enter_va, exit_va

        def emit_std_wrapper(name: str, orig_fn: int) -> int:
            nonlocal cur_va
            enter_va, exit_va = emit_str_pair(name)
            w_va = cur_va
            assert w_va % 4 == 0
            blob = struct.pack(
                "<14H4I",
                0xB51F,                                       # +0x00: push {r0, r1, r2, r3, r4, lr}
                thumb_ldr_pc(0, w_va + 0x02, w_va + 0x1C),    # +0x02: ldr r0, [pc, #imm] (enter_str)
                thumb_ldr_pc(4, w_va + 0x04, w_va + 0x28),    # +0x04: ldr r4, [pc, #imm] (_IOLog)
                0x47A0,                                       # +0x06: blx r4
                0xBC0F,                                       # +0x08: pop {r0, r1, r2, r3}
                thumb_ldr_pc(4, w_va + 0x0A, w_va + 0x24),    # +0x0a: ldr r4, [pc, #imm] (orig_fn)
                0x47A0,                                       # +0x0c: blx r4
                0x1C04,                                       # +0x0e: movs r4, r0
                0x1C01,                                       # +0x10: movs r1, r0
                thumb_ldr_pc(0, w_va + 0x12, w_va + 0x20),    # +0x12: ldr r0, [pc, #imm] (exit_str)
                thumb_ldr_pc(3, w_va + 0x14, w_va + 0x28),    # +0x14: ldr r3, [pc, #imm] (_IOLog)
                0x4798,                                       # +0x16: blx r3
                0x1C20,                                       # +0x18: movs r0, r4
                0xBD10,                                       # +0x1a: pop {r4, pc}
                enter_va,
                exit_va,
                orig_fn,
                _IOLOG,
            )
            assert len(blob) == 0x2C
            buf[va4_to_off(w_va) : va4_to_off(w_va) + len(blob)] = blob
            cur_va += len(blob)
            assert cur_va <= trace_limit_va, f"H5 trace wrappers overflowed {trace_limit_va:#x}: {cur_va:#x}"
            wrappers.append((name, w_va, 0x1C, orig_fn))
            return w_va | 1

        def emit_capped_wrapper(name: str, orig_fn: int, max_logs: int = 5) -> int:
            nonlocal cur_va
            assert 0 < max_logs <= 255
            enter_va, exit_va = emit_str_pair(name)
            w_va = cur_va
            assert w_va % 4 == 0
            assert ((w_va + 0x02 + 4) & ~3) + 0x3C == w_va + 0x40
            blob = struct.pack(
                "<24H5I",
                0xB51F,                                       # +0x00: push {r0, r1, r2, r3, r4, lr}
                0xA40F,                                       # +0x02: adr r4, #0x3c -> w_va + 0x40
                0x6823,                                       # +0x04: ldr r3, [r4]
                0x2B00 | max_logs,                            # +0x06: cmp r3, #max_logs
                0xD303,                                       # +0x08: blo w_va + 0x12
                0xBC0F,                                       # +0x0a: pop {r0, r1, r2, r3}
                thumb_ldr_pc(4, w_va + 0x0C, w_va + 0x38),    # +0x0c: ldr r4, [pc, #imm] (orig_fn)
                0x47A0,                                       # +0x0e: blx r4
                0xBD10,                                       # +0x10: pop {r4, pc}
                0x3301,                                       # +0x12: adds r3, #1
                0x6023,                                       # +0x14: str r3, [r4]
                thumb_ldr_pc(0, w_va + 0x16, w_va + 0x30),    # +0x16: ldr r0, [pc, #imm] (enter_str)
                thumb_ldr_pc(4, w_va + 0x18, w_va + 0x3C),    # +0x18: ldr r4, [pc, #imm] (_IOLog)
                0x47A0,                                       # +0x1a: blx r4
                0xBC0F,                                       # +0x1c: pop {r0, r1, r2, r3}
                thumb_ldr_pc(4, w_va + 0x1E, w_va + 0x38),    # +0x1e: ldr r4, [pc, #imm] (orig_fn)
                0x47A0,                                       # +0x20: blx r4
                0x1C04,                                       # +0x22: movs r4, r0
                0x1C01,                                       # +0x24: movs r1, r0
                thumb_ldr_pc(0, w_va + 0x26, w_va + 0x34),    # +0x26: ldr r0, [pc, #imm] (exit_str)
                thumb_ldr_pc(3, w_va + 0x28, w_va + 0x3C),    # +0x28: ldr r3, [pc, #imm] (_IOLog)
                0x4798,                                       # +0x2a: blx r3
                0x1C20,                                       # +0x2c: movs r0, r4
                0xBD10,                                       # +0x2e: pop {r4, pc}
                enter_va,
                exit_va,
                orig_fn,
                _IOLOG,
                0,                                            # +0x40: call log counter
            )
            assert len(blob) == 0x44
            buf[va4_to_off(w_va) : va4_to_off(w_va) + len(blob)] = blob
            cur_va += len(blob)
            assert cur_va <= trace_limit_va, f"H5 trace wrappers overflowed {trace_limit_va:#x}: {cur_va:#x}"
            wrappers.append((name, w_va, 0x30, orig_fn))
            return w_va | 1

        def emit_ioctl_wrapper(name: str, orig_fn: int, max_logs: int = 24) -> int:
            nonlocal cur_va
            assert 0 < max_logs <= 255
            enter_va, exit_va = emit_str_pair(name)
            w_va = cur_va
            assert w_va % 4 == 0
            assert ((w_va + 0x02 + 4) & ~3) + 0x4C == w_va + 0x50
            blob = struct.pack(
                "<32H5I",
                0xB51F,                                       # +0x00: push {r0, r1, r2, r3, r4, lr}
                0xA413,                                       # +0x02: adr r4, #0x4c -> w_va + 0x50
                0x6823,                                       # +0x04: ldr r3, [r4]
                0x2B00 | max_logs,                            # +0x06: cmp r3, #max_logs
                0xD307,                                       # +0x08: blo w_va + 0x1a
                0xBC0F,                                       # +0x0a: pop {r0, r1, r2, r3}
                0xB082,                                       # +0x0c: sub sp, #8
                0x9C04,                                       # +0x0e: ldr r4, [sp, #0x10] (arg5)
                0x9400,                                       # +0x10: str r4, [sp, #0x0]
                thumb_ldr_pc(4, w_va + 0x12, w_va + 0x48),    # +0x12: ldr r4, [pc, #imm] (orig_fn)
                0x47A0,                                       # +0x14: blx r4
                0xB002,                                       # +0x16: add sp, #8
                0xBD10,                                       # +0x18: pop {r4, pc}
                0x3301,                                       # +0x1a: adds r3, #1
                0x6023,                                       # +0x1c: str r3, [r4]
                thumb_ldr_pc(0, w_va + 0x1E, w_va + 0x40),    # +0x1e: ldr r0, [pc, #imm] (enter_str)
                thumb_ldr_pc(4, w_va + 0x20, w_va + 0x4C),    # +0x20: ldr r4, [pc, #imm] (_IOLog)
                0x47A0,                                       # +0x22: blx r4
                0xBC0F,                                       # +0x24: pop {r0, r1, r2, r3}
                0xB082,                                       # +0x26: sub sp, #8
                0x9C04,                                       # +0x28: ldr r4, [sp, #0x10] (arg5)
                0x9400,                                       # +0x2a: str r4, [sp, #0x0]
                thumb_ldr_pc(4, w_va + 0x2C, w_va + 0x48),    # +0x2c: ldr r4, [pc, #imm] (orig_fn)
                0x47A0,                                       # +0x2e: blx r4
                0xB002,                                       # +0x30: add sp, #8
                0x1C04,                                       # +0x32: movs r4, r0
                0x1C01,                                       # +0x34: movs r1, r0
                thumb_ldr_pc(0, w_va + 0x36, w_va + 0x44),    # +0x36: ldr r0, [pc, #imm] (exit_str)
                thumb_ldr_pc(3, w_va + 0x38, w_va + 0x4C),    # +0x38: ldr r3, [pc, #imm] (_IOLog)
                0x4798,                                       # +0x3a: blx r3
                0x1C20,                                       # +0x3c: movs r0, r4
                0xBD10,                                       # +0x3e: pop {r4, pc}
                enter_va,                                     # +0x40
                exit_va,                                      # +0x44
                orig_fn,                                      # +0x48
                _IOLOG,                                       # +0x4c
                0,                                            # +0x50: call log counter
            )
            assert len(blob) == 0x54
            buf[va4_to_off(w_va) : va4_to_off(w_va) + len(blob)] = blob
            cur_va += len(blob)
            assert cur_va <= trace_limit_va, f"H5 trace wrappers overflowed {trace_limit_va:#x}: {cur_va:#x}"
            wrappers.append((name, w_va, 0x40, orig_fn))
            return w_va | 1

        vtable_hooks = [
            (0x4C, "init", 0x803326F9),
            (0x5C, "start", 0x8033250D),
            (0x64, "open", 0x803331A9),
            (0x68, "close", 0x80332C39),
            (0x74, "setProv", 0x80332639),
            (0x8C, "preLP", 0x80332FFD),
            (0x90, "entLP", 0x80332F59),
            (0x94, "extLP", 0x80332EF5),
            (0x98, "setSpd", 0x80333159),
            (0xA8, "setRxBM", 0x803325CD),
        ]
        for slot, name, expected in vtable_hooks:
            cur_slot_val = struct.unpack_from("<I", buf, vt_4 + slot)[0]
            assert cur_slot_val == expected, (
                f"Unexpected vtable slot +{slot:#x}: {cur_slot_val:#x} != {expected:#x}"
            )
            wrapped = emit_std_wrapper(name, expected)
            struct.pack_into("<I", buf, vt_4 + slot, wrapped)

        ptr_hooks = [
            (0x80332D28, "wrThr", 0x80332931, False),
            (0x80332D34, "rdThr", 0x80332B89, False),
            (0x80333934, "rdBuf", 0x803329F1, True),
            (0x8033393C, "rdWork", 0x80333069, True),
        ]
        for ptr_va, name, expected, capped in ptr_hooks:
            ptr_off = va4_to_off(ptr_va)
            cur_val = struct.unpack_from("<I", buf, ptr_off)[0]
            assert cur_val == expected, (
                f"Unexpected H5 ptr @ {ptr_va:#x} ({name}): {cur_val:#x} != {expected:#x}"
            )
            wrapped = emit_capped_wrapper(name, expected, 5) if capped else emit_std_wrapper(name, expected)
            struct.pack_into("<I", buf, ptr_off, wrapped)

        wrapped_gf = emit_std_wrapper("getFlg", gf_va | 1)
        bl_w_hi, bl_w_lo = thumb_bl(0x8034841C, wrapped_gf & ~1)
        struct.pack_into("<2H", buf, va4_to_off(0x8034841C), bl_w_hi, bl_w_lo)

        wrapped_sf = emit_std_wrapper("setFlg", sf_va | 1)
        struct.pack_into("<I", buf, va4_to_off(setflags_lit_va), wrapped_sf)

        wrapped_eh5 = emit_std_wrapper("enH5", enable_h5_va)
        struct.pack_into("<I", buf, va4_to_off(enable_h5_lit_va), wrapped_eh5)

        if trace_cdev:
            cdevsw_va = 0x8035C71C
            cdevsw_off = va4_to_off(cdevsw_va)
            assert struct.unpack_from("<I", buf, cdevsw_off + 0x00)[0] == 0x80346E09
            assert struct.unpack_from("<I", buf, cdevsw_off + 0x04)[0] == 0x80346DD1
            assert struct.unpack_from("<I", buf, cdevsw_off + 0x10)[0] == 0x803481A5
            struct.pack_into("<I", buf, cdevsw_off + 0x00, emit_capped_wrapper("dopen", 0x80346E09, max_logs=10))
            struct.pack_into("<I", buf, cdevsw_off + 0x04, emit_capped_wrapper("dclose", 0x80346DD1, max_logs=10))
            struct.pack_into("<I", buf, cdevsw_off + 0x10, emit_ioctl_wrapper("dioctl", 0x803481A5, max_logs=24))

        # Verify Thumb-1 disassembly of all generated wrapper code regions
        trace_slice = bytes(buf[va4_to_off(trace_base_va) : va4_to_off(cur_va)])
        for name, w_va, code_len, _ in wrappers:
            rel_s = w_va - trace_base_va
            dis_w = disasm_region(trace_slice, trace_base_va, rel_s, rel_s + code_len)
            insn_lines = [l for l in dis_w.splitlines() if ":" in l and not l.strip().endswith(":")]
            assert "<unknown>" not in dis_w, f"Invalid opcode in wrapper {name}:\n{dis_w}"
            assert any("push" in l and "lr" in l for l in insn_lines), f"Missing push in {name}"
            assert any("blx" in l for l in insn_lines), f"Missing blx in {name}"
            assert any("pop" in l and "pc" in l for l in insn_lines), f"Missing pop in {name}"
            if code_len in (0x30, 0x40):
                assert any("adr" in l for l in insn_lines) and any("blo" in l for l in insn_lines), (
                    f"Missing adr/blo in capped wrapper {name}"
                )
            if code_len == 0x40:
                assert any("sub\tsp, #0x8" in l for l in insn_lines) and any("add\tsp, #0x8" in l for l in insn_lines), (
                    f"Missing stack arg5 forwarding in ioctl wrapper {name}:\n{dis_w}"
                )

        print(
            f"[kernelcache:h5trace] Emitted {len(wrappers)} Thumb-1 IOLog breadcrumb wrappers "
            f"({cur_va - trace_base_va} B @ {trace_base_va:#x}..{cur_va:#x}), objdump verified"
        )


def patch_kernel_sandbox_commcenter_h5(buf: bytearray) -> None:
    """Allow /dev/mux.h5-baseband and /dev/dlci.h5-baseband.* in Sandbox.kext's builtin CommCenter profile."""
    # Sandbox.kext builtin CommCenter profile descriptor @ fo=0x36bac0 -> blob fo=0x3807a4 (size 0x5aa8)
    assert buf[0x36B2E8:0x36B2EC] == struct.pack("<I", 0x803A1AB4)
    assert buf[0x36B368:0x36B36C] == struct.pack("<I", 0x803A2AC0)
    assert buf[0x36BAC0:0x36BAC8] == struct.pack("<2I", 0x803B77A4, 0x5AA8)

    # Patch all 4 AppleMatch NFA rules (2 copies x {mux, dlci}) from "spi-" -> "h5-"
    # Each 12-byte NFA state is big-endian: (op=0x10, next_state, 0xffffff00 | ch).
    specs = [
        # (name, state0_fo, min_states, start_state, expected_str, dot_fo, next_after_dot, expected_patched_str)
        ("Copy1 mux", 0x380938, 0x86, 0x2A, "/dev/mux.spi-baseband", 0x380B90, 0x33, "/dev/mux.h5-baseband"),
        ("Copy1 dlci", 0x380938, 0x86, 0x6C, "/dev/dlci.spi-baseband.", 0x380EB4, 0x76, "/dev/dlci.h5-baseband."),
        ("Copy2 mux", 0x3828C0, 0x31D, 0x2C1, "/dev/mux.spi-baseband", 0x384A2C, 0x2CA, "/dev/mux.h5-baseband"),
        ("Copy2 dlci", 0x3828C0, 0x31D, 0x303, "/dev/dlci.spi-baseband.", 0x384D50, 0x30D, "/dev/dlci.h5-baseband."),
    ]

    def walk_literal_nfa(state0_fo: int, num_states: int, start_state: int) -> str:
        chars = []
        st = start_state
        for _ in range(64):
            assert st < num_states, f"NFA next_state {st:#x} >= num_states {num_states:#x}"
            op, nxt, arg = struct.unpack_from(">3I", buf, state0_fo + st * 12)
            if op != 0x10:
                break
            chars.append(chr(arg & 0xFF))
            st = nxt
        assert st < num_states, f"NFA terminal next_state {st:#x} >= num_states {num_states:#x}"
        return "".join(chars)

    for name, state0_fo, exp_num_states, start_state, exp_old, dot_fo, n, exp_new in specs:
        hdr_ver, num_states = struct.unpack_from(">2I", buf, state0_fo - 0x18)
        assert hdr_ver == 1 and num_states == exp_num_states, (
            f"{name}: unexpected NFA header ({hdr_ver:#x}, {num_states:#x})"
        )
        assert walk_literal_nfa(state0_fo, num_states, start_state) == exp_old, f"{name}: pre-patch walk mismatch"

        expected_states = [
            (0x10, n + 0, 0xFFFFFF2E),  # '.'
            (0x10, n + 1, 0xFFFFFF73),  # 's'
            (0x10, n + 2, 0xFFFFFF70),  # 'p'
            (0x10, n + 3, 0xFFFFFF69),  # 'i'
            (0x10, n + 4, 0xFFFFFF2D),  # '-'
        ]
        for idx, exp_triplet in enumerate(expected_states):
            got_triplet = struct.unpack_from(">3I", buf, dot_fo + idx * 12)
            assert got_triplet == exp_triplet, f"{name} state +{idx}: {got_triplet} != {exp_triplet}"

        # 's' -> 'h' (next = n+1), 'p' -> '5' (next = n+3 jumping directly to '-')
        struct.pack_into(">3I", buf, dot_fo + 12, 0x10, n + 1, 0xFFFFFF68)
        struct.pack_into(">3I", buf, dot_fo + 24, 0x10, n + 3, 0xFFFFFF35)

        got_new = walk_literal_nfa(state0_fo, num_states, start_state)
        assert got_new == exp_new, f"{name}: post-patch walk {got_new!r} != {exp_new!r}"

    print("[kernelcache] Patched Sandbox.kext CommCenter profile (spi-baseband -> h5-baseband x4, NFA walk verified)")


def patch_img3_in_place(template_raw: bytes, new_data: bytes) -> bytes:
    """Replace only the DATA payload inside an existing unencrypted IMG3 container, preserving SHSH/CERT/sigCheckArea."""
    assert template_raw[:4] == b"3gmI", "Bad IMG3 magic"
    pos = 20
    out = bytearray(template_raw)
    while pos + 12 <= len(template_raw):
        t_rev, t_sz, d_sz = struct.unpack("<4sII", template_raw[pos : pos + 12])
        if t_sz < 12:
            break
        if t_rev[::-1] == b"DATA":
            assert len(new_data) == d_sz, f"Payload size mismatch: {len(new_data)} != {d_sz}"
            out[pos + 12 : pos + 12 + d_sz] = new_data
            return bytes(out)
        pos += t_sz
    raise ValueError("DATA tag not found in template")


def wrap_8900(payload: bytes, wtf_template: bytes) -> bytes:
    """Wrap a 102400-byte payload in the plaintext fmt=4 8900 container from WTF.m68ap."""
    assert wtf_template[:4] == b"8900", "Bad 8900 template magic"
    magic, ver, fmt, unk, sz_data, sig_off, cert_off, cert_len = struct.unpack("<4s3sBIIIII", wtf_template[:28])
    assert fmt == 4 and len(payload) == sz_data == 102400
    key837 = bytes.fromhex("188458A6D15034DFE386F23B61D43774")
    expected_hdr_sig = AES.new(key837, AES.MODE_CBC, b"\x00" * 16).encrypt(hashlib.sha1(wtf_template[:0x40]).digest()[:16])
    assert wtf_template[0x40:0x50] == expected_hdr_sig, "Template 8900 header signature mismatch"
    out = wtf_template[:0x800] + payload + wtf_template[0x800 + sz_data :]
    assert len(out) == len(wtf_template)
    assert out[0x800 : 0x800 + sz_data] == payload
    return out


def main():
    parser = argparse.ArgumentParser(description="Patch 3.1.3 M68AP bootchain and 4.1 kernelcache.")
    parser.add_argument(
        "--diag-variants",
        action="store_true",
        help="Also build diagnostic kernelcache bisect variants into out/diag/.",
    )
    args = parser.parse_args()

    os.makedirs(OUT_DIR, exist_ok=True)
    with zipfile.ZipFile(IPSW_313) as z3:
        llb_tmpl = z3.read("Firmware/all_flash/all_flash.m68ap.production/LLB.m68ap.RELEASE.img3")
        ibss_tmpl = z3.read("Firmware/dfu/iBSS.m68ap.RELEASE.dfu")
        ibec_tmpl = z3.read("Firmware/dfu/iBEC.m68ap.RELEASE.dfu")
        iboot_tmpl = z3.read("Firmware/all_flash/all_flash.m68ap.production/iBoot.m68ap.RELEASE.img3")
        wtf_tmpl = z3.read("Firmware/dfu/WTF.m68ap.RELEASE.dfu")

    llb_raw, llb_sz = parse_img3_data(llb_tmpl)
    ibss_raw, ibss_sz = parse_img3_data(ibss_tmpl)
    ibec_raw, ibec_sz = parse_img3_data(ibec_tmpl)
    assert llb_sz == 69632 and ibss_sz == 102400 and ibec_sz == 102400
    llb = bytearray(llb_raw[:llb_sz])
    ibss = bytearray(ibss_raw[:ibss_sz])
    ibec = bytearray(ibec_raw[:ibec_sz])
    iboot = bytearray(open(os.path.join(ANALYSIS_DIR, "iBoot_3.1.3_m68ap.bin"), "rb").read())

    # 1. LLB (in-place IMG3 preserving SHSH/CERT)
    patch_img3_sig(llb, "LLB", 0x22000000)
    llb_img3 = patch_img3_in_place(llb_tmpl, bytes(llb))
    open(os.path.join(OUT_DIR, "LLB.m68ap.4.1.img3"), "wb").write(llb_img3)

    # 2. iBSS (stock + in-place IMG3 preserving SHSH/CERT/sigCheckArea for Pwned DFU)
    open(os.path.join(OUT_DIR, "iBSS.m68ap.stock.dfu"), "wb").write(ibss_tmpl)
    print(f"[iBSS] Extracted stock iBSS.m68ap.stock.dfu ({len(ibss_tmpl)} B)")
    patch_img3_sig(ibss, "iBSS", 0x22000000)
    patch_virtbase(ibss, "iBSS", 0x22000000)
    patch_kc_path(ibss, "iBSS")
    patch_ramdisk_phys(ibss, "iBSS", 0x22000000)
    old_rd_args = b"rd=md0 nand-enable-reformat=1 -progress\x00"
    new_rd_args = b"rd=md0 -v debug=0x14e amfi=0xff\x00"
    rd_idx_ss = ibss.find(old_rd_args)
    assert rd_idx_ss != -1, "iBSS rd=md0 string not found"
    ibss[rd_idx_ss : rd_idx_ss + len(old_rd_args)] = new_rd_args.ljust(len(old_rd_args), b"\x00")
    print(f"[iBSS] Patched tethered ramdisk boot-args @ {rd_idx_ss:#x} -> {new_rd_args[:-1].decode()}")
    ibss_img3 = patch_img3_in_place(ibss_tmpl, bytes(ibss))
    open(os.path.join(OUT_DIR, "iBSS.m68ap.pwned.dfu"), "wb").write(ibss_img3)
    ibss_8900 = wrap_8900(bytes(ibss), wtf_tmpl)
    open(os.path.join(OUT_DIR, "iBSS.m68ap.pwned.8900.dfu"), "wb").write(ibss_8900)
    print(f"[iBSS] Wrapped 8900 container: iBSS.m68ap.pwned.8900.dfu ({len(ibss_8900)} B)")

    # 3. iBEC (in-place IMG3 preserving SHSH/CERT/sigCheckArea + verbose ramdisk/normal args + debug-enabled)
    patch_img3_sig(ibec, "iBEC", 0x18000000)
    patch_virtbase(ibec, "iBEC", 0x18000000)
    patch_kc_path(ibec, "iBEC")
    patch_ramdisk_phys(ibec, "iBEC", 0x18000000)
    patch_ibec_normal_bootargs_and_debug(ibec)
    rd_idx = ibec.find(old_rd_args)
    assert rd_idx != -1, "iBEC rd=md0 string not found"
    ibec[rd_idx : rd_idx + len(old_rd_args)] = new_rd_args.ljust(len(old_rd_args), b"\x00")
    print(f"[iBEC] Patched tethered ramdisk boot-args @ {rd_idx:#x} -> {new_rd_args[:-1].decode()}")
    ibec_img3 = patch_img3_in_place(ibec_tmpl, bytes(ibec))
    open(os.path.join(OUT_DIR, "iBEC.m68ap.4.1.dfu"), "wb").write(ibec_img3)
    wtf_ibec_8900 = wrap_8900(bytes(ibec), wtf_tmpl)
    open(os.path.join(OUT_DIR, "WTF.m68ap.4.1.dfu"), "wb").write(wtf_ibec_8900)
    print(f"[WTF/iBEC] Wrapped 8900 container: WTF.m68ap.4.1.dfu ({len(wtf_ibec_8900)} B)")

    # 4. iBoot
    patch_img3_sig(iboot, "iBoot", 0x18000000)
    patch_virtbase(iboot, "iBoot", 0x18000000)
    patch_kc_path(iboot, "iBoot")
    patch_ramdisk_phys(iboot, "iBoot", 0x18000000)
    iboot_img3 = build_img3("ibot", bytes(iboot), iboot_tmpl)
    open(os.path.join(OUT_DIR, "iBoot.m68ap.4.1.img3"), "wb").write(iboot_img3)

    # 5. Kernelcache 4.1 -> unencrypted IMG3 (AppleKeyStore + Effaceable RAM + MuxIOH5 + Sandbox CommCenter)
    with zipfile.ZipFile(IPSW_41) as z4:
        kc_raw = z4.read("kernelcache.release.n82")
    kc_enc, kc_sz = parse_img3_data(kc_raw)
    kc_complzss = decrypt_aes_cbc(
        kc_enc,
        kc_sz,
        "7238dcea75bf213eff209825a03add51",
        "0295d4ef87b9db687b44f54c8585d2b6",
    )
    assert kc_complzss[:8] == b"complzss"
    kc_stock_img3 = build_img3("krnl", kc_complzss, kc_raw)
    kc_stock_out = os.path.join(OUT_DIR, "kernelcache.m68ap.4.1.stock.img3")
    open(kc_stock_out, "wb").write(kc_stock_img3)

    orig_macho = open(KC_41_MACHO, "rb").read()
    patched_macho, dkey_patch, eff_patches, sysbag_patch = patch_kernel_aks_dkey(orig_macho)
    get_locker_patch, set_locker_patch, get_ram_patch, set_ram_patch = eff_patches
    kc_out = os.path.join(OUT_DIR, "kernelcache.m68ap.4.1.img3")

    with tempfile.TemporaryDirectory(prefix="kc_patch_") as tmp:
        patched_macho_path = os.path.join(tmp, "kernelcache_4.1_m68ap.macho")
        open(patched_macho_path, "wb").write(patched_macho)

        # Verify ARMv6 disassembly of the patched AppleKeyStore D-key loader
        verify_macho = os.path.join(tmp, "verify_dkey.macho")
        dkey_code = patched_macho[0x644B40:0x644B78]
        hdr = struct.pack("<7I", 0xFEEDFACE, 12, 6, 2, 1, 124, 0)
        seg = struct.pack("<II16s8I", 1, 124, b"__TEXT".ljust(16, b"\x00"), 0x8067BB40 - 0x1000, len(dkey_code) + 0x1000, 0, len(dkey_code) + 0x1000, 7, 5, 1, 0)
        sect = struct.pack("<16s16s9I", b"__text".ljust(16, b"\x00"), b"__TEXT".ljust(16, b"\x00"), 0x8067BB40, len(dkey_code), 0x1000, 2, 0, 0, 0x80000400, 0, 0)
        open(verify_macho, "wb").write(hdr + seg + sect + b"\x00" * (0x1000 - 152) + dkey_code)
        dis_out = subprocess.check_output(
            [OBJDUMP_BIN, "--triple=armv6-apple-darwin", "-d", verify_macho],
            text=True,
        )
        assert "8067bb74: ea000057" in dis_out and "b\t0x8067bcd8" in dis_out, f"Unexpected disassembly:\n{dis_out}"
        print("[kernelcache] Verified ARMv6 disassembly of D-key patch (8067bb74: ea000057 b 0x8067bcd8)")

        # Verify ARMv6 disassembly of system keybag auto-bootstrap, sel14 branch, and fHasUIDKey
        def verify_arm_region(name: str, va: int, foff: int, size: int, expected_subs: list[str]):
            vpath = os.path.join(tmp, f"verify_{name}.macho")
            code = patched_macho[foff : foff + size]
            seg_r = struct.pack("<II16s8I", 1, 124, b"__TEXT".ljust(16, b"\x00"), va - 0x1000, len(code) + 0x1000, 0, len(code) + 0x1000, 7, 5, 1, 0)
            sect_r = struct.pack("<16s16s9I", b"__text".ljust(16, b"\x00"), b"__TEXT".ljust(16, b"\x00"), va, len(code), 0x1000, 2, 0, 0, 0x80000400, 0, 0)
            open(vpath, "wb").write(hdr + seg_r + sect_r + b"\x00" * (0x1000 - 152) + code)
            out = subprocess.check_output(
                [OBJDUMP_BIN, "--triple=armv6-apple-darwin", "-d", vpath],
                text=True,
            )
            for sub in expected_subs:
                assert sub in out, f"Missing {sub!r} in {name} disassembly:\n{out}"
            print(f"[kernelcache] Verified ARMv6 disassembly of {name} ({', '.join(expected_subs)})")

        verify_arm_region(
            "sysbag_bootstrap",
            0x8067BBA0,
            0x644BA0,
            0x78,
            ["bl\t0x8067d73c", "bl\t0x8067cd94", "b\t0x8067e2a0", "b\t0x8067e650", "bne\t0x8067bc0c"],
        )
        verify_arm_region("sel14_branch", 0x8067E294, 0x647294, 0x10, ["bne\t0x8067bba0"])
        verify_arm_region("uid_aes_key", 0x805B5D00, 0x57ED00, 0x08, ["mov\tr3, #1"])

        # Verify Thumb-1 disassembly of AppleEffaceableStorage trampolines
        verify_eff = os.path.join(tmp, "verify_eff.macho")
        eff_code = patched_macho[0x5D7050:0x5D7058]
        seg_e = struct.pack("<II16s8I", 1, 124, b"__TEXT".ljust(16, b"\x00"), 0x8060E050 - 0x1000, len(eff_code) + 0x1000, 0, len(eff_code) + 0x1000, 7, 5, 1, 0)
        sect_e = struct.pack("<16s16s9I", b"__text".ljust(16, b"\x00"), b"__TEXT".ljust(16, b"\x00"), 0x8060E050, len(eff_code), 0x1000, 1, 0, 0, 0x80000400, 0, 0)
        open(verify_eff, "wb").write(hdr + seg_e + sect_e + b"\x00" * (0x1000 - 152) + eff_code)
        dis_eff = subprocess.check_output(
            [OBJDUMP_BIN, "--triple=thumbv6-apple-darwin", "-d", verify_eff],
            text=True,
        )
        assert "push\t{r4, lr}" in dis_eff and "blx\tr4" in dis_eff and "pop\t{r4, pc}" in dis_eff, (
            f"Unexpected getLocker disassembly:\n{dis_eff}"
        )
        print("[kernelcache] Verified Thumb-1 disassembly of AppleEffaceableStorage::getLocker/setLocker RAM trampolines")

        subprocess.run([XPWNTOOL, patched_macho_path, kc_out, "-t", kc_stock_out], check=True)

    # Verify kernelcache round-trip
    kc_img3 = open(kc_out, "rb").read()
    re_data, re_sz = parse_img3_data(kc_img3)
    decompressed = decompress_complzss(re_data[:re_sz])
    assert decompressed == patched_macho, "Kernelcache round-trip decompression mismatch"
    assert decompressed[0x6476a8:0x6476b0] == bytes.fromhex("b0402de908708de2")
    assert decompressed[0x644290:0x644294] == bytes.fromhex("90402de9")
    assert decompressed[0x6465ec:0x6465fc] == bytes.fromhex("b0402de908708de210d04de20c308de2")
    assert decompressed[0x647290:0x647294] == bytes.fromhex("dffaffeb")
    assert decompressed[0x57ED00:0x57ED04] == bytes.fromhex("0130a0e3")
    assert decompressed[0x64729C:0x6472A0] == struct.pack("<I", arm_b(0x8067E29C, 0x8067BBA0, cond=1, link=False))
    assert decompressed[0x644B40:0x644B98] == dkey_patch
    assert decompressed[0x644BA0:0x644C18] == sysbag_patch
    assert decompressed[0x5D7050:0x5D705C] == get_locker_patch
    assert decompressed[0x5D707A:0x5D7088] == set_locker_patch
    assert decompressed[0x5DCC00:0x5DCC40] == get_ram_patch
    assert decompressed[0x5DCC50:0x5DCC88] == set_ram_patch
    assert struct.unpack_from("<2I", decompressed, 0x5DCDFC) == (0x34, 0x42414731)
    assert decompressed[0x5D9692:0x5D9696] == bytes.fromhex("00207047")
    assert decompressed[0x5D96BA:0x5D96BE] == bytes.fromhex("00207047")
    assert decompressed[0x5D96F4:0x5D96F8] == bytes.fromhex("00207047")
    ioctl_off = 0x80348418 - 0x802CE000 + 0x297000
    assert decompressed[ioctl_off : ioctl_off + 4] == bytes.fromhex("301c5146")
    for s_fo, p_fo, n in [
        (0x380B9C, 0x380BA8, 0x33),
        (0x380EC0, 0x380ECC, 0x76),
        (0x384A38, 0x384A44, 0x2CA),
        (0x384D5C, 0x384D68, 0x30D),
    ]:
        assert struct.unpack_from(">3I", decompressed, s_fo) == (0x10, n + 1, 0xFFFFFF68)
        assert struct.unpack_from(">3I", decompressed, p_fo) == (0x10, n + 3, 0xFFFFFF35)
    got_sha = hashlib.sha256(decompressed).hexdigest()
    print(f"[kernelcache] Packed {len(kc_img3)} B IMG3, round-trip Mach-O SHA-256 verified: {got_sha}")

    # Emit optional diagnostic variants into out/diag/ for debugging without reflashing NAND
    if not args.diag_variants:
        return
    diag_dir = os.path.join(OUT_DIR, "diag")
    os.makedirs(diag_dir, exist_ok=True)
    for suffix, en_h5, en_log, h5_mode, keep_con, tr_cdev in [
        ("noh5", False, False, "full", False, False),
        ("h5trace", True, True, "full", False, False),
        ("h5_noopen", True, True, "noopen", False, False),
        ("h5_nothr", True, True, "nothr", False, False),
        ("h5_nopm", True, True, "nopm", False, False),
        ("h5_isolated", True, True, "isolated", False, False),
        ("h5_regonly", True, True, "regonly", False, False),
        ("h5_dopen_enxio", True, True, "dopen_enxio", False, False),
        ("h5_screenlog", True, True, "full", True, True),
    ]:
        diag_macho, _, _, _ = patch_kernel_aks_dkey(
            orig_macho,
            enable_mux_h5=en_h5,
            force_mux_iolog=en_log,
            h5_mode=h5_mode,
            keep_console=keep_con,
            trace_cdev=tr_cdev,
        )
        diag_out = os.path.join(diag_dir, f"kernelcache.m68ap.4.1.{suffix}.img3")
        with tempfile.TemporaryDirectory(prefix=f"kc_{suffix}_") as dtmp:
            diag_in = os.path.join(dtmp, f"kernelcache_4.1_m68ap_{suffix}.macho")
            open(diag_in, "wb").write(diag_macho)
            subprocess.run([XPWNTOOL, diag_in, diag_out, "-t", kc_stock_out], check=True)
        diag_img3 = open(diag_out, "rb").read()
        dr_data, dr_sz = parse_img3_data(diag_img3)
        diag_dec = decompress_complzss(dr_data[:dr_sz])
        assert diag_dec == diag_macho, f"Kernelcache {suffix} round-trip decompression mismatch"
        if en_log:
            assert diag_dec[0x3172EC:0x3172EE] == bytes.fromhex("c046")
        if keep_con:
            assert diag_dec[0x1AA6A:0x1AA6C] == bytes.fromhex("c046")
            assert diag_dec[0x6C07A:0x6C07C] == bytes.fromhex("c046")
        print(
            f"[kernelcache:{suffix}] Packed {len(diag_img3)} B IMG3 -> {diag_out}, "
            f"SHA-256 verified: {hashlib.sha256(diag_dec).hexdigest()}"
        )


if __name__ == "__main__":
    main()

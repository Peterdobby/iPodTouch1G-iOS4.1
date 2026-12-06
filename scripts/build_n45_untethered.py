#!/usr/bin/env python3
"""Build & audit S5L8900 N45AP untethered NOR bootchain candidates (NEVER flashes NOR).

Produces:
  out/untethered_n45ap/
    - LLB.n45ap.4.1.untether.img3       (N45 3.1.3 LLB: IMG3 sig + RSA 0x971c bypass, in-place)
    - iBoot.n45ap.4.1.untether.img3     (N45 3.1.3 iBoot: sig/RSA bypass, virtBase=0x80000000,
                                         kc path, ramdisk phys, cold-boot boot-args & debug-enabled)
    - iBoot.n45ap.4.1.untether.ram.dfu  (same patched iBoot tagged 'ibec' for safe RAM fsboot test)
    - nor-layout-audit.json             (exact byte budget against S5L8900 1 MiB CFI NOR < 0xFC000)
    - untether-manifest.json            (patch offsets, Unicorn ARM1176 checks, SHA-256 checksums)
    - custom_ipsw_4.1_n45ap_nor_staging/ (staged IPSW with untethered NOR all_flash; NOT auto-flashed)
"""

import argparse
import base64
import hashlib
import json
import plistlib
import shutil
import struct
import subprocess
import tempfile
import zipfile
from pathlib import Path

from unicorn import Uc, UC_ARCH_ARM, UC_HOOK_CODE, UC_MODE_ARM, UC_MODE_THUMB
from unicorn.arm_const import (
    UC_ARM_REG_LR,
    UC_ARM_REG_PC,
    UC_ARM_REG_R0,
    UC_ARM_REG_R1,
    UC_ARM_REG_R2,
    UC_ARM_REG_R3,
    UC_ARM_REG_SP,
    UC_CPU_ARM_1176,
)

import patch_bootchain as up
from build_hybrid_dt import build_img3
from build_n45_ipsw import (
    KERNEL_IPSW_NAME,
    MIN_SYSTEM_PARTITION_MIB,
    RAMDISK_IPSW_NAME,
    ROOTFS_IPSW_NAME,
    SYSTEM_PARTITION_PADDING,
)
from prepare_n45 import A, B, IPSW, OUT, TOOLS, digest
from unpack_ipsw import decompress_complzss, parse_img3_data

# Pre-compiled pure Thumb-1 GPT/MBR hook (compiled from GPT_HOOK_C with arm-none-eabi-gcc -Os -mthumb
# -mcpu=arm1176jzf-s -mno-unaligned-access) used automatically when arm-none-eabi-gcc is not installed.
PREBUILT_GPT_HOOK_SHA256 = "e50b8fef4223aef6087142d45d60f71350acc9b601fffdb30fb80e1bfc16fa5f"
PREBUILT_GPT_HOOK_B64 = (
    "8LWZsAyTA3kFAA2RBZLuKxXQA33uKxLQQx3bf+4rDtADADQzG3juKwnQHpsAkwybrUwoAKBHBAAgABmw"
    "8L0FmwWY22kUMBSTAPBg+RKQBZgYMADwW/kWkIAgACIgIaNLQAGYRwcABB7m0AkmASINmbJAikIA0Zfg"
    "ATYPLvbRACMCkwSTBJpTHASTBisA0Y/gl0uSANNADyYeQAKbs0Lx0AEjs0AXk4AjmwAAkzkAACMXmgWY"
    "FJygR4AjmwCYQuHROAAA8CP5i0uYQtvROB0A8B35iUuYQtXROABIMADwFvkEADgATDAA8BH5BJA4AFAw"
    "APAM+QUAOABUMADwB/kCAMAjgDoQkFsAmkIC2QE7/zsQkxGVIC0B2SAjEZMQmxGdXUOAI1sBnUIA2R0A"
    "ICMiAJsbFZMVmQSbykCzQBNDIgA5ALJABZgUnACVoEcAI6hCANDG4BKbBJcCkxabA5MAIxwAFJMUmxGa"
    "k0IC0B6bnEIr2yMAIh4N0AybDJpbaRJpGwUSCwyZmxgMmolp0mkJCxIFUhgAkheZIgBYTVhIqEc4AFhL"
    "mEdH5wAjApYEk3fnDZlSS1RImEdSSzgAmEcemwWaAJMNmQybMucEmADwnvgEmwUAGB0A8Jn4BUMEmAgw"
    "APCU+AVDBJgMMADwj/gFQ2/QBJggMADwifgWkASYJDAA8IT4BQAEmCgwAPB/+BKQBJgsMADwevgWmwmV"
    "CJMSmwuQCpOFQlTYA9EImwqak0JP2AqaC5sBIAAhEhhLQQiYCZkSGotBFpkSkhOTFZu1QNlAFpsVmrNA"
    "DUMGkxOZEpuxQNNAEpoZQ7JAA5sHlQ6SD5GrQgTYGNECmwaak0IU2QaYB5kOmg+bEhhLQQOZi0ID2ArR"
    "ApmKQgfZApoDmwaYB5kSGotBDpIPkwyaYwHTGAWaATQaYAEiWmCuMppgDZraYAaZB5oZYVphDpkPmplh"
    "2mEUmxCaATMUkwSbmxgEk0DnHAAaAFXnQbMBGHUDARi82QoARUZJIFBBUlRlwgEYPl4CGOUAARgiXgIY"
    "QngDeBICGkODeMB4GwQTQwAGGENwR1tHUFRdIG5vIEVGSSBQQVJUIChibGs9JXUpCgBbR1BUXSB1bml0"
    "PSV1IGNudD0lZCBwMD0weCV4KzB4JXgKAA=="
)

# The 5 AppleImage3NORAccess kernel patches (from iPhone1,2 4.1 8B117) allowing restored_external
# in the Restore Ramdisk to flash patched LLB/iBoot/DeviceTree to S5L8900 CFI NOR without 0xe00002e2.
NOR_ACCESS_KC_PATCHES = [
    (0x5374C4, "fff716ff", "00200020", "AppleImage3NORAccess verify NORImageData #1"),
    (0x5374F8, "fff7fcfe", "00200020", "AppleImage3NORAccess verify NORImageData #2"),
    (0x5378C5, "28",       "20",       "AppleImage3NORAccess verify LLBImageData #1"),
    (0x5378D0, "051e",     "0025",     "AppleImage3NORAccess verify LLBImageData #2"),
    (0x53850C, "ff",       "00",       "AppleImage3NORAccess security flag bypass"),
]

UNTETHER_DIR = OUT / "untethered_n45ap"
NOR_TOTAL_BYTES = 0x100000      # 1 MiB CFI NOR @ 0x1c000000
NOR_NVRAM_START = 0x0FC000      # NVRAM occupies 0xFC000..0x100000 (16 KiB)
NOR_IMAGES_START_EST = 0x024000 # Conservative IMG2+LLB+diag header budget before IMG3 chain
# Cold-boot args for untethered N45AP iBoot (fits cleanly in the Apple CA CPS slot @ 0x2533c)
UNTETHER_BOOT_ARGS = b"-v debug=0x14e amfi=0xff amfi_get_out_of_my_way=1 cs_enforcement_disable=1\0"
GPT_HOOK_VA = 0x18025B00
GPT_HOOK_OFF = GPT_HOOK_VA - 0x18000000
GPT_HOOK_MAX_SIZE = 0x500  # 1,280-byte zero cave 0x25b00..0x25fff before .bss (0x26820)

GPT_HOOK_C = r"""
#include <stdint.h>

typedef struct {
    void     *bdev;       // +0x00
    uint32_t  valid;      // +0x04
    uint32_t  id;         // +0x08
    uint32_t  block_size; // +0x0C
    uint64_t  offset;     // +0x10
    uint64_t  length;     // +0x18
} part_entry_t;

typedef int   (*bdev_read_fn)(void *bdev, void *buf, uint64_t offset, uint32_t len);
typedef void *(*memalign_fn)(uint32_t size, uint32_t align, uint32_t zero);
typedef void  (*free_fn)(void *ptr);
typedef int   (*printf_fn)(const char *fmt, ...);
typedef int   (*parse_mbr_fn)(const uint8_t *mbr, uint32_t blksize, void *bdev, part_entry_t *out, int max_entries);

static inline uint32_t rd32(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}
static inline uint64_t shl64(uint32_t lo, uint32_t hi, uint32_t sh) {
    uint32_t out_lo = lo << sh;
    uint32_t out_hi = (hi << sh) | (lo >> (32U - sh));
    return (uint64_t)out_lo | ((uint64_t)out_hi << 32);
}

__attribute__((section(".text.entry")))
int parse_mbr_or_gpt(const uint8_t *mbr, uint32_t blksize, void *bdev, part_entry_t *out, int max_entries) {
    int has_ee = 0;
    for (int i = 0; i < 4; i++) {
        if (mbr[i * 16 + 4] == 0xEE) { has_ee = 1; break; }
    }
    if (!has_ee) {
        return ((parse_mbr_fn)0x1801b341)(mbr, blksize, bdev, out, max_entries);
    }

    bdev_read_fn bread = *(bdev_read_fn *)((uint8_t *)bdev + 0x1C);
    uint32_t tot_lo = rd32((const uint8_t *)bdev + 0x14);
    uint32_t tot_hi = rd32((const uint8_t *)bdev + 0x18);
    uint64_t total_len = (uint64_t)tot_lo | ((uint64_t)tot_hi << 32);
    uint8_t *buf = ((memalign_fn)0x18010375)(0x1000, 0x20, 0);
    if (!buf) return 0;

    /* Try bdev's native block_size first (any power-of-two 512..16384, including 2048 B on
     * 8GB/16GB N45AP 2 KiB-page NAND and 4096 B on 32GB N45AP 4 KiB-page NAND), then fall back
     * across 4096 (12), 2048 (11), 512 (9), 8192 (13), 1024 (10) via nibble-packed constant. */
    uint32_t native_sh = 0;
    for (uint32_t s = 9; s <= 14; s++) {
        if ((1U << s) == blksize) { native_sh = s; break; }
    }
    uint32_t packed_fb = (12U << 0) | (11U << 4) | (9U << 8) | (13U << 12) | (10U << 16);
    uint32_t lba_sh = native_sh ? native_sh : 12U;
    int got_gpt = 0;
    for (int attempt = 0; attempt < 6; attempt++) {
        uint32_t sh;
        if (attempt == 0) {
            if (!native_sh) continue;
            sh = native_sh;
        } else {
            sh = (packed_fb >> ((uint32_t)(attempt - 1) * 4U)) & 0xFU;
            if (sh == native_sh) continue;
        }
        uint32_t try_unit = 1U << sh;
        if (bread(bdev, buf, (uint64_t)try_unit, 0x200) == 0x200) {
            if (rd32(buf) == 0x20494645U && rd32(buf + 4) == 0x54524150U) {
                lba_sh = sh;
                got_gpt = 1;
                break;
            }
        }
    }
    if (!got_gpt) {
        ((printf_fn)0x1801c265)("[GPT] no EFI PART (blk=%u)\n", blksize);
        ((free_fn)0x180100e5)(buf);
        return ((parse_mbr_fn)0x1801b341)(mbr, blksize, bdev, out, max_entries);
    }

    uint32_t entry_lba_lo = rd32(buf + 0x48);
    uint32_t entry_lba_hi = rd32(buf + 0x4C);
    uint32_t num_entries  = rd32(buf + 0x50);
    uint32_t entry_size   = rd32(buf + 0x54);
    if (entry_size < 0x80 || entry_size > 0x200) entry_size = 0x80;
    if (num_entries > 32) num_entries = 32;
    uint32_t read_len = num_entries * entry_size;
    if (read_len > 0x1000) read_len = 0x1000;

    int count = 0;
    if (bread(bdev, buf, shl64(entry_lba_lo, entry_lba_hi, lba_sh), read_len) == (int)read_len) {
        for (uint32_t i = 0; i < num_entries && count < max_entries; i++) {
            const uint8_t *e = buf + i * entry_size;
            if ((rd32(e) | rd32(e + 4) | rd32(e + 8) | rd32(e + 12)) == 0) continue;
            uint32_t fl_lo = rd32(e + 0x20), fl_hi = rd32(e + 0x24);
            uint32_t ll_lo = rd32(e + 0x28), ll_hi = rd32(e + 0x2C);
            uint64_t first_lba = (uint64_t)fl_lo | ((uint64_t)fl_hi << 32);
            uint64_t last_lba  = (uint64_t)ll_lo | ((uint64_t)ll_hi << 32);
            if (last_lba < first_lba) continue;
            uint64_t cnt_lba = (last_lba - first_lba) + 1ULL;
            uint64_t off = shl64(fl_lo, fl_hi, lba_sh);
            uint64_t len = shl64((uint32_t)cnt_lba, (uint32_t)(cnt_lba >> 32), lba_sh);
            if (total_len && off < total_len && off + len > total_len) {
                len = total_len - off;
            }
            out[count].bdev       = bdev;
            out[count].valid      = 1;
            out[count].id         = 0xAF;
            out[count].block_size = blksize;
            out[count].offset     = off;
            out[count].length     = len;
            count++;
        }
    }
    ((printf_fn)0x1801c265)(
        "[GPT] unit=%u cnt=%d p0=0x%x+0x%x\n",
        1U << lba_sh, count,
        count > 0 ? (uint32_t)(out[0].offset >> 12) : 0U,
        count > 0 ? (uint32_t)(out[0].length >> 12) : 0U
    );
    ((free_fn)0x180100e5)(buf);
    return count;
}
"""


def find_arm_tool(name: str) -> str:
    for prefix in ("/opt/local/bin", "/opt/homebrew/bin", "/usr/local/bin"):
        p = Path(prefix) / name
        if p.exists():
            return str(p)
    found = shutil.which(name)
    if found:
        return found
    raise FileNotFoundError(f"Missing {name} (install arm-none-eabi-gcc)")


def compile_gpt_parser_hook() -> bytes:
    try:
        gcc = find_arm_tool("arm-none-eabi-gcc")
        objcopy = find_arm_tool("arm-none-eabi-objcopy")
    except FileNotFoundError:
        blob = base64.b64decode(PREBUILT_GPT_HOOK_B64)
        assert hashlib.sha256(blob).hexdigest() == PREBUILT_GPT_HOOK_SHA256
        print("[iBoot-untether] arm-none-eabi-gcc not found; using embedded verified Thumb-1 GPT hook (885 B)")
        return blob
    with tempfile.TemporaryDirectory(prefix="iboot_gpt_") as td:
        td_p = Path(td)
        (td_p / "gpt.c").write_text(GPT_HOOK_C)
        (td_p / "link.ld").write_text(
            f"SECTIONS {{ . = 0x{GPT_HOOK_VA:x}; .text : {{ *(.text.entry) *(.text*) *(.rodata*) }} "
            "/DISCARD/ : { *(.ARM.*) *(.comment) } }"
        )
        subprocess.check_call([
            gcc, "-Os", "-mthumb", "-mcpu=arm1176jzf-s", "-mabi=aapcs", "-mno-unaligned-access",
            "-ffreestanding", "-nostdlib", "-fno-builtin", "-fno-stack-protector",
            "-T", str(td_p / "link.ld"), str(td_p / "gpt.c"), "-o", str(td_p / "gpt.elf"),
        ])
        subprocess.check_call([objcopy, "-O", "binary", str(td_p / "gpt.elf"), str(td_p / "gpt.bin")])
        blob = (td_p / "gpt.bin").read_bytes()
    assert 0 < len(blob) <= GPT_HOOK_MAX_SIZE, f"GPT hook too large: {len(blob)} > {GPT_HOOK_MAX_SIZE}"
    return blob


def build_norflash_restore_kernel() -> Path:
    """Build a restore-only kernelcache with AppleImage3NORAccess patches so even non-JB builds can flash NOR."""
    base_kc = B / "kernelcache_4.1_n45ap.macho"
    tmpl = B / "kernelcache-n45.img3.template"
    assert base_kc.is_file() and tmpl.is_file(), "Run base build (build_n45_boot.py) first"
    buf = bytearray(base_kc.read_bytes())
    for off, exp_hex, rep_hex, desc in NOR_ACCESS_KC_PATCHES:
        exp = bytes.fromhex(exp_hex)
        rep = bytes.fromhex(rep_hex)
        assert buf[off : off + len(exp)] == exp, f"{desc} @ {off:#x}: expected {exp_hex}, got {buf[off:off+len(exp)].hex()}"
        buf[off : off + len(rep)] = rep
    out_macho = B / "kernelcache_4.1_n45ap_norflash.macho"
    out_img3 = UNTETHER_DIR / "kernelcache.n45ap.4.1.norflash.img3"
    out_macho.write_bytes(buf)
    subprocess.run([str(TOOLS / "xpwntool"), str(out_macho), str(out_img3), "-t", str(tmpl)], check=True)
    payload, sz = parse_img3_data(out_img3.read_bytes())
    assert decompress_complzss(payload[:sz]) == bytes(buf), "NOR-flash restore kernel roundtrip mismatch"
    print(f"[untether] Built NOR-flash Restore Ramdisk kernelcache -> {out_img3} ({out_img3.stat().st_size} B)")
    return out_img3


def verify_gpt_hook_unicorn(iboot_code: bytes) -> None:
    """Emulate hooked blx @ 0x1801b488 -> parse_mbr_or_gpt in ARM1176 Unicorn on GPT (4K, 512B) & MBR."""
    def run_case(disk: bytes, blksize: int) -> list[tuple[int, int, int]]:
        u = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
        u.ctl_set_cpu_model(UC_CPU_ARM_1176)
        u.mem_map(0x18000000, 0x40000)
        u.mem_write(0x18000000, iboot_code)
        u.mem_map(0x10000000, 0x20000)

        mbr_addr = 0x10001000
        bdev_addr = 0x10002000
        out_addr = 0x10003000
        heap_addr = 0x10008000
        bread_stub = 0x10000100
        done_addr = 0x10000200

        u.mem_write(mbr_addr, disk[0x1BE:0x1FE])
        # struct bdev: +0x08 block_size, +0x14 total_len (u64), +0x1C read fn ptr
        bdev = bytearray(0x40)
        struct.pack_into("<I", bdev, 0x08, blksize)
        struct.pack_into("<Q", bdev, 0x14, len(disk))
        struct.pack_into("<I", bdev, 0x1C, bread_stub)  # ARM32 stub
        u.mem_write(bdev_addr, bytes(bdev))

        # Put bx lr (0xe12fff1e) at bread_stub and stub memalign/free/printf
        u.mem_write(bread_stub, struct.pack("<I", 0xE12FFF1E))
        u.mem_write(0x18010374, bytes.fromhex("7047"))  # bx lr (Thumb) in memalign
        u.mem_write(0x180100E4, bytes.fromhex("7047"))  # bx lr (Thumb) in free
        u.mem_write(0x1801C264, bytes.fromhex("7047"))  # bx lr (Thumb) in printf

        def hook_code(uc, addr, size, user_data):
            if addr == 0x18010374:  # memalign(size, align, zero)
                uc.reg_write(UC_ARM_REG_R0, heap_addr)
            elif addr == bread_stub:  # read(bdev, buf, u64 offset, u32 len)
                dst = uc.reg_read(UC_ARM_REG_R1)
                off = uc.reg_read(UC_ARM_REG_R2) | (uc.reg_read(UC_ARM_REG_R3) << 32)
                sp = uc.reg_read(UC_ARM_REG_SP)
                length = struct.unpack("<I", uc.mem_read(sp, 4))[0]
                if off + length <= len(disk):
                    uc.mem_write(dst, disk[off : off + length])
                    uc.reg_write(UC_ARM_REG_R0, length)
                else:
                    uc.reg_write(UC_ARM_REG_R0, 0xFFFFFFFF)

        u.hook_add(UC_HOOK_CODE, hook_code, begin=0x18010374, end=0x18010375)
        u.hook_add(UC_HOOK_CODE, hook_code, begin=bread_stub, end=bread_stub + 3)

        # Use intentionally 4-byte-aligned (non-8-byte-aligned) SP like real Apple iBoot-636.66.33
        sp_init = 0x1001E004
        u.mem_write(sp_init, struct.pack("<I", 8))  # max_entries = 8
        u.reg_write(UC_ARM_REG_SP, sp_init)
        u.reg_write(UC_ARM_REG_R0, mbr_addr)
        u.reg_write(UC_ARM_REG_R1, blksize)
        u.reg_write(UC_ARM_REG_R2, bdev_addr)
        u.reg_write(UC_ARM_REG_R3, out_addr)
        u.reg_write(UC_ARM_REG_LR, done_addr | 1)
        u.emu_start(0x1801B488 | 1, 0x1801B48C, count=50000)
        count = u.reg_read(UC_ARM_REG_R0)
        entries = []
        for i in range(count):
            raw = bytes(u.mem_read(out_addr + i * 32, 32))
            _bdev, valid, pid, bsz, off, length = struct.unpack("<IIIIQQ", raw)
            assert _bdev == bdev_addr and valid == 1 and bsz == blksize
            entries.append((pid, off, length))
        return entries

    # Case 1: 4 KiB-sector GPT (Apple S5L8900 iOS 4.1 NAND layout; total_len = 8 GiB)
    d_gpt4k = bytearray(0x20000)
    d_gpt4k[0x1BE + 4] = 0xEE
    struct.pack_into("<II", d_gpt4k, 0x1BE + 8, 1, 0x10000)
    d_gpt4k[0x1000:0x1008] = b"EFI PART"
    struct.pack_into("<QII", d_gpt4k, 0x1048, 2, 4, 0x80)
    # Entry 0: System RootFS LBA 6..204805; Entry 1: Data LBA 204806..500000
    d_gpt4k[0x2000:0x2010] = bytes.fromhex("005346480000aa11aa1100306543ecac")
    struct.pack_into("<QQ", d_gpt4k, 0x2020, 6, 204805)
    d_gpt4k[0x2080:0x2090] = bytes.fromhex("005346480000aa11aa1100306543ecac")
    struct.pack_into("<QQ", d_gpt4k, 0x20A0, 204806, 500000)
    res_4k = run_case(bytes(d_gpt4k), 4096)
    # Note: disk buffer in Unicorn is 0x20000 bytes, so total_len clamping caps entry 0 at 0x20000 - 0x6000!
    assert len(res_4k) == 2 and res_4k[0][0] == 0xAF and res_4k[0][1] == 6 * 4096, res_4k
    assert res_4k[0][1] + res_4k[0][2] == len(d_gpt4k), res_4k

    # Case 2: 2 KiB-sector GPT (8 GB / 16 GB iPod touch 1G NAND with blksize=2048!)
    d_gpt2k = bytearray(0x20000)
    d_gpt2k[0x1BE + 4] = 0xEE
    struct.pack_into("<II", d_gpt2k, 0x1BE + 8, 1, 0x10000)
    d_gpt2k[0x800:0x808] = b"EFI PART"
    struct.pack_into("<QII", d_gpt2k, 0x848, 2, 4, 0x80)
    d_gpt2k[0x1000:0x1010] = bytes.fromhex("005346480000aa11aa1100306543ecac")
    struct.pack_into("<QQ", d_gpt2k, 0x1020, 10, 49)
    d_gpt2k[0x1080:0x1090] = bytes.fromhex("005346480000aa11aa1100306543ecac")
    struct.pack_into("<QQ", d_gpt2k, 0x10A0, 50, 60)
    res_2k = run_case(bytes(d_gpt2k), 2048)
    assert res_2k == [(0xAF, 10 * 2048, 40 * 2048), (0xAF, 50 * 2048, 11 * 2048)], res_2k

    # Case 3: 512 B-sector GPT on a 4 KiB bdev (fits fully inside 0x10000 buffer)
    d_gpt512 = bytearray(0x10000)
    d_gpt512[0x1BE + 4] = 0xEE
    d_gpt512[0x200:0x208] = b"EFI PART"
    struct.pack_into("<QII", d_gpt512, 0x248, 2, 2, 0x80)
    d_gpt512[0x400:0x410] = bytes.fromhex("005346480000aa11aa1100306543ecac")
    struct.pack_into("<QQ", d_gpt512, 0x420, 40, 100)
    res_512 = run_case(bytes(d_gpt512), 4096)
    assert res_512 == [(0xAF, 40 * 512, 61 * 512)], res_512

    # Case 4: Legacy 3.1.3 MBR fallback (no 0xEE)
    d_mbr = bytearray(0x10000)
    d_mbr[0x1BE + 4] = 0xAF
    struct.pack_into("<II", d_mbr, 0x1BE + 8, 2, 1000)
    res_mbr = run_case(bytes(d_mbr), 4096)
    assert res_mbr == [(0xAF, 2 * 4096, 1000 * 4096)], res_mbr


def emu_thumb(code: bytes, base: int, start: int, end: int, regs: dict | None = None) -> tuple[Uc, int]:
    u = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
    u.ctl_set_cpu_model(UC_CPU_ARM_1176)
    u.mem_map(0x10000000, 0x10000)
    u.mem_map(base, 0x40000)
    u.mem_write(base, code)
    u.reg_write(UC_ARM_REG_SP, 0x1000E000)
    u.reg_write(UC_ARM_REG_LR, 0x1000F001)
    for r, v in (regs or {}).items():
        u.reg_write(r, v)
    u.emu_start((base + start) | 1, base + end, count=20)
    return u, u.reg_read(UC_ARM_REG_R0)


def build_untethered_bootchain() -> dict:
    UNTETHER_DIR.mkdir(parents=True, exist_ok=True)
    ipsw_313 = IPSW / "iPod1,1_3.1.3_7E18_Restore.ipsw"

    with zipfile.ZipFile(ipsw_313) as z:
        llb_tmpl = z.read("Firmware/all_flash/all_flash.n45ap.production/LLB.n45ap.RELEASE.img3")
        iboot_tmpl = z.read("Firmware/all_flash/all_flash.n45ap.production/iBoot.n45ap.RELEASE.img3")
        ibec_tmpl = z.read("Firmware/dfu/iBEC.n45ap.RELEASE.dfu")

    # --- 1. Untethered N45AP LLB ---
    llb = bytearray((A / "LLB_3.1.3_n45ap.bin").read_bytes())
    llb_orig = bytes(llb)
    up.patch_img3_sig(llb, "LLB-untether", 0x22000000)
    # Complement with Legacy-iOS-Kit RSA verify return bypass @ 0x971c (rsbs r0, r0, #0 -> movs r0, #0)
    assert llb[0x971C:0x971E] == bytes.fromhex("4042"), f"Unexpected LLB @ 0x971c: {llb[0x971C:0x971E].hex()}"
    llb[0x971C:0x971E] = bytes.fromhex("0020")
    assert len(llb) == len(llb_orig) == 69632

    # Unicorn verify LLB RSA bypass returns r0 == 0
    _, r0_llb = emu_thumb(bytes(llb), 0x22000000, 0x971A, 0x971E)
    assert r0_llb == 0, f"LLB RSA bypass emulation failed: r0={r0_llb}"

    llb_img3 = up.patch_img3_in_place(llb_tmpl, bytes(llb))
    llb_out = UNTETHER_DIR / "LLB.n45ap.4.1.untether.img3"
    llb_out.write_bytes(llb_img3)
    (UNTETHER_DIR / "LLB.n45ap.4.1.untether.bin").write_bytes(llb)

    # --- 2. Untethered N45AP iBoot ---
    iboot = bytearray((A / "iBoot_3.1.3_n45ap.bin").read_bytes())
    iboot_orig = bytes(iboot)
    up.patch_img3_sig(iboot, "iBoot-untether", 0x18000000)
    assert iboot[0x1975C:0x1975E] == bytes.fromhex("4042"), f"Unexpected iBoot @ 0x1975c: {iboot[0x1975C:0x1975E].hex()}"
    iboot[0x1975C:0x1975E] = bytes.fromhex("0020")

    up.patch_virtbase(iboot, "iBoot-untether", 0x18000000)
    up.patch_kc_path(iboot, "iBoot-untether")
    up.patch_ramdisk_phys(iboot, "iBoot-untether", 0x18000000)

    # Patch ramdisk boot-args string as well
    old_rd = b"rd=md0 nand-enable-reformat=1 -progress\0"
    new_rd = b"rd=md0 -v debug=0x14e amfi=0xff\0"
    rd_pos = iboot.index(old_rd)
    iboot[rd_pos : rd_pos + len(old_rd)] = new_rd.ljust(len(old_rd), b"\0")

    # Patch normal cold-boot boot-args literal @ 0x11430 -> Apple CA CPS slot @ 0x2533c
    assert iboot[0x11430:0x11434] == struct.pack("<I", 0x1801EE50), (
        f"Unexpected iBoot normal boot-args literal @ 0x11430: {iboot[0x11430:0x11434].hex()}"
    )
    assert iboot[0x2533C : 0x2533C + 28] == b"Reliance on this certificate"
    assert len(UNTETHER_BOOT_ARGS) <= 128
    iboot[0x2533C : 0x2533C + len(UNTETHER_BOOT_ARGS)] = UNTETHER_BOOT_ARGS
    struct.pack_into("<I", iboot, 0x11430, 0x1802533C)

    # Patch debug-enabled gate @ 0x1177a (bl security_allow_modes -> movs r0, #1; movs r0, #1)
    assert iboot[0x1177A:0x1177E] == bytes.fromhex("04f0cdfc"), (
        f"Unexpected iBoot debug-enabled gate @ 0x1177a: {iboot[0x1177A:0x1177E].hex()}"
    )
    iboot[0x1177A:0x1177E] = bytes.fromhex("01200120")

    # Inject pure Thumb-1 GPT partition parser hook @ 0x18025b00 (3.1.3 iBoot only parses MBR @ 0x1be,
    # whereas iOS 4.1 restored_external formats NAND with GPT + Protective MBR 0xEE -> LBA 1).
    # Pure Thumb-1 avoids strd/ldrd (iBoot calls with 4-byte-aligned SP) and ARM1176 umull hazards.
    gpt_blob = compile_gpt_parser_hook()
    assert all(b == 0 for b in iboot[GPT_HOOK_OFF : GPT_HOOK_OFF + len(gpt_blob)]), (
        "Non-zero bytes in iBoot GPT hook code cave @ 0x25b00"
    )
    iboot[GPT_HOOK_OFF : GPT_HOOK_OFF + len(gpt_blob)] = gpt_blob
    assert iboot[0x1B488:0x1B48C] == bytes.fromhex("fff75aff"), (
        f"Unexpected bl parse_mbr_partitions @ 0x1b488: {iboot[0x1B488:0x1B48C].hex()}"
    )
    # Thumb-1 BL #0x18025b00 from 0x1801b488: offset = 0x18025b00 - (0x1801b488 + 4) = 0xa674
    hw1, hw2 = up.thumb_bl(0x1801B488, GPT_HOOK_VA)
    iboot[0x1B488:0x1B48C] = struct.pack("<HH", hw1, hw2)
    assert len(iboot) == len(iboot_orig) == 159744

    # Unicorn verify iBoot RSA bypass, debug-enabled gate, virtBase=0x80000000, and GPT+MBR hook
    _, r0_rsa = emu_thumb(bytes(iboot), 0x18000000, 0x1975A, 0x1975E)
    assert r0_rsa == 0, f"iBoot RSA bypass emulation failed: r0={r0_rsa}"
    _, r0_dbg = emu_thumb(bytes(iboot), 0x18000000, 0x11778, 0x1177E)
    assert r0_dbg == 1, f"iBoot debug-enabled emulation failed: r0={r0_dbg}"
    vb_pat = bytes.fromhex("80231b064360")
    vb_off = bytes(iboot).index(vb_pat)
    u_vb, _ = emu_thumb(bytes(iboot), 0x18000000, vb_off, vb_off + 6, {UC_ARM_REG_R0: 0x10001000})
    assert struct.unpack("<I", u_vb.mem_read(0x10001004, 4))[0] == 0x80000000
    verify_gpt_hook_unicorn(bytes(iboot))
    print(f"[iBoot-untether] Injected & Unicorn-verified Thumb-1 GPT/MBR parser hook ({len(gpt_blob)} B @ 0x{GPT_HOOK_VA:08x})")

    # Unencrypted 'ibot' IMG3 for NOR (auto-boot=true intact) and 'ibec'-tagged RAM test copy
    # where:
    #   1) auto-boot @ 0x0cb4 (bne 0x18000cb8) is NOPed (00d1 -> c046) so iBoot stops at USB
    #      Recovery (0x1281), letting test_untethered_ram.sh upload hybrid DeviceTree before 'fsboot'.
    #   2) cmd table entry @ 0x238e4 ('bootx' -> do_bootx) is repurposed to ('fsboot' -> do_fsboot
    #      @ 0x18000799), because RELEASE iBoot-636.66.33 only calls do_fsboot from auto-boot and
    #      does not register 'fsboot' as an interactive shell command.
    iboot_nor_img3 = build_img3("ibot", bytes(iboot), iboot_tmpl)
    iboot_ram = bytearray(iboot)
    assert iboot_ram[0x0CB4:0x0CB6] == bytes.fromhex("00d1"), (
        f"Unexpected iBoot auto-boot branch @ 0x0cb4: {iboot_ram[0x0CB4:0x0CB6].hex()}"
    )
    iboot_ram[0x0CB4:0x0CB6] = bytes.fromhex("c046")  # mov r8, r8 (Thumb NOP) -> drop to Recovery 0x1281
    assert struct.unpack_from("<II", iboot_ram, 0x238E4) == (0x1801EFC4, 0x18000809), (
        f"Unexpected bootx cmd table entry @ 0x238e4: {struct.unpack_from('<II', iboot_ram, 0x238E4)}"
    )
    assert iboot_ram[0x1F188:0x1F18F] == b"fsboot\0"
    assert iboot_ram[0x00798:0x0079A] == bytes.fromhex("f0b5")
    struct.pack_into("<II", iboot_ram, 0x238E4, 0x1801F188, 0x18000799)
    iboot_ram_dfu = build_img3("ibec", bytes(iboot_ram), ibec_tmpl)

    iboot_out = UNTETHER_DIR / "iBoot.n45ap.4.1.untether.img3"
    iboot_ram_out = UNTETHER_DIR / "iBoot.n45ap.4.1.untether.ram.dfu"
    iboot_out.write_bytes(iboot_nor_img3)
    iboot_ram_out.write_bytes(iboot_ram_dfu)
    (UNTETHER_DIR / "iBoot.n45ap.4.1.untether.bin").write_bytes(iboot)

    # --- 3. Audit S5L8900 CFI NOR 1 MiB layout & size budget ---
    nor_entries = []
    stock_total = 0
    untether_total = 0
    with zipfile.ZipFile(ipsw_313) as z:
        prefix = "Firmware/all_flash/all_flash.n45ap.production/"
        manifest_lines = [ln.strip() for ln in z.read(prefix + "manifest").decode().splitlines() if ln.strip()]
        for name in manifest_lines:
            stock_sz = len(z.read(prefix + name))
            stock_total += stock_sz
            if name == "LLB.n45ap.RELEASE.img3":
                new_sz = len(llb_img3)
                src = str(llb_out.relative_to(OUT))
            elif name == "iBoot.n45ap.RELEASE.img3":
                new_sz = len(iboot_nor_img3)
                src = str(iboot_out.relative_to(OUT))
            elif name == "DeviceTree.n45ap.img3":
                new_sz = (OUT / "DeviceTree.n45ap.4.1.img3").stat().st_size
                src = "DeviceTree.n45ap.4.1.img3"
            else:
                new_sz = stock_sz
                src = "stock 3.1.3"
            untether_total += new_sz
            nor_entries.append(dict(name=name, stock_bytes=stock_sz, untether_bytes=new_sz, delta=new_sz - stock_sz, source=src))

    # LLB is placed in the LLB/IMG2 slot; remaining manifest images sit in IMG3 chain from ImagesStart..0xFC000
    llb_sz = nor_entries[0]["untether_bytes"]
    non_llb_total = untether_total - llb_sz
    usable_img3_window = NOR_NVRAM_START - NOR_IMAGES_START_EST
    headroom = usable_img3_window - non_llb_total
    assert headroom > 100 * 1024, f"Insufficient NOR headroom before NVRAM (0xFC000): {headroom} B"
    assert untether_total <= stock_total, f"Untethered NOR images larger than stock ({untether_total} > {stock_total})"

    nor_audit = {
        "nor_base": "0x1c000000",
        "nor_total_bytes": NOR_TOTAL_BYTES,
        "nvram_reserved_range": "0x0fc000..0x100000 (16 KiB)",
        "diagnostic_data_range": "0x004000..0x008000 (16 KiB)",
        "stock_all_flash_bytes": stock_total,
        "untether_all_flash_bytes": untether_total,
        "delta_bytes": untether_total - stock_total,
        "non_llb_img3_chain_bytes": non_llb_total,
        "estimated_headroom_before_nvram_bytes": headroom,
        "fits_safely_under_nvram": True,
        "entries": nor_entries,
    }
    (UNTETHER_DIR / "nor-layout-audit.json").write_text(json.dumps(nor_audit, indent=2) + "\n")
    print(
        f"[untether] LLB ({len(llb_img3)} B) + iBoot ({len(iboot_nor_img3)} B) built & Unicorn-verified. "
        f"NOR budget: {untether_total} B vs stock {stock_total} B (delta {untether_total - stock_total:+d} B, "
        f"~{headroom // 1024} KiB free before NVRAM @ 0xFC000)."
    )
    return {
        "llb_img3": str(llb_out.relative_to(OUT)),
        "llb_sha256": digest(llb_out),
        "iboot_img3": str(iboot_out.relative_to(OUT)),
        "iboot_sha256": digest(iboot_out),
        "iboot_ram_dfu": str(iboot_ram_out.relative_to(OUT)),
        "iboot_ram_sha256": digest(iboot_ram_out),
        "iboot_cold_boot_args": UNTETHER_BOOT_ARGS[:-1].decode(),
        "unicorn_checks": {
            "llb_rsa_0x971c_r0": 0,
            "iboot_rsa_0x1975c_r0": 0,
            "iboot_debug_enabled_0x1177a_r0": 1,
            "iboot_virtbase": "0x80000000",
        },
        "nor_audit": "untethered_n45ap/nor-layout-audit.json",
    }


def build_staged_nor_ipsw(use_jb: bool = False) -> Path:
    """Assemble a STAGED NOR-flashing IPSW directory (requires explicit user confirmation to flash)."""
    stage_dir = UNTETHER_DIR / ("custom_ipsw_4.1_n45ap_jb_nor_staging" if use_jb else "custom_ipsw_4.1_n45ap_nor_staging")
    src_ipsw = OUT / ("custom_ipsw_4.1_n45ap_jb" if use_jb else "custom_ipsw_4.1_n45ap")
    if not src_ipsw.is_dir():
        raise FileNotFoundError(f"Missing base custom IPSW directory: {src_ipsw}")
    if stage_dir.exists():
        shutil.rmtree(stage_dir)
    shutil.copytree(src_ipsw, stage_dir)

    flash_dir = stage_dir / "Firmware" / "all_flash" / "all_flash.n45ap.production"
    shutil.copy2(UNTETHER_DIR / "LLB.n45ap.4.1.untether.img3", flash_dir / "LLB.n45ap.RELEASE.img3")
    shutil.copy2(UNTETHER_DIR / "iBoot.n45ap.4.1.untether.img3", flash_dir / "iBoot.n45ap.RELEASE.img3")
    shutil.copy2(OUT / "DeviceTree.n45ap.4.1.img3", flash_dir / "DeviceTree.n45ap.img3")

    assert not list(stage_dir.rglob("*.bbfw")), "Forbidden .bbfw in NOR staging IPSW"
    info_out = subprocess.check_output(
        [str(TOOLS / "idevicerestore"), "--ipsw-info", str(stage_dir)], text=True
    )
    for token in ("Product Version: 4.1", "Build: 8B117", "iPod1,1", "ChipID: 8900", "BoardID: 02", "Model: n45ap"):
        assert token in info_out, info_out
    print(f"[untether] Staged NOR-enabled IPSW (NOT auto-flashed): {stage_dir}")
    return stage_dir


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--jb", action="store_true", help="Also stage NOR-enabled IPSW from the jailbroken RootFS variant")
    args = ap.parse_args()

    meta = build_untethered_bootchain()
    nor_kc = build_norflash_restore_kernel()
    meta["norflash_restore_kernelcache"] = str(nor_kc.relative_to(OUT))
    meta["norflash_restore_kernelcache_sha256"] = digest(nor_kc)
    staged = [str(build_staged_nor_ipsw(use_jb=False).relative_to(OUT))]
    if args.jb or (OUT / "custom_ipsw_4.1_n45ap_jb").is_dir():
        staged.append(str(build_staged_nor_ipsw(use_jb=True).relative_to(OUT)))
    meta["staged_nor_ipsws"] = staged
    (UNTETHER_DIR / "untether-manifest.json").write_text(json.dumps(meta, indent=2) + "\n")
    print("[untether] Wrote out/untethered_n45ap/untether-manifest.json")


if __name__ == "__main__":
    main()

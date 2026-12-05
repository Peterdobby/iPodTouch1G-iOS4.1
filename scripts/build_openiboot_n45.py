#!/usr/bin/env python3
"""Compile iDroid-Project/openiBoot for iPod touch 1G (iPod1,1 / N45AP / S5L8900).

Produces:
  out/untethered_n45ap/openiboot.n45ap.elf
  out/untethered_n45ap/openiboot.n45ap.bin
  out/untethered_n45ap/openiboot.n45ap.img3  (ibec-tagged IMG3, RAM-bootable via irecovery -f + go)

Uses /opt/local/bin/arm-none-eabi-gcc (or arm-none-eabi-gcc in PATH) and packs
the resulting raw ARM binary with build_hybrid_dt.build_img3 so no legacy Python 2
SCons or libelf host tools are needed.
"""

import json
import os
import shutil
import subprocess
from pathlib import Path

from build_hybrid_dt import build_img3
from prepare_n45 import IPSW, OUT, WORK, digest

OIB_REPO = "https://github.com/iDroid-Project/openiBoot.git"
OIB_DIR = WORK / "openiboot"
OIB_BUILD = WORK / "build" / "openiboot_n45"
UNTETHER_DIR = OUT / "untethered_n45ap"

# Exact source order from openiBoot SConstruct + arch-arm + plat-s5l8900 + iPodTouch1G.SConscript
# (entry.sx MUST be first and init.c second, sentinel.c MUST be last per Module.SConscript!)
SOURCES = [
    "arch-arm/entry.sx",
    "init.c",
    "arch-arm/asmhelpers.sx",
    "arch-arm/arm.c",
    # base_src
    "device.c",
    "mtd.c",
    "bdev.c",
    "nand.c",
    "vfl.c",
    "ftl.c",
    "audiohw.c",
    "actions.c",
    "commands.c",
    "framebuffer.c",
    "images.c",
    "malloc.c",
    "nvram.c",
    "openiboot.c",
    "printf.c",
    "scripting.c",
    "sha1.c",
    "stb_image.c",
    "syscfg.c",
    "tasks.c",
    "util.c",
    "aes_wrap.c",
    # plat-s5l8900
    "plat-s5l8900/s5l8900.c",
    "plat-s5l8900/accel.c",
    "plat-s5l8900/aes.c",
    "plat-s5l8900/buttons.c",
    "plat-s5l8900/chipid.c",
    "plat-s5l8900/clock.c",
    "plat-s5l8900/dma.c",
    "plat-s5l8900/event.c",
    "plat-s5l8900/gpio.c",
    "plat-s5l8900/i2c.c",
    "plat-s5l8900/interrupt.c",
    "plat-s5l8900/lcd.c",
    "plat-s5l8900/miu.c",
    "plat-s5l8900/mmu.c",
    "plat-s5l8900/nand.c",
    "plat-s5l8900/ftl.c",
    "plat-s5l8900/pmu.c",
    "plat-s5l8900/power.c",
    "plat-s5l8900/sdio.c",
    "plat-s5l8900/spi.c",
    "plat-s5l8900/timer.c",
    "plat-s5l8900/uart.c",
    "plat-s5l8900/usbphy.c",
    "plat-s5l8900/wdt.c",
    "plat-s5l8900/wlan.c",
    # hfs_src
    "hfs/bdev.c",
    "hfs/btree.c",
    "hfs/catalog.c",
    "hfs/extents.c",
    "hfs/fastunicodecompare.c",
    "hfs/fs.c",
    "hfs/rawfile.c",
    "hfs/utility.c",
    "hfs/volume.c",
    "hfs/xattr.c",
    "hfs/hfscompress.c",
    # iPodTouch1G specific
    "plat-s5l8900/piezo.c",
    "plat-s5l8900/wm8958.c",
    "plat-s5l8900/multitouch-z2.c",
    # modules (acm, usb-synopsys, nor-cfi, menu)
    "acm/acm.c",
    "usb-synopsys/usb.c",
    "nor-cfi/nor.c",
    "menu/menu.c",
    # sentinel MUST be last
    "sentinel.c",
]

INCLUDES = [
    ".",
    "includes",
    "arch-arm/includes",
    "plat-s5l8900/includes",
    "acm/includes",
    "usb-synopsys/includes",
    "nor-cfi/includes",
    "menu/includes",
    "menu",
]

DEFINES = [
    "OPENIBOOT_VERSION=0.3",
    "OPENIBOOT_VERSION_BUILD=n45ap",
    'OPENIBOOT_VERSION_CONFIG=" for iPod Touch 1G"',
    "MACH_ID=3558",
    "CONFIG_ARM",
    "ARM11",
    "CONFIG_S5L8900",
    "CONFIG_IPOD_TOUCH_1G",
]


def find_arm_tool(name: str) -> str:
    for prefix in ("/opt/local/bin/", "/opt/homebrew/bin/", "/usr/local/bin/", ""):
        cand = prefix + name
        if shutil.which(cand):
            return shutil.which(cand)
    raise FileNotFoundError(f"Missing ARM cross-compiler tool: {name}")


def main():
    if not OIB_DIR.is_dir():
        subprocess.run(["git", "clone", "--depth", "1", OIB_REPO, str(OIB_DIR)], check=True)

    gcc = find_arm_tool("arm-none-eabi-gcc")
    objcopy = find_arm_tool("arm-none-eabi-objcopy")

    if OIB_BUILD.exists():
        shutil.rmtree(OIB_BUILD)
    OIB_BUILD.mkdir(parents=True)
    UNTETHER_DIR.mkdir(parents=True, exist_ok=True)

    # Check if menu PNG headers need generation
    menu_img_dir = OIB_DIR / "menu" / "images"
    if menu_img_dir.is_dir():
        for png in sorted(menu_img_dir.glob("*.png")):
            hdr = menu_img_dir / f"{png.stem}PNG.h"
            if not hdr.is_file():
                data = png.read_bytes()
                var = f"data{png.stem}PNG"
                body = ", ".join(f"0x{b:02x}" for b in data)
                hdr.write_text(f"const unsigned char {var}[] = {{{body}}};\n")

    common_flags = [
        "-mcpu=arm1176jzf-s",
        "-mlittle-endian",
        "-mfpu=vfp",
        "-mfloat-abi=soft",
        "-mthumb",
        "-mthumb-interwork",
        "-fPIC",
        "-nostdlib",
        "-O2",
    ]
    inc_flags = [f"-I{OIB_DIR / d}" for d in INCLUDES]
    def_flags = [f"-D{d}" for d in DEFINES]

    objs = []
    for rel in SOURCES:
        src = OIB_DIR / rel
        assert src.is_file(), f"Missing OpeniBoot source: {src}"
        obj = OIB_BUILD / (rel.replace("/", "_") + ".o")
        if src.suffix == ".sx":
            cmd = [gcc, "-x", "assembler-with-cpp", f"-Wa,-I{OIB_DIR}", f"-Wa,-I{OIB_DIR / 'includes'}", *common_flags, *inc_flags, *def_flags, "-c", str(src), "-o", str(obj)]
        else:
            cmd = [
                gcc,
                "-std=gnu89",
                "-fcommon",
                "-fno-builtin",
                "-Wno-implicit-function-declaration",
                "-Wno-int-conversion",
                "-Wno-incompatible-pointer-types",
                "-Wno-address-of-packed-member",
                "-Wno-unused-variable",
                "-Wno-unused-function",
                *common_flags,
                *inc_flags,
                *def_flags,
                "-c",
                str(src),
                "-o",
                str(obj),
            ]
        subprocess.run(cmd, check=True)
        objs.append(str(obj))

    elf_out = UNTETHER_DIR / "openiboot.n45ap.elf"
    bin_out = UNTETHER_DIR / "openiboot.n45ap.bin"
    img3_out = UNTETHER_DIR / "openiboot.n45ap.img3"

    link_cmd = [
        gcc,
        *common_flags,
        "-Wl,-Ttext=0x0",
        "-Wl,--no-warn-rwx-segments",
        "-o",
        str(elf_out),
        *objs,
        "-lgcc",
    ]
    subprocess.run(link_cmd, check=True)
    subprocess.run([objcopy, "-O", "binary", str(elf_out), str(bin_out)], check=True)

    raw_bin = bin_out.read_bytes()
    assert len(raw_bin) > 32 * 1024, f"Unexpectedly small OpeniBoot binary: {len(raw_bin)}"
    tmpl = (OIB_DIR / "mk8900image" / "template-ipt1g.img3").read_bytes()
    img3_bytes = build_img3("ibec", raw_bin, tmpl)
    img3_out.write_bytes(img3_bytes)

    meta = {
        "target": "iPodTouch1G (iPod1,1 / N45AP / S5L8900)",
        "compiler": gcc,
        "elf": str(elf_out.relative_to(OUT)),
        "bin": str(bin_out.relative_to(OUT)),
        "bin_bytes": len(raw_bin),
        "img3": str(img3_out.relative_to(OUT)),
        "img3_bytes": len(img3_bytes),
        "img3_sha256": digest(img3_out),
    }
    (UNTETHER_DIR / "openiboot-manifest.json").write_text(json.dumps(meta, indent=2) + "\n")
    print(f"[openiboot] Compiled {img3_out} ({len(img3_bytes)} B, raw {len(raw_bin)} B, SHA-256: {meta['img3_sha256']})")


if __name__ == "__main__":
    main()

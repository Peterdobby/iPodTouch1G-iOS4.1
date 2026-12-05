#!/usr/bin/env python3
"""Build a hybrid M68AP iOS 4.1 DeviceTree (binary + unencrypted IMG3) into out/."""

import copy
import os
import struct
import sys
import zipfile

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
REPO_ROOT = os.path.dirname(SCRIPT_DIR)
IPSW_DIR = os.environ.get("IPSW_DIR", os.path.join(REPO_ROOT, "ipsw"))
WORK_DIR = os.environ.get("WORK_DIR", os.path.join(REPO_ROOT, "work"))
OUT_DIR = os.environ.get("OUT_DIR", os.path.join(REPO_ROOT, "out"))

sys.path.insert(0, SCRIPT_DIR)
from parse_dt import decode_dt, dump_tree, flatten_tree, node_name

DT_313_PATH = os.path.join(WORK_DIR, "analysis", "DeviceTree_3.1.3_m68ap.bin")
DT_41_PATH = os.path.join(WORK_DIR, "analysis", "DeviceTree_4.1_n82ap.bin")
IPSW_313_PATH = os.path.join(IPSW_DIR, "iPhone1,1_3.1.3_7E18_Restore.ipsw")


def encode_dt(node: dict) -> bytes:
    out = bytearray()

    def write_node(n: dict):
        props = n["props"]
        children = n["children"]
        out.extend(struct.pack("<II", len(props), len(children)))
        keys = sorted(props.keys(), key=lambda k: (0 if k == "name" else 1, k))
        for k in keys:
            val, is_ph = props[k]
            k_bytes = k.encode("latin1")
            if len(k_bytes) > 31:
                raise ValueError(f"Property name too long: {k}")
            out.extend(k_bytes.ljust(32, b"\x00"))
            length_raw = len(val) | (0x80000000 if is_ph else 0)
            out.extend(struct.pack("<I", length_raw))
            out.extend(val)
            pad = (-len(val)) & 3
            if pad:
                out.extend(b"\x00" * pad)
        for ch in children:
            write_node(ch)

    write_node(node)
    return bytes(out)


def find_node(root: dict, target_path: str):
    def walk(n, path=""):
        cur = "/" if not path else path
        if cur == target_path:
            return n
        seen = {}
        for ch in n["children"]:
            nm = node_name(ch)
            if nm in seen:
                seen[nm] += 1
                k = f"{nm}#{seen[nm]}"
            else:
                seen[nm] = 0
                k = nm
            nxt = f"/{k}" if cur == "/" else f"{cur}/{k}"
            res = walk(ch, nxt)
            if res is not None:
                return res
        return None

    return walk(root)


def collect_phandles(root: dict):
    ph_to_path = {}

    def walk(n, path=""):
        cur = "/" if not path else path
        if "AAPL,phandle" in n["props"]:
            ph = struct.unpack("<I", n["props"]["AAPL,phandle"][0])[0]
            if ph in ph_to_path:
                raise ValueError(f"Duplicate AAPL,phandle 0x{ph:08x} at {cur} and {ph_to_path[ph]}")
            ph_to_path[ph] = cur
        seen = {}
        for ch in n["children"]:
            nm = node_name(ch)
            if nm in seen:
                seen[nm] += 1
                k = f"{nm}#{seen[nm]}"
            else:
                seen[nm] = 0
                k = nm
            nxt = f"/{k}" if cur == "/" else f"{cur}/{k}"
            walk(ch, nxt)

    walk(root)
    return ph_to_path


def verify_phandle_refs(root: dict, ph_to_path: dict):
    def walk(n, path=""):
        cur = "/" if not path else path
        for k, (val, _) in n["props"].items():
            if k in ("interrupt-parent", "dma-parent") or k.startswith("function-"):
                if len(val) < 4:
                    raise ValueError(f"{cur}/{k} too short for phandle: {val.hex()}")
                ref = struct.unpack("<I", val[:4])[0]
                if ref not in ph_to_path:
                    raise ValueError(f"Dangling phandle ref {ref:#010x} at {cur}/{k}")
        seen = {}
        for ch in n["children"]:
            nm = node_name(ch)
            if nm in seen:
                seen[nm] += 1
                k = f"{nm}#{seen[nm]}"
            else:
                seen[nm] = 0
                k = nm
            nxt = f"/{k}" if cur == "/" else f"{cur}/{k}"
            walk(ch, nxt)

    walk(root)


def build_img3(ident_str: str, data_bytes: bytes, template_raw: bytes = None) -> bytes:
    """Create an unencrypted IMG3 container (TYPE, DATA, optional VERS/SEPO/BORD)."""
    tags = []
    if template_raw and template_raw[:4] == b"3gmI":
        pos = 20
        while pos + 12 <= len(template_raw):
            t_rev, t_sz, d_sz = struct.unpack("<4sII", template_raw[pos : pos + 12])
            if t_sz < 12:
                break
            t_name = t_rev[::-1].decode("latin1")
            if t_name in ("TYPE", "VERS", "SEPO", "BORD"):
                tags.append((t_name, template_raw[pos + 12 : pos + 12 + d_sz]))
            pos += t_sz

    if not any(t[0] == "TYPE" for t in tags):
        tags.insert(0, ("TYPE", ident_str.encode("latin1")[::-1].ljust(4, b"\x00")[:4]))

    ordered = [t for t in tags if t[0] == "TYPE"]
    ordered.append(("DATA", data_bytes))
    ordered.extend([t for t in tags if t[0] != "TYPE"])

    body = bytearray()
    for t_name, t_data in ordered:
        pad = (-len(t_data)) & 3
        total_sz = 12 + len(t_data) + pad
        body.extend(struct.pack("<4sII", t_name.encode("latin1")[::-1], total_sz, len(t_data)))
        body.extend(t_data)
        if pad:
            body.extend(b"\x00" * pad)

    full_size = 20 + len(body)
    size_no_pack = len(body)
    sig_check = 0
    ident_rev = ident_str.encode("latin1")[::-1]
    header = struct.pack("<4sIII4s", b"3gmI", full_size, size_no_pack, sig_check, ident_rev)
    return header + bytes(body)


def main(board="m68ap", device="iPhone1,1", pmu_bus="i2c0"):
    dt_native_path = os.path.join(WORK_DIR, "analysis", f"DeviceTree_3.1.3_{board}.bin")
    ipsw_native_path = os.path.join(IPSW_DIR, f"{device}_3.1.3_7E18_Restore.ipsw")
    os.makedirs(OUT_DIR, exist_ok=True)
    with open(dt_native_path, "rb") as f:
        t3 = decode_dt(f.read())
    with open(DT_41_PATH, "rb") as f:
        t4 = decode_dt(f.read())

    m3_ph = collect_phandles(t3)
    next_ph = (max(m3_ph.keys()) + 0x1000) & ~0xFFF

    def alloc_ph():
        nonlocal next_ph
        val = next_ph
        next_ph += 0x100
        return struct.pack("<I", val)

    ph_root = t3["props"]["AAPL,phandle"][0]
    ph_vic = find_node(t3, "/arm-io/vic")["props"]["AAPL,phandle"][0]
    ph_dock = find_node(t3, "/dock")["props"]["AAPL,phandle"][0]
    ph_charger = find_node(t3, "/charger")["props"]["AAPL,phandle"][0]

    # 1. Replace /arm-io/usb-otg with /arm-io/usb-complex from 4.1
    arm_io = find_node(t3, "/arm-io")
    usb_complex = copy.deepcopy(find_node(t4, "/arm-io/usb-complex"))
    usb_complex["props"]["AAPL,phandle"] = (alloc_ph(), False)
    usb_complex["props"]["interrupt-parent"] = (ph_vic, False)

    orig_usb_dev = find_node(t4, "/arm-io/usb-complex/usb-device")
    for ch in usb_complex["children"]:
        ch["props"]["AAPL,phandle"] = (alloc_ph(), False)
        ch["props"]["interrupt-parent"] = (ph_vic, False)
        if node_name(ch) == "usb-device":
            ch["props"]["function-dock_parent"] = (
                ph_dock + orig_usb_dev["props"]["function-dock_parent"][0][4:],
                False,
            )
            ch["props"]["function-usb_500_100"] = (
                ph_charger + orig_usb_dev["props"]["function-usb_500_100"][0][4:],
                False,
            )

    new_arm_children = []
    replaced_usb = False
    for ch in arm_io["children"]:
        if node_name(ch) == "usb-otg":
            new_arm_children.append(usb_complex)
            replaced_usb = True
        else:
            new_arm_children.append(ch)
    assert replaced_usb, "Failed to find /arm-io/usb-otg"
    arm_io["children"] = new_arm_children

    # 2. /arm-io/otgphyctrl -> phy-tuning-val
    otgphy = find_node(t3, "/arm-io/otgphyctrl")
    otgphy["props"]["phy-tuning-val"] = (struct.pack("<I", 0), False)

    # 3. /arm-io/uart0/iap -> function-dock_parent
    iap3 = find_node(t3, "/arm-io/uart0/iap")
    iap4 = find_node(t4, "/arm-io/uart0/iap")
    iap3["props"]["function-dock_parent"] = (
        ph_dock + iap4["props"]["function-dock_parent"][0][4:],
        False,
    )

    # 4. /dock -> function-acc_sleep_pwr, function-usb_dock_control, primary-port-id
    dock3 = find_node(t3, "/dock")
    dock4 = find_node(t4, "/dock")
    dock3["props"]["function-acc_sleep_pwr"] = (
        ph_root + dock4["props"]["function-acc_sleep_pwr"][0][4:],
        False,
    )
    dock3["props"]["function-usb_dock_control"] = (
        ph_charger + dock4["props"]["function-usb_dock_control"][0][4:],
        False,
    )
    dock3["props"]["primary-port-id"] = dock4["props"]["primary-port-id"]

    # 5. /arm-io/clcd -> dot-pitch = 163
    clcd3 = find_node(t3, "/arm-io/clcd")
    clcd4 = find_node(t4, "/arm-io/clcd")
    clcd3["props"]["dot-pitch"] = clcd4["props"]["dot-pitch"]

    # 6. /arm-io/i2c0/pmu -> backlight-id, chargetrap-enabled; /charger -> pmu-measured
    pmu3 = find_node(t3, f"/arm-io/{pmu_bus}/pmu")
    pmu4 = find_node(t4, "/arm-io/i2c0/pmu")
    pmu3["props"]["backlight-id"] = pmu4["props"]["backlight-id"]
    pmu3["props"]["chargetrap-enabled"] = pmu4["props"]["chargetrap-enabled"]

    charger3 = find_node(t3, "/charger")
    charger3["props"]["pmu-measured"] = (b"", False)

    # 7. /chosen placeholders
    chosen3 = find_node(t3, "/chosen")
    chosen4 = find_node(t4, "/chosen")
    for pname in ("die-id", "display-rotation", "display-scale", "software-bundle-version"):
        chosen3["props"][pname] = chosen4["props"][pname]
    chosen3["props"]["debug-enabled"] = (struct.pack("<I", 1), False)
    chosen3["props"]["display-scale"] = (struct.pack("<I", 1), False)
    chosen3["props"]["display-rotation"] = (struct.pack("<I", 0), False)

    # 8. /defaults node
    defaults4 = copy.deepcopy(find_node(t4, "/defaults"))
    defaults4["props"]["AAPL,phandle"] = (alloc_ph(), False)
    t3["children"].append(defaults4)

    # 9. /arm-io/flash-controller0/disk -> 31 new 4.1 placeholder properties
    disk3 = find_node(t3, "/arm-io/flash-controller0/disk")
    disk4 = find_node(t4, "/arm-io/flash-controller0/disk")
    added_disk = 0
    for k, v in disk4["props"].items():
        if k not in disk3["props"]:
            disk3["props"][k] = v
            added_disk += 1
    assert added_disk == 31, f"Expected 31 new disk props, got {added_disk}"

    # 10. Add /arm-io/nor-flash/effaceable match node while preserving M68AP raw-device layout
    nor3 = find_node(t3, "/arm-io/nor-flash")
    eff4 = copy.deepcopy(find_node(t4, "/arm-io/spi0/nor-flash/effaceable"))
    eff4["props"]["AAPL,phandle"] = (alloc_ph(), False)
    nor3["children"].append(eff4)

    hybrid_bin = encode_dt(t3)
    decoded = decode_dt(hybrid_bin)
    ph_map = collect_phandles(decoded)
    verify_phandle_refs(decoded, ph_map)

    bin_out = os.path.join(OUT_DIR, f"DeviceTree.{board}.4.1.bin")
    with open(bin_out, "wb") as f:
        f.write(hybrid_bin)

    txt_out = os.path.join(OUT_DIR, f"DeviceTree.{board}.4.1.txt")
    with open(txt_out, "w") as f:
        f.write("\n".join(dump_tree(decoded)) + "\n")

    with zipfile.ZipFile(ipsw_native_path) as z:
        dt_template = z.read(f"Firmware/all_flash/all_flash.{board}.production/DeviceTree.{board}.img3")

    img3_bytes = build_img3("dtre", hybrid_bin, dt_template)
    img3_out = os.path.join(OUT_DIR, f"DeviceTree.{board}.4.1.img3")
    with open(img3_out, "wb") as f:
        f.write(img3_bytes)

    flat = flatten_tree(decoded)
    print(f"Built hybrid DeviceTree: {len(hybrid_bin)} B bin, {len(img3_bytes)} B img3 -> {OUT_DIR}")
    print(f"Total nodes: {len(flat)}, unique phandles: {len(ph_map)}, all phandle refs valid!")


if __name__ == "__main__":
    main()

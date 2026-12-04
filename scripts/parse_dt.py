#!/usr/bin/env python3
"""Decode and diff Apple binary DeviceTrees (3.1.3 M68AP vs 4.1 N82AP)."""

import os
import struct

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
REPO_ROOT = os.path.dirname(SCRIPT_DIR)
WORK_DIR = os.environ.get("WORK_DIR", os.path.join(REPO_ROOT, "work"))
DIR = os.path.join(WORK_DIR, "analysis")


def decode_dt(data: bytes):
    pos = 0

    def read_node():
        nonlocal pos
        if pos + 8 > len(data):
            raise ValueError(f"Unexpected EOF at {pos}")
        n_props, n_children = struct.unpack_from("<II", data, pos)
        pos += 8
        props = {}
        for _ in range(n_props):
            if pos + 36 > len(data):
                raise ValueError(f"Unexpected EOF in prop at {pos}")
            raw_name = data[pos : pos + 32]
            name = raw_name.split(b"\x00", 1)[0].decode("latin1")
            length_raw = struct.unpack_from("<I", data, pos + 32)[0]
            pos += 36
            is_placeholder = bool(length_raw & 0x80000000)
            length = length_raw & 0x7FFFFFFF
            val = data[pos : pos + length]
            aligned = (length + 3) & ~3
            pos += aligned
            props[name] = (val, is_placeholder)
        children = []
        for _ in range(n_children):
            children.append(read_node())
        return {"props": props, "children": children}

    root = read_node()
    if pos != len(data):
        raise ValueError(f"Did not consume exact DeviceTree: pos={pos} != len={len(data)}")
    return root


def format_val(val: bytes, is_placeholder: bool = False) -> str:
    prefix = "[placeholder] " if is_placeholder else ""
    if len(val) == 0:
        return f"{prefix}<empty>"
    if val[-1:] == b"\x00" and all(32 <= b < 127 or b == 0 for b in val):
        parts = [p.decode("latin1") for p in val[:-1].split(b"\x00")]
        if all(len(p) > 0 for p in parts) or len(parts) == 1:
            return prefix + ", ".join(repr(p) for p in parts)
    if len(val) == 4:
        u32 = struct.unpack("<I", val)[0]
        return f"{prefix}0x{u32:08x} ({u32})"
    if len(val) == 8:
        a, b = struct.unpack("<II", val)
        return f"{prefix}<0x{a:08x} 0x{b:08x}>"
    if len(val) <= 64 and len(val) % 4 == 0:
        ints = struct.unpack(f"<{len(val)//4}I", val)
        return f"{prefix}<" + " ".join(f"0x{x:08x}" for x in ints) + ">"
    return f"{prefix}bytes({len(val)}): {val[:32].hex()}" + ("..." if len(val) > 32 else "")


def node_name(node) -> str:
    if "name" in node["props"]:
        v, _ = node["props"]["name"]
        return v.split(b"\x00", 1)[0].decode("latin1")
    return "<unnamed>"


def flatten_tree(node, path="", out=None):
    if out is None:
        out = {}
    cur_path = path if path else "/"
    out[cur_path] = node["props"]
    seen = {}
    for ch in node["children"]:
        nm = node_name(ch)
        if nm in seen:
            seen[nm] += 1
            ch_key = f"{nm}#{seen[nm]}"
        else:
            seen[nm] = 0
            ch_key = nm
        next_path = f"/{ch_key}" if cur_path == "/" else f"{cur_path}/{ch_key}"
        flatten_tree(ch, next_path, out)
    return out


def dump_tree(node, indent=0, lines=None):
    if lines is None:
        lines = []
    nm = node_name(node)
    lines.append("  " * indent + f"+ {nm}")
    for k in sorted(node["props"]):
        v, ph = node["props"][k]
        lines.append("  " * (indent + 1) + f"{k} = {format_val(v, ph)}")
    for ch in node["children"]:
        dump_tree(ch, indent + 1, lines)
    return lines


def main():
    with open(os.path.join(DIR, "DeviceTree_3.1.3_m68ap.bin"), "rb") as f:
        d3 = f.read()
    with open(os.path.join(DIR, "DeviceTree_4.1_n82ap.bin"), "rb") as f:
        d4 = f.read()

    t3 = decode_dt(d3)
    t4 = decode_dt(d4)
    print(f"Parsed DeviceTree 3.1.3 ({len(d3)} B) and 4.1 ({len(d4)} B) to exact EOF!")

    with open(os.path.join(DIR, "dt_3.1.3_m68ap.txt"), "w") as f:
        f.write("\n".join(dump_tree(t3)) + "\n")
    with open(os.path.join(DIR, "dt_4.1_n82ap.txt"), "w") as f:
        f.write("\n".join(dump_tree(t4)) + "\n")

    f3 = flatten_tree(t3)
    f4 = flatten_tree(t4)

    only3 = sorted(set(f3) - set(f4))
    only4 = sorted(set(f4) - set(f3))
    both = sorted(set(f3) & set(f4))

    diff_lines = []
    diff_lines.append(f"3.1.3 M68AP nodes: {len(f3)}")
    diff_lines.append(f"4.1   N82AP nodes: {len(f4)}")
    diff_lines.append(f"Shared node paths: {len(both)}\n")

    diff_lines.append("=== NODES ONLY IN 3.1.3 M68AP ===")
    for p in only3:
        diff_lines.append(f"- {p}")
        for k in sorted(f3[p]):
            v, ph = f3[p][k]
            diff_lines.append(f"    {k} = {format_val(v, ph)}")

    diff_lines.append("\n=== NODES ONLY IN 4.1 N82AP ===")
    for p in only4:
        diff_lines.append(f"+ {p}")
        for k in sorted(f4[p]):
            v, ph = f4[p][k]
            diff_lines.append(f"    {k} = {format_val(v, ph)}")

    diff_lines.append("\n=== PROPERTY DIFFS IN SHARED NODES ===")
    for p in both:
        p3 = f3[p]
        p4 = f4[p]
        k_only3 = sorted(set(p3) - set(p4))
        k_only4 = sorted(set(p4) - set(p3))
        k_changed = [k for k in sorted(set(p3) & set(p4)) if p3[k] != p4[k]]
        if k_only3 or k_only4 or k_changed:
            diff_lines.append(f"* {p}")
            for k in k_only3:
                diff_lines.append(f"    [- 3.1.3] {k} = {format_val(*p3[k])}")
            for k in k_only4:
                diff_lines.append(f"    [+ 4.1  ] {k} = {format_val(*p4[k])}")
            for k in k_changed:
                diff_lines.append(f"    [~ 3.1.3] {k} = {format_val(*p3[k])}")
                diff_lines.append(f"    [~ 4.1  ] {k} = {format_val(*p4[k])}")

    diff_path = os.path.join(DIR, "dt_diff.txt")
    with open(diff_path, "w") as f:
        f.write("\n".join(diff_lines) + "\n")
    print("Wrote dt_3.1.3_m68ap.txt, dt_4.1_n82ap.txt, dt_diff.txt")
    print(f"Only 3.1.3 nodes ({len(only3)}):", only3)
    print(f"Only 4.1 nodes ({len(only4)}):", only4)


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""Parse Mach-O segments and __PRELINK_INFO kexts from 3.1.3 and 4.1 kernelcaches."""

import os
import re
import struct
import xml.etree.ElementTree as ET

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
REPO_ROOT = os.path.dirname(SCRIPT_DIR)
WORK_DIR = os.environ.get("WORK_DIR", os.path.join(REPO_ROOT, "work"))
DIR = os.path.join(WORK_DIR, "analysis")
KC_313 = os.path.join(DIR, "kernelcache_3.1.3_m68ap.macho")
KC_41 = os.path.join(DIR, "kernelcache_4.1_n82ap.macho")


def parse_macho_segments(data: bytes):
    magic, _cputype, _cpusubtype, _filetype, ncmds, _sizeofcmds, _flags = struct.unpack("<7I", data[:28])
    if magic != 0xFEEDFACE:
        raise ValueError(f"Bad Mach-O magic: {magic:#x}")
    pos = 28
    segments = []
    for _ in range(ncmds):
        cmd, cmdsize = struct.unpack("<II", data[pos : pos + 8])
        if cmd == 1:
            segname = data[pos + 8 : pos + 24].split(b"\x00", 1)[0].decode("latin1")
            vmaddr, vmsize, fileoff, filesize, _maxprot, _initprot, nsects, _segflags = struct.unpack(
                "<8I", data[pos + 24 : pos + 56]
            )
            sects = []
            spos = pos + 56
            for _ in range(nsects):
                sectname = data[spos : spos + 16].split(b"\x00", 1)[0].decode("latin1")
                s_segname = data[spos + 16 : spos + 32].split(b"\x00", 1)[0].decode("latin1")
                addr, size, offset, _align, _reloff, _nreloc, _sflags, _r1, _r2 = struct.unpack(
                    "<9I", data[spos + 32 : spos + 68]
                )
                sects.append(
                    {
                        "sectname": sectname,
                        "segname": s_segname,
                        "addr": addr,
                        "size": size,
                        "offset": offset,
                    }
                )
                spos += 68
            segments.append(
                {
                    "segname": segname,
                    "vmaddr": vmaddr,
                    "vmsize": vmsize,
                    "fileoff": fileoff,
                    "filesize": filesize,
                    "sections": sects,
                }
            )
        pos += cmdsize
    return segments


def _parse_cf_xml(elem, id_map):
    tag = elem.tag
    if "IDREF" in elem.attrib:
        return id_map.get(elem.attrib["IDREF"])
    if tag == "dict":
        res = {}
        if "ID" in elem.attrib:
            id_map[elem.attrib["ID"]] = res
        children = list(elem)
        for i in range(0, len(children), 2):
            k = children[i].text or ""
            v = _parse_cf_xml(children[i + 1], id_map)
            res[k] = v
        return res
    if tag == "array":
        res = []
        if "ID" in elem.attrib:
            id_map[elem.attrib["ID"]] = res
        for c in elem:
            res.append(_parse_cf_xml(c, id_map))
        return res
    if tag == "string":
        val = elem.text or ""
    elif tag == "integer":
        txt = (elem.text or "0").strip()
        val = int(txt, 16) if txt.startswith("0x") else int(txt)
    elif tag == "real":
        val = float((elem.text or "0").strip())
    elif tag == "true":
        val = True
    elif tag == "false":
        val = False
    elif tag == "data":
        val = (elem.text or "").strip()
    else:
        val = elem.text
    if "ID" in elem.attrib:
        id_map[elem.attrib["ID"]] = val
    return val


def extract_prelink_info(data: bytes, segments):
    for seg in segments:
        if seg["segname"] == "__PRELINK_INFO":
            for sect in seg["sections"]:
                if sect["sectname"] == "__info":
                    raw = data[sect["offset"] : sect["offset"] + sect["size"]]
                    raw = raw.split(b"\x00", 1)[0].decode("utf-8", errors="replace")
                    root = ET.fromstring(raw)
                    return _parse_cf_xml(root, {})
    raise ValueError("__PRELINK_INFO/__info not found")


def summarize_kexts(plist_obj):
    if isinstance(plist_obj, dict) and "_PrelinkInfoDictionary" in plist_obj:
        items = plist_obj["_PrelinkInfoDictionary"]
    elif isinstance(plist_obj, list):
        items = plist_obj
    else:
        raise ValueError(f"Unexpected prelink plist type: {type(plist_obj)}")

    kexts = {}
    for k in items:
        bid = k.get("CFBundleIdentifier", "<unknown>")
        ver = k.get("CFBundleVersion", "")
        pers = k.get("IOKitPersonalities", {}) or {}
        matches = []
        for pname, pval in pers.items():
            if not isinstance(pval, dict):
                continue
            prov = pval.get("IOProviderClass", "")
            nm = pval.get("IONameMatch", "")
            cls = pval.get("IOClass", "")
            matches.append(f"{pname}: IOClass={cls}, IOProviderClass={prov}, IONameMatch={nm}")
        kexts[bid] = {
            "version": ver,
            "executable": k.get("CFBundleExecutable", ""),
            "matches": matches,
            "raw": k,
        }
    return kexts


def inspect_kernel(label: str, path: str):
    with open(path, "rb") as f:
        data = f.read()
    segs = parse_macho_segments(data)
    print(f"\n=== {label} ({path}) ===")
    for s in segs:
        print(
            f"  SEG {s['segname']:16s} vmaddr={s['vmaddr']:#010x} "
            f"vmsize={s['vmsize']:#010x} fileoff={s['fileoff']:#010x} filesz={s['filesize']:#010x}"
        )
    for m in re.findall(rb"Darwin Kernel Version[^\x00\n]{0,160}", data)[:3]:
        print("  Version:", m.decode("latin1", errors="replace"))
    prelink = extract_prelink_info(data, segs)
    kexts = summarize_kexts(prelink)
    print(f"  Total kexts: {len(kexts)}")
    return kexts


def main():
    k313 = inspect_kernel("3.1.3 M68AP", KC_313)
    k41 = inspect_kernel("4.1 N82AP", KC_41)

    only_313 = sorted(set(k313) - set(k41))
    only_41 = sorted(set(k41) - set(k313))
    both = sorted(set(k313) & set(k41))

    out_path = os.path.join(DIR, "kernel_kext_diff.txt")
    with open(out_path, "w") as out:
        out.write(f"3.1.3 M68AP kexts: {len(k313)}\n")
        out.write(f"4.1   N82AP kexts: {len(k41)}\n")
        out.write(f"Shared bundle IDs: {len(both)}\n\n")

        out.write("=== ONLY IN 3.1.3 M68AP (REMOVED/RENAMED IN 4.1) ===\n")
        for bid in only_313:
            info = k313[bid]
            out.write(f"- {bid} ({info['version']})\n")
            for m in info["matches"]:
                out.write(f"    {m}\n")

        out.write("\n=== ONLY IN 4.1 N82AP (ADDED/RENAMED IN 4.1) ===\n")
        for bid in only_41:
            info = k41[bid]
            out.write(f"- {bid} ({info['version']})\n")
            for m in info["matches"]:
                out.write(f"    {m}\n")

        out.write("\n=== SHARED BUNDLE IDS (COMPARE IONameMatch / VERSIONS) ===\n")
        for bid in both:
            i3 = k313[bid]
            i4 = k41[bid]
            out.write(f"- {bid}: 3.1.3={i3['version']} -> 4.1={i4['version']}\n")
            m3 = set(i3["matches"])
            m4 = set(i4["matches"])
            if m3 != m4:
                for m in sorted(m3 - m4):
                    out.write(f"    [3.1.3 only] {m}\n")
                for m in sorted(m4 - m3):
                    out.write(f"    [4.1   only] {m}\n")
            else:
                for m in sorted(m4):
                    out.write(f"    [same]       {m}\n")

    print(f"\nWrote {out_path}")
    print(f"Only in 3.1.3 ({len(only_313)}):", only_313)
    print(f"Only in 4.1 ({len(only_41)}):", only_41)


if __name__ == "__main__":
    main()

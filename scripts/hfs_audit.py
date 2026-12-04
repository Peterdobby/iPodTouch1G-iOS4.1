#!/usr/bin/env python3
"""Pure-Python UDIF (blkx) + HFS+/HFSX reader to audit RootFS and Ramdisk volumes."""

import bisect
import os
import plistlib
import struct
import zlib

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
REPO_ROOT = os.path.dirname(SCRIPT_DIR)
WORK_DIR = os.environ.get("WORK_DIR", os.path.join(REPO_ROOT, "work"))
BUILD_DIR = os.path.join(WORK_DIR, "build")


class UdifPartitionReader:
    """Random-access reader over the Apple_HFSX partition inside a UDIF DMG."""

    def __init__(self, dmg_path: str):
        self.f = open(dmg_path, "rb")
        self.f.seek(-512, 2)
        koly = self.f.read(512)
        assert koly[:4] == b"koly"
        self.data_fork_off = struct.unpack(">Q", koly[24:32])[0]
        xml_off, xml_len = struct.unpack(">QQ", koly[216:232])
        self.f.seek(xml_off)
        pl = plistlib.loads(self.f.read(xml_len))

        target = None
        for b in pl["resource-fork"]["blkx"]:
            if "HFS" in b["Name"] or len(b["Data"]) > 1000:
                target = b["Data"]
                break
        assert target is not None, "No HFS blkx partition found"

        _sector_off, num_sectors = struct.unpack(">QQ", target[12:28])
        nchunks = struct.unpack(">I", target[200:204])[0]
        self.chunks = []
        self.starts = []
        for i in range(nchunks):
            ctype, _, sec_num, sec_cnt, comp_off, comp_len = struct.unpack(
                ">IIQQQQ", target[204 + i * 40 : 204 + (i + 1) * 40]
            )
            if ctype in (0x7FFFFFFE, 0xFFFFFFFF) or sec_cnt == 0:
                continue
            byte_start = sec_num * 512
            byte_len = sec_cnt * 512
            self.starts.append(byte_start)
            self.chunks.append((ctype, byte_start, byte_len, self.data_fork_off + comp_off, comp_len))
        self.total_size = num_sectors * 512
        self._cache = {}

    def _read_chunk(self, idx: int) -> bytes:
        if idx in self._cache:
            return self._cache[idx]
        ctype, _, byte_len, file_off, comp_len = self.chunks[idx]
        if ctype in (0x0, 0x2):
            data = b"\x00" * byte_len
        elif ctype == 0x1:
            self.f.seek(file_off)
            data = self.f.read(comp_len)
        elif ctype == 0x80000005:
            self.f.seek(file_off)
            data = zlib.decompress(self.f.read(comp_len))
        else:
            raise ValueError(f"Unsupported UDIF chunk type: {ctype:#x}")
        if len(self._cache) > 64:
            self._cache.clear()
        self._cache[idx] = data
        return data

    def read_at(self, offset: int, size: int) -> bytes:
        out = bytearray()
        pos = offset
        rem = size
        while rem > 0:
            idx = bisect.bisect_right(self.starts, pos) - 1
            if idx < 0 or idx >= len(self.chunks):
                raise EOFError(f"Offset {pos} out of bounds")
            _, cstart, clen, _, _ = self.chunks[idx]
            if pos >= cstart + clen:
                raise EOFError(f"Gap at offset {pos}")
            cdata = self._read_chunk(idx)
            in_chunk = pos - cstart
            take = min(rem, clen - in_chunk)
            out.extend(cdata[in_chunk : in_chunk + take])
            pos += take
            rem -= take
        return bytes(out)

    def close(self):
        self.f.close()


class RawFileReader:
    def __init__(self, path: str):
        self.f = open(path, "rb")

    def read_at(self, offset: int, size: int) -> bytes:
        self.f.seek(offset)
        return self.f.read(size)

    def close(self):
        self.f.close()


class HfsPlusVolume:
    def __init__(self, reader):
        self.r = reader
        vh = self.r.read_at(0x400, 512)
        sig = vh[:2]
        assert sig in (b"H+", b"HX"), f"Bad HFS+ sig: {sig!r}"
        self.block_size = struct.unpack(">I", vh[40:44])[0]
        self.extents_fork = self._parse_fork(vh[192:272])
        self.catalog_fork = self._parse_fork(vh[272:352])
        self._ext_map = None

        hdr_node = self.read_fork(self.catalog_fork, 0, 512, file_id=4)
        self.cat_node_size, self.cat_root_node = struct.unpack(">HI", hdr_node[32:38])
        hdr_node = self.read_fork(self.catalog_fork, 0, self.cat_node_size, file_id=4)
        self.cat_root_node = struct.unpack(">I", hdr_node[16:20])[0]

    @staticmethod
    def _parse_fork(buf: bytes):
        logical_size, _clump_size, total_blocks = struct.unpack(">QII", buf[:16])
        extents = []
        for i in range(8):
            sb, bc = struct.unpack(">II", buf[16 + i * 8 : 24 + i * 8])
            if bc > 0:
                extents.append((sb, bc))
        return {"size": logical_size, "blocks": total_blocks, "extents": extents}

    def _get_overflow_extents(self, file_id: int, start_fabn: int):
        if self._ext_map is None:
            self._ext_map = {}
            hdr = self.read_fork(self.extents_fork, 0, 512, file_id=3, allow_overflow=False)
            nsz = struct.unpack(">H", hdr[32:34])[0]
            if nsz == 0:
                return []
            total_nodes = struct.unpack(">I", hdr[36:40])[0]
            for nid in range(1, total_nodes):
                node = self.read_fork(self.extents_fork, nid * nsz, nsz, file_id=3, allow_overflow=False)
                kind = struct.unpack("b", node[8:9])[0]
                if kind != -1:
                    continue
                nrecs = struct.unpack(">H", node[10:12])[0]
                for ri in range(nrecs):
                    off = struct.unpack(">H", node[nsz - (ri + 1) * 2 : nsz - ri * 2])[0]
                    klen, ftype, _, fid, sblk = struct.unpack(">HBBII", node[off : off + 12])
                    rec_off = off + 2 + klen
                    exts = []
                    for i in range(8):
                        sb, bc = struct.unpack(">II", node[rec_off + i * 8 : rec_off + (i + 1) * 8])
                        if bc > 0:
                            exts.append((sb, bc))
                    if ftype == 0:
                        self._ext_map[(fid, sblk)] = exts
        return self._ext_map.get((file_id, start_fabn), [])

    def read_fork(self, fork: dict, offset: int, size: int, file_id: int = 0, allow_overflow: bool = True) -> bytes:
        size = min(size, max(0, fork["size"] - offset))
        if size == 0:
            return b""
        extents = list(fork["extents"])
        covered_blocks = sum(bc for _, bc in extents)
        if allow_overflow and covered_blocks < fork["blocks"] and file_id:
            while covered_blocks < fork["blocks"]:
                more = self._get_overflow_extents(file_id, covered_blocks)
                if not more:
                    break
                extents.extend(more)
                covered_blocks += sum(bc for _, bc in more)

        out = bytearray()
        cur_logical = 0
        want_start = offset
        want_end = offset + size
        for sb, bc in extents:
            ext_bytes = bc * self.block_size
            ext_end = cur_logical + ext_bytes
            if ext_end > want_start and cur_logical < want_end:
                rel_start = max(0, want_start - cur_logical)
                rel_end = min(ext_bytes, want_end - cur_logical)
                out.extend(self.r.read_at(sb * self.block_size + rel_start, rel_end - rel_start))
            cur_logical = ext_end
            if cur_logical >= want_end:
                break
        return bytes(out)

    def _iter_leaf_nodes(self):
        nid = self.cat_root_node
        while nid != 0:
            node = self.read_fork(self.catalog_fork, nid * self.cat_node_size, self.cat_node_size, file_id=4)
            kind = struct.unpack("b", node[8:9])[0]
            if kind == -1:
                break
            elif kind == 0:
                off = struct.unpack(">H", node[self.cat_node_size - 2 : self.cat_node_size])[0]
                klen = struct.unpack(">H", node[off : off + 2])[0]
                nid = struct.unpack(">I", node[off + 2 + klen : off + 6 + klen])[0]
            else:
                raise ValueError(f"Unexpected B-tree node kind: {kind}")

        while nid != 0:
            node = self.read_fork(self.catalog_fork, nid * self.cat_node_size, self.cat_node_size, file_id=4)
            flink, _, kind, _, nrecs = struct.unpack(">IIbBH", node[:12])
            assert kind == -1
            for ri in range(nrecs):
                off = struct.unpack(">H", node[self.cat_node_size - (ri + 1) * 2 : self.cat_node_size - ri * 2])[0]
                klen = struct.unpack(">H", node[off : off + 2])[0]
                parent_id = struct.unpack(">I", node[off + 2 : off + 6])[0]
                name_chars = struct.unpack(">H", node[off + 6 : off + 8])[0]
                name = node[off + 8 : off + 8 + name_chars * 2].decode("utf-16-be", errors="replace")
                rec_off = off + 2 + klen
                rec_type = struct.unpack(">H", node[rec_off : rec_off + 2])[0]
                yield parent_id, name, rec_type, node[rec_off:]
            nid = flink

    def build_index(self):
        """Index all catalog records by parent_id."""
        by_parent = {}
        for parent_id, name, rec_type, rec in self._iter_leaf_nodes():
            if rec_type == 1:
                cnid = struct.unpack(">I", rec[8:12])[0]
                by_parent.setdefault(parent_id, {})[name] = ("dir", cnid, None)
            elif rec_type == 2:
                cnid = struct.unpack(">I", rec[8:12])[0]
                mode = struct.unpack(">H", rec[48:50])[0]
                is_link = (mode & 0xF000) == 0xA000
                data_fork = self._parse_fork(rec[88:168])
                by_parent.setdefault(parent_id, {})[name] = ("link" if is_link else "file", cnid, data_fork)
        self.by_parent = by_parent

    def resolve(self, path: str):
        parts = [p for p in path.split("/") if p]
        cur_cnid = 2
        entry = ("dir", 2, None)
        for p in parts:
            children = self.by_parent.get(cur_cnid, {})
            if p not in children:
                return None
            entry = children[p]
            cur_cnid = entry[1]
        return entry

    def list_dir(self, path: str):
        e = self.resolve(path)
        if not e or e[0] != "dir":
            return None
        return sorted(self.by_parent.get(e[1], {}).items())

    def read_file(self, path: str) -> bytes:
        e = self.resolve(path)
        if not e or e[0] not in ("file", "link"):
            raise FileNotFoundError(path)
        _, cnid, fork = e
        return self.read_fork(fork, 0, fork["size"], file_id=cnid)

    def walk_dir(self, path: str):
        e = self.resolve(path)
        if not e or e[0] != "dir":
            return
        for name, (kind, cnid, fork) in sorted(self.by_parent.get(e[1], {}).items()):
            sub = f"{path.rstrip('/')}/{name}"
            yield sub, kind, cnid, fork
            if kind == "dir":
                yield from self.walk_dir(sub)


def audit_volume(label: str, vol: HfsPlusVolume):
    print(f"\n==================== {label} ====================")
    for check_dir in [
        "/usr/share/firmware",
        "/System/Library/Caches/com.apple.kernelcaches",
        "/System/Library/CoreServices/SpringBoard.app",
        "/System/Library/LaunchDaemons",
        "/usr/local/standalone/firmware",
    ]:
        items = vol.list_dir(check_dir)
        if items is None:
            print(f"  {check_dir}: <NOT FOUND>")
            continue
        if check_dir == "/usr/share/firmware":
            print(f"  {check_dir} (recursive):")
            for sub, kind, _, fork in vol.walk_dir(check_dir):
                sz = fork["size"] if fork else 0
                print(f"    [{kind:4s}] {sub} ({sz} B)")
        elif check_dir == "/System/Library/CoreServices/SpringBoard.app":
            plists = [n for n, _ in items if n.endswith(".plist") and ("AP" in n or "Info" in n or "iPhone" in n)]
            print(f"  {check_dir}: total={len(items)}, device/info plists={plists}")
        elif check_dir == "/System/Library/LaunchDaemons":
            names = [n for n, _ in items]
            print(f"  {check_dir} ({len(names)}): {', '.join(names[:15])}...")
        else:
            print(f"  {check_dir}: {[(n, k, f['size'] if f else 0) for n, (k, _, f) in items]}")


def main():
    r3 = UdifPartitionReader(os.path.join(BUILD_DIR, "rootfs_3.1.3_decrypted.dmg"))
    v3 = HfsPlusVolume(r3)
    v3.build_index()

    r4 = UdifPartitionReader(os.path.join(BUILD_DIR, "rootfs_4.1_decrypted.dmg"))
    v4 = HfsPlusVolume(r4)
    v4.build_index()

    rrd = RawFileReader(os.path.join(BUILD_DIR, "ramdisk_4.1_restore.dmg"))
    vrd = HfsPlusVolume(rrd)
    vrd.build_index()

    audit_volume("3.1.3 M68AP RootFS", v3)
    audit_volume("4.1 N82AP RootFS", v4)

    print("\n==================== 4.1 Restore Ramdisk ====================")
    for d in ["/usr/local/bin", "/sbin", "/usr/sbin", "/usr/bin", "/System/Library/LaunchDaemons"]:
        items = vrd.list_dir(d)
        print(f"  {d}: {[n for n, _ in items] if items else None}")


if __name__ == "__main__":
    main()

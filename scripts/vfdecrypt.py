#!/usr/bin/env python3
"""Pure-Python Apple encrcdsa v2 DMG decryptor (vfdecrypt equivalent)."""

import hashlib
import hmac
import struct
from Crypto.Cipher import AES


def decrypt_encrcdsa_stream(fin, fout, key_hex: str) -> int:
    key_bytes = bytes.fromhex(key_hex.strip())
    if len(key_bytes) != 36:
        raise ValueError(f"Expected 36-byte (72 hex chars) key, got {len(key_bytes)} bytes")
    aes_key = key_bytes[:16]
    hmac_key = key_bytes[16:36]

    hdr = fin.read(0x50)
    if hdr[:8] != b"encrcdsa":
        raise ValueError(f"Unexpected DMG magic: {hdr[:8]!r}")
    version = struct.unpack(">I", hdr[8:12])[0]
    if version != 2:
        raise ValueError(f"Unsupported encrcdsa version: {version}")
    blocksize = struct.unpack(">I", hdr[0x34:0x38])[0]
    datasize, dataoffset = struct.unpack(">QQ", hdr[0x38:0x48])

    skip = dataoffset - len(hdr)
    while skip > 0:
        chunk = fin.read(min(skip, 1024 * 1024))
        if not chunk:
            raise ValueError("Unexpected EOF seeking to dataoffset")
        skip -= len(chunk)

    remaining = datasize
    chunk_idx = 0
    total_written = 0
    while remaining > 0:
        to_read = min(blocksize, remaining)
        enc_block = fin.read(to_read)
        if len(enc_block) != to_read:
            raise ValueError(f"Short read at chunk {chunk_idx}: {len(enc_block)} != {to_read}")
        iv = hmac.new(hmac_key, struct.pack(">I", chunk_idx), hashlib.sha1).digest()[:16]
        aligned = to_read - (to_read % 16)
        dec = AES.new(aes_key, AES.MODE_CBC, iv).decrypt(enc_block[:aligned]) if aligned else b""
        if aligned < to_read:
            dec += enc_block[aligned:]
        fout.write(dec)
        total_written += len(dec)
        remaining -= to_read
        chunk_idx += 1

    return total_written

#!/usr/bin/env python3
"""Verified firmware inputs for N45AP. Reuses upstream IMG3/LZSS/DMG readers."""
import hashlib
import json
import os
from pathlib import Path
import shutil
import ssl
import subprocess
import urllib.request
import urllib.parse
import zipfile
from unpack_ipsw import TARGETS, parse_img3_data, decrypt_aes_cbc, decompress_complzss
from vfdecrypt import decrypt_encrcdsa_stream
from decrypt_and_audit_fs import verify_udif

ROOT = Path(__file__).resolve().parents[1]
IPSW = Path(os.environ.get('IPSW_DIR', ROOT/'ipsw'))
WORK = Path(os.environ.get('WORK_DIR', ROOT/'work'))
OUT = Path(os.environ.get('OUT_DIR', ROOT/'out'))
TOOLS = Path(os.environ.get('TOOLS_DIR', ROOT/'tools/macos'))
A = WORK/'analysis'
B = WORK/'build'
SPECS = [('iPod1,1','7E18','3.1.3'),('iPhone1,2','8B117','4.1'),('iPod2,1','8B117','4.1')]

def _ssl_context():
    try:
        import certifi  # type: ignore
        return ssl.create_default_context(cafile=certifi.where())
    except Exception:
        return ssl.create_default_context()

def fetch_bytes(url: str) -> bytes:
    curl = shutil.which('curl')
    if curl:
        res = subprocess.run([curl, '-fsSL', '--retry', '3', '--retry-delay', '2', url], check=True, capture_output=True)
        return res.stdout
    with urllib.request.urlopen(url, context=_ssl_context()) as r:
        return r.read()

def download_file(url: str, dst: Path) -> None:
    dst.parent.mkdir(parents=True, exist_ok=True)
    tmp = dst.with_suffix(dst.suffix + '.partial')
    curl = shutil.which('curl')
    try:
        if curl:
            subprocess.run([curl, '-fSL', '--retry', '3', '--retry-delay', '2', '-o', str(tmp), url], check=True)
        else:
            with urllib.request.urlopen(url, context=_ssl_context()) as r, open(tmp, 'wb') as out:
                shutil.copyfileobj(r, out)
        tmp.replace(dst)
    except Exception:
        if tmp.exists():
            tmp.unlink()
        raise

def digest(path, alg='sha256'):
    h = hashlib.new(alg)
    with open(path,'rb') as f:
        for chunk in iter(lambda:f.read(1<<20), b''): h.update(chunk)
    return h.hexdigest()

def keys(device, build):
    return {x['image']:x for x in json.loads((ROOT/f'profiles/{device}_{build}.keys.json').read_text())['keys']}

def inputs():
    IPSW.mkdir(exist_ok=True, parents=True)
    records=[]
    for device, build, version in SPECS:
        p=IPSW/f'{device}_{version}_{build}_Restore.ipsw'
        meta_path=ROOT/f'profiles/{device}_{build}.download.json'
        if not meta_path.exists():
            meta=json.loads(fetch_bytes(f'https://api.ipsw.me/v4/device/{device}?type=ipsw'))
            fw=next((x for x in meta['firmwares'] if x['buildid']==build), None)
            if fw is None:
                if not p.exists(): raise FileNotFoundError(f'User-supplied paid firmware required: {p}')
                fw=dict(url=None, filesize=p.stat().st_size, sha1sum=digest(p,'sha1'), provenance='User supplied; API has no record. Local hash pins this input.')
            if fw['url'] and urllib.parse.urlparse(fw['url']).hostname not in ('appldnld.apple.com','secure-appldnld.apple.com','updates.cdn-apple.com'):
                raise ValueError('Unexpected firmware download host')
            meta_path.write_text(json.dumps(fw,indent=2)+'\n')
        fw=json.loads(meta_path.read_text())
        if not p.exists():
            print('Downloading', fw['url'], flush=True)
            download_file(fw['url'], p)
        assert p.stat().st_size==fw['filesize'], f'{p}: size mismatch'
        assert digest(p,'sha1')==fw['sha1sum'], f'{p}: SHA1 mismatch'
        records.append(dict(device=device,build=build,file=str(p.resolve()),sha256=digest(p),url=fw['url']))
    OUT.mkdir(exist_ok=True,parents=True)
    (OUT/'inputs.json').write_text(json.dumps(records,indent=2)+'\n')

def extract():
    A.mkdir(exist_ok=True,parents=True); B.mkdir(exist_ok=True,parents=True)
    k=keys('iPod1,1','7E18')
    with zipfile.ZipFile(IPSW/'iPod1,1_3.1.3_7E18_Restore.ipsw') as z:
        for image in ['Kernelcache','DeviceTree','iBoot','LLB','iBSS','iBEC']:
            entry=k[image]; name=next(n for n in z.namelist() if n.split('/')[-1]==entry['filename'])
            payload,sz=parse_img3_data(z.read(name))
            data=decrypt_aes_cbc(payload,sz,entry['iv'],entry['key']) if entry['key'] else payload[:sz]
            if image=='Kernelcache': data=decompress_complzss(data)
            outname=('kernelcache' if image=='Kernelcache' else image)+'_3.1.3_n45ap.'+('macho' if image=='Kernelcache' else 'bin')
            (A/outname).write_bytes(data)
        (A/'Restore_3.1.3.plist').write_bytes(z.read('Restore.plist'))
        decrypt_fs(z,k['RootFS']['filename'],k['RootFS']['key'],B/'rootfs_3.1.3_decrypted.dmg')
    with zipfile.ZipFile(IPSW/'iPhone1,2_4.1_8B117_Restore.ipsw') as z:
        for name,(out,iv,key,lz) in TARGETS[1]['files'].items():
            raw=z.read(name)
            if key:
                payload,sz=parse_img3_data(raw); raw=decrypt_aes_cbc(payload,sz,iv,key)
                if lz: raw=decompress_complzss(raw)
            (A/out).write_bytes(raw)
    k=keys('iPod2,1','8B117')
    with zipfile.ZipFile(IPSW/'iPod2,1_4.1_8B117_Restore.ipsw') as z:
        decrypt_fs(z,k['RootFS']['filename'],k['RootFS']['key'],B/'rootfs_4.1_n72_decrypted.dmg')

def decrypt_fs(z,name,key,dst):
    # Always regenerate from verified input; a failed earlier run cannot become a cache hit.
    with z.open(name) as fin,open(dst,'wb') as fout: decrypt_encrcdsa_stream(fin,fout,key)
    verify_udif(str(dst))

if __name__=='__main__':
    inputs(); extract()

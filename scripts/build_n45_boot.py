#!/usr/bin/env python3
"""N45 bootchain and N82 8B117 kernel. No H5/baseband transplant."""
import json
import struct
import subprocess
import zipfile
import patch_bootchain as up
from build_hybrid_dt import build_img3
from prepare_n45 import IPSW, A, B, OUT, TOOLS, digest
from unpack_ipsw import parse_img3_data, decompress_complzss, decrypt_aes_cbc

def main():
    OUT.mkdir(parents=True,exist_ok=True)
    records=[]
    with zipfile.ZipFile(IPSW/'iPod1,1_3.1.3_7E18_Restore.ipsw') as z:
        for name,base in [('LLB',0x22000000),('iBSS',0x22000000),('iBEC',0x18000000),('iBoot',0x18000000)]:
            path=f'Firmware/dfu/{name}.n45ap.RELEASE.dfu' if name in ['iBSS','iBEC'] else f'Firmware/all_flash/all_flash.n45ap.production/{name}.n45ap.RELEASE.img3'
            template=z.read(path)
            buf=bytearray((A/f'{name}_3.1.3_n45ap.bin').read_bytes()); original=bytes(buf)
            up.patch_img3_sig(buf,name,base)
            if name!='LLB':
                up.patch_virtbase(buf,name,base); up.patch_kc_path(buf,name); up.patch_ramdisk_phys(buf,name,base)
                old=b'rd=md0 nand-enable-reformat=1 -progress\0'
                new=b'rd=md0 -v debug=0x14e amfi=0xff\0'
                pos=buf.index(old);buf[pos:pos+len(old)]=new.ljust(len(old),b'\0')
            if name=='iBEC':
                # Recovered from N45 Thumb literal loads at 0x7044/0x704e and debug gate at 0x743a.
                assert buf[0x70f0:0x70f4]==struct.pack('<I',0x18012eac)
                assert buf[0x15f0c:0x15f0c+28]==b'Reliance on this certificate'
                args=b'-v debug=0x14e amfi=0xff cs_enforcement_disable=1\0'
                buf[0x15f0c:0x15f0c+len(args)]=args
                struct.pack_into('<I',buf,0x70f0,0x18015f0c)
                assert buf[0x743a:0x743e]==bytes.fromhex('03f0bdfc')
                buf[0x743a:0x743e]=bytes.fromhex('01200120')
            assert len(buf)==len(original)
            ext='dfu' if name in ['iBSS','iBEC'] else 'img3'
            packed=build_img3('ibot',bytes(buf),template) if name=='iBoot' else up.patch_img3_in_place(template,bytes(buf))
            (OUT/f'{name}.n45ap.4.1.{ext}').write_bytes(packed)
            (OUT/f'{name}.n45ap.patched.bin').write_bytes(buf)
            if name=='iBSS': (OUT/'iBSS.n45ap.stock.dfu').write_bytes(template)
            records.append(dict(component=name,size=len(buf),changed_offsets=[hex(i) for i,(a,b) in enumerate(zip(original,buf)) if a!=b]))
        # N45 iBSS/iBEC are 96 KiB. Do not reuse M68's 100 KiB 8900 wrapper.
        (OUT/'WTF.n45ap.stock.dfu').write_bytes(z.read('Firmware/dfu/WTF.n45ap.RELEASE.dfu'))
    original=(A/'kernelcache_4.1_n82ap.macho').read_bytes()
    patched,*_=up.patch_kernel_aks_dkey(original,enable_mux_h5=False)
    (B/'kernelcache_4.1_n45ap.macho').write_bytes(patched)
    with zipfile.ZipFile(IPSW/'iPhone1,2_4.1_8B117_Restore.ipsw') as z: template=z.read('kernelcache.release.n82')
    enc,sz=parse_img3_data(template)
    comp=decrypt_aes_cbc(enc,sz,'7238dcea75bf213eff209825a03add51','0295d4ef87b9db687b44f54c8585d2b6')
    temp=B/'kernelcache-n45.img3.template';temp.write_bytes(build_img3('krnl',comp,template))
    target=OUT/'kernelcache.n45ap.4.1.img3'
    subprocess.run([str(TOOLS/'xpwntool'),str(B/'kernelcache_4.1_n45ap.macho'),str(target),'-t',str(temp)],check=True)
    payload,sz=parse_img3_data(target.read_bytes())
    assert decompress_complzss(payload[:sz])==patched,'kernel roundtrip mismatch'
    # Prove the entire BasebandSPI and CommCenter sandbox areas were left unchanged.
    assert patched[0x297000:0x326000]==original[0x297000:0x326000]
    assert patched[0x3807a4:0x38624c]==original[0x3807a4:0x38624c]
    records.append(dict(component='kernelcache',input_sha256=digest(A/'kernelcache_4.1_n82ap.macho'),output_sha256=digest(B/'kernelcache_4.1_n45ap.macho'),h5_transplant=False,roundtrip=True))
    (OUT/'boot-patches.json').write_text(json.dumps(records,indent=2)+'\n')
    print('N45 bootchain + 4.1 kernel built and roundtrip verified')
if __name__=='__main__': main()

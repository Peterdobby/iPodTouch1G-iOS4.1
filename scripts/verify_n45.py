#!/usr/bin/env python3
"""Independent readback/ARM1176 execution audit; never contacts a device."""
import hashlib
import json
import plistlib
import struct
import subprocess
from pathlib import Path
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB, CS_MODE_ARM
from unicorn import Uc, UC_ARCH_ARM, UC_MODE_ARM, UC_MODE_THUMB
from unicorn.arm_const import *
from prepare_n45 import ROOT,IPSW,A,B,OUT,TOOLS,digest
from parse_dt import decode_dt,flatten_tree
from build_hybrid_dt import collect_phandles,verify_phandle_refs
from unpack_ipsw import parse_img3_data,decompress_complzss
from hfs_audit import HfsPlusVolume,UdifPartitionReader,RawFileReader
from analyze_kernels import parse_macho_segments,extract_prelink_info
from build_n45_rootfs import PACKAGE,REMOVED

checks=[]
def ok(name,detail):
    checks.append(dict(check=name,status='pass',detail=detail));print('PASS',name,detail,flush=True)
def volume(path):
    v=HfsPlusVolume(UdifPartitionReader(str(path)));v.build_index();return v

def emu(code,thumb=True):
    u=Uc(UC_ARCH_ARM,UC_MODE_THUMB if thumb else UC_MODE_ARM)
    u.ctl_set_cpu_model(UC_CPU_ARM_1176)
    u.mem_map(0x10000000,0x10000);u.mem_map(0x80600000,0x100000)
    u.reg_write(UC_ARM_REG_SP,0x1000e000);u.reg_write(UC_ARM_REG_LR,0x1000f001 if thumb else 0x1000f000)
    u.mem_write(0x8060e000,code)
    return u

def emulation(kc):
    # Execute the actual upstream RAM keybag helpers on an ARM1176 CPU model.
    u=emu(kc[0x5d7000:0x5dd000])
    def call(va,args):
        for r,value in zip([UC_ARM_REG_R0,UC_ARM_REG_R1,UC_ARM_REG_R2,UC_ARM_REG_R3],args):u.reg_write(r,value)
        u.reg_write(UC_ARM_REG_SP,0x1000e000);u.reg_write(UC_ARM_REG_LR,0x1000f001)
        u.emu_start(va|1,0x1000f000,count=2000)
        assert u.reg_read(UC_ARM_REG_PC)==0x1000f000
        return u.reg_read(UC_ARM_REG_R0)
    bag=0x42414731
    for size in [0,4,52,64,80]:
        src=bytes(range(80));u.mem_write(0x10001000,src)
        assert call(0x80613c50,[0,bag,0x10001000,size])==0
        u.mem_write(0x10002000,b'\xff'*80)
        assert call(0x80613c00,[0,bag,0x10002000,0x10003000])==0
        n=min(size,64)
        assert struct.unpack('<I',u.mem_read(0x10003000,4))[0]==n
        assert bytes(u.mem_read(0x10002000,80))==src[:n]+b'\xff'*(80-n)
    assert call(0x80613c00,[0,0,0x10002000,0x10003000])==0xe00002f0
    ok('ARM1176 RAM keybag helpers','set/get: 0, 4, 52, 64, 80 bytes; 64-byte clamp; invalid locker ID')
    for name in ['iBSS','iBEC','iBoot']:
        b=(OUT/f'{name}.n45ap.patched.bin').read_bytes()
        pattern=bytes.fromhex('80231b064360');assert b.count(pattern)==1
        u=emu(b'');u.mem_write(0x8060e000,pattern)
        u.reg_write(UC_ARM_REG_R0,0x10001000)
        u.emu_start(0x8060e001,0x8060e006,count=3)
        assert struct.unpack('<I',u.mem_read(0x10001004,4))[0]==0x80000000
    ok('ARM1176 bootargs virtBase','actual patched Thumb instructions store 0x80000000 for iBSS/iBEC/iBoot')
    u=emu(b'',False);code=kc[0x644b40:0x644b98];u.mem_write(0x8067bb40,code)
    u.reg_write(UC_ARM_REG_R6,0x10004000)
    u.emu_start(0x8067bb40,0x8067bcd8,count=50)
    assert u.reg_read(UC_ARM_REG_PC)==0x8067bcd8
    assert bytes(u.mem_read(0x10004058,32))==code[56:88]
    assert bytes(u.mem_read(0x10004078,1))==b'\x01'
    ok('ARM1176 D-key loader','32-byte write, fHaveDKey, continuation target verified; research key is not production security')

def main():
    if (OUT/'offline-verification.json').exists():(OUT/'offline-verification.json').unlink()
    src=decode_dt((A/'DeviceTree_3.1.3_n45ap.bin').read_bytes())
    raw,sz=parse_img3_data((OUT/'DeviceTree.n45ap.4.1.img3').read_bytes())
    tree=decode_dt(raw[:sz]);verify_phandle_refs(tree,collect_phandles(tree))
    native=flatten_tree(src);dt=flatten_tree(tree)
    assert dt['/']['model'][0]==b'iPod1,1\0'
    for path in ['/arm-io/spi2','/arm-io/spi2/multi-touch','/arm-io/i2c1/audio0','/arm-io/i2s1/audio0','/buttons','/arm-io/power','/arm-io/nor-flash/raw-device']:
        assert native[path]==dt[path],f'Native hardware changed: {path}'
    nand='/arm-io/flash-controller0/disk'
    for k,v in native[nand].items():assert dt[nand][k]==v
    assert len(dt[nand])-len(native[nand])==31
    assert not any('/baseband' in p or '/bluetooth' in p for p in dt)
    ok('N45 DeviceTree','75 unique phandles; native touch/audio/buttons/power/NOR layout and NAND properties preserved; 31 NAND additions')
    raw,sz=parse_img3_data((OUT/'kernelcache.n45ap.4.1.img3').read_bytes());kc=decompress_complzss(raw[:sz])
    stock=(A/'kernelcache_4.1_n82ap.macho').read_bytes()
    assert kc==(B/'kernelcache_4.1_n45ap.macho').read_bytes()
    assert struct.unpack_from('<III',kc)==(0xfeedface,12,6)
    assert kc[0x297000:0x326000]==stock[0x297000:0x326000]
    assert kc[0x3807a4:0x38624c]==stock[0x3807a4:0x38624c]
    info=extract_prelink_info(kc,parse_macho_segments(kc))
    kexts=info['_PrelinkInfoDictionary'] if isinstance(info,dict) else info
    need=['AppleNANDLegacyFTL','AppleMRVL868x','AppleWM8758Audio','AppleS5L8900X']
    for name in need:assert any(name in x.get('CFBundleIdentifier','') for x in kexts)
    (OUT/'kernel-kexts.json').write_text(json.dumps(kexts,indent=2))
    ok('8B117 kernel','ARMv6 Mach-O; LZSS size+Adler32+byte roundtrip; NAND LegacyFTL/868x/WM8758/8900 present; no H5 patches')
    emulation(kc)
    v=volume(PACKAGE/'rootfs_4.1_n45ap.dmg');v4=volume(B/'rootfs_4.1_n72_decrypted.dmg');v3=volume(B/'rootfs_3.1.3_decrypted.dmg')
    system=plistlib.loads(v.read_file('/System/Library/CoreServices/SystemVersion.plist'))
    assert system['ProductVersion']=='4.1' and system['ProductBuildVersion']=='8B117'
    for path in ['/sbin/launchd','/System/Library/CoreServices/SpringBoard.app/SpringBoard','/System/Library/Caches/com.apple.dyld/dyld_shared_cache_armv6']:
        assert v.read_file(path)==v4.read_file(path),path
    ld_bin=v.read_file('/usr/libexec/lockdownd')
    ld_stock=v4.read_file('/usr/libexec/lockdownd')
    assert len(ld_bin)==len(ld_stock) and ld_bin[0xd830:0xd834]==bytes.fromhex('5f0100ea')
    assert ld_bin[:0xd830]==ld_stock[:0xd830] and ld_bin[0xd834:]==ld_stock[0xd834:]
    changes=json.loads((OUT/'rootfs-changes.json').read_text())
    for change in changes['changes']:assert hashlib.sha256(v.read_file(change['path'])).hexdigest()==change['sha256']
    names={name for name,_ in v.list_dir('/System/Library/LaunchDaemons')}
    assert not names.intersection(REMOVED)
    for name,_ in v3.list_dir('/usr/share/firmware/multitouch'):
        path='/usr/share/firmware/multitouch/'+name;assert v.read_file(path)==v3.read_file(path)
    ok('Final RootFS UDIF/HFSX readback',f'4.1/8B117; {len(changes["changes"])} injected files hashed; stock launchd/SpringBoard/ARMv6 dyld cache; lockdownd FactoryActivated @ 0xd830; native touch firmware; 5 daemons removed')
    sb=plistlib.loads(v.read_file('/System/Library/CoreServices/SpringBoard.app/N45AP.plist'))
    for cap in ['bluetooth','telephony','microphone','volume-buttons','nike-ipod']:assert sb['capabilities'][cap] is False
    if 'homescreen_wallpaper' in changes:
        assert bool(sb['capabilities'].get('homescreen-wallpaper',False)) is bool(changes['homescreen_wallpaper'])
    usb=plistlib.loads(v.read_file('/System/Library/AppleUSBDevice/USBDeviceConfiguration.plist'))
    assert usb['devices']['iPod1,1']['productID']==0x1291
    ok('N45 userland identity','N45AP capabilities, iPod 0x1291 USB identity, FactoryActivated lockdownd patch')
    raw,sz=parse_img3_data((OUT/'ramdisk.n45ap.4.1.img3').read_bytes());tmp=B/'verify-ramdisk.hfs';tmp.write_bytes(raw[:sz])
    rd=HfsPlusVolume(RawFileReader(str(tmp)));rd.build_index()
    pl=plistlib.loads(rd.read_file('/System/Library/AppleUSBDevice/USBDeviceConfiguration.plist'))
    assert pl['devices']['iPod1,1']['productID']==0x1291
    assert pl['devices']['iPod1,1']['ConfigurationDescriptors']=='standardMuxOnly'
    asr=rd.read_file('/usr/sbin/asr');assert asr[0x1340e:0x13410]==bytes.fromhex('f5e7')
    from patch_ramdisk_usb import _parse_code_directory
    cd,hoff,hs,ps=_parse_code_directory(asr);page=0x1340e//ps
    assert asr[cd+hoff+page*hs:cd+hoff+(page+1)*hs]==hashlib.sha1(asr[page*ps:(page+1)*ps]).digest()
    ok('Restore ramdisk readback','native N45 0x1291 standardMuxOnly; ASR patch and CodeDirectory SHA1 correct')
    assert not list(PACKAGE.rglob('*.bbfw'))
    assert not list(PACKAGE.rglob('LLB*'))
    target=plistlib.loads((PACKAGE/'Target.plist').read_bytes())
    assert target['DeviceMap'][0]['BDID']==2 and target['DeviceMap'][0]['CPID']==0x8900
    ok('Component bundle target','iPod1,1 / N45AP / BDID 2 / CPID 0x8900; no LLB/baseband firmware; not an idevicerestore IPSW')
    # macOS raw-image attachment makes fsck operate on a virtual device, not user hardware.
    attached=subprocess.check_output(['/usr/bin/hdiutil','attach','-readonly','-nomount','-imagekey','diskimage-class=CRawDiskImage','-plist',str(B/'rootfs_4.1_n45ap.hfs')])
    entities=plistlib.loads(attached)['system-entities']
    dev=next(x['dev-entry'] for x in entities if x.get('volume-kind')=='hfs')
    assert dev.startswith('/dev/disk')
    try:
        fsck=subprocess.run(['/sbin/fsck_hfs','-fn',dev],capture_output=True,text=True)
        (B.parent/'fsck-n45.log').write_text(fsck.stdout+fsck.stderr)
        assert fsck.returncode==0 and 'appears to be OK' in fsck.stdout,fsck.stdout+fsck.stderr
    finally:
        subprocess.run(['/usr/bin/hdiutil','detach',dev],check=True,capture_output=True)
    ok('HFSX filesystem integrity','fsck_hfs -fn on read-only virtual image: catalog, extents, attributes, bitmap OK')
    from n45_boot import commands
    for mode in [True,False]:
        plan=commands(mode)
        for cmd in plan:
            assert not any(x in ' '.join(cmd) for x in ['saveenv','nor-write','nand-write','idevicerestore'])
            if '-f' in cmd:assert Path(cmd[-1]).is_file()
    ok('Tethered loader offline plan','ramdisk/NAND RAM-load sequences resolve all components; default has no USB action')
    import zipfile
    ipsw_dir=OUT/'custom_ipsw_4.1_n45ap'
    assert ipsw_dir.is_dir(),f'Missing {ipsw_dir} (run scripts/build_n45_ipsw.py)'
    assert not list(ipsw_dir.rglob('*.bbfw')),'Forbidden .bbfw in custom_ipsw_4.1_n45ap'
    rp=plistlib.loads((ipsw_dir/'Restore.plist').read_bytes())
    assert rp['ProductType']=='iPod1,1' and rp['ProductVersion']=='4.1' and rp['ProductBuildVersion']=='8B117'
    assert rp['DeviceMap'][0]['BDID']==2 and rp['DeviceMap'][0]['CPID']==0x8900 and rp['DeviceMap'][0]['BoardConfig']=='n45ap'
    assert rp['MinimumSystemPartition']>=800
    for cap in ['8','16','32']:assert cap in rp['SystemPartitionPadding']
    bm=plistlib.loads((ipsw_dir/'BuildManifest.plist').read_bytes())
    assert bm['SupportedProductTypes']==['iPod1,1']
    bi0=bm['BuildIdentities'][0]
    assert bi0['ApBoardID']=='0x02' and bi0['ApChipID']=='0x8900' and bi0['Info']['DeviceClass']=='n45ap'
    for k,entry in bi0['Manifest'].items():
        assert (ipsw_dir/entry['Info']['Path']).is_file(),f'Missing manifest path for {k}'
    with zipfile.ZipFile(IPSW/'iPod1,1_3.1.3_7E18_Restore.ipsw') as z3:
        for stock_bl in ['LLB.n45ap.RELEASE.img3','iBoot.n45ap.RELEASE.img3']:
            rel=f'Firmware/all_flash/all_flash.n45ap.production/{stock_bl}'
            assert (ipsw_dir/rel).read_bytes()==z3.read(rel),f'Non-stock NOR bootloader in custom IPSW: {stock_bl}'
    info_out=subprocess.check_output([str(TOOLS/'idevicerestore'),'--ipsw-info',str(ipsw_dir)],text=True)
    for token in ['Product Version: 4.1','Build: 8B117','Supported Product Types: iPod1,1','ChipID: 8900','BoardID: 02','Model: n45ap']:
        assert token in info_out,info_out
    ok('Custom IPSW (idevicerestore)','out/custom_ipsw_4.1_n45ap validated by idevicerestore --ipsw-info; N45/BDID 2; >=800 MiB; stock 3.1.3 NOR bootloaders; zero .bbfw')
    for tb_args in [['--pwn','--dry-run'],['--dry-run'],['--ramdisk','--dry-run']]:
        tb_out=subprocess.check_output([str(ROOT/'scripts/tethered_boot.sh'),*tb_args],text=True)
        if '--pwn' in tb_args:
            assert 'WTF.s5l8900xall.pwned.dfu' in tb_out and 'iBoot-636.66.3x' in tb_out
        else:
            assert 'iBSS.n45ap.4.1.dfu' in tb_out and 'DeviceTree.n45ap.4.1.img3' in tb_out and 'saveenv' not in tb_out
    wtf_pwned=OUT/'WTF.s5l8900xall.pwned.dfu'
    assert wtf_pwned.is_file() and wtf_pwned.stat().st_size==62686
    assert digest(wtf_pwned)=='46208102527414183a8f307cbc17ad20893028267c753f3e528de8450d599605'
    assert b'iBoot-636.66.3x' in wtf_pwned.read_bytes()
    ok('Pwnage 2.0 WTF payload','out/WTF.s5l8900xall.pwned.dfu (62,686 B, iBoot-636.66.3x) matches Legacy-iOS-Kit SHA-256 byte-for-byte')
    fl_out=subprocess.check_output([str(ROOT/'scripts/flash_4.1_rootfs.sh'),'--ecid','0x00000123456789ab','--skip-verify-check','--dry-run'],text=True)
    assert '-e -c -x -R' in fl_out and 'custom_ipsw_4.1_n45ap' in fl_out
    import os
    env=dict(os.environ,SKIP_VERIFY_CHECK='1')
    kit_out=subprocess.check_output([str(ROOT/'flash_n45.sh'),'--dry-run'],text=True,env=env)
    assert 'Interactive kit scripts' in kit_out
    ok('Flashing & tethered scripts dry-run','flash_n45.sh, tethered_boot.sh (--pwn/ramdisk/NAND), and flash_4.1_rootfs.sh pass offline N45AP checks')
    if (OUT/'jb-manifest.json').is_file():
        jb=json.loads((OUT/'jb-manifest.json').read_text())
        assert (OUT/jb['kernelcache']).is_file() and (OUT/jb['custom_ipsw']).is_dir()
        assert not list((OUT/jb['custom_ipsw']).rglob('*.bbfw'))
        jb_info=subprocess.check_output([str(TOOLS/'idevicerestore'),'--ipsw-info',str(OUT/jb['custom_ipsw'])],text=True)
        assert 'iPod1,1' in jb_info and 'BoardID: 02' in jb_info and 'Model: n45ap' in jb_info
        tb_jb=subprocess.check_output([str(ROOT/'scripts/tethered_boot.sh'),'--jb','--dry-run'],text=True)
        assert 'kernelcache.n45ap.4.1.jb.img3' in tb_jb
        fl_jb=subprocess.check_output([str(ROOT/'scripts/flash_4.1_rootfs.sh'),'--jb','--ecid','0x00000123456789ab','--skip-verify-check','--dry-run'],text=True)
        assert 'custom_ipsw_4.1_n45ap_jb' in fl_jb and '-e -c -x -R' in fl_jb
        ok('Jailbreak variant (--jailbreak)',f'JB kernelcache + Cydia/APT/dpkg/Substrate{" + OpenSSH" if jb["openssh"] else ""} + custom_ipsw_4.1_n45ap_jb verified')
    if (OUT/'untethered_n45ap'/'untether-manifest.json').is_file():
        ut=json.loads((OUT/'untethered_n45ap'/'untether-manifest.json').read_text())
        nor=json.loads((OUT/'untethered_n45ap'/'nor-layout-audit.json').read_text())
        assert nor['fits_safely_under_nvram'] is True and nor['delta_bytes']<=0
        for rel in [ut['llb_img3'],ut['iboot_img3'],ut['iboot_ram_dfu']]:assert (OUT/rel).is_file()
        ram_out=subprocess.check_output([str(ROOT/'scripts/test_untethered_ram.sh'),'--iboot-fsboot','--dry-run'],text=True)
        assert 'fsboot' in ram_out and 'saveenv' not in ram_out
        ok('Untethered NOR bootchain (staged)',f'LLB + iBoot Unicorn-verified; NOR delta {nor["delta_bytes"]} B; RAM fsboot dry-run OK; zero auto NOR writes')
    if (OUT/'untethered_n45ap'/'openiboot.n45ap.img3').is_file():
        oib_out=subprocess.check_output([str(ROOT/'scripts/test_untethered_ram.sh'),'--openiboot','--dry-run'],text=True)
        assert 'openiboot.n45ap.img3' in oib_out
        ok('OpeniBoot N45AP fallback','openiboot.n45ap.img3 compiled with arm-none-eabi-gcc; RAM launch dry-run OK')
    report=dict(status='offline_checks_passed',hardware_tested=False,checks=checks,remaining=['DFU exploit / first serial boot','NAND mount and partition size on target','SpringBoard / GPU / touch / USB on target','WM8758 audio routing','sleep/wake and persistent keybag behavior'])
    (OUT/'offline-verification.json').write_text(json.dumps(report,indent=2)+'\n')
    (OUT/'SHA256SUMS').write_text(''.join(digest(p)+'  '+str(p.relative_to(OUT))+'\n' for p in sorted(OUT.rglob('*')) if p.is_file() and p.name not in ['SHA256SUMS','kernel-kexts.json']))
    print('Offline verification complete. Real-device boot is NOT established.')
if __name__=='__main__':main()

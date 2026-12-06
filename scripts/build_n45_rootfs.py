#!/usr/bin/env python3
"""Build actual N72 8B117 userland with N45 hardware data and N82 ARMv6 kernel."""
import argparse
import json
import plistlib
import shutil
import subprocess
import zipfile
from pathlib import Path
from prepare_n45 import ROOT, IPSW, A, B, OUT, TOOLS, digest
from hfs_audit import HfsPlusVolume, UdifPartitionReader
from build_custom_ipsw import run, patch_lockdownd_bytes

HFS=B/'rootfs_4.1_n45ap.hfs'
STAGE=B/'stage_n45ap'
PACKAGE=OUT/'candidate_4.1_n45ap'
REMOVED=['com.apple.CommCenter.plist','com.apple.CommCenterMobileHelper.plist','com.apple.CommCenterRootHelper.plist','com.apple.BTServer.plist','com.apple.MobileInternetSharing.plist']

def hfs(*args): return run([str(TOOLS/'hfsplus'),str(HFS),*map(str,args)])
def volume(name):
    v=HfsPlusVolume(UdifPartitionReader(str(B/name)));v.build_index();return v

def main():
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--homescreen-wallpaper',action='store_true',help='Enable homescreen-wallpaper capability in SpringBoard N45AP.plist (off by default like stock ARMv6 4.1)')
    args=ap.parse_args()
    if STAGE.exists():shutil.rmtree(STAGE)
    STAGE.mkdir(parents=True)
    if PACKAGE.exists():shutil.rmtree(PACKAGE)
    PACKAGE.mkdir(parents=True)
    if HFS.exists():HFS.unlink()
    run([str(TOOLS/'dmg'),'extract',str(B/'rootfs_4.1_n72_decrypted.dmg'),str(HFS)])
    # Leave working room for the 4.1 kernel and injected files.
    hfs('grow',str(HFS.stat().st_size+32*1024*1024))
    v3=volume('rootfs_3.1.3_decrypted.dmg');v4=volume('rootfs_4.1_n72_decrypted.dmg')
    changes=[]
    def put(path,data,mode='644',replace=False):
        src=STAGE/f'{len(changes):04d}-{Path(path).name}'
        src.write_bytes(data)
        if replace: hfs('rm',path)
        hfs('add',src,path);hfs('chmod',mode,path)
        # Content readback, not just directory existence.
        chk=STAGE/'readback';hfs('extract',path,chk)
        assert chk.read_bytes()==data, f'RootFS readback mismatch: {path}'
        changes.append(dict(path=path,sha256=digest(src),mode=mode))
    sb=plistlib.loads(v4.read_file('/System/Library/CoreServices/SpringBoard.app/N72AP.plist'))
    native=plistlib.loads(v3.read_file('/System/Library/CoreServices/SpringBoard.app/N45AP.plist'))
    sb['capabilities'].update(native['capabilities'])
    caps={'bluetooth':False,'peer-peer':False,'microphone':False,'volume-buttons':False,'nike-ipod':False,'telephony':False,'gps':False,'piezo-clicker':True,'multitasking':False}
    if args.homescreen_wallpaper:
        caps['homescreen-wallpaper']=True
    sb['capabilities'].update(caps)
    put('/System/Library/CoreServices/SpringBoard.app/N45AP.plist',plistlib.dumps(sb,fmt=plistlib.FMT_BINARY))
    # N72 media configuration as the 4.1 schema baseline; preserve native N45 route data.
    for base in ['/System/Library/PrivateFrameworks/Celestial.framework','/System/Library/Frameworks/AVFoundation.framework']:
        dest=base+'/N45';hfs('mkdir',dest)
        merged={name:v4.read_file(base+'/N72/'+name) for name,(kind,*_) in v4.list_dir(base+'/N72') if kind=='file'}
        if 'Celestial' in base:
            merged.update({name:v3.read_file(base+'/N45/'+name) for name,(kind,*_) in v3.list_dir(base+'/N45') if kind=='file'})
        for name,data in merged.items():put(dest+'/'+name,data)
    for name,(kind,*_) in v3.list_dir('/usr/share/firmware/multitouch'):
        if kind=='file':
            path='/usr/share/firmware/multitouch/'+name;put(path,v3.read_file(path),replace=True)
    for name in ['com.apple.fairplayd.N72.plist','com.apple.securekeyvaultd.N72.plist','com.apple.fairplayd.default.plist']:
        path='/System/Library/LaunchDaemons/'+name;pl=plistlib.loads(v4.read_file(path))
        key='LimitLoadFromHardware' if '.default.' in name else 'LimitLoadToHardware'
        pl[key]['machine'].append('iPod1,1')
        put(path,plistlib.dumps(pl,fmt=plistlib.FMT_BINARY),replace=True)
    for name in REMOVED:hfs('rm','/System/Library/LaunchDaemons/'+name)
    # The N72 audio routing is only a candidate for the native WM8758; hardware validation required.
    path='/Library/Audio/Plug-Ins/HAL/VirtualAudio.plugin/VirtualAudio'
    data=v4.read_file(path);table=b'K48\0K66\0N18\0N72\0N81\0N82\0N88\0N90\0N92\0'
    assert data.count(table)==1,'Unexpected VirtualAudio table'
    off=data.index(table)+12
    assert data[off:off+4]==b'N72\0'
    put(path,data[:off]+b'N45\0'+data[off+4:],'755',replace=True)
    # Patch lockdownd to FactoryActivated path (Apple activation servers reject iPod1,1 on 4.1).
    lock_orig=STAGE/'lockdownd.orig'
    lock_patched=STAGE/'lockdownd.patched'
    lock_orig.write_bytes(v4.read_file('/usr/libexec/lockdownd'))
    patch_lockdownd_bytes(str(lock_orig),str(lock_patched))
    put('/usr/libexec/lockdownd',lock_patched.read_bytes(),'755',replace=True)
    put('/System/Library/Caches/com.apple.kernelcaches/kernelcache',(OUT/'kernelcache.n45ap.4.1.img3').read_bytes())
    # USB already has the native 0x1291 N45 identity. Keep stock standardMuxPTP.
    usb=plistlib.loads(v4.read_file('/System/Library/AppleUSBDevice/USBDeviceConfiguration.plist'))
    assert usb['devices']['iPod1,1']['productID']==0x1291
    rootfs=PACKAGE/'rootfs_4.1_n45ap.dmg'
    run([str(TOOLS/'dmg'),'build',str(HFS),str(rootfs)])
    # Keep the HFS image for fsck and independent readback audits.
    for name in ['iBSS.n45ap.4.1.dfu','iBEC.n45ap.4.1.dfu','iBoot.n45ap.4.1.img3','DeviceTree.n45ap.4.1.img3','kernelcache.n45ap.4.1.img3']:
        shutil.copy2(OUT/name,PACKAGE/name)
    native=plistlib.loads((A/'Restore_3.1.3.plist').read_bytes())
    native.update(ProductVersion='4.1',ProductBuildVersion='8B117',SystemRestoreImages={'User':rootfs.name},MinimumSystemPartition=800)
    # This is a component bundle, not an idevicerestore IPSW. No stale 3.1.3 ramdisk paths.
    for k in ['RestoreRamDisks','RamDisksByPlatform','FirmwareDirectory','RestoreKernelCaches','KernelCachesByPlatform']:
        native.pop(k,None)
    (PACKAGE/'Target.plist').write_bytes(plistlib.dumps(native))
    (OUT/'rootfs-changes.json').write_text(json.dumps(dict(base='iPod2,1 4.1 8B117',homescreen_wallpaper=bool(args.homescreen_wallpaper),changes=changes,removed_daemons=REMOVED,lockdownd='FactoryActivated patch @ 0xd830 (b 0xedb4)',audio='N72 model routing + native N45 data; unverified'),indent=2)+'\n')
    (PACKAGE/'README.txt').write_text('N45AP iOS 4.1 OFFLINE CANDIDATE — NOT HARDWARE VERIFIED\nComponent bundle, not a restore IPSW. No BuildManifest or automatic NAND/NOR flasher.\nSee ../../PORTING.zh-CN.md for actual status and remaining boot/storage/audio validation.\n')
    print('Built N45 4.1 RootFS; injected contents verified by readback')
if __name__=='__main__':main()

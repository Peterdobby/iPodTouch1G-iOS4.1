#!/usr/bin/env python3
"""N45 RAM loader (Python helper). Defaults to an offline command plan. Never flashes NAND/NOR.

For full interactive flashing/tethered-boot features (--check, --diag, --usb-check,
--usb-debug, Recovery re-entry, USB polling for PID=0x1291), use scripts/tethered_boot.sh.
"""
import argparse
import json
import re
import shlex
import subprocess
import time
from pathlib import Path
from prepare_n45 import OUT, TOOLS


def commands(ramdisk, usb_debug=False, kc_path=None):
    cli = str(TOOLS / 'irecovery')
    plan = []

    def add(*a):
        plan.append([cli, *a])

    if ramdisk:
        boot_args = 'rd=md0 -v debug=0x14e amfi=0xff'
    else:
        boot_args = '-v debug=0x14e amfi=0xff amfi_get_out_of_my_way=1 cs_enforcement_disable=1'
    if usb_debug:
        boot_args += ' pmu-debug=1 usb-device-debug=1 debug-usb=0x1'

    kc = str(kc_path or (OUT / 'kernelcache.n45ap.4.1.img3'))
    add('-f', str(OUT / 'iBSS.n45ap.4.1.dfu'))
    add('-f', str(OUT / 'iBEC.n45ap.4.1.dfu'))
    add('-c', 'go')
    add('-c', 'setenv boot-args ' + boot_args)
    add('-f', str(OUT / 'DeviceTree.n45ap.4.1.img3'))
    add('-c', 'devicetree')
    if ramdisk:
        add('-f', str(OUT / 'ramdisk.n45ap.4.1.img3'))
        add('-c', 'ramdisk')
    add('-f', kc)
    add('-c', 'bootx')
    return plan


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--execute', action='store_true', help='Send RAM components to an already pwned N45 DFU device')
    ap.add_argument('--nand', action='store_true', help='Boot NAND instead of diagnostic restore ramdisk; requires previously installed RootFS')
    ap.add_argument('--usb-debug', action='store_true', help='Append verbose PMU/USB debug boot-args')
    ap.add_argument('--kc', default=None, help='Override kernelcache IMG3 path')
    args = ap.parse_args()
    plan = commands(not args.nand, usb_debug=args.usb_debug, kc_path=args.kc)
    for cmd in plan:
        if '-f' in cmd:
            assert Path(cmd[-1]).is_file(), cmd[-1]
        print(shlex.join(cmd))
    if not args.execute:
        print('Offline plan only. No USB access. Requires an external S5L8900/N45-compatible Pwned DFU exploit.')
        return
    report = json.loads((OUT / 'offline-verification.json').read_text())
    assert report['status'] == 'offline_checks_passed'
    result = subprocess.run([str(TOOLS / 'irecovery'), '-q'], text=True, capture_output=True, check=True)
    fields = dict(re.findall(r'^([A-Z]+):\s*(.+)$', result.stdout, re.M))
    assert int(fields['CPID'], 16) == 0x8900 and int(fields['BDID'], 16) == 2, 'Refusing non-N45 target'
    mode = subprocess.check_output([str(TOOLS / 'irecovery'), '-m'], text=True)
    assert 'DFU' in mode and 'WTF' not in mode, 'Enter already pwned N45 DFU first'
    # Native IMG3 uses 96 KiB payload; never use M68 100 KiB 8900 wrapper.
    for i, cmd in enumerate(plan):
        subprocess.run(cmd, check=True)
        if i in [0, 2]:
            time.sleep(3)
            state = subprocess.check_output([str(TOOLS / 'irecovery'), '-m'], text=True)
            if 'Recovery' not in state:
                raise RuntimeError('Unsigned boot stage did not enumerate in Recovery; Pwned DFU not established')
    print('bootx sent. Hardware success requires the actual screen/USB/serial log.')


if __name__ == '__main__':
    main()

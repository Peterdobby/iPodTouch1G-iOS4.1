#!/usr/bin/env python3
"""Reuse upstream ASR patch and readback checks, selecting native N45 USB PID."""
import patch_ramdisk_usb as upstream
from prepare_n45 import OUT
if __name__=='__main__':
    upstream.main(device='iPod1,1',product_id=0x1291,
                  output_path=str(OUT/'ramdisk.n45ap.4.1.img3'),sync_custom=False,
                  system_partition_size=1024)

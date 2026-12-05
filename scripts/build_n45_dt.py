#!/usr/bin/env python3
"""Reuse upstream hybrid-DT construction with N45 source identity and i2c1 PMU."""
from build_hybrid_dt import main
if __name__ == '__main__':
    main(board='n45ap', device='iPod1,1', pmu_bus='i2c1')

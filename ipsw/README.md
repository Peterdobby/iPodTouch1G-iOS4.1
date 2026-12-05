# Required Official Apple IPSWs (N45AP / iPod touch 1G)

Place the following unmodified Apple restore images in this `ipsw/` directory before running `./build_all.sh` (you may also symlink them here). Neither Apple IPSW is redistributed by this repository.

| Device / Version | Build | Required Filename | SHA-256 | Source |
|---|---|---|---|---|
| iPod touch 1G (`iPod1,1` / `N45AP`) iOS 3.1.3 | `7E18` | `iPod1,1_3.1.3_7E18_Restore.ipsw` | `4cfb6a3ef4027c0b0ce16b94f8cd988fd58891e47e2eeb000e10caa8809a14e1` | User-supplied (paid 3.1.3 firmware) |
| iPhone 3G (`iPhone1,2` / `N82AP`) iOS 4.1 | `8B117` | `iPhone1,2_4.1_8B117_Restore.ipsw` | `c3b82ba016c633bfe3b52b6758e3c208135c32bbd33c54790c84d37d21dee3e9` | Auto-downloaded from Apple if absent |
| iPod touch 2G (`iPod2,1` / `N72AP`) iOS 4.1 | `8B117` | `iPod2,1_4.1_8B117_Restore.ipsw` | `91322d7924fb8e9d2cecc35ea9907b43d5ff1f412c825b84146cf58db59bad67` | Auto-downloaded from Apple if absent |

Verify checksums on macOS with:

```zsh
shasum -a 256 ipsw/iPod1,1_3.1.3_7E18_Restore.ipsw ipsw/iPhone1,2_4.1_8B117_Restore.ipsw ipsw/iPod2,1_4.1_8B117_Restore.ipsw
```

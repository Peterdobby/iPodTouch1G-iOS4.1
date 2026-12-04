# Required Official Apple IPSWs

Place the following two unmodified Apple restore images in this `ipsw/` directory before running `./build_all.sh` (you may also symlink them here). Neither IPSW is redistributed by this repository.

| Device / Version | Build | Required Filename | SHA-256 |
|---|---|---|---|
| iPhone 2G (`iPhone1,1` / `M68AP`) iOS 3.1.3 | `7E18` | `iPhone1,1_3.1.3_7E18_Restore.ipsw` | `ae27cb853cb57ba679f576400bee71ffe689ccd55763383ec8b9c6f422874e4e` |
| iPhone 3G (`iPhone1,2` / `N82AP`) iOS 4.1 | `8B117` | `iPhone1,2_4.1_8B117_Restore.ipsw` | `c3b82ba016c633bfe3b52b6758e3c208135c32bbd33c54790c84d37d21dee3e9` |

Verify checksums on macOS with:

```zsh
shasum -a 256 ipsw/iPhone1,1_3.1.3_7E18_Restore.ipsw ipsw/iPhone1,2_4.1_8B117_Restore.ipsw
```

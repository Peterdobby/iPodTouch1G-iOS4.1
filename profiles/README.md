# Input provenance

`*.keys.json` snapshots came from `https://api.ipsw.me/v4/keys/ipsw/{identifier}/{buildid}` on 2026-12-05. The input key records are independently exercised by IMG3/LZSS/Adler32 and UDIF/HFSX validation, not trusted as instructions.

`*.download.json` records pin input size and SHA-1; full local SHA-256 values are emitted to `out/inputs.json`. Download URLs for public iPhone1,2 and iPod2,1 firmware are Apple CDN URLs supplied by the IPSW API. The API did not list the paid iPod1,1 7E18 firmware: its snapshot explicitly records user-supplied provenance and a null URL. Its pinned hashes identify the supplied file; they do not independently establish Apple authenticity.

The original N82 component keys and firmware readers are reused from upstream at b1559b3. No Apple firmware is stored in this directory.

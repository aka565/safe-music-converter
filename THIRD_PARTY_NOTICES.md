# Third-Party Notices and Format References

Safe Music Converter is implemented cleanly with Python's standard library (zero
third-party Python runtime dependencies).

The public binary container layouts, key derivation constants, and lookup tables
for offline decryption of legacy music containers were cross-referenced against
publicly documented community format specifications and MIT-licensed open-source
implementations, including:

- **ncmdump** (MIT License) — NetEase Cloud Music `.ncm` container and v3 cover frame layout
- **unlock-music** (MIT License) — Public `.qmc`, `.tm`, `.kgm`/`.vpr`, `.kwm`, and `.xm` format specifications
- **music-geshizhuanhuan** (MIT License) — Python reference specifications for NCM/QMC/KGM/KWM
- **MusicUnlock** (MIT License) — Pure-table KuGou KGM/VPR mask computation and KWM header key derivation

Optional local audio transcoding and metadata tagging invoke the user's locally
installed **FFmpeg** binary (licensed separately under LGPL/GPL, not bundled in
this repository).

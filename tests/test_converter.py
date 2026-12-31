"""Automated unit, integration, and AST static security tests for safe-music-converter."""

from __future__ import annotations

import ast
import base64
import hashlib
import json
import struct
import subprocess
import tempfile
import threading
import unittest
from pathlib import Path

from safe_music_converter.cli import main as cli_main
from safe_music_converter.crypto import (
    KGM_MAGIC,
    KGM_MASK_V2_PRE_DEF,
    KGM_VPR_MASK_DIFF,
    KWM_MAGIC_1,
    QMC1_STATIC_KEY,
    VPR_MAGIC,
    XM_MAGIC,
    XM_MARKER,
    KgmStream,
    _EKEY_V2_KEY1,
    _EKEY_V2_KEY2,
    _EKEY_V2_PREFIX,
    _KGM_SCRAMBLE,
    _SIMPLE_KEY_8,
    _TEA_DELTA,
    _TEA_ROUNDS,
    _kgm_block_pub_value,
    _tea_mix,
    aes128_decrypt_block,
    aes128_ecb_decrypt,
    aes128_ecb_encrypt,
    aes128_encrypt_block,
    aes128_expand_key,
    derive_qmc2_master_key,
    kwm_derive_mask,
    make_qmc2_stream,
    ncm_build_audio_mask,
    ncm_transform_chunk,
    pkcs7_unpad,
    qmc1_transform,
    tea_cbc_decrypt,
    xor_repeating_key,
)
from safe_music_converter.decoders import (
    NCM_CORE_KEY,
    NCM_MAGIC,
    NCM_META_KEY,
    NCM_META_PREFIX,
    clean_output_stem,
)
from safe_music_converter.engine import convert_batch, count_tasks_by_platform, discover_tasks
from safe_music_converter.transcoder import find_ffmpeg

PROJECT_ROOT = Path(__file__).resolve().parent.parent
PACKAGE_ROOT = PROJECT_ROOT / "safe_music_converter"


# ---------------------------------------------------------------------------
# Test-only builders for synthetic NCM / QMC fixtures
# ---------------------------------------------------------------------------


def _tea_encrypt_block(block: int, key_words: tuple[int, int, int, int]) -> int:
    hi = (block >> 32) & 0xFFFFFFFF
    lo = block & 0xFFFFFFFF
    acc = 0
    for _ in range(_TEA_ROUNDS):
        acc = (acc + _TEA_DELTA) & 0xFFFFFFFF
        hi = (hi + _tea_mix(lo, acc, key_words[0], key_words[1])) & 0xFFFFFFFF
        lo = (lo + _tea_mix(hi, acc, key_words[2], key_words[3])) & 0xFFFFFFFF
    return (hi << 32) | lo


def _tea_cbc_encrypt(plaintext: bytes, key16: bytes) -> bytes:
    """Inverse of Tencent tweaked-CBC TEA for constructing valid QMCv2 test EKeys."""
    pad_len = (8 - ((len(plaintext) + 10) % 8)) % 8
    header = bytes([((0xA8) & 0xF8) | pad_len]) + b"\x11" * pad_len + b"\x22\x33"
    body = header + plaintext + b"\x00" * 7
    assert len(body) % 8 == 0
    words = struct.unpack(">IIII", key16)
    iv_prev = 0
    iv_cur = 0
    out = bytearray()
    for i in range(0, len(body), 8):
        chunk = int.from_bytes(body[i : i + 8], "big")
        next_iv = (chunk ^ iv_prev) & 0xFFFFFFFFFFFFFFFF
        enc = _tea_encrypt_block(next_iv, words)
        block = (enc ^ iv_cur) & 0xFFFFFFFFFFFFFFFF
        out.extend(block.to_bytes(8, "big"))
        iv_prev = block
        iv_cur = next_iv
    return bytes(out)


def _encode_ekey_v1(master_key: bytes) -> bytes:
    assert len(master_key) >= 16
    header, tail = master_key[:8], master_key[8:]
    tea_key = bytearray()
    for sk, hk in zip(_SIMPLE_KEY_8, header):
        tea_key.append(sk)
        tea_key.append(hk)
    cipher = _tea_cbc_encrypt(tail, bytes(tea_key))
    return base64.b64encode(header + cipher)


def _encode_ekey_v2(master_key: bytes) -> bytes:
    v1_str = _encode_ekey_v1(master_key) + b"\x00"
    step1 = _tea_cbc_encrypt(v1_str, _EKEY_V2_KEY2)
    step2 = _tea_cbc_encrypt(step1, _EKEY_V2_KEY1)
    return _EKEY_V2_PREFIX + base64.b64encode(step2)


def _build_synthetic_ncm(
    raw_audio: bytes,
    *,
    rc4_key: bytes,
    meta: dict | None = None,
    cover_bytes: bytes = b"",
    cover_pad_extra: int = 0,
) -> bytes:
    buf = bytearray()
    buf.extend(NCM_MAGIC)
    buf.extend(b"\x00\x00")

    key_enc = aes128_ecb_encrypt(b"neteasecloudmusic" + rc4_key, NCM_CORE_KEY)
    key_xor = bytes(b ^ 0x64 for b in key_enc)
    buf.extend(struct.pack("<I", len(key_xor)))
    buf.extend(key_xor)

    if meta is not None:
        meta_json = b"music:" + json.dumps(meta, ensure_ascii=False).encode("utf-8")
        meta_aes = aes128_ecb_encrypt(meta_json, NCM_META_KEY)
        meta_b64 = NCM_META_PREFIX + base64.b64encode(meta_aes)
        meta_xor = bytes(b ^ 0x63 for b in meta_b64)
        buf.extend(struct.pack("<I", len(meta_xor)))
        buf.extend(meta_xor)
    else:
        buf.extend(struct.pack("<I", 0))

    # 4B CRC + 1B gap
    buf.extend(b"\x01\x02\x03\x04\x00")
    image_size = len(cover_bytes)
    image_space = image_size + cover_pad_extra
    buf.extend(struct.pack("<II", image_space, image_size))
    buf.extend(cover_bytes)
    buf.extend(b"\x00" * cover_pad_extra)

    mask = ncm_build_audio_mask(rc4_key)
    buf.extend(ncm_transform_chunk(raw_audio, mask, 0))
    return bytes(buf)


def _make_valid_png_1x1() -> bytes:
    """Create a valid 1x1 red PNG cover image using ffmpeg or stdlib zlib."""
    import zlib

    def _chunk(ctype: bytes, data: bytes) -> bytes:
        body = ctype + data
        return struct.pack(">I", len(data)) + body + struct.pack(">I", zlib.crc32(body) & 0xFFFFFFFF)

    ihdr = struct.pack(">IIBBBBB", 16, 16, 8, 2, 0, 0, 0)
    raw_rows = b"".join(b"\x00" + (b"\x40\x80\xE0" * 16) for _ in range(16))
    return (
        b"\x89PNG\r\n\x1a\n"
        + _chunk(b"IHDR", ihdr)
        + _chunk(b"IDAT", zlib.compress(raw_rows))
        + _chunk(b"IEND", b"")
    )


def _encrypt_kgm_payload(plain: bytes, header_key16: bytes, *, is_vpr: bool = False) -> bytes:
    """Inverse of KuGou KGM/VPR v2-v4 stream cipher for test fixtures."""
    own_key = header_key16 + b"\x00"
    out = bytearray(len(plain))
    for pos, b in enumerate(plain):
        pub_val = _kgm_block_pub_value(pos >> 4)
        msk = _KGM_SCRAMBLE[KGM_MASK_V2_PRE_DEF[pos % 272] ^ pub_val]
        if is_vpr:
            msk ^= KGM_VPR_MASK_DIFF[pos % 17]
        out[pos] = _KGM_SCRAMBLE[b ^ msk] ^ own_key[pos % 17]
    return bytes(out)


def _build_synthetic_kgm(
    raw_audio: bytes,
    *,
    header_key16: bytes,
    is_vpr: bool = False,
    mode: int = 3,
) -> bytes:
    header = bytearray(0x400)
    header[0:16] = VPR_MAGIC if is_vpr else KGM_MAGIC
    header[0x10:0x14] = struct.pack("<I", 0x400)
    header[0x14:0x18] = struct.pack("<I", mode)
    header[0x1C:0x2C] = header_key16
    if mode == 5:
        return bytes(header) + raw_audio
    return bytes(header) + _encrypt_kgm_payload(raw_audio, header_key16, is_vpr=is_vpr)


def _build_synthetic_kwm(raw_audio: bytes, *, file_key8: bytes) -> bytes:
    header = bytearray(0x400)
    header[0:16] = KWM_MAGIC_1
    header[0x18:0x20] = file_key8
    mask32 = kwm_derive_mask(file_key8)
    return bytes(header) + xor_repeating_key(raw_audio, mask32)


def _build_synthetic_xm(raw_audio: bytes, *, fmt_tag: bytes, copy_len: int, mask: int) -> bytes:
    assert len(fmt_tag) == 4
    header = (
        XM_MAGIC
        + fmt_tag
        + XM_MARKER
        + bytes((copy_len & 0xFF, (copy_len >> 8) & 0xFF, (copy_len >> 16) & 0xFF, mask & 0xFF))
    )
    plain_head = raw_audio[:copy_len]
    enc_tail = bytes((b + mask) & 0xFF for b in raw_audio[copy_len:])
    return header + plain_head + enc_tail


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _ffprobe_json(path: Path) -> dict:
    ffprobe_bin = str(Path(find_ffmpeg()).with_name("ffprobe.exe"))
    if not Path(ffprobe_bin).exists():
        ffprobe_bin = "ffprobe"
    proc = subprocess.run(
        [
            ffprobe_bin,
            "-v",
            "error",
            "-show_format",
            "-show_streams",
            "-of",
            "json",
            str(path.resolve()),
        ],
        shell=False,
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=True,
    )
    return json.loads(proc.stdout)


# ---------------------------------------------------------------------------
# 1. Cryptographic correctness & chunked streaming tests
# ---------------------------------------------------------------------------


class TestCryptoPrimitives(unittest.TestCase):
    def test_aes128_nist_fips197_vectors(self) -> None:
        # NIST FIPS-197 Appendix C.1
        key1 = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
        pt1 = bytes.fromhex("00112233445566778899aabbccddeeff")
        ct1 = bytes.fromhex("69c4e0d86a7b0430d8cdb78070b4c55a")
        rks1 = aes128_expand_key(key1)
        self.assertEqual(aes128_encrypt_block(pt1, rks1), ct1)
        self.assertEqual(aes128_decrypt_block(ct1, rks1), pt1)

        # NIST FIPS-197 Appendix B
        key2 = bytes.fromhex("2b7e151628aed2a6abf7158809cf4f3c")
        pt2 = bytes.fromhex("3243f6a8885a308d313198a2e0370734")
        ct2 = bytes.fromhex("3925841d02dc09fbdc118597196a0b32")
        rks2 = aes128_expand_key(key2)
        self.assertEqual(aes128_encrypt_block(pt2, rks2), ct2)
        self.assertEqual(aes128_decrypt_block(ct2, rks2), pt2)

    def test_aes128_ecb_pkcs7_roundtrip_and_strict_unpad(self) -> None:
        key = b"0123456789abcdef"
        for msg in (b"", b"a", b"0123456789abcdef", b"hello-world-long-payload-1234567890"):
            ct = aes128_ecb_encrypt(msg, key)
            self.assertEqual(aes128_ecb_decrypt(ct, key), msg)

        with self.assertRaises(ValueError):
            pkcs7_unpad(b"0123456789abcde\x00")
        with self.assertRaises(ValueError):
            pkcs7_unpad(b"0123456789abcd\x01\x02")
        with self.assertRaises(ValueError):
            pkcs7_unpad(b"short")

    def test_ncm_chunked_streaming_equivalence(self) -> None:
        mask = ncm_build_audio_mask(b"test-rc4-key-for-ncm-stream")
        payload = bytes((i * 37 + 13) & 0xFF for i in range(9000))
        enc = ncm_transform_chunk(payload, mask, 0)
        self.assertEqual(ncm_transform_chunk(enc, mask, 0), payload)

        # Decrypt in uneven chunks across 256-byte boundaries
        out = bytearray()
        pos = 0
        for step in (1, 17, 255, 256, 257, 1023, 5000, 9999):
            if pos >= len(enc):
                break
            chunk = enc[pos : pos + step]
            out.extend(ncm_transform_chunk(chunk, mask, pos))
            pos += len(chunk)
        self.assertEqual(bytes(out), payload)

    def test_qmc1_boundary_and_chunked_equivalence(self) -> None:
        # Exceed 0x7FFF (32767) and 2*0x7FFF to exercise boundary wrap-around
        payload = bytes((i * 19 + 7) & 0xFF for i in range(70000))
        enc = qmc1_transform(payload, QMC1_STATIC_KEY, 0)
        self.assertEqual(qmc1_transform(enc, QMC1_STATIC_KEY, 0), payload)

        out = bytearray()
        pos = 0
        steps = (13, 4096, 28660, 10, 32767, 5000)
        for step in steps:
            if pos >= len(enc):
                break
            chunk = enc[pos : pos + step]
            out.extend(qmc1_transform(chunk, QMC1_STATIC_KEY, pos))
            pos += len(chunk)
        if pos < len(enc):
            out.extend(qmc1_transform(enc[pos:], QMC1_STATIC_KEY, pos))
        self.assertEqual(bytes(out), payload)

    def test_tea_ekey_v1_v2_and_qmc2_streams(self) -> None:
        key16 = b"1234567890ABCDEF"
        secret = b"hello-qq-music-tea-payload"
        ct = _tea_cbc_encrypt(secret, key16)
        self.assertEqual(tea_cbc_decrypt(ct, key16), secret)

        # Short key (<=300B) -> MapStream
        short_master = bytes((i * 11 + 5) & 0xFF for i in range(128))
        ekey_v1 = _encode_ekey_v1(short_master)
        self.assertEqual(derive_qmc2_master_key(ekey_v1), short_master)
        ekey_v2 = _encode_ekey_v2(short_master)
        self.assertEqual(derive_qmc2_master_key(ekey_v2), short_master)

        map_stream = make_qmc2_stream(short_master)
        data = bytes((i * 23) & 0xFF for i in range(40000))
        enc_map = map_stream.decrypt(data, 0)
        out_map = bytearray()
        for off in range(0, len(enc_map), 3333):
            out_map.extend(map_stream.decrypt(enc_map[off : off + 3333], off))
        self.assertEqual(bytes(out_map), data)

        # Long key (>300B) -> Rc4Stream (crosses 0x80 first segment and multiple 0x1400 segments)
        long_master = bytes(((i * 29 + 3) % 251) + 1 for i in range(364))
        self.assertEqual(derive_qmc2_master_key(_encode_ekey_v1(long_master)), long_master)
        rc4_stream = make_qmc2_stream(long_master)
        data2 = bytes((i * 41 + 9) & 0xFF for i in range(25000))
        enc_rc4 = rc4_stream.decrypt(data2, 0)
        out_rc4 = bytearray()
        for off in range(0, len(enc_rc4), 1009):
            out_rc4.extend(rc4_stream.decrypt(enc_rc4[off : off + 1009], off))
        self.assertEqual(bytes(out_rc4), data2)

    def test_kgm_vpr_chunked_streaming_equivalence(self) -> None:
        key16 = bytes(range(0x10, 0x20))
        payload = bytes((i * 53 + 11) & 0xFF for i in range(6000))
        for is_vpr in (False, True):
            enc = _encrypt_kgm_payload(payload, key16, is_vpr=is_vpr)
            stream = KgmStream(key16, is_vpr=is_vpr)
            self.assertEqual(stream.decrypt(enc, 0), payload)
            # Chunked across non-aligned 16-byte and 17-byte boundaries
            out = bytearray()
            pos = 0
            for step in (7, 16, 17, 271, 272, 273, 1500, 9999):
                if pos >= len(enc):
                    break
                chunk = enc[pos : pos + step]
                out.extend(stream.decrypt(chunk, pos))
                pos += len(chunk)
            self.assertEqual(bytes(out), payload)


# ---------------------------------------------------------------------------
# 2. End-to-end integration tests with real local ffmpeg/ffprobe
# ---------------------------------------------------------------------------


class TestEndToEndConversion(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls._tmp_fixtures = tempfile.TemporaryDirectory(prefix="safe_music_fixtures_")
        fx = Path(cls._tmp_fixtures.name)
        ff = find_ffmpeg()

        # Generate real 1-second audio samples in MP3, FLAC, and OGG
        cls.sample_mp3 = fx / "sample.mp3"
        cls.sample_flac = fx / "sample.flac"
        cls.sample_ogg = fx / "sample.ogg"
        cls.sample_png = _make_valid_png_1x1()

        for target, codec_args in (
            (cls.sample_mp3, ["-c:a", "libmp3lame", "-b:a", "192k"]),
            (cls.sample_flac, ["-c:a", "flac"]),
            (cls.sample_ogg, ["-c:a", "libvorbis", "-q:a", "4"]),
        ):
            subprocess.run(
                [
                    ff,
                    "-hide_banner",
                    "-loglevel",
                    "error",
                    "-y",
                    "-f",
                    "lavfi",
                    "-i",
                    "sine=frequency=440:duration=1.2",
                    *codec_args,
                    str(target),
                ],
                shell=False,
                check=True,
            )

    @classmethod
    def tearDownClass(cls) -> None:
        cls._tmp_fixtures.cleanup()

    def test_ncm_mp3_and_flac_with_v3_cover_padding_and_tags(self) -> None:
        with tempfile.TemporaryDirectory(prefix="safe_music_e2e_ncm_") as tmp:
            root = Path(tmp)
            ncm_mp3 = root / "track_mp3.ncm"
            ncm_flac = root / "track_flac.ncm"

            ncm_mp3.write_bytes(
                _build_synthetic_ncm(
                    self.sample_mp3.read_bytes(),
                    rc4_key=b"ncm-mp3-secret-key",
                    meta={
                        "musicName": "夜曲",
                        "artist": [["周杰伦", 1], ["合声嘉宾", 2]],
                        "album": "十一月的萧邦",
                        "format": "mp3",
                    },
                    cover_bytes=self.sample_png,
                    cover_pad_extra=64,  # NetEase v3+ image_space > image_size
                )
            )
            ncm_flac.write_bytes(
                _build_synthetic_ncm(
                    self.sample_flac.read_bytes(),
                    rc4_key=b"ncm-flac-secret-key",
                    meta={
                        "musicName": "稻香",
                        "artist": [["周杰伦", 1]],
                        "album": "魔杰座",
                        "format": "flac",
                    },
                    cover_bytes=self.sample_png,
                    cover_pad_extra=16,
                )
            )

            orig_hash_mp3 = _sha256(ncm_mp3)
            orig_hash_flac = _sha256(ncm_flac)

            # Default mode: MP3 320k (with original MP3 stream copied losslessly)
            tasks = discover_tasks([ncm_mp3, ncm_flac])
            summary = convert_batch(tasks, mode="mp3")
            self.assertEqual(summary.converted, 2)
            self.assertEqual(summary.failed, 0)

            out_mp3 = root / "converted" / "track_mp3.mp3"
            out_flac_as_mp3 = root / "converted" / "track_flac.mp3"
            self.assertTrue(out_mp3.exists())
            self.assertTrue(out_flac_as_mp3.exists())

            # Inspect MP3 stream copy + ID3v2 tags + cover
            probe1 = _ffprobe_json(out_mp3)
            audio_streams1 = [s for s in probe1["streams"] if s["codec_type"] == "audio"]
            video_streams1 = [s for s in probe1["streams"] if s["codec_type"] == "video"]
            self.assertEqual(audio_streams1[0]["codec_name"], "mp3")
            self.assertEqual(len(video_streams1), 1)
            tags1 = {k.lower(): v for k, v in probe1["format"].get("tags", {}).items()}
            self.assertEqual(tags1.get("title"), "夜曲")
            self.assertEqual(tags1.get("artist"), "周杰伦 / 合声嘉宾")
            self.assertEqual(tags1.get("album"), "十一月的萧邦")

            # Inspect FLAC -> 320k MP3 transcode + tags + cover
            probe2 = _ffprobe_json(out_flac_as_mp3)
            audio_streams2 = [s for s in probe2["streams"] if s["codec_type"] == "audio"]
            self.assertEqual(audio_streams2[0]["codec_name"], "mp3")
            self.assertGreaterEqual(int(audio_streams2[0]["bit_rate"]), 300000)
            tags2 = {k.lower(): v for k, v in probe2["format"].get("tags", {}).items()}
            self.assertEqual(tags2.get("title"), "稻香")

            # Original mode preserves lossless FLAC
            out_orig_dir = root / "lossless_out"
            tasks_orig = discover_tasks([ncm_flac], output_dir=out_orig_dir)
            summary_orig = convert_batch(tasks_orig, mode="original")
            self.assertEqual(summary_orig.converted, 1)
            out_flac = out_orig_dir / "track_flac.flac"
            self.assertTrue(out_flac.exists())
            probe3 = _ffprobe_json(out_flac)
            audio_streams3 = [s for s in probe3["streams"] if s["codec_type"] == "audio"]
            self.assertEqual(audio_streams3[0]["codec_name"], "flac")

            # Source files remain untouched
            self.assertEqual(_sha256(ncm_mp3), orig_hash_mp3)
            self.assertEqual(_sha256(ncm_flac), orig_hash_flac)

    def test_qmc_v1_v2_and_keyless_rejection(self) -> None:
        with tempfile.TemporaryDirectory(prefix="safe_music_e2e_qmc_") as tmp:
            root = Path(tmp)
            raw_mp3 = self.sample_mp3.read_bytes()
            raw_flac = self.sample_flac.read_bytes()
            raw_ogg = self.sample_ogg.read_bytes()

            # 1) QMC v1 (.qmc3 -> MP3 exact copy; .qmcflac -> 320k MP3)
            f_qmc3 = root / "legacy_mp3.qmc3"
            f_qmc3.write_bytes(qmc1_transform(raw_mp3, QMC1_STATIC_KEY, 0))
            f_qmcflac = root / "legacy_flac.qmcflac"
            f_qmcflac.write_bytes(qmc1_transform(raw_flac, QMC1_STATIC_KEY, 0))

            # 2) QMC v2 PcV1Legacy (.mflac with MapStream + EKey v1)
            short_master = bytes((i * 17 + 3) & 0xFF for i in range(128))
            ekey_v1 = _encode_ekey_v1(short_master)
            enc_mflac = make_qmc2_stream(short_master).decrypt(raw_flac, 0)
            f_mflac = root / "embedded_map.mflac"
            f_mflac.write_bytes(enc_mflac + ekey_v1 + struct.pack("<I", len(ekey_v1)))

            # 3) QMC v2 QTag (.mgg with Rc4Stream + EKey v2)
            long_master = bytes(((i * 31 + 7) % 251) + 1 for i in range(364))
            ekey_v2 = _encode_ekey_v2(long_master)
            enc_mgg = make_qmc2_stream(long_master).decrypt(raw_ogg, 0)
            qtag_csv = ekey_v2 + b",123456,2"
            f_mgg = root / "embedded_rc4.mgg"
            f_mgg.write_bytes(enc_mgg + qtag_csv + struct.pack(">I", len(qtag_csv)) + b"QTag")

            # 4) Key-less MusicEx v1 (.mflac -> must cleanly reject offline)
            f_musicex = root / "new_keyless.mflac"
            musicex_footer = (
                b"\x00" * (0xC0 - 16)
                + struct.pack("<II", 0xC0, 1)
                + b"musicex\x00"
            )
            f_musicex.write_bytes(b"\x55" * 1024 + musicex_footer)

            tasks = discover_tasks([root])
            summary = convert_batch(tasks, mode="mp3")
            self.assertEqual(summary.total, 5)
            self.assertEqual(summary.converted, 4)
            self.assertEqual(summary.failed, 1)

            # Verify exact lossless byte equality for direct MP3 QMC3
            out_qmc3 = root / "converted" / "legacy_mp3.mp3"
            self.assertEqual(out_qmc3.read_bytes(), raw_mp3)

            # Verify FLAC/OGG QMC files transcoded into valid MP3s
            for name in ("legacy_flac.mp3", "embedded_map.mp3", "embedded_rc4.mp3"):
                out_p = root / "converted" / name
                self.assertTrue(out_p.exists())
                probe = _ffprobe_json(out_p)
                audio = [s for s in probe["streams"] if s["codec_type"] == "audio"]
                self.assertEqual(audio[0]["codec_name"], "mp3")

            # Verify MusicEx error message is explicit and creates no output file
            failed_item = [r for r in summary.results if r.status == "failed"][0]
            self.assertEqual(failed_item.source.name, "new_keyless.mflac")
            self.assertIn("MusicEx", failed_item.detail)
            self.assertFalse((root / "converted" / "new_keyless.mp3").exists())

    def test_subdirs_skip_overwrite_cancel_and_malformed_defense(self) -> None:
        with tempfile.TemporaryDirectory(prefix="safe_music_batch_") as tmp:
            root = Path(tmp)
            sub_a = root / "ArtistA" / "Album1"
            sub_b = root / "ArtistB"
            sub_a.mkdir(parents=True)
            sub_b.mkdir(parents=True)

            raw_mp3 = self.sample_mp3.read_bytes()
            f1 = sub_a / "song1.qmc3"
            f2 = sub_b / "song2.qmc3"
            f_bad = sub_b / "corrupt.ncm"
            f1.write_bytes(qmc1_transform(raw_mp3, QMC1_STATIC_KEY, 0))
            f2.write_bytes(qmc1_transform(raw_mp3, QMC1_STATIC_KEY, 0))
            # Malformed NCM with malicious 0xFFFFFFFF key length
            f_bad.write_bytes(NCM_MAGIC + b"\x00\x00" + struct.pack("<I", 0xFFFFFFFF) + b"\x00" * 64)

            # Run 1 via CLI: preserves subdirs, catches malformed cleanly
            rc = cli_main([str(root), "--mode", "mp3"])
            self.assertEqual(rc, 1)  # 1 malformed file failed
            out1 = root / "converted" / "ArtistA" / "Album1" / "song1.mp3"
            out2 = root / "converted" / "ArtistB" / "song2.mp3"
            self.assertTrue(out1.exists())
            self.assertTrue(out2.exists())

            # Run 2: default skips existing outputs and ignores root/converted itself
            tasks2 = discover_tasks([root])
            self.assertEqual(len(tasks2), 3)
            summary2 = convert_batch(tasks2, mode="mp3", overwrite=False)
            self.assertEqual(summary2.skipped, 2)
            self.assertEqual(summary2.failed, 1)

            # Run 3: cancellation stops before processing
            cancel_ev = threading.Event()
            cancel_ev.set()
            summary3 = convert_batch(tasks2, mode="mp3", cancel_event=cancel_ev)
            self.assertTrue(summary3.cancelled)
            self.assertEqual(len(summary3.results), 0)

    def test_kgm_vpr_kwm_xm_tm_and_plain_audio_end_to_end(self) -> None:
        with tempfile.TemporaryDirectory(prefix="safe_music_e2e_v2_") as tmp:
            root = Path(tmp)
            raw_mp3 = self.sample_mp3.read_bytes()
            raw_flac = self.sample_flac.read_bytes()
            raw_ogg = self.sample_ogg.read_bytes()

            # Create WAV sample for Xiami XM test
            sample_wav = root / "_src_tmp.wav"
            subprocess.run(
                [
                    find_ffmpeg(),
                    "-hide_banner",
                    "-loglevel",
                    "error",
                    "-y",
                    "-f",
                    "lavfi",
                    "-i",
                    "sine=frequency=523:duration=0.8",
                    "-c:a",
                    "pcm_s16le",
                    str(sample_wav),
                ],
                shell=False,
                check=True,
            )
            raw_wav = sample_wav.read_bytes()
            sample_wav.unlink()

            in_dir = root / "library"
            in_dir.mkdir()

            # 1) KuGou KGM (.kgm.flac compound extension -> clean stem .mp3)
            f_kgm = in_dir / "kugou_song.kgm.flac"
            f_kgm.write_bytes(_build_synthetic_kgm(raw_flac, header_key16=b"KUGOU_KEY_16BYTE", is_vpr=False))
            self.assertEqual(clean_output_stem(f_kgm), "kugou_song")

            # 2) KuGou VPR (.vpr -> MP3)
            f_vpr = in_dir / "kugou_vpr.vpr"
            f_vpr.write_bytes(_build_synthetic_kgm(raw_mp3, header_key16=b"VPR_TEST_KEY16BY", is_vpr=True))

            # 3) KuGou KGG mode=5 (must cleanly fail offline)
            f_kgg = in_dir / "kugou_new.kgm"
            f_kgg.write_bytes(_build_synthetic_kgm(raw_mp3, header_key16=b"0123456789ABCDEF", mode=5))

            # 4) KuWo KWM (.kwm -> MP3)
            f_kwm = in_dir / "kuwo_song.kwm"
            f_kwm.write_bytes(_build_synthetic_kwm(raw_flac, file_key8=struct.pack("<Q", 1234567890123)))

            # 5) Xiami XM (.xm -> WAV -> 320k MP3)
            f_xm = in_dir / "xiami_song.xm"
            f_xm.write_bytes(_build_synthetic_xm(raw_wav, fmt_tag=b" WAV", copy_len=44, mask=0x5F))

            # 6) Plain unencrypted FLAC (excluded by default folder scan; included with include_plain_audio=True)
            f_plain = in_dir / "plain_lossless.flac"
            f_plain.write_bytes(raw_flac)

            # Default folder scan excludes plain FLAC (5 encrypted files only)
            tasks_enc_only = discover_tasks([in_dir], include_plain_audio=False)
            self.assertEqual(len(tasks_enc_only), 5)

            # Explicit single plain file is always accepted even if include_plain_audio=False
            tasks_single_plain = discover_tasks([f_plain], include_plain_audio=False)
            self.assertEqual(len(tasks_single_plain), 1)

            # Folder scan with include_plain_audio=True finds all 6
            tasks_all = discover_tasks([in_dir], include_plain_audio=True)
            self.assertEqual(len(tasks_all), 6)
            counts = count_tasks_by_platform(tasks_all)
            self.assertEqual(counts.get("kugou"), 3)
            self.assertEqual(counts.get("kuwo"), 1)
            self.assertEqual(counts.get("xiami"), 1)
            self.assertEqual(counts.get("plain"), 1)

            summary = convert_batch(tasks_all, mode="mp3", mp3_bitrate="256k")
            self.assertEqual(summary.converted, 5)
            self.assertEqual(summary.failed, 1)

            # Verify outputs and clean stems
            out_dir = in_dir / "converted"
            for name in ("kugou_song.mp3", "kugou_vpr.mp3", "kuwo_song.mp3", "xiami_song.mp3", "plain_lossless.mp3"):
                out_file = out_dir / name
                self.assertTrue(out_file.exists(), f"Missing output: {name}")
                probe = _ffprobe_json(out_file)
                audio = [s for s in probe["streams"] if s["codec_type"] == "audio"]
                self.assertEqual(audio[0]["codec_name"], "mp3")

            # VPR wrapping raw MP3 should output byte-identical MP3
            self.assertEqual((out_dir / "kugou_vpr.mp3").read_bytes(), raw_mp3)

            # KGG mode=5 cleanly failed with explicit offline explanation
            failed = [r for r in summary.results if r.status == "failed"][0]
            self.assertEqual(failed.source.name, "kugou_new.kgm")
            self.assertIn("KGG", failed.detail)


# ---------------------------------------------------------------------------
# 3. AST static security audit gate
# ---------------------------------------------------------------------------


class TestStaticSecurityAudit(unittest.TestCase):
    FORBIDDEN_IMPORTS = frozenset({
        "socket",
        "ssl",
        "http",
        "urllib",
        "ftplib",
        "smtplib",
        "telnetlib",
        "xmlrpc",
        "asyncio",
        "requests",
        "httpx",
        "aiohttp",
        "websocket",
        "websockets",
        "sqlite3",
        "winreg",
        "webbrowser",
    })
    FORBIDDEN_BUILTINS = frozenset({"eval", "exec", "compile", "__import__"})

    def _iter_production_files(self) -> list[Path]:
        files = sorted(PACKAGE_ROOT.rglob("*.py"))
        gui_entry = PROJECT_ROOT / "run_gui.py"
        if gui_entry.exists():
            files.append(gui_entry)
        return files

    def test_zero_network_imports_and_safe_subprocess_calls(self) -> None:
        files = self._iter_production_files()
        self.assertGreaterEqual(len(files), 7)

        for py_file in files:
            tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        top = alias.name.split(".")[0]
                        self.assertNotIn(
                            top,
                            self.FORBIDDEN_IMPORTS,
                            f"{py_file.name}: forbidden import '{alias.name}'",
                        )
                elif isinstance(node, ast.ImportFrom) and node.module:
                    top = node.module.split(".")[0]
                    self.assertNotIn(
                        top,
                        self.FORBIDDEN_IMPORTS,
                        f"{py_file.name}: forbidden from-import '{node.module}'",
                    )
                elif isinstance(node, ast.Call):
                    # Ban dynamic eval/exec/__import__
                    if isinstance(node.func, ast.Name):
                        self.assertNotIn(
                            node.func.id,
                            self.FORBIDDEN_BUILTINS,
                            f"{py_file.name}: forbidden builtin call '{node.func.id}'",
                        )
                    # Ban os.system / os.popen / os.remove / shutil.rmtree
                    if isinstance(node.func, ast.Attribute):
                        attr = node.func.attr
                        self.assertNotIn(
                            attr,
                            {"system", "popen", "remove", "rmtree"},
                            f"{py_file.name}: forbidden call '.{attr}()'",
                        )
                        # Only transcoder.py may unlink its own failed temp output file
                        if attr == "unlink":
                            self.assertEqual(
                                py_file.name,
                                "transcoder.py",
                                f"{py_file.name}: unexpected .unlink() outside transcoder.py",
                            )
                        # Subprocess calls must explicitly set shell=False (never True)
                        if attr in {"run", "Popen", "call", "check_call", "check_output"}:
                            for kw in node.keywords:
                                if kw.arg == "shell":
                                    self.assertIsInstance(kw.value, ast.Constant)
                                    self.assertIs(
                                        kw.value.value,
                                        False,
                                        f"{py_file.name}: subprocess shell=True is forbidden",
                                    )


if __name__ == "__main__":
    unittest.main(verbosity=2)

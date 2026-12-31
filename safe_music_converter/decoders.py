"""Offline read-only decoders for NCM, QMC, TM, KGM/VPR, KWM, XM, and plain audio.

All decoders open source files strictly read-only, enforce upper bounds on
header field lengths to resist malformed files, and stream-decrypt payloads
in fixed-size chunks. No network calls or client-state inspection are performed.
"""

from __future__ import annotations

import base64
import json
import shutil
from dataclasses import dataclass, field
from pathlib import Path

from .crypto import (
    KGM_MAGIC,
    KWM_MAGIC_1,
    KWM_MAGIC_2,
    QMC1_STATIC_KEY,
    TM_M4A_HEADER,
    VPR_MAGIC,
    XM_MAGIC,
    XM_MARKER,
    KgmStream,
    aes128_ecb_decrypt,
    derive_qmc2_master_key,
    kwm_derive_mask,
    make_qmc2_stream,
    ncm_build_audio_mask,
    ncm_transform_chunk,
    qmc1_transform,
    xm_build_translate_table,
    xor_repeating_key,
)
from .errors import FormatError, UnsupportedEncryptedFormatError

CHUNK_SIZE = 256 * 1024  # 256 KiB streaming buffer

# NCM constants & safety bounds
NCM_MAGIC = b"CTENFDAM"
NCM_CORE_KEY = b"hzHRAmso5kInbaxW"
NCM_META_KEY = b"#14ljk_!\\]&0U<'("
NCM_META_PREFIX = b"163 key(Don't modify):"
NCM_KEY_PREFIX = b"neteasecloudmusic"

MAX_NCM_KEY_LEN = 1 * 1024 * 1024
MAX_NCM_META_LEN = 4 * 1024 * 1024
MAX_NCM_COVER_LEN = 32 * 1024 * 1024

# Extension groups
NCM_EXTENSIONS = frozenset({".ncm"})

QMC_V1_EXTENSIONS = frozenset({
    ".tkm",
    ".bkcmp3",
    ".bkcm4a",
    ".bkcflac",
    ".bkcwav",
    ".bkcape",
    ".bkcogg",
    ".bkcwma",
    ".666c6163",
    ".6d7033",
    ".6f6767",
    ".6d3461",
    ".776176",
})

QMC_V2_EXTENSIONS = frozenset({
    ".qmc0",
    ".qmc2",
    ".qmc3",
    ".qmc4",
    ".qmc6",
    ".qmc8",
    ".qmcflac",
    ".qmcogg",
    ".mflac",
    ".mflac0",
    ".mgg",
    ".mgg0",
    ".mgg1",
    ".mggl",
    ".mmp4",
})

TM_EXTENSIONS = frozenset({".tm0", ".tm2", ".tm3", ".tm6"})

KGM_EXTENSIONS = frozenset({".kgm", ".kgma", ".vpr"})
KGM_COMPOUND_SUFFIXES = (".kgm.flac", ".vpr.flac")
KGG_EXTENSIONS = frozenset({".kgg"})

KWM_EXTENSIONS = frozenset({".kwm"})
XM_EXTENSIONS = frozenset({".xm"})

# Standard unencrypted non-MP3 audio formats supported for optional MP3 conversion
PLAIN_AUDIO_EXTENSIONS = frozenset({
    ".flac",
    ".wav",
    ".ogg",
    ".m4a",
    ".ape",
    ".wma",
    ".aac",
    ".opus",
    ".aiff",
    ".aif",
})

ENCRYPTED_EXTENSIONS = frozenset(
    NCM_EXTENSIONS
    | QMC_V1_EXTENSIONS
    | QMC_V2_EXTENSIONS
    | TM_EXTENSIONS
    | KGM_EXTENSIONS
    | KGG_EXTENSIONS
    | KWM_EXTENSIONS
    | XM_EXTENSIONS
)

SUPPORTED_EXTENSIONS = frozenset(ENCRYPTED_EXTENSIONS | PLAIN_AUDIO_EXTENSIONS)

PLATFORM_LABELS: dict[str, str] = {
    "netease": "网易云",
    "qq": "QQ音乐",
    "kugou": "酷狗",
    "kuwo": "酷我",
    "xiami": "虾米",
    "plain": "普通音频",
}

_QMC_MAX_EKEY_LEN = 0x500
_QMC_MUSICEX_BLOCK = 0xC0
_BASE64_BYTES = frozenset(
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/="
)


@dataclass(slots=True)
class DecodedTrack:
    """Metadata and container info produced by offline decryption."""

    source_path: Path
    source_kind: str
    container: str
    tags: dict[str, str] = field(default_factory=dict)
    cover_bytes: bytes | None = None
    cover_ext: str | None = None


def classify_platform(path: Path) -> str:
    """Classify a file into platform family or return empty string if unsupported."""
    name_low = path.name.lower()
    for compound in KGM_COMPOUND_SUFFIXES:
        if name_low.endswith(compound):
            return "kugou"
    ext = path.suffix.lower()
    if ext in NCM_EXTENSIONS:
        return "netease"
    if ext in QMC_V1_EXTENSIONS or ext in QMC_V2_EXTENSIONS or ext in TM_EXTENSIONS:
        return "qq"
    if ext in KGM_EXTENSIONS or ext in KGG_EXTENSIONS:
        return "kugou"
    if ext in KWM_EXTENSIONS:
        return "kuwo"
    if ext in XM_EXTENSIONS:
        return "xiami"
    if ext in PLAIN_AUDIO_EXTENSIONS:
        return "plain"
    return ""


def is_encrypted_file(path: Path) -> bool:
    """Return True if path matches one of the supported encrypted music formats."""
    plat = classify_platform(path)
    return bool(plat and plat != "plain")


def is_plain_audio_file(path: Path) -> bool:
    """Return True if path matches a supported standard unencrypted audio format."""
    return classify_platform(path) == "plain"


def is_supported_file(path: Path, *, include_plain_audio: bool = False) -> bool:
    """Return True if path is supported under the selected scan policy."""
    plat = classify_platform(path)
    if not plat:
        return False
    if plat == "plain":
        return include_plain_audio
    return True


def clean_output_stem(path: Path) -> str:
    """Strip single or compound encrypted extensions (e.g. '.kgm.flac') cleanly."""
    name_low = path.name.lower()
    for compound in KGM_COMPOUND_SUFFIXES:
        if name_low.endswith(compound):
            return path.name[: -len(compound)]
    return path.stem


def sniff_audio_container(header: bytes) -> str:
    """Detect standard audio container format from initial decrypted bytes."""
    if len(header) >= 4:
        if header[:4] == b"fLaC":
            return "flac"
        if header[:4] == b"OggS":
            return "ogg"
        if header[:4] == b"MAC ":
            return "ape"
        if header[:3] == b"ID3":
            return "mp3"
        if header[0] == 0xFF and (header[1] & 0xE0) == 0xE0:
            # Distinguish ADTS AAC (layer bits == 00) from MPEG Audio (layer != 00)
            if (header[1] & 0x06) == 0x00 and (header[1] & 0xF6) == 0xF0:
                return "aac"
            return "mp3"
    if len(header) >= 12:
        if header[:4] == b"RIFF" and header[8:12] == b"WAVE":
            return "wav"
        if header[:4] == b"FORM" and header[8:12] in {b"AIFF", b"AIFC"}:
            return "aiff"
        if header[4:8] == b"ftyp":
            return "m4a"
    if len(header) >= 16 and header[:16] == (
        b"\x30\x26\xB2\x75\x8E\x66\xCF\x11\xA6\xD9\x00\xAA\x00\x62\xCE\x6C"
    ):
        return "wma"
    return ""


def sniff_image_ext(data: bytes) -> str | None:
    """Detect embedded cover image extension from magic bytes."""
    if len(data) >= 3 and data[:3] == b"\xFF\xD8\xFF":
        return "jpg"
    if len(data) >= 8 and data[:8] == b"\x89PNG\r\n\x1a\n":
        return "png"
    if len(data) >= 12 and data[:4] == b"RIFF" and data[8:12] == b"WEBP":
        return "webp"
    return None


def _read_exact(fp, size: int, label: str) -> bytes:
    buf = fp.read(size)
    if len(buf) != size:
        raise FormatError(f"Unexpected end of file while reading {label}")
    return buf


def _read_u32le(fp, label: str) -> int:
    return int.from_bytes(_read_exact(fp, 4, label), "little")


# ---------------------------------------------------------------------------
# 1. NetEase Cloud Music (.ncm)
# ---------------------------------------------------------------------------


def _extract_ncm_tags(meta: dict) -> dict[str, str]:
    tags: dict[str, str] = {}
    title = meta.get("musicName")
    if title:
        tags["title"] = str(title).strip()

    artists_raw = meta.get("artist")
    artist_names: list[str] = []
    if isinstance(artists_raw, list):
        for entry in artists_raw:
            if isinstance(entry, (list, tuple)) and entry:
                name = str(entry[0]).strip()
                if name:
                    artist_names.append(name)
            elif isinstance(entry, str) and entry.strip():
                artist_names.append(entry.strip())
    if artist_names:
        tags["artist"] = " / ".join(artist_names)

    album = meta.get("album")
    if album:
        tags["album"] = str(album).strip()
    return tags


def decode_ncm_to_file(source: Path, dest_audio: Path) -> DecodedTrack:
    """Stream-decrypt a NetEase Cloud Music .ncm file into dest_audio."""
    file_size = source.stat().st_size
    if file_size < 0x2C:
        raise FormatError(f"{source.name}: File too small to be a valid NCM file")

    with source.open("rb") as fp:
        magic = _read_exact(fp, 8, "NCM magic")
        if magic != NCM_MAGIC:
            raise FormatError(f"{source.name}: Invalid NCM header magic")
        _read_exact(fp, 2, "NCM header gap")

        key_len = _read_u32le(fp, "NCM key length")
        if key_len == 0 or key_len > MAX_NCM_KEY_LEN or key_len > file_size - fp.tell():
            raise FormatError(f"{source.name}: Invalid NCM key section length ({key_len})")
        key_enc = bytes(b ^ 0x64 for b in _read_exact(fp, key_len, "NCM key payload"))
        try:
            key_plain = aes128_ecb_decrypt(key_enc, NCM_CORE_KEY)
        except ValueError as exc:
            raise FormatError(f"{source.name}: Failed to decrypt NCM key ({exc})") from exc
        if not key_plain.startswith(NCM_KEY_PREFIX):
            raise FormatError(f"{source.name}: Decrypted NCM key prefix mismatch")
        rc4_key = key_plain[len(NCM_KEY_PREFIX) :]
        mask256 = ncm_build_audio_mask(rc4_key)

        meta_len = _read_u32le(fp, "NCM metadata length")
        if meta_len > MAX_NCM_META_LEN or meta_len > file_size - fp.tell():
            raise FormatError(f"{source.name}: Invalid NCM metadata length ({meta_len})")
        meta: dict = {}
        if meta_len > 0:
            meta_xor = bytes(b ^ 0x63 for b in _read_exact(fp, meta_len, "NCM metadata"))
            if meta_xor.startswith(NCM_META_PREFIX):
                try:
                    b64_payload = base64.b64decode(meta_xor[len(NCM_META_PREFIX) :])
                    meta_plain = aes128_ecb_decrypt(b64_payload, NCM_META_KEY)
                    if meta_plain.startswith(b"music:"):
                        meta = json.loads(meta_plain[6:].decode("utf-8", errors="replace"))
                except (ValueError, json.JSONDecodeError):
                    meta = {}

        _read_exact(fp, 5, "NCM CRC/gap")
        cover_bytes: bytes | None = None
        cover_ext: str | None = None
        remaining = file_size - fp.tell()
        if remaining < 8:
            raise FormatError(f"{source.name}: Truncated NCM cover header")
        image_space = _read_u32le(fp, "NCM image frame size")
        image_size = _read_u32le(fp, "NCM image data size")
        remaining = file_size - fp.tell()

        if image_size > MAX_NCM_COVER_LEN or image_space > MAX_NCM_COVER_LEN:
            raise FormatError(f"{source.name}: Oversized NCM cover section")
        if image_size > remaining:
            raise FormatError(f"{source.name}: NCM cover size exceeds file length")

        if image_size > 0:
            raw_cover = _read_exact(fp, image_size, "NCM cover image")
            detected_ext = sniff_image_ext(raw_cover)
            if detected_ext:
                cover_bytes = raw_cover
                cover_ext = detected_ext

        extra_pad = image_space - image_size if image_space >= image_size else 0
        if extra_pad > file_size - fp.tell():
            raise FormatError(f"{source.name}: NCM cover padding exceeds file length")
        if extra_pad > 0:
            fp.seek(extra_pad, 1)

        if fp.tell() >= file_size:
            raise FormatError(f"{source.name}: NCM contains no audio payload")

        head_sample = bytearray()
        offset = 0
        with dest_audio.open("wb") as out_fp:
            while True:
                chunk = fp.read(CHUNK_SIZE)
                if not chunk:
                    break
                plain_chunk = ncm_transform_chunk(chunk, mask256, offset)
                if len(head_sample) < 64:
                    head_sample.extend(plain_chunk[: 64 - len(head_sample)])
                out_fp.write(plain_chunk)
                offset += len(chunk)

    container = sniff_audio_container(bytes(head_sample))
    if not container:
        meta_fmt = str(meta.get("format", "")).lower().strip()
        if meta_fmt in {"mp3", "flac", "ogg", "m4a", "wav"}:
            container = meta_fmt
        else:
            raise FormatError(f"{source.name}: Decrypted NCM audio header is unrecognized")

    return DecodedTrack(
        source_path=source,
        source_kind="ncm",
        container=container,
        tags=_extract_ncm_tags(meta),
        cover_bytes=cover_bytes,
        cover_ext=cover_ext,
    )


# ---------------------------------------------------------------------------
# 2. QQ Music QMC v1 / v2 & legacy TM
# ---------------------------------------------------------------------------


@dataclass(slots=True)
class _QmcFooter:
    size: int
    ekey: str | None
    kind: str


def _is_base64_ascii(data: bytes) -> bool:
    return bool(data) and all(b in _BASE64_BYTES for b in data)


def parse_qmc_footer(tail: bytes) -> _QmcFooter | None:
    """Parse trailing QMC v2 footer (last <=1024 bytes)."""
    if len(tail) < 8:
        return None

    if tail.endswith(b"STag"):
        body = tail[:-4]
        payload, size_bytes = body[:-4], body[-4:]
        payload_len = int.from_bytes(size_bytes, "big")
        if payload_len > len(payload):
            raise FormatError("Invalid QMC STag footer length")
        return _QmcFooter(size=payload_len + 8, ekey=None, kind="STag")

    if tail.endswith(b"QTag"):
        body = tail[:-4]
        payload, size_bytes = body[:-4], body[-4:]
        payload_len = int.from_bytes(size_bytes, "big")
        if payload_len > len(payload):
            raise FormatError("Invalid QMC QTag footer length")
        parts = payload[len(payload) - payload_len :].decode("utf-8", errors="replace").split(",")
        if len(parts) != 3 or parts[2] != "2" or not parts[1].isdigit():
            raise FormatError("Malformed QMC QTag metadata")
        ekey = parts[0]
        if not _is_base64_ascii(ekey.encode("latin-1")):
            raise FormatError("Invalid QMC QTag EKey encoding")
        return _QmcFooter(size=payload_len + 8, ekey=ekey, kind="QTag")

    if tail.endswith(b"musicex\x00"):
        payload = tail[:-8]
        if len(payload) < 8:
            raise FormatError("Truncated QMC MusicEx footer")
        version = int.from_bytes(payload[-4:], "little")
        if version != 1:
            raise UnsupportedEncryptedFormatError(
                f"Unsupported QQ Music MusicEx version ({version}); offline mode cannot decrypt without embedded key"
            )
        block_len = int.from_bytes(payload[-8:-4], "little")
        if block_len != _QMC_MUSICEX_BLOCK:
            raise FormatError(f"Unexpected QMC MusicEx block length (0x{block_len:X})")
        return _QmcFooter(size=_QMC_MUSICEX_BLOCK + 12, ekey=None, kind="MusicEx")

    payload, size_bytes = tail[:-4], tail[-4:]
    payload_len = int.from_bytes(size_bytes, "little")
    if payload_len == 0 or payload_len > _QMC_MAX_EKEY_LEN or payload_len > len(payload):
        return None
    ekey_bytes = payload[len(payload) - payload_len :]
    nul = ekey_bytes.find(b"\x00")
    if nul != -1:
        ekey_bytes = ekey_bytes[:nul]
    if not _is_base64_ascii(ekey_bytes):
        return None
    return _QmcFooter(size=payload_len + 4, ekey=ekey_bytes.decode("latin-1"), kind="PcV1Legacy")


def _stream_decrypt_range(
    source: Path,
    dest_audio: Path,
    start_offset: int,
    payload_size: int,
    transform_fn,
) -> str:
    head_sample = bytearray()
    offset = 0
    remaining = payload_size
    with source.open("rb") as in_fp, dest_audio.open("wb") as out_fp:
        if start_offset > 0:
            in_fp.seek(start_offset)
        while remaining > 0:
            chunk = in_fp.read(min(CHUNK_SIZE, remaining))
            if not chunk:
                break
            plain_chunk = transform_fn(chunk, offset)
            if len(head_sample) < 64:
                head_sample.extend(plain_chunk[: 64 - len(head_sample)])
            out_fp.write(plain_chunk)
            offset += len(chunk)
            remaining -= len(chunk)
    return sniff_audio_container(bytes(head_sample).lstrip(b"\x00")[:64])


def decode_qmc_to_file(source: Path, dest_audio: Path) -> DecodedTrack:
    """Stream-decrypt a QQ Music QMC v1 or embedded-key QMC v2 file."""
    file_size = source.stat().st_size
    if file_size < 16:
        raise FormatError(f"{source.name}: File too small to be a valid QMC file")

    ext = source.suffix.lower()

    if ext in QMC_V1_EXTENSIONS:
        container = _stream_decrypt_range(
            source,
            dest_audio,
            0,
            file_size,
            lambda chunk, off: qmc1_transform(chunk, QMC1_STATIC_KEY, off),
        )
        if not container:
            raise FormatError(f"{source.name}: Decrypted QMC v1 audio header is unrecognized")
        return DecodedTrack(source_path=source, source_kind="qmc-v1", container=container)

    tail_len = min(1024, file_size)
    with source.open("rb") as fp:
        fp.seek(file_size - tail_len)
        tail = fp.read(tail_len)
        fp.seek(0)
        raw_head = fp.read(64)

    footer = parse_qmc_footer(tail)

    if footer is not None:
        if not footer.ekey:
            raise UnsupportedEncryptedFormatError(
                f"{source.name}: QQ 音乐 {footer.kind} 为无内嵌密钥新版格式，纯离线模式不读取客户端凭据也不联网取钥"
            )
        payload_size = file_size - footer.size
        if payload_size <= 0:
            raise FormatError(f"{source.name}: QMC v2 footer exceeds file size")
        try:
            master_key = derive_qmc2_master_key(footer.ekey.encode("latin-1"))
            stream = make_qmc2_stream(master_key)
        except ValueError as exc:
            if footer.kind == "PcV1Legacy":
                v1_head = qmc1_transform(raw_head, QMC1_STATIC_KEY, 0)
                if sniff_audio_container(v1_head):
                    container = _stream_decrypt_range(
                        source,
                        dest_audio,
                        0,
                        file_size,
                        lambda chunk, off: qmc1_transform(chunk, QMC1_STATIC_KEY, off),
                    )
                    return DecodedTrack(
                        source_path=source, source_kind="qmc-v1", container=container
                    )
            raise FormatError(f"{source.name}: Failed to derive QMC v2 key ({exc})") from exc

        container = _stream_decrypt_range(source, dest_audio, 0, payload_size, stream.decrypt)
        if not container:
            raise FormatError(f"{source.name}: Decrypted QMC v2 audio header is unrecognized")
        return DecodedTrack(
            source_path=source,
            source_kind=f"qmc-v2:{footer.kind}",
            container=container,
        )

    v1_head = qmc1_transform(raw_head, QMC1_STATIC_KEY, 0)
    if not sniff_audio_container(v1_head):
        raise FormatError(
            f"{source.name}: Neither a valid QMC v2 footer nor a QMC v1 static-key stream"
        )
    container = _stream_decrypt_range(
        source,
        dest_audio,
        0,
        file_size,
        lambda chunk, off: qmc1_transform(chunk, QMC1_STATIC_KEY, off),
    )
    if not container:
        raise FormatError(f"{source.name}: Decrypted QMC v1 audio header is unrecognized")
    return DecodedTrack(source_path=source, source_kind="qmc-v1", container=container)


def decode_tm_to_file(source: Path, dest_audio: Path) -> DecodedTrack:
    """Repair QQ Music legacy .tm0/.tm2/.tm3/.tm6 header into standard M4A/MP3."""
    file_size = source.stat().st_size
    if file_size < 16:
        raise FormatError(f"{source.name}: File too small to be a valid TM file")
    with source.open("rb") as in_fp:
        head = in_fp.read(16)
        # Some tm0/tm3 files are already plain MP3 streams
        raw_fmt = sniff_audio_container(head)
        in_fp.seek(0)
        with dest_audio.open("wb") as out_fp:
            if raw_fmt == "mp3":
                shutil.copyfileobj(in_fp, out_fp, length=CHUNK_SIZE)
                return DecodedTrack(source_path=source, source_kind="qq-tm", container="mp3")
            first_chunk = in_fp.read(CHUNK_SIZE)
            out_fp.write(TM_M4A_HEADER + first_chunk[8:])
            shutil.copyfileobj(in_fp, out_fp, length=CHUNK_SIZE)
    return DecodedTrack(source_path=source, source_kind="qq-tm", container="m4a")


# ---------------------------------------------------------------------------
# 3. KuGou KGM / KGMA / VPR (offline v2/v3/v4; cleanly rejects KGG v5)
# ---------------------------------------------------------------------------


def decode_kgm_to_file(source: Path, dest_audio: Path) -> DecodedTrack:
    """Stream-decrypt KuGou .kgm / .kgma / .vpr (v2/v3/v4) using pure code tables."""
    file_size = source.stat().st_size
    if file_size < 0x30:
        raise FormatError(f"{source.name}: File too small to be a valid KGM/VPR file")

    with source.open("rb") as fp:
        head = _read_exact(fp, 0x2C, "KGM/VPR header")

    magic = head[:16]
    is_vpr = magic == VPR_MAGIC
    is_kgm = magic == KGM_MAGIC
    if not is_kgm and not is_vpr:
        if source.suffix.lower() == ".kgg":
            raise UnsupportedEncryptedFormatError(
                f"{source.name}: 酷狗新版 KGG 格式需要读取本地客户端数据库密钥，纯离线模式不支持"
            )
        raise FormatError(f"{source.name}: Invalid KGM/VPR magic header")

    header_len = int.from_bytes(head[0x10:0x14], "little")
    crypto_mode = int.from_bytes(head[0x14:0x18], "little")
    file_key16 = head[0x1C:0x2C]

    if crypto_mode == 5:
        raise UnsupportedEncryptedFormatError(
            f"{source.name}: 酷狗新版 KGG(mode=5) 需要读取客户端本地数据库密钥，纯离线模式不支持"
        )
    if header_len < 0x2C or header_len >= file_size:
        raise FormatError(f"{source.name}: Invalid KGM/VPR header length ({header_len})")

    stream = KgmStream(file_key16, is_vpr=is_vpr)
    payload_size = file_size - header_len
    container = _stream_decrypt_range(
        source, dest_audio, header_len, payload_size, stream.decrypt
    )
    if not container:
        raise FormatError(f"{source.name}: Decrypted KGM/VPR audio header is unrecognized")

    kind = f"vpr-v{crypto_mode}" if is_vpr else f"kgm-v{crypto_mode}"
    return DecodedTrack(source_path=source, source_kind=kind, container=container)


# ---------------------------------------------------------------------------
# 4. KuWo KWM (offline header key + zero-block fallback)
# ---------------------------------------------------------------------------

_KWM_HEADER_LEN = 0x400
_KWM_KEY_LEN = 32


def _kwm_probe_key(sample_body: bytes, key32: bytes) -> str:
    probe = xor_repeating_key(sample_body[:4096], key32)
    return sniff_audio_container(probe.lstrip(b"\x00")[:64])


def decode_kwm_to_file(source: Path, dest_audio: Path) -> DecodedTrack:
    """Stream-decrypt KuWo .kwm file offline."""
    file_size = source.stat().st_size
    if file_size < 16:
        raise FormatError(f"{source.name}: File too small to be a valid KWM file")

    with source.open("rb") as fp:
        head16 = fp.read(16)
        if head16 != KWM_MAGIC_1 and head16 != KWM_MAGIC_2:
            # Some legacy .kwm files are unencrypted AAC streams
            if sniff_audio_container(head16) == "aac":
                fp.seek(0)
                with dest_audio.open("wb") as out_fp:
                    shutil.copyfileobj(fp, out_fp, length=CHUNK_SIZE)
                return DecodedTrack(source_path=source, source_kind="kwm-raw", container="aac")
            raise FormatError(f"{source.name}: Invalid KWM header magic")

        if file_size <= _KWM_HEADER_LEN + 16:
            raise FormatError(f"{source.name}: KWM file too small")

        fp.seek(0x18)
        file_key8 = _read_exact(fp, 8, "KWM key field")
        fp.seek(_KWM_HEADER_LEN)
        sample_body = fp.read(min(65536, file_size - _KWM_HEADER_LEN))

    # Primary: derive 32-byte key from header bytes 0x18..0x20
    chosen_key: bytes | None = kwm_derive_mask(file_key8)
    if not _kwm_probe_key(sample_body, chosen_key):
        # Fallback: scan repeated 32-byte blocks (encrypted zero padding reveals key)
        chosen_key = None
        candidates: list[bytes] = []
        blocks = len(sample_body) // _KWM_KEY_LEN
        prev = sample_body[:_KWM_KEY_LEN]
        for idx in range(1, min(2048, blocks)):
            cur = sample_body[idx * _KWM_KEY_LEN : (idx + 1) * _KWM_KEY_LEN]
            if cur == prev:
                candidates.append(cur)
            prev = cur
        if len(prev) == _KWM_KEY_LEN:
            candidates.append(prev[16:] + prev[:16])

        for cand in candidates:
            if _kwm_probe_key(sample_body, cand):
                chosen_key = cand
                break
        if chosen_key is None:
            for idx in range(min(64, blocks)):
                cand = sample_body[idx * _KWM_KEY_LEN : (idx + 1) * _KWM_KEY_LEN]
                if _kwm_probe_key(sample_body, cand):
                    chosen_key = cand
                    break

    if chosen_key is None:
        raise FormatError(f"{source.name}: Unable to recover valid KWM decryption key")

    key_final = chosen_key

    def _kwm_transform(chunk: bytes, offset: int) -> bytes:
        phase = offset & (_KWM_KEY_LEN - 1)
        rotated = key_final if phase == 0 else key_final[phase:] + key_final[:phase]
        return xor_repeating_key(chunk, rotated)

    payload_size = file_size - _KWM_HEADER_LEN
    container = _stream_decrypt_range(
        source, dest_audio, _KWM_HEADER_LEN, payload_size, _kwm_transform
    )
    if not container:
        raise FormatError(f"{source.name}: Decrypted KWM audio header is unrecognized")
    return DecodedTrack(source_path=source, source_kind="kwm", container=container)


# ---------------------------------------------------------------------------
# 5. Xiami Music (.xm) offline decoder
# ---------------------------------------------------------------------------


def decode_xm_to_file(source: Path, dest_audio: Path) -> DecodedTrack:
    """Stream-decrypt Xiami Music .xm container offline."""
    file_size = source.stat().st_size
    if file_size <= 16:
        raise FormatError(f"{source.name}: File too small to be a valid Xiami XM file")

    with source.open("rb") as fp:
        header = _read_exact(fp, 16, "Xiami XM header")
        if header[:4] != XM_MAGIC or header[8:12] != XM_MARKER:
            raise FormatError(f"{source.name}: Invalid Xiami XM header signature")

        declared_fmt = header[4:8].decode("ascii", errors="ignore").strip().lower()
        copy_len = header[12] | (header[13] << 8) | (header[14] << 16)
        mask = header[15]
        payload_total = file_size - 16
        if copy_len > payload_total:
            raise FormatError(f"{source.name}: Xiami XM plain-header length exceeds file size")

        table = xm_build_translate_table(mask)
        head_sample = bytearray()

        with dest_audio.open("wb") as out_fp:
            # Copy unencrypted audio header prefix directly
            rem_copy = copy_len
            while rem_copy > 0:
                chunk = fp.read(min(CHUNK_SIZE, rem_copy))
                if not chunk:
                    break
                if len(head_sample) < 64:
                    head_sample.extend(chunk[: 64 - len(head_sample)])
                out_fp.write(chunk)
                rem_copy -= len(chunk)

            # Unmask encrypted remainder via C-speed bytes.translate
            while True:
                chunk = fp.read(CHUNK_SIZE)
                if not chunk:
                    break
                plain_chunk = chunk.translate(table)
                if len(head_sample) < 64:
                    head_sample.extend(plain_chunk[: 64 - len(head_sample)])
                out_fp.write(plain_chunk)

    container = sniff_audio_container(bytes(head_sample))
    if not container:
        if declared_fmt in {"mp3", "flac", "wav", "m4a", "aac", "ogg"}:
            container = declared_fmt
        else:
            raise FormatError(f"{source.name}: Decrypted Xiami XM audio header is unrecognized")
    return DecodedTrack(source_path=source, source_kind="xiami-xm", container=container)


# ---------------------------------------------------------------------------
# 6. Plain standard audio pass-through (FLAC/WAV/OGG/M4A/APE/WMA -> MP3)
# ---------------------------------------------------------------------------


def decode_plain_audio_to_file(source: Path, dest_audio: Path) -> DecodedTrack:
    """Copy a standard unencrypted audio file read-only into staging for transcoding."""
    file_size = source.stat().st_size
    if file_size < 16:
        raise FormatError(f"{source.name}: Audio file is too small or empty")

    with source.open("rb") as in_fp:
        head = in_fp.read(64)
        in_fp.seek(0)
        with dest_audio.open("wb") as out_fp:
            shutil.copyfileobj(in_fp, out_fp, length=CHUNK_SIZE)

    ext_fmt = source.suffix.lower().lstrip(".")
    if ext_fmt == "aif":
        ext_fmt = "aiff"
    container = sniff_audio_container(head) or ext_fmt
    return DecodedTrack(source_path=source, source_kind="plain", container=container)


# ---------------------------------------------------------------------------
# Unified dispatcher
# ---------------------------------------------------------------------------


def decode_encrypted_file(source: Path, dest_audio: Path) -> DecodedTrack:
    """Dispatch decoding by format for NCM, QMC, TM, KGM/VPR, KWM, XM, and plain audio."""
    plat = classify_platform(source)
    ext = source.suffix.lower()
    if plat == "netease":
        return decode_ncm_to_file(source, dest_audio)
    if plat == "qq":
        if ext in TM_EXTENSIONS:
            return decode_tm_to_file(source, dest_audio)
        return decode_qmc_to_file(source, dest_audio)
    if plat == "kugou":
        return decode_kgm_to_file(source, dest_audio)
    if plat == "kuwo":
        return decode_kwm_to_file(source, dest_audio)
    if plat == "xiami":
        return decode_xm_to_file(source, dest_audio)
    if plat == "plain":
        return decode_plain_audio_to_file(source, dest_audio)
    raise FormatError(f"{source.name}: Unsupported extension '{ext}'")

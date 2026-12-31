"""Safe local ffmpeg wrapper and atomic output finalization.

Security invariants:
- Subprocesses are strictly invoked with argument lists (shell=False).
- Input paths are resolved to absolute paths to prevent option-injection.
- Final files are written via atomic temp-file replacement and verified never
  to overwrite the original encrypted source file.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
from pathlib import Path

from .decoders import DecodedTrack
from .errors import SafetyViolationError, TranscodeError

DEFAULT_MP3_BITRATE = "320k"
_CREATE_NO_WINDOW = 0x08000000 if sys.platform == "win32" else 0


def find_ffmpeg() -> str:
    """Locate local ffmpeg executable without downloading anything."""
    env_override = os.environ.get("SAFE_MUSIC_FFMPEG", "").strip()
    if env_override:
        candidate = Path(env_override)
        if candidate.is_file():
            return str(candidate.resolve())
        raise TranscodeError(f"SAFE_MUSIC_FFMPEG does not point to a valid file: {env_override}")

    # Check bundled/sibling ffmpeg beside executable or package root first
    exe_name = "ffmpeg.exe" if sys.platform == "win32" else "ffmpeg"
    if getattr(sys, "frozen", False):
        app_dir = Path(sys.executable).resolve().parent
        sibling = app_dir / exe_name
        if sibling.is_file():
            return str(sibling)
    else:
        pkg_root = Path(__file__).resolve().parent.parent
        sibling = pkg_root / exe_name
        if sibling.is_file():
            return str(sibling)

    found = shutil.which("ffmpeg")
    if found:
        return str(Path(found).resolve())

    raise TranscodeError(
        "Local ffmpeg executable not found in PATH. "
        "Please install ffmpeg, place ffmpeg.exe beside the app, or set SAFE_MUSIC_FFMPEG."
    )


def _atomic_install_file(staged_file: Path, target_path: Path, source_path: Path) -> None:
    """Atomically install staged_file to target_path while guaranteeing source protection."""
    resolved_target = target_path.resolve()
    resolved_source = source_path.resolve()
    if resolved_target == resolved_source:
        raise SafetyViolationError(
            f"Refusing to overwrite original encrypted source file: {source_path}"
        )

    target_path.parent.mkdir(parents=True, exist_ok=True)
    tmp_dest = target_path.parent / f".{target_path.name}.{os.getpid()}.tmp"
    try:
        shutil.copyfile(staged_file, tmp_dest)
        os.replace(tmp_dest, target_path)
    except Exception:
        if tmp_dest.exists():
            try:
                tmp_dest.unlink()
            except OSError:
                pass
        raise


def _run_ffmpeg(ffmpeg_bin: str, args: list[str]) -> None:
    cmd = [ffmpeg_bin, "-hide_banner", "-loglevel", "error", "-nostdin", "-y", *args]
    proc = subprocess.run(
        cmd,
        shell=False,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
        creationflags=_CREATE_NO_WINDOW,
    )
    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout or "").strip()
        raise TranscodeError(f"ffmpeg exited with code {proc.returncode}: {detail}")


def _build_metadata_args(tags: dict[str, str]) -> list[str]:
    args: list[str] = []
    for key in ("title", "artist", "album"):
        val = tags.get(key)
        if val:
            args.extend(["-metadata", f"{key}={val}"])
    return args


def _stage_cover_file(decoded: DecodedTrack, work_dir: Path) -> Path | None:
    if not decoded.cover_bytes or not decoded.cover_ext:
        return None
    cover_path = work_dir / f"cover.{decoded.cover_ext}"
    cover_path.write_bytes(decoded.cover_bytes)
    return cover_path


def finalize_track(
    decoded: DecodedTrack,
    raw_audio_path: Path,
    target_path: Path,
    *,
    mode: str = "mp3",
    mp3_bitrate: str = DEFAULT_MP3_BITRATE,
    work_dir: Path,
    ffmpeg_bin: str | None = None,
) -> Path:
    """Transcode (when needed), embed tags/cover, and atomically write target_path.

    Modes:
      - ``"mp3"``: Always output ``.mp3``. If the decrypted audio is already MP3,
        copy the audio stream losslessly without re-encoding; otherwise transcode
        to MP3 using ``libmp3lame`` at ``mp3_bitrate``.
      - ``"original"``: Preserve the decrypted container format without re-encoding,
        embedding any extracted NCM tags/cover when supported.
    """
    if mode not in {"mp3", "original"}:
        raise ValueError(f"Unsupported output mode: {mode}")

    if target_path.resolve() == decoded.source_path.resolve():
        raise SafetyViolationError(
            f"Refusing to overwrite original encrypted source file: {decoded.source_path}"
        )

    has_extra_meta = bool(decoded.tags or (decoded.cover_bytes and decoded.cover_ext))

    # Fast path: original container is already target format and no extra metadata to inject
    if (mode == "original" and not has_extra_meta) or (
        mode == "mp3" and decoded.container == "mp3" and not has_extra_meta
    ):
        _atomic_install_file(raw_audio_path, target_path, decoded.source_path)
        return target_path

    # Original mode for containers where ffmpeg tag/cover remuxing is unnecessary or fragile
    if mode == "original" and decoded.container not in {"mp3", "flac"}:
        _atomic_install_file(raw_audio_path, target_path, decoded.source_path)
        return target_path

    ff = ffmpeg_bin or find_ffmpeg()
    cover_path = _stage_cover_file(decoded, work_dir)
    raw_abs = str(raw_audio_path.resolve())
    out_ext = "mp3" if mode == "mp3" else decoded.container
    staged_out = work_dir / f"final.{out_ext}"
    staged_abs = str(staged_out.resolve())

    def _build_args(include_cover: bool) -> list[str]:
        args = ["-i", raw_abs]
        if include_cover and cover_path is not None:
            args.extend(["-i", str(cover_path.resolve())])
            args.extend(["-map", "0:a:0", "-map", "1:v:0"])
        else:
            args.extend(["-map", "0:a:0", "-map", "0:v?"])

        args.extend(["-map_metadata", "0"])

        if mode == "mp3":
            if decoded.container == "mp3":
                args.extend(["-c:a", "copy"])
            else:
                args.extend(["-c:a", "libmp3lame", "-b:a", mp3_bitrate])
            args.extend(["-id3v2_version", "3"])
        else:
            args.extend(["-c:a", "copy"])
            if decoded.container == "mp3":
                args.extend(["-id3v2_version", "3"])

        if include_cover and cover_path is not None:
            args.extend([
                "-c:v", "copy",
                "-disposition:v:0", "attached_pic",
                "-metadata:s:v", "title=Album cover",
                "-metadata:s:v", "comment=Cover (front)",
            ])
        else:
            args.extend(["-c:v", "copy"])

        args.extend(_build_metadata_args(decoded.tags))
        args.append(staged_abs)
        return args

    try:
        _run_ffmpeg(ff, _build_args(include_cover=cover_path is not None))
    except TranscodeError:
        if cover_path is not None:
            # Fallback without external cover in case of malformed embedded cover image
            _run_ffmpeg(ff, _build_args(include_cover=False))
        else:
            raise

    _atomic_install_file(staged_out, target_path, decoded.source_path)
    return target_path

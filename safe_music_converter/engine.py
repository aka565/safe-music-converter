"""Batch discovery and safe offline conversion engine."""

from __future__ import annotations

import tempfile
import threading
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Literal, Sequence

from .decoders import (
    clean_output_stem,
    classify_platform,
    decode_encrypted_file,
    is_supported_file,
)
from .errors import SafeConverterError, SafetyViolationError
from .transcoder import DEFAULT_MP3_BITRATE, finalize_track, find_ffmpeg

DEFAULT_OUTPUT_SUBDIR = "converted"

StatusKind = Literal["converted", "skipped", "failed"]


@dataclass(slots=True)
class ConversionTask:
    """Single source-to-destination task unit."""

    source: Path
    output_root: Path
    rel_subdir: Path = field(default_factory=lambda: Path("."))
    platform: str = ""


@dataclass(slots=True)
class ConversionResult:
    """Outcome of converting a single audio file."""

    source: Path
    target: Path | None
    status: StatusKind
    detail: str
    source_kind: str = ""
    container: str = ""


@dataclass(slots=True)
class BatchSummary:
    """Aggregated statistics for a batch conversion run."""

    total: int
    converted: int
    skipped: int
    failed: int
    cancelled: bool
    results: list[ConversionResult]


def _is_within(child: Path, parent: Path) -> bool:
    try:
        child.resolve().relative_to(parent.resolve())
        return True
    except ValueError:
        return False


def discover_tasks(
    inputs: Sequence[Path],
    output_dir: Path | None = None,
    *,
    include_plain_audio: bool = False,
) -> list[ConversionTask]:
    """Expand files and folders into deduplicated ConversionTask items.

    - Explicitly provided single files are accepted for both encrypted and
      standard non-MP3 audio formats.
    - Directories recursively scan encrypted formats by default, and also include
      standard unencrypted non-MP3 audio when ``include_plain_audio=True``.
    - Always skips ``D / "converted"`` and ``output_dir`` when nested inside input.
    """
    tasks: list[ConversionTask] = []
    seen_sources: set[Path] = set()
    explicit_out = output_dir.resolve() if output_dir is not None else None

    for raw_item in inputs:
        item = Path(raw_item).resolve()
        if not item.exists():
            continue

        if item.is_file():
            # Explicitly added single files always accept plain audio too
            if not is_supported_file(item, include_plain_audio=True):
                continue
            if item in seen_sources:
                continue
            seen_sources.add(item)
            out_root = (
                explicit_out
                if explicit_out is not None
                else (item.parent / DEFAULT_OUTPUT_SUBDIR)
            )
            tasks.append(
                ConversionTask(
                    source=item,
                    output_root=out_root,
                    rel_subdir=Path("."),
                    platform=classify_platform(item),
                )
            )
            continue

        if item.is_dir():
            out_root = (
                explicit_out
                if explicit_out is not None
                else (item / DEFAULT_OUTPUT_SUBDIR)
            )
            default_converted_dir = (item / DEFAULT_OUTPUT_SUBDIR).resolve()
            for candidate in sorted(item.rglob("*")):
                if not candidate.is_file():
                    continue
                if not is_supported_file(
                    candidate, include_plain_audio=include_plain_audio
                ):
                    continue
                resolved = candidate.resolve()
                if _is_within(resolved, default_converted_dir):
                    continue
                if explicit_out is not None and _is_within(resolved, explicit_out):
                    continue
                if resolved in seen_sources:
                    continue
                seen_sources.add(resolved)
                rel_parent = resolved.parent.relative_to(item)
                tasks.append(
                    ConversionTask(
                        source=resolved,
                        output_root=out_root,
                        rel_subdir=rel_parent,
                        platform=classify_platform(resolved),
                    )
                )

    return tasks


def count_tasks_by_platform(tasks: Sequence[ConversionTask]) -> dict[str, int]:
    """Aggregate task counts grouped by platform identifier."""
    counts: dict[str, int] = {}
    for task in tasks:
        plat = task.platform or classify_platform(task.source)
        counts[plat] = counts.get(plat, 0) + 1
    return counts


def _build_safe_target_path(task: ConversionTask, target_ext: str) -> Path:
    dest_dir = (task.output_root / task.rel_subdir).resolve()
    if not _is_within(dest_dir, task.output_root):
        raise SafetyViolationError(f"Output path escapes output root: {dest_dir}")
    stem = clean_output_stem(task.source)
    target = (dest_dir / f"{stem}.{target_ext}").resolve()
    if target == task.source.resolve():
        raise SafetyViolationError(f"Refusing to overwrite source file: {task.source}")
    return target


def convert_single_task(
    task: ConversionTask,
    *,
    mode: str = "mp3",
    mp3_bitrate: str = DEFAULT_MP3_BITRATE,
    overwrite: bool = False,
    dry_run: bool = False,
    ffmpeg_bin: str | None = None,
) -> ConversionResult:
    """Decrypt and finalize a single audio file without touching the source."""
    if mode not in {"mp3", "original"}:
        raise ValueError(f"Unsupported mode: {mode}")

    if mode == "mp3" and not overwrite:
        expected_target = _build_safe_target_path(task, "mp3")
        if expected_target.exists():
            return ConversionResult(
                source=task.source,
                target=expected_target,
                status="skipped",
                detail="目标文件已存在，已跳过",
            )

    if dry_run:
        preview_ext = "mp3" if mode == "mp3" else "original"
        preview_target = _build_safe_target_path(task, preview_ext)
        return ConversionResult(
            source=task.source,
            target=preview_target,
            status="converted",
            detail="演练模式（未实际写入）",
        )

    try:
        with tempfile.TemporaryDirectory(prefix="safe_music_") as tmp_dir_str:
            work_dir = Path(tmp_dir_str)
            raw_audio = work_dir / "decrypted.raw"
            decoded = decode_encrypted_file(task.source, raw_audio)

            out_ext = "mp3" if mode == "mp3" else decoded.container
            target_path = _build_safe_target_path(task, out_ext)

            if not overwrite and target_path.exists():
                return ConversionResult(
                    source=task.source,
                    target=target_path,
                    status="skipped",
                    detail="目标文件已存在，已跳过",
                    source_kind=decoded.source_kind,
                    container=decoded.container,
                )

            final_path = finalize_track(
                decoded,
                raw_audio,
                target_path,
                mode=mode,
                mp3_bitrate=mp3_bitrate,
                work_dir=work_dir,
                ffmpeg_bin=ffmpeg_bin,
            )

            action_note = (
                "无损直出 MP3"
                if mode == "mp3" and decoded.container == "mp3"
                else (
                    f"{decoded.container.upper()} -> MP3 ({mp3_bitrate})"
                    if mode == "mp3"
                    else f"保留原格式 {decoded.container.upper()}"
                )
            )
            return ConversionResult(
                source=task.source,
                target=final_path,
                status="converted",
                detail=f"转换成功 ({decoded.source_kind} | {action_note})",
                source_kind=decoded.source_kind,
                container=decoded.container,
            )
    except SafeConverterError as exc:
        return ConversionResult(
            source=task.source,
            target=None,
            status="failed",
            detail=str(exc),
        )
    except Exception as exc:
        return ConversionResult(
            source=task.source,
            target=None,
            status="failed",
            detail=f"未预期错误: {exc}",
        )


def convert_batch(
    tasks: Sequence[ConversionTask],
    *,
    mode: str = "mp3",
    mp3_bitrate: str = DEFAULT_MP3_BITRATE,
    overwrite: bool = False,
    dry_run: bool = False,
    cancel_event: threading.Event | None = None,
    on_progress: Callable[[int, int, ConversionResult], None] | None = None,
) -> BatchSummary:
    """Execute a list of conversion tasks sequentially with progress & cancellation."""
    total = len(tasks)
    results: list[ConversionResult] = []
    converted = 0
    skipped = 0
    failed = 0
    cancelled = False

    ffmpeg_bin: str | None = None
    if not dry_run:
        try:
            ffmpeg_bin = find_ffmpeg()
        except SafeConverterError:
            ffmpeg_bin = None

    for idx, task in enumerate(tasks, start=1):
        if cancel_event is not None and cancel_event.is_set():
            cancelled = True
            break
        res = convert_single_task(
            task,
            mode=mode,
            mp3_bitrate=mp3_bitrate,
            overwrite=overwrite,
            dry_run=dry_run,
            ffmpeg_bin=ffmpeg_bin,
        )
        results.append(res)
        if res.status == "converted":
            converted += 1
        elif res.status == "skipped":
            skipped += 1
        else:
            failed += 1
        if on_progress is not None:
            on_progress(idx, total, res)

    return BatchSummary(
        total=total,
        converted=converted,
        skipped=skipped,
        failed=failed,
        cancelled=cancelled,
        results=results,
    )

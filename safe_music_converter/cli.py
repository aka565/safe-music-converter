"""Command-line interface for safe-music-converter."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import Sequence

from . import __version__
from .engine import ConversionResult, convert_batch, discover_tasks
from .transcoder import DEFAULT_MP3_BITRATE


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="safe-music-converter",
        description="100% 本地离线音乐转换器（支持网易云 NCM / QQ音乐 QMC·TM / 酷狗 KGM·VPR / 酷我 KWM / 虾米 XM / 普通无损音频）",
    )
    parser.add_argument(
        "inputs",
        nargs="*",
        help="要转换的加密音乐文件或文件夹路径（可传入多个）",
    )
    parser.add_argument(
        "-o",
        "--output",
        type=Path,
        default=None,
        help="自定义输出目录（留空则默认输出到源文件旁边的 converted 文件夹）",
    )
    parser.add_argument(
        "--mode",
        choices=("mp3", "original"),
        default="mp3",
        help="输出模式：mp3=统一输出320k MP3（默认，原MP3无损直出）；original=保留原始无损格式",
    )
    parser.add_argument(
        "--bitrate",
        default=DEFAULT_MP3_BITRATE,
        help=f"MP3 转码码率（默认 {DEFAULT_MP3_BITRATE}）",
    )
    parser.add_argument(
        "--overwrite",
        action="store_true",
        help="覆盖已存在的同名目标文件（默认跳过）",
    )
    parser.add_argument(
        "--include-plain",
        action="store_true",
        help="扫描文件夹时同时转换普通未加密音频（FLAC/WAV/OGG/M4A 等）",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="仅预览扫描结果，不执行实际转换与写入",
    )
    parser.add_argument(
        "--gui",
        action="store_true",
        help="启动本地桌面图形界面",
    )
    parser.add_argument(
        "-V",
        "--version",
        action="version",
        version=f"safe-music-converter {__version__}",
    )
    return parser


def _configure_console_io() -> None:
    """Ensure UTF-8 safe console output on non-UTF-8 Windows locales (e.g. cp1252)."""
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if callable(reconfigure):
            try:
                reconfigure(encoding="utf-8", errors="replace")
            except Exception:
                pass


def main(argv: Sequence[str] | None = None) -> int:
    _configure_console_io()
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.gui or not args.inputs:
        from .gui import launch_gui

        launch_gui(initial_inputs=[Path(p) for p in args.inputs])
        return 0

    input_paths = [Path(p) for p in args.inputs]
    missing = [str(p) for p in input_paths if not p.exists()]
    if missing:
        print(f"[警告] 以下路径不存在，已忽略: {', '.join(missing)}", file=sys.stderr)

    tasks = discover_tasks(
        input_paths,
        output_dir=args.output,
        include_plain_audio=args.include_plain,
    )
    if not tasks:
        print("未找到受支持的音频文件（支持 .ncm / .qmc* / .mflac / .mgg / .tm* / .kgm / .vpr / .kwm / .xm 等）。")
        return 0

    print(
        f"共发现 {len(tasks)} 个文件 | 模式: {args.mode} | 冲突策略: "
        f"{'覆盖' if args.overwrite else '跳过'} | 源文件: 只读保护"
    )

    def _report(idx: int, total: int, res: ConversionResult) -> None:
        tag = {"converted": "OK  ", "skipped": "SKIP", "failed": "FAIL"}[res.status]
        dest_info = f" -> {res.target}" if res.target else ""
        print(f"[{idx}/{total}] [{tag}] {res.source.name}{dest_info} | {res.detail}")

    summary = convert_batch(
        tasks,
        mode=args.mode,
        mp3_bitrate=args.bitrate,
        overwrite=args.overwrite,
        dry_run=args.dry_run,
        on_progress=_report,
    )

    print(
        f"\n完成统计: 总计 {summary.total} | 成功 {summary.converted} | "
        f"跳过 {summary.skipped} | 失败 {summary.failed}"
    )
    return 1 if summary.failed > 0 else 0


if __name__ == "__main__":
    raise SystemExit(main())

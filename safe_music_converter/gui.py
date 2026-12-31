"""Modern offline desktop GUI built with Python standard-library tkinter/ttk.

Zero third-party UI frameworks, zero network ports, native Windows Explorer
drag-and-drop, per-platform live counts, bitrate selection, and instant
All / Success / Skipped / Failed log filtering.
"""

from __future__ import annotations

import os
import queue
import sys
import threading
import tkinter as tk
from pathlib import Path
from tkinter import filedialog, messagebox, ttk
from typing import Sequence

from . import __version__
from .decoders import (
    ENCRYPTED_EXTENSIONS,
    PLAIN_AUDIO_EXTENSIONS,
    PLATFORM_LABELS,
    SUPPORTED_EXTENSIONS,
    classify_platform,
)
from .engine import (
    BatchSummary,
    ConversionResult,
    convert_batch,
    count_tasks_by_platform,
    discover_tasks,
)
from .errors import TranscodeError
from .transcoder import DEFAULT_MP3_BITRATE, find_ffmpeg
from .win_drop import enable_window_file_drop

_APP_USER_MODEL_ID = "SafeMusicConverter.Desktop.2"

# Color palette
_BG_HEADER = "#142342"
_BG_CANVAS = "#F2F5FA"
_BG_CARD = "#FFFFFF"
_BORDER_CARD = "#D8E0EC"
_BG_DROP = "#EEF4FF"
_BORDER_DROP = "#B8D0FA"
_TEXT_PRIMARY = "#1E293B"
_TEXT_MUTED = "#64748B"
_ACCENT_BLUE = "#1D4ED8"
_ACCENT_BLUE_HOVER = "#1E40AF"
_COLOR_OK = "#15803D"
_COLOR_SKIP = "#64748B"
_COLOR_FAIL = "#DC2626"
_COLOR_INFO = "#1D4ED8"


def _resolve_asset_path(rel_path: str) -> Path:
    if getattr(sys, "frozen", False):
        base = Path(getattr(sys, "_MEIPASS", Path(sys.executable).resolve().parent))
        candidate = base / rel_path
        if candidate.exists():
            return candidate
        return Path(sys.executable).resolve().parent / rel_path
    return Path(__file__).resolve().parent.parent / rel_path


def _enable_windows_desktop_polish() -> None:
    if sys.platform != "win32":
        return
    try:
        import ctypes

        ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID(_APP_USER_MODEL_ID)
    except Exception:
        pass
    try:
        import ctypes

        ctypes.windll.shcore.SetProcessDpiAwareness(1)
    except Exception:
        pass


class SafeMusicConverterApp:
    """Modern native desktop interface for pure-offline music conversion."""

    def __init__(self, root: tk.Tk, initial_inputs: Sequence[Path] | None = None) -> None:
        self.root = root
        self.root.title(f"安全音乐转换器 v{__version__} · 本地纯离线全格式版")
        self.root.configure(bg=_BG_CANVAS)
        self._dpi_scale = self._detect_dpi_scale()

        self._inputs: list[Path] = []
        self._last_output_dirs: list[Path] = []
        self._worker_thread: threading.Thread | None = None
        self._cancel_event = threading.Event()
        self._event_queue: queue.Queue[tuple[str, object]] = queue.Queue()
        self._header_logo: tk.PhotoImage | None = None

        # Structured log store for instant filtering
        self._log_entries: list[tuple[str, str]] = []  # (category: ok|skip|fail|info, line)
        self._active_filter = "all"
        self._cnt_ok = 0
        self._cnt_skip = 0
        self._cnt_fail = 0

        # Tk state variables
        self._mode_var = tk.StringVar(value="mp3")
        self._bitrate_var = tk.StringVar(value=DEFAULT_MP3_BITRATE)
        self._output_dir_var = tk.StringVar(value="")
        self._overwrite_var = tk.BooleanVar(value=False)
        self._include_plain_var = tk.BooleanVar(value=False)
        self._summary_bar_var = tk.StringVar(value="等待导入歌曲文件或文件夹")
        self._progress_var = tk.StringVar(value="就绪")

        self._apply_window_icon()
        self._setup_style()
        self._build_ui()
        self._check_ffmpeg_status()
        self._apply_responsive_geometry()
        self._drop_enabled = enable_window_file_drop(self.root, self._on_files_dropped)

        if self._drop_enabled:
            self._append_log(
                "就绪：可直接将网易云(.ncm)、QQ音乐(.qmc/.mflac/.mgg/.tm)、酷狗(.kgm/.vpr)、酷我(.kwm)、虾米(.xm)或普通无损音频拖入窗口。",
                "info",
            )

        if initial_inputs:
            self._add_paths(initial_inputs)

        self.root.protocol("WM_DELETE_WINDOW", self._on_close)

    def _detect_dpi_scale(self) -> float:
        try:
            dpi = float(self.root.winfo_fpixels("1i"))
            if dpi > 0:
                return max(1.0, min(dpi / 96.0, 2.5))
        except Exception:
            pass
        return 1.0

    def _px(self, logical_px: float) -> int:
        return max(1, int(round(logical_px * self._dpi_scale)))

    def _apply_responsive_geometry(self) -> None:
        self.root.update_idletasks()
        sw = max(self.root.winfo_screenwidth(), 800)
        sh = max(self.root.winfo_screenheight(), 600)
        req_w = self.root.winfo_reqwidth()
        req_h = self.root.winfo_reqheight()

        max_w = int(sw * 0.88)
        max_h = int(sh * 0.86)
        win_w = min(max(self._px(880), req_w + self._px(20)), max_w)
        win_h = min(max(self._px(680), req_h + self._px(14)), max_h)

        min_w = min(max(self._px(760), req_w), max_w)
        min_h = min(max(self._px(560), int(req_h * 0.82)), max_h)

        pos_x = max(0, (sw - win_w) // 2)
        pos_y = max(0, (sh - win_h) // 2 - self._px(18))
        self.root.geometry(f"{win_w}x{win_h}+{pos_x}+{pos_y}")
        self.root.minsize(min_w, min_h)

    def _apply_window_icon(self) -> None:
        ico = _resolve_asset_path("assets/app.ico")
        if ico.is_file():
            try:
                self.root.iconbitmap(default=str(ico))
            except Exception:
                pass

    def _setup_style(self) -> None:
        style = ttk.Style(self.root)
        # Use clam so custom button/progressbar/treeview colors render crisply on Windows
        if "clam" in style.theme_names():
            style.theme_use("clam")

        base_font = ("Microsoft YaHei UI", 9)
        style.configure(".", font=base_font, background=_BG_CARD, foreground=_TEXT_PRIMARY)
        style.configure("Card.TFrame", background=_BG_CARD)
        style.configure("Canvas.TFrame", background=_BG_CANVAS)
        style.configure("CardTitle.TLabel", background=_BG_CARD, foreground=_TEXT_PRIMARY, font=("Microsoft YaHei UI", 10, "bold"))
        style.configure("Muted.TLabel", background=_BG_CARD, foreground=_TEXT_MUTED, font=("Microsoft YaHei UI", 8))
        style.configure("Card.TRadiobutton", background=_BG_CARD, foreground=_TEXT_PRIMARY)
        style.configure("Card.TCheckbutton", background=_BG_CARD, foreground=_TEXT_PRIMARY)
        style.configure("TCombobox", fieldbackground="#FFFFFF", background="#F1F5F9", foreground=_TEXT_PRIMARY)
        style.map(
            "TCombobox",
            fieldbackground=[("readonly", "#FFFFFF"), ("disabled", "#F8FAFC")],
            selectbackground=[("readonly", "#FFFFFF")],
            selectforeground=[("readonly", _TEXT_PRIMARY)],
        )
        style.configure(
            "Secondary.TButton",
            background="#F1F5F9",
            foreground=_TEXT_PRIMARY,
            bordercolor="#CBD5E1",
            padding=(8, 4),
        )
        style.map(
            "Secondary.TButton",
            background=[("active", "#E2E8F0"), ("disabled", "#F8FAFC")],
            foreground=[("disabled", "#94A3B8")],
        )
        style.configure(
            "Modern.Horizontal.TProgressbar",
            troughcolor="#E2E8F0",
            background=_ACCENT_BLUE,
            bordercolor="#E2E8F0",
            lightcolor=_ACCENT_BLUE,
            darkcolor=_ACCENT_BLUE,
            thickness=self._px(8),
        )
        style.configure(
            "Queue.Treeview",
            background="#FFFFFF",
            fieldbackground="#FFFFFF",
            foreground=_TEXT_PRIMARY,
            rowheight=self._px(24),
            borderwidth=0,
        )
        style.configure(
            "Queue.Treeview.Heading",
            background="#F8FAFC",
            foreground="#475569",
            font=("Microsoft YaHei UI", 9, "bold"),
            relief="flat",
        )
        style.map(
            "Queue.Treeview",
            background=[("selected", "#DBEAFE")],
            foreground=[("selected", "#1E3A8A")],
        )

    def _make_card(self, parent: tk.Widget) -> tk.Frame:
        border = tk.Frame(parent, bg=_BORDER_CARD, bd=0, highlightthickness=0)
        inner = tk.Frame(border, bg=_BG_CARD, padx=self._px(10), pady=self._px(7))
        inner.pack(fill=tk.BOTH, expand=True, padx=1, pady=1)
        border._inner = inner  # type: ignore[attr-defined]
        return border

    def _build_ui(self) -> None:
        # ------------------------------------------------------------------
        # Top midnight-blue hero header
        # ------------------------------------------------------------------
        hero = tk.Frame(self.root, bg=_BG_HEADER, padx=self._px(14), pady=self._px(9))
        hero.pack(fill=tk.X)
        hero.grid_columnconfigure(0, weight=1)
        hero.grid_columnconfigure(1, weight=0)

        left_hero = tk.Frame(hero, bg=_BG_HEADER)
        left_hero.grid(row=0, column=0, sticky=tk.W, padx=(0, self._px(12)))

        logo_path = _resolve_asset_path("assets/app_42.png")
        if logo_path.is_file():
            try:
                self._header_logo = tk.PhotoImage(file=str(logo_path))
                tk.Label(left_hero, image=self._header_logo, bg=_BG_HEADER).pack(
                    side=tk.LEFT, padx=(0, self._px(10))
                )
            except Exception:
                pass

        title_box = tk.Frame(left_hero, bg=_BG_HEADER)
        title_box.pack(side=tk.LEFT)
        tk.Label(
            title_box,
            text=f"安全音乐转换器  v{__version__}",
            bg=_BG_HEADER,
            fg="#FFFFFF",
            font=("Microsoft YaHei UI", 12, "bold"),
        ).pack(anchor=tk.W)
        tk.Label(
            title_box,
            text="支持 NCM · QMC/MFLAC · KGM/VPR · KWM · XM · 普通无损",
            bg=_BG_HEADER,
            fg="#B8C7E0",
            font=("Microsoft YaHei UI", 8),
        ).pack(anchor=tk.W, pady=(self._px(2), 0))

        right_hero = tk.Frame(hero, bg=_BG_HEADER)
        right_hero.grid(row=0, column=1, sticky=tk.E)

        badges_row = tk.Frame(right_hero, bg=_BG_HEADER)
        badges_row.pack(anchor=tk.E)
        tk.Label(
            badges_row,
            text=" ● 100% 纯离线零联网 ",
            bg="#143D33",
            fg="#4ADE80",
            font=("Microsoft YaHei UI", 8, "bold"),
            padx=self._px(5),
            pady=self._px(2),
        ).pack(side=tk.LEFT, padx=(0, self._px(6)))
        tk.Label(
            badges_row,
            text=" ● 源文件只读不删 ",
            bg="#1D3561",
            fg="#93C5FD",
            font=("Microsoft YaHei UI", 8, "bold"),
            padx=self._px(5),
            pady=self._px(2),
        ).pack(side=tk.LEFT)

        self._ffmpeg_label = tk.Label(
            right_hero,
            text="正在检测本地 ffmpeg...",
            bg=_BG_HEADER,
            fg="#CBD5E1",
            font=("Microsoft YaHei UI", 8),
        )
        self._ffmpeg_label.pack(anchor=tk.E, pady=(self._px(4), 0))

        # ------------------------------------------------------------------
        # Main content body (grid ensures log card is never pushed off-screen)
        # ------------------------------------------------------------------
        body = tk.Frame(self.root, bg=_BG_CANVAS, padx=self._px(12), pady=self._px(9))
        body.pack(fill=tk.BOTH, expand=True)
        body.grid_columnconfigure(0, weight=1)
        body.grid_rowconfigure(0, weight=4)
        body.grid_rowconfigure(1, weight=0)
        body.grid_rowconfigure(2, weight=0)
        body.grid_rowconfigure(3, weight=5)

        card_gap = self._px(8)

        # Card 1: Input queue + drag-drop zone
        card1_wrap = self._make_card(body)
        card1_wrap.grid(row=0, column=0, sticky=tk.NSEW, pady=(0, card_gap))
        c1 = card1_wrap._inner  # type: ignore[attr-defined]

        c1_top = tk.Frame(c1, bg=_BG_CARD)
        c1_top.pack(fill=tk.X, pady=(0, self._px(6)))
        ttk.Label(c1_top, text="1. 待转换队列", style="CardTitle.TLabel").pack(side=tk.LEFT)

        self._btn_clear = ttk.Button(c1_top, text="清空", style="Secondary.TButton", command=self._clear_inputs)
        self._btn_clear.pack(side=tk.RIGHT)
        self._btn_remove = ttk.Button(c1_top, text="移除选中", style="Secondary.TButton", command=self._remove_selected)
        self._btn_remove.pack(side=tk.RIGHT, padx=(0, self._px(5)))
        self._btn_add_dir = ttk.Button(c1_top, text="+ 添加文件夹", style="Secondary.TButton", command=self._choose_folder)
        self._btn_add_dir.pack(side=tk.RIGHT, padx=(0, self._px(5)))
        self._btn_add_files = ttk.Button(c1_top, text="+ 添加文件", style="Secondary.TButton", command=self._choose_files)
        self._btn_add_files.pack(side=tk.RIGHT, padx=(0, self._px(5)))

        drop_hint = tk.Frame(
            c1, bg=_BG_DROP, highlightbackground=_BORDER_DROP, highlightthickness=1, padx=self._px(8), pady=self._px(4)
        )
        drop_hint.pack(fill=tk.X, pady=(0, self._px(6)))
        tk.Label(
            drop_hint,
            text="直接把加密歌曲文件、无损音频或整个歌单文件夹拖拽到窗口任意位置即可导入",
            bg=_BG_DROP,
            fg="#1E40AF",
            font=("Microsoft YaHei UI", 8),
        ).pack(side=tk.LEFT)

        tree_box = tk.Frame(c1, bg=_BORDER_CARD, bd=0)
        tree_box.pack(fill=tk.BOTH, expand=True)
        tree_inner = tk.Frame(tree_box, bg="#FFFFFF")
        tree_inner.pack(fill=tk.BOTH, expand=True, padx=1, pady=1)

        self._tree = ttk.Treeview(
            tree_inner,
            columns=("kind", "count", "path"),
            show="headings",
            selectmode="extended",
            height=4,
            style="Queue.Treeview",
        )
        self._tree.heading("kind", text="类型")
        self._tree.heading("count", text="识别曲目")
        self._tree.heading("path", text="文件 / 文件夹路径")
        self._tree.column("kind", width=self._px(68), minwidth=self._px(58), stretch=False, anchor=tk.CENTER)
        self._tree.column("count", width=self._px(108), minwidth=self._px(86), stretch=False, anchor=tk.CENTER)
        self._tree.column("path", width=self._px(520), minwidth=self._px(240), stretch=True, anchor=tk.W)

        t_scroll = ttk.Scrollbar(tree_inner, orient=tk.VERTICAL, command=self._tree.yview)
        self._tree.configure(yscrollcommand=t_scroll.set)
        self._tree.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        t_scroll.pack(side=tk.RIGHT, fill=tk.Y)

        tk.Label(
            c1,
            textvariable=self._summary_bar_var,
            bg=_BG_CARD,
            fg=_TEXT_MUTED,
            font=("Microsoft YaHei UI", 8),
        ).pack(anchor=tk.W, pady=(self._px(5), 0))

        # Card 2: Output rules (DPI-safe multi-row layout, zero right-edge clipping)
        card2_wrap = self._make_card(body)
        card2_wrap.grid(row=1, column=0, sticky=tk.EW, pady=(0, card_gap))
        c2 = card2_wrap._inner  # type: ignore[attr-defined]

        ttk.Label(c2, text="2. 输出与转码规则", style="CardTitle.TLabel").pack(anchor=tk.W, pady=(0, self._px(5)))

        row_gap = self._px(5)

        row_mode = tk.Frame(c2, bg=_BG_CARD)
        row_mode.pack(fill=tk.X, pady=(0, row_gap))
        tk.Label(row_mode, text="输出格式：", bg=_BG_CARD, fg=_TEXT_PRIMARY, width=10, anchor=tk.W).pack(side=tk.LEFT)
        ttk.Radiobutton(
            row_mode,
            text="统一输出 MP3（原 MP3 无损直出）",
            variable=self._mode_var,
            value="mp3",
            style="Card.TRadiobutton",
            command=self._on_mode_changed,
        ).pack(side=tk.LEFT, padx=(0, self._px(14)))
        ttk.Radiobutton(
            row_mode,
            text="保留原始无损格式（FLAC / OGG / WAV / MP3）",
            variable=self._mode_var,
            value="original",
            style="Card.TRadiobutton",
            command=self._on_mode_changed,
        ).pack(side=tk.LEFT)

        row_rate = tk.Frame(c2, bg=_BG_CARD)
        row_rate.pack(fill=tk.X, pady=(0, row_gap))
        tk.Label(row_rate, text="MP3 码率：", bg=_BG_CARD, fg=_TEXT_PRIMARY, width=10, anchor=tk.W).pack(side=tk.LEFT)
        self._bitrate_combo = ttk.Combobox(
            row_rate,
            textvariable=self._bitrate_var,
            values=("320k", "256k", "192k"),
            width=8,
            state="readonly",
        )
        self._bitrate_combo.pack(side=tk.LEFT, padx=(0, self._px(18)))
        ttk.Checkbutton(
            row_rate,
            text="覆盖同名已存在文件（默认跳过）",
            variable=self._overwrite_var,
            style="Card.TCheckbutton",
        ).pack(side=tk.LEFT)

        row_out = tk.Frame(c2, bg=_BG_CARD)
        row_out.pack(fill=tk.X, pady=(0, row_gap))
        tk.Label(row_out, text="输出目录：", bg=_BG_CARD, fg=_TEXT_PRIMARY, width=10, anchor=tk.W).pack(side=tk.LEFT)
        self._out_entry = ttk.Entry(row_out, textvariable=self._output_dir_var)
        self._out_entry.pack(side=tk.LEFT, fill=tk.X, expand=True, padx=(0, self._px(6)))
        ttk.Button(row_out, text="选择目录...", style="Secondary.TButton", command=self._choose_output_dir).pack(
            side=tk.LEFT, padx=(0, self._px(6))
        )
        ttk.Button(
            row_out,
            text="默认 (converted)",
            style="Secondary.TButton",
            command=self._reset_output_dir,
        ).pack(side=tk.LEFT)

        row_opts = tk.Frame(c2, bg=_BG_CARD)
        row_opts.pack(fill=tk.X)
        ttk.Checkbutton(
            row_opts,
            text="扫描文件夹时顺带转换普通音频（FLAC / WAV / OGG / M4A / APE / WMA）",
            variable=self._include_plain_var,
            style="Card.TCheckbutton",
            command=self._refresh_queue_view,
        ).pack(side=tk.LEFT)

        # Action & progress bar strip
        act_card_wrap = self._make_card(body)
        act_card_wrap.grid(row=2, column=0, sticky=tk.EW, pady=(0, card_gap))
        act_inner = act_card_wrap._inner  # type: ignore[attr-defined]

        act_top = tk.Frame(act_inner, bg=_BG_CARD)
        act_top.pack(fill=tk.X, pady=(0, self._px(6)))

        self._btn_start = tk.Button(
            act_top,
            text="  ▶  开始转换  ",
            bg=_ACCENT_BLUE,
            fg="#FFFFFF",
            activebackground=_ACCENT_BLUE_HOVER,
            activeforeground="#FFFFFF",
            disabledforeground="#CBD5E1",
            relief=tk.FLAT,
            cursor="hand2",
            font=("Microsoft YaHei UI", 9, "bold"),
            padx=self._px(10),
            pady=self._px(4),
            command=self._start_conversion,
        )
        self._btn_start.pack(side=tk.LEFT, padx=(0, self._px(6)))

        self._btn_cancel = ttk.Button(
            act_top, text="停止", style="Secondary.TButton", command=self._cancel_conversion, state=tk.DISABLED
        )
        self._btn_cancel.pack(side=tk.LEFT, padx=(0, self._px(6)))

        self._btn_open_out = ttk.Button(
            act_top, text="打开输出目录", style="Secondary.TButton", command=self._open_output_dir, state=tk.DISABLED
        )
        self._btn_open_out.pack(side=tk.LEFT)

        stats_box = tk.Frame(act_top, bg=_BG_CARD)
        stats_box.pack(side=tk.RIGHT)
        self._lbl_ok = tk.Label(
            stats_box,
            text="成功 0",
            bg="#ECFDF5",
            fg=_COLOR_OK,
            font=("Microsoft YaHei UI", 9, "bold"),
            padx=self._px(7),
            pady=self._px(2),
        )
        self._lbl_ok.pack(side=tk.LEFT, padx=(0, self._px(5)))
        self._lbl_skip = tk.Label(
            stats_box,
            text="跳过 0",
            bg="#F1F5F9",
            fg=_COLOR_SKIP,
            font=("Microsoft YaHei UI", 9, "bold"),
            padx=self._px(7),
            pady=self._px(2),
        )
        self._lbl_skip.pack(side=tk.LEFT, padx=(0, self._px(5)))
        self._lbl_fail = tk.Label(
            stats_box,
            text="失败 0",
            bg="#FEF2F2",
            fg=_COLOR_FAIL,
            font=("Microsoft YaHei UI", 9, "bold"),
            padx=self._px(7),
            pady=self._px(2),
        )
        self._lbl_fail.pack(side=tk.LEFT)

        prog_row = tk.Frame(act_inner, bg=_BG_CARD)
        prog_row.pack(fill=tk.X)
        self._progress = ttk.Progressbar(
            prog_row, mode="determinate", maximum=100, style="Modern.Horizontal.TProgressbar"
        )
        self._progress.pack(side=tk.LEFT, fill=tk.X, expand=True, padx=(0, self._px(8)))
        tk.Label(
            prog_row,
            textvariable=self._progress_var,
            bg=_BG_CARD,
            fg=_TEXT_MUTED,
            font=("Microsoft YaHei UI", 8),
        ).pack(side=tk.RIGHT)

        # Card 3: Smart filterable log viewer
        card3_wrap = self._make_card(body)
        card3_wrap.grid(row=3, column=0, sticky=tk.NSEW)
        c3 = card3_wrap._inner  # type: ignore[attr-defined]

        log_top = tk.Frame(c3, bg=_BG_CARD)
        log_top.pack(fill=tk.X, pady=(0, self._px(5)))
        ttk.Label(log_top, text="3. 转换日志", style="CardTitle.TLabel").pack(side=tk.LEFT)

        ttk.Button(log_top, text="清空日志", style="Secondary.TButton", command=self._clear_logs).pack(
            side=tk.RIGHT
        )

        self._filter_buttons: dict[str, tk.Button] = {}
        for key, label in (
            ("fail", "仅失败"),
            ("skip", "仅跳过"),
            ("ok", "仅成功"),
            ("all", "全部"),
        ):
            btn = tk.Button(
                log_top,
                text=label,
                relief=tk.FLAT,
                cursor="hand2",
                font=("Microsoft YaHei UI", 8),
                padx=self._px(7),
                pady=self._px(2),
                command=lambda k=key: self._set_log_filter(k),
            )
            btn.pack(side=tk.RIGHT, padx=(0, self._px(5)))
            self._filter_buttons[key] = btn
        self._refresh_filter_buttons()

        log_box = tk.Frame(c3, bg=_BORDER_CARD)
        log_box.pack(fill=tk.BOTH, expand=True)
        log_inner = tk.Frame(log_box, bg="#FFFFFF")
        log_inner.pack(fill=tk.BOTH, expand=True, padx=1, pady=1)

        self._log_text = tk.Text(
            log_inner,
            height=7,
            state=tk.DISABLED,
            wrap=tk.WORD,
            bd=0,
            padx=self._px(7),
            pady=self._px(5),
            bg="#FFFFFF",
            fg=_TEXT_PRIMARY,
            font=("Consolas", 9),
        )
        log_scroll = ttk.Scrollbar(log_inner, orient=tk.VERTICAL, command=self._log_text.yview)
        self._log_text.configure(yscrollcommand=log_scroll.set)
        self._log_text.tag_configure("ok", foreground=_COLOR_OK)
        self._log_text.tag_configure("skip", foreground=_COLOR_SKIP)
        self._log_text.tag_configure("fail", foreground=_COLOR_FAIL)
        self._log_text.tag_configure("info", foreground=_COLOR_INFO)
        self._log_text.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        log_scroll.pack(side=tk.RIGHT, fill=tk.Y)

    # ------------------------------------------------------------------
    # Status, queue & filter helpers
    # ------------------------------------------------------------------

    def _check_ffmpeg_status(self) -> None:
        try:
            ff = find_ffmpeg()
            self._ffmpeg_label.configure(text=f"本地 ffmpeg 已就绪 ({Path(ff).name})", fg="#A7F3D0")
        except TranscodeError as exc:
            self._ffmpeg_label.configure(text=f"未检测到 ffmpeg：{exc}", fg="#FCA5A5")

    def _on_mode_changed(self) -> None:
        state = "readonly" if self._mode_var.get() == "mp3" else "disabled"
        self._bitrate_combo.configure(state=state)

    def _reset_output_dir(self) -> None:
        self._output_dir_var.set("")
        self._refresh_queue_view()

    def _update_stat_badges(self, ok: int, skip: int, fail: int) -> None:
        self._cnt_ok = ok
        self._cnt_skip = skip
        self._cnt_fail = fail
        self._lbl_ok.configure(text=f"成功 {ok}")
        self._lbl_skip.configure(text=f"跳过 {skip}")
        self._lbl_fail.configure(text=f"失败 {fail}")
        self._refresh_filter_buttons()

    def _refresh_filter_buttons(self) -> None:
        labels = {
            "all": f"全部 ({len(self._log_entries)})",
            "ok": f"仅成功 ({self._cnt_ok})",
            "skip": f"仅跳过 ({self._cnt_skip})",
            "fail": f"仅失败 ({self._cnt_fail})",
        }
        for key, btn in self._filter_buttons.items():
            active = key == self._active_filter
            btn.configure(
                text=labels[key],
                bg=_ACCENT_BLUE if active else "#F1F5F9",
                fg="#FFFFFF" if active else _TEXT_PRIMARY,
                activebackground=_ACCENT_BLUE_HOVER if active else "#E2E8F0",
                activeforeground="#FFFFFF" if active else _TEXT_PRIMARY,
            )

    def _set_log_filter(self, filter_key: str) -> None:
        self._active_filter = filter_key
        self._refresh_filter_buttons()
        self._rerender_logs()

    def _rerender_logs(self) -> None:
        self._log_text.configure(state=tk.NORMAL)
        self._log_text.delete("1.0", tk.END)
        for cat, text in self._log_entries:
            if self._active_filter == "all" or cat == self._active_filter:
                self._log_text.insert(tk.END, text + "\n", cat)
        self._log_text.see(tk.END)
        self._log_text.configure(state=tk.DISABLED)

    def _append_log(self, text: str, tag: str = "info") -> None:
        self._log_entries.append((tag, text))
        if self._active_filter == "all" or tag == self._active_filter:
            self._log_text.configure(state=tk.NORMAL)
            self._log_text.insert(tk.END, text + "\n", tag)
            self._log_text.see(tk.END)
            self._log_text.configure(state=tk.DISABLED)
        self._refresh_filter_buttons()

    def _clear_logs(self) -> None:
        self._log_entries.clear()
        self._rerender_logs()
        self._refresh_filter_buttons()

    def _get_output_dir(self) -> Path | None:
        raw = self._output_dir_var.get().strip()
        return Path(raw) if raw else None

    def _refresh_queue_view(self) -> None:
        include_plain = self._include_plain_var.get()
        out_dir = self._get_output_dir()

        for row_id in self._tree.get_children():
            self._tree.delete(row_id)

        for idx, p in enumerate(self._inputs):
            if p.is_dir():
                sub_tasks = discover_tasks([p], output_dir=out_dir, include_plain_audio=include_plain)
                self._tree.insert(
                    "",
                    tk.END,
                    iid=str(idx),
                    values=("文件夹", f"{len(sub_tasks)} 首", str(p)),
                )
            else:
                plat = classify_platform(p)
                plat_label = PLATFORM_LABELS.get(plat, "不支持")
                self._tree.insert(
                    "",
                    tk.END,
                    iid=str(idx),
                    values=("文件", plat_label, str(p)),
                )

        all_tasks = discover_tasks(self._inputs, output_dir=out_dir, include_plain_audio=include_plain)
        by_plat = count_tasks_by_platform(all_tasks)
        if not all_tasks:
            self._summary_bar_var.set("已识别：0 首（支持拖放文件或文件夹到窗口）")
            return

        parts = [f"共识别 {len(all_tasks)} 首"]
        for key in ("netease", "qq", "kugou", "kuwo", "xiami", "plain"):
            cnt = by_plat.get(key, 0)
            if cnt > 0:
                parts.append(f"{PLATFORM_LABELS[key]} {cnt}")
        self._summary_bar_var.set(" · ".join(parts))

    def _add_paths(self, paths: Sequence[Path]) -> None:
        existing = {p.resolve() for p in self._inputs}
        added = 0
        for raw in paths:
            p = Path(raw).resolve()
            if not p.exists() or p in existing:
                continue
            self._inputs.append(p)
            existing.add(p)
            added += 1
        if added:
            self._refresh_queue_view()

    def _on_files_dropped(self, paths: list[Path]) -> None:
        if self._worker_thread is not None and self._worker_thread.is_alive():
            self._append_log("转换进行中，请等待当前批次完成后再拖入新文件。", "skip")
            return
        before = len(self._inputs)
        self._add_paths(paths)
        added = len(self._inputs) - before
        if added > 0:
            self._append_log(f"已通过拖拽导入 {added} 个项目。", "info")

    def _choose_files(self) -> None:
        enc_patterns = " ".join(f"*{ext}" for ext in sorted(ENCRYPTED_EXTENSIONS))
        plain_patterns = " ".join(f"*{ext}" for ext in sorted(PLAIN_AUDIO_EXTENSIONS))
        all_patterns = " ".join(f"*{ext}" for ext in sorted(SUPPORTED_EXTENSIONS))
        chosen = filedialog.askopenfilenames(
            title="选择音乐文件（可多选）",
            filetypes=[
                ("所有支持音频（加密 + 普通无损）", all_patterns),
                ("平台加密音乐 (NCM/QMC/KGM/KWM/XM)", enc_patterns),
                ("普通音频 (FLAC/WAV/OGG/M4A/APE/WMA)", plain_patterns),
                ("所有文件", "*.*"),
            ],
        )
        if chosen:
            self._add_paths([Path(c) for c in chosen])

    def _choose_folder(self) -> None:
        chosen = filedialog.askdirectory(title="选择包含音乐的文件夹")
        if chosen:
            self._add_paths([Path(chosen)])

    def _remove_selected(self) -> None:
        selected = sorted((int(i) for i in self._tree.selection()), reverse=True)
        for idx in selected:
            if 0 <= idx < len(self._inputs):
                del self._inputs[idx]
        self._refresh_queue_view()

    def _clear_inputs(self) -> None:
        self._inputs.clear()
        self._refresh_queue_view()

    def _choose_output_dir(self) -> None:
        chosen = filedialog.askdirectory(title="选择输出目录")
        if chosen:
            self._output_dir_var.set(chosen)
            self._refresh_queue_view()

    # ------------------------------------------------------------------
    # Conversion execution
    # ------------------------------------------------------------------

    def _set_running_state(self, running: bool) -> None:
        state_idle = tk.DISABLED if running else tk.NORMAL
        state_run = tk.NORMAL if running else tk.DISABLED
        self._btn_start.configure(state=state_idle, bg="#94A3B8" if running else _ACCENT_BLUE)
        self._btn_add_files.configure(state=state_idle)
        self._btn_add_dir.configure(state=state_idle)
        self._btn_remove.configure(state=state_idle)
        self._btn_clear.configure(state=state_idle)
        self._btn_cancel.configure(state=state_run)

    def _start_conversion(self) -> None:
        if self._worker_thread is not None and self._worker_thread.is_alive():
            return

        out_dir = self._get_output_dir()
        include_plain = self._include_plain_var.get()
        tasks = discover_tasks(self._inputs, output_dir=out_dir, include_plain_audio=include_plain)
        if not tasks:
            messagebox.showinfo("提示", "当前队列没有可转换的音频文件，请先添加文件或文件夹。")
            return

        self._last_output_dirs = sorted({t.output_root for t in tasks})
        self._cancel_event.clear()
        self._progress.configure(value=0, maximum=max(len(tasks), 1))
        self._progress_var.set(f"0 / {len(tasks)}")
        self._update_stat_badges(0, 0, 0)
        self._set_running_state(True)
        self._btn_open_out.configure(state=tk.DISABLED)

        mode = self._mode_var.get()
        bitrate = self._bitrate_var.get() or DEFAULT_MP3_BITRATE
        overwrite = self._overwrite_var.get()
        self._append_log(
            f"=== 开始转换：{len(tasks)} 首 | 模式={mode}"
            + (f" ({bitrate})" if mode == "mp3" else "")
            + f" | 同名={'覆盖' if overwrite else '跳过'} ===",
            "info",
        )

        def _worker() -> None:
            def _on_progress(idx: int, total: int, res: ConversionResult) -> None:
                self._event_queue.put(("progress", (idx, total, res)))

            summary = convert_batch(
                tasks,
                mode=mode,
                mp3_bitrate=bitrate,
                overwrite=overwrite,
                cancel_event=self._cancel_event,
                on_progress=_on_progress,
            )
            self._event_queue.put(("done", summary))

        self._worker_thread = threading.Thread(target=_worker, daemon=True)
        self._worker_thread.start()
        self.root.after(50, self._poll_queue)

    def _poll_queue(self) -> None:
        finished = False
        while True:
            try:
                kind, payload = self._event_queue.get_nowait()
            except queue.Empty:
                break

            if kind == "progress":
                idx, total, res = payload  # type: ignore[misc]
                assert isinstance(res, ConversionResult)
                self._progress.configure(value=idx)
                self._progress_var.set(f"{idx} / {total}")

                ok_inc = 1 if res.status == "converted" else 0
                skip_inc = 1 if res.status == "skipped" else 0
                fail_inc = 1 if res.status == "failed" else 0
                self._update_stat_badges(
                    self._cnt_ok + ok_inc,
                    self._cnt_skip + skip_inc,
                    self._cnt_fail + fail_inc,
                )

                tag_map = {"converted": "ok", "skipped": "skip", "failed": "fail"}
                label_map = {"converted": "成功", "skipped": "跳过", "failed": "失败"}
                out_part = f" -> {res.target}" if res.target else ""
                self._append_log(
                    f"[{idx}/{total}] [{label_map[res.status]}] {res.source.name}{out_part} | {res.detail}",
                    tag_map[res.status],
                )
            elif kind == "done":
                finished = True
                summary = payload
                assert isinstance(summary, BatchSummary)
                self._set_running_state(False)
                if any(d.exists() for d in self._last_output_dirs):
                    self._btn_open_out.configure(state=tk.NORMAL)

                status_note = "已停止" if summary.cancelled else "全部完成"
                self._progress_var.set(f"{status_note} ({summary.converted + summary.skipped + summary.failed}/{summary.total})")
                self._append_log(
                    f"=== {status_note} | 总计 {summary.total} | 成功 {summary.converted} | 跳过 {summary.skipped} | 失败 {summary.failed} ===",
                    "info",
                )

                # Auto-list skipped / failed filenames so they are immediately visible without scrolling
                skipped_items = [r for r in summary.results if r.status == "skipped"]
                failed_items = [r for r in summary.results if r.status == "failed"]
                if skipped_items:
                    preview = "、".join(r.source.name for r in skipped_items[:8])
                    more = f" 等 {len(skipped_items)} 首" if len(skipped_items) > 8 else ""
                    self._append_log(f"↳ 跳过列表：{preview}{more}（可点右上角「仅跳过」查看明细）", "skip")
                if failed_items:
                    preview = "、".join(f"{r.source.name}({r.detail})" for r in failed_items[:5])
                    more = f" 等 {len(failed_items)} 首" if len(failed_items) > 5 else ""
                    self._append_log(f"↳ 失败列表：{preview}{more}（可点右上角「仅失败」查看明细）", "fail")

        if not finished:
            self.root.after(50, self._poll_queue)

    def _cancel_conversion(self) -> None:
        self._cancel_event.set()
        self._btn_cancel.configure(state=tk.DISABLED)
        self._append_log("正在停止，当前曲目处理完成后将立即中止...", "info")

    def _open_output_dir(self) -> None:
        target = next((d for d in self._last_output_dirs if d.exists()), None)
        if target is None:
            messagebox.showinfo("提示", "尚未生成输出目录。")
            return
        if sys.platform == "win32":
            os.startfile(str(target))  # type: ignore[attr-defined]
        else:
            messagebox.showinfo("输出目录", str(target))

    def _on_close(self) -> None:
        if self._worker_thread is not None and self._worker_thread.is_alive():
            if not messagebox.askyesno("确认退出", "仍有转换任务进行中，确定要停止并退出吗？"):
                return
            self._cancel_event.set()
        self.root.destroy()


def launch_gui(initial_inputs: Sequence[Path] | None = None) -> None:
    """Launch the standalone tkinter desktop GUI."""
    _enable_windows_desktop_polish()
    root = tk.Tk()
    SafeMusicConverterApp(root, initial_inputs=initial_inputs)
    root.mainloop()

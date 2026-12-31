# Safe Music Converter · 安全音乐转换器

[![CI & Security Audit](https://github.com/aka565/safe-music-converter/actions/workflows/ci.yml/badge.svg)](https://github.com/aka565/safe-music-converter/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-3776AB.svg)](https://www.python.org/)
[![Zero Dependencies](https://img.shields.io/badge/Runtime_Deps-0_Third--Party_Packages-16A34A.svg)](#安全设计基线可逐行审计)

一款 **100% 纯离线、零第三方 Python 运行时依赖、自带 AST 静态安全审计门禁** 的本地加密音乐与无损音频转换工具（桌面 GUI + 一键拖拽 + 命令行）。

将你个人合法持有的本地加密音乐（网易云 `.ncm`、QQ 音乐 `.qmc*`/内嵌密钥 `.mflac`/`.mgg`/老 `.tm*`、酷狗 `.kgm`/`.vpr`、酷我 `.kwm`、虾米 `.xm`）及普通无损音频，在本地安全解密并转换为通用 **MP3（320k / 256k / 192k）** 或保留原始无损格式。

<p align="center">
  <img src="docs/screenshot.png" alt="Safe Music Converter 桌面界面预览" width="820">
</p>

---

## 安全设计基线（可逐行审计）

为什么再造一个转换器？市面上的许多工具要么需要上传服务器、要么内置闭源二进制与广告推广、要么偷偷读取客户端登录态。本项目把“安全透明”做成硬约束：

1. **零网络代码、零本地端口**：全套生产源码不导入任何网络模块（`socket` / `urllib` / `http` / `requests` 等），不监听本地 HTTP 端口，音频与元数据绝不离开本机。
2. **零第三方 Python 运行时包**：仅使用 Python 标准库（纯 Python 手写 NIST FIPS-197 标准 AES-128-ECB、NCM/QMC/KGM/KWM/XM 流密码与原生 `tkinter` 界面），杜绝 PyPI 供应链投毒风险；仅在需要转码或写入封面标签时调用本机 `ffmpeg`。
3. **不读取客户端数据库或登录态**：不触碰任何音乐软件的进程内存、注册表、Cookie 或本地缓存数据库；对于不内嵌密钥的新版加密格式（如 QQ 音乐 `MusicEx`/`STag`、酷狗 `KGG mode=5`），直接明确提示并跳过。
4. **源文件绝对只读**：代码库不执行任何删除或修改源文件的操作；落盘前校验目标路径绝不与源文件重合，并采用同目录临时文件 + `os.replace` 原子写入防半截损坏文件。
5. **防命令注入与 AST 静态安全门禁**：调用 `ffmpeg` 强制使用参数列表（`shell=False`）与绝对路径；测试套件内置 `TestStaticSecurityAudit`（见 [tests/test_converter.py](tests/test_converter.py)），每次 CI 与本地测试自动用 AST 扫描全包源码，硬断言零网络导入、零 `eval`/`exec`、零 `shell=True`、零删源操作。

---

## 支持格式

| 平台 / 类型 | 支持扩展名 | 说明 |
|---|---|---|
| 网易云音乐 | `.ncm` | 完整解密（兼容 3.0+ 封面帧空隙），自动提取歌名、多歌手、专辑与封面并写入 ID3v2.3 |
| QQ 音乐 | `.qmc0`–`.qmc8` `.qmcflac` `.qmcogg` `.tkm` `.bkc*` `.tm0/.tm2/.tm3/.tm6` 以及内嵌密钥 `.mflac/.mgg/.mmp4` | 纯离线直解；无内嵌密钥的 `MusicEx`/`STag` 会明确提示跳过 |
| 酷狗音乐 | `.kgm` `.kgma` `.vpr` `.kgm.flac` `.vpr.flac` | 纯代码静态表流式解密（v2/v3/v4，零外部二进制表，自动剥离双后缀）；新版 `KGG(mode=5)` 提示跳过 |
| 酷我音乐 | `.kwm` | 文件头密钥派生 + 全零块扫描双保险；未加密 AAC 直接透传 |
| 虾米音乐 | `.xm` | 解析 `ifmt` 头部并流式解码还原 |
| 普通无损 / 音频 | `.flac` `.wav` `.ogg` `.m4a` `.ape` `.wma` `.aac` `.opus` `.aiff` | 单文件拖入直接转换；扫文件夹时可在界面勾选「顺带转换普通音频」或 CLI 传 `--include-plain` |

---

## 核心特性

- **智能 MP3 转换**：默认输出 `320k` MP3（可选 `256k` / `192k`）；若原加密包内部本就是 MP3，则通过流拷贝**无损直出不二次压缩**；支持一键切换为**保留原始无损格式**。
- **现代桌面 GUI + 原生拖放**：Windows 下支持直接把文件或整个歌单文件夹拖进窗口，实时按平台统计数量；支持日志一键筛选（**全部 / 仅成功 / 仅跳过 / 仅失败**），批量跑完自动列出跳过与失败曲目速览。
- **目录结构保留 & 防重跳过**：默认输出到源文件旁边的 `converted` 目录，批量转换文件夹自动保留子目录层级、沿用原文件名、遇到同名文件默认跳过（可手动勾选覆盖）。

---

## 快速上手

### 前置依赖
- **音频转码（必需于非 MP3 转码与封面写入）**：本机已安装 [FFmpeg](https://ffmpeg.org/) 并加入系统 `PATH`（或将 `ffmpeg.exe` 放在程序同目录 / 设置环境变量 `SAFE_MUSIC_FFMPEG`）。
- **源码运行**：Python 3.10+（无需 `pip install` 任何包）。

### 方式 1：直接下载 Windows 独立版（免装 Python）
1. 前往 [Releases](https://github.com/aka565/safe-music-converter/releases) 下载 `SafeMusicConverter-v2.0.0-win64.zip` 并解压。
2. 双击 `SafeMusicConverter.exe` 打开窗口，拖入文件或文件夹点击 **开始转换**。

### 方式 2：从源码直接运行（Windows / macOS / Linux）
```bash
git clone https://github.com/aka565/safe-music-converter.git
cd safe-music-converter

# 启动桌面 GUI
python run_gui.py

# 或命令行批量转 320k MP3
python -m safe_music_converter "/path/to/music_folder"

# 指定输出目录、保留原始无损格式、并包含普通无损音频
python -m safe_music_converter "/path/to/music_folder" -o "/path/to/output" --mode original --include-plain
```
Windows 用户也可直接双击 `启动转换器.bat` 打开图形界面，或把文件/文件夹拖到 `拖拽转换MP3.bat` 图标上转换。

### 方式 3：自行审计后本地打包 Windows `.exe`
```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\build_app.ps1 -CreateDesktopShortcut
```
构建脚本会自动在临时目录创建隔离虚拟环境安装 PyInstaller，编完自动清理临时环境，绝不污染本机 Python 环境。

---

## 运行自动化测试与 AST 安全审计

```bash
python -m unittest discover -s tests -v
```
测试套件涵盖：
- NIST FIPS-197 AES-128 标准测试向量与 PKCS#7 严苛校验
- NCM / QMCv1（跨 `0x7FFF` 边界）/ QMCv2（EKey v1/v2、Map 与分段 RC4）/ KGM / VPR 分块流式一致性
- 基于真实本地 `ffmpeg`/`ffprobe` 的全格式端到端转换、标签与封面验证
- 畸形文件防 OOM、无内嵌密钥格式离线拒绝、源文件哈希只读不变性
- **AST 静态安全审计门禁**（零网络模块、零 `shell=True`、零动态执行、零删源操作）

---

## 维护边界与免责声明

- 本项目采用 **MIT 协议** 开源，仅供个人对**已合法购买并拥有本地播放权**的音频文件进行离线格式备份与个人设备兼容使用，**严禁用于任何商业用途、付费绕过或侵犯版权的行为**。
- 本项目**仅维护纯离线格式算法**，出于安全与合规原则，**不接受、不实现**任何读取客户端登录态/进程内存/本地加密数据库或联网取钥（如新版 `MusicEx`/`STag`/`KGG`）的功能请求。
- 项目中公开加密格式参考说明见 [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)。

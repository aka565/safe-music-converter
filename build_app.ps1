<#
.SYNOPSIS
    Build SafeMusicConverter standalone Windows desktop application via an isolated temp venv.
.DESCRIPTION
    Creates an isolated temporary virtual environment outside the project workspace,
    installs PyInstaller only inside that temporary build environment, compiles
    SafeMusicConverter.exe (--onedir --windowed) with zero runtime third-party packages,
    cleans temporary build artifacts, and optionally creates a Desktop shortcut.
#>
param(
    [switch]$CreateDesktopShortcut,
    [string]$DistSubDir = 'SafeMusicConverter',
    [string]$BasePython = ''
)

$ErrorActionPreference = 'Stop'
$ProjectRoot = Split-Path -Parent $MyInvocation.MyCommand.Path
$DistParent = Join-Path $ProjectRoot 'dist'
$DistDir = Join-Path $DistParent $DistSubDir
$ExePath = Join-Path $DistDir 'SafeMusicConverter.exe'
$IconPath = Join-Path $ProjectRoot 'assets\app.ico'
$LogoPath = Join-Path $ProjectRoot 'assets\app_42.png'
$VersionFile = Join-Path $ProjectRoot 'assets\version_info.txt'
$TempBuildRoot = Join-Path $env:TEMP ('safe_music_build_' + [guid]::NewGuid().ToString('N').Substring(0, 8))
$BuildVenv = Join-Path $TempBuildRoot 'venv'
$WorkPath = Join-Path $TempBuildRoot 'work'
$SpecPath = Join-Path $TempBuildRoot 'spec'

if (-not $BasePython) {
    $pyLauncher = Get-Command py -ErrorAction SilentlyContinue
    if ($pyLauncher) {
        $resolved = (& py -3 -c "import sys; print(sys.executable)" 2>$null).Trim()
        if ($resolved -and (Test-Path $resolved)) {
            $BasePython = $resolved
        }
    }
}
if (-not $BasePython) {
    $pyCmd = Get-Command python -ErrorAction SilentlyContinue
    if ($pyCmd -and $pyCmd.Source -notmatch 'WindowsApps\\python\.exe$') {
        $BasePython = $pyCmd.Source
    }
}
if (-not $BasePython -or -not (Test-Path $BasePython)) {
    throw "Python 3.10+ interpreter not found. Pass -BasePython <path-to-python.exe>."
}
if (-not (Test-Path $IconPath)) {
    throw "App icon not found at: $IconPath"
}

try {
    Write-Host "[1/4] Creating isolated build venv at $BuildVenv ..."
    New-Item -ItemType Directory -Force -Path $TempBuildRoot | Out-Null
    & $BasePython -m venv $BuildVenv
    if ($LASTEXITCODE -ne 0) { throw 'Failed to create build venv.' }

    $VenvPy = Join-Path $BuildVenv 'Scripts\python.exe'
    Write-Host "[2/4] Installing PyInstaller in isolated build venv ..."
    & $VenvPy -m pip install --quiet --disable-pip-version-check pyinstaller
    if ($LASTEXITCODE -ne 0) { throw 'Failed to install PyInstaller.' }

    Write-Host "[3/4] Running PyInstaller to build SafeMusicConverter.exe ..."
    $StageDist = Join-Path $TempBuildRoot 'dist'
    $PyArgs = @(
        '-m', 'PyInstaller',
        '--noconfirm',
        '--clean',
        '--windowed',
        '--onedir',
        '--name', 'SafeMusicConverter',
        '--icon', $IconPath,
        '--version-file', $VersionFile,
        '--add-data', "$IconPath;assets",
        '--add-data', "$LogoPath;assets",
        '--distpath', $StageDist,
        '--workpath', $WorkPath,
        '--specpath', $SpecPath,
        '--paths', $ProjectRoot,
        '--exclude-module', 'sqlite3',
        '--exclude-module', 'xmlrpc',
        '--exclude-module', 'ftplib',
        '--exclude-module', 'smtplib',
        '--exclude-module', 'unittest',
        '--exclude-module', 'pydoc',
        '--exclude-module', 'test',
        (Join-Path $ProjectRoot 'run_gui.py')
    )
    & $VenvPy @PyArgs
    if ($LASTEXITCODE -ne 0) { throw 'PyInstaller build failed.' }

    $BuiltDir = Join-Path $StageDist 'SafeMusicConverter'
    if (Test-Path $DistDir) { Remove-Item -Recurse -Force $DistDir }
    New-Item -ItemType Directory -Force -Path $DistParent | Out-Null
    Copy-Item -Recurse -Force $BuiltDir $DistDir

    if (-not (Test-Path $ExePath)) {
        throw "Expected executable not produced: $ExePath"
    }

    $SizeMB = [math]::Round(((Get-ChildItem -Recurse -File $DistDir | Measure-Object Length -Sum).Sum / 1MB), 2)
    Write-Host "[4/4] Build complete: $ExePath (total app folder: $SizeMB MB)"

    if ($CreateDesktopShortcut) {
        $Desktop = [Environment]::GetFolderPath('Desktop')
        $LinkName = ([string]([char]0x5B89) + [char]0x5168 + [char]0x97F3 + [char]0x4E50 + [char]0x8F6C + [char]0x6362 + [char]0x5668 + '.lnk')
        $LinkDesc = ([string]([char]0x672C) + [char]0x5730 + [char]0x7EAF + [char]0x79BB + [char]0x7EBF + ' NCM / QMC ' + [char]0x97F3 + [char]0x4E50 + [char]0x8F6C + ' MP3 ' + [char]0x5DE5 + [char]0x5177)
        $ShortcutPath = Join-Path $Desktop $LinkName
        $Shell = New-Object -ComObject WScript.Shell
        $Shortcut = $Shell.CreateShortcut($ShortcutPath)
        $Shortcut.TargetPath = $ExePath
        $Shortcut.WorkingDirectory = $DistDir
        $Shortcut.IconLocation = "$ExePath,0"
        $Shortcut.Description = $LinkDesc
        $Shortcut.Save()
        Write-Host "[Shortcut] Created: $ShortcutPath -> $ExePath"
    }
}
finally {
    if (Test-Path $TempBuildRoot) {
        Remove-Item -Recurse -Force $TempBuildRoot -ErrorAction SilentlyContinue
    }
}

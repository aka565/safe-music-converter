"""Exception hierarchy for safe-music-converter."""

from __future__ import annotations


class SafeConverterError(Exception):
    """Base exception for all converter errors."""


class FormatError(SafeConverterError):
    """Raised when an input file is malformed or does not match a known format."""


class UnsupportedEncryptedFormatError(SafeConverterError):
    """Raised when an encrypted file requires external/online keys not allowed offline."""


class TranscodeError(SafeConverterError):
    """Raised when ffmpeg is unavailable or fails during transcoding/tagging."""


class SafetyViolationError(SafeConverterError):
    """Raised when an operation would violate read-only source or path safety rules."""

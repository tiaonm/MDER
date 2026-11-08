# 只导出离线可移植性核对接口；pass不是出口许可，也不能替代其他秘密／来源门。
"""Offline delivery checks; a passing result never grants export permission."""

from .shape_scan import ShapeScanError, scan_archive_bytes, scan_public_zip

__all__ = ["ShapeScanError", "scan_archive_bytes", "scan_public_zip"]

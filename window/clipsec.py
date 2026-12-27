"""桌面端与操作系统的安全集成（v2.8.4）：剪贴板防历史/防云同步 + 空闲检测。

为什么需要：
- Windows 10 1809+ 默认可开启剪贴板历史（Win+V），复制过的密码会在历史面板里
  明文留存；登录微软账号并打开"跨设备同步"时还会上传云端。应用无法替用户关掉
  这两个系统开关，但 Microsoft 文档给了"按条目退出"的办法——在剪贴板数据上附
  两个自定义格式：
    ExcludeClipboardContentFromMonitorProcessing：本条不进入历史与建议；
    CanUploadToCloudClipboard = DWORD 0：本条不上传云端。
  KeePassXC 等密码管理器在 Windows 上用的是同一机制。
- 自动锁定需要知道"用户多久没碰键鼠"：GetLastInputInfo 给的是**全系统**最后一次
  输入的毫秒计数（不是本进程的），人离开电脑后无论焦点在哪个窗口都能判定空闲。

全部 best-effort：非 Windows / ctypes 不可用 / 调用失败一律静默降级返回 False/0，
绝不影响"复制"这个主功能。
"""
from __future__ import annotations

import ctypes
import sys
import time
from ctypes import wintypes

_IS_WIN = sys.platform.startswith("win")

# 剪贴板所有权窗口：OpenClipboard 需要一个属于本进程的 HWND。用消息专用窗口
# （父窗口 HWND_MESSAGE）：不可见、不接收广播、不需要消息循环。
HWND_MESSAGE = 0xFFFFFFFFFFFFFFFD
_OWNER_HWND = 0

_FMT_EXCLUDE = "ExcludeClipboardContentFromMonitorProcessing"
_FMT_CLOUD = "CanUploadToCloudClipboard"
GMEM_MOVEABLE = 0x0002


def _owner_hwnd() -> int:
    global _OWNER_HWND
    if not _IS_WIN:
        return 0
    if _OWNER_HWND:
        return _OWNER_HWND
    try:
        user32 = ctypes.windll.user32
        user32.CreateWindowExW.restype = wintypes.HWND
        user32.CreateWindowExW.argtypes = [
            wintypes.DWORD, wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.DWORD,
            ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_int,
            wintypes.HWND, wintypes.HMENU, wintypes.HINSTANCE, wintypes.LPVOID]
        _OWNER_HWND = user32.CreateWindowExW(
            0, "STATIC", "PwdMgrClipOwner", 0, 0, 0, 0, 0,
            HWND_MESSAGE, None, None, None) or 0
    except Exception:
        _OWNER_HWND = 0
    return _OWNER_HWND


def _set_format(user32, kernel32, name: str, payload: bytes) -> bool:
    fmt = user32.RegisterClipboardFormatW(name)
    if not fmt:
        return False
    h = kernel32.GlobalAlloc(GMEM_MOVEABLE, len(payload))
    if not h:
        return False
    p = kernel32.GlobalLock(h)
    if not p:
        kernel32.GlobalFree(h)
        return False
    ctypes.memmove(p, payload, len(payload))
    kernel32.GlobalUnlock(h)
    if user32.SetClipboardData(fmt, h):
        return True          # 成功后内存归系统所有，调用方不得再释放
    kernel32.GlobalFree(h)
    return False


def exclude_clipboard() -> bool:
    """给**当前**剪贴板内容打上"不进历史 / 不上云"标记。必须在写入文本之后立即调用。

    只追加格式、不调 EmptyClipboard：文本本身仍由 Qt 写入，这里只是挂两个标记。
    """
    if not _IS_WIN:
        return False
    try:
        user32 = ctypes.windll.user32
        kernel32 = ctypes.windll.kernel32
        user32.RegisterClipboardFormatW.restype = wintypes.UINT
        user32.RegisterClipboardFormatW.argtypes = [wintypes.LPCWSTR]
        kernel32.GlobalAlloc.restype = wintypes.HGLOBAL
        kernel32.GlobalAlloc.argtypes = [wintypes.UINT, ctypes.c_size_t]
        kernel32.GlobalLock.restype = wintypes.LPVOID
        kernel32.GlobalLock.argtypes = [wintypes.HGLOBAL]
        kernel32.GlobalUnlock.argtypes = [wintypes.HGLOBAL]
        kernel32.GlobalFree.argtypes = [wintypes.HGLOBAL]
        user32.SetClipboardData.restype = wintypes.HANDLE
        user32.SetClipboardData.argtypes = [wintypes.UINT, wintypes.HANDLE]
        user32.OpenClipboard.argtypes = [wintypes.HWND]
        user32.OpenClipboard.restype = wintypes.BOOL
        hwnd = _owner_hwnd()
        # 剪贴板同一时刻只允许一个进程打开；别的进程（剪贴板监控类软件）可能正占着
        for _ in range(8):
            if user32.OpenClipboard(hwnd):
                break
            time.sleep(0.015)
        else:
            return False
        try:
            ok_hist = _set_format(user32, kernel32, _FMT_EXCLUDE, b"\x01")
            ok_cloud = _set_format(user32, kernel32, _FMT_CLOUD, (0).to_bytes(4, "little"))
            return bool(ok_hist or ok_cloud)
        finally:
            user32.CloseClipboard()
    except Exception:
        return False


class _LASTINPUTINFO(ctypes.Structure):
    _fields_ = [("cbSize", wintypes.UINT), ("dwTime", wintypes.DWORD)]


def idle_ms() -> int:
    """距全系统最后一次键鼠输入的毫秒数；取不到返回 0（视为"刚操作过"，不锁定）。"""
    if not _IS_WIN:
        return 0
    try:
        lii = _LASTINPUTINFO()
        lii.cbSize = ctypes.sizeof(_LASTINPUTINFO)
        if not ctypes.windll.user32.GetLastInputInfo(ctypes.byref(lii)):
            return 0
        # GetTickCount 是 32 位、约 49.7 天回绕一次，差值同宽回绕后仍正确
        return (ctypes.windll.kernel32.GetTickCount() - lii.dwTime) & 0xFFFFFFFF
    except Exception:
        return 0

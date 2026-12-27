"""服务密码（用户密码）本地存储：走系统凭据库（keyring / Windows Credential Manager）。

规范 §9：不落盘明文；配置只记录"是否记住"。

分层约定（重要）：本模块是"能力封装"，绝不抛异常、也绝不决定界面行为——
所有失败都被压成 False / None。谁调用谁负责告知用户，因此**调用方必须检查
save_service_pwd 的返回值**（app.py._store_or_warn 是唯一检查点）。静默失败
的表现是"勾了记住密码但下次还要手输"，属于典型的"看起来像 UI bug"。
"""
from __future__ import annotations

from typing import Optional

# 凭据库里的"服务名"（Windows 下是 Target 前缀）：固定为 PwdMgr，
# 用户名作 account_name → 一条账号一条凭据，删号即可精确清除，不会误伤别的程序
SERVICE = "PwdMgr"

# 导入失败（未装 python-keyring / 系统无可用后端）时降级为"不可用"，
# 而不是让程序启动失败——记住密码只是便利功能，库本身照样能开。
# 用 except Exception 而非 ImportError：keyring 在部分机器上导入成功但
# 取后端时抛异常（例如没有 win32secrets 的精简系统）。
try:
    import keyring
    _KEYRING_OK = True
except Exception:
    keyring = None
    _KEYRING_OK = False


def available() -> bool:
    """凭据库是否可用；app.py 用它决定启动时是否提示"缺少依赖"。"""
    return _KEYRING_OK


def save_service_pwd(username: str, pwd: str) -> bool:
    """写入用户密码。返回是否成功——调用方必须检查（见模块 docstring）。

    注意：不可用（_KEYRING_OK=False）与"可用但写失败"都返回 False，本层
    不做区分，因为界面提示对两者是同一句话。密码只在参数与 keyring 内部
    存在，本模块不落任何文件、不打日志。
    """
    if not _KEYRING_OK:
        return False
    try:
        keyring.set_password(SERVICE, username, pwd)
        return True
    except Exception:
        return False


def load_service_pwd(username: str) -> Optional[str]:
    """读出记住的用户密码；没有/读不出都返回 None（预填时视作未记住）。"""
    if not _KEYRING_OK:
        return None
    try:
        return keyring.get_password(SERVICE, username)
    except Exception:
        return None


def delete_service_pwd(username: str) -> None:
    """清除该账号的凭据（取消"记住"或注销账号时）。

    幂等：不存在时 keyring 会抛异常，这里吞掉——"本来就没有"与"删掉了"
    对用户是同一结果，报错反而是噪声。
    """
    if not _KEYRING_OK:
        return
    try:
        keyring.delete_password(SERVICE, username)
    except Exception:
        pass

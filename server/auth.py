"""认证：Argon2id 派生的用户密码 verifier + HTTP Basic 认证。

规范 §2.2 / §7
- 服务器只存 verifier hash（32B）和 salt（16B），永不存明文
- 每次请求经 Basic 传（走 HTTPS），服务器 Argon2 派生后 hmac.compare_digest
"""
import base64
import binascii
import hashlib
import hmac
import os
import threading
import time
from typing import Optional

from argon2 import low_level
from fastapi import Header, HTTPException, Request

import contacts
import store

# 规范 §2.2：verifier 派生参数与主密钥一致
_KDF_M = 65536
_KDF_T = 3
_KDF_P = 4
_HASH_LEN = 32
_SALT_LEN = 16

# 审计报告 C3：Argon2 每次 64MB 内存，全局并发上限防放大 DoS。
# 闸门定义在 contacts（无项目内依赖），auth / contacts 共用同一把（审计 S1）。
_ARGON2_SLOTS = contacts.ARGON2_SLOTS

# D1：同一精确用户名连续 5 次失败锁 15 分钟；不可归属失败（空凭据/格式错/
# 用户不存在）按原 IP 键同样 5 次封顶。另设同 IP 全失败汇总桶防跨真实账号喷洒：
# 阈值必须高于单账号阈值，否则对 Alice 错 5 次仍会因 IP 桶锁死而同 IP 的 alice 一起 429。
_ATTEMPT_MAX = 5
_IP_SPRAY_MAX = int(os.environ.get("PWMGR_IP_SPRAY_MAX", "30"))
_ATTEMPT_LOCK_SEC = 15 * 60
_attempts: dict[str, list[float]] = {}
_spray_attempts: dict[str, list[float]] = {}
# 审计报告 C1：FastAPI 线程池并发访问，所有限流状态必须持锁
_attempts_lock = threading.Lock()

# 直连 uvicorn 时 X-Forwarded-For 完全由客户端伪造；只有明确部署在可信反代后面
# 才允许启用（PWMGR_TRUST_PROXY=1），否则限流形同虚设。
_TRUST_PROXY = os.environ.get("PWMGR_TRUST_PROXY", "").strip().lower() in (
    "1", "true", "yes", "on")

# 用户不存在时也跑一次同参数 Argon2，避免用响应时间枚举用户名
_DUMMY_SALT = b"\x00" * _SALT_LEN
_DUMMY_HASH = b"\x00" * _HASH_LEN


def hash_len() -> int:
    return _HASH_LEN


def new_salt() -> bytes:
    return os.urandom(_SALT_LEN)


def derive_verifier(pwd: str, salt: bytes) -> bytes:
    """Argon2id 派生 32 字节 verifier（version 0x13 = 默认 19）。

    全局信号量限并发（审计报告 C3）：单次 64MB，无上限的并发请求会造成
    内存/CPU 放大 DoS。
    """
    with _ARGON2_SLOTS:
        return low_level.hash_secret_raw(
            secret=pwd.encode("utf-8"),
            salt=salt,
            time_cost=_KDF_T,
            memory_cost=_KDF_M,
            parallelism=_KDF_P,
            hash_len=_HASH_LEN,
            type=low_level.Type.ID,
            version=low_level.ARGON2_VERSION,
        )


def verify(pwd: str, salt: bytes, expected: bytes) -> bool:
    try:
        got = derive_verifier(pwd, salt)
    except Exception:
        return False
    return hmac.compare_digest(got, expected)


# ===== 限流 =====
# 审计报告 C1：_attempts/_buckets 会被 FastAPI 线程池并发读写，全部持锁。

_limiter_lock = threading.Lock()


def _prune(ip: str) -> list[float]:
    now = time.time()
    lst = [t for t in _attempts.get(ip, []) if now - t < _ATTEMPT_LOCK_SEC]
    _attempts[ip] = lst
    return lst


def _attempt_key(ip: str, username: Optional[str]) -> str:
    """失败计数的键（两层，且用户名大小写敏感）：

    - 没有可归属账号（Basic 格式错误、空凭据、**用户不存在**、注册冲突）→ ``ip``。
      用户不存在必须留在原 IP 键上，防每次换不存在用户名都触发一次 64MiB Argon2。
    - 已存在用户的密码错误 → ``ip|精确用户名``。查库 ``WHERE username=?`` 是
      大小写敏感的，这里绝不能再 ``.lower()``，否则 Alice 输错 5 次会误锁 Alice/alice
      两个不同键中的另一个。
    """
    u = (username or "").strip()
    return f"{ip}|{u}" if u else ip


def _prune_spray(ip: str, now: float) -> list[float]:
    lst = [t for t in _spray_attempts.get(ip, []) if now - t < _ATTEMPT_LOCK_SEC]
    if lst:
        _spray_attempts[ip] = lst
    else:
        _spray_attempts.pop(ip, None)
    return lst


def check_rate_limit(ip: str, username: Optional[str] = None) -> None:
    """超阈值抛 429。同时检查不可归属 IP 桶、跨账号喷洒 IP 汇总桶和精确账号桶。"""
    now = time.time()
    with _limiter_lock:
        if len(_prune(ip)) >= _ATTEMPT_MAX:
            raise HTTPException(status_code=429, detail={"error": "rate_limited"})
        if len(_prune_spray(ip, now)) >= _IP_SPRAY_MAX:
            raise HTTPException(status_code=429, detail={"error": "rate_limited"})
        key = _attempt_key(ip, username)
        if key != ip and len(_prune(key)) >= _ATTEMPT_MAX:
            raise HTTPException(status_code=429, detail={"error": "rate_limited"})


def record_failure(ip: str, username: Optional[str] = None) -> None:
    """记一次失败。username 为空时记不可归属 IP 键；所有失败都计入 IP 喷洒汇总桶。"""
    now = time.time()
    key = _attempt_key(ip, username)
    with _limiter_lock:
        _attempts.setdefault(key, []).append(now)
        _spray_attempts.setdefault(ip, []).append(now)
        # 控制内存：条目过多时清掉已经自然解锁、长期没有新失败的键
        if len(_attempts) > 512:
            stale = [k for k, v in _attempts.items()
                     if not v or now - v[-1] > _ATTEMPT_LOCK_SEC]
            for k in stale:
                _attempts.pop(k, None)
        if len(_spray_attempts) > 4096:
            for k in [k for k in _spray_attempts if not _prune_spray(k, now)]:
                _spray_attempts.pop(k, None)


def clear_failures(ip: str, username: Optional[str] = None) -> None:
    """成功后清计数。**只清 username 对应的那一层**（username 为空则清 IP 键）。

    basic_auth 成功时必须带上 username：不带就等于把 IP 键也清了，
    "探测 4 个不存在的用户名 + 自家账号登一次"又能循环下去。
    """
    with _limiter_lock:
        _attempts.pop(_attempt_key(ip, username), None)


# 通用滑动窗口限流（审计报告 P1-8/P1-9）：按 key 计数，超限抛 429。
_buckets: dict[str, list[float]] = {}


def rate_limit(key: str, limit: int, window_s: int = 60) -> None:
    """key 为任意字符串（如 'reg:1.2.3.4'）；窗口内达到 limit 即抛 429。

    注意：与失败锁定不同，这里**成功请求也计数**——用于限制 Argon2 这类
    高成本操作的总量（匿名可触达的端点都应配一条）。
    """
    now = time.time()
    with _limiter_lock:
        lst = [t for t in _buckets.get(key, []) if now - t < window_s]
        if len(lst) >= limit:
            raise HTTPException(status_code=429, detail={"error": "rate_limited"})
        lst.append(now)
        _buckets[key] = lst
        # 全局修剪：最后写入时间超出最大窗口（1h）的 key 直接移除
        if len(_buckets) > 4096:
            stale = [k for k, v in _buckets.items()
                     if not v or now - v[-1] > 3600]
            for k in stale:
                _buckets.pop(k, None)


# Basic 验证结果缓存（审计报告 C3）：有效账号高频请求不再每次跑 Argon2。
# 键 = 原始 Authorization 头的 SHA-256；值带验证时的 (salt, hash) 指纹。
# 缓存命中时先查 SQLite 当前 hash/salt 比对：找回邮件跑在 mail_worker、手动重置跑在
# manage.py 一次性进程，单靠本进程 invalidate_user_cache 清不到 API 常驻进程；
# 指纹与 DB 当前值不一致（或用户已删除）立即判缓存失效，跨进程即时生效。
# 指纹取自 verify 前读到的 row：verify 后、写缓存前若发生改密，写入的也是旧指纹，
# 下一次命中同样会被 DB 比对拦下，不会形成"改密后又把旧密码写回缓存"的窗口。
_PWD_TTL = 60
_pwd_cache: dict[str, tuple[float, str, bytes, bytes]] = {}
_pwd_cache_lock = threading.Lock()


def _cache_key(authorization: str) -> str:
    return hashlib.sha256(authorization.encode("utf-8")).hexdigest()


def _pwd_cache_get(authorization: str) -> Optional[str]:
    key = _cache_key(authorization)
    now = time.time()
    with _pwd_cache_lock:
        entry = _pwd_cache.get(key)
        if entry is None:
            return None
        ts, username, salt, expected = entry
        if now - ts > _PWD_TTL:
            _pwd_cache.pop(key, None)
            return None
    row = store.get_user_auth_row(username)
    fresh = (row is not None
             and hmac.compare_digest(bytes(row["service_pwd_salt"]), salt)
             and hmac.compare_digest(bytes(row["service_pwd_hash"]), expected))
    if not fresh:
        with _pwd_cache_lock:
            _pwd_cache.pop(key, None)
        return None
    return username


def _pwd_cache_put(authorization: str, username: str, salt: bytes, expected: bytes) -> None:
    key = _cache_key(authorization)
    with _pwd_cache_lock:
        if len(_pwd_cache) > 1024:
            _pwd_cache.clear()
        _pwd_cache[key] = (time.time(), username, bytes(salt), bytes(expected))


def invalidate_user_cache(username: str) -> None:
    """改密/删号后按精确用户名失效本进程缓存（跨进程由 DB 指纹比对兜底）。"""
    with _pwd_cache_lock:
        for k in [k for k, v in _pwd_cache.items() if v[1] == username]:
            _pwd_cache.pop(k, None)


# ===== FastAPI Basic 认证依赖 =====

def client_ip(req: Request) -> str:
    """客户端 IP。默认不信任转发头（直连 uvicorn 时它可被任意伪造）。"""
    if _TRUST_PROXY:
        xf = req.headers.get("x-forwarded-for", "")
        if xf:
            return xf.split(",")[0].strip()
    return req.client.host if req.client else "unknown"


def _client_ip(req: Request) -> str:
    return client_ip(req)


def basic_auth(request: Request,
               authorization: str = Header(default="")) -> str:
    """校验 Basic，返回 username。失败 401，限流 429。"""
    ip = client_ip(request)
    check_rate_limit(ip)

    cached = _pwd_cache_get(authorization)
    if cached is not None:
        # 缓存命中也要过账号桶：锁定期间即使手里有之前缓存的正确 Basic 头，
        # 也不能绕过“连续失败 5 次锁 15 分钟”（与未命中路径语义一致）。
        check_rate_limit(ip, cached)
        # 有效账号的高频请求不再重复 Argon2（审计报告 C3）。
        # 只清该账号名下的失败计数，IP 键不动（审计 S5，见 _attempt_key）。
        clear_failures(ip, cached)
        store.touch_last_login(cached)
        return cached

    if not authorization.startswith("Basic "):
        record_failure(ip)
        raise HTTPException(status_code=401, detail={"error": "missing_basic_auth"})

    try:
        raw = base64.b64decode(authorization[6:].strip(), validate=True).decode("utf-8")
        username, _, pwd = raw.partition(":")
    except (binascii.Error, UnicodeDecodeError, ValueError):
        record_failure(ip)
        raise HTTPException(status_code=401, detail={"error": "bad_basic_format"})

    if not username or not pwd:
        record_failure(ip)
        raise HTTPException(status_code=401, detail={"error": "empty_credentials"})

    row = store.get_user_auth_row(username)
    if row is None:
        # 与真实用户耗时对齐，避免用响应时间枚举用户名。
        # 失败记在 IP 键（每换一个用户名就多一次 Argon2 的口子必须按 IP 封顶）。
        verify(pwd, _DUMMY_SALT, _DUMMY_HASH)
        record_failure(ip)
        raise HTTPException(status_code=401, detail={"error": "invalid_credentials"})

    # 该账号在此 IP 下已连续失败达上限 → 不再为它跑 Argon2（先查后算）
    check_rate_limit(ip, username)

    salt: bytes = row["service_pwd_salt"]
    expected: bytes = row["service_pwd_hash"]
    if not verify(pwd, salt, expected):
        record_failure(ip, username)
        raise HTTPException(status_code=401, detail={"error": "invalid_credentials"})

    clear_failures(ip, username)
    _pwd_cache_put(authorization, username, salt, expected)
    store.touch_last_login(username)
    return username

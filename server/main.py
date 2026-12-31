"""密码管理器同步服务器 v2.3 (FastAPI)。

规范 §7 端点全部实现。仅存密文与用户元数据，永不存明文密码/主密码。
云端库多版本：每用户每次上传新增一行，保留最新 5 份（FIFO），只能拉自己名下的。
账号可主动删除自己名下的某一份（DELETE /vault/{vid}）或全部（DELETE /vaults，账号保留）。
"""
import base64
import binascii
import hashlib
import hmac
import logging
import os
import re
import sqlite3

from fastapi import Depends, FastAPI, HTTPException, Path, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

import auth
import contacts
import forgot
import store

log = logging.getLogger("pwmanager.api")

app = FastAPI(title="PwdMgr Sync Server", version="2.3")

_MAX_CIPHER_BYTES = 8 * 1024 * 1024  # 8 MiB，规范 §7
# base64 膨胀 4/3 再留 JSON 余量
_MAX_REQUEST_BYTES = 12 * 1024 * 1024


class _BodyLimitMiddleware:
    """按实际收到的字节数限流：chunked 请求没有 Content-Length，也必须拦住。"""

    def __init__(self, app, max_bytes: int):
        self.app = app
        self.max_bytes = max_bytes

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        headers = {k.lower(): v for k, v in scope.get("headers", [])}
        cl = headers.get(b"content-length")
        if cl is not None:
            try:
                too_large = int(cl) > self.max_bytes
            except ValueError:
                await JSONResponse({"detail": {"error": "bad_content_length"}},
                                   status_code=400)(scope, receive, send)
                return
            if too_large:
                await JSONResponse({"detail": {"error": "request_too_large"}},
                                   status_code=413)(scope, receive, send)
                return

        total = 0

        async def limited_receive():
            nonlocal total
            msg = await receive()
            if msg["type"] == "http.request":
                total += len(msg.get("body", b""))
                if total > self.max_bytes:
                    raise HTTPException(413, {"error": "request_too_large"})
            return msg

        await self.app(scope, limited_receive, send)


app.add_middleware(_BodyLimitMiddleware, max_bytes=_MAX_REQUEST_BYTES)

# 用户名规则（规范 §5.1）
_USERNAME_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._-]{1,18}[a-zA-Z0-9]$")

# 宽松邮箱/手机号（v2.1 只占位，不做真实验证）
_EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
_PHONE_RE = re.compile(r"^[0-9+\-() ]{6,20}$")


@app.on_event("startup")
def _startup() -> None:
    store.init_db()
    # 审计报告 P2：pepper 缺失时查重列仍工作，但抗枚举强度下降——显著警告
    if not os.environ.get("PWMGR_CONTACT_PEPPER"):
        log.warning("PWMGR_CONTACT_PEPPER 未配置：联系方式查重列抗枚举强度下降，"
                    "请在 api.env 中设置并重启")


# ===== 请求模型 =====

# 审计 S3：pwd_time 是客户端上报的毫秒时间戳，此前完全没有上界。SQLite INTEGER
# 是有符号 64 位，超出范围的值会在驱动层抛 OverflowError → 500（未处理异常）。
# 上界取 9999-12-31 的毫秒数：正常客户端永远够用，且远在 2**63 之内。
_PWD_TIME_MAX = 253402300799999
# label 是服务端只存不解析的短文本（客户端生成的"初始 2026-12-27"之类），限长防滥用
_LABEL_MAX_LEN = 128


class RegisterReq(BaseModel):
    username: str = Field(min_length=1, max_length=64)
    service_pwd: str = Field(min_length=8, max_length=256)
    email: str = Field(default="", max_length=256)
    phone: str = Field(default="", max_length=32)
    pwd_time: int | None = Field(default=None, ge=0, le=_PWD_TIME_MAX)
    label: str | None = Field(default=None, max_length=_LABEL_MAX_LEN)
    ciphertext: str | None = None


class PutVaultReq(BaseModel):
    pwd_time: int = Field(ge=0, le=_PWD_TIME_MAX)
    label: str | None = Field(default=None, max_length=_LABEL_MAX_LEN)
    ciphertext: str


class ChangeServicePwdReq(BaseModel):
    # 当前密码由 HTTP Basic 证明（basic_auth 已校验），不再重复接收 old_pwd
    new_pwd: str = Field(min_length=8, max_length=256)


class DeleteAccountReq(BaseModel):
    confirm: bool


class ClearVaultsReq(BaseModel):
    # 与 DELETE /account 同样的显式确认位：清空是不可恢复操作，必须明说 confirm=true
    confirm: bool


# 路径里的 vid 是 SQLite INTEGER（有符号 64 位）；越界值在驱动层会抛 OverflowError
# 而不是 sqlite3.Error（审计核实），所以在这里就拦成 422，不到数据库层
_VID_MAX = 2 ** 63 - 1


# ===== 工具 =====

def _decode_cipher(b64: str) -> bytes:
    try:
        raw = base64.b64decode(b64, validate=True)
    except (binascii.Error, ValueError):
        raise HTTPException(status_code=400, detail={"error": "bad_base64"})
    if not raw:
        raise HTTPException(status_code=400, detail={"error": "empty_ciphertext"})
    if len(raw) > _MAX_CIPHER_BYTES:
        raise HTTPException(status_code=413, detail={"error": "vault_too_large"})
    return raw


def _validate_username(username: str) -> None:
    if not _USERNAME_RE.match(username):
        raise HTTPException(status_code=400, detail={"error": "invalid_username"})
    if ".." in username:
        raise HTTPException(status_code=400, detail={"error": "invalid_username"})
    if username.isdigit():
        raise HTTPException(status_code=400, detail={"error": "invalid_username"})


# 短信找回码格式（用户要求）：01<用户名>d，如 01alicd 对应用户 alic（尾部 d 是短信标识）
_SMS_CODE_RE = re.compile(r"^01([a-zA-Z0-9._-]{3,20})d$")


class SmsUpReq(BaseModel):
    mobile: str
    text: str


# ===== 端点 =====

@app.get("/health")
def health():
    # 不暴露账号数量：无认证端点只回答存活状态
    return {"status": "ok"}


@app.get("/contact")
def contact(request: Request):
    """找回密码联系方式（无认证）。

    审计报告 P1-9：该地址是面向全体用户的公共服务入口，建议运维配置
    **专用别名邮箱**而非个人邮箱；此端点加匿名限流防爬取。
    """
    auth.rate_limit(f"contact:{_client_ip(request)}", 30, 60)
    return {"admin_email": os.environ.get("PWMGR_ADMIN_EMAIL", ""),
            "sms_hint": os.environ.get("PWMGR_ADMIN_SMS_HINT", "")}


@app.post("/internal/sms-up")
def sms_up(req: SmsUpReq, request: Request):
    """云短信上行回调（二期接入）。

    - 鉴权：仅接受 X-Hook-Token 头（审计报告 P1-7：URL 参数会进访问日志）；
    - 响应恒定：无论结果如何都返回 {"ok": true}，不泄露用户名/绑定状态；
    - **不做自动重置**：短信无下行通道，临时密码无法送达用户。本端点只作为
      "有人申请找回"的提醒通道，由管理员执行 forgot_reset 后**线下告知**用户
      （审计报告 P0-1：短信发件人伪造无法在应用层验证，自动重置不安全）。
    """
    expect = os.environ.get("PWMGR_SMS_HOOK_TOKEN", "")
    given = request.headers.get("x-hook-token", "")
    if not expect or not hmac.compare_digest(given, expect):
        raise HTTPException(status_code=403, detail={"error": "forbidden"})
    auth.rate_limit(f"sms:{_client_ip(request)}", 10, 60)
    m = _SMS_CODE_RE.match((req.text or "").strip())
    if m:
        username = m.group(1)
        auth.rate_limit(f"smsuser:{username.lower()}", 3, 3600)
        forgot.audit("SMS_REQUEST", user=username, channel="sms",
                     sender=req.mobile,
                     detail="admin action required: forgot_reset with sender mobile")
        log.warning("找回申请(短信) user=%s —— 需管理员人工执行 forgot_reset", username)
    return {"ok": True}


@app.post("/register")
def register(req: RegisterReq, request: Request):
    ip = _client_ip(request)
    auth.check_rate_limit(ip)
    # 审计报告 P1-8：注册成功也跑 3 次 Argon2，必须按 IP 限制成功/尝试总量，
    # 否则匿名攻击者可无限注册持续消耗 CPU/内存（失败锁定不含成功请求）。
    auth.rate_limit(f"reg:{ip}",
                    int(os.environ.get("PWMGR_REG_PER_HOUR", "10")), 3600)
    _validate_username(req.username)
    email = req.email.strip()
    phone = req.phone.strip()
    if not email and not phone:
        raise HTTPException(status_code=400, detail={"error": "email_or_phone_required"})
    if email and not _EMAIL_RE.match(email):
        raise HTTPException(status_code=400, detail={"error": "invalid_email"})
    if phone and not _PHONE_RE.match(phone):
        raise HTTPException(status_code=400, detail={"error": "invalid_phone"})

    # 隐私要求：联系方式只存加盐哈希（contacts.py），明文校验完即丢弃。
    # 另存 HMAC 查找哈希（pepper 不进库）用于注册查重：一个联系方式只绑一个账号。
    # 审计 Q1/N1：pepper 为空时 uniq 必须写 NULL（与迁移路径 store.py 同语义）。
    # 此前空 pepper 会写"空密钥 HMAC"——与配好 pepper 后的注册互查不到冲突
    # （同邮箱可绑多账号），且该值既非 NULL 也无法用新 pepper 重算比对，
    # S5 的启动清单天生检测不到。写 NULL 则唯一性显式降级 + S5 可见 + 可重绑修复。
    pepper = os.environ.get("PWMGR_CONTACT_PEPPER", "")
    if not pepper and (email or phone):
        log.warning("PWMGR_CONTACT_PEPPER 未配置：注册查重列写 NULL（唯一性保护降级），"
                    "配置 pepper 后请用 set_contact 重绑恢复")
    contact_salt = contacts.new_salt()
    try:
        email_hash = contacts.contact_hash(contact_salt, "email", email) if email else None
        phone_hash = contacts.contact_hash(contact_salt, "sms", phone) if phone else None
        email_uniq = (contacts.contact_uniq(pepper, "email", email)
                      if email and pepper else None)
        phone_uniq = (contacts.contact_uniq(pepper, "sms", phone)
                      if phone and pepper else None)
    except ValueError:
        raise HTTPException(status_code=400, detail={"error": "invalid_contact"})
    if store.contact_taken(email_uniq, phone_uniq):
        auth.record_failure(ip)
        log.info("register conflict: contact taken")
        raise HTTPException(status_code=409, detail={"error": "contact_taken"})

    # 先把可选的首版密文校验完再建账号：密文非法时不留下半个账号
    raw: bytes | None = None
    if req.ciphertext is not None:
        if req.pwd_time is None:
            raise HTTPException(status_code=400, detail={"error": "pwd_time_required"})
        raw = _decode_cipher(req.ciphertext)

    if store.user_exists(req.username):
        auth.record_failure(ip)
        raise HTTPException(status_code=409, detail={"error": "username_taken"})

    salt = auth.new_salt()
    verifier = auth.derive_verifier(req.service_pwd, salt)

    # 建账号（和可选首版库）在同一事务里完成；并发重名由唯一约束兜底成 409，
    # 首版库写入失败也会整体回滚，不会留下"有账号但零库"的半注册状态。
    try:
        created_at, first_vid = store.create_user_and_vault(
            username=req.username,
            service_pwd_hash=verifier,
            service_pwd_salt=salt,
            contact_salt=contact_salt,
            email_hash=email_hash,
            phone_hash=phone_hash,
            email_uniq=email_uniq,
            phone_uniq=phone_uniq,
            pwd_time=req.pwd_time,
            label=req.label,
            ciphertext=raw,
            ciphertext_sha256=(hashlib.sha256(raw).hexdigest() if raw is not None else None),
        )
    except sqlite3.IntegrityError as e:
        auth.record_failure(ip)
        # 唯一索引兜底并发：联系方式冲突与用户名冲突分别提示。
        # 联系方式查重走的是部分唯一索引 idx_users_email_uniq / idx_users_phone_uniq，
        # 报错文本里带 "_uniq"；用户名是列级 UNIQUE，报错文本是 "users.username"。
        # 此前用 "uniq" in ... 判断——"users.username" 不含 uniq 所以碰巧没误判，
        # 但判据与实际索引名脱钩，索引一改名就静默走错分支（审计 S10）。
        if "_uniq" in str(e).lower():
            log.info("register conflict: contact taken")
            raise HTTPException(status_code=409, detail={"error": "contact_taken"})
        raise HTTPException(status_code=409, detail={"error": "username_taken"})
    except Exception as e:
        # 审计 S4：内部异常文本不回传客户端（可能带表名/路径/驱动细节），只进日志
        auth.record_failure(ip)
        log.exception("register: db error")
        raise HTTPException(status_code=500, detail={"error": "db_error"})

    # 审计 S5：成功不再清 IP 键的失败计数（它只随 15 分钟窗口过期）。此前这里
    # 与 basic_auth 成功分支都会 clear_failures(ip)，等于给爆破者留了"清零"按钮。
    return {"created_at": created_at, "first_vid": first_vid}


@app.get("/vaults")
def list_vaults(username: str = Depends(auth.basic_auth)):
    """该账号名下的历史库元数据（≤5 份，新→旧，不含密文、不显示属主）。"""
    return {"vaults": store.list_vaults(username)}


@app.get("/vault/{vid}")
def get_vault(vid: int, username: str = Depends(auth.basic_auth)):
    row = store.get_vault(username, vid)
    if row is None:
        raise HTTPException(status_code=404, detail={"error": "no_vault"})
    return {
        "vid": row["vid"],
        "pwd_time": row["pwd_time"],
        "label": row["label"],
        "upload_time": row["upload_time"],
        "ciphertext": base64.b64encode(row["ciphertext"]).decode("ascii"),
        "ciphertext_sha256": row["ciphertext_sha256"],
    }


@app.put("/vault")
def put_vault(req: PutVaultReq,
              username: str = Depends(auth.basic_auth)):
    # 多版本：每次上传 = 新增一行；服务端按 upload_time 保留该用户最新 5 份，超了删最旧。
    # 不做时钟/同日校验；属主(username)与 upload_time 仅存 DB 列，不进密文。
    # pwd_time / label 的范围校验在 PutVaultReq 模型层完成（审计 S3：越界 → 422，
    # 不再以 OverflowError 变成 500）。
    raw = _decode_cipher(req.ciphertext)
    sha256_hex = hashlib.sha256(raw).hexdigest()
    try:
        result = store.put_vault(
            username=username,
            pwd_time=req.pwd_time,
            label=req.label,
            ciphertext=raw,
            ciphertext_sha256=sha256_hex,
        )
    except sqlite3.Error:
        # 审计 S3：数据库层异常不把驱动文本回给客户端；客户端按 5xx 提示"稍后重试"
        log.exception("put_vault: db error user=%s", username)
        raise HTTPException(status_code=500, detail={"error": "db_error"})
    return result


@app.delete("/vault/{vid}")
def delete_vault(vid: int = Path(ge=0, le=_VID_MAX),
                 username: str = Depends(auth.basic_auth)):
    """删除本账号名下指定的一份历史库（v2.8.5，协议 §7.4b）。

    只动这一行：账号、其它份、其它账号均不受影响。属主条件在 store 层的 WHERE 里，
    不属自己与不存在同样 404 no_vault（与 GET /vault/{vid} 一致，不泄露他人 vid）。
    """
    try:
        kept = store.delete_vault(username, vid)
    except sqlite3.Error:
        log.exception("delete_vault: db error user=%s vid=%d", username, vid)
        raise HTTPException(status_code=500, detail={"error": "db_error"})
    if kept is None:
        raise HTTPException(status_code=404, detail={"error": "no_vault"})
    # 只记账号名/编号/剩余份数，不记任何库内容
    log.info("vault deleted: user=%s vid=%d kept=%d", username, vid, kept)
    return {"ok": True, "vid": vid, "kept": kept}


@app.delete("/vaults")
def clear_vaults(req: ClearVaultsReq,
                 username: str = Depends(auth.basic_auth)):
    """清空本账号名下全部历史库，账号保留（v2.8.5，协议 §7.4c）。

    与 DELETE /account 的区别：不碰 users 表，用户密码/联系方式哈希原样保留。
    """
    if not req.confirm:
        raise HTTPException(status_code=400, detail={"error": "confirm_required"})
    try:
        deleted = store.clear_vaults(username)
    except sqlite3.Error:
        log.exception("clear_vaults: db error user=%s", username)
        raise HTTPException(status_code=500, detail={"error": "db_error"})
    log.info("vaults cleared: user=%s deleted=%d", username, deleted)
    return {"ok": True, "deleted": deleted}


@app.post("/change_service_pwd")
def change_service_pwd(req: ChangeServicePwdReq,
                       username: str = Depends(auth.basic_auth)):
    # 当前密码已由 HTTP Basic 校验；这里只写新的 verifier。
    # 审计报告 C2：改密 + 清除 24h 重置标记同一事务；改密后未用确认码作废。
    salt = auth.new_salt()
    verifier = auth.derive_verifier(req.new_pwd, salt)
    store.change_password_and_clear_forgot(username, verifier, salt)
    forgot._drop_pending_for_user(username)
    auth.invalidate_user_cache(username)
    return {"ok": True}


@app.delete("/account")
def delete_account(req: DeleteAccountReq,
                   username: str = Depends(auth.basic_auth)):
    if not req.confirm:
        raise HTTPException(status_code=400, detail={"error": "confirm_required"})
    store.delete_account(username)
    auth.invalidate_user_cache(username)
    return {"ok": True}


def _client_ip(req: Request) -> str:
    return auth.client_ip(req)

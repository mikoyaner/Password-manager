"""注册联系方式（邮箱/手机号）的归一化与加盐哈希（v2.7 找回密码）。

隐私设计：服务器**永不存明文**联系方式，只存 Argon2id 哈希；找回时对
"发件人邮箱/手机号"做同样的归一化+哈希后比对。邮箱/手机号是低熵信息
（手机号空间 ~1e11），故用与 §2.2 主密钥同参数的慢哈希抗离线枚举。

同一份联系方式在这里被派生成两种用途不同的值（务必分清，混用会出安全事故）：
  email_hash / phone_hash = Argon2id(salt=该用户专属 contact_salt) —— 身份验证用。
      每用户独立 salt，所以同一邮箱在不同账号里哈希不同，从库内无法反推
      "哪几个账号共用一个邮箱"；代价是不可建索引，不能拿来查重。
  email_uniq / phone_uniq = HMAC-SHA256(key=PWMGR_CONTACT_PEPPER) —— 查重用。
      确定性输出，因此可配 UNIQUE 索引实现"一个联系方式只绑一个账号"；
      pepper 只在环境变量里、不进数据库，数据库单独泄露时无法离线枚举。
  验证只认前者，唯一性只认后者。**pepper 缺失时后者必须写 NULL**，
  绝不能写"空密钥 HMAC"：那种值看起来合法，事后既检测不出也无法重算
  （见审计 Q1/N1——空 pepper 注册过的账号，配好 pepper 后同邮箱还能再注册）。
"""
from __future__ import annotations

import hashlib
import hmac
import os
import re
import threading

from argon2.low_level import Type, hash_secret_raw

_SALT_LEN = 16

# 全局 Argon2 并发闸门（审计报告 C3；本轮 S1 把它提到这里供 auth / contacts 共用）。
# 每次 Argon2 占 64MiB 内存，派生入口一共有三个：auth.derive_verifier（登录/改密）、
# 这里的 contact_hash（找回时验发件人）、以及找回流程里的临时密码派生（走前者）。
# 闸门必须只有一把：此前 contact_hash 游离在 auth 的信号量之外，找回邮件一多
# （或有人对着找回入口刷）就能绕开 C3 的放大 DoS 防护。
# 定义在本模块是因为它不 import 项目内任何模块——放 auth 里再由这里反向引用会成环
# （auth → store → contacts → auth）。
ARGON2_SLOTS = threading.BoundedSemaphore(4)
# 与 §2.2 verifier、vault 主密钥完全同参数：让"猜联系方式"的成本等于"猜库密码"，
# 也让三端/跨模块的对拍只需一组向量
_M, _T, _P, _LEN = 65536, 3, 4, 32

_PHONE_DIGITS = re.compile(r"\D")


def new_salt() -> bytes:
    """每账号一份独立 contact_salt（16B，os.urandom）。

    必须是每账号一份而非全局共用：全局 salt 会让同邮箱的两条记录哈希相等，
    等于把"谁和谁共用邮箱"这张关系表写进了数据库。
    """
    return os.urandom(_SALT_LEN)


def normalize_email(value: str) -> str:
    """邮箱归一：去空白 + 全小写。

    域名按 DNS 规则不区分大小写；本地部分严格说区分，但现实中没人用
    Alice@x 与 alice@x 分两个账号，统一小写换来"哈希一定可复现"——
    注册和找回走的是两个进程，不归一就会误判"发件人不匹配"。
    """
    return (value or "").strip().lower()


def normalize_phone(value: str) -> str:
    """仅保留数字；+86 / 86 前缀（13 位）归一为 11 位国内手机号。

    为什么必须归一：注册时用户填 "138-0000-0000"，找回时短信回调给的是
    "+8613800000000"——两种写法必须派生出同一个哈希，否则找回永远失败。
    只在"正好 13 位且以 86 开头"时截断，避免把国际短号错折成国内号。
    """
    digits = _PHONE_DIGITS.sub("", value or "")
    if len(digits) == 13 and digits.startswith("86"):
        digits = digits[2:]
    return digits


def contact_hash(salt: bytes, kind: str, value: str) -> bytes:
    """身份验证用哈希：把"发件人是不是本人"变成一次定长比较。

    实现方式：归一化 → secret = f"{kind}:{归一值}" → Argon2id(m=64MiB,t=3,p=4)
    取 32 字节。kind 前缀是**域分离**：没有它，邮箱字符串 "13800000000" 与
    同号手机号会派生出同一个哈希，两条找回通道就能互相冒领。
    归一化后为空（如手机号全是符号）抛 ValueError，由调用方转 400/跳过——
    绝不静默产出"空 secret 的哈希"，那会让所有空联系方式彼此相等。
    比对必须用 hmac.compare_digest（见 forgot._verify_sender），避免时序侧信道。
    """
    if kind == "email":
        v = normalize_email(value)
    elif kind == "sms":
        v = normalize_phone(value)
    else:
        raise ValueError(f"unknown kind: {kind}")
    if not v:
        raise ValueError(f"empty normalized contact: {kind}")
    with ARGON2_SLOTS:   # 与 auth.derive_verifier 同一把闸门（审计 S1）
        return hash_secret_raw(
            secret=f"{kind}:{v}".encode("utf-8"),
            salt=salt,
            time_cost=_T,
            memory_cost=_M,
            parallelism=_P,
            hash_len=_LEN,
            type=Type.ID,
        )


def contact_uniq(pepper: str, kind: str, value: str) -> str:
    """查重哈希（HMAC-SHA256 hex）：配 UNIQUE 索引实现"一个联系方式只绑一个账号"。

    与 contact_hash 共用同一条归一化路径和同样的 "kind:" 域分离前缀，只是把
    慢哈希换成 HMAC(pepper)：这里要的是"确定性 + 可建索引"，不承担抗爆破
    （该值从不参与身份判断，泄露只降低抗枚举强度）。
    pepper 取 api.env 的 PWMGR_CONTACT_PEPPER（一次性设置，勿改；改了以后存量
    uniq 全部对不上，唯一性保护对老账号静默失效，见 DEPLOY.md）。
    调用方必须保证"pepper 为空就不要调本函数"（应写 NULL）：空 key 的 HMAC
    看起来完全合法，事后既检测不出也无法重算——这正是审计 Q1/N1 修掉的洞。
    """
    if kind == "email":
        v = normalize_email(value)
    elif kind == "sms":
        v = normalize_phone(value)
    else:
        raise ValueError(f"unknown kind: {kind}")
    if not v:
        raise ValueError(f"empty normalized contact: {kind}")
    return hmac.new(pepper.encode("utf-8"), f"{kind}:{v}".encode("utf-8"),
                    hashlib.sha256).hexdigest()

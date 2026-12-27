"""加密层：Argon2id 派生 + AES-256-GCM，vault.enc 文件读写。

严格遵循《密码库格式与同步协议.md》v2.1 第 2、3 节。三端逐字节兼容。
文件头 49B：magic(6) 'PWMGR1' + fmt_ver(1)=2 + kdf_id(1)=0 + cipher_id(1)=0
             + m(4 LE) + t(4 LE) + p(4 LE) + salt(16) + nonce(12)
"""
from __future__ import annotations

import os
import struct

# PyInstaller 打包环境下 cryptography 捆绑的 OpenSSL legacy provider 可能加载失败
# 并直接抛 RuntimeError（对本应用无关紧要：只用 AES-GCM/SHA-256，均为默认提供方
# 的非 legacy 算法）。必须在导入 cryptography 之前设置，禁用其加载。
os.environ.setdefault("CRYPTOGRAPHY_OPENSSL_NO_LEGACY", "1")

from argon2.low_level import Type, hash_secret_raw
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

MAGIC = b"PWMGR1"
FORMAT_VER = 2
KDF_ARGON2ID = 0
CIPHER_AES_GCM = 0

# 严格参数（§2.1 / §3 DoS 防御：拒绝任何非规范参数）
ARGON_M = 65536   # KiB (64 MiB)
ARGON_T = 3
ARGON_P = 4
KEY_LEN = 32
SALT_LEN = 16
NONCE_LEN = 12
ARGON_VERSION = 19  # 0x13

_HEADER = struct.Struct("<6sBBBIII")
HEADER_LEN = _HEADER.size + SALT_LEN + NONCE_LEN  # 21 + 16 + 12 = 49


class UnlockError(Exception):
    """主密码错误或数据被篡改。统一异常，不泄露原因。"""


def derive_key(password: str, salt: bytes, m: int, t: int, p: int) -> bytes:
    """Argon2id → 32 字节主密钥。参数由调用方从文件头读出后传入（不再硬编码），
    因此 open_vault 能先做"参数必须等于规范值"的校验再决定要不要跑这 64MB。

    version=19（0x13 = RFC 9106 最终版）：与安卓 BouncyCastle 的
    ARGON2_VERSION_13、服务器 auth.py 的 ARGON2_VERSION 必须一致，否则同一
    密码在三端派生出不同 key，表现为"密码明明对却解不开"。
    """
    return hash_secret_raw(
        secret=password.encode("utf-8"),
        salt=salt,
        time_cost=t,
        memory_cost=m,
        parallelism=p,
        hash_len=KEY_LEN,
        type=Type.ID,
        version=ARGON_VERSION,
    )


def new_salt() -> bytes:
    """16B CSPRNG salt：新建库与改密码库密码时都要换（改密不换 salt 等于没改）。"""
    return os.urandom(SALT_LEN)


def _pack_header(salt: bytes, nonce: bytes) -> bytes:
    """49 字节文件头。struct 模板 "<6sBBBIII" = magic+fmt+kdf+cipher+m+t+p（小端），
    后接 salt(16) + nonce(12)。小端与安卓 ByteBuffer.LITTLE_ENDIAN 对齐。"""
    head = _HEADER.pack(MAGIC, FORMAT_VER, KDF_ARGON2ID, CIPHER_AES_GCM,
                        ARGON_M, ARGON_T, ARGON_P)
    return head + salt + nonce


def encrypt_vault(plaintext: bytes, password: str) -> bytes:
    """新建库/首次落盘用：现场派生 key 再加密。后续保存走 encrypt_with_key。"""
    salt = new_salt()
    key = derive_key(password, salt, ARGON_M, ARGON_T, ARGON_P)
    return encrypt_with_key(plaintext, key, salt)


def encrypt_with_key(plaintext: bytes, key: bytes, salt: bytes) -> bytes:
    """用会话缓存的主密钥加密：只换 nonce，不再跑 Argon2（保存因此是毫秒级）。

    nonce 每次新生成（12B 随机）：GCM 的禁忌是"同 key+同 nonce 加密两条不同
    明文"（会泄露异或并让 tag 密钥可推）。随机 96-bit nonce 在单一会话的
    保存次数（≪2^32）下碰撞概率可忽略，协议 §3 已论证这一点。
    salt 必须与传入 key 配对（就是这份文件头里的 salt），否则新文件的头与
    内容密钥不一致，下次解锁必然失败——桌面从 open_vault 一次拿到 (key, salt)
    成对存进会话，就是为了成对使用。
    """
    nonce = os.urandom(NONCE_LEN)
    ct = AESGCM(key).encrypt(nonce, plaintext, None)
    return _pack_header(salt, nonce) + ct


def open_vault(blob: bytes, password: str) -> tuple[bytes, bytes, bytes]:
    """解密并返回 (明文, key, salt)，供本次会话后续保存复用。

    校验顺序刻意"先便宜后贵"：长度 → magic → 版本 → 算法号 → KDF 参数，
    全部过了才跑一次 Argon2（本函数里唯一贵的一步），最后由 GCM tag 认证。
    这样损坏/非本格式的文件不会浪费 64MB×3 的派生，也保证"参数不合规"
    永远在派生之前被拒（§3 DoS 防御：不接受 t=1、m=8KiB 的弱参数文件）。
    返回 (明文, key, salt) 三元组而非只回明文：会话拿到了"下次保存要用的
    成对凭据"，无需再读一次文件、也无需重新派生。
    """
    if len(blob) < HEADER_LEN:
        raise UnlockError("文件过短或已损坏")
    magic, fmt, kdf, cipher, m, t, p = _HEADER.unpack(blob[:_HEADER.size])
    if magic != MAGIC:
        raise UnlockError("不是有效的密码库文件")
    if fmt > FORMAT_VER:
        raise UnlockError("文件版本过新，请升级应用")
    if kdf != KDF_ARGON2ID or cipher != CIPHER_AES_GCM:
        raise UnlockError("不支持的加密算法")
    # 严格参数校验（§3）：非规范 m/t/p 一律拒绝，防御 DoS
    if (m, t, p) != (ARGON_M, ARGON_T, ARGON_P):
        raise UnlockError("加密参数不符合规范")

    salt = blob[_HEADER.size:_HEADER.size + SALT_LEN]
    nonce = blob[_HEADER.size + SALT_LEN:HEADER_LEN]
    ct = blob[HEADER_LEN:]
    try:
        key = derive_key(password, salt, m, t, p)
        return AESGCM(key).decrypt(nonce, ct, None), key, salt
    except Exception as e:
        # 统一成一个 UnlockError：GCM 认证失败既可能是密码错，也可能是文件
        # 被改过，本层没有能力区分，也不该区分（区分会给探测信号）
        raise UnlockError("主密码错误或数据损坏") from e


def decrypt_vault(blob: bytes, password: str) -> bytes:
    """只要明文的便捷入口（安卓 decryptVault 的等价物）。"""
    return open_vault(blob, password)[0]


def derive_from_blob(blob: bytes, password: str) -> tuple[bytes, bytes]:
    """只取 blob 的 salt 并派生 key（拉取覆盖后刷新会话缓存用）。

    拉下来的云端 vault.enc 有它自己的 salt，会话必须换成"这份文件的
    (key, salt)"，否则用旧 salt 派生的 key 去保存新文件，头与内容就对不上。
    """
    return open_vault(blob, password)[1:]


def encrypt_to_file(path: str, plaintext: bytes, password: str | None = None,
                    *, key: bytes | None = None, salt: bytes | None = None) -> None:
    """原子写盘：临时文件 + fsync + rename。可传密码或已派生的 key+salt。

    实现方式：先在内存在 encrypt_* 里拼出完整 blob，再落盘；
      ① tmp 名带 pid（`path.<pid>.tmp`）——两进程同时写同一目标不再互相截胡；
      ② write → flush → fsync → os.replace：replace 在 POSIX/NTFS 上都是原子的，
         所以任何时刻磁盘上的 vault.enc 要么是旧文件完好、要么是新文件完整，
         绝不会出现"半截文件被当成库读进来"（那种情况 GCM 会失败，用户以为密码错）。
    ③ 失败时 tmp 留在原地（不清理）：宁可留个垃圾文件，也不要误删并发写者的 tmp。
    """
    if key is not None and salt is not None:
        blob = encrypt_with_key(plaintext, key, salt)
    else:
        blob = encrypt_vault(plaintext, password)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tmp = path + f".{os.getpid()}.tmp"
    with open(tmp, "wb") as f:
        f.write(blob)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, path)

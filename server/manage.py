"""服务器管理脚本（v2.8.3）。

用法（全部以 pwmanager 身份在服务器上执行，见 manage-as-service.sh）：
  python manage.py list_users
  python manage.py delete_user <username> --confirm   # 不带 --confirm 只打印代价并拒绝
  python manage.py reset_password <username> <new_service_pwd>
  python manage.py forgot_reset <username> <发件人邮箱或手机号>
  python manage.py set_contact <username> <新邮箱或手机号>
  python manage.py health

约定：本脚本与 API 进程共用同一个 SQLite（WAL），所有写操作都经 store 层
的进程内锁 + 事务；改密/重置后 API 缓存命中会核对 DB 当前 salt/hash 指纹，
旧密码在 API 进程里立即失效，不存在跨进程 60 秒残留窗口（见 auth._pwd_cache_get）。
"""
import sys

import auth
import forgot
import store


def _list_users():
    """账号清单：每个账号一行（找回绑定状态 + 云端库份数），下面缩进列出
    该账号名下每份云端库的 vid/pwd_time/label/upload_time/密文字节数。

    实现方式：先 init_db() 保证列已迁移（否则老库 SELECT 到新列会报错），
    再按 created_at 倒序遍历；cipher_len 用 SQL 的 length(ciphertext) 取，
    避免把密文读进进程内存。email/phone 两列 v2.7 起恒为空串（明文已清除，
    只保留 email_hash/phone_hash），是否绑定以 *_hash IS NOT NULL 判定。
    """
    store.init_db()
    import sqlite3
    conn = sqlite3.connect(store._DB_PATH)
    conn.row_factory = sqlite3.Row
    users = conn.execute(
        "SELECT username, email, phone, created_at, last_login_at, "
        "(email_hash IS NOT NULL) AS has_email, (phone_hash IS NOT NULL) AS has_phone "
        "FROM users ORDER BY created_at DESC"
    ).fetchall()
    if not users:
        print("(no users)")
        return
    for u in users:
        # 二次查询取该账号的云端库：vid 是全局自增，必须按 username 过滤，
        # 否则会列出别人的库（store 层的属主隔离在 API 侧同样有）
        vs = conn.execute(
            "SELECT vid, pwd_time, label, upload_time, length(ciphertext) AS cipher_len "
            "FROM vaults WHERE username = ? ORDER BY upload_time DESC",
            (u["username"],),
        ).fetchall()
        print(f"{u['username']:<20} 找回邮箱={'已绑定' if u['has_email'] else '未绑定'} "
              f"找回手机={'已绑定' if u['has_phone'] else '未绑定'} cloud_vaults={len(vs)}")
        for v in vs:
            print(f"    vid={v['vid']} pwd_time={v['pwd_time']} label={v['label']!r} "
                  f"upload_time={v['upload_time']} cipher_len={v['cipher_len']}")



def _delete_user(username: str, *, confirm: bool = False):
    """注销服务器账号。审计新2：级联删除该账号名下所有云端库（含最多 5 份
    历史版本），不可恢复（本地库不受影响）——必须显式 --confirm 才执行，
    与 /account DELETE 接口的 confirm:true 同一语义。"""
    if not confirm:
        print(f"危险操作：注销 {username} 将级联删除该账号所有云端密码库"
              "（含最多 5 份历史版本），不可恢复（本地库不受影响）。",
              file=sys.stderr)
        print("确认执行请加 --confirm：manage.py delete_user "
              f"{username} --confirm", file=sys.stderr)
        sys.exit(1)
    # init_db 放在门禁之后：拒绝执行时不应产生任何副作用（建表/迁移日志）
    store.init_db()
    # delete_account 内部两条 DELETE 在同一事务里：先删 vaults（即便没有
    # ON DELETE CASCADE 兜底也一致），再删 users
    store.delete_account(username)
    print(f"deleted: {username}")


def _reset_password(username: str, new_pwd: str):
    """管理员直接设置服务密码（不走找回流程）。

    实现方式：长度门禁 → 存在性门禁 → 新 salt + Argon2id verifier（参数与
    API 侧完全一致，见 auth.derive_verifier）→ update_service_pwd 一次性写
    hash/salt 并把 last_forgot_at 置 NULL（重新起算 24h 找回节流）。
    注意：服务器只存 verifier，永不存明文；这里传进来的 new_pwd 只存在于本
    进程内存与命令行（会进 shell history，运维上宜用 forgot_reset 替代）。
    """
    if len(new_pwd) < 8:
        print("new password must be at least 8 characters", file=sys.stderr)
        sys.exit(1)
    store.init_db()
    if not store.user_exists(username):
        print(f"user not found: {username}", file=sys.stderr)
        sys.exit(1)
    salt = auth.new_salt()
    verifier = auth.derive_verifier(new_pwd, salt)
    store.update_service_pwd(username, verifier, salt)
    # 审计报告 A7：管理员改密后作废该用户全部待确认码——否则旧确认码仍可在
    # 15 分钟内把刚设的密码换回随机临时密码
    forgot._drop_pending_for_user(username)
    auth.invalidate_user_cache(username)
    print(f"reset ok for: {username}")


def _forgot_reset(username: str, contact: str):
    """忘记密码手动兜底：contact 为用户发来的邮件里的发件人邮箱/短信发件人手机号。

    安全（审计报告 P0-1）：不再使用固定密码 86868686，改为**随机临时密码**，
    只在本次输出中出现一次，请线下告知用户；用户登录后应立即修改。
    """
    store.init_db()
    # manual_reset 内部：取该用户 contact_salt → 同参数 Argon2 哈希发件人 →
    # hmac.compare_digest 与库中 email_hash/phone_hash 比对，不匹配一律拒绝
    result, temp = forgot.manual_reset(username, contact)
    if result == "ok":
        print(f"已重置：{username} 的临时密码为 {temp}\n"
              f"（仅此一次输出，请线下告知用户；用户登录后应立即修改密码）")
    elif result == "no_user":
        print(f"未找到用户 {username}", file=sys.stderr); sys.exit(1)
    elif result == "mismatch":
        print("发件人联系方式与注册信息不匹配，未重置", file=sys.stderr); sys.exit(1)
    elif result == "invalid_contact":
        print("联系方式无效", file=sys.stderr); sys.exit(1)


def _set_contact(username: str, contact: str):
    """管理员重绑找回联系方式（contact 含 @ 视为邮箱，否则视为手机号）。

    实现方式：kind 由是否含 '@' 推断 → set_contact_hash 用账号原有的
    contact_salt 重新计算 email_hash/phone_hash（Argon2）与 email_uniq/
    phone_uniq（HMAC(pepper)），顺带把 last_forgot_at 置 NULL 视为重新起算。
    pepper 为空时 uniq 写 NULL（与注册/迁移同语义，唯一性显式降级并告警）。
    """
    import os as _os
    import sqlite3 as _s
    store.init_db()
    pepper = _os.environ.get("PWMGR_CONTACT_PEPPER", "")
    kind = "email" if "@" in contact else "sms"
    try:
        store.set_contact_hash(username, kind, contact, pepper)
        print(f"已重绑 {username} 的找回{('邮箱' if kind == 'email' else '手机号')}")
    except _s.IntegrityError:
        # 唯一索引 idx_users_*_uniq 撞车：该邮箱/手机号已绑在另一个账号上
        #（审计报告 R6+新2：pepper 空窗期可能出现"同邮箱双账号"，此处给出
        # 下一步与代价，而不是只报撞墙）
        print("该联系方式已被其他账号绑定（一个联系方式只绑一个账号）。",
              file=sys.stderr)
        print("下一步：先确认保留哪个账号——manage.py list_users 核对；注销"
              "另一个请用 manage.py delete_user <用户名> --confirm（注意："
              "注销会级联删除该账号所有云端库含 5 份历史，让对应用户先在"
              "桌面端导出 CSV 备份或改用 reset_password 保留账号），"
              "再回到本命令重绑。", file=sys.stderr)
        sys.exit(1)
    except ValueError as e:
        # 账号不存在 / 无 contact_salt（v2.6 前老账号未迁移）/ 联系方式归一化后为空
        print(f"失败: {e}", file=sys.stderr); sys.exit(1)


def _health():
    """存活 + 规模自检：init_db 顺带验证 schema 可迁移，users 计数只在本地
    CLI 打印（API 的 /health 故意不暴露这个数，避免匿名枚举）."""
    store.init_db()
    print(f"ok, users={store.user_count()}")


def main():
    """极简 CLI 分发：argv[1] 选命令，后续位置参数按需取。

    注意 delete_user 的 --confirm 只能紧跟用户名（argv[3] 精确匹配）——
    刻意不做通用参数解析：脚本要在"没有 sudo、只能 sudo -u pwmanager 跑一条
    命令"的运维环境里可用，越少魔法越安全。参数不匹配时统一打印用法并退出 1。
    """
    if len(sys.argv) < 2:
        print(__doc__)
        sys.exit(1)
    cmd = sys.argv[1]
    if cmd == "list_users":
        _list_users()
    elif cmd == "delete_user" and len(sys.argv) >= 3:
        _delete_user(sys.argv[2],
                     confirm=(len(sys.argv) >= 4 and sys.argv[3] == "--confirm"))
    elif cmd == "reset_password" and len(sys.argv) >= 4:
        _reset_password(sys.argv[2], sys.argv[3])
    elif cmd == "forgot_reset" and len(sys.argv) >= 4:
        _forgot_reset(sys.argv[2], sys.argv[3])
    elif cmd == "set_contact" and len(sys.argv) >= 4:
        _set_contact(sys.argv[2], sys.argv[3])
    elif cmd == "health":
        _health()
    else:
        print(__doc__)
        sys.exit(1)


if __name__ == "__main__":
    main()

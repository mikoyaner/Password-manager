"""本轮审计缺陷服务端回归测试：S5 限流、S7 跨进程缓存、S6 fail-open、注册冲突区分。

运行：python test_regressions.py   （独立临时 DB，不触碰生产库）
"""
import base64
import os
import tempfile

_tmp = tempfile.mkdtemp(prefix="pwmgr-reg-")
os.environ["PWMGR_DB"] = os.path.join(_tmp, "test.db")
os.environ["PWMGR_REG_PER_HOUR"] = "10000"
os.environ["PWMGR_CONTACT_PEPPER"] = "regression-pepper"

from fastapi import HTTPException
from fastapi.testclient import TestClient

import auth
import forgot
import main
import store


def _auth(u, p):
    return {"Authorization": "Basic " + base64.b64encode(f"{u}:{p}".encode()).decode()}


def _reg(c, u, email):
    return c.post("/register", json={"username": u, "service_pwd": "Password123",
                                     "email": email, "phone": ""})


def _reset_limiters():
    auth._attempts.clear()
    auth._spray_attempts.clear()
    auth._buckets.clear()
    auth._pwd_cache.clear()


def run():
    store.init_db()
    c = TestClient(main.app)

    # ---- S5a：真实账号错密码也进 IP 喷洒桶；10 账号 x3 次后 IP 桶有计数且下一次 429 ----
    _reset_limiters()
    users = [f"spray{i:02d}" for i in range(10)]
    for u in users:
        assert _reg(c, u, f"{u}@example.com").status_code == 200
    ip = "testclient"   # TestClient 默认客户端 IP
    for u in users:
        for _ in range(3):
            r = c.get("/vaults", headers=_auth(u, "wrong-pwd"))
            assert r.status_code == 401, (u, r.status_code)
    assert len(auth._spray_attempts.get(ip, [])) == 30, auth._spray_attempts
    r = c.get("/vaults", headers=_auth(users[0], "Password123"))
    assert r.status_code == 429, "跨账号喷洒 30 次后同一 IP 必须被限流"

    # ---- S5b：大小写账号不互相误锁（即使从同一 IP 连续失败）----
    _reset_limiters()
    assert _reg(c, "CaseAlice", "case-upper@example.com").status_code == 200
    assert _reg(c, "casealice", "case-lower@example.com").status_code == 200
    # 直接驱动限流器验证键隔离（避免与 HTTP 默认 IP 桶混杂），同时验证键大小写敏感
    test_ip = "203.0.113.44"
    for _ in range(5):
        auth.record_failure(test_ip, "CaseAlice")
    auth.check_rate_limit(test_ip, "casealice")   # 不抛 429 即通过
    try:
        auth.check_rate_limit(test_ip, "CaseAlice")
        raise AssertionError("CaseAlice 错 5 次后自身应被限流")
    except HTTPException as e:
        assert e.status_code == 429
    # 端到端同 IP 验证：CaseAlice 失败 5 次后，casealice 仍能到达密码校验（401 而非 429）
    _reset_limiters()
    for _ in range(5):
        r = c.get("/vaults", headers=_auth("CaseAlice", "wrong-pwd"))
        assert r.status_code == 401, r.status_code
    r = c.get("/vaults", headers=_auth("casealice", "Password123"))
    assert r.status_code == 200, (r.status_code, r.text, dict(auth._attempts))

    # ---- S5c：已缓存正确 Basic 头也不能绕过账号锁定 ----
    _reset_limiters()
    assert _reg(c, "cachelock", "cachelock@example.com").status_code == 200
    good = _auth("cachelock", "Password123")
    assert c.get("/vaults", headers=good).status_code == 200
    for _ in range(5):
        assert c.get("/vaults", headers=_auth("cachelock", "wrong-pwd")).status_code == 401
    assert c.get("/vaults", headers=good).status_code == 429, \
        "缓存命中的正确凭据在账号锁定期间也必须 429"

    # ---- S7：跨进程重置（不调用本进程 invalidate）旧密码立即失效；晚写回缓存也不复活 ----
    _reset_limiters()
    assert _reg(c, "cacheuser", "cacheuser@example.com").status_code == 200
    hdr_old = _auth("cacheuser", "Password123")
    assert c.get("/vaults", headers=hdr_old).status_code == 200
    assert auth._pwd_cache, "首次正确密码应写入验证缓存"
    # 模拟 mail_worker / manage.py 另一进程直接改 DB（本进程 _pwd_cache 原样保留）
    old_row = store.get_user_auth_row("cacheuser")
    new_salt = auth.new_salt()
    store.update_service_pwd("cacheuser", auth.derive_verifier("NewPass456", new_salt), new_salt)
    assert not auth._pwd_cache.get(next(iter(auth._pwd_cache))) is None, "缓存条目应尚未被手动清除"
    r = c.get("/vaults", headers=hdr_old)
    assert r.status_code == 401, f"跨进程重置后旧密码仍可用: {r.status_code}"
    # 模拟 verify 通过后、写缓存前 DB 已改密的窄窗口：迟到写入的旧凭据缓存也不能命中
    hdr_late = _auth("cacheuser", "Password123")
    auth._pwd_cache_put(hdr_late["Authorization"], "cacheuser",
                        old_row["service_pwd_salt"], old_row["service_pwd_hash"])
    assert auth._pwd_cache_get(hdr_late["Authorization"]) is None, "迟到写入的旧 salt/hash 缓存不得命中"
    _reset_limiters()
    assert c.get("/vaults", headers=_auth("cacheuser", "NewPass456")).status_code == 200

    # ---- S6：重发状态写盘失败 fail-closed，不得每次从空文件重计并返回 True ----
    resend_file = os.path.join(_tmp, "forgot_resend.state")
    if os.path.exists(resend_file):
        os.remove(resend_file)
    real_write = forgot.write_json_atomic
    try:
        def _disk_full(path, obj):
            if str(path).endswith("forgot_resend.state"):
                raise OSError("simulated disk full")
            return real_write(path, obj)
        forgot.write_json_atomic = _disk_full
        for i in range(6):
            assert forgot._resend_allowed("diskfulluser") is False, f"第 {i+1} 次写盘失败不应放行"
    finally:
        forgot.write_json_atomic = real_write

    # ---- 注册冲突区分：用户名撞车 vs 联系方式撞车（含唯一索引并发兜底分支）----
    _reset_limiters()
    r = _reg(c, "uniqueuser", "first-contact@example.com")
    assert r.status_code == 200, r.text
    r = _reg(c, "uniqueuser", "other-contact@example.com")
    assert r.status_code == 409 and r.json()["detail"]["error"] == "username_taken", r.text
    r = _reg(c, "otheruser", "FIRST-CONTACT@example.com")
    assert r.status_code == 409 and r.json()["detail"]["error"] == "contact_taken", r.text
    # 并发竞态绕过预检后命中唯一索引，同样按索引名区分
    orig_taken, orig_exists = store.contact_taken, store.user_exists
    try:
        store.contact_taken = lambda e, p: False
        r = _reg(c, "anotheruser", "first-contact@example.com")
        assert r.status_code == 409 and r.json()["detail"]["error"] == "contact_taken", r.text
        store.contact_taken = orig_taken
        store.user_exists = lambda u: False
        r = _reg(c, "uniqueuser", "brand-new-contact@example.com")
        assert r.status_code == 409 and r.json()["detail"]["error"] == "username_taken", r.text
    finally:
        store.contact_taken, store.user_exists = orig_taken, orig_exists

    # 同步客户端对新错误码的提示区分（桌面 sync.py 映射）
    print("server regression tests: all ok")


if __name__ == "__main__":
    run()

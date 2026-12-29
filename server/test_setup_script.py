"""server_setup.sh 沙箱回归测试（在 Windows Git Bash 下以 mock 系统命令完整执行）。

覆盖：
1. admin.env 迁移：mail.env 原本无 pepper 键，set -euo pipefail 不得中途退出；
   unit 切换、重启、健康检查成功后才删除 admin.env；mail.env 同步到 pepper/admin_email。
2. 非迁移路径：已存在 mail.env 模板无 pepper/admin_email，同样幂等同步且不中断。
3. 失败注入：systemctl restart 失败时脚本非零退出，且旧 admin.env 保留可回滚。
"""
import os
import shutil
import subprocess
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
SETUP = HERE / "server_setup.sh"


def msys_path(p: Path) -> str:
    s = str(p.resolve()).replace("\\", "/")
    return "/" + s[0].lower() + s[2:] if len(s) > 1 and s[1] == ":" else s


def write_mock(bin_dir: Path, name: str, body: str):
    p = bin_dir / name
    p.write_text("#!/usr/bin/env bash\n" + body + "\n", encoding="utf-8", newline="\n")
    try:
        p.chmod(0o755)
    except OSError:
        pass


def make_fixture(base: Path, *, migration: bool, fail_restart: bool = False,
                 minimal_admin: bool = False) -> Path:
    root = base / "root"
    srv = root / "opt" / "pwmanager" / "server"
    (root / "etc" / "sudoers.d").mkdir(parents=True)
    (root / "etc" / "systemd" / "system").mkdir(parents=True)
    (srv / "certs").mkdir(parents=True)
    (srv / "certs" / "server.crt").write_text("dummy", encoding="utf-8")
    (srv / "certs" / "server.key").write_text("dummy", encoding="utf-8")
    for name in ("pwmanager.service", "pwmanager-mail.service", "pwmanager-mail.timer"):
        shutil.copy2(HERE / name, srv / name)

    tgt = root / "opt" / "pwmanager"
    if migration:
        extra = ("" if minimal_admin else
                 "PWMGR_SMS_HOOK_TOKEN=hooktoken123456\nPWMGR_ADMIN_SMS_HINT=\n")
        (srv / "admin.env").write_text(
            "PWMGR_IMAP_HOST=imap.example.com\n"
            "PWMGR_IMAP_USER=bot@example.com\n"
            "PWMGR_IMAP_PASS=imap-pass\n"
            "PWMGR_SMTP_HOST=smtp.example.com\n"
            "PWMGR_SMTP_PORT=465\n"
            "PWMGR_SMTP_USER=bot@example.com\n"
            "PWMGR_SMTP_PASS=smtp-pass\n"
            "PWMGR_CONTACT_PEPPER=pepper-abc-123\n"
            "PWMGR_ADMIN_EMAIL=admin@example.com\n" + extra,
            encoding="utf-8", newline="\n",
        )
    else:
        (tgt / "api.env").write_text(
            "PWMGR_ADMIN_EMAIL=admin@example.com\n"
            "PWMGR_SMS_HOOK_TOKEN=token123456\n"
            "PWMGR_CONTACT_PEPPER=pepper-abc-123\n",
            encoding="utf-8", newline="\n",
        )
        (tgt / "mail.env").write_text(
            "PWMGR_IMAP_HOST=imap.qq.com\nPWMGR_SMTP_PORT=465\n",
            encoding="utf-8", newline="\n",
        )

    bindir = base / "bin"
    bindir.mkdir()
    write_mock(bindir, "id", 'if [ "${1:-}" = "-u" ]; then echo 0; fi; exit 0')
    write_mock(bindir, "getent", "exit 0")
    write_mock(bindir, "visudo", "exit 0")
    write_mock(bindir, "chown", "exit 0")
    write_mock(bindir, "chmod", "exit 0")
    write_mock(bindir, "usermod", "exit 0")
    write_mock(bindir, "pkill", "exit 0")
    write_mock(bindir, "sudo", "exit 0")
    write_mock(bindir, "install", 'if [ "${1:-}" = "-m" ]; then shift 2; fi\ncp "$1" "$2"')
    write_mock(bindir, "curl", 'echo "{\\"status\\":\\"ok\\"}"')
    write_mock(bindir, "openssl", 'if [ "${1:-}" = "x509" ]; then echo "SHA256 Fingerprint=AA:BB:CC"; fi')
    (bindir / "marker_fail_restart").write_text("1" if fail_restart else "", encoding="utf-8")
    fail_flag = msys_path(bindir / "marker_fail_restart")
    write_mock(bindir, "systemctl",
               f'echo "$*" >> "{msys_path(base / "systemctl.log")}"\n'
               f'if [ "${{1:-}}" = "restart" ] && [ -s "{fail_flag}" ]; then exit 1; fi\nexit 0')
    (bindir / "marker_fail_restart").chmod(0o644)
    if not fail_restart:
        (bindir / "marker_fail_restart").write_text("", encoding="utf-8")

    env = os.environ.copy()
    orig_path = env.get("PATH", "")
    env["PATH"] = str(bindir) + os.pathsep + orig_path
    env["PWMGR_SETUP_ROOT_PREFIX"] = msys_path(root)
    env["MSYS_NO_PATHCONV"] = "1"
    return env, root, srv, bindir


def run_case(tmp: Path, migration: bool, fail_restart: bool, minimal_admin: bool = False):
    env, root, srv, bindir = make_fixture(tmp, migration=migration, fail_restart=fail_restart,
                                         minimal_admin=minimal_admin)
    # Git Bash 启动时会把 /mingw64/bin:/usr/bin 放在 Windows PATH 前面，直接改 env PATH
    # 无法让 mock 的 id 覆盖 /usr/bin/id；在 bash 内部前置 mock bin 才能生效。
    cmd = f'export PATH="{msys_path(bindir)}:$PATH"; exec bash "{msys_path(SETUP)}"'
    proc = subprocess.run(["bash", "-c", cmd], env=env, capture_output=True, text=True,
                          encoding="utf-8", errors="replace", timeout=60)
    admin_env = srv / "admin.env"
    mail_env = root / "opt" / "pwmanager" / "mail.env"
    if fail_restart:
        assert proc.returncode != 0, "restart 失败时脚本必须非零退出"
        assert admin_env.exists(), "restart 失败时不得删除旧 admin.env"
        return

    assert proc.returncode == 0, f"脚本中途退出 rc={proc.returncode}\nSTDOUT={proc.stdout}\nSTDERR={proc.stderr}"
    assert not admin_env.exists(), "健康检查通过后应删除 admin.env"
    mtxt = mail_env.read_text(encoding="utf-8")
    assert "PWMGR_CONTACT_PEPPER=pepper-abc-123" in mtxt, mtxt
    assert "PWMGR_ADMIN_EMAIL=admin@example.com" in mtxt, mtxt
    units = root / "etc" / "systemd" / "system"
    assert (units / "pwmanager.service").exists()
    assert "api.env" in (units / "pwmanager.service").read_text(encoding="utf-8")
    assert "mail.env" in (units / "pwmanager-mail.service").read_text(encoding="utf-8")


def main():
    with tempfile.TemporaryDirectory(prefix="pwmgr-setup-test-") as td:
        base = Path(td)
        cases = [(True, False, False), (False, False, False),
                 (True, True, False), (True, False, True)]
        for i, (migration, fail, minimal) in enumerate(cases):
            run_case(base / str(i), migration, fail, minimal)
    print("server_setup.sh sandbox tests: all ok")


if __name__ == "__main__":
    main()

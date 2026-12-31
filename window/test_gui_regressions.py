"""桌面端回归测试：Qt 绑定统一 / QShortcut / 二次失焦遮罩 / 弹窗超时也自动锁 /
云端库删除与清空（v2.8.5：状态码映射、管理循环、never_uploaded 联动）。

运行：QT_QPA_PLATFORM=offscreen python test_gui_regressions.py
"""
import os
import sys
import tempfile

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

_tmp = tempfile.mkdtemp(prefix="pwmgr-desktop-test-")
os.environ["APPDATA"] = _tmp

import qt_compat
from qt_compat import (QApplication, QDialog, QEvent, QLabel, QLineEdit, Qt, QTimer,
                       QVBoxLayout)
import theme
import storage
import sync
import app as app_mod

storage.app_dir = lambda: _tmp


def run():
    qapp = QApplication.instance() or QApplication([])
    theme.apply(qapp, "light")
    binding = qt_compat.QT_BINDING
    assert theme.QT_BINDING == app_mod.QT_BINDING == binding
    assert theme.QFont is app_mod.QFont and theme.QApplication is app_mod.QApplication
    assert app_mod.QShortcut is qt_compat.QShortcut
    if binding == "PyQt6":
        import PyQt6.QtGui as qtgui
        import PyQt6.QtWidgets as qtw
        assert qt_compat.QShortcut is qtgui.QShortcut
        assert not hasattr(qtw, "QShortcut"), "Qt6 中 QShortcut 不应来自 QtWidgets"
        assert qt_compat.QAction is qtgui.QAction
    else:
        import PyQt5.QtGui as qtgui
        import PyQt5.QtWidgets as qtw
        assert qt_compat.QShortcut is qtw.QShortcut
        assert qt_compat.QAction is qtw.QAction
        if "--expect-dual" in sys.argv:
            import PyQt6.QtCore  # noqa: F401  确认 PyQt6 确实同环境可导入（双绑定场景）
            assert qt_compat.QT_BINDING == "PyQt5"

    w = app_mod.MainWindow()
    try:
        # 构造一条已解锁记录并渲染详情
        rid = w.vault.add(type="login", title="测试站", url="https://example.com",
                          username="u1", password="SuperSecret!234", apikey=None, note="")
        w.vid = "1"
        w._key = b"k" * 32
        w._salt = b"s" * 16
        w._render_detail(w.vault.get(rid))
        qapp.processEvents()
        assert len(w._secrets) == 1
        val, _secret, eye = w._secrets[0]

        # 1st deactivate：遮罩
        eye.setChecked(True)
        assert val.text() == "SuperSecret!234"
        w.changeEvent(QEvent(QEvent.Type.WindowDeactivate))
        assert val.text() == app_mod.MASK

        # 用户切回后重新点“显示”，再次失焦：仍必须遮罩（原 BUG 第二次明文留在窗口上）
        eye.setChecked(True)
        assert val.text() == "SuperSecret!234", "重新点显示应显示明文"
        w.changeEvent(QEvent(QEvent.Type.WindowDeactivate))
        assert val.text() == app_mod.MASK, f"第二次失焦仍是明文: {val.text()}"
        assert len(w._secrets) == 1, "失焦遮罩不应丢弃跟踪条目"

        # 弹窗开着且空闲超时：必须关闭弹窗并锁定，而不是无限推迟
        w.cfg["auto_lock_minutes"] = 10
        orig_idle = app_mod.clipsec.idle_ms
        app_mod.clipsec.idle_ms = lambda: 11 * 60 * 1000
        dlg = QDialog(w)
        dlg.setModal(True)
        lay = QVBoxLayout(dlg)
        pw_edit = QLineEdit("SuperSecret!234")
        pw_edit.setEchoMode(QLineEdit.EchoMode.Normal)
        lay.addWidget(pw_edit)
        QTimer.singleShot(30, w._check_idle)
        QTimer.singleShot(3000, dlg.reject)   # 防测试卡死兜底
        try:
            rc = dlg.exec()
            assert rc != 1, "超时锁定时弹窗应按拒绝（取消）收尾而非保存"
            assert w._key is None and len(w.vault.active_records()) == 0, \
                "弹窗开着时空闲超时也必须清空会话密钥与明文记录（vid 保留供解锁回原库）"
        finally:
            app_mod.clipsec.idle_ms = orig_idle
            dlg.close()

        # 无弹窗且未超时不误锁
        w.vid = "1"; w._key = b"k" * 32
        app_mod.clipsec.idle_ms = lambda: 1000
        w._check_idle()
        assert w._key is not None

        # 注册冲突提示区分
        orig_req = sync._request
        try:
            sync._request = lambda *a, **k: (409, {"detail": {"error": "contact_taken"}})
            try:
                sync.SyncClient("https://example.com", "u", "p").register(
                    service_pwd="p12345678", email="a@b.com", phone="")
                raise AssertionError("contact_taken 未抛 ContactTakenError")
            except sync.ContactTakenError:
                pass
            sync._request = lambda *a, **k: (409, {"detail": {"error": "username_taken"}})
            try:
                sync.SyncClient("https://example.com", "u", "p").register(
                    service_pwd="p12345678", email="a@b.com", phone="")
                raise AssertionError("username_taken 未抛 UsernameTakenError")
            except sync.UsernameTakenError:
                pass
        finally:
            sync._request = orig_req

        # ---- v2.8.5 云端库管理：删除指定一份 / 清空（规范 §8.2-5）----
        # 协议层：服务器状态码 → 异常/返回值映射（不发真实网络请求）
        orig_req = sync._request
        try:
            c = sync.SyncClient("https://example.com", "u", "p")
            sync._request = lambda *a, **k: (404, {"detail": {"error": "no_vault"}})
            try:
                c.delete_vault(7); raise AssertionError("404 应抛 NotFoundError")
            except sync.NotFoundError:
                pass
            sync._request = lambda *a, **k: (405, {"detail": "Method Not Allowed"})
            for fn in (lambda: c.delete_vault(7), c.clear_vaults):
                try:
                    fn(); raise AssertionError("405（旧服务器）应抛 ServerTooOldError")
                except sync.ServerTooOldError:
                    pass
            sync._request = lambda *a, **k: (401, {"detail": {"error": "x"}})
            try:
                c.clear_vaults(); raise AssertionError("401 应抛 AuthError")
            except sync.AuthError:
                pass
            sync._request = lambda *a, **k: (200, {"ok": True, "vid": 7, "kept": 2})
            assert c.delete_vault(7) == {"ok": True, "vid": 7, "kept": 2}
            sync._request = lambda *a, **k: (200, {"ok": True, "deleted": 2})
            assert c.clear_vaults() == {"ok": True, "deleted": 2}
        finally:
            sync._request = orig_req

        # UI 循环：用假云端 + 脚本化的对话框驱动 _cloud_manage_loop
        class FakeCloud:
            def __init__(self):
                self.rows = [{"vid": i, "label": f"v{i}", "upload_time": i * 1000,
                              "pwd_time": 0, "ciphertext_sha256": "0" * 64} for i in (3, 2, 1)]
                self.fail_with = None

            def list_vaults(self):
                return [dict(r) for r in self.rows]

            def delete_vault(self, vid):
                if self.fail_with:
                    raise self.fail_with
                before = len(self.rows)
                self.rows = [r for r in self.rows if r["vid"] != vid]
                if len(self.rows) == before:
                    raise sync.NotFoundError("no_vault")
                return {"ok": True, "vid": vid, "kept": len(self.rows)}

            def clear_vaults(self):
                if self.fail_with:
                    raise self.fail_with
                n = len(self.rows)
                self.rows = []
                return {"ok": True, "deleted": n}

        script: list = []
        shown: list = []

        class ScriptedPicker(app_mod.ServerVaultPickerDialog):
            def exec(self):
                step = script.pop(0)
                kind, row = step
                if kind == "cancel":
                    self.action = None; self.reject(); return 0
                if kind != "clear":
                    self.list.setCurrentRow(row)
                {"delete": self._delete, "clear": self._clear, "download": self._download}[kind]()
                return 1

        orig_picker = app_mod.ServerVaultPickerDialog
        orig_q, orig_i = app_mod.QMessageBox.question, app_mod.QMessageBox.information
        app_mod.ServerVaultPickerDialog = ScriptedPicker
        app_mod.QMessageBox.question = staticmethod(lambda *a, **k: app_mod.QMessageBox.StandardButton.Yes)
        app_mod.QMessageBox.information = staticmethod(
            lambda parent, title, text, *a, **k: shown.append(title) or app_mod.QMessageBox.StandardButton.Ok)
        try:
            storage.vault_path("1")                      # 建目录
            cloud = FakeCloud()
            meta = {"vid": "1", "never_uploaded": False, "last_account": "alice"}
            storage.save_meta("1", meta)
            # 删较旧的一份（列表第 2 项）→ 本地标记不变
            script[:] = [("delete", 1), ("cancel", 0)]
            assert w._cloud_manage_loop(cloud, {"username": "alice"}, cloud.list_vaults(),
                                        allow_download=True) == ("cancel", None)
            assert [r["vid"] for r in cloud.rows] == [3, 1]
            assert storage.load_meta("1").get("never_uploaded") is False, "删较旧的一份不应改本地标记"
            # 删最新一份（第 1 项）→ 本地标回 never_uploaded
            script[:] = [("delete", 0), ("cancel", 0)]
            w._cloud_manage_loop(cloud, {"username": "alice"}, cloud.list_vaults(), allow_download=False)
            assert [r["vid"] for r in cloud.rows] == [1]
            assert storage.load_meta("1").get("never_uploaded") is True, "删最新一份应标回未同步"
            # 别的账号删除 → 不动本地标记
            storage.save_meta("1", {**meta})
            script[:] = [("delete", 0), ("cancel", 0)]
            w._cloud_manage_loop(cloud, {"username": "bob"}, cloud.list_vaults(), allow_download=False)
            assert storage.load_meta("1").get("never_uploaded") is False
            # 清空 → 云端为空，循环以 cancel 收尾并提示"云端已空"
            cloud = FakeCloud(); shown.clear()
            script[:] = [("clear", 0)]
            assert w._cloud_manage_loop(cloud, {"username": "x"}, cloud.list_vaults(),
                                        allow_download=True) == ("cancel", None)
            assert cloud.rows == [] and shown == ["云端已空"]
            # 下载动作原样返回选中的 vid
            cloud = FakeCloud()
            script[:] = [("download", 1)]
            assert w._cloud_manage_loop(cloud, {"username": "x"}, cloud.list_vaults(),
                                        allow_download=True) == ("download", 2)
            # 旧服务器 → 提示后退出；单份已不存在 → 提示后继续循环
            cloud = FakeCloud(); cloud.fail_with = sync.ServerTooOldError("old"); shown.clear()
            script[:] = [("delete", 0)]
            assert w._cloud_manage_loop(cloud, {"username": "x"}, cloud.list_vaults(),
                                        allow_download=False) == ("cancel", None)
            assert shown == ["服务器不支持"]
            cloud = FakeCloud(); cloud.fail_with = sync.NotFoundError("no_vault"); shown.clear()
            script[:] = [("delete", 0), ("cancel", 0)]
            w._cloud_manage_loop(cloud, {"username": "x"}, cloud.list_vaults(), allow_download=False)
            assert [r["vid"] for r in cloud.rows] == [3, 2, 1] and shown == ["云端无该份"], (cloud.rows, shown)
            # 对话框本身：三个按钮各自的 action / vid；无下载模式没有"下载这一份"
            d = app_mod.ServerVaultPickerDialog(FakeCloud().list_vaults(), None, allow_download=False)
            assert "【最新】" in d.list.item(0).text() and "【最新】" not in d.list.item(1).text()
            d.list.setCurrentRow(2); d._delete()
            assert (d.action, d.delete_vid, d.result()) == ("delete", 1, 1)
            d2 = app_mod.ServerVaultPickerDialog([], None)
            assert not d2.del_btn.isEnabled() and not d2.clear_btn.isEnabled()
            d2._clear(); assert d2.action == "clear"
        finally:
            app_mod.ServerVaultPickerDialog = orig_picker
            app_mod.QMessageBox.question, app_mod.QMessageBox.information = orig_q, orig_i
            storage.delete_vault("1")
    finally:
        w.close()
        w.deleteLater()
        qapp.processEvents()
    print(f"desktop regression tests ({binding}): all ok")


if __name__ == "__main__":
    run()

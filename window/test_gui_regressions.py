"""桌面端回归测试：Qt 绑定统一 / QShortcut / 二次失焦遮罩 / 弹窗超时也自动锁。

运行：QT_QPA_PLATFORM=offscreen python test_desktop_regressions.py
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
    finally:
        w.close()
        w.deleteLater()
        qapp.processEvents()
    print(f"desktop regression tests ({binding}): all ok")


if __name__ == "__main__":
    run()

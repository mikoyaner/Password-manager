"""密码管理器 电脑端 v2.8.4（PyQt5 / PyQt6 兼容；打包为纯 PyQt5 包）。

模型（规范 §12）：**本地库(vid) 与 服务器账号(username+用户密码) 解耦**。

首页三张卡片：
1. 打开本地库 → 选一个本地库 → 只输入『密码库密码』解锁（不涉账号）。
2. 新建本地库 → 只输入『密码库密码』两遍，建一个空库（不涉账号）。
3. 从服务器拉取 → 用户名+用户密码拉取云端库 → 再用『密码库密码』解密 → 落地为本地库。

主窗解锁后：任何服务器账号都能对『当前本地库』推送/拉取（同步时才用用户名/用户密码）。
多个账号可共享/同步同一个库；库里只记 last_account 供预填，不强制绑定。

界面：theme.py 提供配色令牌 / QSS / 字形图标（浅色、深色、跟随系统）；
主窗口 = 头部工具条（库与同步状态、搜索、新增/同步/锁定/更多）+ 卡片式记录列表
（RecordDelegate 自绘）+ 字段化详情面板（逐项复制、遮罩、打开网址）+ 状态栏。

安全约束：密码库密码永不上传；主密钥仅驻内存；HTTPS + 证书 SHA-256 pinning；
同步日志禁止记录任何明文密码/主密码/密文内容；无键鼠操作自动锁定（clipsec.idle_ms）；
复制出的密码不进 Win+V 剪贴板历史、不上云（clipsec.exclude_clipboard）。
"""
from __future__ import annotations

import base64
import os
import re
import secrets
import string
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import urlsplit

# Qt 绑定统一由 qt_compat 选择；theme.py 也复用同一模块，绝不混用 PyQt5/PyQt6。
from qt_compat import (  # noqa: F401
    QT_BINDING, QAction, QApplication, QEvent, QKeySequence, QLockFile, QShortcut,
    Qt, QTimer, pyqtSignal, QAbstractItemView, QBrush, QCheckBox, QColor, QComboBox,
    QDialog, QDialogButtonBox, QFileDialog, QFont, QFormLayout, QFrame, QGuiApplication,
    QHBoxLayout, QInputDialog, QLabel, QLineEdit, QListWidget, QListWidgetItem,
    QMainWindow, QMenu, QMessageBox, QPainter, QPen, QProgressDialog, QPushButton,
    QRect, QScrollArea, QSize, QSpinBox, QSplitter, QStackedWidget, QStyle,
    QStyledItemDelegate, QTabWidget, QTextEdit, QToolButton, QVBoxLayout, QWidget,
)

import clipsec
import crypto
import keyring_store
import storage
import sync
import theme
import vault as vault_mod
from crypto import UnlockError

APP_TITLE = "密码管理器"
# 详情页里密码 / API Key 的遮罩字符
MASK = "\u2022" * 10
# 列表项数据角色：0x0100 = Qt.UserRole = 记录 id；0x0101 = 整条记录（委托自绘用）。
_REC_ROLE = 0x0101

_USERNAME_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._-]{1,18}[a-zA-Z0-9]$")
_EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
_PHONE_RE = re.compile(r"^[0-9+\-() ]{6,20}$")


def valid_username(u: str) -> bool:
    """用户名是否合法——三条规则与服务器 main.py._validate_username 逐一对齐。

    规则：① 正则 3~20 位、首尾必须是字母数字、中段可含 . _ -；
          ② 禁止出现 ".."（防目录式写法与路径混淆）；③ 禁止全数字。
    为什么单独抽出来：此前客户端只查 ①③，漏了 ②，用户输入 a..b 时界面放行、
    服务器回 400 invalid_username，表现成"莫名其妙注册失败"。校验规则要么
    两端同源，要么就必须由服务器单点决定——这里选择"客户端提前拦同样的三条"。
    """
    if not _USERNAME_RE.match(u):
        return False
    if ".." in u:
        return False
    if u.isdigit():
        return False
    return True


def today_label(kind: str) -> str:
    return f"{kind} {time.strftime('%Y-%m-%d')}"


# 审计报告 R1：不能用 initializer 设 daemon（CPython 禁止对活动线程改 daemon
# 状态 → BrokenThreadPool，全部网络操作第一次就抛错）。closeEvent 统一收尾
# （shutdown(wait=False, cancel_futures=True)）。
_EXEC = ThreadPoolExecutor(max_workers=4)


def wait_for(parent, fn, label: str = "请稍候…"):
    """在工作线程里跑阻塞调用，同时用模态进度框保持界面响应（不再假死）。

    主窗/对话框被 WindowModal 进度框挡住，避免等待期间重复触发操作。
    """
    dlg = QProgressDialog(label, "", 0, 0, parent)
    dlg.setWindowTitle("请稍候")
    dlg.setCancelButton(None)
    dlg.setWindowModality(Qt.WindowModality.WindowModal)
    dlg.setMinimumDuration(0)
    dlg.setAutoClose(False)
    dlg.show()
    fut = _EXEC.submit(fn)
    try:
        while not fut.done():
            QApplication.processEvents()
            time.sleep(0.02)
        return fut.result()
    finally:
        dlg.close()
        dlg.deleteLater()


def make_client(cfg: dict, username: str, service_pwd: str) -> sync.SyncClient:
    return sync.SyncClient(
        cfg["server_url"], username, service_pwd,
        cfg.get("cert_fingerprint") or None,
    )


def _ts_str(ms: int) -> str:
    if not ms:
        return "—"
    return time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(ms / 1000))


def vault_display(vid: str, meta: dict) -> str:
    """本地库的展示名：编号 + label +（若已绑定过）last_account。"""
    label = meta.get("label") or ""
    acct = meta.get("last_account") or ""
    parts = [f"库 #{vid}"]
    if label:
        parts.append(label)
    if acct:
        parts.append(f"@{acct}")
    return " ".join(parts)


# ============ 密码生成器 ============

def generate_password(length: int = 20, symbols: bool = True) -> str:
    alpha = string.ascii_letters + string.digits
    if symbols:
        alpha += "!@#$%^&*()-_=+[]{};:,.?"
    while True:
        pw = "".join(secrets.choice(alpha) for _ in range(length))
        if (any(c.islower() for c in pw) and any(c.isupper() for c in pw)
                and any(c.isdigit() for c in pw)):
            return pw


class PasswordGeneratorDialog(QDialog):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.setWindowTitle("密码生成器")
        self.result_password = ""
        lay = QVBoxLayout(self)
        row = QHBoxLayout()
        row.addWidget(QLabel("长度"))
        self.len = QLineEdit("20"); self.len.setFixedWidth(60)
        row.addWidget(self.len)
        self.symbols = QCheckBox("包含符号"); self.symbols.setChecked(True)
        row.addWidget(self.symbols)
        gen = QPushButton("生成"); gen.clicked.connect(self._gen)
        row.addWidget(gen)
        lay.addLayout(row)
        self.out = QLineEdit(); self.out.setReadOnly(True)
        lay.addWidget(self.out)
        bb = _cn_buttons(QDialogButtonBox(QDialogButtonBox.StandardButton.Ok
                              | QDialogButtonBox.StandardButton.Cancel))
        bb.accepted.connect(self._accept); bb.rejected.connect(self.reject)
        lay.addWidget(bb)
        self._gen()

    def _gen(self):
        try:
            n = max(6, min(128, int(self.len.text())))
        except ValueError:
            n = 20
        self.out.setText(generate_password(n, self.symbols.isChecked()))

    def _accept(self):
        self.result_password = self.out.text()
        self.accept()


# ============ 记录编辑 ============

class RecordDialog(QDialog):
    def __init__(self, parent=None, record: dict | None = None):
        super().__init__(parent)
        rec = record or {}
        self.setWindowTitle("编辑记录" if rec else "新增记录")
        self.setMinimumWidth(420)
        self.result_record: dict | None = None

        self.tabs = QTabWidget()
        self.login_tab = QWidget(); self.apikey_tab = QWidget()
        lf = QFormLayout(self.login_tab)
        self.l_title = QLineEdit(rec.get("title") or "")
        self.l_url = QLineEdit(rec.get("url") or "")
        self.l_user = QLineEdit(rec.get("username") or "")
        self.l_pass = QLineEdit(rec.get("password") or "")
        self.l_pass.setEchoMode(QLineEdit.EchoMode.Password)
        genbtn = QPushButton("生成…"); genbtn.clicked.connect(self._gen_into_login)
        passrow = QHBoxLayout(); passrow.addWidget(self.l_pass); passrow.addWidget(genbtn)
        show = QCheckBox("显示密码"); show.toggled.connect(
            lambda c: self.l_pass.setEchoMode(
                QLineEdit.EchoMode.Normal if c else QLineEdit.EchoMode.Password))
        passrow.addWidget(show)
        lf.addRow("标题*", self.l_title)
        lf.addRow("网站链接", self.l_url)
        lf.addRow("用户名", self.l_user)
        lf.addRow("密码", passrow)
        self.l_note = QTextEdit(); self.l_note.setPlainText(rec.get("note") or "")
        self.l_note.setMaximumHeight(60)
        lf.addRow("备注", self.l_note)

        af = QFormLayout(self.apikey_tab)
        self.a_title = QLineEdit(rec.get("title") or "")
        self.a_key = QLineEdit(rec.get("apikey") or "")
        self.a_key.setEchoMode(QLineEdit.EchoMode.Password)
        showa = QCheckBox("显示"); showa.toggled.connect(
            lambda c: self.a_key.setEchoMode(
                QLineEdit.EchoMode.Normal if c else QLineEdit.EchoMode.Password))
        krow = QHBoxLayout(); krow.addWidget(self.a_key); krow.addWidget(showa)
        af.addRow("标题*", self.a_title)
        af.addRow("API Key", krow)
        self.a_note = QTextEdit(); self.a_note.setPlainText(rec.get("note") or "")
        self.a_note.setMaximumHeight(60)
        af.addRow("备注", self.a_note)

        self.tabs.addTab(self.login_tab, "网站登录")
        self.tabs.addTab(self.apikey_tab, "API Key")
        if rec.get("type") == "apikey":
            self.tabs.setCurrentWidget(self.apikey_tab)

        lay = QVBoxLayout(self)
        lay.addWidget(self.tabs)
        bb = _cn_buttons(QDialogButtonBox(QDialogButtonBox.StandardButton.Save
                              | QDialogButtonBox.StandardButton.Cancel))
        save_btn = bb.button(QDialogButtonBox.StandardButton.Save)
        save_btn.setText("保存")
        _set_prop(save_btn, "primary", True)      # 保存是这张表单的主操作
        bb.accepted.connect(self._save); bb.rejected.connect(self.reject)
        lay.addWidget(bb)

    def _gen_into_login(self):
        d = PasswordGeneratorDialog(self)
        if d.exec() and d.result_password:
            self.l_pass.setText(d.result_password)

    def _save(self):
        if self.tabs.currentWidget() is self.apikey_tab:
            title = self.a_title.text().strip()
            if not title:
                QMessageBox.warning(self, "缺少标题", "标题为必填项。"); return
            apikey = self.a_key.text()
            if not apikey.strip():
                # 与 CSV 导入的校验对齐（"apikey 行的 apikey 必填"）：一条没有 Key 的
                # API Key 记录既不能复制也没有意义，只会在库里留下一个空壳
                QMessageBox.warning(self, "缺少 API Key", "API Key 为必填项。"); return
            self.result_record = {
                "type": "apikey", "title": title, "url": None, "username": None,
                "password": None, "apikey": apikey,
                "note": self.a_note.toPlainText(),
            }
        else:
            title = self.l_title.text().strip()
            if not title:
                QMessageBox.warning(self, "缺少标题", "标题为必填项。"); return
            self.result_record = {
                "type": "login", "title": title,
                "url": self.l_url.text().strip() or None,
                "username": self.l_user.text().strip() or None,
                "password": self.l_pass.text(),
                "apikey": None, "note": self.l_note.toPlainText(),
            }
        self.accept()


# ============ 首页 / 解锁 / 建档 ============

class ChoiceCard(QFrame):
    """首页的一张可选卡片：图标 + 标题 + 说明，整张可点（鼠标左键 / 回车）。

    置灰（enabled=False）时不响应输入，并由 QSS 的 [off="true"] 降低对比度。
    """

    clicked = pyqtSignal()

    def __init__(self, glyph: str, title: str, desc: str, *, primary: bool = False,
                 enabled: bool = True, parent=None):
        super().__init__(parent)
        self._enabled = bool(enabled)
        self.setProperty("choice", True)
        if primary and enabled:
            self.setProperty("primary", True)
        if not enabled:
            self.setProperty("off", True)
        self.setCursor(Qt.CursorShape.PointingHandCursor if enabled
                       else Qt.CursorShape.ArrowCursor)
        self.setFocusPolicy(Qt.FocusPolicy.StrongFocus if enabled else Qt.FocusPolicy.NoFocus)
        self.setMinimumHeight(76)
        lay = QHBoxLayout(self)
        lay.setContentsMargins(18, 16, 18, 16); lay.setSpacing(16)
        ic = QLabel(glyph if theme.has_icons() else "")
        ic.setProperty("glyph", True); ic.setProperty("big", True); ic.setProperty("tone", "primary")
        ic.setAlignment(Qt.AlignmentFlag.AlignCenter); ic.setFixedWidth(40)
        col = QVBoxLayout(); col.setSpacing(4)
        t = QLabel(title)
        t.setStyleSheet("font-size: 11pt; font-weight: 600;")   # 只设字号字重，颜色仍由主题管
        d = QLabel(desc); d.setProperty("hint", True); d.setWordWrap(True)
        col.addWidget(t); col.addWidget(d)
        lay.addWidget(ic); lay.addLayout(col, 1)

    def mouseReleaseEvent(self, e):  # noqa: N802
        # PyQt6 用 position()（QPointF），PyQt5 只有 pos()；打包版是 PyQt5，必须兼容
        pt = e.position().toPoint() if hasattr(e, "position") else e.pos()
        if (self._enabled and e.button() == Qt.MouseButton.LeftButton
                and self.rect().contains(pt)):
            self.clicked.emit()
        else:
            super().mouseReleaseEvent(e)

    def keyPressEvent(self, e):  # noqa: N802
        if self._enabled and e.key() in (Qt.Key.Key_Return, Qt.Key.Key_Enter):
            self.clicked.emit()
        else:
            super().keyPressEvent(e)


class WelcomeDialog(QDialog):
    """首页：三张卡片——打开本地库 / 新建本地库 / 从服务器拉取。无本地库时『打开』置灰。"""

    def __init__(self, has_local: bool, parent=None, cfg: dict | None = None):
        super().__init__(parent)
        self.cfg = cfg if cfg is not None else storage.load_config()
        self.setWindowTitle(APP_TITLE)
        self.setMinimumWidth(620)
        self.choice: str | None = None
        lay = QVBoxLayout(self)
        lay.setContentsMargins(28, 26, 28, 20); lay.setSpacing(12)

        logo = QLabel(theme.ICON_LOCK if theme.has_icons() else "")
        logo.setProperty("glyph", True); logo.setProperty("big", True); logo.setProperty("tone", "primary")
        logo.setAlignment(Qt.AlignmentFlag.AlignCenter)
        title = QLabel(APP_TITLE); title.setProperty("herotitle", True)
        title.setAlignment(Qt.AlignmentFlag.AlignCenter)
        sub = QLabel("密码只在本机加密保存；需要多设备使用时，再同步到自己的服务器。")
        sub.setProperty("hint", True); sub.setWordWrap(True); sub.setAlignment(Qt.AlignmentFlag.AlignCenter)
        lay.addWidget(logo); lay.addWidget(title); lay.addWidget(sub); lay.addSpacing(10)

        self.open_card = ChoiceCard(theme.ICON_VAULT, "打开本地库",
                                    "解锁这台电脑上已有的密码库",
                                    primary=has_local, enabled=has_local)
        self.new_card = ChoiceCard(theme.ICON_ADD, "新建本地库",
                                   "在本机创建一个空库，只需设置一个密码库密码",
                                   primary=not has_local)     # 没有本地库时，"新建"才是主操作
        self.login_card = ChoiceCard(theme.ICON_DOWNLOAD, "从服务器拉取",
                                     "用用户名和用户密码登录，把云端密码库下载到本机")
        for card, choice in ((self.open_card, "open"), (self.new_card, "new"),
                             (self.login_card, "login")):
            card.clicked.connect(lambda ch=choice: self._pick(ch))
            lay.addWidget(card)

        lay.addSpacing(8)
        bottom = QHBoxLayout()
        foot = QLabel("密码库密码永不上传，也无法找回，请务必牢记。")
        foot.setProperty("hint", True); foot.setWordWrap(True)
        settings_btn = theme.button("设置")
        _set_prop(settings_btn, "link", True)
        settings_btn.clicked.connect(self._open_settings)
        quit_btn = theme.button("退出")
        _set_prop(quit_btn, "link", True)
        quit_btn.clicked.connect(self.reject)
        bottom.addWidget(foot, 1); bottom.addWidget(settings_btn); bottom.addWidget(quit_btn)
        lay.addLayout(bottom)
        (self.open_card if has_local else self.new_card).setFocus()

    def _pick(self, c: str):
        self.choice = c
        self.accept()

    def _open_settings(self):
        """首页也能进设置：首次使用（还没有本地库）时可直接填服务器地址与指纹。"""
        if SettingsDialog(self.cfg, self).exec():
            storage.save_config(self.cfg)
            app = QApplication.instance()
            if app is not None:
                theme.apply(app, self.cfg.get("ui_theme", "system"))


class VaultPickerDialog(QDialog):
    """选择一个本地库（仅按编号/label，不涉及账号）。"""

    def __init__(self, vaults: list[dict], last_vid: str, parent=None):
        super().__init__(parent)
        self.setWindowTitle("选择本地库")
        self.setMinimumWidth(360)
        self.selected: str | None = None
        lay = QVBoxLayout(self)
        lay.addWidget(QLabel("选择要打开的本地库："))
        self.list = QListWidget()
        for m in vaults:
            vid = m.get("vid", "")
            item = QListWidgetItem(vault_display(vid, m))
            item.setData(Qt.ItemDataRole.UserRole, vid)
            self.list.addItem(item)
        row = 0
        for i, m in enumerate(vaults):
            if m.get("vid") == last_vid:
                row = i; break
        if vaults:
            self.list.setCurrentRow(row)
        lay.addWidget(self.list)
        bb = _cn_buttons(QDialogButtonBox(QDialogButtonBox.StandardButton.Ok
                              | QDialogButtonBox.StandardButton.Cancel))
        bb.button(QDialogButtonBox.StandardButton.Ok).setText("下一步")
        bb.accepted.connect(self._ok); bb.rejected.connect(self.reject)
        lay.addWidget(bb)

    def _ok(self):
        cur = self.list.currentItem()
        if cur is None:
            QMessageBox.information(self, "请选择", "请先选择一个本地库。"); return
        self.selected = cur.data(Qt.ItemDataRole.UserRole)
        self.accept()


def server_vault_display(entry: dict) -> str:
    """云端一份库的展示名：上传时间 + label + 云端编号。"""
    ut = _ts_str(int(entry.get("upload_time") or 0))
    label = entry.get("label") or "(无标签)"
    return f"{ut} · {label} · 云端 #{entry.get('vid')}"


class ServerVaultPickerDialog(QDialog):
    """『当前账号』名下的历史库（≤5 份，新→旧）：挑一份下载，或删除某一份 / 清空全部（v2.8.5）。

    只展示上传时间 / label / 云端编号，**不显示属主**（属主即当前登录账号）。
    本对话框不发任何网络请求：用户意图记在 action 上——download（selected_vid 有效）/
    delete（delete_vid 有效）/ clear / None（取消）——由调用方执行并二次确认。
    allow_download=False 时用于"只管理、不拉取"的入口。
    """

    def __init__(self, vaults: list[dict], parent=None, *, allow_download: bool = True):
        super().__init__(parent)
        self.vaults = vaults
        self.selected_vid: int | None = None
        self.delete_vid: int | None = None
        self.action: str | None = None
        self.setWindowTitle("云端密码库")
        self.setMinimumWidth(470)
        lay = QVBoxLayout(self)
        lay.addWidget(QLabel(
            f"该账号在云端有 {len(vaults)} 份历史库（服务器只保留最近 5 份）。"
            + ("选择要拉取的一份：" if allow_download else "可删除指定的某一份，或清空全部：")))
        self.list = QListWidget()
        for i, m in enumerate(vaults):
            item = QListWidgetItem(server_vault_display(m) + ("　【最新】" if i == 0 else ""))
            item.setData(Qt.ItemDataRole.UserRole, m.get("vid"))
            self.list.addItem(item)
        if vaults:
            self.list.setCurrentRow(0)  # 默认最新一份
        lay.addWidget(self.list)
        hint = QLabel("删除/清空只动云端，本地密码库不受影响；删除后不可恢复。")
        hint.setProperty("hint", True); hint.setWordWrap(True)
        lay.addWidget(hint)
        bb = _cn_buttons(QDialogButtonBox(QDialogButtonBox.StandardButton.Cancel))
        bb.rejected.connect(self.reject)
        if allow_download:
            dl = QPushButton("下载这一份"); _set_prop(dl, "primary", True)
            dl.clicked.connect(self._download)
            bb.addButton(dl, QDialogButtonBox.ButtonRole.AcceptRole)
            self.list.itemDoubleClicked.connect(lambda _item: self._download())
        self.del_btn = QPushButton("删除选中")
        self.del_btn.clicked.connect(self._delete)
        self.clear_btn = QPushButton("清空全部…")
        self.clear_btn.clicked.connect(self._clear)
        bb.addButton(self.del_btn, QDialogButtonBox.ButtonRole.ActionRole)
        bb.addButton(self.clear_btn, QDialogButtonBox.ButtonRole.ActionRole)
        self.del_btn.setEnabled(bool(vaults))
        self.clear_btn.setEnabled(bool(vaults))
        lay.addWidget(bb)

    def _current_vid(self, what: str) -> int | None:
        cur = self.list.currentItem()
        if cur is None:
            QMessageBox.information(self, "请选择", f"请先选择要{what}的那一份。")
            return None
        return cur.data(Qt.ItemDataRole.UserRole)

    def _download(self):
        vid = self._current_vid("拉取")
        if vid is None:
            return
        self.selected_vid = vid
        self.action = "download"
        self.accept()

    def _delete(self):
        vid = self._current_vid("删除")
        if vid is None:
            return
        self.delete_vid = vid
        self.action = "delete"
        self.accept()

    def _clear(self):
        self.action = "clear"
        self.accept()


class UnlockDialog(QDialog):
    """解锁本地库：只输入密码库密码。"""

    def __init__(self, vid: str, meta: dict, parent=None):
        super().__init__(parent)
        self.vid = vid
        name = vault_display(vid, meta)
        self.setWindowTitle(f"解锁 · {name}")
        self.setMinimumWidth(400)
        self.password: str | None = None
        lay = QVBoxLayout(self)
        lay.setContentsMargins(22, 18, 22, 18); lay.setSpacing(8)
        g = QLabel(theme.ICON_LOCK if theme.has_icons() else "")
        g.setProperty("glyph", True); g.setProperty("big", True); g.setProperty("tone", "primary")
        g.setAlignment(Qt.AlignmentFlag.AlignCenter)
        t = QLabel(f"解锁 {name}"); t.setProperty("cardtitle", True)
        t.setAlignment(Qt.AlignmentFlag.AlignCenter); t.setWordWrap(True)
        h = QLabel("密码只在本机用于解密，不会上传。")
        h.setProperty("hint", True); h.setAlignment(Qt.AlignmentFlag.AlignCenter); h.setWordWrap(True)
        for w in (g, t, h):
            lay.addWidget(w)
        lay.addSpacing(6)
        self.pw = QLineEdit(); self.pw.setEchoMode(QLineEdit.EchoMode.Password)
        self.pw.setPlaceholderText("密码库密码")
        self.pw.returnPressed.connect(self._ok)
        lay.addWidget(self.pw)
        bb = _cn_buttons(QDialogButtonBox(QDialogButtonBox.StandardButton.Ok
                                          | QDialogButtonBox.StandardButton.Cancel))
        ok = bb.button(QDialogButtonBox.StandardButton.Ok)
        ok.setText("解锁"); _set_prop(ok, "primary", True)
        bb.accepted.connect(self._ok); bb.rejected.connect(self.reject)
        lay.addWidget(bb)
        self.pw.setFocus()

    def _ok(self):
        if not self.pw.text():
            return
        self.password = self.pw.text()
        self.accept()


class NewVaultDialog(QDialog):
    """新建本地库：只输入密码库密码两遍。"""

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setWindowTitle("新建本地库")
        self.setMinimumWidth(460)
        self.result: str | None = None
        lay = QVBoxLayout(self)
        lay.setContentsMargins(22, 18, 22, 18); lay.setSpacing(10)
        f = QFormLayout()
        f.setHorizontalSpacing(18); f.setVerticalSpacing(10)
        f.setFieldGrowthPolicy(QFormLayout.FieldGrowthPolicy.AllNonFixedFieldsGrow)
        self.pw = QLineEdit(); self.pw.setEchoMode(QLineEdit.EchoMode.Password)
        self.pw2 = QLineEdit(); self.pw2.setEchoMode(QLineEdit.EchoMode.Password)
        self.pw.setPlaceholderText("至少 8 位"); self.pw2.setPlaceholderText("再输入一次")
        f.addRow("密码库密码*", self.pw)
        f.addRow("确认密码库密码*", self.pw2)
        lay.addLayout(f)
        hint = QLabel(
            "<ul style='margin-left:16px; -qt-list-indent:1;'>"
            "<li>密码库密码 = 本地加密主密码，<b>永不上传</b>、无法找回，请务必牢记。</li>"
            "<li>用户名 / 用户密码 稍后点『同步』时再填即可（账号与本地库互不绑定）。</li></ul>")
        hint.setTextFormat(Qt.TextFormat.RichText)   # 明确富文本：此前 **…** 会原样显示星号
        hint.setProperty("hint", True); hint.setWordWrap(True)
        lay.addWidget(hint)
        bb = _cn_buttons(QDialogButtonBox(QDialogButtonBox.StandardButton.Ok
                                          | QDialogButtonBox.StandardButton.Cancel))
        ok = bb.button(QDialogButtonBox.StandardButton.Ok)
        ok.setText("创建"); _set_prop(ok, "primary", True)
        bb.accepted.connect(self._ok); bb.rejected.connect(self.reject)
        lay.addWidget(bb)
        self.pw.setFocus()

    def _ok(self):
        if len(self.pw.text()) < 8:
            QMessageBox.warning(self, "太弱", "密码库密码至少 8 位。"); return
        if self.pw.text() != self.pw2.text():
            QMessageBox.warning(self, "不一致", "两次输入的密码库密码不一致。"); return
        self.result = self.pw.text()
        self.accept()


class LoginStep1Dialog(QDialog):
    """登录服务器 · 第 1 步：用户名 + 用户密码（服务密码）。"""

    def __init__(self, parent=None, cfg: dict | None = None):
        super().__init__(parent)
        self.cfg = cfg or {}
        self.setWindowTitle("登录服务器 · 第 1 步")
        self.setMinimumWidth(420)
        self.result: dict | None = None
        f = QFormLayout(self)
        self.username = QLineEdit()
        self.service_pwd = QLineEdit(); self.service_pwd.setEchoMode(QLineEdit.EchoMode.Password)
        f.addRow("用户名", self.username)
        f.addRow("用户密码", self.service_pwd)
        fp_row = QHBoxLayout()
        self.forgot_btn = QPushButton("忘记密码？")
        self.forgot_btn.clicked.connect(self._forgot)
        self.settings_btn = QPushButton("服务器设置…")
        self.settings_btn.clicked.connect(self._open_settings)
        fp_row.addWidget(self.forgot_btn); fp_row.addWidget(self.settings_btn); fp_row.addStretch(1)
        f.addRow(fp_row)
        hint = QLabel("第 1 步：用用户名 + 用户密码从服务器拉取云端密码库。")
        hint.setWordWrap(True); f.addRow(hint)
        bb = _cn_buttons(QDialogButtonBox(QDialogButtonBox.StandardButton.Ok
                              | QDialogButtonBox.StandardButton.Cancel))
        bb.button(QDialogButtonBox.StandardButton.Ok).setText("下一步")
        bb.accepted.connect(self._ok); bb.rejected.connect(self.reject)
        f.addRow(bb)
        self.username.setFocus()

    def _forgot(self):
        ForgotPwdDialog(self.cfg, self).exec()

    def _open_settings(self):
        """登录前也能配置服务器：首次从云端拉取的用户不必先建一个本地库。"""
        if SettingsDialog(self.cfg, self).exec():
            storage.save_config(self.cfg)
            app = QApplication.instance()
            if app is not None:
                theme.apply(app, self.cfg.get("ui_theme", "system"))

    def _ok(self):
        u = self.username.text().strip()
        p = self.service_pwd.text()
        if not u or not p:
            QMessageBox.warning(self, "缺少信息", "用户名和用户密码必填。"); return
        self.result = {"username": u, "service_pwd": p}
        self.accept()


class LoginStep2Dialog(QDialog):
    """登录服务器 · 第 2 步：输入密码库密码解密云端库。"""

    def __init__(self, username: str, info: dict, parent=None):
        super().__init__(parent)
        self.setWindowTitle("登录服务器 · 第 2 步")
        self.setMinimumWidth(460)
        self.username = username
        self.info = info
        self.result: str | None = None
        lay = QVBoxLayout(self)
        meta = QLabel(
            f"已找到云端密码库：{username}\n"
            f"label: {info.get('label') or '—'}\n"
            f"上传时间: {_ts_str(int(info.get('upload_time') or 0))}")
        lay.addWidget(meta)
        f = QFormLayout()
        self.vault_pwd = QLineEdit(); self.vault_pwd.setEchoMode(QLineEdit.EchoMode.Password)
        self.vault_pwd.returnPressed.connect(self._ok)
        f.addRow("密码库密码", self.vault_pwd)
        lay.addLayout(f)
        hint = QLabel("输入该密码库的密码库密码（本地解密用，不会上传）。")
        hint.setWordWrap(True); lay.addWidget(hint)
        bb = _cn_buttons(QDialogButtonBox(QDialogButtonBox.StandardButton.Ok
                              | QDialogButtonBox.StandardButton.Cancel))
        bb.button(QDialogButtonBox.StandardButton.Ok).setText("登录")
        bb.accepted.connect(self._ok); bb.rejected.connect(self.reject)
        lay.addWidget(bb)
        self.vault_pwd.setFocus()

    def _ok(self):
        if not self.vault_pwd.text():
            return
        self.result = self.vault_pwd.text()
        self.accept()


# ============ 同步 ============

class ForgotPwdDialog(QDialog):
    """忘记密码：打开即显示完整自助重置步骤（不依赖服务器连通、不输用户名）。

    已配置服务器地址时后台静默拉 /contact 补充管理员邮箱与短信入口；
    未配置或网络不通就保持占位文案，不弹错误。步骤文本始终可读。
    用户用**注册时的邮箱/手机号**发出「01用户名」邮件 / 「01用户名d」短信。
    """

    def __init__(self, cfg: dict, parent=None):
        super().__init__(parent)
        self.cfg = cfg
        self.setWindowTitle("忘记密码 · 自助重置步骤")
        self.setMinimumWidth(560)
        lay = QVBoxLayout(self)
        self.info = QLabel()
        self.info.setWordWrap(True)
        self.info.setTextFormat(Qt.TextFormat.MarkdownText)
        lay.addWidget(self.info)
        btns = QHBoxLayout()
        btns.addStretch(1)
        close = QPushButton("关闭")
        close.clicked.connect(self.reject)
        btns.addWidget(close)
        lay.addLayout(btns)

        self._admin_email = ""
        self._sms_hint = ""
        self._render()
        # 可选增强：已配置服务器则后台拉联系方式回填（失败静默）
        if (self.cfg.get("server_url") or "").strip():
            self._fut = _EXEC.submit(
                make_client(self.cfg, "contact-check", "x").contact)
            self._poll = QTimer(self)
            self._poll.timeout.connect(self._poll_contact)
            self._poll.start(150)

    def _poll_contact(self):
        if not self._fut.done():
            return
        self._poll.stop()
        try:
            ct = self._fut.result() or {}
        except Exception:
            return   # 未配置/网络不通：保持占位文案
        self._admin_email = ct.get("admin_email", "") or ""
        self._sms_hint = ct.get("sms_hint", "") or ""
        self._render()

    def _render(self):
        email_line = (f"发到管理员邮箱 **{self._admin_email}**" if self._admin_email
                      else "发到**管理员邮箱**（部署时配置；不清楚请向管理员索取）")
        sms_line = (f"发短信「01你的用户名d」到 **{self._sms_hint}**" if self._sms_hint
                    else "短信通道为人工处理（较慢），推荐使用邮箱")
        self.info.setText(
            "### 操作步骤（邮箱，推荐）\n"
            "1. 用**注册时的邮箱**给管理员邮箱发一封邮件，正文只写：`01你的用户名`\n"
            f"   （{email_line}）\n"
            "2. 约 1 分钟内收到系统自动回复的 **8 位确认码**（15 分钟内有效）\n"
            "3. **新建一封空白邮件**（不要直接回复原邮件），收件人同上，"
            "正文粘贴确认码后发送\n"
            "4. 收到系统发来的**随机临时密码**，用它登录并立即修改用户密码\n\n"
            "### 24 小时内再次申请\n"
            "24 小时内已重置过且未改密时，再次发「01你的用户名」**跳过确认码**，"
            "直接收到新的临时密码。\n\n"
            "### 短信通道（可选）\n"
            f"{sms_line}。服务器不存任何明文联系方式，验证基于发件人邮箱哈希。")


class SyncDialog(QDialog):
    """同步弹窗：对『当前本地库』执行推送/拉取/注册。

    - 账号（用户名+用户密码）只在此处出现，用于认证服务器；与本地库不绑定。
    - 登录：GET /vault 验证用户密码 → 展示「推送」「拉取」。
    - 注册：展开 用户名/用户密码/确认/手机/邮箱，提交=首次推送建档（服务器只存密文）。
    术语统一为"用户名 / 用户密码"（服务端、安卓端、文档均如此），不再混用"账号密码"；
    密码库密码不出现在本框内。
    """

    def __init__(self, cfg: dict, prefill_account: str, parent=None):
        super().__init__(parent)
        self.cfg = cfg
        self.result: dict | None = None
        self.setWindowTitle("同步")
        self.setMinimumWidth(540)

        outer = QVBoxLayout(self)
        self.stack = QStackedWidget()
        outer.addWidget(self.stack)
        self.stack.addWidget(self._build_auth_page(prefill_account))
        self.stack.addWidget(self._build_register_page())
        self.stack.addWidget(self._build_action_page())
        self.stack.setCurrentIndex(0)

    def _build_auth_page(self, prefill_account: str) -> QWidget:
        page = QWidget()
        lay = QVBoxLayout(page)
        f = QFormLayout()
        self.username = QLineEdit(prefill_account)
        self.service_pwd = QLineEdit(); self.service_pwd.setEchoMode(QLineEdit.EchoMode.Password)
        self.remember = QCheckBox("记住用户密码到系统凭据库")
        self.remember.setChecked(bool(self.cfg.get("remember_service_pwd", True)))
        f.addRow("用户名", self.username)
        f.addRow("用户密码", self.service_pwd)
        f.addRow(self.remember)
        lay.addLayout(f)

        remembered = (keyring_store.load_service_pwd(prefill_account)
                      if (prefill_account and self.cfg.get("remember_service_pwd")) else None)
        if remembered:
            self.service_pwd.setText(remembered)

        btns = QHBoxLayout()
        self.login_btn = QPushButton("登录")
        self.register_btn = QPushButton("注册")
        self.forgot_btn = QPushButton("忘记密码")
        self.login_btn.clicked.connect(self._on_login)
        self.register_btn.clicked.connect(self._on_to_register)
        self.forgot_btn.clicked.connect(self._on_forgot)
        btns.addWidget(self.login_btn); btns.addWidget(self.register_btn)
        btns.addWidget(self.forgot_btn); btns.addStretch(1)
        lay.addLayout(btns)

        self.auth_status = QLabel("")
        self.auth_status.setWordWrap(True)
        lay.addWidget(self.auth_status)
        lay.addStretch(1)       # 对话框高度取最高一页（注册页），余量留在这里而不是撑开各行

        row = QHBoxLayout()
        self.test_btn = QPushButton("测试连接")
        self.test_btn.clicked.connect(self._test)
        cancel = QPushButton("取消")
        cancel.clicked.connect(self.reject)
        row.addWidget(self.test_btn); row.addStretch(1); row.addWidget(cancel)
        lay.addLayout(row)
        return page

    def _build_register_page(self) -> QWidget:
        page = QWidget()
        lay = QVBoxLayout(page)
        f = QFormLayout()
        self.reg_user = QLineEdit(self.username.text())
        self.reg_pwd = QLineEdit(); self.reg_pwd.setEchoMode(QLineEdit.EchoMode.Password)
        self.reg_pwd2 = QLineEdit(); self.reg_pwd2.setEchoMode(QLineEdit.EchoMode.Password)
        self.reg_phone = QLineEdit()
        self.reg_email = QLineEdit()
        f.addRow("用户名", self.reg_user)
        f.addRow("用户密码", self.reg_pwd)
        f.addRow("确认用户密码", self.reg_pwd2)
        f.addRow("手机号", self.reg_phone)
        f.addRow("邮箱", self.reg_email)
        lay.addLayout(f)
        # 富文本里换行符不起作用（五行会挤成一段），所以用 <ul>；下方留余量给页高
        tip = QLabel(
            "<ul style='margin-left:16px; -qt-list-indent:1;'>"
            "<li>用户密码至少 8 位；服务器只保存它的 Argon2 校验值。</li>"
            "<li>手机号与邮箱至少填写一项，用于将来找回密码，服务器只存哈希。</li>"
            "<li>注册 = 只在服务器建一个账号（云端此时零份库），<b>不会上传你当前的密码库</b>。</li>"
            "<li>注册后想上传本地库：回到本页点『登录』→ 选『推送』即可（每推送一次云端多一份历史）。</li>"
            "<li>账号与本地库不绑定：换一个账号『登录』即可拉取/推送到同一个本地库。</li></ul>")
        tip.setTextFormat(Qt.TextFormat.RichText)
        tip.setProperty("hint", True); tip.setWordWrap(True)
        lay.addWidget(tip)
        lay.addStretch(1)

        btns = QHBoxLayout()
        self.do_register_btn = QPushButton("注册")
        back = QPushButton("返回")
        self.do_register_btn.clicked.connect(self._on_register)
        back.clicked.connect(lambda: self.stack.setCurrentIndex(0))
        self.do_register_btn.setDefault(True)
        _set_prop(self.do_register_btn, "primary", True)
        btns.addWidget(self.do_register_btn); btns.addWidget(back); btns.addStretch(1)
        lay.addLayout(btns)
        return page

    def _build_action_page(self) -> QWidget:
        page = QWidget()
        lay = QVBoxLayout(page)
        self.action_info = QLabel("")
        self.action_info.setWordWrap(True)
        lay.addWidget(self.action_info)
        lay.addStretch(1)
        btns = QHBoxLayout()
        self.push_btn = QPushButton("推送到服务器（云端新增一份历史）")
        self.pull_btn = QPushButton("从服务器拉取（挑一份覆盖本地）")
        self.push_btn.clicked.connect(lambda: self._finish("push"))
        self.pull_btn.clicked.connect(lambda: self._finish("pull"))
        btns.addWidget(self.push_btn); btns.addWidget(self.pull_btn)
        lay.addLayout(btns)
        # 单独一行：三个长按钮并排会把对话框撑到 900px 以上
        self.manage_btn = QPushButton("管理云端密码库（删除 / 清空）…")
        self.manage_btn.clicked.connect(lambda: self._finish("manage"))
        lay.addWidget(self.manage_btn)
        back = QPushButton("返回")
        back.clicked.connect(lambda: self.stack.setCurrentIndex(0))
        lay.addWidget(back)
        return page

    # ---- 行为 ----
    def _client(self):
        u = self.username.text().strip() or "_"
        p = self.service_pwd.text() or "_"
        return sync.SyncClient(self.cfg["server_url"], u, p,
                               self.cfg.get("cert_fingerprint") or None)

    def _on_forgot(self):
        ForgotPwdDialog(self.cfg, self).exec()

    def _on_login(self):
        u = self.username.text().strip()
        p = self.service_pwd.text()
        if not u or not p:
            self.auth_status.setText("请输入用户名和用户密码。"); return
        self.auth_status.setText("登录中…")
        self.login_btn.setEnabled(False)
        self.register_btn.setEnabled(False)
        try:
            vaults = wait_for(self, self._client().list_vaults, "正在登录服务器…")
        except sync.AuthError:
            self.auth_status.setText("用户名或用户密码错误。"); return
        except sync.PinError as e:
            self.auth_status.setText(f"证书指纹不匹配：{e}"); return
        except sync.SyncError as e:
            self.auth_status.setText(f"连接失败：{e}"); return
        finally:
            self.login_btn.setEnabled(True)
            self.register_btn.setEnabled(True)
        if vaults:
            latest = vaults[0]
            self.action_info.setText(
                f"已登录：{u}\n云端有 {len(vaults)} 份历史库（保留最近 5 份）。\n"
                f"最新一份：上传={_ts_str(int(latest.get('upload_time') or 0))}  "
                f"label={latest.get('label') or '(空)'}\n"
                f"想删掉某一份或清空云端 → 点『管理云端密码库』。")
        else:
            self.action_info.setText(
                f"已登录：{u}\n该账号云端还没有密码库。\n"
                f"· 想上传当前本地库 → 点『推送』。\n"
                f"· 想换一份云端库 → 先用『推送』建第一份。")
        self.stack.setCurrentIndex(2)

    def _on_to_register(self):
        u = self.username.text().strip()
        if u and not valid_username(u):
            self.auth_status.setText(
                "用户名不合规：需 3-20 位字母数字 . _ -，首尾字母数字，不能全是数字，且不得含连续点号。")
            return
        self.reg_user.setText(u)
        self.stack.setCurrentIndex(1)

    def _on_register(self):
        u = self.reg_user.text().strip()
        p = self.reg_pwd.text()
        p2 = self.reg_pwd2.text()
        phone = self.reg_phone.text().strip()
        email = self.reg_email.text().strip()
        if not valid_username(u):
            QMessageBox.warning(self, "用户名不合规",
                                "需 3-20 位字母数字 . _ -，首尾字母数字，不能全是数字，且不得含连续点号。"); return
        if len(p) < 8:
            QMessageBox.warning(self, "太弱", "用户密码至少 8 位。"); return
        if p != p2:
            QMessageBox.warning(self, "不一致", "两次输入的用户密码不一致。"); return
        if not phone and not email:
            QMessageBox.warning(self, "缺少联系方式", "手机号与邮箱至少填写一项。"); return
        if email and not _EMAIL_RE.match(email):
            QMessageBox.warning(self, "邮箱无效", "请填写合法邮箱。"); return
        if phone and not _PHONE_RE.match(phone):
            QMessageBox.warning(self, "手机号无效",
                                "请填写合法手机号（6-20 位数字/+/-/空格）。"); return
        self.username.setText(u)
        self.service_pwd.setText(p)
        self._finish("register", email=email, phone=phone)

    def _finish(self, mode: str, email: str = "", phone: str = ""):
        self.result = {
            "username": self.username.text().strip(),
            "service_pwd": self.service_pwd.text(),
            "mode": mode,
            "remember": self.remember.isChecked(),
            "email": email,
            "phone": phone,
        }
        self.accept()

    def _test(self):
        try:
            info = wait_for(self, self._client().health, "正在连接服务器…")
            QMessageBox.information(self, "健康",
                                     f"连接成功。服务器状态: {info.get('status', '?')}")
        except sync.PinError as e:
            QMessageBox.critical(self, "证书指纹不匹配",
                                 f"{e}\n\n请在『更多 → 设置 → 服务器』中核对/重新获取指纹。")
        except sync.SyncError as e:
            QMessageBox.critical(self, "连接失败", str(e))


# ============ 改密 ============

class ChangeVaultPwdDialog(QDialog):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.setWindowTitle("修改密码库密码")
        self.setMinimumWidth(440)
        self.result: tuple[str, str] | None = None
        f = QFormLayout(self)
        self.old = QLineEdit(); self.old.setEchoMode(QLineEdit.EchoMode.Password)
        self.new = QLineEdit(); self.new.setEchoMode(QLineEdit.EchoMode.Password)
        self.new2 = QLineEdit(); self.new2.setEchoMode(QLineEdit.EchoMode.Password)
        f.addRow("旧密码库密码", self.old)
        f.addRow("新密码库密码", self.new)
        f.addRow("确认新密码", self.new2)
        tip = QLabel("· 规范要求：改密前先导出一份明文 CSV 备份（失败则中止改密）。\n"
                     "· 修改后本地立即重新加密、并标记『未同步』。\n"
                     "· 记得随后点同步推送，否则其它设备拉到的是旧库。")
        tip.setWordWrap(True); f.addRow(tip)
        bb = _cn_buttons(QDialogButtonBox(QDialogButtonBox.StandardButton.Ok
                              | QDialogButtonBox.StandardButton.Cancel))
        bb.accepted.connect(self._ok); bb.rejected.connect(self.reject)
        f.addRow(bb)

    def _ok(self):
        if len(self.new.text()) < 8:
            QMessageBox.warning(self, "太弱", "新密码库密码至少 8 位。"); return
        if self.new.text() != self.new2.text():
            QMessageBox.warning(self, "不一致", "两次输入的新密码不一致。"); return
        self.result = (self.old.text(), self.new.text())
        self.accept()


class ChangeServicePwdDialog(QDialog):
    def __init__(self, cfg: dict, username: str, parent=None):
        super().__init__(parent)
        self.cfg = cfg
        self.result: dict | None = None
        self.setWindowTitle("修改用户密码（服务密码）")
        self.setMinimumWidth(460)
        f = QFormLayout(self)
        self.username = QLineEdit(username)
        self.old = QLineEdit(); self.old.setEchoMode(QLineEdit.EchoMode.Password)
        self.new = QLineEdit(); self.new.setEchoMode(QLineEdit.EchoMode.Password)
        self.new2 = QLineEdit(); self.new2.setEchoMode(QLineEdit.EchoMode.Password)
        f.addRow("用户名", self.username)
        f.addRow("旧用户密码", self.old)
        f.addRow("新用户密码", self.new)
        f.addRow("确认新用户密码", self.new2)
        tip = QLabel("用户密码只在同步时用于 Basic 认证，不影响密码库文件本身。")
        tip.setWordWrap(True); f.addRow(tip)
        bb = _cn_buttons(QDialogButtonBox(QDialogButtonBox.StandardButton.Ok
                              | QDialogButtonBox.StandardButton.Cancel))
        bb.accepted.connect(self._ok); bb.rejected.connect(self.reject)
        f.addRow(bb)
        remembered = keyring_store.load_service_pwd(username)
        if remembered:
            self.old.setText(remembered)

    def _ok(self):
        if len(self.new.text()) < 8:
            QMessageBox.warning(self, "太弱", "新用户密码至少 8 位。"); return
        if self.new.text() != self.new2.text():
            QMessageBox.warning(self, "不一致", "两次输入的新密码不一致。"); return
        self.result = {
            "username": self.username.text().strip(),
            "old": self.old.text(), "new": self.new.text(),
        }
        self.accept()


class ConfirmAccountDialog(QDialog):
    """注销云端账户前的身份确认：只需用户名 + 用户密码（无新密码校验）。"""

    def __init__(self, cfg: dict, username: str, parent=None):
        super().__init__(parent)
        self.cfg = cfg
        self.result: dict | None = None
        self.setWindowTitle("确认注销：请输入用户名与用户密码")
        self.setMinimumWidth(440)
        f = QFormLayout(self)
        self.username = QLineEdit(username)
        self.pwd = QLineEdit(); self.pwd.setEchoMode(QLineEdit.EchoMode.Password)
        self.pwd.returnPressed.connect(self._ok)
        f.addRow("用户名", self.username)
        f.addRow("用户密码", self.pwd)
        tip = QLabel("注销会永久删除该云端账号及其云端密码库（本地库保留、可重新注册）。\n"
                     "请输入该账号当前的用户密码以确认。")
        tip.setWordWrap(True); f.addRow(tip)
        bb = _cn_buttons(QDialogButtonBox(QDialogButtonBox.StandardButton.Ok
                              | QDialogButtonBox.StandardButton.Cancel))
        bb.accepted.connect(self._ok); bb.rejected.connect(self.reject)
        f.addRow(bb)
        remembered = keyring_store.load_service_pwd(username)
        if remembered:
            self.pwd.setText(remembered)

    def _ok(self):
        u = self.username.text().strip()
        p = self.pwd.text()
        if not u or not p:
            QMessageBox.warning(self, "缺少信息", "请输入用户名和用户密码。"); return
        self.result = {"username": u, "old": p}
        self.accept()


# ============ 设置 ============

class SettingsDialog(QDialog):
    """设置：外观（主题）/ 安全（自动锁定、剪贴板清空）/ 服务器（地址、证书指纹）。

    主题切换即时预览，取消则恢复打开设置前的主题。服务器地址留空表示"只用本地、
    不同步"——此前空地址也过不了校验，纯本地用户被迫填一个假地址才能保存设置。
    """

    _MODES = (("system", "跟随系统（Windows 深浅色）"), ("light", "浅色"), ("dark", "深色"))
    _FP_RE = re.compile(r"^[0-9a-f]{64}$")

    def __init__(self, cfg: dict, parent=None):
        super().__init__(parent)
        self.cfg = cfg
        self._orig_theme = cfg.get("ui_theme", "system")
        self.setWindowTitle("设置")
        self.setMinimumWidth(600)
        lay = QVBoxLayout(self)
        lay.setContentsMargins(20, 18, 20, 18); lay.setSpacing(12)

        # 外观
        self.theme_box = QComboBox()
        for key, label in self._MODES:
            self.theme_box.addItem(label, key)
        cur = next((i for i, (k, _l) in enumerate(self._MODES) if k == self._orig_theme), 0)
        self.theme_box.setCurrentIndex(cur)
        self.theme_box.currentIndexChanged.connect(self._preview_theme)
        lay.addWidget(self._card("外观", [("界面主题", self.theme_box)]))

        # 安全
        self.auto_lock = QSpinBox()
        self.auto_lock.setRange(0, 240); self.auto_lock.setSingleStep(5)
        self.auto_lock.setSpecialValueText("关闭"); self.auto_lock.setSuffix(" 分钟")
        self.auto_lock.setValue(int(cfg.get("auto_lock_minutes", 10)))
        self.clip_clear = QSpinBox()
        self.clip_clear.setRange(0, 600); self.clip_clear.setSingleStep(5)
        self.clip_clear.setSpecialValueText("不清空"); self.clip_clear.setSuffix(" 秒")
        self.clip_clear.setValue(int(cfg.get("clipboard_clear_seconds", 30)))
        lay.addWidget(self._card("安全", [
            ("无键鼠操作自动锁定", self.auto_lock),
            ("复制后清空剪贴板", self.clip_clear),
        ], hints=[
            "锁定后需重新输入密码库密码；复制到剪贴板的密码不会进入 Win+V 剪贴板历史，也不会同步到云端。",
        ]))

        # 服务器
        self.url = QLineEdit(cfg.get("server_url", ""))
        self.fp = QLineEdit(cfg.get("cert_fingerprint", ""))
        fetch = QPushButton("从服务器获取指纹")
        fetch.clicked.connect(self._fetch_fp)
        fp_row = QHBoxLayout(); fp_row.setSpacing(8)
        fp_row.addWidget(self.fp, 1); fp_row.addWidget(fetch)
        lay.addWidget(self._card("服务器（仅同步时使用）", [
            ("服务器地址 (https://host:port)", self.url),
            ("证书 SHA-256 指纹", fp_row),
        ], hints=[
            "自签证书：必须先获取指纹再同步，防止中间人。获取过程临时用不校验的 TLS，"
            "仅读取证书本身，不发送任何账号数据。",
        ]))
        lay.addStretch(1)
        bb = _cn_buttons(QDialogButtonBox(QDialogButtonBox.StandardButton.Ok
                              | QDialogButtonBox.StandardButton.Cancel))
        bb.accepted.connect(self._ok); bb.rejected.connect(self.reject)
        lay.addWidget(bb)

    def _card(self, title: str, rows: list, hints: list = ()) -> QWidget:
        card = QFrame(); card.setProperty("card", True)
        v = QVBoxLayout(card)
        v.setContentsMargins(16, 14, 16, 14); v.setSpacing(8)
        t = QLabel(title)
        t.setStyleSheet("font-size: 11pt; font-weight: 600;")
        v.addWidget(t)
        form = QFormLayout()
        form.setHorizontalSpacing(18); form.setVerticalSpacing(8)
        form.setFieldGrowthPolicy(QFormLayout.FieldGrowthPolicy.AllNonFixedFieldsGrow)
        for label, field in rows:
            form.addRow(label, field)
        v.addLayout(form)
        for h in hints:
            lab = QLabel(h); lab.setProperty("hint", True); lab.setWordWrap(True)
            v.addWidget(lab)
        return card

    def _preview_theme(self, index: int):
        # 只预览、先不改 cfg：取消/关闭窗口（X / Esc）都必须回到打开前的主题，
        # 且不能让内存里的 cfg 带着未保存的预览值（否则主窗口与 config.json 不一致）
        mode = self.theme_box.itemData(index) or "system"
        app = QApplication.instance()
        if app is not None:
            theme.apply(app, mode)

    def reject(self):
        self.cfg["ui_theme"] = self._orig_theme
        app = QApplication.instance()
        if app is not None:
            theme.apply(app, self._orig_theme)
        super().reject()

    def _fetch_fp(self):
        import hashlib
        import http.client
        import ssl
        u = self.url.text().strip()
        parts = urlsplit(u)
        if parts.scheme != "https" or not parts.hostname:
            QMessageBox.warning(self, "非 HTTPS", "仅支持 https:// 开头的地址。"); return

        def fetch() -> str:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False; ctx.verify_mode = ssl.CERT_NONE
            conn = http.client.HTTPSConnection(parts.hostname, parts.port or 443,
                                               timeout=15, context=ctx)
            try:
                conn.connect()
                der = conn.sock.getpeercert(binary_form=True)
            finally:
                conn.close()
            if not der:
                raise RuntimeError("未获取到证书")
            return hashlib.sha256(der).hexdigest()

        try:
            fp = wait_for(self, fetch, "正在获取服务器证书…")
        except Exception as e:
            QMessageBox.critical(self, "获取失败", str(e)); return
        if QMessageBox.question(
                self, "确认指纹",
                f"服务器证书指纹:\n{fp}\n\n请对照运维手册确认无误后填入。填入？",
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
        ) == QMessageBox.StandardButton.Yes:
            self.fp.setText(fp)

    def _ok(self):
        u = self.url.text().strip()
        if u:
            parts = urlsplit(u)
            if parts.scheme != "https" or not parts.hostname:
                QMessageBox.warning(self, "地址无效",
                                    "出于安全考虑只允许 https://host:port 形式的服务器地址"
                                    "（不需要同步可留空）。")
                return
        # 指纹：允许带冒号粘贴（openssl 的常见输出），统一去冒号、小写后保存——
        # 否则一个多余的冒号就会让 pinning 永远"不匹配"，且用户看不出原因
        fp = self.fp.text().strip().lower().replace(":", "")
        if fp and not self._FP_RE.match(fp):
            QMessageBox.warning(self, "指纹无效",
                                "证书 SHA-256 指纹应为 64 位十六进制字符"
                                "（可带冒号分隔），或留空表示不校验指纹。")
            return
        self.cfg.update({
            "server_url": u,
            "cert_fingerprint": fp,
            "clipboard_clear_seconds": int(self.clip_clear.value()),
            "auto_lock_minutes": int(self.auto_lock.value()),
            "ui_theme": self.theme_box.currentData() or "system",
        })
        self.accept()


# ============ 主窗口 ============

def _host_of(url: str | None) -> str:
    """记录网址的展示用短主机名（列表副标题用）；解析不了就原样截断。"""
    if not url:
        return ""
    try:
        netloc = urlsplit(url).netloc
    except ValueError:
        netloc = ""
    if netloc:
        return netloc.split("@")[-1].split(":")[0]
    return url[:40]


def _is_http_url(url: str | None) -> bool:
    try:
        parts = urlsplit((url or "").strip())
    except ValueError:
        return False
    return parts.scheme in ("http", "https") and bool(parts.hostname)


def _record_subtitle(rec: dict) -> str:
    if rec.get("type") == "apikey":
        return "API Key"
    parts = [p for p in (rec.get("username"), _host_of(rec.get("url"))) if p]
    return " · ".join(parts) or "网站登录"


def _set_prop(widget, name: str, value) -> None:
    """改动态属性后必须 unpolish/polish，QSS 的 [prop="x"] 选择器才会重新命中。"""
    widget.setProperty(name, value)
    st = widget.style()
    if st is not None:
        st.unpolish(widget)
        st.polish(widget)
    widget.update()


_CN_BUTTONS = {
    QDialogButtonBox.StandardButton.Ok: "确定", QDialogButtonBox.StandardButton.Cancel: "取消",
    QDialogButtonBox.StandardButton.Save: "保存", QDialogButtonBox.StandardButton.Close: "关闭",
    QDialogButtonBox.StandardButton.Yes: "是", QDialogButtonBox.StandardButton.No: "否",
    QDialogButtonBox.StandardButton.Apply: "应用",
}


def _cn_buttons(bb: QDialogButtonBox) -> QDialogButtonBox:
    """QDialogButtonBox 的标准按钮默认显示英文 OK/Cancel（包里没带 Qt 翻译），统一成中文。
    调用方之后仍可按需改单个按钮文字（如"解锁""创建"）。"""
    for std, text in _CN_BUTTONS.items():
        b = bb.button(std)
        if b is not None:
            b.setText(text)
    return bb


class RecordDelegate(QStyledItemDelegate):
    """列表行 = 一张圆角卡片：类型徽标（字形）、标题、副标题（用户名 · 主机名），KEY 类右上角带标签。

    颜色全部取自 theme.tokens()：切换浅/深色主题无需重建列表，下一次重绘即生效。
    """

    ROW_H = 60

    def sizeHint(self, option, index):  # noqa: N802 (Qt 命名)
        w = 240
        vw = self.parent()
        if vw is not None and hasattr(vw, "viewport"):
            w = max(160, vw.viewport().width())
        return QSize(w, self.ROW_H)

    def paint(self, painter, option, index):  # noqa: N802
        rec = index.data(_REC_ROLE) or {}
        t = theme.tokens()
        is_key = rec.get("type") == "apikey"
        selected = bool(option.state & QStyle.StateFlag.State_Selected)
        hovered = bool(option.state & QStyle.StateFlag.State_MouseOver)
        r = option.rect.adjusted(6, 3, -6, 3)
        align_center = Qt.AlignmentFlag.AlignCenter
        align_left_v = Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter
        elide = Qt.TextElideMode.ElideRight
        painter.save()
        painter.setRenderHint(QPainter.RenderHint.Antialiasing, True)
        painter.setRenderHint(QPainter.RenderHint.TextAntialiasing, True)
        bg = t["primary_soft"] if selected else (t["surface2"] if hovered else t["surface"])
        painter.setBrush(QColor(bg))
        painter.setPen(QPen(QColor(t["primary"] if selected else t["border"]), 1))
        painter.drawRoundedRect(r, 8, 8)

        # 徽标：选中时卡片底色已经是 primary_soft，徽标改用 surface 才不"隐身"
        badge = QRect(r.left() + 10, r.center().y() - 17, 34, 34)
        painter.setPen(Qt.PenStyle.NoPen)
        painter.setBrush(QColor(t["surface"] if selected
                               else t["key_soft" if is_key else "primary_soft"]))
        painter.drawRoundedRect(badge, 8, 8)
        painter.setPen(QColor(t["key"] if is_key else t["primary"]))
        f = QFont(theme.MDL2 if theme.has_icons() else theme.UI_FONT)
        f.setPixelSize(15 if theme.has_icons() else 13)
        if not theme.has_icons():
            f.setBold(True)
        painter.setFont(f)
        painter.drawText(badge, align_center,
                         (theme.ICON_KEY if is_key else theme.ICON_SITE)
                         if theme.has_icons() else ("K" if is_key else "W"))

        x = badge.right() + 12
        right = r.right() - (50 if is_key else 10)
        f = QFont(theme.UI_FONT)
        f.setPixelSize(14)
        f.setBold(True)
        painter.setFont(f)
        fm = painter.fontMetrics()
        painter.setPen(QColor(t["text"]))
        title_rect = QRect(x, r.top() + 9, right - x, 20)
        painter.drawText(title_rect, align_left_v,
                         fm.elidedText(rec.get("title") or "", elide, title_rect.width()))
        f.setPixelSize(12)
        f.setBold(False)
        painter.setFont(f)
        fm = painter.fontMetrics()
        painter.setPen(QColor(t["muted"]))
        sub_rect = QRect(x, r.top() + 31, right - x, 18)
        painter.drawText(sub_rect, align_left_v,
                         fm.elidedText(_record_subtitle(rec), elide, sub_rect.width()))
        if is_key:
            tag = QRect(r.right() - 46, r.top() + 12, 36, 16)
            painter.setPen(Qt.PenStyle.NoPen)
            painter.setBrush(QColor(t["surface"] if selected else t["key_soft"]))
            painter.drawRoundedRect(tag, 4, 4)
            f.setPixelSize(10)
            f.setBold(True)
            painter.setFont(f)
            painter.setPen(QColor(t["key"]))
            painter.drawText(tag, align_center, "KEY")
        painter.restore()


class MainWindow(QMainWindow):
    def __init__(self):
        super().__init__()
        self.setWindowTitle(APP_TITLE)
        self.resize(1000, 640)
        self.setMinimumSize(820, 520)
        self.vault: vault_mod.Vault = vault_mod.Vault()
        self.vid: str = ""
        self.vault_pwd: str | None = None
        self._key: bytes | None = None      # 会话内缓存的派生主密钥
        self._salt: bytes | None = None     # 与 _key 配对的 salt
        self.account: str = ""
        self.cfg = storage.load_config()
        self.current_id: str | None = None
        self._last_selected: str | None = None   # 锁定前选中的记录，解锁后还原
        self._secrets: list = []                  # 详情页里"正在明文显示"的 (标签, 值, 按钮)
        self._iconified: list = []                # (控件, 字形, 颜色键)，换主题时重画
        self._detail_icons: list = []            # 详情页里的图标按钮，随详情清空一起丢弃

        self._build_ui()
        self._apply_theme()

        self.clip_timer = QTimer(self); self.clip_timer.setSingleShot(True)
        self.clip_timer.timeout.connect(self._clear_clipboard)
        self._clip_value: str = ""
        # 自动锁定：每 15 秒看一眼全系统空闲时长
        self.idle_timer = QTimer(self); self.idle_timer.setInterval(15000)
        self.idle_timer.timeout.connect(self._check_idle)
        self.idle_timer.start()

    # ---- UI ----
    def _build_ui(self):
        central = QWidget(); self.setCentralWidget(central)
        lay = QVBoxLayout(central)
        lay.setContentsMargins(14, 12, 14, 8); lay.setSpacing(10)
        lay.addWidget(self._build_header())

        # 主体三页：0 = 列表 + 详情；1 = 空态（无记录 / 搜索无结果，通栏）；2 = 已锁定（通栏）
        self._body = QStackedWidget()
        split = QSplitter(Qt.Orientation.Horizontal)
        split.setChildrenCollapsible(False)
        split.addWidget(self._build_list_pane())
        split.addWidget(self._build_detail_pane())
        split.setStretchFactor(0, 2); split.setStretchFactor(1, 3)
        split.setSizes([400, 580])
        self.splitter = split
        self._body.addWidget(split)
        self._body.addWidget(self._build_empty_page())
        self._body.addWidget(self._build_locked_page())
        lay.addWidget(self._body, 1)

        sb = self.statusBar(); sb.setSizeGripEnabled(True)
        self.count_lbl = QLabel("")
        sb.addPermanentWidget(self.count_lbl)
        self._set_status("就绪")

    def _build_header(self) -> QWidget:
        header = QFrame(); header.setObjectName("header")
        hl = QHBoxLayout(header)
        hl.setContentsMargins(12, 10, 12, 10); hl.setSpacing(10)
        self.vault_chip = QLabel(); self.vault_chip.setProperty("chip", True)
        self.sync_chip = QLabel(); self.sync_chip.setProperty("chip", True)
        hl.addWidget(self.vault_chip); hl.addWidget(self.sync_chip)

        self.search = QLineEdit()
        self.search.setPlaceholderText("搜索标题 / 网址 / 用户名")
        self.search.setToolTip("搜索范围：标题、网址、用户名、备注（不搜密码和 API Key）")
        self.search.setClearButtonEnabled(True)
        self.search.setMinimumWidth(240)
        self.search.textChanged.connect(lambda _t: self._refresh_list())
        hl.addWidget(self.search, 1)           # 吃掉芯片与按钮之间的全部余量

        self.add_btn = theme.button("新增", theme.ICON_ADD, tooltip="新增记录 (Ctrl+N)")
        _set_prop(self.add_btn, "primary", True)
        self.add_btn.clicked.connect(self._add)
        self.sync_btn = theme.button("同步", theme.ICON_SYNC, tooltip="推送到服务器 / 从服务器拉取")
        self.sync_btn.clicked.connect(self._sync)
        self.lock_btn = theme.button("锁定", theme.ICON_LOCK, icononly=True,
                                     tooltip="锁定密码库 (Ctrl+L)")
        self.lock_btn.clicked.connect(self._toggle_lock)
        more = theme.button("更多", theme.ICON_MORE, tooltip="更多操作")
        more.setPopupMode(QToolButton.ToolButtonPopupMode.InstantPopup)
        self.more_menu = QMenu(self)
        self._menu_glyphs: list = []
        for entry in (
                ("导入 CSV…", self._import_csv, theme.ICON_DOWNLOAD),
                ("导出 CSV…", self._export_csv, theme.ICON_UPLOAD),
                None,
                ("修改密码库密码…", self._change_vault_pwd, theme.ICON_LOCK),
                ("修改用户密码…", self._change_service_pwd, theme.ICON_USER),
                ("注销云端账户…", self._delete_account, theme.ICON_DELETE),
                None,
                ("打开其他本地库…", self._switch_vault, theme.ICON_VAULT),
                ("新建本地库…", self._new_vault_menu, theme.ICON_ADD),
                ("删除本地库…", self._delete_vault_menu, theme.ICON_DELETE),
                None,
                ("设置…", self._settings, theme.ICON_SETTINGS)):
            if entry is None:
                self.more_menu.addSeparator(); self._menu_glyphs.append(None)
                continue
            text, slot, glyph = entry
            act = QAction(text, self)
            act.triggered.connect(slot)
            self.more_menu.addAction(act)
            self._menu_glyphs.append((act, glyph))
        more.setMenu(self.more_menu)
        self._iconified += [(self.add_btn, theme.ICON_ADD, "on_primary"),
                            (self.sync_btn, theme.ICON_SYNC, "text"),
                            (self.lock_btn, theme.ICON_LOCK, "text"),
                            (more, theme.ICON_MORE, "text")]
        for b in (self.add_btn, self.sync_btn, self.lock_btn, more):
            hl.addWidget(b)
        return header

    def _build_list_pane(self) -> QWidget:
        self.list = QListWidget(); self.list.setObjectName("recordList")
        self.list.setItemDelegate(RecordDelegate(self.list))
        self.list.setUniformItemSizes(True)
        self.list.setVerticalScrollMode(QAbstractItemView.ScrollMode.ScrollPerPixel)
        self.list.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        self.list.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self.list.setMouseTracking(True)      # 卡片悬停态
        self.list.currentItemChanged.connect(self._on_select)
        self.list.itemDoubleClicked.connect(lambda _item: self._edit())

        # 列表内的按键：Enter 编辑、Delete 删除（只在列表有焦点时生效，WidgetShortcut）
        for key, slot in (("Return", self._edit), ("Delete", self._delete)):
            sc = QShortcut(QKeySequence(key), self.list)
            sc.setContext(Qt.ShortcutContext.WidgetShortcut)
            sc.activated.connect(slot)
        # 窗口级快捷键
        for key, slot in (("Ctrl+F", self._focus_search), ("Ctrl+N", self._add),
                          ("Ctrl+L", self._toggle_lock)):
            sc = QShortcut(QKeySequence(key), self)
            sc.activated.connect(slot)
        return self.list

    @staticmethod
    def _hero_page(glyph: str, tone: str) -> tuple[QWidget, QVBoxLayout, QLabel, QLabel]:
        """通栏提示页骨架：大字形 + 标题 + 说明，垂直居中。返回 (页面, 布局, 标题, 说明)。"""
        page = QWidget()
        vl = QVBoxLayout(page); vl.setContentsMargins(24, 24, 24, 24); vl.setSpacing(6)
        vl.addStretch(1)
        g = QLabel(glyph if theme.has_icons() else "")
        g.setProperty("glyph", True); g.setProperty("big", True); g.setProperty("tone", tone)
        g.setAlignment(Qt.AlignmentFlag.AlignCenter)
        t = QLabel(""); t.setProperty("cardtitle", True); t.setAlignment(Qt.AlignmentFlag.AlignCenter)
        h = QLabel(""); h.setProperty("hint", True)
        h.setAlignment(Qt.AlignmentFlag.AlignCenter); h.setWordWrap(True)
        for w in (g, t, h):
            vl.addWidget(w)
        vl.addStretch(1)
        return page, vl, t, h

    def _build_empty_page(self) -> QWidget:
        page, _vl, t, h = self._hero_page(theme.ICON_VAULT, "muted")
        self.empty_title, self.empty_hint = t, h
        return page

    def _build_detail_pane(self) -> QWidget:
        self.right = QStackedWidget()
        self.detail_scroll = QScrollArea()
        self.detail_scroll.setWidgetResizable(True)
        self.detail_scroll.setFrameShape(QFrame.Shape.NoFrame)
        self.detail_card = QWidget(); self.detail_card.setObjectName("detailCard")
        self.detail_lay = QVBoxLayout(self.detail_card)
        self.detail_lay.setContentsMargins(20, 18, 20, 18); self.detail_lay.setSpacing(2)
        self.detail_lay.addStretch(1)
        self.detail_scroll.setWidget(self.detail_card)
        self.right.addWidget(self.detail_scroll)          # 0：记录详情

        page, _vl, t, h = self._hero_page(theme.ICON_INFO, "muted")   # 1：未选中（刷新过程中的过渡态）
        t.setText("选择一条记录")
        h.setText("双击或按 Enter 编辑；每一项右侧的按钮可复制、打开网址。")
        self.right.addWidget(page)
        self.right.setCurrentIndex(1)
        return self.right

    def _build_locked_page(self) -> QWidget:
        page, vl, t, self.lock_reason = self._hero_page(theme.ICON_LOCK, "primary")
        t.setText("密码库已锁定")
        btn_row = QHBoxLayout(); btn_row.addStretch(1)
        unlock_btn = theme.button("解锁", theme.ICON_UNLOCK, tooltip="重新解锁 (Ctrl+L)")
        _set_prop(unlock_btn, "primary", True)
        unlock_btn.clicked.connect(self._toggle_lock)
        self._iconified.append((unlock_btn, theme.ICON_UNLOCK, "on_primary"))
        btn_row.addWidget(unlock_btn); btn_row.addStretch(1)
        hint = QLabel("解锁后回到锁定前的位置。"); hint.setProperty("hint", True)
        hint.setAlignment(Qt.AlignmentFlag.AlignCenter)
        vl.addSpacing(10); vl.addLayout(btn_row); vl.addSpacing(6); vl.addWidget(hint)
        return page

    def _set_status(self, t: str):
        self.statusBar().showMessage(t)

    def _focus_search(self):
        self.search.setFocus()
        self.search.selectAll()

    def _update_chips(self):
        """头部两个状态芯片 + 右下角条数：随解锁/同步/锁定状态刷新。"""
        self.search.setEnabled(self._key is not None)    # 锁定后没有可搜索的明文
        if not self.vid:
            self._set_chip(self.vault_chip, "未打开密码库", "muted")
            self.sync_chip.hide(); self.count_lbl.setText("")
            return
        meta = storage.load_meta(self.vid)
        self._set_chip(self.vault_chip, vault_display(self.vid, meta), "primary")
        self.sync_chip.show()
        if self._key is None:
            self._set_chip(self.sync_chip, "已锁定", "muted")
        elif meta.get("never_uploaded", True):
            self._set_chip(self.sync_chip, "未同步", "warn")
        else:
            self._set_chip(self.sync_chip, "已同步", "muted")
        n = len(self.vault.active_records()) if self._key is not None else None
        self.count_lbl.setText(f"{n} 条记录" if n is not None else "")

    def _set_chip(self, chip: QLabel, text: str, tone: str):
        chip.setText(text)
        _set_prop(chip, "tone", tone)

    def _apply_theme(self):
        """套用主题并重画所有"渲染时固化颜色"的图标（字形图标是像素图，不会自动换色）。"""
        app = QApplication.instance()
        if app is not None:
            theme.apply(app, self.cfg.get("ui_theme", "system"))
        if not theme.has_icons():
            return
        t = theme.tokens()
        for widget, glyph, color_key in self._iconified + self._detail_icons:
            widget.setIcon(theme.icon(glyph, t[color_key]))
        for entry in self._menu_glyphs:
            if entry is not None:
                act, glyph = entry
                act.setIcon(theme.icon(glyph, t["text"]))
        if self.list is not None:
            self.list.viewport().update()

    # ---- 启动流程 ----
    def bootstrap(self) -> bool:
        storage.migrate_legacy_users()
        vaults = storage.list_vaults()
        has_local = len(vaults) > 0
        w = WelcomeDialog(has_local, self, cfg=self.cfg)
        if not w.exec() or not w.choice:
            return False
        if w.choice == "login":
            return self._login_flow()
        if w.choice == "new":
            return self._new_flow()
        if w.choice == "open":
            return self._open_local_flow(vaults)
        return False

    def _open_local_flow(self, vaults: list[dict]) -> bool:
        d = VaultPickerDialog(vaults, self.cfg.get("last_vid", ""), self)
        if not d.exec() or not d.selected:
            return False
        vid = d.selected
        meta = storage.load_meta(vid)
        return self._unlock(vid, meta)

    def _new_flow(self) -> bool:
        d = NewVaultDialog(self)
        if not d.exec() or not d.result:
            return False
        vid, v = storage.create_vault(d.result)
        storage.log_sync(vid, "新建本地密码库")
        return self._unlock(vid, storage.load_meta(vid), preset_pwd=d.result)

    def _login_flow(self) -> bool:
        """登录服务器：step1 账号 → 列出名下历史库挑一份 → step2 密码库密码 → 落地为本地新库。"""
        while True:
            s1 = LoginStep1Dialog(self, self.cfg)
            if not s1.exec() or not s1.result:
                return False
            u = s1.result["username"]; sp = s1.result["service_pwd"]
            client = make_client(self.cfg, u, sp)
            try:
                vaults = wait_for(self, client.list_vaults, "正在登录服务器…")
            except sync.PinError as e:
                QMessageBox.critical(self, "证书指纹不匹配", str(e)); return False
            except sync.AuthError:
                QMessageBox.critical(self, "登录失败", "用户名或用户密码错误。")
                continue
            except sync.SyncError as e:
                QMessageBox.critical(self, "连接失败", str(e)); return False
            if not vaults:
                QMessageBox.critical(self, "云端无库",
                                     "该用户名在服务器上没有密码库。")
                continue
            try:
                kind, chosen = self._cloud_manage_loop(
                    client, {"username": u}, vaults, allow_download=True)
            except sync.PinError as e:
                QMessageBox.critical(self, "证书指纹不匹配", str(e)); return False
            except sync.AuthError:
                QMessageBox.critical(self, "登录失败", "用户名或用户密码错误。")
                continue
            except sync.SyncError as e:
                QMessageBox.critical(self, "连接失败", str(e)); return False
            if kind != "download":
                return False
            try:
                info = wait_for(self, lambda: client.get_vault(chosen),
                                "正在下载云端密码库…")
            except sync.NotFoundError:
                QMessageBox.critical(self, "云端无库", "该份库已不存在，请重试。")
                continue
            except sync.SyncError as e:
                QMessageBox.critical(self, "连接失败", str(e)); return False
            ct = base64.b64decode(info["ciphertext"]) if info.get("ciphertext") else b""
            if not ct:
                QMessageBox.critical(self, "云端为空", "该份库内容为空。")
                continue
            s2 = LoginStep2Dialog(u, info, self)
            if not s2.exec() or not s2.result:
                return False
            vp = s2.result
            try:
                plain = crypto.decrypt_vault(ct, vp)
            except UnlockError:
                if QMessageBox.question(
                        self, "密码库密码错误",
                        "密码库密码不对，要重试吗？",
                        QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                ) != QMessageBox.StandardButton.Yes:
                    return False
                continue
            v = vault_mod.Vault.from_json(plain)
            # 落地为一个全新的本地库：去除属主(username)与上传时间，不与任何账号绑定
            vid = storage.next_vid()
            storage.write_vault_bytes(vid, ct)
            storage.save_meta(vid, {
                "vid": vid,
                "pwd_time": v.pwd_time,
                "modified_at": sync.now_ms(),
                "label": v.label,
                "never_uploaded": False,
                "last_account": u,
                "record_count": len(v.active_records()),
                "created_at": sync.now_ms(),
            })
            # 凭据只在"这次同步真的成功"之后才写库：失败路径留在上面 return 掉了
            self._store_or_warn(u, sp, bool(self.cfg.get("remember_service_pwd")))
            storage.log_sync(vid, f"登录拉取 ok @{u} 云端#{pick.selected_vid}")
            return self._unlock(vid, storage.load_meta(vid), preset_pwd=vp)

    def _unlock(self, vid: str, meta: dict, preset_pwd: str | None = None,
                *, select_id: str | None = None) -> bool:
        if preset_pwd is None:
            d = UnlockDialog(vid, meta, self)
            if not d.exec() or d.password is None:
                return False
            pwd = d.password
        else:
            pwd = preset_pwd
        try:
            v, key, salt = storage.load_vault_ex(vid, pwd)
        except UnlockError as e:
            # 密码错误时 crypto 不给原因（防信息泄露）；库文件缺失时 storage 给出明确说明
            QMessageBox.critical(self, "解锁失败",
                                 str(e).strip() or "密码库密码错误或数据已损坏。")
            return False
        # 换库/重新解锁前清掉上一次复制的内容（只清我们自己写入的）
        self.clip_timer.stop()
        self._clear_clipboard()
        self.vid = vid
        self.vault_pwd = pwd
        self.vault = v
        self._key = key
        self._salt = salt
        self.account = meta.get("last_account") or ""
        self.cfg["last_vid"] = vid
        storage.save_config(self.cfg)
        self._refresh_list(select_id=select_id or self._last_selected)
        self._refresh_header(meta)
        pending = "" if not meta.get("never_uploaded", True) else " · 有未同步的修改"
        self._set_status(
            f"已解锁 · {len(v.active_records())} 条 · label={v.label or '—'}{pending}")
        return True

    def _refresh_header(self, meta: dict | None = None):
        """标题栏 / 头部芯片统一刷新（拉取、改密、同步后也要更新）。"""
        if not self.vid:
            self.setWindowTitle(APP_TITLE)
            self._update_chips()
            return
        if meta is None:
            meta = storage.load_meta(self.vid)
        self.setWindowTitle(f"{APP_TITLE} · {vault_display(self.vid, meta)}")
        self._update_chips()

    def _switch_vault(self):
        """切换到另一个本地库（需重新解锁目标库）。取消/失败时保持当前库不动。"""
        if QMessageBox.question(
                self, "切换本地库",
                "切换到其他本地库需要先解锁目标库。继续？",
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
        ) != QMessageBox.StandardButton.Yes:
            return
        if not self._open_local_flow(storage.list_vaults()):
            self._set_status("已取消切换，仍停留在当前库")

    def _new_vault_menu(self):
        if QMessageBox.question(
                self, "新建本地库",
                "新建一个本地库并切换过去？当前库保持原样（不会丢失）。",
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
        ) != QMessageBox.StandardButton.Yes:
            return
        if not self._new_flow():
            self._set_status("已取消新建，仍停留在当前库")

    def _delete_vault_menu(self):
        vaults = storage.list_vaults()
        if not vaults:
            QMessageBox.information(self, "无本地库", "当前没有可删除的本地库。"); return
        d = VaultPickerDialog(vaults, self.cfg.get("last_vid", ""), self)
        d.setWindowTitle("选择要删除的本地库")
        if not d.exec() or not d.selected:
            return
        vid = d.selected
        meta = storage.load_meta(vid)
        warn = ""
        if meta.get("never_uploaded"):
            warn = "\n\n⚠ 该库有【未推送到服务器】的修改，删除后无法恢复！"
        if QMessageBox.warning(
                self, "删除本地库",
                f"将永久删除本地库 #{vid}（{meta.get('label') or '无标签'}），"
                f"含 {meta.get('record_count', 0)} 条记录。\n"
                f"此操作只删本机文件，不影响云端账号/云端库。{warn}\n\n确定删除？",
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                QMessageBox.StandardButton.No,
        ) != QMessageBox.StandardButton.Yes:
            return
        storage.delete_vault(vid)
        if vid == self.cfg.get("last_vid"):
            self.cfg.pop("last_vid", None)
            storage.save_config(self.cfg)
        if vid == self.vid:
            # 删的是当前解锁库 → 清会话并回首页
            self._clear_session()
            if not self.bootstrap():
                self.close()
        else:
            self._set_status(f"已删除本地库 #{vid}")

    def _clear_session(self):
        self.vid = ""
        self.vault_pwd = None
        self._key = None
        self._salt = None
        self.vault = vault_mod.Vault()
        self.account = ""
        self.current_id = None
        self._last_selected = None
        self.clip_timer.stop()
        self._clear_clipboard()
        self.search.clear()
        self.list.clear()
        self._clear_detail()
        self.right.setCurrentIndex(1)
        self.empty_title.setText("还没有打开密码库")
        self.empty_hint.setText("从首页打开或新建一个本地库；多设备使用可从服务器拉取。")
        self._body.setCurrentIndex(1)
        self._refresh_header()

    # ---- 锁定 ----
    def _toggle_lock(self):
        """锁定按钮 / Ctrl+L：未锁则锁，已锁则弹解锁。"""
        if self._key is not None:
            self._lock()
        elif self.vid:
            self._unlock(self.vid, storage.load_meta(self.vid))

    def _lock(self, reason: str = "") -> None:
        """锁定 = 把会话里的明文全部清掉：主密钥、密码库密码、内存中的记录、详情页。

        解锁后回到原位置（_last_selected）；磁盘上什么都不动。
        """
        if not self.vid or self._key is None:
            return
        self._last_selected = self.current_id
        self.clip_timer.stop()
        self._clear_clipboard()
        self._key = None
        self._salt = None
        self.vault_pwd = None
        self.vault = vault_mod.Vault()          # 内存里的明文记录整体丢弃
        self.current_id = None
        self.list.clear()
        self._clear_detail()
        self.lock_reason.setText(reason)
        self._body.setCurrentIndex(2)
        self._refresh_header()
        self._set_status("已锁定")

    def _check_idle(self):
        minutes = int(self.cfg.get("auto_lock_minutes", 10) or 0)
        if minutes <= 0 or self._key is None:
            return
        if clipsec.idle_ms() < minutes * 60 * 1000:
            return
        # 超时安全优先：不能因用户留着一个编辑弹窗（里面可能正亮着明文密码）就
        # 永远不自动锁。先拒绝/关闭所有模态框与弹出框（其 exec()/回调按"取消"收尾，
        # 不会把未保存编辑写进空库），再清空主窗会话与详情页。
        popups = {w for w in (QApplication.activeModalWidget(),
                              QApplication.activePopupWidget()) if w is not None}
        for w in QApplication.topLevelWidgets():
            try:
                if w is not self and (w.isModal() or bool(w.windowFlags() & Qt.WindowType.Popup)):
                    popups.add(w)
            except Exception:
                pass
        for w in list(popups):
            try:
                if hasattr(w, "reject"):
                    w.reject()
                else:
                    w.close()
            except Exception:
                try:
                    w.close()
                except Exception:
                    pass
        self._lock(f"连续 {minutes} 分钟没有键盘鼠标操作，已自动锁定。")

    def _require_unlock(self) -> bool:
        """所有会动到库的操作的入口守卫：未解锁则先引导解锁。"""
        if self.vid and self._key is not None:
            return True
        if self.vid:
            self._toggle_lock()
        else:
            QMessageBox.information(self, "未打开密码库", "请先打开一个本地库。")
        return bool(self.vid) and self._key is not None

    def changeEvent(self, event):  # noqa: N802
        # 窗口一失焦就把明文重新遮住：切走窗口去别处粘贴时，详情页不该一直亮着密码
        if event.type() == QEvent.Type.WindowDeactivate:
            # 只重新遮罩、保留跟踪条目：否则用户切回重新点"显示"（若条目被清）或
            # 二次失焦时会失去跟踪。这里显式保留列表，下次失焦仍能遮罩。
            self._mask_all(clear=False)
        super().changeEvent(event)

    # ---- 列表 ----
    def _refresh_list(self, select_id: str | None = None):
        keep = select_id or self.current_id   # 必须在 clear() 之前取（clear 会触发选中置空）
        self.list.clear()
        kw = self.search.text().strip()
        recs = self.vault.search(kw) if kw else self.vault.active_records()
        for r in recs:
            item = QListWidgetItem()
            item.setData(Qt.ItemDataRole.UserRole, r["id"])
            item.setData(_REC_ROLE, r)
            self.list.addItem(item)
        row = next((i for i, r in enumerate(recs) if r["id"] == keep), -1)
        if row < 0 and recs:
            row = 0
        if recs:
            self._body.setCurrentIndex(0)
            self.list.setCurrentRow(row)
        else:
            self.current_id = None
            self._clear_detail()
            self.right.setCurrentIndex(1)
            # 空态通栏显示：空库与"搜索无结果"是两件事，文案必须分开
            if kw:
                self.empty_title.setText(f"没有找到匹配「{kw}」的记录")
                self.empty_hint.setText("换个关键词试试。搜索范围：标题 / 网址 / 用户名 / 备注。")
            else:
                self.empty_title.setText("还没有记录")
                self.empty_hint.setText("点击右上角「新增」或按 Ctrl+N 添加第一条。")
            self._body.setCurrentIndex(1)
        self._update_chips()

    def _on_select(self, cur, _prev):
        if cur is None:
            self.current_id = None
            self._clear_detail()
            self.right.setCurrentIndex(1)
            return
        rid = cur.data(Qt.ItemDataRole.UserRole)
        self.current_id = rid
        rec = self.vault.get(rid)
        if not rec:
            return
        self._render_detail(rec)

    def _clear_detail(self):
        """清空详情页。旧控件先 hide() 再 deleteLater()：deleteLater 要等控制权回到事件循环
        才真正销毁，期间它仍是可见子控件，会和新字段叠在一起（快速切换记录时出现重影）。"""
        self._mask_all()
        self._detail_icons.clear()
        while self.detail_lay.count():
            it = self.detail_lay.takeAt(0)
            w = it.widget()
            if w is not None:
                w.hide()
                w.setParent(None)
                w.deleteLater()

    def _mask_all(self, *, clear: bool = True):
        """把详情页秘密字段全部恢复遮罩。

        clear=False（窗口失焦）保留跟踪列表，确保"重新点显示 → 再次失焦"仍能遮住；
        clear=True（切换记录/清空详情，旧控件即将销毁）同时清空跟踪列表。
        """
        for val, _value, btn in list(self._secrets):
            try:
                btn.setChecked(False)
                val.setText(MASK)
                btn.setText("显示")
            except RuntimeError:
                pass    # 控件已被 Qt 销毁时由随后的 clear 清理
        if clear:
            self._secrets.clear()

    def _render_detail(self, rec: dict):
        self._clear_detail()

        is_key = rec.get("type") == "apikey"
        head = QHBoxLayout(); head.setSpacing(12)
        glyph = QLabel(theme.ICON_KEY if is_key else theme.ICON_SITE)
        glyph.setProperty("glyph", True)
        _set_prop(glyph, "tone", "key" if is_key else "primary")
        glyph.setAlignment(Qt.AlignmentFlag.AlignCenter)
        glyph.setFixedWidth(32)
        title = QLabel(rec.get("title") or "")
        title.setProperty("cardtitle", True); title.setWordWrap(True)
        title.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        head.addWidget(glyph); head.addWidget(title, 1)
        edit_btn = theme.button("编辑", theme.ICON_EDIT, tooltip="编辑这条记录 (Enter)")
        edit_btn.clicked.connect(self._edit)
        del_btn = theme.button("删除", theme.ICON_DELETE, tooltip="删除这条记录 (Delete)")
        _set_prop(del_btn, "danger", True)
        del_btn.clicked.connect(self._delete)
        self._detail_icons += [(edit_btn, theme.ICON_EDIT, "text"),
                               (del_btn, theme.ICON_DELETE, "danger")]
        head.addWidget(edit_btn); head.addWidget(del_btn)

        w = QWidget(); w.setLayout(head)
        self.detail_lay.addWidget(w)
        line = QFrame(); line.setFrameShape(QFrame.Shape.HLine); line.setFrameShadow(QFrame.Shadow.Plain)
        line.setStyleSheet(f"color: {theme.tokens()['border']};")   # 分隔线颜色随主题（QSS 未覆盖 QFrame 线色）
        self.detail_lay.addWidget(line)

        if is_key:
            self.detail_lay.addWidget(self._field_row("API Key", rec.get("apikey"), secret=True))
        else:
            self.detail_lay.addWidget(self._field_row("网址", rec.get("url"), openable=True))
            self.detail_lay.addWidget(self._field_row("用户名", rec.get("username")))
            self.detail_lay.addWidget(self._field_row("密码", rec.get("password"), secret=True))
        self.detail_lay.addWidget(self._field_row("备注", rec.get("note")))
        self.detail_lay.addSpacing(6)
        self.detail_lay.addStretch(1)          # 内容顶对齐，余量留给底部
        self.right.setCurrentIndex(0)

    def _field_row(self, label: str, value: str | None, *, secret: bool = False,
                   openable: bool = False) -> QWidget:
        w = QWidget()
        h = QHBoxLayout(w); h.setContentsMargins(0, 3, 0, 3); h.setSpacing(8)
        lab = QLabel(label); lab.setProperty("fieldlabel", True); lab.setFixedWidth(64)
        lab.setAlignment(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignTop)
        lab.setContentsMargins(0, 8, 0, 0)
        val = QLabel(); val.setProperty("value", True); val.setWordWrap(True)
        val.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse
                                    | Qt.TextInteractionFlag.TextSelectableByKeyboard)
        h.addWidget(lab); h.addWidget(val, 1)
        value = value or ""
        if secret:
            val.setText(MASK)
            eye = theme.button("显示"); _set_prop(eye, "link", True)
            eye.setCheckable(True)

            def _toggle(on: bool, v=val, s=value, b=eye):
                v.setText(s if on else MASK)
                b.setText("隐藏" if on else "显示")
            eye.toggled.connect(_toggle)
            h.addWidget(eye)
            self._secrets.append((val, value, eye))
        else:
            val.setText(value if value else "—")
        if value:
            cp = theme.button("复制", theme.ICON_COPY, tooltip=f"复制{label}")
            cp.clicked.connect(lambda _checked=False, s=value, what=label: self._copy_value(s, what))
            self._detail_icons.append((cp, theme.ICON_COPY, "text"))
            h.addWidget(cp)
        if openable and _is_http_url(value):
            op = theme.button("打开", theme.ICON_OPEN, tooltip="用默认浏览器打开")
            op.clicked.connect(lambda _checked=False, s=value: self._open_url(s))
            self._detail_icons.append((op, theme.ICON_OPEN, "text"))
            h.addWidget(op)
        return w

    # ---- CRUD ----
    def _add(self):
        if not self._require_unlock():
            return
        d = RecordDialog(self)
        if d.exec() and d.result_record:
            r = d.result_record
            rid = self.vault.add(type=r["type"], title=r["title"], url=r["url"],
                                 username=r["username"], password=r["password"],
                                 apikey=r["apikey"], note=r["note"])
            if self._save_local():
                self._refresh_list(select_id=rid)   # 新增后选中新记录，而不是永远跳回第一条

    def _edit(self):
        if not self._require_unlock():
            return
        if not self.current_id:
            return
        rec = self.vault.get(self.current_id)
        if not rec:
            return
        d = RecordDialog(self, dict(rec))
        if d.exec() and d.result_record:
            self.vault.update(self.current_id, **d.result_record)
            if self._save_local():
                self._refresh_list(select_id=self.current_id)

    def _delete(self):
        if not self._require_unlock():
            return
        if not self.current_id:
            return
        rec = self.vault.get(self.current_id)
        if not rec:
            return
        row = self.list.currentRow()
        if QMessageBox.question(
                self, "删除记录", f"确定删除「{rec['title']}」？",
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                QMessageBox.StandardButton.No,
        ) != QMessageBox.StandardButton.Yes:
            return
        self.vault.delete(self.current_id)
        if self._save_local():
            self._refresh_list()
            # 选中落到原位置的那条（原来就是最后一条则落到新的最后一条）
            if self.list.count():
                self.list.setCurrentRow(min(row, self.list.count() - 1))

    def _save_local(self) -> bool:
        if self._key is None or self._salt is None:
            QMessageBox.warning(self, "会话已锁定", "请先解锁密码库再保存。")
            return False
        try:
            storage.save_vault(self.vid, self.vault, never_uploaded=True,
                               key=self._key, salt=self._salt)
        except OSError as e:
            QMessageBox.critical(self, "保存失败",
                                 f"写入本地库失败，本次修改尚未落盘：\n{e}")
            self._set_status("保存失败")
            return False
        self._update_chips()
        self._set_status(f"已保存 · {len(self.vault.active_records())} 条 · 未同步")
        return True

    # ---- 复制 ----
    def _copy_value(self, val: str, what: str = ""):
        if not val:
            self._set_status("没有可复制的内容"); return
        QGuiApplication.clipboard().setText(val)
        # 打上"不进 Win+V 历史 / 不上云"标记（失败静默：复制本身已经成功）
        clipsec.exclude_clipboard()
        self._clip_value = val
        secs = int(self.cfg.get("clipboard_clear_seconds", 30))
        if secs > 0:
            self.clip_timer.start(secs * 1000)
            self._set_status(f"已复制{(' ' + what) if what else ''}，{secs} 秒后自动清空剪贴板")
        else:
            self._set_status(f"已复制{(' ' + what) if what else ''}")

    def _clear_clipboard(self):
        """只清本应用刚写入的内容；用户后来复制的东西不动。"""
        if not self._clip_value:
            return
        cb = QGuiApplication.clipboard()
        if cb.text() == self._clip_value:
            cb.clear()
        self._clip_value = ""

    def _open_url(self, url: str):
        if not theme.open_external(url):
            self._set_status("只允许打开 http / https 网址")

    def closeEvent(self, event):  # noqa: N802
        self.clip_timer.stop()
        self._clear_clipboard()
        # 审计报告 C3：退出时取消排队任务、不等待在途网络调用（daemon 线程随后终止）
        _EXEC.shutdown(wait=False, cancel_futures=True)
        super().closeEvent(event)

    # ---- 同步 ----
    def _sync(self):
        if not self._require_unlock():
            return
        meta = storage.load_meta(self.vid)
        prefill = meta.get("last_account") or ""
        d = SyncDialog(self.cfg, prefill, self)
        if not d.exec() or not d.result:
            return
        r = d.result
        client = make_client(self.cfg, r["username"], r["service_pwd"])
        self._set_status("处理中…")
        try:
            if r["mode"] == "register":
                self._do_register(client, r)
            elif r["mode"] == "pull":
                self._do_pull(client, r)
            elif r["mode"] == "manage":
                self._do_manage(client, r)
            else:
                self._do_push(client, r)
        except sync.PinError as e:
            self._set_status("证书校验失败")
            QMessageBox.critical(self, "证书指纹不匹配", str(e))
        except sync.AuthError as e:
            self._set_status("认证失败")
            QMessageBox.critical(self, "用户名或用户密码错误", str(e))
        except sync.UsernameTakenError as e:
            self._set_status("注册失败")
            QMessageBox.critical(self, "用户名已被占用", str(e))
        except sync.ContactTakenError as e:
            self._set_status("注册失败")
            QMessageBox.critical(self, "联系方式已被绑定", str(e))
        except sync.NotFoundError as e:
            self._set_status("云端无库")
            QMessageBox.information(self, "云端无密码库", str(e))
        except sync.SyncError as e:
            self._set_status("同步失败")
            QMessageBox.critical(self, "同步失败", str(e))

    def _store_or_warn(self, username: str, service_pwd: str, remember: bool) -> None:
        """记住/清除"用户密码"到系统凭据库，失败必须让用户看见。

        实现方式：remember=True 走 keyring.set_password（Windows 凭据管理器，
        按 (SERVICE=PwdMgr, username) 存），False 走 delete_password。
        关键点：keyring 层任何异常都被 keyring_store 吞成 False/None（它不能
        决定 UI 行为），而"记住密码"静默失效会让用户下次登录才发现，所以这里
        是唯一检查返回值的地方——只提示，绝不把密码本身写进状态栏或日志。
        """
        if not remember:
            keyring_store.delete_service_pwd(username)
            return
        if not keyring_store.save_service_pwd(username, service_pwd):
            self._set_status("注意：用户密码未能写入系统凭据库，下次需手动输入")

    def _remember_service_pwd(self, r: dict):
        """同步/注册成功后才落盘凭据与开关：登录失败不会把输错的密码记进凭据库。"""
        self._store_or_warn(r["username"], r["service_pwd"], bool(r["remember"]))
        self.cfg["remember_service_pwd"] = bool(r["remember"])
        storage.save_config(self.cfg)

    def _do_register(self, client: sync.SyncClient, r: dict):
        """仅创建服务器账号（云端零份库），不上传本地密码库。"""
        wait_for(self, lambda: client.register(
            service_pwd=r["service_pwd"], email=r["email"], phone=r["phone"]),
            "正在注册…")
        storage.log_sync(self.vid, f"注册账号 ok @{r['username']}（云端零份库，待推送）")
        self._remember_service_pwd(r)
        meta = storage.load_meta(self.vid)
        meta["last_account"] = r["username"]
        storage.save_meta(self.vid, meta)
        self.account = r["username"]
        self._refresh_header(meta)
        self._set_status("注册成功 · 请登录并『推送』本地库")
        QMessageBox.information(
            self, "注册成功",
            "账号已在服务器创建（云端目前零份库，未上传你的密码库）。\n\n"
            "下一步：再次打开『同步』→ 点『登录』→ 选『推送』，"
            "即可把当前本地库上传（服务器只存密文，每推送多一份历史）。")

    def _do_push(self, client: sync.SyncClient, r: dict):
        if self._key is None or self._salt is None:
            raise sync.SyncError("会话密钥缺失，请重新解锁密码库")
        blob = crypto.encrypt_with_key(self.vault.to_json(), self._key, self._salt)
        ct_b64 = base64.b64encode(blob).decode("ascii")
        resp = wait_for(self, lambda: client.put_vault(
            pwd_time=self.vault.pwd_time,
            label=self.vault.label,
            ciphertext_b64=ct_b64), "正在推送密码库…")
        storage.log_sync(self.vid,
                         f"推送 ok @{r['username']} 云端#{resp['vid']} "
                         f"保留{resp['kept']}份 sha={resp['ciphertext_sha256'][:12]}")
        self.vault.modified_at = int(resp["upload_time"])
        meta = storage.load_meta(self.vid)
        meta["last_account"] = r["username"]     # 只有推送成功后才记录账号
        storage.save_meta(self.vid, meta)
        storage.save_vault(self.vid, self.vault, never_uploaded=False,
                           key=self._key, salt=self._salt)
        self._remember_service_pwd(r)
        self.account = r["username"]
        self._refresh_header(meta)
        self._set_status(
            f"推送成功 · 云端新增第 {resp['vid']} 份（现保留 {resp['kept']}/5 份）")

    def _do_manage(self, client: sync.SyncClient, r: dict):
        """同步对话框『管理云端密码库』：只删除/清空，不拉取（规范 §8.2-5）。"""
        vaults = wait_for(self, client.list_vaults, "正在获取云端库列表…")
        if not vaults:
            QMessageBox.information(self, "云端为空", "该账号在云端还没有密码库。")
            self._set_status("云端无数据")
            return
        self._cloud_manage_loop(client, r, vaults, allow_download=False)

    def _mark_cloud_latest_removed(self, username: str) -> None:
        """规范 §8.2-5：云端已不含本地最近一次推送的状态（删了最新一份或清空）→
        本地标回 never_uploaded，状态芯片显示"未同步"，提醒重新推送。

        只在"本次登录账号 == 本地库 last_account"时联动；只动这一个字段。
        """
        if not self.vid or not username:
            return
        meta = storage.load_meta(self.vid)
        if meta.get("last_account") != username or meta.get("never_uploaded"):
            return
        meta["never_uploaded"] = True
        storage.save_meta(self.vid, meta)
        self._refresh_header(meta)
        self._set_status("云端最新一份已删除 · 本地库需重新推送")

    def _cloud_manage_loop(self, client: sync.SyncClient, r: dict, vaults: list[dict],
                           *, allow_download: bool) -> tuple[str, int | None]:
        """云端库对话框循环（规范 §8.2-5）：删除/清空后刷新列表重开，直到用户挑了一份
        要下载或关闭。返回 ("download", vid) 或 ("cancel", None)。

        删除/清空只动云端，每次都二次确认。认证/证书/其它网络异常原样抛给调用方
        （_sync 或 _login_flow 已有统一的错误提示）。
        """
        yes = QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No
        while True:
            pick = ServerVaultPickerDialog(vaults, self, allow_download=allow_download)
            pick.exec()
            act = pick.action
            if act is None:
                return "cancel", None
            if act == "download":
                return "download", pick.selected_vid
            removed_latest = False
            try:
                if act == "delete":
                    entry = next((v for v in vaults if v.get("vid") == pick.delete_vid), None)
                    shown = server_vault_display(entry) if entry else f"云端 #{pick.delete_vid}"
                    if QMessageBox.question(
                            self, "删除云端密码库",
                            f"确定删除这一份云端密码库？\n\n{shown}\n\n"
                            "删除后不可恢复。云端其它份、账号和本地密码库都不受影响。",
                            yes, QMessageBox.StandardButton.No) != QMessageBox.StandardButton.Yes:
                        continue
                    resp = wait_for(self, lambda: client.delete_vault(pick.delete_vid),
                                    "正在删除云端密码库…")
                    removed_latest = bool(vaults) and vaults[0].get("vid") == pick.delete_vid
                    if self.vid:
                        storage.log_sync(self.vid, f"删除云端份 @{r['username']} "
                                         f"云端#{pick.delete_vid} 剩余{resp.get('kept')}份")
                    self._set_status(f"已删除云端第 {pick.delete_vid} 份"
                                     f"（剩余 {resp.get('kept')} 份）")
                else:
                    if QMessageBox.question(
                            self, "清空云端密码库",
                            f"确定删除该账号在云端的全部 {len(vaults)} 份密码库？\n\n"
                            "账号会保留，之后仍可推送；删除后不可恢复。本地密码库不受影响。",
                            yes, QMessageBox.StandardButton.No) != QMessageBox.StandardButton.Yes:
                        continue
                    resp = wait_for(self, client.clear_vaults, "正在清空云端密码库…")
                    removed_latest = bool(vaults)
                    if self.vid:
                        storage.log_sync(self.vid, f"清空云端份 @{r['username']} "
                                         f"删除{resp.get('deleted')}份")
                    self._set_status(f"云端已清空（删除 {resp.get('deleted')} 份），账号保留")
            except sync.ServerTooOldError:
                QMessageBox.information(
                    self, "服务器不支持",
                    "当前服务器版本过旧，暂不支持删除云端密码库。\n"
                    "请先升级服务器端（v2.8.5 及以上）。")
                return "cancel", None
            except sync.NotFoundError:
                QMessageBox.information(self, "云端无该份",
                                        "这一份已经不在云端了（可能刚被删除）。")
            if removed_latest:
                self._mark_cloud_latest_removed(r["username"])
            vaults = wait_for(self, client.list_vaults, "正在刷新云端库列表…")
            if not vaults:
                QMessageBox.information(self, "云端已空", "该账号在云端已没有密码库。")
                return "cancel", None

    def _do_pull(self, client: sync.SyncClient, r: dict):
        vaults = wait_for(self, client.list_vaults, "正在获取云端库列表…")
        if not vaults:
            QMessageBox.information(
                self, "云端为空",
                "该账号在云端还没有密码库。请先用『推送』上传。")
            self._set_status("云端无数据")
            return
        kind, chosen = self._cloud_manage_loop(client, r, vaults, allow_download=True)
        if kind != "download":
            self._set_status("已取消"); return
        try:
            info = wait_for(self, lambda: client.get_vault(chosen),
                            "正在下载云端密码库…")
        except sync.NotFoundError:
            QMessageBox.information(self, "云端无该库", "该份库已不存在，请重试。")
            self._set_status("已取消"); return
        ct = base64.b64decode(info["ciphertext"]) if info.get("ciphertext") else b""
        if not ct:
            QMessageBox.information(self, "云端为空", "该份库内容为空。")
            self._set_status("云端无数据")
            return
        meta = storage.load_meta(self.vid)
        if meta.get("never_uploaded"):
            if QMessageBox.question(
                    self, "本地有未推送修改",
                    "本地尚未推送到服务器的修改会被<b>覆盖丢失</b>。确定拉取？",
                    QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                    QMessageBox.StandardButton.No,
            ) != QMessageBox.StandardButton.Yes:
                self._set_status("已取消"); return
        try:
            plain, key, salt = crypto.open_vault(ct, self.vault_pwd)
        except UnlockError:
            vp, ok = QInputDialog.getText(
                self, "云端密码库密码",
                "云端库无法用当前密码库密码解开，请输入云端库对应的密码库密码：",
                QLineEdit.EchoMode.Password)
            if not ok:
                self._set_status("已取消"); return
            try:
                plain, key, salt = crypto.open_vault(ct, vp)
            except UnlockError:
                QMessageBox.critical(self, "解锁失败", "云端密码库密码错误。")
                self._set_status("拉取失败"); return
            self.vault_pwd = vp
        new_v = vault_mod.Vault.from_json(plain)
        # 覆盖前留一份 .bak，并原子落盘（避免写一半崩溃导致整库损坏）
        storage.backup_vault(self.vid)
        storage.write_vault_bytes(self.vid, ct)
        meta.update({"pwd_time": new_v.pwd_time,
                     "modified_at": sync.now_ms(),
                     "label": new_v.label,
                     "never_uploaded": False,
                     "record_count": len(new_v.active_records()),
                     "last_account": r["username"]})
        storage.save_meta(self.vid, meta)
        self.vault = new_v
        self.account = r["username"]
        self._key, self._salt = key, salt
        self._refresh_list()
        self._refresh_header(meta)
        storage.log_sync(self.vid, f"拉取 ok @{r['username']} 云端#{pick.selected_vid}")
        self._remember_service_pwd(r)
        self._set_status(f"拉取成功 · {len(new_v.active_records())} 条")

    # ---- 改密 ----
    def _change_vault_pwd(self):
        if not self._require_unlock():
            return
        d = ChangeVaultPwdDialog(self)
        if not d.exec() or not d.result:
            return
        old, new = d.result
        try:
            storage.load_vault(self.vid, old)
        except UnlockError as e:
            QMessageBox.critical(self, "失败", str(e).strip() or "旧密码库密码错误。")
            return
        if not self._export_before_pwd_change():
            return
        now = sync.now_ms()
        if _date_str(now) != _date_str(self.vault.pwd_time):
            new_label = today_label("改密")
        else:
            new_label = self.vault.label or today_label("初始")
        # 审计新1/Q2 同源：写盘成功前内存只进"暂态"——写盘抛错（磁盘满/占用/
        # 权限）时必须还原，否则内存带着新 pwd_time/label，下次 persist() 会把
        # 假时间戳写盘推云，§5.3 的跨天判断也被污染。
        # 桌面路径在 UI 线程同步执行（Argon2 会冻界面约 1 秒）——这正是本路径
        # 没有安卓 R1 那种并发写窗口的原因，若将来改异步必须同时引入
        # "写盘只在 UI 线程"的约束（见安卓 changeVaultPwd）。
        old_pwd_time, old_label = self.vault.pwd_time, self.vault.label
        old_modified = self.vault.modified_at
        self.vault.pwd_time = now
        self.vault.label = new_label
        self.vault.touch()
        try:
            # 改密 = 新 salt + 新 key；旧 key 立即丢弃
            salt = crypto.new_salt()
            key = crypto.derive_key(new, salt, crypto.ARGON_M, crypto.ARGON_T,
                                    crypto.ARGON_P)
            storage.save_vault(self.vid, self.vault, never_uploaded=True,
                               key=key, salt=salt)
        except Exception as e:
            self.vault.pwd_time, self.vault.label = old_pwd_time, old_label
            self.vault.modified_at = old_modified
            self._refresh_header()
            QMessageBox.critical(self, "失败", f"写入失败，已还原内存状态：{e}")
            return
        self._key, self._salt = key, salt
        self.vault_pwd = new
        self._refresh_header()
        storage.log_sync(self.vid, f"改密码库密码 label={new_label} (未同步)")
        self._set_status(f"密码库密码已修改 · label={new_label} · 待同步")

    def _export_before_pwd_change(self) -> bool:
        """规范 §12.3：改密前必须成功导出一份明文 CSV，取消/失败即中止。"""
        default = f"pwdmgr_before_pwd_change_{time.strftime('%Y%m%d_%H%M%S')}.csv"
        path, _ = QFileDialog.getSaveFileName(
            self, "改密前导出明文备份（必须）", default, "CSV 文件 (*.csv)")
        if not path:
            QMessageBox.information(
                self, "已取消改密",
                "规范要求改密码库密码前先导出一份备份；未导出，已中止改密。")
            return False
        try:
            storage.export_csv(self.vault, path)
        except OSError as e:
            QMessageBox.critical(self, "备份失败", f"导出失败，已中止改密：\n{e}")
            return False
        QMessageBox.information(self, "备份完成",
                                f"已导出到：\n{path}\n\n接下来修改密码库密码。")
        return True

    def _change_service_pwd(self):
        if not self._require_unlock():
            return
        meta = storage.load_meta(self.vid)
        d = ChangeServicePwdDialog(self.cfg, meta.get("last_account") or "", self)
        if not d.exec() or not d.result:
            return
        r = d.result
        client = make_client(self.cfg, r["username"], r["old"])
        try:
            wait_for(self, lambda: client.change_service_pwd(r["new"]),
                     "正在修改用户密码…")
        except sync.AuthError:
            QMessageBox.critical(self, "失败", "旧用户密码错误。"); return
        except sync.SyncError as e:
            QMessageBox.critical(self, "失败", str(e)); return
        # 服务器已改成功才动本地凭据：否则凭据库里留的是旧密码，下次自动填充
        # 会拿旧密码去登录，报错还看不出原因
        self._store_or_warn(r["username"], r["new"],
                            bool(self.cfg.get("remember_service_pwd")))
        storage.log_sync(self.vid, "改用户密码")
        QMessageBox.information(self, "完成", "用户密码已修改。")

    def _delete_account(self):
        if not self._require_unlock():
            return
        meta = storage.load_meta(self.vid)
        if not meta.get("last_account"):
            QMessageBox.information(self, "无账号",
                                    "本库尚未同步过任何账号，无需注销云端账户。")
            return
        if QMessageBox.warning(
                self, "危险：注销云端账户",
                f"云端账户 {meta['last_account']} + 其云端密码库将被永久删除，本地库保留。\n\n"
                "确定继续？",
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                QMessageBox.StandardButton.No,
        ) != QMessageBox.StandardButton.Yes:
            return
        d = ConfirmAccountDialog(self.cfg, meta["last_account"], self)
        if not d.exec() or not d.result:
            return
        r = d.result
        client = make_client(self.cfg, r["username"], r["old"])
        try:
            wait_for(self, client.delete_account, "正在注销云端账户…")
        except sync.SyncError as e:
            QMessageBox.critical(self, "失败", str(e)); return
        keyring_store.delete_service_pwd(r["username"])
        storage.log_sync(self.vid, f"云端账户已注销 @{r['username']}")
        meta = storage.load_meta(self.vid)
        meta["never_uploaded"] = True
        storage.save_meta(self.vid, meta)
        self._refresh_header(meta)
        QMessageBox.information(self, "完成",
                                "云端账户已注销。本地库保留，可重新注册。")

    # ---- 设置 ----
    def _settings(self):
        d = SettingsDialog(self.cfg, self)
        if d.exec():
            storage.save_config(self.cfg)
            self._apply_theme()
            self._refresh_header()
            self._set_status("设置已保存")

    # ---- CSV ----
    def _import_csv(self):
        if not self._require_unlock():
            return
        cols = ",".join(storage.CSV_COLUMNS)
        if QMessageBox.warning(
                self, "导入 CSV",
                "从 CSV 文件导入记录到当前本地库。\n\n"
                f"⚠ 严格格式校验，<b>不符合格式的导入会整批失败</b>（一条都不会写入）：\n"
                f"· 第一行必须是列名，至少包含 type、title；标准表头：\n  {cols}\n"
                "· type 只能是 login 或 apikey；title 必填；apikey 行的 apikey 必填。\n\n"
                "确定选择文件？",
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                QMessageBox.StandardButton.Yes,
        ) != QMessageBox.StandardButton.Yes:
            return
        path, _ = QFileDialog.getOpenFileName(self, "导入 CSV", "", "CSV 文件 (*.csv)")
        if not path:
            return
        try:
            records = storage.import_csv(path)
        except storage.CsvFormatError as e:
            QMessageBox.critical(self, "导入失败（格式不符）",
                                 f"{e}\n\n未导入任何记录。")
            self._set_status("CSV 导入失败 · 格式不符")
            return
        if not records:
            QMessageBox.information(self, "无数据", "文件符合格式，但没有任何数据行。")
            self._set_status("CSV 无数据行")
            return
        if QMessageBox.question(
                self, "确认导入",
                f"校验通过：{len(records)} 行符合格式。\n"
                "将以<b>新增</b>方式导入当前本地库（不会覆盖已有记录）。\n"
                "导入后会自动合并<b>完全相同</b>的重复条目——包括 CSV 内部的重复，"
                "以及与库内既有记录完全相同的行。继续？",
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
        ) != QMessageBox.StandardButton.Yes:
            self._set_status("已取消")
            return
        for r in records:
            self.vault.add(type=r["type"], title=r["title"], url=r["url"],
                           username=r["username"], password=r["password"],
                           apikey=r["apikey"], note=r["note"])
        # 导入完成后自动去重：业务字段完全相同的记录只留一条（含 CSV 内部重复
        # 与 CSV 与库内已有记录撞车两种情况），避免一次导入翻倍出重复项
        removed = self.vault.dedupe()
        if not self._save_local():
            return
        self._refresh_list()
        status = f"已导入 {len(records)} 条"
        msg = f"已导入 {len(records)} 条记录"
        if removed:
            status += f" · 去重 {removed}"
            msg += f"，自动去重 {removed} 条完全重复项"
        self._set_status(status + " · 未同步")
        QMessageBox.information(self, "导入成功",
                                f"{msg}。请记得点『同步』推送。")

    def _export_csv(self):
        if not self._require_unlock():
            return
        n = len(self.vault.active_records())
        if n == 0:
            QMessageBox.information(self, "无数据", "当前没有可导出的记录。"); return
        if QMessageBox.warning(
                self, "导出明文警告",
                f"将导出 {n} 条记录为 CSV，其中包含<b>明文密码/API Key</b>。\n"
                "导出文件不受加密保护，请用后及时安全删除。\n\n确定继续？",
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                QMessageBox.StandardButton.No,
        ) != QMessageBox.StandardButton.Yes:
            return
        default = f"pwdmgr_export_{time.strftime('%Y%m%d_%H%M%S')}.csv"
        path, _ = QFileDialog.getSaveFileName(self, "导出 CSV", default, "CSV 文件 (*.csv)")
        if not path:
            return
        try:
            real = storage.export_csv(self.vault, path)
            QMessageBox.information(self, "已导出",
                                    f"已导出到：\n{real}\n\n请妥善保管并及时删除该明文文件。")
        except OSError as e:
            QMessageBox.critical(self, "导出失败", str(e))


def _date_str(ms: int) -> str:
    # 与 label 的生成保持一致，用本地日期（不能用 gmtime，UTC+8 凌晨会判错"跨天"）
    return time.strftime("%Y-%m-%d", time.localtime(ms / 1000))


def main():
    missing = []
    try:
        import keyring  # noqa
    except Exception:
        missing.append("keyring")
    # 打包版首次运行：把旧 %APPDATA%\PwdMgr 数据迁到 exe 同目录（便携模式）
    storage.migrate_appdata_to_portable()
    # 高 DPI 必须在 QApplication 构造前开启（Qt5 默认不缩放，150%/200% 下界面极小）
    theme.prepare_high_dpi()
    app = QApplication(sys.argv)
    app.setApplicationName(APP_TITLE)
    theme.apply(app, storage.load_config().get("ui_theme", "system"))
    app_icon = theme.icon(theme.ICON_LOCK, theme.tokens()["primary"])
    if app_icon is not None:
        app.setWindowIcon(app_icon)
    # 审计报告 C1：单实例锁——两个进程写同一个 vault.enc 会互相覆盖/损坏
    import tempfile as _tf
    _single = QLockFile(os.path.join(_tf.gettempdir(), "PwdMgr.single.lock"))
    if not _single.tryLock(100):
        QMessageBox.warning(None, "已在运行",
                            "密码管理器已经在运行（托盘或另一窗口）。")
        return 0
    if missing:
        QMessageBox.warning(None, "缺少依赖",
                             f"未安装：{', '.join(missing)}。凭据记忆功能不可用。")
    w = MainWindow()
    if not w.bootstrap():
        return 0
    w.show()
    return app.exec()


if __name__ == "__main__":
    sys.exit(main())

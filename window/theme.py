"""桌面端界面主题（v2.8.4）：配色令牌 + QSS 生成 + 图标工具。

设计要点：
- 一套令牌（LIGHT / DARK）同时描述浅色/深色两套配色，QSS 由令牌经 string.Template
  生成——新增控件样式只改 QSS 模板一处，两套主题自动同步。令牌名与安卓
  res/values/colors.xml 一一对应，两端换色只改这两处。
- 基底样式固定为 Fusion：Qt5/Qt6 打包版外观一致；Windows 原生样式会忽略一部分
  QSS，且 Win10/Win11 表现不同。调色板（QPalette）与 QSS 取自同一组令牌，
  这样未被 QSS 覆盖到的细节（禁用态、占位符、工具提示）配色也一致。
- 按钮语义靠动态属性表达：primary（主操作）/ danger（破坏性）/ link（文字链）/
  icononly（纯图标）。QSS 选择器形如 QPushButton[primary="true"], QToolButton[primary="true"]，与配色解耦。
- 图标用 Windows 10/11 自带的 "Segoe MDL2 Assets" 字形字体（不随包带图片资源，
  任意 DPI 都清晰）；字体缺失时 icon() 返回 None，调用方退化为纯文字按钮。
  字形码已逐一目视核对（glyphs.png 对照表）。
"""
from __future__ import annotations

import os
import sys
import tempfile
from string import Template
from urllib.parse import urlsplit

try:
    from PyQt6.QtCore import Qt, QPoint, QUrl
    from PyQt6.QtGui import (QColor, QDesktopServices, QFont, QFontDatabase, QIcon, QPainter,
                             QPalette, QPen, QPixmap, QPolygon)
    from PyQt6.QtWidgets import QApplication, QStyleFactory, QToolButton
except ImportError:
    from PyQt5.QtCore import Qt, QPoint, QUrl
    from PyQt5.QtGui import (QColor, QDesktopServices, QFont, QFontDatabase, QIcon, QPainter,
                             QPalette, QPen, QPixmap, QPolygon)
    from PyQt5.QtWidgets import QApplication, QStyleFactory, QToolButton

# ---- 图标字形（Segoe MDL2 Assets）----
MDL2 = "Segoe MDL2 Assets"
ICON_ADD = "\uE710"
ICON_EDIT = "\uE70F"
ICON_DELETE = "\uE74D"
ICON_SYNC = "\uE895"
ICON_DOWNLOAD = "\uE896"
ICON_UPLOAD = "\uE898"
ICON_SETTINGS = "\uE713"
ICON_COPY = "\uE8C8"
ICON_LOCK = "\uE72E"
ICON_UNLOCK = "\uE785"
ICON_SEARCH = "\uE721"
ICON_SITE = "\uE774"     # 网站登录类记录
ICON_KEY = "\uE8D7"      # API Key 类记录（E807 是个极小的"迷你"字形，不可用）
ICON_USER = "\uE77B"
ICON_INFO = "\uE946"
ICON_VAULT = "\uE8A6"    # 带挂锁的文档 = 加密的本地库文件（E8B7 只是普通文档）
ICON_MORE = "\uE712"     # "⋯" 更多菜单
ICON_OPEN = "\uE8A7"     # 打开网址（"在新窗口打开"的方框+外向箭头；E8A5 是普通文档）

UI_FONT = "Microsoft YaHei UI"

# ---- 配色令牌 ----
# 主色深青绿：区别于系统/浏览器的蓝紫主色，让"这是密码管理器的窗口"一眼可辨；
# 紫色只给 API Key 类记录（与"网站登录"的青绿形成语义对比），红色只给危险操作。
LIGHT = {
    "window": "#F3F5F7", "surface": "#FFFFFF", "surface2": "#E8EDF1",
    "border": "#DCE2E8", "text": "#1A202C", "muted": "#66727F",
    "primary": "#0E7C7B", "on_primary": "#FFFFFF", "primary_hover": "#0B6B6A",
    "primary_pressed": "#095A59", "primary_soft": "#D8EFED",
    "key": "#6D28D9", "key_soft": "#EDE9FE",
    "danger": "#D3382C", "danger_soft": "#FBE9E7",
    "warn": "#A86200", "warn_soft": "#FFF0D6",
    "disabled": "#9AA5B1", "highlight": "#0E7C7B", "on_highlight": "#FFFFFF",
}
DARK = {
    "window": "#15181C", "surface": "#1E2329", "surface2": "#28303A",
    "border": "#343D48", "text": "#E4E9EE", "muted": "#98A3AF",
    "primary": "#2DD4BF", "on_primary": "#06302C", "primary_hover": "#5EEAD4",
    "primary_pressed": "#22B8A6", "primary_soft": "#133B38",
    "key": "#A78BFA", "key_soft": "#2C2350",
    "danger": "#F0716A", "danger_soft": "#3A1F1E",
    "warn": "#E3A33A", "warn_soft": "#3A2C12",
    "disabled": "#6B7683", "highlight": "#0E7C7B", "on_highlight": "#FFFFFF",
}

_current: dict = dict(LIGHT)
_icons_checked: bool | None = None
_icons_available: bool = False


def tokens() -> dict:
    """当前生效的配色令牌（委托/自绘控件取色用，避免硬编码颜色）。"""
    return _current


def is_system_dark() -> bool:
    """Windows：读注册表 AppsUseLightTheme（0 = 深色）。读不到一律按浅色。"""
    if not sys.platform.startswith("win"):
        return False
    try:
        import winreg
        k = winreg.OpenKey(winreg.HKEY_CURRENT_USER,
                           r"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize")
        try:
            v, _t = winreg.QueryValueEx(k, "AppsUseLightTheme")
            return int(v) == 0
        finally:
            winreg.CloseKey(k)
    except Exception:
        return False


def resolve_mode(mode: str) -> str:
    return "dark" if (mode == "dark" or (mode == "system" and is_system_dark())) else "light"


QSS = Template("""
QWidget { color: $text; }
QMainWindow, QDialog, QMessageBox, QInputDialog, QProgressDialog { background: $window; }
QLabel { background: transparent; }
QLabel[hint="true"], QLabel[muted="true"] { color: $muted; }
QLabel[hint="true"] { font-size: 9pt; }
QLabel[cardtitle="true"] { font-size: 15pt; font-weight: 600; }
QLabel[herotitle="true"] { font-size: 20pt; font-weight: 700; }
QLabel[fieldlabel="true"] { color: $muted; font-size: 9pt; }
QLabel[value="true"] {
    background: $surface; border: 1px solid $border; border-radius: 6px; padding: 6px 10px; }
QLabel[value="true"][bare="true"] { background: transparent; border: 1px solid transparent; padding: 6px 2px; }
QLabel[chip="true"] { border-radius: 10px; padding: 3px 10px; font-size: 9pt; font-weight: 600; }
QLabel[chip="true"][tone="primary"] { background: $primary_soft; color: $primary; }
QLabel[chip="true"][tone="warn"] { background: $warn_soft; color: $warn; }
QLabel[chip="true"][tone="muted"] { background: $surface2; color: $muted; }
QLabel[chip="true"][tone="key"] { background: $key_soft; color: $key; }
QLabel[glyph="true"] { font-family: "Segoe MDL2 Assets"; font-size: 13pt; background: transparent; }
QLabel[glyph="true"][big="true"] { font-size: 40pt; }
QLabel[glyph="true"][tone="primary"] { color: $primary; }
QLabel[glyph="true"][tone="muted"] { color: $muted; }

QLineEdit, QTextEdit, QPlainTextEdit, QComboBox, QSpinBox {
    background: $surface; border: 1px solid $border; border-radius: 6px; padding: 5px 8px;
    selection-background-color: $primary; selection-color: $on_primary; }
QLineEdit { min-height: 20px; }
QLineEdit:focus, QTextEdit:focus, QPlainTextEdit:focus, QComboBox:focus, QSpinBox:focus {
    border: 1px solid $primary; }
QLineEdit:disabled, QTextEdit:disabled, QPlainTextEdit:disabled {
    color: $disabled; background: $surface2; }
/* 箭头是运行期生成的小 PNG（_arrow_urls）：QSS 画不了矢量，Fusion 的原生按钮又和扁平边框不搭 */
QComboBox { padding-right: 26px; }
QComboBox::drop-down { subcontrol-origin: padding; subcontrol-position: center right;
    width: 26px; border: none; background: transparent; }
QComboBox::down-arrow { image: url("$arrow_down"); width: 12px; height: 12px; }
QComboBox QAbstractItemView::item { min-height: 26px; padding: 0 6px; border-radius: 4px; }
QComboBox QAbstractItemView {
    background: $surface; border: 1px solid $border; padding: 4px; outline: 0;
    selection-background-color: $primary; selection-color: $on_primary; }
QSpinBox { padding-right: 24px; }
QSpinBox::up-button { subcontrol-origin: border; subcontrol-position: top right;
    width: 20px; border: none; background: transparent; margin: 3px 3px 0 0; }
QSpinBox::down-button { subcontrol-origin: border; subcontrol-position: bottom right;
    width: 20px; border: none; background: transparent; margin: 0 3px 3px 0; }
QSpinBox::up-arrow { image: url("$arrow_up"); width: 12px; height: 12px; }
QSpinBox::down-arrow { image: url("$arrow_dn"); width: 12px; height: 12px; }

QPushButton, QToolButton {
    background: $surface; border: 1px solid $border; border-radius: 6px;
    padding: 5px 14px; min-height: 20px; qproperty-iconSize: 18px 18px; }
QPushButton:hover, QToolButton:hover { background: $surface2; border-color: $muted; }
QPushButton:pressed, QToolButton:pressed { background: $border; }
QPushButton:focus, QToolButton:focus { border-color: $primary; }
QPushButton:disabled, QToolButton:disabled { color: $disabled; background: $surface2; }
QPushButton[primary="true"], QToolButton[primary="true"] {
    background: $primary; color: $on_primary; border: 1px solid $primary; font-weight: 600; }
QPushButton[primary="true"]:hover, QToolButton[primary="true"]:hover { background: $primary_hover; border-color: $primary_hover; }
QPushButton[primary="true"]:pressed, QToolButton[primary="true"]:pressed { background: $primary_pressed; border-color: $primary_pressed; }
QPushButton[primary="true"]:disabled, QToolButton[primary="true"]:disabled { background: $border; border-color: $border; color: $disabled; }
QPushButton[danger="true"], QToolButton[danger="true"] { color: $danger; border-color: $danger; }
QPushButton[danger="true"]:hover, QToolButton[danger="true"]:hover { background: $danger_soft; border-color: $danger; }
QPushButton[link="true"], QToolButton[link="true"] {
    background: transparent; border: 1px solid transparent; color: $primary; padding: 4px 8px; }
QPushButton[link="true"]:hover, QToolButton[link="true"]:hover { background: $primary_soft; }
QToolButton[icononly="true"] { padding: 6px; background: transparent; border: 1px solid transparent; }
QToolButton[icononly="true"]:hover { background: $surface2; border-color: $border; }
QToolButton::menu-indicator { image: none; width: 0px; }
QDialogButtonBox QPushButton { min-width: 76px; }

QListWidget, QListView, QTreeWidget, QTableView {
    background: $surface; border: 1px solid $border; border-radius: 8px; padding: 4px; }
/* 记录列表：每行是委托自绘的卡片，列表本体透明、不留内边距 */
QListWidget#recordList { background: transparent; border: none; padding: 0; outline: 0; }
QListWidget#recordList::item { border: none; background: transparent; padding: 0; margin: 0; }
QListWidget#recordList::item:selected { background: transparent; color: $text; }
QListWidget#recordList::item:hover { background: transparent; }

QTabWidget::pane { border: 1px solid $border; border-radius: 6px; background: $surface; top: -1px; }
QTabBar::tab {
    background: transparent; color: $muted; padding: 8px 18px; margin-right: 4px;
    border: none; border-bottom: 2px solid transparent; }
QTabBar::tab:selected { color: $primary; border-bottom: 2px solid $primary; font-weight: 600; }
QTabBar::tab:hover { color: $text; }
QCheckBox, QRadioButton { spacing: 8px; background: transparent; }

QMenuBar { background: $window; padding: 2px; }
QMenuBar::item { padding: 5px 10px; border-radius: 4px; background: transparent; }
QMenuBar::item:selected { background: $surface2; }
QMenu { background: $surface; border: 1px solid $border; border-radius: 8px; padding: 6px; icon-size: 16px; }
QMenu::item { padding: 6px 28px 6px 12px; border-radius: 4px; }
QMenu::item:selected { background: $primary_soft; color: $text; }
QMenu::item:disabled { color: $disabled; }
QMenu::separator { height: 1px; background: $border; margin: 6px 4px; }
QStatusBar { background: $window; border-top: 1px solid $border; color: $muted; }
QStatusBar::item { border: none; }
QStatusBar QLabel { color: $muted; padding: 3px 8px; }

QScrollBar:vertical { background: transparent; width: 10px; margin: 2px; }
QScrollBar::handle:vertical { background: $border; border-radius: 3px; min-height: 32px; }
QScrollBar::handle:vertical:hover { background: $muted; }
QScrollBar:horizontal { background: transparent; height: 10px; margin: 2px; }
QScrollBar::handle:horizontal { background: $border; border-radius: 3px; min-width: 32px; }
QScrollBar::add-line, QScrollBar::sub-line { background: none; border: none; width: 0; height: 0; }
QScrollBar::add-page, QScrollBar::sub-page { background: none; }

QProgressDialog { background: $surface; border: 1px solid $border; border-radius: 8px; }
QProgressDialog QLabel { color: $text; padding: 14px 18px 6px; }
QProgressDialog QProgressBar { border: none; background: transparent; margin: 0 18px 14px; max-height: 4px; }
QProgressBar::chunk { background: $primary; border-radius: 2px; }
QToolTip { background: $surface; color: $text; border: 1px solid $border; padding: 6px 8px; }

QFrame[card="true"] { background: $surface; border: 1px solid $border; border-radius: 8px; }
QFrame#header { background: $surface; border: 1px solid $border; border-radius: 8px; }
QScrollArea, QStackedWidget, QSplitter { background: transparent; border: none; }
QScrollArea > QWidget > QWidget { background: transparent; }
QWidget#detailCard { background: $surface; border: 1px solid $border; border-radius: 8px; }
QSplitter::handle { background: transparent; width: 8px; height: 8px; }
QFrame[choice="true"] { background: $surface; border: 1px solid $border; border-radius: 8px; }
QFrame[choice="true"]:hover { background: $primary_soft; border-color: $primary; }
QFrame[choice="true"][primary="true"] { border: 1px solid $primary; }
QFrame[choice="true"][off="true"] { background: $window; border-color: $border; }
""")


def _palette(t: dict) -> QPalette:
    """由令牌生成 Fusion 调色板：与 QSS 同源，覆盖 QSS 没写到的角色。"""
    group, role_ = QPalette.ColorGroup, QPalette.ColorRole   # 两种绑定都有这两个嵌套枚举
    p = QPalette()
    c = lambda k: QColor(t[k])  # noqa: E731
    for role, key in ((role_.Window, "window"), (role_.WindowText, "text"),
                      (role_.Base, "surface"), (role_.AlternateBase, "window"),
                      (role_.Text, "text"), (role_.Button, "surface"),
                      (role_.ButtonText, "text"), (role_.Highlight, "highlight"),
                      (role_.HighlightedText, "on_highlight"),
                      (role_.ToolTipBase, "surface"), (role_.ToolTipText, "text"),
                      (role_.Mid, "border"), (role_.Dark, "muted"), (role_.Light, "surface")):
        p.setColor(group.Normal, role, c(key))
        p.setColor(group.Inactive, role, c(key))
    # 禁用态：统一用 disabled 令牌，避免 Fusion 默认灰与主题不搭
    for role in (role_.Text, role_.ButtonText, role_.WindowText):
        p.setColor(group.Disabled, role, c("disabled"))
    p.setColor(group.Disabled, role_.Base, c("surface2"))
    p.setColor(group.Disabled, role_.Button, c("surface2"))
    p.setColor(group.Disabled, role_.Window, c("window"))
    p.setColor(group.Disabled, role_.Mid, c("border"))
    return p


def _font_families() -> list:
    """系统字体族列表。Qt6 的 QFontDatabase.families 是静态方法，Qt5 必须先建实例。"""
    try:
        return list(QFontDatabase.families())
    except TypeError:
        return list(QFontDatabase().families())


def has_icons() -> bool:
    """MDL2 字形字体是否可用（进程内只查一次；QFontDatabase 在 QApplication 前调用会崩）。"""
    global _icons_checked, _icons_available
    if not _icons_checked:
        app = QApplication.instance()
        _icons_available = bool(app) and MDL2 in _font_families()
        _icons_checked = True
    return _icons_available


def icon(glyph: str, color: str | None = None) -> QIcon | None:
    """把一个 MDL2 字形渲染成 2x 图标（36px 画布、28px 字形），QIcon 按需缩放。字体缺失返回 None。

    不要给 QPixmap 设 devicePixelRatio：Qt5 下 painter 用逻辑坐标、而 rect() 返回物理像素，
    以 rect() 居中绘制会把字形画到画布外，只剩左上角一小块。
    """
    if not has_icons():
        return None
    px = QPixmap(36, 36)
    px.fill(Qt.GlobalColor.transparent)
    p = QPainter(px)
    p.setRenderHint(QPainter.RenderHint.Antialiasing)
    p.setRenderHint(QPainter.RenderHint.TextAntialiasing)
    f = QFont(MDL2)
    f.setPixelSize(28)
    p.setFont(f)
    p.setPen(QColor(color or _current["text"]))
    p.drawText(px.rect(), Qt.AlignmentFlag.AlignCenter, glyph)
    p.end()
    return QIcon(px)


def button(text: str, glyph: str | None = None, *, tooltip: str = "",
           icononly: bool = False, color: str | None = None):
    """造一个工具按钮：有图标字体时"图标+文字"（icononly 则纯图标），没有则纯文字。

    QToolButton 默认只显示图标，所以这里必须显式指定 ToolButtonStyle。
    颜色跟随主题：图标默认用当前令牌的 text 色，主色按钮（白字）由调用方传 color。
    """
    b = QToolButton()
    b.setText(text)
    has_glyph = bool(glyph) and has_icons()
    if has_glyph:
        b.setIcon(icon(glyph, color))
    if icononly or not text:
        b.setToolButtonStyle(Qt.ToolButtonStyle.ToolButtonIconOnly)
    elif has_glyph:
        b.setToolButtonStyle(Qt.ToolButtonStyle.ToolButtonTextBesideIcon)
    else:
        b.setToolButtonStyle(Qt.ToolButtonStyle.ToolButtonTextOnly)
    if icononly:
        b.setProperty("icononly", True)
    b.setToolTip(tooltip or text)
    b.setCursor(Qt.CursorShape.PointingHandCursor)
    return b


def _arrow_urls(color: str) -> dict:
    """把下拉 / 步进箭头画成 12px 的小 PNG 供 QSS 的 url() 引用（QSS 不支持矢量箭头）。

    文件名带颜色：换主题时生成新文件而不是覆盖旧文件——Qt 可能缓存已加载的图片。
    生成失败（临时目录不可写等）时返回空串，箭头不显示，但控件仍可用。
    """
    empty = {"arrow_down": "", "arrow_up": "", "arrow_dn": ""}
    d = os.path.join(tempfile.gettempdir(), "PwdMgrTheme")
    try:
        os.makedirs(d, exist_ok=True)
    except OSError:
        return empty
    out = {}
    for name, pts, kind in (("arrow_down", [(2, 4), (6, 8), (10, 4)], "chevron"),
                            ("arrow_up", [(2, 8), (10, 8), (6, 3)], "fill"),
                            ("arrow_dn", [(2, 4), (10, 4), (6, 9)], "fill")):
        pm = QPixmap(12, 12)
        pm.fill(Qt.GlobalColor.transparent)
        p = QPainter(pm)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        col = QColor(color)
        if kind == "chevron":
            pen = QPen(col, 1.6)
            pen.setCapStyle(Qt.PenCapStyle.RoundCap); pen.setJoinStyle(Qt.PenJoinStyle.RoundJoin)
            p.setPen(pen)
            p.drawLine(pts[0][0], pts[0][1], pts[1][0], pts[1][1])
            p.drawLine(pts[1][0], pts[1][1], pts[2][0], pts[2][1])
        else:
            p.setPen(Qt.PenStyle.NoPen); p.setBrush(col)
            p.drawPolygon(QPolygon([QPoint(x, y) for x, y in pts]))
        p.end()
        path = os.path.join(d, f"{name}_{color.lstrip('#')}.png")
        if not pm.save(path, "PNG"):
            return empty
        out[name] = path.replace(os.sep, "/")
    return out


def apply(app: QApplication, mode: str = "system") -> None:
    """套用主题：解析 mode（system/light/dark）→ 令牌 → 调色板 + QSS。可在运行期反复调用。

    切换主题后，已创建窗口里用旧令牌颜色渲染的图标会过时——调用方应重建带图标的
    控件（见 app.MainWindow._apply_theme）。
    """
    global _current
    _current = dict(DARK if resolve_mode(mode) == "dark" else LIGHT)
    try:
        app.setStyle(QStyleFactory.create("Fusion"))
    except Exception:
        pass
    # 没装微软雅黑（如精简版系统/非中文 Windows）就退回系统默认字体，避免整窗变成方框
    f = QFont(UI_FONT if UI_FONT in _font_families() else "")
    f.setPointSize(10)
    app.setFont(f)
    app.setPalette(_palette(_current))
    app.setStyleSheet(QSS.safe_substitute({**_current, **_arrow_urls(_current["muted"])}))


def prepare_high_dpi() -> None:
    """QApplication 构造**之前**调用：Qt5 默认不开高 DPI 缩放（4K/150% 下界面极小），
    Qt6 恒开，故逐项 try。PassThrough 让 125%/150% 这类分数缩放按真实比例渲染。"""
    for attr in ("AA_EnableHighDpiScaling", "AA_UseHighDpiPixmaps"):
        a = getattr(Qt, attr, None)
        if a is not None:
            QApplication.setAttribute(a, True)
    try:
        QApplication.setHighDpiScaleFactorRoundingPolicy(
            Qt.HighDpiScaleFactorRoundingPolicy.PassThrough)
    except Exception:
        pass


def open_external(url: str) -> bool:
    """用系统默认浏览器打开网址；只允许 http/https，其余协议（file/javascript 等）一律拒绝。

    网址来自用户录入的记录，属于不可信输入：不校验 scheme 就交给系统，
    file:// 会打开本地资源、ms-*:/search: 之类协议会唤起其它程序。
    """
    u = (url or "").strip()
    try:
        parts = urlsplit(u)
    except ValueError:
        return False
    if parts.scheme not in ("http", "https") or not parts.hostname:
        return False
    return bool(QDesktopServices.openUrl(QUrl(u)))

"""统一的 Qt 绑定选择层：app.py 与 theme.py 必须都从这里导入 Qt 类。

- 与打包口径一致：优先 PyQt5（requirements.txt / spec 均固定 PyQt5）；
  只有未安装 PyQt5、仅安装 PyQt6 时才回退 PyQt6。
- 同时安装两版时也只选同一套（PyQt5），避免 app 用 PyQt5 而 theme 用 PyQt6
  把 QFont/QPalette 等跨绑定对象塞给另一个 QApplication 抛 TypeError。
- Qt 版本差异收口在此处：QAction 在 Qt5 属 QtWidgets、Qt6 属 QtGui；
  QShortcut 在 Qt5 属 QtWidgets、Qt6 属 QtGui（曾误放进 Qt6.QtWidgets）。
"""
from __future__ import annotations

import os
import sys

if getattr(sys, "frozen", False):
    # windowed 打包模式下 Qt 平台插件路径可能解析失败，显式指向包内目录
    for _pp in (
        os.path.join(getattr(sys, "_MEIPASS", ""), "PyQt5", "Qt5", "plugins", "platforms"),
        os.path.join(getattr(sys, "_MEIPASS", ""), "PyQt5", "Qt", "plugins", "platforms"),
        os.path.join(getattr(sys, "_MEIPASS", ""), "PyQt6", "Qt6", "plugins", "platforms"),
    ):
        if os.path.isdir(_pp):
            os.environ.setdefault("QT_QPA_PLATFORM_PLUGIN_PATH", _pp)
            break

def _qt_plugins_dir(pkg_name: str, qt_subdir: str) -> str:
    import importlib
    pkg = importlib.import_module(pkg_name)
    return os.path.join(os.path.dirname(os.path.abspath(pkg.__file__)), qt_subdir, "plugins")


def _ensure_unicode_plugin_paths(plugins_root: str) -> None:
    """PyQt5 的 QLibraryInfo 内置前缀经过窄字符转换，安装路径含中文时变成
    E:/?????/...，QApplication 随即报 "no Qt platform plugin could be initialized"。
    这里用 Python 的真实 Unicode 文件系统路径显式 setLibraryPaths（UTF-16 QString）。"""
    paths = []
    if os.path.isdir(plugins_root):
        paths.append(plugins_root)
    for p in QCoreApplication.libraryPaths():
        if p not in paths and os.path.isdir(p):
            paths.append(p)
    if paths:
        QCoreApplication.setLibraryPaths(paths)


try:
    from PyQt5.QtCore import (QCoreApplication, QEvent, QLockFile, QPoint, QRect, QSize, Qt,
                              QTimer, QUrl, pyqtSignal)
    from PyQt5.QtGui import (QBrush, QColor, QDesktopServices, QFont, QFontDatabase,
                             QGuiApplication, QIcon, QKeySequence, QPainter, QPalette,
                             QPen, QPixmap, QPolygon)
    from PyQt5.QtWidgets import (
        QAbstractItemView, QAction, QApplication, QCheckBox, QComboBox, QDialog,
        QDialogButtonBox, QFileDialog, QFormLayout, QFrame, QHBoxLayout, QInputDialog,
        QLabel, QLineEdit, QListWidget, QListWidgetItem, QMainWindow, QMenu, QMessageBox,
        QProgressDialog, QPushButton, QScrollArea, QShortcut, QSpinBox, QSplitter,
        QStackedWidget, QStyle, QStyledItemDelegate, QStyleFactory, QTabWidget, QTextEdit,
        QToolButton, QVBoxLayout, QWidget,
    )
    QT_BINDING = "PyQt5"
    _ensure_unicode_plugin_paths(_qt_plugins_dir("PyQt5", "Qt5"))
except ImportError as _qt5_err:
    try:
        from PyQt6.QtCore import (QCoreApplication, QEvent, QLockFile, QPoint, QRect, QSize, Qt,
                                  QTimer, QUrl, pyqtSignal)
        from PyQt6.QtGui import (QAction, QBrush, QColor, QDesktopServices, QFont,
                                 QFontDatabase, QGuiApplication, QIcon, QKeySequence,
                                 QPainter, QPalette, QPen, QPixmap, QPolygon, QShortcut)
        from PyQt6.QtWidgets import (
            QAbstractItemView, QApplication, QCheckBox, QComboBox, QDialog,
            QDialogButtonBox, QFileDialog, QFormLayout, QFrame, QHBoxLayout, QInputDialog,
            QLabel, QLineEdit, QListWidget, QListWidgetItem, QMainWindow, QMenu, QMessageBox,
            QProgressDialog, QPushButton, QScrollArea, QSpinBox, QSplitter, QStackedWidget,
            QStyle, QStyledItemDelegate, QStyleFactory, QTabWidget, QTextEdit, QToolButton,
            QVBoxLayout, QWidget,
        )
        QT_BINDING = "PyQt6"
        _ensure_unicode_plugin_paths(_qt_plugins_dir("PyQt6", "Qt6"))
    except ImportError as _qt6_err:
        raise ImportError(
            "未找到可用的 Qt 绑定：请执行 pip install -r requirements.txt（PyQt5），"
            "或安装 PyQt6"
        ) from _qt6_err

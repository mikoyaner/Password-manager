# 密码管理器 · 电脑端（Windows / PyQt5）

本地端到端加密的密码管理器桌面端。数据用密码库密码在本机加密后存 `vault.enc`，
可经自建服务器与其他设备同步（服务器只存密文与用户密码 verifier）。

## 运行

**双击 `启动.bat`**（优先使用本目录 `.venv`，否则用系统 `python`）。

或手动创建虚拟环境运行：

```bash
python -m venv .venv
.venv\Scripts\python.exe -m pip install -r requirements.txt
.venv\Scripts\python.exe app.py
```

- 默认依赖与打包口径均为 **PyQt5**（`requirements.txt`：`PyQt5>=5.15,<6`）。
- 只装 PyQt6 的环境也能从源码运行：`qt_compat.py` 在找不到 PyQt5 时回退 PyQt6；
  `app.py` 与 `theme.py` 统一从 `qt_compat` 导入，不会混用两套绑定。
- 建议用独立 venv 运行，避免与其它 Python 发行版自带 Qt 库发生 DLL 冲突。

## 功能

- 本地库按 vid 编号，与服务器账号解耦：打开本地库 / 新建本地库 / 从服务器拉取
- 两类记录：网站登录（标题/网址/用户名/密码）、API Key（标题/key/备注）
- 搜索、新增、编辑、删除（软删除墓碑）、CSV 导出与导入（明文导出前二次确认）
- 内置密码生成器；复制密码不进 Win+V 历史、不上云，按设置自动清空剪贴板
- 浅色 / 深色 / 跟随系统主题；无键鼠操作默认 10 分钟自动锁定（有弹窗到点也锁）
- 窗口失焦自动遮罩密码/API Key；服务器同步为整库多版本（云端每账号保留最新 5 份，可删除指定一份或一键清空、账号保留）

## 数据位置

- 打包版 `密码管理器.exe`：便携模式，数据在 exe 同目录 `vaults\<vid>\` 与 `config.json`。
- 源码运行：`%APPDATA%\PwdMgr\vaults\<vid>\{vault.enc,meta.json,sync.log}`，配置 `%APPDATA%\PwdMgr\config.json`。
- 用户服务密码（若勾选记住）存 Windows 凭据管理器，不写进配置文件。

## 首次配置同步

在首页、登录弹窗或主界面「更多 → 设置…」填写：
- 服务器地址：`https://<服务器地址>:8443`（只接受 https）
- 证书 SHA-256 指纹：见 `../server/DEPLOY.md`
- 先在「注册账号」建服务器账号，再用「用户名 + 用户密码」登录（没有同步令牌）

## 模块

| 文件 | 职责 |
|---|---|
| `qt_compat.py` | 唯一 Qt 绑定选择层与 Qt5/Qt6 模块差异收口 |
| `theme.py` | 浅色/深色配色令牌、QSS、图标按钮 |
| `crypto.py` | Argon2id 派生 + AES-256-GCM，`vault.enc` 读写 |
| `vault.py` | 记录模型 + CRUD + CSV |
| `sync.py` | HTTPS + 证书指纹 pinning 的同步客户端 |
| `storage.py` | 本地多库/配置读写 + 原子覆盖 |
| `app.py` | 桌面图形界面 |

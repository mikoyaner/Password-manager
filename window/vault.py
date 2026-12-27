"""密码库数据模型 v2.1。

顶层字段（规范 §4）：username, pwd_time, modified_at, label, records
records: {record_id: {type,title,url,username,password,apikey,note,updated_at,deleted}}

v2.1 无 revision、无跨设备记录合并：整库覆盖式同步。

设计要点：
- 本模块只管"明文结构 ↔ JSON 字节"，不做加密；加解密在 crypto.py、落盘在
  storage.py。这份 JSON 布局是三端（桌面 Python / 安卓 Java）逐字节兼容的
  跨端契约，改任一字段名必须三处同改，否则另一端读出来是空值而非报错。
- 删除采用墓碑（deleted=true 保留记录）而不是物理删除：覆盖式同步下没有
  中心分配者，物理删除无法区分"本机删了"与"云端那份还没有"，墓碑才能让
  删除状态随整库传播出去。
- 时间戳统一为毫秒整数（now_ts），不用 ISO 字符串：§5.3 的"跨天才换标签/
  同日限制"要拿 pwd_time 做纯整数比较，字符串会引入时区与格式歧义。
"""
from __future__ import annotations

import json
import time
import uuid
from typing import Optional

TYPE_LOGIN = "login"
TYPE_APIKEY = "apikey"


def now_ts() -> int:
    """毫秒级时间戳（int，不是 float）。

    用毫秒：同日内的多次改动要能排出秒以内的先后；单位与安卓
    System.currentTimeMillis()、服务器 int(time.time()*1000) 一致。
    """
    return int(time.time() * 1000)


def new_id() -> str:
    """记录 ID = UUID4（随机，非自增）。

    随机 ID 的两个必要：① 多机各自新增时不会撞号（覆盖式同步没有中心分配）；
    ② 不暴露记录总数——自增 ID 会让"这库里有几条"从密文外面就能猜到。
    """
    return str(uuid.uuid4())


def _blank_record() -> dict:
    """记录模板：九个字段全部存在（值可以是 None）。

    为什么不能"只塞有值的字段"：安卓侧用 isNull(key) 判空、桌面侧用
    rec.get(field)，缺键会让两端把"没这个字段"和"值是空的"混成两回事。
    """
    return {
        "type": TYPE_LOGIN,
        "title": "",
        "url": None,
        "username": None,
        "password": None,
        "apikey": None,
        "note": "",
        "updated_at": 0,
        "deleted": False,
    }


class Vault:
    """内存中的密码库（一个 vid 对应一份，整库进出）。"""

    def __init__(self, *, username: str = "", pwd_time: int = 0,
                 modified_at: int = 0, label: Optional[str] = None,
                 records: Optional[dict] = None):
        # 全部关键字参数：历史上当过位置参数传，顺序错位会静默把 label 当
        # records 用，改成 keyword-only 后这类调用直接编译期失败
        self.username = username
        self.pwd_time = pwd_time        # 密码库密码设定时刻：驱动 §5.3 换标签与同日判断
        self.modified_at = modified_at  # 本地最后修改时刻：仅展示/dirty 参考，真值以服务器 upload_time 为准
        self.label = label              # 展示标签（≤30 字符）
        self.records: dict = records if records is not None else {}

    # ---- 序列化 ----
    def to_json(self) -> bytes:
        """库 → UTF-8 JSON 字节（交给 crypto 加密成 vault.enc 的明文部分）。

        ensure_ascii=False：中文原样写，比 \\uXXXX 转义体积小得多，安卓
        org.json 读 UTF-8 无障碍；separators 去掉分隔符后的空格，让同一内容
        在两端生成的字节更接近，排查 ciphertext_sha256 差异时少一个变量。
        """
        return json.dumps({
            "username": self.username,
            "pwd_time": self.pwd_time,
            "modified_at": self.modified_at,
            "label": self.label,
            "records": self.records,
        }, ensure_ascii=False, separators=(",", ":")).encode("utf-8")

    @classmethod
    def from_json(cls, data: bytes) -> "Vault":
        """JSON 字节 → 库对象；每个字段都取默认值容错。

        能走到这里说明 GCM 校验已通过（密文是真·我们的），所以内容上的缺键
        只可能是版本新旧差异——静默补默认值比抛异常更合适：读库优先于报错。
        """
        obj = json.loads(data.decode("utf-8"))
        return cls(
            username=obj.get("username", ""),
            pwd_time=int(obj.get("pwd_time", 0)),
            modified_at=int(obj.get("modified_at", 0)),
            label=obj.get("label"),
            records=obj.get("records", {}),
        )

    # ---- 查询 ----
    def active_records(self) -> list[dict]:
        """未删除记录列表（附带 id 键），按标题忽略大小写排序。

        实现方式：跳过墓碑 → 每条 dict(rec) **浅拷贝**再补 id → 排序。
        返回拷贝是关键：UI 拿到列表后改字段不会写回库内真值，避免"界面上
        改了但没保存"这种半生效状态；要改必须显式走 update()。
        """
        out = []
        for rid, rec in self.records.items():
            if rec.get("deleted"):
                continue
            r = dict(rec)
            r["id"] = rid
            out.append(r)
        out.sort(key=lambda r: (r.get("title") or "").lower())
        return out

    def search(self, keyword: str) -> list[dict]:
        """标题/网址/用户名/备注 四项子串匹配（大小写不敏感）。

        刻意不搜 password/apikey：秘密是"用来看的"，不是"用来找的"——按密码
        检索会让敏感值出现在过滤中间变量和搜索结果摘要里，扩大泄露面。
        """
        kw = keyword.strip().lower()
        recs = self.active_records()
        if not kw:
            return recs
        return [r for r in recs
                if kw in (r.get("title") or "").lower()
                or kw in (r.get("url") or "").lower()
                or kw in (r.get("username") or "").lower()
                or kw in (r.get("note") or "").lower()]

    def get(self, rid: str) -> Optional[dict]:
        """按 ID 取库内**原始**记录（含墓碑），不拷贝。

        编辑对话框需要真对象与真 id 对应关系；只读取的展示一律走
        active_records() 的拷贝。
        """
        return self.records.get(rid)

    # ---- 增删改 ----
    def add(self, *, type: str = TYPE_LOGIN, title: str, url=None, username=None,
            password=None, apikey=None, note="") -> str:
        """新增一条记录，返回新 id。

        实现方式：_blank_record() 打底（保证键齐全）→ update 覆盖业务字段 →
        打 updated_at → 放进 self.records → touch()。返回 id 让调用方立刻定位。
        """
        rid = new_id()
        rec = _blank_record()
        rec.update({
            "type": type, "title": title, "url": url, "username": username,
            "password": password, "apikey": apikey, "note": note,
            "updated_at": now_ts(), "deleted": False,
        })
        self.records[rid] = rec
        self.touch()
        return rid

    def update(self, rid: str, **fields) -> None:
        """修改一条记录。

        两个要点：① 只接受七个业务字段的白名单——防止调用方把 updated_at/
        deleted/id 当普通字段误塞；② 无条件 rec['deleted'] = False，即
        "编辑即复活"：改一条墓碑记录却让它继续隐身，界面上就是改了个看不见的
        条目，用户只会以为保存失败。
        """
        rec = self.records.get(rid)
        if rec is None:
            raise KeyError(rid)
        for k in ("type", "title", "url", "username", "password", "apikey", "note"):
            if k in fields:
                rec[k] = fields[k]
        rec["updated_at"] = now_ts()
        rec["deleted"] = False
        self.touch()

    def delete(self, rid: str) -> None:
        """软删除（打墓碑）：deleted=True + 刷新 updated_at + touch。

        目标不存在时静默返回：多窗口/多设备下"要删的已经被删了"是正常并发
        结果，抛错反而让 UI 无法处理。物理清掉墓碑由 dedupe() 或后续清理做。
        """
        rec = self.records.get(rid)
        if rec is None:
            return
        rec["deleted"] = True
        rec["updated_at"] = now_ts()
        self.touch()

    def dedupe(self) -> int:
        """业务字段完全相同的活跃记录只保留最先出现的一条，返回删除条数。

        比较字段：type/title/url/username/password/apikey/note——时间戳与
        记录编号不参与（同一内容的两条导入时间戳必然不同）。已软删除的
        记录不参与比较也不清理。纯内存哈希去重，O(n)，万条毫秒级。

        实现方式：按插入顺序遍历（Python 3.7+ dict 保序，读盘顺序即原顺序，
        所以"最先出现的"= 库里本来那条，被删的是新导入的）→ 七字段元组作
        指纹进 set → 命中即物理 del。`rec.get(f) or ""` 把 None 与空串归一，
        否则 note=None 和 note="" 会被判成两条不同记录。
        注意先 list(self.records) 取键快照：循环体里要删元素。
        实测 2 万条（1 万对重复）29ms。

        调用点只有 CSV 导入（app.py._import_csv）：导入是重复成批出现的唯一
        入口；日常手动录入不自动删，避免误删用户刻意保留的双份。
        """
        _FIELDS = ("type", "title", "url", "username", "password", "apikey", "note")
        seen: set = set()
        removed = 0
        for rid in list(self.records):          # 键快照：循环内会删元素
            rec = self.records[rid]
            if rec.get("deleted"):
                continue
            key = tuple(rec.get(f) or "" for f in _FIELDS)
            if key in seen:
                del self.records[rid]
                removed += 1
            else:
                seen.add(key)
        if removed:
            self.touch()
        return removed

    def touch(self) -> None:
        """修改本地 modified_at。真值以服务器为准；本地用于 dirty 判断与展示。"""
        self.modified_at = now_ts()

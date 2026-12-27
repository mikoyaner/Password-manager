package com.pwdmgr;

import org.json.JSONException;
import org.json.JSONObject;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.Iterator;
import java.util.List;
import java.util.UUID;

/**
 * 密码库数据模型（规范 §4）。整库覆盖式同步，无记录级合并、无 revision。
 * 顶层字段：username, pwd_time, modified_at, label, records。
 * 与电脑端 window/vault.py 逐字节兼容。
 */
public class Vault {

    public static final String TYPE_LOGIN = "login";
    public static final String TYPE_APIKEY = "apikey";

    /** 库内展示字段（非云端属主标签）。 */
    public String username = "";
    /** 密码库密码设定时刻(ms)：建库/改密时更新。纯元数据。 */
    public long pwdTime = 0;
    /** 内容最后修改时刻(ms)：touch() 更新；PUT 成功后用服务器 upload_time 刷新。
     *  volatile：doPush 后台线程会写它（审计报告 B4 残留）。 */
    public volatile long modifiedAt = 0;
    /** 展示标签 ≤30。 */
    public String label = null;
    /** 本地内容修改计数（不入编、不同步）：推送前后比对，判断期间是否又改过。
     *  volatile：后台推送线程读取时保证可见性（审计报告 B4）。 */
    public volatile long dirtySeq = 0;

    /** id -> record JSONObject */
    public final JSONObject records = new JSONObject();

    public Vault() {}

    public static long nowTs() { return System.currentTimeMillis(); }

    public static String newId() { return UUID.randomUUID().toString(); }

    // ---- 序列化 ----
    /** 指定 pwdTime/modifiedAt/label 的序列化（改密快照用）：顶层字段名只在这一处。
     *  label 为 null 时必须写 JSONObject.NULL——org.json 的 put(key, (String)null)
     *  语义是"移除键"而非写 null（from_json 靠 isNull("label") 读回 null）。 */
    public synchronized byte[] toJsonWith(long newPwdTime, long newModifiedAt,
                                          String newLabel) throws JSONException {
        JSONObject root = new JSONObject();
        root.put("username", username);
        root.put("pwd_time", newPwdTime);
        root.put("modified_at", newModifiedAt);
        root.put("label", newLabel == null ? JSONObject.NULL : newLabel);
        root.put("records", records);
        return root.toString().getBytes(StandardCharsets.UTF_8);
    }

    public synchronized byte[] toJson() throws JSONException {
        return toJsonWith(pwdTime, modifiedAt, label);
    }

    public static Vault fromJson(byte[] data) throws JSONException {
        JSONObject root = new JSONObject(new String(data, StandardCharsets.UTF_8));
        Vault v = new Vault();
        v.username = root.optString("username", "");
        v.pwdTime = root.optLong("pwd_time", 0);
        v.modifiedAt = root.optLong("modified_at", 0);
        v.label = root.isNull("label") ? null : root.optString("label", null);
        JSONObject recs = root.optJSONObject("records");
        if (recs != null) {
            Iterator<String> it = recs.keys();
            while (it.hasNext()) {
                String k = it.next();
                v.records.put(k, recs.getJSONObject(k));
            }
        }
        return v;
    }

    // ---- 查询 ----
    private static String optStr(JSONObject o, String k) {
        return o.isNull(k) ? null : o.optString(k, null);
    }

    /** 未删除记录，附带 id 字段，按 title 排序。 */
    public synchronized List<JSONObject> activeRecords() throws JSONException {
        List<JSONObject> out = new ArrayList<>();
        Iterator<String> it = records.keys();
        while (it.hasNext()) {
            String id = it.next();
            JSONObject rec = records.getJSONObject(id);
            if (rec.optBoolean("deleted", false)) continue;
            JSONObject copy = new JSONObject(rec.toString());
            copy.put("id", id);
            out.add(copy);
        }
        out.sort(Comparator.comparing(r -> {
            String t = optStr((JSONObject) r, "title");
            return t == null ? "" : t.toLowerCase();
        }));
        return out;
    }

    public synchronized List<JSONObject> search(String keyword) throws JSONException {
        List<JSONObject> all = activeRecords();
        if (keyword == null || keyword.trim().isEmpty()) return all;
        String kw = keyword.trim().toLowerCase();
        List<JSONObject> out = new ArrayList<>();
        for (JSONObject r : all) {
            String hay = ((optStr(r, "title")) + " " + (optStr(r, "url")) + " "
                    + (optStr(r, "username")) + " " + (optStr(r, "note"))).toLowerCase();
            if (hay.contains(kw)) out.add(r);
        }
        return out;
    }

    public synchronized JSONObject get(String id) {
        return records.optJSONObject(id);
    }

    /** 记录的深拷贝（回滚用；记录不存在返回 null）。 */
    public synchronized JSONObject copyOf(String id) {
        JSONObject rec = records.optJSONObject(id);
        if (rec == null) return null;
        try {
            return new JSONObject(rec.toString());
        } catch (JSONException e) {
            return null;
        }
    }

    // ---- 增删改 ----
    public synchronized String add(String type, String title, String url, String username,
                      String password, String apikey, String note) throws JSONException {
        String id = newId();
        JSONObject rec = new JSONObject();
        rec.put("type", type);
        rec.put("title", title);
        rec.put("url", url == null ? JSONObject.NULL : url);
        rec.put("username", username == null ? JSONObject.NULL : username);
        rec.put("password", password == null ? JSONObject.NULL : password);
        rec.put("apikey", apikey == null ? JSONObject.NULL : apikey);
        rec.put("note", note == null ? "" : note);
        rec.put("updated_at", nowTs());
        rec.put("deleted", false);
        records.put(id, rec);
        touch();
        return id;
    }

    public synchronized void update(String id, String type, String title, String url, String username,
                       String password, String apikey, String note) throws JSONException {
        JSONObject rec = records.getJSONObject(id);
        rec.put("type", type);
        rec.put("title", title);
        rec.put("url", url == null ? JSONObject.NULL : url);
        rec.put("username", username == null ? JSONObject.NULL : username);
        rec.put("password", password == null ? JSONObject.NULL : password);
        rec.put("apikey", apikey == null ? JSONObject.NULL : apikey);
        rec.put("note", note == null ? "" : note);
        rec.put("updated_at", nowTs());
        rec.put("deleted", false);
        touch();
    }

    /** 软删除（墓碑）。 */
    public synchronized void delete(String id) throws JSONException {
        JSONObject rec = records.optJSONObject(id);
        if (rec == null) return;
        rec.put("deleted", true);
        rec.put("updated_at", nowTs());
        touch();
    }

    /** 写盘失败后的内存回滚（审计 A4/A11）。add/update/delete 都是"先改内存再落盘"，
     *  落盘一旦失败，内存与磁盘就不一致了——此后任何一次成功的保存都会把这次
     *  "失败"的改动悄悄写进磁盘并推上云端。调用方在改动前用 copyOf(id) 记下旧记录
     *  （新增时为 null）以及 modifiedAt/dirtySeq，失败后调用本方法恢复。
     *  prevRec 为 null 表示该记录改动前不存在（新增），直接移除。 */
    public synchronized void rollback(String id, JSONObject prevRec,
                                      long prevModified, long prevDirty) {
        if (prevRec == null) {
            records.remove(id);
        } else {
            try {
                records.put(id, prevRec);
            } catch (JSONException e) {
                // id 来自已有记录，prevRec 为深拷贝，正常不会失败
                throw new IllegalStateException("回滚记录失败", e);
            }
        }
        this.modifiedAt = prevModified;
        this.dirtySeq = prevDirty;
    }

    /** 修改本地 modified_at。真值以服务器 upload_time 为准；本地用于展示。 */
    public void touch() {
        this.modifiedAt = nowTs();
        this.dirtySeq = this.dirtySeq + 1;   // 仅 UI 线程自增；volatile 保证后台可见
    }
}

package com.pwdmgr;

import android.content.Context;

import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/**
 * 本次进程内已解锁的库（会话）。密码库密码与派生 key 仅驻内存，
 * 绝不落盘、绝不上云。从最近任务划走 / 进程被杀即清空。
 *
 * 并发安全（审计报告 B1/B2）：sessions 用 ConcurrentHashMap，currentVid 用
 * volatile；复合操作（unlock/resume/drop/updateSession/clearAll）在实例锁内；
 * key/salt 的 getter 返回**副本**——后台任务持有的是克隆，clearAll 只断引用
 * 不就地清零，在途加密不会被清零密钥破坏。
 */
public class VaultHolder {

    private static final VaultHolder INSTANCE = new VaultHolder();

    public static VaultHolder get() { return INSTANCE; }

    /** 由 PwdMgrApp 注入，用于启停"任务移除"监听服务。 */
    private static Context appCtx;

    public static void init(Context ctx) {
        appCtx = ctx == null ? null : ctx.getApplicationContext();
    }

    private static class Session {
        Vault vault;
        String password;
        byte[] key;   // Argon2id 派生结果，保存时复用（视为不可变，对外只出副本）
        byte[] salt;  // vault.enc 文件头 salt（key 与它绑定）
        /** 会话"代数"：每当库对象或密钥被整体替换（解锁 / 拉取覆盖 / 改库密码）就换一个新值。
         *  后台线程拿到的快照记着自己那一代，落盘前比对，不一致说明会话已被换掉，
         *  手里的库内容和密钥都已过期，不得再写盘（审计 A3）。 */
        long gen;

        Session(Vault v, String p, byte[] k, byte[] s, long g) {
            vault = v;
            password = p;
            key = k;
            salt = s;
            gen = g;
        }
    }

    /** 代数计数器（实例锁内递增，永不回绕到已用值）。 */
    private long genCounter = 0;

    private long nextGen() { return ++genCounter; }

    private final Map<String, Session> sessions = new ConcurrentHashMap<>();
    private volatile String currentVid;
    private final Object lock = new Object();   // 复合操作互斥

    /** 改库密码（rekey）进行中标志（审计 R1+新3 残留）：
     *  rekey 的"写盘 → 换凭据 → 提交内存"必须在 UI 线程一气呵成，但自动填充
     *  落库跑在自己的 executor 线程上——它可能先取到【旧】key/salt，却在 rekey
     *  写盘【之后】才落盘，把新密文覆盖成旧密钥加密的文件（磁盘=旧密码、会话=新
     *  密码，下次新密码解不开）。跨线程无法用 UI 消息串行化，故显式设门禁：
     *  rekey 期间任何非 UI 线程的落库一律拒绝，由调用方提示用户重试。
     *  volatile：后台 executor 线程必须立刻看到 UI 线程的置位。 */
    private static volatile boolean rekeying = false;

    public static void setRekeying(boolean v) { rekeying = v; }

    public static boolean isRekeying() { return rekeying; }

    public boolean isUnlocked() {
        String vid = currentVid;
        return vid != null && sessions.containsKey(vid);
    }

    public boolean isUnlocked(String vid) {
        return vid != null && sessions.containsKey(vid);
    }

    /** 解锁并登记会话：vid → (库对象, 密码, key, salt)，同时把 vid 设为"当前库"。
     *  key/salt 一律【存副本】（审计 R1 附带修正）：调用方手里那份 opened.key
     *  与本会话不再指向同一数组，drop/clearAll 的清零就不可能打到仍在使用的引用上。
     *  LockService.start 只为拿"划走最近任务"的 onTaskRemoved 回调——Activity 没有
     *  这个回调，必须借 Service。 */
    public boolean unlock(String vid, Vault v, String pw, byte[] key, byte[] salt) {
        synchronized (lock) {
            // rekey 门禁不仅挡自动填充落库，也挡解锁/切库：否则改密 Argon2 后台期间
            // 另一入口解锁了 B，currentVid 变成 B 就会与 A 的改密写盘交错
            if (rekeying) return false;
            sessions.put(vid, new Session(v, pw, copy(key), copy(salt), nextGen()));
            currentVid = vid;
        }
        LockService.start(appCtx);   // 让 Service 在"划走最近任务"时收到 onTaskRemoved
        return true;
    }

    /** 切回本进程已解锁过的库；返回 false 表示需要重新输入密码或正在改密。 */
    public boolean resume(String vid) {
        synchronized (lock) {
            if (rekeying) return false;
            if (sessions.containsKey(vid)) {
                currentVid = vid;
                LockService.start(appCtx);
                return true;
            }
        }
        return false;
    }

    /** 删除本地库时丢弃其会话；若是当前库则一并清空 currentVid。 */
    public void drop(String vid) {
        boolean empty;
        synchronized (lock) {
            Session s = sessions.remove(vid);
            if (s != null) { wipe(s.key); wipe(s.salt); }
            if (vid != null && vid.equals(currentVid)) currentVid = null;
            empty = sessions.isEmpty();
        }
        if (empty) LockService.stop(appCtx);
    }

    public String getVid() { return currentVid; }

    public Vault getVault() {
        String vid = currentVid;
        Session s = vid == null ? null : sessions.get(vid);
        return s == null ? null : s.vault;
    }

    /** 指定 vid 的已解锁库对象（不改变 currentVid）；未解锁返回 null。
     *  拉取覆盖需要在原 Vault 的监视器锁内完成，才能与自动填充落库串行。 */
    public Vault vaultOf(String vid) {
        Session s = vid == null ? null : sessions.get(vid);
        return s == null ? null : s.vault;
    }

    public String getPassword() {
        String vid = currentVid;
        Session s = vid == null ? null : sessions.get(vid);
        return s == null ? null : s.password;
    }

    public String passwordOf(String vid) {
        Session s = vid == null ? null : sessions.get(vid);
        return s == null ? null : s.password;
    }

    /** 返回 key 的副本（审计报告 B2：后台在途加密不受 clearAll 影响）。 */
    public byte[] getKey() {
        String vid = currentVid;
        Session s = vid == null ? null : sessions.get(vid);
        return s == null ? null : s.key.clone();
    }

    /** 返回 salt 的副本（同上）。 */
    public byte[] getSalt() {
        String vid = currentVid;
        Session s = vid == null ? null : sessions.get(vid);
        return s == null ? null : s.salt.clone();
    }

    /** 不可变的 key/salt 快照（审计报告 B2 残留：分两次调用 getKey/getSalt，
     *  中间可能发生改库密码——setCredentials 会同时换掉两者，拆开调用会拿到
     *  错配对，写出的 vault.enc 头与密钥不绑定）。 */
    public static class KeySalt {
        public final byte[] key;
        public final byte[] salt;

        KeySalt(byte[] k, byte[] s) { key = k; salt = s; }
    }

    /** 同一锁内原子返回 key+salt 副本；未解锁返回 null。 */
    public KeySalt getKeySalt() {
        synchronized (lock) {
            String vid = currentVid;
            Session s = vid == null ? null : sessions.get(vid);
            if (s == null) return null;
            return new KeySalt(s.key.clone(), s.salt.clone());
        }
    }

    /** 不可变的会话快照（审计报告 S1：自动填充在单线程 executor 排队期间，
     *  用户可能切库/换会话——必须全程使用同一份 vid+vault+key+salt）。
     *  gen 记录快照属于哪一代会话：写盘前用 isCurrent(snap) 复核（审计 A3）。 */
    public static class Snapshot {
        public final String vid;
        public final Vault vault;
        public final byte[] key;
        public final byte[] salt;
        public final long gen;

        Snapshot(String vid, Vault v, byte[] k, byte[] s, long g) {
            this.vid = vid;
            this.vault = v;
            this.key = k;
            this.salt = s;
            this.gen = g;
        }
    }

    /** 同一锁内原子返回整份会话快照（vid+vault+key+salt+gen）；未解锁返回 null。 */
    public Snapshot snapshot() {
        synchronized (lock) {
            String vid = currentVid;
            Session s = vid == null ? null : sessions.get(vid);
            if (s == null) return null;
            return new Snapshot(vid, s.vault, s.key.clone(), s.salt.clone(), s.gen);
        }
    }

    /** 指定 vid 的会话快照（不要求它是 currentVid，改密针对目标库用）。 */
    public Snapshot snapshot(String vid) {
        synchronized (lock) {
            Session s = vid == null ? null : sessions.get(vid);
            if (s == null) return null;
            return new Snapshot(vid, s.vault, s.key.clone(), s.salt.clone(), s.gen);
        }
    }

    /** 快照对应 vid 的会话仍是同一代（允许 currentVid 指向别处，仅用于目标库改密校验）。 */
    public boolean isSessionCurrent(Snapshot snap) {
        synchronized (lock) {
            if (snap == null) return false;
            Session s = sessions.get(snap.vid);
            return s != null && s.gen == snap.gen;
        }
    }

    /** 快照是否仍是当前会话（同 vid、同代数）。后台线程写盘前必须复核：
     *  排队期间若发生了拉取覆盖 / 改库密码 / 重新解锁，手里的内容和密钥都已过期，
     *  只比对 vid 是不够的——那几种操作都不会改 vid（审计 A3）。 */
    public boolean isCurrent(Snapshot snap) {
        synchronized (lock) {
            if (snap == null) return false;
            if (!snap.vid.equals(currentVid)) return false;
            Session s = sessions.get(snap.vid);
            return s != null && s.gen == snap.gen;
        }
    }

    /** 某库当前会话的代数；该库未解锁返回 -1。 */
    public long generation(String vid) {
        synchronized (lock) {
            Session s = vid == null ? null : sessions.get(vid);
            return s == null ? -1 : s.gen;
        }
    }

    private static void wipe(byte[] a) {
        if (a != null) java.util.Arrays.fill(a, (byte) 0);
    }

    /** 存入会话前复制：null 透传，其余返回独立副本（配合 wipe 保证"只清自己的"）。 */
    private static byte[] copy(byte[] a) {
        return a == null ? null : a.clone();
    }

    public void setPassword(String pw) {
        synchronized (lock) {
            String vid = currentVid;
            Session s = vid == null ? null : sessions.get(vid);
            if (s != null) s.password = pw;
        }
    }

    /** 改密码库密码后替换【指定 vid】会话的 key/salt（绝不取 currentVid），并核对代数未变。
     *  同样只存副本；成功返回 true 并换新一代代数，目标会话不存在或代数已变返回 false 不动任何东西。 */
    public boolean setCredentials(String vid, long expectedGen, String pw, byte[] key, byte[] salt) {
        synchronized (lock) {
            Session s = vid == null ? null : sessions.get(vid);
            if (s == null || s.gen != expectedGen) return false;
            s.password = pw;
            byte[] oldKey = s.key, oldSalt = s.salt;
            s.key = copy(key);
            s.salt = copy(salt);
            wipe(oldKey); wipe(oldSalt);   // 被替换掉的旧密钥即刻消失
            s.gen = nextGen();
            return true;
        }
    }

    /** 覆盖某库内容（拉取）后同步会话对象；不改变"当前库"指针。
     *  同 setCredentials：换进来的新 key/salt 存副本，被换掉的旧的清零。 */
    public void updateSession(String vid, Vault v, String pw, byte[] key, byte[] salt) {
        synchronized (lock) {
            Session s = sessions.get(vid);
            if (s != null) {
                s.vault = v;
                s.password = pw;
                byte[] oldKey = s.key, oldSalt = s.salt;
                s.key = copy(key);
                s.salt = copy(salt);
                wipe(oldKey); wipe(oldSalt);
                s.gen = nextGen();              // 库对象整体换掉：旧快照作废
            }
        }
    }

    public void clearAll() {
        // 审计报告 B2 收尾：getter 返回副本后，清零内部数组是安全的
        // （没有任何外部引用指向它们）；旧密钥即刻从内存消失，不再等 GC。
        synchronized (lock) {
            for (Session s : sessions.values()) {
                wipe(s.key);
                wipe(s.salt);
            }
            sessions.clear();
            currentVid = null;
        }
        LockService.stop(appCtx);
    }
}

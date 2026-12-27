package com.pwdmgr;

import org.bouncycastle.crypto.generators.Argon2BytesGenerator;
import org.bouncycastle.crypto.params.Argon2Parameters;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.Arrays;

import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/**
 * 加密层：Argon2id 派生 + AES-256-GCM，vault.enc 文件读写。
 * 严格遵循工作区根目录《密码库格式与同步协议.md》第 2/3 节。
 * 与电脑端 window/crypto.py 逐字节兼容。
 *
 * 文件头 49 字节（小端，与 Python struct "&lt;6sBBBIII" 完全一致）：
 *   magic "PWMGR1"(6) | fmt_ver(1)=2 | kdf_id(1)=0 | cipher_id(1)=0
 *   | m(4) | t(4) | p(4) | salt(16) | nonce(12)
 * 之后是 GCM 密文，其尾部自带 16 字节认证 tag（doFinal 拼接，不单独存）。
 *
 * 为什么这样组合：
 * - salt 进文件头而非旁存文件：换机/拷走单个 vault.enc 就能解开，
 *   不会出现"库文件在、salt 丢了"的孤儿数据。
 * - key 不落盘也不上云：只由 (密码库密码 + 文件头 salt) 现场派生，
 *   会话内缓存在 VaultHolder 里复用；因此"库文件 + 脑子里的密码"是全部凭据。
 * - 参数写在文件头里又同时严格校验：为了跨端兼容与可诊断（能看出是哪端的
 *   参数写错），但只接受规范值，避免有人用 t=1 的弱参数文件骗程序做无用功。
 */
public final class Crypto {

    public static final byte[] MAGIC = "PWMGR1".getBytes(StandardCharsets.US_ASCII);
    public static final int FORMAT_VER = 2;
    public static final int KDF_ARGON2ID = 0;
    public static final int CIPHER_AES_GCM = 0;

    // Argon2id 参数 = 规范 §2.1 固定值：64MiB 内存 / 3 轮 / 4 并行度。
    // 三端必须一致，否则同一密码在另一台设备上派生出不同 key（表现为"密码正确却解不开"）。
    public static final int ARGON_M = 65536; // KiB (64 MB)
    public static final int ARGON_T = 3;
    public static final int ARGON_P = 4;
    public static final int KEY_LEN = 32;      // AES-256
    public static final int SALT_LEN = 16;
    public static final int NONCE_LEN = 12;    // GCM 标准 96-bit
    public static final int TAG_BITS = 128;
    public static final int HEADER_LEN = 6 + 1 + 1 + 1 + 4 + 4 + 4 + SALT_LEN + NONCE_LEN; // 49

    private static final SecureRandom RNG = new SecureRandom();

    private Crypto() {}

    /** 统一解锁失败异常：密码错/篡改/格式不合法都归到这一个类型，
     *  调用方只有一种处理分支，也避免把"文件损坏"与"密码错"区分得过于清楚
     *  而被用来探测（信息量对本地文件没什么用，但保持与服务器端同样口径）。 */
    public static class UnlockException extends Exception {
        public UnlockException(String m) { super(m); }
    }

    /** 解密结果：明文 + 派生好的 key 与文件头 salt（供会话内复用，避免每次保存重跑 Argon2）。 */
    public static class Opened {
        public final byte[] plaintext;
        public final byte[] key;
        public final byte[] salt;

        Opened(byte[] plaintext, byte[] key, byte[] salt) {
            this.plaintext = plaintext;
            this.key = key;
            this.salt = salt;
        }
    }

    /** 生成新 salt（16 字节 CSPRNG）。用于新建库/改密：改密必须换 salt，
     *  否则同一个弱密码派生出的 key 不变，等于没改。 */
    public static byte[] newSalt() {
        byte[] salt = new byte[SALT_LEN];
        RNG.nextBytes(salt);
        return salt;
    }

    /** Argon2id 派生 32 字节密钥。version 0x13 (v1.3)。
     *  实现方式：BouncyCastle 的 Argon2BytesGenerator（Android 无 argon2-cffi），
     *  m 以 KiB 传（withMemoryAsKB）、t 轮数、p 并行度；
     *  与 Python argon2.low_level.hash_secret_raw(type=ID, version=19) 同参数同输出，
     *  这也是《密码库格式与同步协议.md》里对拍向量的意义。 */
    public static byte[] deriveKey(String password, byte[] salt, int m, int t, int p) {
        Argon2Parameters params = new Argon2Parameters.Builder(Argon2Parameters.ARGON2_id)
                .withVersion(Argon2Parameters.ARGON2_VERSION_13)
                .withSalt(salt)
                .withMemoryAsKB(m)
                .withIterations(t)
                .withParallelism(p)
                .build();
        Argon2BytesGenerator gen = new Argon2BytesGenerator();
        gen.init(params);
        byte[] key = new byte[KEY_LEN];
        gen.generateBytes(password.getBytes(StandardCharsets.UTF_8), key);
        return key;
    }

    /** 用会话 key/salt 加密：只换 nonce，不再跑 Argon2（保存因此是毫秒级）。
     *  关键点：salt 必须与传入 key 配对（就是这份文件头里的 salt），否则新文件的
     *  头与内容密钥不一致，下次解锁必然失败；调用方一律走 VaultHolder 的
     *  原子快照（getKeySalt/snapshot 返回副本）来保证这一点。
     *  每次生成新随机 nonce：同一 key 反复加密不同内容，随机 96-bit nonce 在
     *  单库保存次数远小于 2^32 的量级下碰撞概率可忽略（协议 §3 已论证）。 */
    public static byte[] encryptVault(byte[] plaintext, byte[] key, byte[] salt) throws Exception {
        byte[] nonce = new byte[NONCE_LEN];
        RNG.nextBytes(nonce);

        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key, "AES"),
                new GCMParameterSpec(TAG_BITS, nonce));
        byte[] ct = cipher.doFinal(plaintext); // 密文尾部含 16 字节 tag

        // 头 + 密文一次拼好：ByteBuffer 小端写入，与 crypto.py 的 struct 顺序一致
        ByteBuffer buf = ByteBuffer.allocate(HEADER_LEN + ct.length);
        buf.order(ByteOrder.LITTLE_ENDIAN);
        buf.put(MAGIC);
        buf.put((byte) FORMAT_VER);
        buf.put((byte) KDF_ARGON2ID);
        buf.put((byte) CIPHER_AES_GCM);
        buf.putInt(ARGON_M);
        buf.putInt(ARGON_T);
        buf.putInt(ARGON_P);
        buf.put(salt);
        buf.put(nonce);
        buf.put(ct);
        return buf.array();
    }

    /** 从完整 vault.enc 字节解出明文 JSON。主密码错误/篡改抛 UnlockException。 */
    public static byte[] decryptVault(byte[] blob, String password) throws UnlockException {
        return openVault(blob, password).plaintext;
    }

    /** 解密并保留派生出的 key/salt，供本次会话后续保存复用。
     *  校验顺序刻意"先便宜后贵"：长度 → magic → 版本 → 算法号 → 参数，
     *  全部通过后才跑一次 Argon2（64MB，最贵），再让 GCM tag 做最终认证；
     *  任何一步失败都归成 UnlockException，不泄露"到底差在哪一步"。 */
    public static Opened openVault(byte[] blob, String password) throws UnlockException {
        if (blob == null || blob.length < HEADER_LEN) {
            throw new UnlockException("文件过短或已损坏");
        }
        ByteBuffer buf = ByteBuffer.wrap(blob);
        buf.order(ByteOrder.LITTLE_ENDIAN);
        byte[] magic = new byte[6];
        buf.get(magic);
        if (!Arrays.equals(magic, MAGIC)) throw new UnlockException("不是有效的密码库文件");
        int fmt = buf.get() & 0xFF;
        int kdf = buf.get() & 0xFF;
        int cipherId = buf.get() & 0xFF;
        if (fmt > FORMAT_VER) throw new UnlockException("文件版本过新，请升级应用");
        if (kdf != KDF_ARGON2ID || cipherId != CIPHER_AES_GCM)
            throw new UnlockException("不支持的加密算法");
        int m = buf.getInt();
        int t = buf.getInt();
        int p = buf.getInt();
        // 严格参数校验（§3 DoS 防御）：非规范 m/t/p 一律拒绝
        // —— 否则攻击者可以给一个 t=1、m=8KiB 的文件骗程序去解，
        //    也可以让弱参数的库悄悄绕过强度要求
        if (m != ARGON_M || t != ARGON_T || p != ARGON_P)
            throw new UnlockException("加密参数不符合规范");
        byte[] salt = new byte[SALT_LEN];
        buf.get(salt);
        byte[] nonce = new byte[NONCE_LEN];
        buf.get(nonce);
        byte[] ct = new byte[blob.length - HEADER_LEN];
        buf.get(ct);

        try {
            byte[] key = deriveKey(password, salt, m, t, p);
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.DECRYPT_MODE, new SecretKeySpec(key, "AES"),
                    new GCMParameterSpec(TAG_BITS, nonce));
            // doFinal 认证失败会抛 AEADBadTagException：这就是"密码错/被篡改"的
            // 唯一判据——GCM 自带认证，不需要额外的校验和字段
            return new Opened(cipher.doFinal(ct), key, salt);
        } catch (Exception e) {
            throw new UnlockException("主密码错误或数据损坏");
        }
    }
}

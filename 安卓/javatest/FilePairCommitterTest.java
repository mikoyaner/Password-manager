package com.pwdmgr;

import java.io.File;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.Arrays;

/** 桌面 JDK 直接运行的纯 Java 测试：javac/java 无需 Android 运行时。 */
public class FilePairCommitterTest {
    private static void check(boolean cond, String msg) {
        if (!cond) throw new AssertionError(msg);
    }

    public static void main(String[] args) throws Exception {
        File dir = Files.createTempDirectory("pwmgr-pair-test").toFile();
        try {
            File v = new File(dir, "vault.enc");
            File m = new File(dir, "meta.json");
            Object lock = new Object();
            byte[] v1 = "OLD_VAULT".getBytes(StandardCharsets.UTF_8);
            byte[] m1 = "OLD_META".getBytes(StandardCharsets.UTF_8);
            FilePairCommitter.commit(lock, v, v1, m, m1);
            check(Arrays.equals(Files.readAllBytes(v.toPath()), v1), "初始 vault 写入");
            check(Arrays.equals(Files.readAllBytes(m.toPath()), m1), "初始 meta 写入");

            // 故障注入：第二个目标（meta.json）移动时抛异常
            boolean threw = false;
            try {
                FilePairCommitter.commit(lock, v,
                        "NEW_VAULT_BAD".getBytes(StandardCharsets.UTF_8),
                        m, "NEW_META_BAD".getBytes(StandardCharsets.UTF_8),
                        (src, dst) -> {
                            if (dst.getName().equals("meta.json")) {
                                throw new java.io.IOException("injected second-rename failure");
                            }
                            FilePairCommitter.NIO_MOVER.move(src, dst);
                        });
            } catch (java.io.IOException expected) {
                threw = true;
            }
            check(threw, "第二步失败必须抛异常");
            check(Arrays.equals(Files.readAllBytes(v.toPath()), v1),
                    "第二步失败后 vault.enc 必须回滚为旧字节");
            check(Arrays.equals(Files.readAllBytes(m.toPath()), m1),
                    "第二步失败后 meta.json 必须保持旧字节");
            File[] leftovers = dir.listFiles((d, n) -> n.contains(".ptmp.") || n.contains(".rbtmp."));
            check(leftovers != null && leftovers.length == 0, "不得残留临时文件");

            // 目录不存在时：两文件都不创建、直接报错
            File ghostDir = new File(dir, "ghost");
            File gv = new File(ghostDir, "vault.enc");
            File gm = new File(ghostDir, "meta.json");
            threw = false;
            try {
                FilePairCommitter.commit(lock, gv, v1, gm, m1);
            } catch (java.io.IOException expected) {
                threw = true;
            }
            check(threw && !gv.exists() && !gm.exists(), "目录不存在不得产生半文件");

            System.out.println("FilePairCommitterTest: ALL OK (commit + 2nd-rename rollback + ghost dir)");
        } finally {
            File[] all = dir.listFiles();
            if (all != null) for (File f : all) f.delete();
            dir.delete();
        }
    }
}

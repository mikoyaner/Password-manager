package com.pwdmgr;

import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.Files;
import java.nio.file.StandardCopyOption;

/**
 * 两文件一致提交（vault.enc + meta.json）。
 *
 * 单文件 tmp+rename 只能保证单个文件不半截；先写 vault.enc 再写 meta.json 时，
 * 第二步失败会留下"新密文 + 旧 meta"，调用方却按失败回滚内存/不切凭据。
 * 这里：
 *   1. 两个临时文件都写完并 fsync 之前，绝不碰目标文件；
 *   2. 记录两个目标的旧字节，若替换第二个时失败，立即用旧字节把第一个也恢复回去；
 *   3. 全过程由调用方传入共享锁串行化（Storage.VAULT_IO_LOCK）。
 */
final class FilePairCommitter {

    interface Mover {
        void move(File src, File dst) throws IOException;
    }

    static final Mover NIO_MOVER = (src, dst) -> {
        try {
            Files.move(src.toPath(), dst.toPath(),
                    StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
        } catch (AtomicMoveNotSupportedException e) {
            Files.move(src.toPath(), dst.toPath(), StandardCopyOption.REPLACE_EXISTING);
        }
    };

    private FilePairCommitter() {}

    static void commit(Object lock, File vaultTarget, byte[] vaultBytes,
                       File metaTarget, byte[] metaBytes) throws IOException {
        commit(lock, vaultTarget, vaultBytes, metaTarget, metaBytes, NIO_MOVER);
    }

    static void commit(Object lock, File vaultTarget, byte[] vaultBytes,
                       File metaTarget, byte[] metaBytes, Mover mover) throws IOException {
        synchronized (lock) {
            File vDir = vaultTarget.getParentFile();
            File mDir = metaTarget.getParentFile();
            if (vDir == null || !vDir.isDirectory() || mDir == null || !mDir.isDirectory()) {
                throw new IOException("目录不存在，未写入: " + vaultTarget);
            }
            String tag = Thread.currentThread().getId() + "-" + System.nanoTime();
            File vTmp = new File(vDir, vaultTarget.getName() + ".ptmp." + tag);
            File mTmp = new File(mDir, metaTarget.getName() + ".ptmp." + tag);
            File restoreTmp = new File(vDir, vaultTarget.getName() + ".rbtmp." + tag);
            byte[] oldVault = vaultTarget.isFile() ? Files.readAllBytes(vaultTarget.toPath()) : null;
            boolean vMoved = false;
            boolean mMoved = false;
            try {
                writeSynced(vTmp, vaultBytes);
                writeSynced(mTmp, metaBytes);   // 第二个临时文件写失败时两个目标均未动

                mover.move(vTmp, vaultTarget);
                vMoved = true;
                mover.move(mTmp, metaTarget);
                mMoved = true;
            } catch (Exception e) {
                // 若第二个替换失败，尽力把第一个恢复原字节（用标准 mover 做回滚，避免
                // 测试注入的单次故障再次阻断回滚）
                if (vMoved) {
                    try {
                        if (oldVault != null) {
                            writeSynced(restoreTmp, oldVault);
                            NIO_MOVER.move(restoreTmp, vaultTarget);
                        } else if (vaultTarget.exists() && !vaultTarget.delete()) {
                            throw new IOException("回滚删除新 vault.enc 失败");
                        }
                    } catch (Exception rollbackErr) {
                        IOException wrapped = new IOException(
                                "两文件提交失败且回滚异常: " + e.getMessage(), rollbackErr);
                        throw wrapped;
                    }
                }
                IOException ioe = e instanceof IOException
                        ? (IOException) e : new IOException(e.getMessage(), e);
                throw ioe;
            } finally {
                deleteQuiet(vTmp);
                deleteQuiet(mTmp);
                deleteQuiet(restoreTmp);
            }
        }
    }

    private static void writeSynced(File f, byte[] data) throws IOException {
        try (FileOutputStream fos = new FileOutputStream(f)) {
            fos.write(data);
            fos.getFD().sync();
        }
    }

    private static void deleteQuiet(File f) {
        if (f != null && f.exists()) {
            //noinspection ResultOfMethodCallIgnored
            f.delete();
        }
    }
}

"""在 BlueStacks 上运行 A-E 自检（自包含脚本，无需 androidTest 测试 APK）。

用法（PowerShell / Bash，Windows Python 直接执行）：
    python run_selftest.py

脚本流程：
  1. 把本目录的两个自检 Activity 与 debug_AndroidManifest.xml 临时放入 app/src/debug/；
  2. gradle assembleDebug 构建【主包】并安装到 BlueStacks（versionCode=1，不触发独立测试
     APK versionCode=0 导致的 BlueStacks hcallOnAppInstalledHcall 宿主崩溃）；
  3. am start 自检 Activity，轮询 logcat 标签 PwmgrSelfTest（最多 90 秒）；
  4. 无论成败都在 finally 中精确删除临时自检文件并重新 assembleDebug 干净 APK。

BlueStacks 注意（实测教训）：
  - 绝对不要执行 `settings put global hidden_api_policy 0`：会让 BlueStacks 掉线/重启循环；
  - 不要安装 `app-debug-androidTest.apk`：BlueStacks 安装事件解析器会在 0.5s 内崩溃；
  - 不要长时间不带输出地跑 `am instrument`：runner 类加载异常会导致系统 120s 超时才报。
"""
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

ANDROID_DIR = Path(__file__).resolve().parents[2]
SRC_DIR = ANDROID_DIR / "app" / "src"
DEBUG_DIR = SRC_DIR / "debug"
HERE = Path(__file__).resolve().parent

ADB = r"D:\Android SDK\platform-tools\adb.exe"
GRADLE = r"D:\Android\gradle\gradle-8.7\bin\gradle.bat"
JAVA_HOME_DIR = r"D:\Android\jdk-17"
MIRROR_INIT = r"D:\Android\mirror-init.gradle"
APK = ANDROID_DIR / "app" / "build" / "outputs" / "apk" / "debug" / "app-debug.apk"


def run(cmd, timeout=60, env=None):
    p = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8",
                       errors="replace", timeout=timeout, env=env)
    return p.returncode, ((p.stdout or "") + (p.stderr or ""))


def install_temp_files():
    d_java = DEBUG_DIR / "java" / "com" / "pwdmgr"
    d_java.mkdir(parents=True, exist_ok=True)
    for name in ("DebugSelfTestActivity.java", "DebugHeavySelfTestActivity.java"):
        shutil.copy2(HERE / name, d_java / name)
    shutil.copy2(HERE / "debug_AndroidManifest.xml", DEBUG_DIR / "AndroidManifest.xml")


def remove_temp_files():
    targets = [
        DEBUG_DIR / "AndroidManifest.xml",
        DEBUG_DIR / "java" / "com" / "pwdmgr" / "DebugSelfTestActivity.java",
        DEBUG_DIR / "java" / "com" / "pwdmgr" / "DebugHeavySelfTestActivity.java",
    ]
    for f in targets:
        if f.exists():
            f.unlink()
    for d in (DEBUG_DIR / "java" / "com" / "pwdmgr", DEBUG_DIR / "java" / "com",
              DEBUG_DIR / "java", DEBUG_DIR):
        if d.exists() and not any(d.iterdir()):
            d.rmdir()


def main():
    env = os.environ.copy()
    env["JAVA_HOME"] = JAVA_HOME_DIR
    device = "127.0.0.1:5555"
    run([ADB, "connect", device])
    ok_all = False
    try:
        install_temp_files()
        subprocess.run([GRADLE, "-I", MIRROR_INIT, "assembleDebug", "--offline"],
                       cwd=ANDROID_DIR, env=env, check=True, timeout=300)
        rc, out = run([ADB, "-s", device, "install", "-r", str(APK)], timeout=60)
        print("install:", out.strip())
        if rc != 0 or "Success" not in out:
            raise SystemExit("主 APK 安装失败")
        run([ADB, "-s", device, "logcat", "-c"])
        run([ADB, "-s", device, "shell", "am", "start", "-n",
             "com.pwdmgr/.DebugSelfTestActivity"])

        seen = set()
        deadline = time.time() + 90
        total_failures = -1
        while time.time() < deadline:
            time.sleep(2)
            _, logs = run([ADB, "-s", device, "logcat", "-d", "-s", "PwmgrSelfTest:V", "*:S"], timeout=8)
            for line in logs.splitlines():
                if "PwmgrSelfTest" not in line or line in seen:
                    continue
                seen.add(line)
                msg = line.split("PwmgrSelfTest", 1)[-1].lstrip(": ")
                if any(k in msg for k in ("CASE_BEGIN", "PASS ", "FAIL ", "SELFTEST_")) and " at " not in msg:
                    print(msg, flush=True)
                if msg.startswith("SELFTEST_ALL_DONE"):
                    total_failures = int(msg.rsplit("=", 1)[1])
                    ok_all = total_failures == 0
        print("SELFTEST", "ALL PASS" if ok_all else f"FAILED (failures={total_failures})")
    finally:
        remove_temp_files()
        # 恢复不含任何自检组件的干净 APK
        subprocess.run([GRADLE, "-I", MIRROR_INIT, "assembleDebug", "--offline"],
                       cwd=ANDROID_DIR, env=env, check=True, timeout=300)
        print("临时自检源码已移除并重新生成干净 app-debug.apk")
    if not ok_all:
        sys.exit(1)


if __name__ == "__main__":
    main()

"""手機工具箱 Termux 版:在手機上用無線偵錯掃描自己"""
import os
import posixpath
import shlex
import subprocess

STORES = {"com.android.vending", "com.sec.android.app.samsungapps",
          "com.xiaomi.market", "com.xiaomi.mipicks", "com.huawei.appmarket",
          "com.heytap.market", "com.oppo.market", "com.vivo.appstore"}
RISKY = {"READ_SMS": "讀簡訊", "RECEIVE_SMS": "收簡訊", "SEND_SMS": "發簡訊",
         "READ_CONTACTS": "讀通訊錄", "READ_CALL_LOG": "讀通話紀錄",
         "RECORD_AUDIO": "錄音", "CAMERA": "相機",
         "ACCESS_BACKGROUND_LOCATION": "背景定位",
         "SYSTEM_ALERT_WINDOW": "懸浮視窗",
         "REQUEST_INSTALL_PACKAGES": "安裝其他App"}


def adb(*args):
    r = subprocess.run(["adb", *args], capture_output=True, text=True,
                       encoding="utf-8", errors="replace", timeout=120)
    if r.returncode != 0:
        raise RuntimeError((r.stderr or r.stdout).strip())
    return r.stdout.strip()


def sh(cmd):
    return adb("shell", cmd)


def use_device():
    ready = [line.split()[0] for line in adb("devices").splitlines()[1:]
             if line.endswith("\tdevice")]
    if not ready:
        raise RuntimeError("尚未連線,請先選 1")
    os.environ["ANDROID_SERIAL"] = ready[0]


def connect():
    print("請開啟「無線偵錯」,建議用分割畫面同時看設定和 Termux")
    port = input("配對連接埠(已配對過直接按 Enter):").strip()
    if port:
        code = input("6 位配對碼:").strip()
        print(adb("pair", f"127.0.0.1:{port}", code))
    port = input("無線偵錯主畫面的連接埠:").strip()
    print(adb("connect", f"127.0.0.1:{port}"))


def info():
    use_device()
    for name, cmd in [
            ("型號", "getprop ro.product.model"),
            ("Android 版本", "getprop ro.build.version.release"),
            ("安全性更新", "getprop ro.build.version.security_patch"),
            ("儲存空間", "df -h /sdcard"),
            ("電量(%)與溫度(除以10為°C)",
             "dumpsys battery | grep -E '^ *(level|temperature):'")]:
        print(f"\n【{name}】\n{sh(cmd)}")


def scan():
    use_device()
    lines = sh("pm list packages -3 -i").splitlines()
    acc = sh("settings get secure enabled_accessibility_services")
    found = []
    for i, line in enumerate(lines, 1):
        parts = line.split()
        pkg = parts[0].removeprefix("package:")
        print(f"\r掃描中 {i}/{len(lines)}", end="", flush=True)
        if pkg.startswith("com.termux"):
            continue
        score, why = 0, []
        if parts[-1].removeprefix("installer=") not in STORES:
            score += 2
            why.append("非官方商店安裝")
        dump = sh(f"dumpsys package {shlex.quote(pkg)}")
        perms = [zh for p, zh in RISKY.items()
                 if f"android.permission.{p}: granted=true" in dump]
        if perms:
            score += 1 if len(perms) < 3 else 2
            why.append("權限:" + "、".join(perms))
        if pkg + "/" in acc:
            score += 3
            why.append("啟用無障礙服務")
        if score >= 2:
            found.append((score, pkg, ";".join(why)))
    found.sort(reverse=True)
    print(f"\n疑似 {len(found)} 個(不代表是病毒)")
    for n, (score, pkg, why) in enumerate(found, 1):
        print(f"\n{n}. [{'高' if score >= 4 else '中'}] {pkg}\n   {why}")
    if not found:
        return
    pick = input("\n要解除安裝的編號(一次一個,Enter 跳過):").strip()
    while pick:
        if pick.isdigit() and 1 <= int(pick) <= len(found):
            pkg = found[int(pick) - 1][1]
            if input(f"確定移除 {pkg}?資料會刪除 (y/N):").lower() == "y":
                try:
                    print(adb("uninstall", pkg))
                except RuntimeError as e:
                    print("移除失敗,請到手機設定移除:", e)
        pick = input("下一個編號(Enter 結束):").strip()


def files():
    use_device()
    cwd = "/sdcard"
    while True:
        out = sh(f"ls -1Ap {shlex.quote(cwd + '/')}")
        names = sorted(out.split("\n") if out else [],
                       key=lambda n: (not n.endswith("/"), n.lower()))
        print(f"\n目前位置:{cwd}")
        for n, name in enumerate(names, 1):
            print(f"{n}. {name}")
        cmd = input("編號=進資料夾, u=上一層, d 編號=刪除, "
                    "r 編號=改名, q=離開:").split()
        if not cmd:
            continue
        if cmd[0] == "q":
            return
        if cmd[0] == "u":
            if cwd != "/sdcard":
                cwd = posixpath.dirname(cwd)
            continue
        num = cmd[-1]
        if not (num.isdigit() and 1 <= int(num) <= len(names)):
            continue
        name = names[int(num) - 1]
        path = posixpath.join(cwd, name.rstrip("/"))
        if len(cmd) == 1 and name.endswith("/"):
            cwd = path
        elif cmd[0] == "d":
            if input(f"永久刪除 {path}?(y/N):").lower() == "y":
                sh(f"rm -rf -- {shlex.quote(path)}")
        elif cmd[0] == "r":
            new = input("新名稱:").strip()
            if new and "/" not in new:
                dst = posixpath.join(cwd, new)
                sh(f"mv -n {shlex.quote(path)} {shlex.quote(dst)}")


MENU = {"1": ("連線手機", connect), "2": ("手機資訊", info),
        "3": ("掃描 App", scan), "4": ("檔案管理", files)}

while True:
    print("\n=== 手機工具箱 ===")
    for key, (title, _) in MENU.items():
        print(f"{key}. {title}")
    choice = input("0. 離開\n請選擇:").strip()
    if choice == "0":
        break
    if choice in MENU:
        try:
            MENU[choice][1]()
        except Exception as e:
            print("錯誤:", e)

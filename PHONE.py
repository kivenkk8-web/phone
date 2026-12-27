"""手機工具箱:手機掃描、掃毒、檔案管理 (Android + ADB)"""
import json
import posixpath
import queue
import shlex
import shutil
import subprocess
import threading
import time
import tkinter as tk
import urllib.error
import urllib.request
from tkinter import filedialog, messagebox, simpledialog, ttk

ROOT_DIR = "/sdcard"
STORES = {"com.android.vending", "com.sec.android.app.samsungapps",
          "com.xiaomi.market", "com.xiaomi.mipicks", "com.huawei.appmarket",
          "com.heytap.market", "com.oppo.market", "com.vivo.appstore"}
RISKY = {"READ_SMS": "讀簡訊", "RECEIVE_SMS": "收簡訊", "SEND_SMS": "發簡訊",
         "READ_CONTACTS": "讀通訊錄", "READ_CALL_LOG": "讀通話紀錄",
         "RECORD_AUDIO": "錄音", "CAMERA": "相機",
         "ACCESS_BACKGROUND_LOCATION": "背景定位",
         "SYSTEM_ALERT_WINDOW": "懸浮視窗",
         "REQUEST_INSTALL_PACKAGES": "安裝其他App"}


def adb(*args, timeout=600):
    r = subprocess.run(["adb", *args], capture_output=True, text=True,
                       encoding="utf-8", errors="replace", timeout=timeout)
    if r.returncode != 0:
        raise RuntimeError((r.stderr or r.stdout).strip() or "ADB 指令失敗")
    return r.stdout.strip()


def sh(cmd):
    return adb("shell", cmd)


def vt_lookup(sha256, key):
    """只送出雜湊值,不上傳 APK。回傳 (惡意數, 說明)。"""
    req = urllib.request.Request(
        f"https://www.virustotal.com/api/v3/files/{sha256}",
        headers={"x-apikey": key})
    try:
        with urllib.request.urlopen(req, timeout=30) as res:
            s = json.load(res)["data"]["attributes"]["last_analysis_stats"]
        return s["malicious"], f"VT 惡意 {s['malicious']} / 可疑 {s['suspicious']}"
    except urllib.error.HTTPError as e:
        if e.code == 404:
            return 0, "VT 無紀錄(未知)"
        return 0, f"VT 查詢失敗 {e.code}"
    except Exception as e:
        return 0, f"VT 查詢失敗:{e}"


class App:
    def __init__(self, root):
        self.root, self.q = root, queue.Queue()
        self.cwd = ROOT_DIR
        self.stop = threading.Event()
        root.title("手機工具箱")
        root.geometry("900x600")
        self.status = tk.StringVar(value="請接上手機並開啟 USB 偵錯")
        tabs = ttk.Notebook(root)
        tabs.pack(fill="both", expand=True)
        ttk.Label(root, textvariable=self.status).pack(anchor="w", padx=8)
        self.build_info(tabs)
        self.build_virus(tabs)
        self.build_files(tabs)
        self.poll()

    # ---------- 共用 ----------
    def poll(self):
        while not self.q.empty():
            self.q.get()()
        self.root.after(100, self.poll)

    def ui(self, fn, *a, **kw):
        self.q.put(lambda: fn(*a, **kw))

    def run(self, job):
        def work():
            try:
                job()
            except Exception as e:
                self.ui(messagebox.showerror, "錯誤", str(e))
                self.ui(self.status.set, "發生錯誤")
        threading.Thread(target=work, daemon=True).start()

    def bar(self, parent, buttons):
        f = ttk.Frame(parent)
        f.pack(fill="x", padx=6, pady=6)
        for text, cmd in buttons:
            ttk.Button(f, text=text, command=cmd).pack(side="left", padx=2)
        return f

    def tab(self, tabs, title):
        f = ttk.Frame(tabs)
        tabs.add(f, text=title)
        return f

    # ---------- 手機掃描 ----------
    def build_info(self, tabs):
        f = self.tab(tabs, "手機掃描")
        self.bar(f, [("開始掃描", lambda: self.run(self.scan_info))])
        self.info = tk.Text(f, font=("Consolas", 11))
        self.info.pack(fill="both", expand=True)

    def scan_info(self):
        self.ui(self.status.set, "掃描手機中…")
        items = [("品牌", "getprop ro.product.brand"),
                 ("型號", "getprop ro.product.model"),
                 ("Android 版本", "getprop ro.build.version.release"),
                 ("安全性更新", "getprop ro.build.version.security_patch"),
                 ("儲存空間", "df -h /sdcard"),
                 ("電池(溫度單位 0.1°C)", "dumpsys battery"),
                 ("記憶體", "head -n 3 /proc/meminfo"),
                 ("已啟用的無障礙服務",
                  "settings get secure enabled_accessibility_services")]
        text = "\n\n".join(f"【{n}】\n{sh(c)}" for n, c in items)
        self.ui(self.info.delete, "1.0", "end")
        self.ui(self.info.insert, "end", text)
        self.ui(self.status.set, "手機掃描完成")

    # ---------- 掃毒 ----------
    def build_virus(self, tabs):
        f = self.tab(tabs, "掃毒")
        b = self.bar(f, [("開始掃毒", self.start_virus),
                         ("停止", self.stop.set),
                         ("解除安裝選取", self.uninstall),
                         ("處理疑似 App", self.review)])
        ttk.Label(b, text="VirusTotal API Key(選填)").pack(side="left", padx=8)
        self.key = ttk.Entry(b, show="*", width=30)
        self.key.pack(side="left")
        cols = ("風險", "套件名稱", "原因")
        self.apps = ttk.Treeview(f, columns=cols, show="headings")
        for c, w in zip(cols, (60, 260, 540)):
            self.apps.heading(c, text=c)
            self.apps.column(c, width=w)
        self.apps.pack(fill="both", expand=True)

    def start_virus(self):
        self.stop.clear()
        self.apps.delete(*self.apps.get_children())
        key = self.key.get().strip()
        self.run(lambda: self.scan_virus(key))

    def scan_virus(self, key):
        lines = sh("pm list packages -3 -i").splitlines()
        acc = sh("settings get secure enabled_accessibility_services")
        for i, line in enumerate(lines, 1):
            if self.stop.is_set():
                break
            parts = line.split()
            pkg = parts[0].removeprefix("package:")
            installer = parts[-1].removeprefix("installer=")
            self.ui(self.status.set, f"掃毒中 {i}/{len(lines)}:{pkg}")
            score, why = 0, []
            if installer not in STORES:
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
            bad = 0
            # 有 Key 時只查非官方來源或已有風險的 App,節省額度
            if key and score >= 2:
                paths = sh(f"pm path {shlex.quote(pkg)}").splitlines()
                for p in paths[:1]:
                    p = p.removeprefix("package:")
                    digest = sh(f"sha256sum {shlex.quote(p)}").split()[0]
                    bad, msg = vt_lookup(digest, key)
                    why.insert(0, msg)
                    self.stop.wait(15)  # 免費版每分鐘 4 次
            level = "危險" if bad >= 3 else "高" if score >= 4 or bad else \
                "中" if score >= 2 else "低"
            self.ui(self.apps.insert, "", 0 if level in ("危險", "高") else "end",
                    None, **{"values": (level, pkg, ";".join(why))})
        self.ui(self.status.set, "掃毒結束(風險高不代表一定是病毒,請自行確認)")
        self.ui(self.review, False)

    def uninstall(self):
        sel = self.apps.selection()
        if not sel:
            return
        pkg = self.apps.item(sel[0], "values")[1]
        if messagebox.askyesno("確認", f"解除安裝 {pkg}?App 資料會刪除。"):
            def job():
                adb("uninstall", pkg)
                self.ui(self.apps.delete, sel[0])
                self.ui(self.status.set, f"已解除安裝 {pkg}")
            self.run(job)

    def review(self, notify=True):
        """列出中風險以上的 App,由使用者勾選後解除安裝。"""
        items = [(i, self.apps.item(i, "values"))
                 for i in self.apps.get_children()]
        items = [(i, v) for i, v in items if v[0] != "低"]
        if not items:
            if notify:
                messagebox.showinfo("提示", "目前沒有疑似 App(請先掃毒)")
            return
        win = tk.Toplevel(self.root)
        win.title(f"疑似 App:{len(items)} 個")
        win.geometry("760x420")
        ttk.Label(win, text="疑似不代表是病毒。點一下選取要移除的 App,"
                  "不認得的先查清楚。").pack(anchor="w", padx=8, pady=6)

        def remove():
            chosen = [items[n] for n in box.curselection()]
            if not chosen:
                messagebox.showinfo("提示", "請先點選 App", parent=win)
                return
            names = "\n".join(v[1] for _, v in chosen[:15])
            if not messagebox.askyesno(
                    "確認", f"解除安裝 {len(chosen)} 個 App?資料會刪除。"
                    f"\n\n{names}", parent=win):
                return
            win.destroy()

            def job():
                failed = []
                for iid, v in chosen:
                    self.ui(self.status.set, f"解除安裝中:{v[1]}")
                    try:
                        adb("uninstall", v[1])
                        self.ui(self.apps.delete, iid)
                    except Exception:
                        failed.append(v[1])
                self.ui(self.status.set, "解除安裝結束")
                if failed:
                    self.ui(messagebox.showwarning, "無法移除,請在手機上操作",
                            "\n".join(failed))
            self.run(job)

        ttk.Button(win, text="解除安裝所選", command=remove).pack(
            side="bottom", pady=8)
        scroll = ttk.Scrollbar(win)
        scroll.pack(side="right", fill="y")
        box = tk.Listbox(win, selectmode="multiple",
                         yscrollcommand=scroll.set)
        box.pack(fill="both", expand=True, padx=8)
        scroll.config(command=box.yview)
        for _, v in items:
            box.insert("end", f"[{v[0]}] {v[1]}  {v[2]}")

    # ---------- 檔案管理 ----------
    def build_files(self, tabs):
        f = self.tab(tabs, "檔案管理")
        self.bar(f, [("上一層", self.up), ("重新整理", self.refresh),
                     ("下載到電腦", self.pull), ("上傳檔案", self.push),
                     ("新資料夾", self.mkdir), ("重新命名", self.rename),
                     ("刪除", self.delete)])
        self.path = tk.StringVar(value=self.cwd)
        ttk.Label(f, textvariable=self.path).pack(anchor="w", padx=8)
        self.files = tk.Listbox(f, font=("Consolas", 11))
        self.files.pack(fill="both", expand=True)
        self.files.bind("<Double-1>", self.open_dir)

    def selected(self):
        sel = self.files.curselection()
        if not sel:
            messagebox.showinfo("提示", "請先選取項目")
            return None
        return posixpath.join(self.cwd, self.files.get(sel[0]).rstrip("/"))

    def refresh(self):
        cwd = self.cwd

        def show(names):
            self.path.set(cwd)
            self.files.delete(0, "end")
            names.sort(key=lambda n: (not n.endswith("/"), n.lower()))
            self.files.insert("end", *names)

        def job():
            out = sh(f"ls -1Ap {shlex.quote(cwd + '/')}")
            self.ui(show, out.split("\n") if out else [])
        self.run(job)

    def open_dir(self, _):
        sel = self.files.curselection()
        if sel and self.files.get(sel[0]).endswith("/"):
            self.cwd = self.selected()
            self.refresh()

    def up(self):
        if self.cwd != ROOT_DIR:
            self.cwd = posixpath.dirname(self.cwd)
            self.refresh()

    def action(self, job, done):
        def work():
            self.ui(self.status.set, "處理中…")
            job()
            self.ui(self.status.set, done)
            self.ui(self.refresh)
        self.run(work)

    def pull(self):
        src = self.selected()
        dst = src and filedialog.askdirectory()
        if dst:
            self.action(lambda: adb("pull", src, dst, timeout=3600), "下載完成")

    def push(self):
        srcs, cwd = filedialog.askopenfilenames(), self.cwd
        if srcs:
            self.action(lambda: [adb("push", s, cwd + "/", timeout=3600)
                                 for s in srcs], "上傳完成")

    def mkdir(self):
        name = simpledialog.askstring("新資料夾", "名稱:")
        if name:
            p = shlex.quote(posixpath.join(self.cwd, name))
            self.action(lambda: sh(f"mkdir {p}"), "已建立")

    def rename(self):
        src = self.selected()
        name = src and simpledialog.askstring("重新命名", "新名稱:")
        if name and "/" not in name:
            dst = posixpath.join(self.cwd, name)
            self.action(lambda: sh(f"mv -n {shlex.quote(src)} {shlex.quote(dst)}"),
                        "已重新命名")

    def delete(self):
        p = self.selected()
        if p and messagebox.askyesno("確認刪除", f"永久刪除?\n{p}"):
            self.action(lambda: sh(f"rm -rf -- {shlex.quote(p)}"), "已刪除")


if __name__ == "__main__":
    window = tk.Tk()
    if not shutil.which("adb"):
        window.withdraw()
        messagebox.showerror("缺少 ADB", "請安裝 Android Platform-Tools 並加入 PATH")
    else:
        App(window)
        window.mainloop()
# -*- coding: utf-8 -*-
"""
WinLog2Syslog 控制台 (启动器)
- 单文件 exe 分发：内嵌 winlog2syslog_386.exe / winlog2syslog_amd64.exe / config.json
- 启动时自动释放内核与配置到程序同目录
- 自动识别系统架构，选用对应的内核文件
- 兼容 Python 3.8 (Win7 最后支持的版本) 与 Win7/8/10/11 32/64 位
"""
import json
import os
import platform
import shutil
import socket
import subprocess
import sys
import tkinter as tk
from pathlib import Path
from typing import List

from tkinter import filedialog, messagebox, ttk

# 内嵌资源名
KERNEL_386 = "winlog2syslog_386.exe"
KERNEL_AMD64 = "winlog2syslog_amd64.exe"
CONFIG_NAME = "config.json"


def resource_dir() -> Path:
    """PyInstaller 解包后的资源目录；源码运行时返回脚本所在目录。"""
    meipass = getattr(sys, "_MEIPASS", None)
    if meipass:
        return Path(meipass)
    return Path(__file__).resolve().parent


def get_base_dir() -> Path:
    """程序同目录：内核与配置释放到这里。"""
    if getattr(sys, "frozen", False):
        return Path(sys.executable).resolve().parent
    return Path(__file__).resolve().parent


def is_64bit_os() -> bool:
    """判断操作系统是否为 64 位（含 Wow64：32 位进程跑在 64 位系统上）。"""
    if os.name != "nt":
        return platform.machine().lower() in ("x86_64", "amd64", "arm64")
    # 64 位进程下 PROCESSOR_ARCHITECTURE 为 AMD64；32 位进程在 64 位系统上
    # PROCESSOR_ARCHITEW6432 会被设置
    arch = os.environ.get("PROCESSOR_ARCHITECTURE", "").upper()
    wow64 = os.environ.get("PROCESSOR_ARCHITEW6432", "").upper()
    if arch in ("AMD64", "IA64", "ARM64") or wow64:
        return True
    machine = platform.machine().upper()
    return machine in ("AMD64", "IA64", "ARM64")


def release_resources() -> str:
    """释放内嵌内核与配置到程序同目录，返回应选用的内核文件名。"""
    base = get_base_dir()
    res = resource_dir()
    errors = []

    # 配置：仅在不存在时释放，绝不覆盖用户已修改的配置
    cfg_dst = base / CONFIG_NAME
    cfg_src = res / CONFIG_NAME
    if not cfg_dst.exists() and cfg_src.exists():
        try:
            shutil.copy2(str(cfg_src), str(cfg_dst))
        except Exception as e:
            errors.append("配置: %s" % e)

    # 内核：源码运行时资源目录==同目录，无需复制；打包后总是释放确保版本一致
    chosen = KERNEL_AMD64 if is_64bit_os() else KERNEL_386
    for name in (KERNEL_386, KERNEL_AMD64):
        src = res / name
        dst = base / name
        if not src.exists():
            # 打包环境下缺少内嵌资源才是错误；源码运行时同目录即资源
            if not dst.exists():
                errors.append("缺少内核: %s" % name)
            continue
        if src.resolve() == dst.resolve():
            continue
        try:
            # 若目标正在运行（作为服务），覆盖会失败，此时忽略并提示
            shutil.copy2(str(src), str(dst))
        except Exception as e:
            errors.append("%s: %s" % (name, e))
    return chosen, errors


def default_config() -> dict:
    return {
        "server": "192.168.0.110",
        "port": 514,
        "protocol": "tcp",
        "tls_insecure_skip_verify": True,
        "format": "rfc3164",
        "facility": 3,
        "hostname": socket.gethostname() or "SERVER01",
        "app_name": "WinEventLog",
        "channels": ["Security", "System", "Application"],
        "exclude_event_ids": [7036, 7045],
        "min_level": 0,
        "poll_interval_sec": 5,
        "state_file": "state.json",
        "log_file": "winlog2syslog.log",
        "connect_timeout_sec": 5,
        "legacy_mode": "auto",
        "max_events_per_poll": 500,
        "spool_dir": "spool",
        "max_spool_mb": 100,
        "reliable": True,
    }


def parse_int_list(text: str) -> List[int]:
    result = []
    for part in text.split(","):
        part = part.strip()
        if part:
            result.append(int(part))
    return result


def parse_str_list(text: str, fallback: List[str]) -> List[str]:
    items = [p.strip() for p in text.split(",") if p.strip()]
    return items if items else fallback


class WinLogGUI:
    def __init__(self, root: tk.Tk, chosen_kernel: str) -> None:
        self.root = root
        self.root.title("WinLog2Syslog 控制台")
        self.root.geometry("960x700")
        self.root.minsize(820, 560)

        base = get_base_dir()
        self.exe_var = tk.StringVar(value=str(base / chosen_kernel))
        self.cfg_var = tk.StringVar(value=str(base / CONFIG_NAME))
        self.dark_mode = tk.BooleanVar(value=False)

        self.server_var = tk.StringVar()
        self.port_var = tk.StringVar()
        self.protocol_var = tk.StringVar()
        self.tls_skip_var = tk.BooleanVar()
        self.format_var = tk.StringVar()
        self.facility_var = tk.StringVar()
        self.hostname_var = tk.StringVar()
        self.app_name_var = tk.StringVar()
        self.channels_var = tk.StringVar()
        self.exclude_var = tk.StringVar()
        self.min_level_var = tk.StringVar()
        self.poll_var = tk.StringVar()
        self.legacy_var = tk.StringVar()
        self.max_events_var = tk.StringVar()
        self.spool_dir_var = tk.StringVar()
        self.max_spool_var = tk.StringVar()
        self.reliable_var = tk.BooleanVar()
        self.status_var = tk.StringVar(value="就绪")

        self._last_log_size = 0
        self._build_ui(chosen_kernel)
        self.load_config_to_ui(silent=True)
        self.apply_theme()
        self.schedule_log_poll()

    def _build_ui(self, chosen_kernel: str) -> None:
        top = ttk.Frame(self.root, padding=10)
        top.pack(fill="x")

        ttk.Label(top, text="内核 EXE:").grid(row=0, column=0, sticky="w", padx=(0, 6))
        ttk.Entry(top, textvariable=self.exe_var).grid(row=0, column=1, sticky="ew", padx=(0, 6))
        ttk.Button(top, text="浏览", command=self.pick_exe).grid(row=0, column=2, padx=(0, 10))

        ttk.Label(top, text="配置路径:").grid(row=0, column=3, sticky="w", padx=(0, 6))
        ttk.Entry(top, textvariable=self.cfg_var).grid(row=0, column=4, sticky="ew", padx=(0, 6))
        ttk.Button(top, text="浏览", command=self.pick_cfg).grid(row=0, column=5, padx=(0, 10))

        ttk.Checkbutton(top, text="深色模式", variable=self.dark_mode, command=self.apply_theme).grid(
            row=0, column=6, sticky="e"
        )
        top.columnconfigure(1, weight=1)
        top.columnconfigure(4, weight=1)

        ttk.Label(
            self.root,
            text="当前系统架构自动选用内核: %s（内核与配置已释放到程序同目录）" % chosen_kernel,
            foreground="#2b6cb0",
        ).pack(fill="x", padx=12, pady=(0, 4))

        # 配置区
        cfg_box = ttk.LabelFrame(self.root, text="转发与过滤配置", padding=10)
        cfg_box.pack(fill="x", padx=10, pady=(0, 8))

        fields = [
            ("群晖/目标 IP", self.server_var, 0, 0),
            ("端口", self.port_var, 0, 2),
            ("协议", self.protocol_var, 0, 4),
            ("Syslog 格式", self.format_var, 1, 0),
            ("Facility", self.facility_var, 1, 2),
            ("主机名", self.hostname_var, 1, 4),
            ("AppName", self.app_name_var, 2, 0),
            ("最低级别(0-4)", self.min_level_var, 2, 2),
            ("轮询秒数", self.poll_var, 2, 4),
        ]
        for label, var, r, c in fields:
            ttk.Label(cfg_box, text=label).grid(row=r, column=c, sticky="w", padx=(0, 6), pady=4)
            if label == "协议":
                w = ttk.Combobox(cfg_box, textvariable=var, values=["udp", "tcp", "tls"], state="readonly", width=14)
            elif label == "Syslog 格式":
                w = ttk.Combobox(cfg_box, textvariable=var, values=["rfc5424", "rfc3164"], state="readonly", width=14)
            else:
                w = ttk.Entry(cfg_box, textvariable=var, width=18)
            w.grid(row=r, column=c + 1, sticky="ew", padx=(0, 12), pady=4)

        ttk.Label(cfg_box, text="采集频道").grid(row=3, column=0, sticky="w", padx=(0, 6), pady=4)
        ttk.Entry(cfg_box, textvariable=self.channels_var).grid(row=3, column=1, columnspan=3, sticky="ew", padx=(0, 12), pady=4)

        ttk.Checkbutton(cfg_box, text="跳过 TLS 证书校验", variable=self.tls_skip_var).grid(
            row=3, column=4, columnspan=2, sticky="w", pady=4
        )

        ttk.Label(cfg_box, text="排除 EventID").grid(row=4, column=0, sticky="w", padx=(0, 6), pady=4)
        ttk.Entry(cfg_box, textvariable=self.exclude_var).grid(row=4, column=1, columnspan=3, sticky="ew", padx=(0, 12), pady=4)

        btn_row = ttk.Frame(cfg_box)
        btn_row.grid(row=4, column=4, columnspan=2, sticky="e")
        ttk.Button(btn_row, text="读取配置", command=lambda: self.load_config_to_ui(False)).pack(side="left", padx=4)
        ttk.Button(btn_row, text="保存配置", command=self.save_config_from_ui).pack(side="left", padx=4)

        for col in (1, 3, 5):
            cfg_box.columnconfigure(col, weight=1)

        # 兼容与可靠传输区
        adv_box = ttk.LabelFrame(self.root, text="版本兼容与可靠传输（等保合规）", padding=10)
        adv_box.pack(fill="x", padx=10, pady=(0, 8))

        adv_fields = [
            ("采集模式", self.legacy_var, 0, 0),
            ("每轮最大事件", self.max_events_var, 0, 2),
            ("断点续传目录", self.spool_dir_var, 0, 4),
            ("本地缓存上限MB", self.max_spool_var, 1, 0),
        ]
        for label, var, r, c in adv_fields:
            ttk.Label(adv_box, text=label).grid(row=r, column=c, sticky="w", padx=(0, 6), pady=4)
            if label == "采集模式":
                w = ttk.Combobox(adv_box, textvariable=var, values=["auto", "modern", "classic"], state="readonly", width=14)
            else:
                w = ttk.Entry(adv_box, textvariable=var, width=14)
            w.grid(row=r, column=c + 1, sticky="ew", padx=(0, 12), pady=4)

        ttk.Checkbutton(adv_box, text="失败落盘补发（强烈建议开启，防止断网丢日志）", variable=self.reliable_var).grid(
            row=1, column=2, columnspan=3, sticky="w", pady=4
        )
        for col in (1, 3, 5):
            adv_box.columnconfigure(col, weight=1)

        # 服务与测试操作区
        svc_box = ttk.LabelFrame(self.root, text="测试与 Windows 服务控制（安装/启停需管理员权限）", padding=10)
        svc_box.pack(fill="x", padx=10, pady=(0, 8))

        actions = [
            ("发送测试", self.test_send),
            ("安装服务", lambda: self.service_op("install")),
            ("启动服务", lambda: self.service_op("start")),
            ("停止服务", lambda: self.service_op("stop")),
            ("重启服务", lambda: self.service_op("restart")),
            ("查看状态", lambda: self.service_op("status")),
            ("卸载服务", lambda: self.service_op("uninstall")),
        ]
        for idx, (text, cb) in enumerate(actions):
            ttk.Button(svc_box, text=text, command=cb).grid(row=0, column=idx, padx=4, sticky="ew")
            svc_box.columnconfigure(idx, weight=1)

        # 日志区
        log_box = ttk.LabelFrame(self.root, text="运行日志", padding=10)
        log_box.pack(fill="both", expand=True, padx=10, pady=(0, 6))

        log_toolbar = ttk.Frame(log_box)
        log_toolbar.pack(fill="x", pady=(0, 6))
        ttk.Button(log_toolbar, text="立即刷新", command=self.poll_log_file).pack(side="left", padx=(0, 6))
        ttk.Button(log_toolbar, text="清空显示", command=self.clear_log_text).pack(side="left")

        text_frame = ttk.Frame(log_box)
        text_frame.pack(fill="both", expand=True)
        self.log_text = tk.Text(text_frame, wrap="none", font=("Consolas", 10), undo=False)
        y_scroll = ttk.Scrollbar(text_frame, orient="vertical", command=self.log_text.yview)
        x_scroll = ttk.Scrollbar(text_frame, orient="horizontal", command=self.log_text.xview)
        self.log_text.configure(yscrollcommand=y_scroll.set, xscrollcommand=x_scroll.set)

        self.log_text.grid(row=0, column=0, sticky="nsew")
        y_scroll.grid(row=0, column=1, sticky="ns")
        x_scroll.grid(row=1, column=0, sticky="ew")
        text_frame.rowconfigure(0, weight=1)
        text_frame.columnconfigure(0, weight=1)

        # 状态栏
        status_bar = ttk.Label(self.root, textvariable=self.status_var, relief="sunken", anchor="w", padding=(8, 4))
        status_bar.pack(fill="x", side="bottom")

    def apply_theme(self) -> None:
        style = ttk.Style(self.root)
        try:
            style.theme_use("clam")
        except tk.TclError:
            pass

        if self.dark_mode.get():
            bg, fg, entry_bg, accent = "#1e1f22", "#e4e6eb", "#2b2d31", "#35373c"
        else:
            bg, fg, entry_bg, accent = "#f5f6f8", "#1f2328", "#ffffff", "#e9ecef"

        self.root.configure(bg=bg)
        style.configure(".", background=bg, foreground=fg)
        style.configure("TLabelFrame", background=bg, foreground=fg)
        style.configure("TLabelFrame.Label", background=bg, foreground=fg)
        style.configure("TButton", background=accent, foreground=fg)
        style.configure("TCheckbutton", background=bg, foreground=fg)
        style.configure("TEntry", fieldbackground=entry_bg, foreground=fg)
        style.configure("TCombobox", fieldbackground=entry_bg, foreground=fg)
        self.log_text.configure(bg=entry_bg, fg=fg, insertbackground=fg)

    def pick_exe(self) -> None:
        p = filedialog.askopenfilename(filetypes=[("Executable", "*.exe"), ("All files", "*.*")])
        if p:
            self.exe_var.set(p)

    def pick_cfg(self) -> None:
        p = filedialog.askopenfilename(filetypes=[("JSON", "*.json"), ("All files", "*.*")])
        if p:
            self.cfg_var.set(p)
            self.load_config_to_ui(silent=True)

    def load_config_to_ui(self, silent: bool = False) -> None:
        cfg_path = Path(self.cfg_var.get())
        data = default_config()
        if cfg_path.exists():
            try:
                loaded = json.loads(cfg_path.read_text(encoding="utf-8"))
                data.update(loaded)
            except Exception as e:
                if not silent:
                    messagebox.showerror("读取失败", str(e))
                return
        elif not silent:
            messagebox.showinfo("提示", "配置文件不存在，已填入默认模板，点击“保存配置”即可生成。")

        self.server_var.set(str(data.get("server", "")))
        self.port_var.set(str(data.get("port", 514)))
        self.protocol_var.set(str(data.get("protocol", "tcp")))
        self.tls_skip_var.set(bool(data.get("tls_insecure_skip_verify", True)))
        self.format_var.set(str(data.get("format", "rfc3164")))
        self.facility_var.set(str(data.get("facility", 3)))
        self.hostname_var.set(str(data.get("hostname", "")))
        self.app_name_var.set(str(data.get("app_name", "WinEventLog")))
        self.channels_var.set(", ".join(data.get("channels", ["Security", "System", "Application"])))
        self.exclude_var.set(", ".join(str(x) for x in data.get("exclude_event_ids", [])))
        self.min_level_var.set(str(data.get("min_level", 0)))
        self.poll_var.set(str(data.get("poll_interval_sec", 5)))
        self.legacy_var.set(str(data.get("legacy_mode", "auto")))
        self.max_events_var.set(str(data.get("max_events_per_poll", 500)))
        self.spool_dir_var.set(str(data.get("spool_dir", "spool")))
        self.max_spool_var.set(str(data.get("max_spool_mb", 100)))
        self.reliable_var.set(bool(data.get("reliable", True)))
        self.status_var.set(f"已加载配置: {cfg_path}")

    def save_config_from_ui(self, silent: bool = False) -> bool:
        cfg_path = Path(self.cfg_var.get())
        try:
            data = default_config()
            if cfg_path.exists():
                data.update(json.loads(cfg_path.read_text(encoding="utf-8")))
            data.update({
                "server": self.server_var.get().strip(),
                "port": int(self.port_var.get().strip()),
                "protocol": self.protocol_var.get().strip().lower(),
                "tls_insecure_skip_verify": bool(self.tls_skip_var.get()),
                "format": self.format_var.get().strip().lower(),
                "facility": int(self.facility_var.get().strip()),
                "hostname": self.hostname_var.get().strip(),
                "app_name": self.app_name_var.get().strip() or "WinEventLog",
                "channels": parse_str_list(self.channels_var.get(), ["Security", "System", "Application"]),
                "exclude_event_ids": parse_int_list(self.exclude_var.get()),
                "min_level": int(self.min_level_var.get().strip()),
                "poll_interval_sec": int(self.poll_var.get().strip()),
                "legacy_mode": self.legacy_var.get().strip().lower() or "auto",
                "max_events_per_poll": int(self.max_events_var.get().strip() or 500),
                "spool_dir": self.spool_dir_var.get().strip() or "spool",
                "max_spool_mb": int(self.max_spool_var.get().strip() or 100),
                "reliable": bool(self.reliable_var.get()),
            })
            cfg_path.parent.mkdir(parents=True, exist_ok=True)
            cfg_path.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
            self.status_var.set(f"已保存配置: {cfg_path}")
            if not silent:
                messagebox.showinfo("保存成功", f"配置已写入:\n{cfg_path}")
            return True
        except Exception as e:
            messagebox.showerror("保存失败", str(e))
            return False

    def run_exe(self, args: List[str]) -> None:
        exe_path = Path(self.exe_var.get())
        if not exe_path.exists():
            messagebox.showerror("找不到内核 EXE", f"文件不存在:\n{exe_path}")
            return

        creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0) if os.name == "nt" else 0
        try:
            proc = subprocess.run(
                [str(exe_path)] + args,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                creationflags=creationflags,
            )
            out = (proc.stdout or "") + (proc.stderr or "")
            cmd_line = f"[CMD] {exe_path.name} {' '.join(args)}\n{out.strip()}\n"
            self.append_log(cmd_line)
            self.status_var.set(f"退出码 {proc.returncode}: {' '.join(args)}")
            if proc.returncode != 0:
                messagebox.showwarning("执行返回非零", out.strip() or f"退出码 {proc.returncode}")
        except Exception as e:
            self.append_log(f"[ERR] 执行失败: {e}\n")
            messagebox.showerror("执行失败", str(e))

    def test_send(self) -> None:
        cfg_path = Path(self.cfg_var.get())
        if not cfg_path.exists() and not self.save_config_from_ui():
            return
        self.run_exe(["-config", str(cfg_path), "-test"])

    def service_op(self, action: str) -> None:
        cfg_path = Path(self.cfg_var.get())
        if not self.save_config_from_ui(silent=True):
            return
        if action == "install":
            self.run_exe(["-config", str(cfg_path), "-service", "install"])
        elif action == "restart":
            self.run_exe(["-service", "restart"])
        else:
            self.run_exe(["-service", action])

    def append_log(self, text: str) -> None:
        if not text:
            return
        self.log_text.insert("end", text if text.endswith("\n") else text + "\n")
        self.log_text.see("end")

    def clear_log_text(self) -> None:
        self.log_text.delete("1.0", "end")

    def get_log_path(self) -> Path:
        cfg_path = Path(self.cfg_var.get())
        log_name = "winlog2syslog.log"
        if cfg_path.exists():
            try:
                data = json.loads(cfg_path.read_text(encoding="utf-8"))
                log_name = data.get("log_file", log_name)
            except Exception:
                pass
        p = Path(log_name)
        return p if p.is_absolute() else cfg_path.parent / p

    def poll_log_file(self) -> None:
        log_path = self.get_log_path()
        if log_path.exists():
            try:
                size = log_path.stat().st_size
                if size < self._last_log_size:
                    self._last_log_size = 0
                if size > self._last_log_size:
                    with log_path.open("r", encoding="utf-8", errors="replace") as f:
                        f.seek(self._last_log_size)
                        chunk = f.read()
                        self._last_log_size = f.tell()
                    self.append_log(chunk)
            except Exception:
                pass

    def schedule_log_poll(self) -> None:
        self.poll_log_file()
        self.root.after(2000, self.schedule_log_poll)


def main() -> None:
    chosen, errors = release_resources()
    root = tk.Tk()
    if errors:
        messagebox.showwarning("释放资源提示", "\n".join(errors))
    WinLogGUI(root, chosen)
    root.mainloop()


if __name__ == "__main__":
    main()

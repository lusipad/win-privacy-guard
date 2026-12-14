#!/usr/bin/env python3
"""
Windows 本地隐私防泄漏与 Claude 环境安全清理 — 图形界面 (Tkinter)
"""
from __future__ import annotations

import ctypes
import datetime as dt
import os
from pathlib import Path
import queue
import subprocess
import sys
import threading
import tkinter as tk
from tkinter import filedialog, messagebox, scrolledtext, ttk
from typing import Any, Dict, List

import guard_core as core


def relaunch_as_admin() -> None:
    script = str(Path(__file__).resolve())
    python_exe = sys.executable
    params = f'"{script}"'
    ctypes.windll.shell32.ShellExecuteW(None, "runas", python_exe, params, None, 1)


class PrivacyGuardApp(tk.Tk):
    def __init__(self) -> None:
        super().__init__()
        self.title("Win Privacy Guard — 本机防泄漏体检 & Claude 安全清理")
        self.geometry("1040x700")
        self.minsize(900, 600)

        self.log_queue: "queue.Queue[str]" = queue.Queue()
        self.net_results: List[core.CheckResult] = []
        self.claude_audit_data: Dict[str, Any] = {}
        self.busy = False

        self._setup_styles()
        self._build_ui()
        self._poll_log_queue()
        self.after(200, self.run_full_audit)

    def _setup_styles(self) -> None:
        style = ttk.Style(self)
        for theme in ("vista", "xpnative", "clam"):
            if theme in style.theme_names():
                style.theme_use(theme)
                break
        style.configure("Title.TLabel", font=("Microsoft YaHei UI", 13, "bold"))
        style.configure("Sub.TLabel", font=("Microsoft YaHei UI", 9))
        style.configure("Treeview", rowheight=26, font=("Microsoft YaHei UI", 9))
        style.configure("Treeview.Heading", font=("Microsoft YaHei UI", 9, "bold"))

    def _build_ui(self) -> None:
        # Top Header
        header = ttk.Frame(self, padding=(12, 10, 12, 6))
        header.pack(fill=tk.X)

        left = ttk.Frame(header)
        left.pack(side=tk.LEFT, fill=tk.X, expand=True)
        ttk.Label(left, text="Win Privacy Guard", style="Title.TLabel").pack(anchor=tk.W)
        self.summary_var = tk.StringVar(value="正在初始化体检...")
        ttk.Label(left, textvariable=self.summary_var, style="Sub.TLabel").pack(anchor=tk.W, pady=(2, 0))

        right = ttk.Frame(header)
        right.pack(side=tk.RIGHT)
        admin = core.is_admin()
        admin_text = "权限：管理员 (可一键修复)" if admin else "权限：普通用户 (仅只读体检)"
        admin_fg = "#0a7a2f" if admin else "#b45309"
        tk.Label(right, text=admin_text, fg=admin_fg, font=("Microsoft YaHei UI", 9, "bold")).pack(side=tk.LEFT, padx=(0, 8))
        if not admin:
            ttk.Button(right, text="以管理员身份重启", command=self._on_elevate).pack(side=tk.LEFT, padx=(0, 6))
        ttk.Button(right, text="导出 Markdown 报告", command=self._on_export_report).pack(side=tk.LEFT)

        # Notebook
        self.notebook = ttk.Notebook(self)
        self.notebook.pack(fill=tk.BOTH, expand=True, padx=12, pady=(4, 6))

        self._build_network_tab()
        self._build_claude_tab()

        # Log Pane
        log_frame = ttk.LabelFrame(self, text="运行日志", padding=6)
        log_frame.pack(fill=tk.BOTH, expand=False, padx=12, pady=(0, 10))
        self.log_text = scrolledtext.ScrolledText(
            log_frame, height=8, font=("Consolas", 9), state=tk.DISABLED, wrap=tk.WORD
        )
        self.log_text.pack(fill=tk.BOTH, expand=True)

    def _build_network_tab(self) -> None:
        tab = ttk.Frame(self.notebook, padding=10)
        self.notebook.add(tab, text="  1. 网络与浏览器防泄漏体检  ")

        btn_bar = ttk.Frame(tab)
        btn_bar.pack(fill=tk.X, pady=(0, 8))
        self.btn_net_audit = ttk.Button(btn_bar, text="一键体检", command=self.run_network_audit)
        self.btn_net_audit.pack(side=tk.LEFT, padx=(0, 6))
        self.btn_net_fix = ttk.Button(btn_bar, text="一键修复全部风险项", command=self.run_network_fix_all)
        self.btn_net_fix.pack(side=tk.LEFT, padx=(0, 6))
        self.btn_net_fix_sel = ttk.Button(btn_bar, text="仅修复选中项", command=self.run_network_fix_selected)
        self.btn_net_fix_sel.pack(side=tk.LEFT, padx=(0, 6))
        self.btn_net_rollback = ttk.Button(btn_bar, text="恢复系统默认设置", command=self.run_network_rollback)
        self.btn_net_rollback.pack(side=tk.RIGHT)

        cols = ("status", "category", "title", "detail", "fixable")
        tree_wrap = ttk.Frame(tab)
        tree_wrap.pack(fill=tk.BOTH, expand=True)
        self.net_tree = ttk.Treeview(tree_wrap, columns=cols, show="headings", selectmode="extended")
        self.net_tree.heading("status", text="状态")
        self.net_tree.heading("category", text="类别")
        self.net_tree.heading("title", text="检查项")
        self.net_tree.heading("detail", text="详情说明")
        self.net_tree.heading("fixable", text="自动修复")
        self.net_tree.column("status", width=70, anchor=tk.CENTER)
        self.net_tree.column("category", width=105, anchor=tk.W)
        self.net_tree.column("title", width=230, anchor=tk.W)
        self.net_tree.column("detail", width=480, anchor=tk.W)
        self.net_tree.column("fixable", width=80, anchor=tk.CENTER)

        self.net_tree.tag_configure("PASS", foreground="#0a7a2f")
        self.net_tree.tag_configure("WARN", foreground="#c2410c")
        self.net_tree.tag_configure("INFO", foreground="#1d4ed8")
        self.net_tree.tag_configure("ERROR", foreground="#b91c1c")

        ysb = ttk.Scrollbar(tree_wrap, orient=tk.VERTICAL, command=self.net_tree.yview)
        self.net_tree.configure(yscrollcommand=ysb.set)
        self.net_tree.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        ysb.pack(side=tk.RIGHT, fill=tk.Y)

    def _build_claude_tab(self) -> None:
        tab = ttk.Frame(self.notebook, padding=10)
        self.notebook.add(tab, text="  2. Claude 本机安全清理  ")

        top = ttk.Frame(tab)
        top.pack(fill=tk.X, pady=(0, 8))

        self.scope_cache_var = tk.BooleanVar(value=True)
        self.scope_account_var = tk.BooleanVar(value=False)

        ttk.Checkbutton(
            top, text="cache（缓存、日志、stats-cache）", variable=self.scope_cache_var, command=self.run_claude_audit
        ).pack(side=tk.LEFT, padx=(0, 12))
        ttk.Checkbutton(
            top, text="account（凭据文件 + JSON 旧账号字段，清除登录态）", variable=self.scope_account_var, command=self.run_claude_audit
        ).pack(side=tk.LEFT, padx=(0, 12))

        self.btn_claude_audit = ttk.Button(top, text="只读审计", command=self.run_claude_audit)
        self.btn_claude_audit.pack(side=tk.LEFT, padx=(0, 6))
        self.btn_claude_clean = ttk.Button(top, text="备份并执行清理", command=self.run_claude_clean)
        self.btn_claude_clean.pack(side=tk.LEFT, padx=(0, 6))
        ttk.Button(top, text="打开备份目录", command=self._open_backups_dir).pack(side=tk.RIGHT)

        note = (
            "安全边界：自动备份至 ~/ClaudeBackups/ 并逐文件 SHA-256 校验；严格保留对话历史 (projects/sessions/history.jsonl)、"
            "skills、plugins、settings.json、CLAUDE.md、MCP；不改 userID/machineID；检测到 Claude 运行时自动中止。"
        )
        ttk.Label(tab, text=note, wraplength=980, foreground="#4b5563").pack(anchor=tk.W, pady=(0, 6))

        self.claude_proc_var = tk.StringVar(value="进程检查：等待审计...")
        ttk.Label(tab, textvariable=self.claude_proc_var, font=("Microsoft YaHei UI", 9, "bold")).pack(anchor=tk.W, pady=(0, 6))

        cols = ("action", "target", "detail")
        tree_wrap = ttk.Frame(tab)
        tree_wrap.pack(fill=tk.BOTH, expand=True)
        self.claude_tree = ttk.Treeview(tree_wrap, columns=cols, show="headings")
        self.claude_tree.heading("action", text="操作类型")
        self.claude_tree.heading("target", text="目标路径（相对用户目录）")
        self.claude_tree.heading("detail", text="说明 / 命中字段")
        self.claude_tree.column("action", width=140, anchor=tk.CENTER)
        self.claude_tree.column("target", width=470, anchor=tk.W)
        self.claude_tree.column("detail", width=340, anchor=tk.W)

        ysb = ttk.Scrollbar(tree_wrap, orient=tk.VERTICAL, command=self.claude_tree.yview)
        self.claude_tree.configure(yscrollcommand=ysb.set)
        self.claude_tree.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        ysb.pack(side=tk.RIGHT, fill=tk.Y)

    def log(self, msg: str) -> None:
        stamp = dt.datetime.now().strftime("%H:%M:%S")
        self.log_queue.put(f"[{stamp}] {msg}")

    def _poll_log_queue(self) -> None:
        try:
            while True:
                line = self.log_queue.get_nowait()
                self.log_text.configure(state=tk.NORMAL)
                self.log_text.insert(tk.END, line + "\n")
                self.log_text.see(tk.END)
                self.log_text.configure(state=tk.DISABLED)
        except queue.Empty:
            pass
        self.after(120, self._poll_log_queue)

    def _set_busy(self, busy: bool) -> None:
        self.busy = busy
        state = tk.DISABLED if busy else tk.NORMAL
        for btn in (
            self.btn_net_audit,
            self.btn_net_fix,
            self.btn_net_fix_sel,
            self.btn_net_rollback,
            self.btn_claude_audit,
            self.btn_claude_clean,
        ):
            btn.configure(state=state)

    def _run_bg(self, fn) -> None:
        if self.busy:
            return
        self._set_busy(True)

        def worker():
            try:
                fn()
            except Exception as exc:
                self.log(f"[ERROR] {type(exc).__name__}: {exc}")
                self.after(0, lambda: messagebox.showerror("执行出错", str(exc)))
            finally:
                self.after(0, lambda: self._set_busy(False))

        threading.Thread(target=worker, daemon=True).start()

    def _selected_claude_scopes(self) -> List[str]:
        scopes = []
        if self.scope_cache_var.get():
            scopes.append("cache")
        if self.scope_account_var.get():
            scopes.append("account")
        return scopes

    def _refresh_net_tree(self, results: List[core.CheckResult]) -> None:
        self.net_results = results
        for row in self.net_tree.get_children():
            self.net_tree.delete(row)
        warn_count = 0
        pass_count = 0
        for r in results:
            if r.status == "WARN":
                warn_count += 1
            elif r.status == "PASS":
                pass_count += 1
            self.net_tree.insert(
                "",
                tk.END,
                iid=r.id,
                values=(r.status, r.category, r.title, r.detail, "支持" if r.fixable else "只读"),
                tags=(r.status,),
            )
        self.summary_var.set(f"网络体检结果：通过 {pass_count} 项 | 存在风险 {warn_count} 项 | 共 {len(results)} 项")

    def _refresh_claude_tree(self, data: Dict[str, Any]) -> None:
        self.claude_audit_data = data
        for row in self.claude_tree.get_children():
            self.claude_tree.delete(row)
        procs = data.get("running_processes") or []
        if procs:
            self.claude_proc_var.set(f"进程守卫：检测到运行中 ({', '.join(procs)}) — 请先正常退出再清理")
        else:
            self.claude_proc_var.set("进程守卫：未检测到 Claude 进程运行（可安全操作）")

        moves = data.get("move_candidates") or []
        edits = data.get("edit_candidates") or []
        for m in moves:
            self.claude_tree.insert("", tk.END, values=("移入隔离目录", m, "先 SHA-256 备份后移出原路径"))
        for e in edits:
            self.claude_tree.insert(
                "", tk.END, values=("仅删白名单字段", e["path"], f"移除字段: {', '.join(e['keys'])}（保留其余字段）")
            )
        if not moves and not edits:
            self.claude_tree.insert("", tk.END, values=("干净", "当前所选档位无待清理项", "无需修改"))

    def run_full_audit(self) -> None:
        def task():
            self.log("开始执行全量只读体检（网络防泄漏 + Claude 环境）...")
            net = core.audit_network_and_privacy()
            scopes = self._selected_claude_scopes() or ["cache"]
            ca = core.audit_claude(scopes=scopes)
            self.after(0, lambda: self._refresh_net_tree(net))
            self.after(0, lambda: self._refresh_claude_tree(ca))
            self.log("全量只读体检完成。")

        self._run_bg(task)

    def run_network_audit(self) -> None:
        def task():
            self.log("开始执行网络与浏览器防泄漏体检...")
            net = core.audit_network_and_privacy()
            self.after(0, lambda: self._refresh_net_tree(net))
            self.log("网络体检完成。")

        self._run_bg(task)

    def _do_network_fix(self, ids: List[str]) -> None:
        if not ids:
            messagebox.showinfo("提示", "当前没有需要自动修复的风险项。")
            return
        if not core.is_admin() and any(i != "wsl_config" for i in ids):
            if messagebox.askyesno("需要管理员权限", "部分网络与注册表加固需要管理员权限。是否立即以管理员身份重启？"):
                self._on_elevate()
            return
        if not messagebox.askyesno("确认执行加固", f"即将自动修复以下 {len(ids)} 项：\n" + "\n".join(f"- {i}" for i in ids) + "\n\n是否继续？"):
            return

        def task():
            self.log(f"开始执行自动修复: {ids}")
            outcomes = core.apply_network_fixes(selected_ids=ids, log=self.log)
            net = core.audit_network_and_privacy()
            self.after(0, lambda: self._refresh_net_tree(net))
            ok_cnt = sum(1 for _, ok, _ in outcomes if ok)
            fail_cnt = len(outcomes) - ok_cnt
            self.log(f"修复完成：成功 {ok_cnt} 项，失败/跳过 {fail_cnt} 项。")
            self.after(0, lambda: messagebox.showinfo("加固完成", f"成功 {ok_cnt} 项，失败/跳过 {fail_cnt} 项。\n若修改了浏览器策略，请重启 Chrome/Edge 或重载 chrome://policy。"))

        self._run_bg(task)

    def run_network_fix_all(self) -> None:
        ids = [r.id for r in self.net_results if r.status == "WARN" and r.fixable]
        self._do_network_fix(ids)

    def run_network_fix_selected(self) -> None:
        sel = list(self.net_tree.selection())
        fixable = {r.id for r in self.net_results if r.fixable}
        ids = [i for i in sel if i in fixable]
        if not ids:
            messagebox.showinfo("提示", "请先在列表中选中至少一个支持自动修复的项目。")
            return
        self._do_network_fix(ids)

    def run_network_rollback(self) -> None:
        if not core.is_admin():
            if messagebox.askyesno("需要管理员权限", "恢复系统默认设置需要管理员权限。是否立即以管理员身份重启？"):
                self._on_elevate()
            return
        if not messagebox.askyesno(
            "确认恢复默认设置",
            "将重新开启物理网卡 IPv6 与 NetBIOS 默认值，并清除 DNS/mDNS/Chrome/Edge/传递优化策略键。\n是否继续？",
        ):
            return

        def task():
            self.log("正在恢复系统默认网络与策略设置...")
            core.rollback_network_fixes(log=self.log)
            net = core.audit_network_and_privacy()
            self.after(0, lambda: self._refresh_net_tree(net))
            self.log("恢复完成。")

        self._run_bg(task)

    def run_claude_audit(self) -> None:
        scopes = self._selected_claude_scopes()
        if not scopes:
            self._refresh_claude_tree({"running_processes": [], "scopes": [], "move_candidates": [], "edit_candidates": []})
            return

        def task():
            self.log(f"开始只读审计 Claude 环境 (scopes={scopes})...")
            ca = core.audit_claude(scopes=scopes)
            self.after(0, lambda: self._refresh_claude_tree(ca))
            self.log(f"审计完成：待移出 {len(ca['move_candidates'])} 项，待清理字段 {len(ca['edit_candidates'])} 个 JSON。")

        self._run_bg(task)

    def run_claude_clean(self) -> None:
        scopes = self._selected_claude_scopes()
        if not scopes:
            messagebox.showwarning("未选择档位", "请至少勾选 cache 或 account 中的一个清理档位。")
            return
        moves = self.claude_audit_data.get("move_candidates") or []
        edits = self.claude_audit_data.get("edit_candidates") or []
        if not moves and not edits:
            messagebox.showinfo("无需清理", "当前所选档位下没有需要清理的项目。")
            return
        warn_extra = "\n注意：已勾选 account，将清除本机登录状态，需重新登录。" if "account" in scopes else ""
        if not messagebox.askyesno(
            "确认备份并清理 Claude 本机数据",
            f"档位：{', '.join(scopes)}\n待移出：{len(moves)} 项\n待清理白名单字段：{len(edits)} 个 JSON\n\n"
            f"执行前会先完整备份至 ~/ClaudeBackups/ 并逐文件校验 SHA-256。{warn_extra}\n\n确认执行？",
        ):
            return

        def task():
            self.log(f"开始执行 Claude 安全清理 (scopes={scopes})...")
            rep = core.apply_claude_cleanup(scopes=scopes, log=self.log)
            ca = core.audit_claude(scopes=scopes)
            self.after(0, lambda: self._refresh_claude_tree(ca))
            self.after(
                0,
                lambda: messagebox.showinfo(
                    "清理完成",
                    f"状态：{rep.get('status')}\n已移出：{len(rep.get('moved', []))} 项\n已修改 JSON：{len(rep.get('edited', []))} 个\n"
                    f"备份位置：{rep.get('backup', '无')}",
                ),
            )

        self._run_bg(task)

    def _open_backups_dir(self) -> None:
        d = Path.home() / "ClaudeBackups"
        d.mkdir(parents=True, exist_ok=True)
        os.startfile(str(d))

    def _on_elevate(self) -> None:
        try:
            relaunch_as_admin()
            self.destroy()
        except Exception as exc:
            messagebox.showerror("提权失败", str(exc))

    def _on_export_report(self) -> None:
        default_name = f"privacy-audit-{dt.datetime.now().strftime('%Y%m%d-%H%M%S')}.md"
        path = filedialog.asksaveasfilename(
            title="导出体检报告",
            initialfile=default_name,
            defaultextension=".md",
            filetypes=[("Markdown 文件", "*.md"), ("所有文件", "*.*")],
        )
        if not path:
            return
        out = core.export_markdown_report(self.net_results, self.claude_audit_data, Path(path))
        self.log(f"已导出报告: {out}")
        messagebox.showinfo("导出成功", f"体检报告已保存至：\n{out}")


def main() -> None:
    if sys.platform != "win32":
        print("仅支持 Windows 平台", file=sys.stderr)
        sys.exit(1)
    app = PrivacyGuardApp()
    app.mainloop()


if __name__ == "__main__":
    main()

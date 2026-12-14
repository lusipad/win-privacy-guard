#!/usr/bin/env python3
"""
Windows 本地隐私防泄漏与 Claude 环境安全清理 — 命令行入口
示例：
  python cli.py audit
  python cli.py fix
  python cli.py rollback
  python cli.py claude-audit --scope cache --scope account
  python cli.py claude-clean --scope cache --scope account --apply
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys

import guard_core as core


def cmd_audit(args: argparse.Namespace) -> int:
    net = core.audit_network_and_privacy()
    claude = core.audit_claude(scopes=("cache", "account"))
    if args.json:
        print(json.dumps({
            "is_admin": core.is_admin(),
            "network": [r.to_dict() for r in net],
            "claude": claude,
        }, ensure_ascii=False, indent=2))
    else:
        print("=== 一、Windows 网络与浏览器防泄漏体检 ===")
        print(f"管理员权限: {'是' if core.is_admin() else '否'}")
        for r in net:
            tag = f"[{r.status:<4}]"
            print(f"{tag} ({r.category}) {r.title}")
            print(f"       {r.detail}")
            if r.status == "WARN" and r.recommendation:
                print(f"       建议: {r.recommendation}")
        print("\n=== 二、Claude 本机只读审计 (cache + account) ===")
        print(f"运行中进程: {claude['running_processes'] or '无'}")
        print(f"待移出项 ({len(claude['move_candidates'])}):")
        for m in claude["move_candidates"]:
            print(f"  - {m}")
        print(f"含旧账号字段 JSON ({len(claude['edit_candidates'])}):")
        for e in claude["edit_candidates"]:
            print(f"  - {e['path']} -> {e['keys']}")

    if args.export:
        out = core.export_markdown_report(net, claude, Path(args.export))
        print(f"\n已导出 Markdown 报告: {out}")
    return 0


def cmd_fix(args: argparse.Namespace) -> int:
    selected = args.only if args.only else None
    outcomes = core.apply_network_fixes(selected_ids=selected, log=print)
    failed = [o for o in outcomes if not o[1]]
    print(f"\n完成：成功 {len(outcomes) - len(failed)} 项，失败/跳过 {len(failed)} 项。")
    return 1 if failed else 0


def cmd_rollback(_args: argparse.Namespace) -> int:
    outcomes = core.rollback_network_fixes(log=print)
    failed = [o for o in outcomes if not o[1]]
    return 1 if failed else 0


def cmd_claude_audit(args: argparse.Namespace) -> int:
    scopes = args.scope or ["cache", "account"]
    data = core.audit_claude(scopes=scopes)
    print(json.dumps(data, ensure_ascii=False, indent=2))
    return 0


def cmd_claude_clean(args: argparse.Namespace) -> int:
    scopes = args.scope or ["cache"]
    data = core.audit_claude(scopes=scopes)
    print(json.dumps({"mode": "apply" if args.apply else "audit", **data}, ensure_ascii=False, indent=2))
    if not args.apply:
        print("\n提示：当前为只读预览，如需真正备份并清理请添加 --apply 参数。")
        return 0
    if not data["move_candidates"] and not data["edit_candidates"]:
        print("\n未发现可清理项。")
        return 0
    if not args.yes:
        if not sys.stdin.isatty():
            print("错误：交互确认需要真实终端（或显式传入 --yes）。", file=sys.stderr)
            return 2
        if input("按上述清单先备份校验再执行清理，请输入 CONFIRM：").strip() != "CONFIRM":
            print("已取消，未修改任何文件。")
            return 0
    rep = core.apply_claude_cleanup(scopes=scopes, log=print)
    print(json.dumps(rep, ensure_ascii=False, indent=2))
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="Win Privacy Guard — Windows 防泄漏一键体检与 Claude 安全清理工具")
    sub = p.add_subparsers(dest="command", required=True)

    pa = sub.add_parser("audit", help="只读全量体检（网络防泄漏 + Claude 本机审计）")
    pa.add_argument("--json", action="store_true", help="输出 JSON 格式")
    pa.add_argument("--export", help="同时导出 Markdown 报告到指定路径")
    pa.set_defaults(func=cmd_audit)

    pf = sub.add_parser("fix", help="一键修复网络与浏览器防泄漏项（需要管理员权限）")
    pf.add_argument("--only", action="append", help="仅修复指定检查项 ID，可多次传入")
    pf.set_defaults(func=cmd_fix)

    pr = sub.add_parser("rollback", help="恢复系统默认网络与注册表策略设置")
    pr.set_defaults(func=cmd_rollback)

    pca = sub.add_parser("claude-audit", help="仅只读审计 Claude 本机文件")
    pca.add_argument("--scope", action="append", choices=["cache", "account"])
    pca.set_defaults(func=cmd_claude_audit)

    pcc = sub.add_parser("claude-clean", help="备份校验并清理 Claude 本机缓存/账号字段")
    pcc.add_argument("--scope", action="append", choices=["cache", "account"])
    pcc.add_argument("--apply", action="store_true", help="真正执行修改（不加此参数仅预览）")
    pcc.add_argument("--yes", action="store_true", help="跳过终端 CONFIRM 确认")
    pcc.set_defaults(func=cmd_claude_clean)

    return p


def main() -> None:
    if sys.platform != "win32":
        print("仅支持 Windows 平台", file=sys.stderr)
        sys.exit(1)
    parser = build_parser()
    args = parser.parse_args()
    try:
        rc = args.func(args)
    except Exception as exc:
        print(f"停止: {type(exc).__name__}: {exc}", file=sys.stderr)
        sys.exit(1)
    sys.exit(rc)


if __name__ == "__main__":
    main()

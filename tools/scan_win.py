# -*- coding: utf-8 -*-
"""校验现有 Windows 特征码能命中哪些版本 —— 纯字节扫描 + .pdata 入口校验。

与 Android 版的 scan.py 对应，但多了一步：**每一个命中都用 .pdata 查一遍
是不是函数入口**。x64 是变长指令，在函数中间下钩子会覆盖半条指令、破坏栈帧，
后果比 ARM 那边更严重，所以这个校验不能省。

用法:
    python tools/scan_win.py Minecraft.Windows.exe
    python tools/scan_win.py --json report.json Minecraft.Windows.exe
    python tools/scan_win.py --derive Minecraft.Windows.exe   # 扫不到时顺便推导
"""
from __future__ import annotations

import json
import sys

import winpe

# mod（ForceCloseOreUI-windows）SIG_FALLBACK 里的全部 9 条，按版本从新到旧。
# 与 mod 源码逐字对应；改这里之前先确认 mod 那边也改了。
SIGS: list[tuple[str, str]] = [
    ("1.26.40~50 relaxed",
     "55 41 57 41 56 41 55 41 54 56 57 53 48 81 EC ? ? ? ? 48 8D AC 24 ? ? ? ? "
     "48 C7 85 ? ? ? ? ? ? ? ? 44 88 8D ? ? ? ? 44 88 85 ? ? ? ? 48 89 D7"),
    ("1.26.60",
     "55 41 57 41 56 41 55 41 54 56 57 53 48 81 EC ? ? ? ? 48 8D AC 24 ? ? ? ? "
     "48 C7 85 ? ? ? ? ? ? ? ? 44 88 8D ? ? ? ? 45 89 C6"),
    ("1.26.50",
     "55 41 57 41 56 41 55 41 54 56 57 53 48 81 EC E8 01 00 00 48 8D AC 24 ? ? ? ? "
     "48 C7 85 ? ? ? ? ? ? ? ? 44 88 8D 5E"),
    ("1.26.20/30",
     "55 41 57 41 56 41 55 41 54 56 57 53 48 81 EC D8 01 00 00 48 8D AC 24 ? ? ? ? "
     "48 C7 85 ? ? ? ? ? ? ? ? 45 89 CE"),
    ("early-1",
     "40 53 55 56 57 41 54 41 55 41 56 41 57 48 83 EC 68 48 8B 05 ? ? ? ? "
     "48 33 C4 48 89 44 24 ? 49 8B E9 4C 89 44 24 ? 4C 8B EA 48 8B F9 48 89 4C 24"),
    ("early-2",
     "40 53 55 56 57 41 54 41 55 41 56 41 57 48 83 EC 78 48 8B 05 ? ? ? ? "
     "48 33 C4 48 89 44 24 ? 49 8B E9 4C 89 44 24"),
    ("early-3",
     "40 55 53 56 57 41 54 41 55 41 56 41 57 48 8D AC 24 ? ? ? ? 48 81 EC 18 02 00 00 "
     "48 8B 05 ? ? ? ? 48 33 C4 48 89 85 ? ? ? ? 49 8B F1 4C 89 44 24"),
    ("early-4",
     "40 55 53 56 57 41 54 41 55 41 56 41 57 48 8D AC 24 ? ? ? ? 48 81 EC B8 01 00 00 "
     "48 8B 05 ? ? ? ? 48 33 C4 48 89 85 ? ? ? ? 49 8B F1 4C 89 44 24"),
    ("early-5",
     "40 55 53 56 57 41 54 41 55 41 56 41 57 48 8D AC 24 ? ? ? ? 48 81 EC 98 01 00 00 "
     "48 8B 05 ? ? ? ? 48 33 C4 48 89 85 ? ? ? ? 4D 8B F1 4C 89 44 24"),
]

MAX_HITS = 6


def scan_one(blob: bytes, base: int, ft: winpe.FunctionTable, sig: str):
    """返回 [(rva, is_entry, func_size)]。"""
    rows = []
    for h in winpe.scan(blob, sig, MAX_HITS):
        rva = base + h
        f = ft.containing(rva)
        rows.append((rva, ft.is_entry(rva), (f[1] - f[0]) if f else None))
    return rows


def main(argv: list[str]) -> int:
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

    args = argv[1:]
    out_json = None
    if "--json" in args:
        i = args.index("--json")
        out_json = args[i + 1]
        args = args[:i] + args[i + 2:]
    paths = [a for a in args if not a.startswith("--")]
    if not paths:
        print("用法: python tools/scan_win.py [--json report.json] <Minecraft.Windows.exe> [...]")
        return 2

    report = {}
    for path in paths:
        pe = winpe.Pe(path)
        sec, blob = pe.text()
        ft = winpe.FunctionTable(pe)
        base = sec["addr"]
        print(f"\n=== {path} ===")
        print(f"    .text rva=0x{base:X} size=0x{sec['size']:,}  "
              f".pdata {len(ft):,} 个函数")

        rows = []
        for name, sig in SIGS:
            hits = scan_one(blob, base, ft, sig)
            usable = [h for h in hits if h[1]]
            if not hits:
                label = "-"
            elif usable:
                label = f"HIT {len(hits)} (入口 {len(usable)})"
            else:
                label = f"HIT {len(hits)} ⚠️ 均非入口"
            print(f"    {name:22} {label:22}" +
                  ("  " + ", ".join(
                      f"0x{h[0]:X}" + ("✓" if h[1] else "✗") +
                      (f"({h[2]}B)" if h[2] else "")
                      for h in hits) if hits else ""))
            rows.append({"sig": name, "hits": [
                {"rva": hex(h[0]), "is_entry": h[1], "func_size": h[2]}
                for h in hits]})
        report[path] = rows
        pe.close()

    if out_json:
        json.dump(report, open(out_json, "w", encoding="utf-8"),
                  indent=1, ensure_ascii=False)
        print(f"\nwrote {out_json}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))

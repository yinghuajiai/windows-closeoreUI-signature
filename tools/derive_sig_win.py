# -*- coding: utf-8 -*-
"""从 Minecraft.Windows.exe 自动推导 OreUI 配置函数的特征码 —— 不需要 IDA。

思路（四步）：
  1. 定位锚点字符串：OreUI 路由串（/oreui-marketplace/search 等）在 .rdata 里，
     位置稳定且跨版本存在。
  2. 找引用：在 .text 里找 RIP 相对引用，disp32 解出的目标等于这些字符串的
     那些位置，就是「代码里用到这个路由」的地方。
  3. 归到函数：PE 带 .pdata（异常目录），里面是 RUNTIME_FUNCTION 数组，
     直接二分查出每个引用属于哪个函数 —— 不需要像 Android 版那样回溯猜测。
  4. 打分挑目标：目标函数引用的锚点**种类**最多（本机 1.26.65.1 实测，真正的
     OreUI 配置函数一次引用 6 条不同路由，其他候选都只引用 1~2 条），
     再用序言形态加权。

用法:
    python tools/derive_sig_win.py Minecraft.Windows.exe
    python tools/derive_sig_win.py Minecraft.Windows.exe --json out.json
    python tools/derive_sig_win.py appx/manifest --appx      # 从 .appx 包取 exe
"""
from __future__ import annotations

import json
import sys
import zipfile

import winpe

MAX_PROLOGUE_INSNS = 24
MAX_HITS = 6


# --------------------------------------------------------------------------
# 打分
# --------------------------------------------------------------------------
def prologue_score(prologue, n_distinct_anchors: int, func_size: int) -> int:
    """给序言打分。

    「引用密度」单独用会骗人 —— 1.26.65.1 上引用最多的候选是个 34KB 的巨型
    函数，引用 4 条路由；真正的目标引用 6 条**不同**路由。所以这里主要看
    去重后的锚点种类数，序言形态只做加成。
    """
    if not prologue:
        return -1
    classes = [winpe.classify(ins) for _rva, ins in prologue]
    score = 0
    score += 8 * n_distinct_anchors            # 主判据：覆盖了几种路由
    if classes and classes[0] == "push":
        score += 3                             # 以 push 开场
    score += 2 * min(classes.count("push"), 8)
    if "sub_rsp" in classes:
        score += 3
    if "lea_rbp" in classes:
        score += 2
    if any(c == "mov_reg" and winpe.mov_reg_is_arg(ins)
           for (_r, ins), c in zip(prologue, classes)):
        score += 4                             # 有「参数落款」
    # 过大的函数通常是聚合器/虚表分发，不是我们要的配置入口
    if func_size > 60000:
        score -= 6
    return score


# --------------------------------------------------------------------------
# 定位
# --------------------------------------------------------------------------
def collect_candidates(pe: winpe.Pe, ft: winpe.FunctionTable):
    """返回 {函数起始 rva: {"anchors": set, "refs": int, "size": int}}。"""
    sec, blob = pe.text()
    base = sec["addr"]
    anchors = winpe.find_anchor_rvas(pe)
    if not anchors:
        raise SystemExit("在 PE 里找不到任何 OreUI 路由字符串")

    targets = {}
    for name, vas in anchors.items():
        for va in vas:
            targets[va] = name
    refs = winpe.find_refs_to(base, blob, targets)

    cands: dict[int, dict] = {}
    for name, rvas in refs.items():
        for r in rvas:
            f = ft.containing(r)
            if not f:
                continue
            entry = cands.setdefault(f[0], {"anchors": set(), "refs": 0,
                                            "size": f[1] - f[0]})
            entry["anchors"].add(name)
            entry["refs"] += 1
    return cands, anchors, refs


def collect_prologue(blob: bytes, base: int, func_rva: int,
                     max_insn: int = MAX_PROLOGUE_INSNS):
    """从函数入口开始解码序言；遇到不认识的类别或结束符即停止。"""
    off = func_rva - base
    out = []
    i = off
    for _ in range(max_insn):
        ins = winpe.decode(blob, i)
        if ins is None:
            break
        if winpe.is_terminator(ins):
            break
        if winpe.classify(ins) is None:
            break
        out.append((base + (i - off), ins))
        i += ins.length
    return out


# --------------------------------------------------------------------------
# 自验
# --------------------------------------------------------------------------
def self_verify(blob: bytes, base: int, sig: str, ft: winpe.FunctionTable):
    hits = winpe.scan(blob, sig, MAX_HITS)
    rvas = [base + h for h in hits]
    entries = [r for r in rvas if ft.is_entry(r)]
    return rvas, entries


def main(argv):
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

    args = [a for a in argv[1:] if not a.startswith("--")]
    out_json = None
    if "--json" in argv:
        out_json = argv[argv.index("--json") + 1]
    if not args:
        print("用法: python tools/derive_sig_win.py <Minecraft.Windows.exe> [--json out.json]")
        return 2

    path = args[0]
    pe = winpe.Pe(path)
    sec, blob = pe.text()
    ft = winpe.FunctionTable(pe)
    base = sec["addr"]

    print(f"file    : {path}")
    print(f"image   : base=0x{pe.image_base:X}  .text rva=0x{base:X} size=0x{sec['size']:X}")
    print(f".pdata  : {len(ft):,} 个函数（权威函数边界表）")

    cands, anchors, refs = collect_candidates(pe, ft)
    print(f"\n锚点字符串 {len(anchors)} 种，命中引用 {sum(len(v) for v in refs.values())} 处")
    for name in sorted(anchors):
        print(f"  {name:30} rva=0x{anchors[name][0]:X}  "
              f"refs={len(refs.get(name, []))}")

    if not cands:
        print("\n[-] 没有任何引用能归到 .pdata 里的函数，失败")
        return 1

    scored = []
    for func_rva, info in cands.items():
        pro = collect_prologue(blob, base, func_rva)
        sc = prologue_score(pro, len(info["anchors"]), info["size"])
        scored.append((sc, len(info["anchors"]), info["refs"], func_rva, pro, info))
    scored.sort(key=lambda t: (-t[0], -t[1], -t[2]))

    print(f"\n候选函数（共 {len(scored)} 个，按锚点覆盖数 + 序言形态打分）：")
    for sc, na, nr, rva, pro, info in scored[:8]:
        print(f"  func 0x{rva:<9X} score={sc:4}  anchors={na}  refs={nr:2}  "
              f"size={info['size']:6}  prologue={len(pro)} insn")

    sc, na, nr, best_rva, pro, info = scored[0]
    print(f"\n选中函数 0x{best_rva:X}（覆盖 {na} 种路由，{nr} 处引用，{info['size']} 字节）")
    print("引用的路由：")
    for a in sorted(info["anchors"]):
        print(f"  {a}")

    if not pro:
        print("\n[-] 序言为空，无法生成特征码")
        return 1

    print(f"\n序言 {len(pro)} 条指令：")
    for k, (rva, ins) in enumerate(pro):
        cls = winpe.classify(ins)
        flag = ""
        if cls == "mov_reg" and winpe.mov_reg_is_arg(ins):
            flag = "   <- 版本落款（整条保留）"
        print(f"  [{k:02}] 0x{rva:<9X} {ins.raw.hex(' ').upper():<26} {cls}{flag}")

    sig = winpe.build_pattern(pro)
    print(f"\n生成特征码：\n{sig}\n")

    # ---- 自验 ----
    rvas, entries = self_verify(blob, base, sig, ft)
    print(f"自验：命中 {len(rvas)} 处 -> {[hex(r) for r in rvas] or '无'}")
    print(f"      位于 .pdata 函数入口：{len(entries)} 处 {[hex(r) for r in entries]}")
    if len(rvas) == 1 and len(entries) == 1:
        print("      ✅ 唯一命中且位于函数入口，可直接使用")
    elif entries:
        if best_rva in entries:
            print("      ✅ 目标函数在命中之列，可用")
        else:
            print("      ⚠️ 命中含函数入口，但目标不在其中，请人工复核")
    elif rvas:
        print("      ❌ 命中处均不在函数入口 —— x64 变长指令下这是危险的，"
              "绝不能在此下钩子")
    else:
        print("      ❌ 连自己都扫不到，模式生成有误")

    if out_json:
        json.dump({
            "file": path,
            "image_base": hex(pe.image_base),
            "func_rva": best_rva,
            "func_va": hex(pe.image_base + best_rva),
            "func_size": info["size"],
            "anchors": sorted(info["anchors"]),
            "refs": nr,
            "prologue": [
                {"rva": hex(r), "bytes": ins.raw.hex(" ").upper(),
                 "cls": winpe.classify(ins)} for r, ins in pro
            ],
            "signature": sig,
            "self_verify_hits": [hex(r) for r in rvas],
            "self_verify_entries": [hex(r) for r in entries],
        }, open(out_json, "w", encoding="utf-8"), indent=1, ensure_ascii=False)
        print(f"\nwrote {out_json}")

    pe.close()
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))

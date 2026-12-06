# -*- coding: utf-8 -*-
"""macOS / Linux 之外的平台也能跑的快速自检。

不依赖游戏文件：用 mod 里 1.26.60 那条特征码的已知固定字节，验证
  * 特征码解析 / anchor 提取
  * x64 指令解码与分类
  * 通配化生成

用法:
    python tools/test_selfcheck.py
"""
from __future__ import annotations

import sys

import winpe

FAILS: list[str] = []


def check(name: str, got, want):
    ok = got == want
    print(f"  {'ok  ' if ok else 'FAIL'} {name}")
    if not ok:
        print(f"        得到 {got!r}")
        print(f"        期望 {want!r}")
        FAILS.append(name)


# --------------------------------------------------------------------------
# 1. 特征码解析与 anchor
# --------------------------------------------------------------------------
def test_pattern():
    print("\n[特征码解析]")
    pat = winpe.parse_pattern("55 41 ? ? 45")
    check("parse 固定/通配", pat, [0x55, 0x41, -1, -1, 0x45])

    off, anc = winpe.anchor_of(pat)
    check("anchor 取到最长固定段", (off, anc), (0, b"\x55\x41"))

    off, anc = winpe.anchor_of(winpe.parse_pattern("? ? 45 89 C6 48"))
    check("anchor 跳过前导通配", (off, anc), (2, b"\x45\x89\xc6\x48"))

    check("scan 命中", winpe.scan(b"\x00\x55\x41\xff\xff\x45\x00",
                                  "55 41 ? ? 45"), [1])
    check("scan 未命中", winpe.scan(b"\x00\x55\x42\xff\xff\x45\x00",
                                    "55 41 ? ? 45"), [])


# --------------------------------------------------------------------------
# 2. x64 解码：拿 1.26.60/1.26.65.1 真实序言逐条验
# --------------------------------------------------------------------------
PROLOGUE_HEX = (
    "55"                      # push rbp
    "41 57"                   # push r15
    "41 56"                   # push r14
    "41 55"                   # push r13
    "41 54"                   # push r12
    "56"                      # push rsi
    "57"                      # push rdi
    "53"                      # push rbx
    "48 81 EC 88 01 00 00"    # sub rsp, 0x188
    "48 8D AC 24 80 00 00 00"  # lea rbp, [rsp+0x80]
    "48 C7 85 00 01 00 00 FE FF FF FF"   # mov qword [rbp+0x100], -2
    "44 88 8D FF 00 00 00"    # mov [rbp+0xFF], r9b
    "45 89 C6"                # mov r14d, r8d   ← 版本落款
    "48 89 D7"                # mov rdi, rdx
    "48 89 CE"                # mov rsi, rcx
)


def test_decode():
    print("\n[x64 解码 + 分类]")
    buf = bytes.fromhex(PROLOGUE_HEX)
    want = [
        ("push", "55"),
        ("push", "41 57"),
        ("push", "41 56"),
        ("push", "41 55"),
        ("push", "41 54"),
        ("push", "56"),
        ("push", "57"),
        ("push", "53"),
        ("sub_rsp", "48 81 EC 88 01 00 00"),
        ("lea_rbp", "48 8D AC 24 80 00 00 00"),
        ("mov_slot_imm", "48 C7 85 00 01 00 00 FE FF FF FF"),
        ("mov_slot_byte", "44 88 8D FF 00 00 00"),
        ("mov_reg", "45 89 C6"),
        ("mov_reg", "48 89 D7"),
        ("mov_reg", "48 89 CE"),
    ]
    i = 0
    for k, (cls_want, raw_want) in enumerate(want):
        ins = winpe.decode(buf, i)
        if ins is None:
            FAILS.append(f"decode #{k}")
            print(f"  FAIL decode #{k}")
            return
        check(f"#{k:02} 长度", ins.raw.hex(" ").upper(), raw_want)
        check(f"#{k:02} 分类", winpe.classify(ins), cls_want)
        i += ins.length
    check("整段解析长度", i, len(buf))

    print("\n[参数落款识别]")
    ins = winpe.decode(bytes.fromhex("4589C6"), 0)     # mov r14d, r8d  89 /r
    check("45 89 C6 是落款", winpe.mov_reg_is_arg(ins), True)
    ins = winpe.decode(bytes.fromhex("4889D7"), 0)     # mov rdi, rdx   89 /r
    check("48 89 D7 是落款（源 rdx）", winpe.mov_reg_is_arg(ins), True)
    ins = winpe.decode(bytes.fromhex("4889CE"), 0)     # mov rsi, rcx   89 /r
    check("48 89 CE 是落款（源 rcx）", winpe.mov_reg_is_arg(ins), True)
    ins = winpe.decode(bytes.fromhex("4C89FB"), 0)     # mov rbx, r15   源非参数
    check("4C 89 FB 不是落款", winpe.mov_reg_is_arg(ins), False)
    ins = winpe.decode(bytes.fromhex("488B85 70010000".replace(" ", "")), 0)
    check("内存操作不是落款", winpe.mov_reg_is_arg(ins), False)


# --------------------------------------------------------------------------
# 3. 通配化：固定字节必须与 mod 的 1.26.60 一致
# --------------------------------------------------------------------------
SIG_1260 = (
    "55 41 57 41 56 41 55 41 54 56 57 53 48 81 EC ? ? ? ? "
    "48 8D AC 24 ? ? ? ? 48 C7 85 ? ? ? ? ? ? ? ? "
    "44 88 8D ? ? ? ? 45 89 C6"
)


def test_build_pattern():
    print("\n[通配化 —— 与 mod 1.26.60 逐字节对照]")
    buf = bytes.fromhex(PROLOGUE_HEX)
    pro = []
    i = 0
    while True:
        ins = winpe.decode(buf, i)
        if ins is None or winpe.classify(ins) is None:
            break
        # 1.26.60 那条只到 45 89 C6；后面的 48 89 D7/48 89 CE 不在其中，
        # 所以截到这里为止来比对前缀。
        pro.append((i, ins))
        i += ins.length
        if ins.raw.hex(" ").upper() == "45 89 C6":
            break

    got = winpe.build_pattern(pro).split()
    want = SIG_1260.split()
    check("长度", len(got), len(want))
    n = min(len(got), len(want))
    fixed_total = sum(1 for t in want if t != "?")
    fixed_ok = 0
    for k in range(n):
        check(f"字节 {k:02} (期望 {want[k]})", got[k], want[k])
        if want[k] != "?" and got[k] == want[k]:
            fixed_ok += 1
    check(f"{fixed_total} 个固定字节全部吻合", fixed_ok, fixed_total)

    print("\n[通配化 —— 可变字段确实被抹掉]")
    pat = winpe.parse_pattern(" ".join(want))
    # 栈帧大小 imm32（位置 15..18）、lea disp32（23..26）、
    # mov_slot_imm 的 disp32+imm32（30..37）、mov [rbp+d],r 的 disp32（41..44）
    for lo, hi, why in ((15, 18, "sub rsp imm32"),
                        (23, 26, "lea disp32"),
                        (30, 37, "mov [rbp+d],imm 的 disp32+imm32"),
                        (41, 44, "mov [rbp+d],reg 的 disp32")):
        check(f"{why} 已通配", all(pat[k] == -1 for k in range(lo, hi + 1)), True)


# --------------------------------------------------------------------------
# 4. 扫描器的 anchor 加速不能改变结果
# --------------------------------------------------------------------------
def test_scan_equivalence():
    print("\n[anchor 加速等价性]")
    import random
    random.seed(0)
    data = bytes(random.randrange(256) for _ in range(4096))
    sig = "55 41 57 ? ? 48 81 EC"
    pat = winpe.parse_pattern(sig)
    naive = [i for i in range(len(data) - len(pat) + 1)
             if all(b < 0 or data[i + k] == b for k, b in enumerate(pat))]
    check("与朴素扫描结果一致", winpe.scan(data, sig), naive[:6])


def main() -> int:
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass
    test_pattern()
    test_decode()
    test_build_pattern()
    test_scan_equivalence()
    print()
    if FAILS:
        print(f"❌ {len(FAILS)} 项失败：")
        for f in FAILS:
            print("   -", f)
        return 1
    print("✅ 全部通过")
    return 0


if __name__ == "__main__":
    sys.exit(main())

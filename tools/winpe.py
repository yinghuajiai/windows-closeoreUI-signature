# -*- coding: utf-8 -*-
"""Windows PE / x64 共用底座：解析 PE、找锚点、定位引用、用 .pdata 求函数边界、
解码序言并生成特征码。

与 Android 版（tools/derive_sig.py）的核心差异：

  * Android 没有权威的函数边界表，只能「从引用处往回扫，看谁像函数头」——
    README 里那几条 1.21.132.1 / 1.26.0.2 的误命中就是这么来的。
  * Windows 的 PE 带 .pdata（异常目录），里面是 RUNTIME_FUNCTION 数组，
    每项 [BeginAddress, EndAddress, UnwindInfoAddress)。这就是一张**精确的
    函数边界表**。本机实测 1.26.65.1 有 991,822 项，平均函数 240 字节。
    所以这里不做回溯猜测，直接查表。

  * Android 是 AArch64，操作码在高字节，所以约定「抹掉低 3 字节、保留最高字节」。
    x64 是变长指令，操作码在最前面，因此通配策略完全不同：按解码出的字段
    （寄存器号、位移、立即数）逐字节决定，见 CLASS_RULES。

用法（供 derive_sig_win.py / scan_win.py 调用）:
    from winpe import Pe, find_anchor_rvas, find_refs_to, FunctionTable
"""
from __future__ import annotations

import bisect
import mmap
import struct

# 跨版本都存在的 OreUI 路由串。Windows 版实测：1.26.65.1 的 .rdata 里
# 下面绝大多数**只出现 1 次**，所以直接定位就足够稳，不需要按引用数排序。
ANCHOR_STRINGS = [
    b"/oreui-marketplace/search",
    b"/oreui-marketplace/wishlist",
    b"/start-from-template",
    b"/create-new-world",
    b"/player-permissions",
    b"/send-invites",
    b"/gameplay/bedtime",
    b"/main-menu",
]


# --------------------------------------------------------------------------
# PE
# --------------------------------------------------------------------------
class Pe:
    """极简 PE32+ 解析：段表、可选头、可选的数据目录里的 .pdata。"""

    def __init__(self, path: str):
        self.path = path
        self.f = open(path, "rb")
        self.size = self.f.seek(0, 2)
        self.mm = mmap.mmap(self.f.fileno(), 0, access=mmap.ACCESS_READ)
        self._parse()

    # -- 解析 -------------------------------------------------------------
    def _parse(self):
        mm = self.mm
        if mm[:2] != b"MZ":
            raise SystemExit("不是 PE 文件（缺 MZ 头）")
        e_lfanew = struct.unpack_from("<I", mm, 0x3C)[0]
        if mm[e_lfanew:e_lfanew + 4] != b"PE\0\0":
            raise SystemExit("不是 PE 文件（缺 PE 签名）")

        machine, nsec, _, _, _, optsz, _ = struct.unpack_from(
            "<HHIIIHH", mm, e_lfanew + 4)
        if machine != 0x8664:
            raise SystemExit(f"只支持 x64 PE（machine=0x{machine:04X}）")

        opt = e_lfanew + 24
        magic = struct.unpack_from("<H", mm, opt)[0]
        if magic != 0x20B:
            raise SystemExit(f"只支持 PE32+（magic=0x{magic:03X}）")
        self.image_base = struct.unpack_from("<Q", mm, opt + 24)[0]
        # NumberOfRvaAndSizes @ opt+108, 目录从 opt+112 开始，每项 8 字节
        ndir = struct.unpack_from("<I", mm, opt + 108)[0]
        self.dirs = []
        for i in range(min(ndir, 16)):
            rva, sz = struct.unpack_from("<II", mm, opt + 112 + i * 8)
            self.dirs.append((rva, sz))
        # 异常目录 = index 3
        self.pdata = self.dirs[3] if ndir > 3 else (0, 0)

        sec_off = opt + optsz
        self.secs = []
        for i in range(nsec):
            o = sec_off + i * 40
            name = mm[o:o + 8].rstrip(b"\0").decode("latin-1")
            vsize, vaddr, rawsize, rawptr = struct.unpack_from("<IIII", mm, o + 8)
            flags = struct.unpack_from("<I", mm, o + 36)[0]
            self.secs.append({
                "name": name, "addr": vaddr,
                "vsize": vsize, "off": rawptr, "size": rawsize, "flags": flags,
            })

    # -- 映射 -------------------------------------------------------------
    def section(self, name: str):
        for s in self.secs:
            if s["name"] == name and s["size"]:
                return s
        return None

    def rva_to_off(self, rva: int):
        for s in self.secs:
            span = max(s["vsize"], s["size"])
            if s["addr"] <= rva < s["addr"] + span:
                delta = rva - s["addr"]
                if delta >= s["size"]:
                    return None          # 落在未初始化尾部
                return s["off"] + delta
        return None

    def read_rva(self, rva: int, size: int) -> bytes | None:
        off = self.rva_to_off(rva)
        if off is None or off + size > self.size:
            return None
        return self.mm[off:off + size]

    def cstr_rva(self, rva: int, limit: int = 128) -> str | None:
        off = self.rva_to_off(rva)
        if off is None:
            return None
        raw = self.mm[off:off + limit].split(b"\0")[0]
        if not raw:
            return None
        try:
            return raw.decode("utf-8")
        except UnicodeDecodeError:
            return None

    def text(self):
        s = self.section(".text")
        if not s:
            raise SystemExit("找不到 .text")
        return s, self.mm[s["off"]:s["off"] + s["size"]]

    def close(self):
        try:
            self.mm.close()
        finally:
            self.f.close()


# --------------------------------------------------------------------------
# 锚点与引用
# --------------------------------------------------------------------------
def find_anchor_rvas(pe: Pe):
    """在可读数据段里找锚点字符串，返回 {字符串: [rva, ...]}。"""
    out: dict[str, list[int]] = {}
    for s in pe.secs:
        if not s["size"] or s["flags"] & 0x20000000:   # 跳过可执行段
            continue
        blob = pe.mm[s["off"]:s["off"] + s["size"]]
        if len(blob) < 16:
            continue
        for pat in ANCHOR_STRINGS:
            base = 0
            while True:
                idx = blob.find(pat, base)
                if idx < 0:
                    break
                out.setdefault(pat.decode(), []).append(s["addr"] + idx)
                base = idx + 1
    return out


# mod=00 rm=101 的 ModRM 字节：RIP 相对寻址
#   0x05 add/xor/and..., 0x0D or, 0x15 adc, 0x1D sbb, 0x25 and, 0x2D sub,
#   0x35 xor, 0x3D cmp；配合 REX.R 变成 05|08 等。
RIP_MODRM = frozenset(
    ((r << 3) | 5) for r in range(8)
)


def find_refs_to(text_rva: int, blob: bytes, targets: dict[int, str],
                 limit_per_target: int = 24) -> dict[str, list[int]]:
    """在 .text 里找 RIP 相对引用，disp32 解出的目标落在 targets 里。

    RIP 相对寻址里 mod=00/rm=101 时编码是 [ModRM][disp32]，指令末尾就在
    ModRM 之后 5 字节，与前面有几个前缀字节无关。所以
        目标 = rva(ModRM) + 5 + disp32
    不用管指令多长。

    注意 Windows 上字符串不只用 LEA(48 8D) 加载：1.26.65.1 里这些路由串是
    用 `0F 28 05 disp32`（movaps xmm0, [rip+..]）按 16 字节块搬走的，
    只扫 8D/8B 会漏掉大部分。这里不限定操作码。
    """
    out: dict[str, list[int]] = {}
    n = len(blob)
    inv = targets
    i = 0
    # 逐个 ModRM 候选扫描。用 bytes.find 按首字节分组会更快，但可读性优先；
    # 实测 250MB 的 .text 约 6 秒，可以接受。
    modrm_set = RIP_MODRM
    while True:
        i = next_modrm(blob, i, modrm_set)
        if i < 0 or i + 5 > n:
            break
        disp = struct.unpack_from("<i", blob, i + 1)[0]
        tgt = text_rva + i + 5 + disp
        name = inv.get(tgt)
        if name is not None and len(out.get(name, ())) < limit_per_target:
            out.setdefault(name, []).append(text_rva + i)
        i += 1
    return out


def next_modrm(blob: bytes, start: int, modrm_set) -> int:
    """从 start 起找下一个属于 modrm_set 的字节位置。"""
    for b in range(len(modrm_set)):
        pass
    # 用 find 逐个候选字节搜，比逐字节 Python 循环快得多
    lo = min(modrm_set)
    hi = max(modrm_set)
    pos = start
    n = len(blob)
    while pos < n:
        # 先快速跳到可能区间
        chunk = blob.find(bytes([lo]), pos)
        if chunk < 0:
            return -1
        for delta in range(0, hi - lo + 1):
            p = chunk + delta
            if p >= n:
                return -1
            if blob[p] in modrm_set:
                return p
        pos = chunk + 1
    return -1


# --------------------------------------------------------------------------
# 函数边界：.pdata
# --------------------------------------------------------------------------
class FunctionTable:
    """.pdata 的 RUNTIME_FUNCTION 数组，作为权威的函数边界表。"""

    def __init__(self, pe: Pe):
        rva, size = pe.pdata
        self.entries: list[tuple[int, int]] = []
        self.starts: list[int] = []
        if rva and size:
            blob = pe.read_rva(rva, size)
            if blob:
                n = len(blob) // 12
                prev_end = -1
                for i in range(n):
                    begin, end, _u = struct.unpack_from("<III", blob, i * 12)
                    if not begin or end <= begin:
                        continue
                    # 表按 BeginAddress 升序，理论上严格递增；保险起见过滤乱序项
                    if begin <= prev_end:
                        continue
                    self.entries.append((begin, end))
                    prev_end = end
                self.starts = [e[0] for e in self.entries]

    def __len__(self):
        return len(self.entries)

    def containing(self, rva: int):
        """返回包含 rva 的函数 (begin, end)，没有则 None。"""
        i = bisect.bisect_right(self.starts, rva) - 1
        if i >= 0:
            b, e = self.entries[i]
            if b <= rva < e:
                return b, e
        return None

    def is_entry(self, rva: int) -> bool:
        i = bisect.bisect_left(self.starts, rva)
        return i < len(self.starts) and self.starts[i] == rva


# --------------------------------------------------------------------------
# x64 变长指令解码（只为序言服务，不求完整）
# --------------------------------------------------------------------------
LEGACY_PREFIX = frozenset((0x66, 0x67, 0xF0, 0xF2, 0xF3,
                           0x2E, 0x36, 0x3E, 0x26, 0x64, 0x65))

# 1 字节操作码：无 ModRM 的
NO_MODRM_1 = set(range(0x50, 0x60)) | set(range(0x90, 0x98)) | {
    0xC3, 0xCB, 0xCC, 0x90, 0xC9,
}
# 1 字节操作码：imm 长度
IMM8_1 = set(range(0x70, 0x80)) | {0x6A, 0xA8, 0xB0, 0xB1, 0xB2, 0xB3,
                                   0xB4, 0xB5, 0xB6, 0xB7, 0xCD, 0xE4, 0xE6}
IMM32_1 = {0x68, 0xE8, 0xE9, 0xA9}
IMM16_1 = {0xC2, 0xCA}

# 0F 映射里确定有 ModRM 的（其余按有 ModRM 兜底）
NO_MODRM_0F = {0x05, 0x06, 0x07, 0x08, 0x09, 0x0B, 0x0E, 0x30, 0x31,
               0x32, 0x33, 0x34, 0x35, 0x37, 0xA0, 0xA1, 0xA2, 0xA8, 0xA9,
               0xAA, 0x77, 0xC8, 0xC9, 0xCA, 0xCB, 0xCC, 0xCD, 0xCE, 0xCF}
# 0F 映射：紧跟 imm8
IMM8_0F = set(range(0x70, 0x74)) | {0xA4, 0xAC, 0xBA, 0xC2, 0xC4, 0xC5, 0xC6}
# 0F 映射：紧跟 imm32（条件跳转 0F 80-8F）
IMM32_0F = set(range(0x80, 0x90))


class Insn:
    """解码出的一条指令。"""

    __slots__ = ("start", "length", "prefixes", "rex", "opmap", "opcode",
                 "modrm", "mod", "reg", "rm", "sib", "disp_off", "disp_size",
                 "imm_off", "imm_size", "raw")

    def __init__(self):
        self.prefixes = b""
        self.rex = 0
        self.modrm = None
        self.mod = None
        self.reg = None
        self.rm = None
        self.sib = None
        self.disp_off = None
        self.disp_size = 0
        self.imm_off = None
        self.imm_size = 0

    def __repr__(self):
        return (f"<Insn {self.raw.hex(' ').upper()} "
                f"op={self.opmap}:{self.opcode:02X} len={self.length}>")


def decode(buf: bytes, i: int, end: int | None = None) -> Insn | None:
    """解码 buf[i:] 处的一条 x64 指令；不认识的返回 None（调用方应当停止）。"""
    if end is None:
        end = len(buf)
    ins = Insn()
    ins.start = i
    p = i
    while p < end and buf[p] in LEGACY_PREFIX:
        p += 1
    ins.prefixes = buf[i:p]
    if p < end and 0x40 <= buf[p] <= 0x4F:
        ins.rex = buf[p]
        p += 1
    if p >= end:
        return None
    ins.opmap = 1
    op = buf[p]
    p += 1
    if op == 0x0F:
        ins.opmap = 2
        if p >= end:
            return None
        op = buf[p]
        p += 1
        if op in (0x38, 0x3A):
            ins.opmap = 3 if op == 0x38 else 4
            if p >= end:
                return None
            op = buf[p]
            p += 1
    ins.opcode = op

    has_modrm = False
    imm_size = 0
    if ins.opmap == 1:
        if op in NO_MODRM_1:
            has_modrm = False
        elif op in IMM8_1:
            has_modrm = False
            imm_size = 1
        elif op in IMM32_1:
            has_modrm = False
            imm_size = 4
        elif op in IMM16_1:
            has_modrm = False
            imm_size = 2
        elif 0xB8 <= op <= 0xBF:                 # mov r64, imm64（REX.W）
            has_modrm = False
            imm_size = 8 if (ins.rex & 0x08) else 4
        elif op in (0xF6, 0xF7):                 # group 3：按 reg 字段定 imm
            has_modrm = True
        elif op in (0x80, 0x81, 0x83, 0xC0, 0xC1,
                    0xC6, 0xC7, 0x69, 0x6B, 0xA8, 0xE4, 0xE6):
            has_modrm = True
        else:
            has_modrm = True
    else:
        if ins.opmap == 2:
            has_modrm = op not in NO_MODRM_0F
            if op in IMM8_0F:
                imm_size = 1
            elif op in IMM32_0F:
                imm_size = 4
        else:
            has_modrm = True

    ins.modrm = None
    if has_modrm:
        if p >= end:
            return None
        modrm = buf[p]
        ins.modrm = p
        ins.mod = modrm >> 6
        ins.reg = ((modrm >> 3) & 7) | (8 if ins.rex & 0x04 else 0)
        rm_low = modrm & 7
        ins.rm = rm_low | (8 if ins.rex & 0x01 else 0)
        p += 1
        disp_size = 0
        if ins.mod != 3:
            if rm_low == 4:                      # SIB
                if p >= end:
                    return None
                ins.sib = buf[p]
                p += 1
                sib_base = ins.sib & 7
                if ins.mod == 0 and sib_base == 5:
                    disp_size = 4
            if ins.mod == 1:
                disp_size = 1
            elif ins.mod == 2:
                disp_size = 4
            elif ins.mod == 0 and rm_low == 5:
                disp_size = 4                    # RIP 相对
        if disp_size:
            ins.disp_off = p
            ins.disp_size = disp_size
            p += disp_size

        # group 3 / group 1 的 imm 由 reg 字段决定
        if ins.opmap == 1:
            if op == 0xF6 and (ins.reg & 7) in (0, 1):
                imm_size = 1
            elif op == 0xF7 and (ins.reg & 7) in (0, 1):
                imm_size = 4
            elif op in (0x80, 0x83, 0xC0, 0xC1, 0xC6):
                imm_size = 1
            elif op in (0x81, 0xC7, 0x69):
                imm_size = 4
            elif op == 0x6B:
                imm_size = 1

    if imm_size:
        if p + imm_size > end:
            return None
        ins.imm_off = p
        ins.imm_size = imm_size
        p += imm_size

    ins.length = p - i
    if ins.length <= 0 or ins.length > 15:
        return None
    ins.raw = buf[i:p]
    return ins


def is_terminator(ins: Insn) -> bool:
    """ret / jmp / 内联 int3 填充 —— 函数结束的标志。"""
    if ins.opmap != 1:
        return False
    return ins.opcode in (0xC3, 0xC2, 0xCB, 0xCA, 0xE9, 0xEB, 0xCC)


# --------------------------------------------------------------------------
# 序言分类
# --------------------------------------------------------------------------
def classify(ins: Insn) -> str | None:
    """给序言指令分类；返回 None 表示「不是我们认识的序言形态」，收集到此为止。

    MSVC x64 的典型大函数序言：
        push rbp / push r15..r12 / push rsi / push rdi / push rbx
        sub  rsp, imm32
        lea  rbp, [rsp+disp32]
        mov  qword ptr [rbp+disp], imm32     ; 初始化栈槽
        mov  [rbp+disp], r9b / r8b           ; 第 5、6 个参数落栈
        mov  r14d, r8d / r15, r9 ...         ; 参数搬进 callee-saved ← 版本落款
    """
    op = ins.opcode
    # push r64 / pop r64（含 41 前缀的 r8-r15）
    if ins.opmap == 1 and (0x50 <= op <= 0x5F):
        return "push"
    # push imm8 / push imm32 —— 序言里偶见，按立即数处理
    if ins.opmap == 1 and op in (0x6A, 0x68):
        return "push_imm"
    # sub rsp, imm —— group 1 的 /5（0x81/0x83 的 reg 字段选 SUB）
    #   48 81 EC imm32 / 48 83 EC imm8；rm=4 表示 rsp
    if ins.opmap == 1 and op in (0x81, 0x83) and ins.reg == 5 and ins.rm == 4:
        return "sub_rsp"
    # lea rbp, [rsp+disp32]：48 8D AC 24 disp32
    if ins.opmap == 1 and op == 0x8D and ins.mod == 2 and ins.reg in (4, 5):
        return "lea_rbp"
    # mov qword ptr [rbp/rsp+disp], imm32：48 C7 85|44 ... disp32 imm32
    if ins.opmap == 1 and op == 0xC7 and ins.mod in (1, 2):
        return "mov_slot_imm"
    # mov [rbp+disp], r8b/r9b：44 88 8D|85 disp32
    if ins.opmap == 1 and op == 0x88 and ins.mod in (1, 2):
        return "mov_slot_byte"
    # mov qword ptr [rsp+disp], r64：48 89 44 24 imm8   栈保护 canary
    if ins.opmap == 1 and op in (0x89, 0x8B) and ins.mod == 1:
        return "mov_stack"
    # mov reg, reg / mov reg, [rip+..]：参数搬运与全局加载
    if ins.opmap == 1 and op in (0x89, 0x8B, 0x8D):
        if ins.mod == 3:
            return "mov_reg"
        return "mov_mem"
    # xor rax, rsp —— 栈保护
    if ins.opmap == 1 and op == 0x33 and ins.mod == 3:
        return "xor_reg"
    # test/xor/cmp 等
    if ins.opmap == 1 and op in (0x31, 0x39, 0x3B, 0x85, 0x29, 0x2B):
        return "alu_reg"
    # movaps/movups xmm, [rip+..]
    if ins.opmap == 2 and op in (0x10, 0x11, 0x28, 0x29, 0x6F, 0x7F):
        return "sse_mov"
    # movzx
    if ins.opmap == 2 and op in (0xB6, 0xB7, 0xBE, 0xBF):
        return "movzx"
    return None


def mov_reg_is_arg(ins: Insn) -> bool:
    """mov 的两个操作数都是寄存器，且**源**是参数寄存器。

    x64 传参：rcx, rdx, r8, r9 = 1, 2, 8, 9（第 5、6 个走栈）。

    方向必须分清，否则判断会错：
        89 /r   MOV r/m, r   → 源在 reg 字段     例 45 89 C6 = mov r14d, r8d
        8B /r   MOV r, r/m   → 源在 rm  字段     例 48 89 D7 = mov rdi, rdx（这里 rdx 在 reg）

    这类指令是版本的「落款」：不同构建把不同参数搬进不同的 callee-saved 寄存器，
    Android 版 README 论证过同一现象；Windows 上 1.26.60 特征码末尾的
    `45 89 C6`（mov r14d, r8d）就是其中一条。整条保持固定。
    """
    if ins.mod != 3:
        return False
    if ins.opmap != 1:
        return False
    if ins.opcode == 0x89:      # MOV r/m, r  → 源 = reg
        src = ins.reg
    elif ins.opcode == 0x8B:    # MOV r, r/m  → 源 = rm
        src = ins.rm
    else:
        return False
    return src in (1, 2, 8, 9)


# --------------------------------------------------------------------------
# 特征码生成
# --------------------------------------------------------------------------
def build_pattern(prologue: list[tuple[int, Insn]]) -> str:
    """把序言转成 '55 41 57 ... ? ? ? ?' 形式的特征码。

    通配策略不是「按指令通配」，而是**按字段通配**，这一点是拿 mod 里已在用的
    1.26.60 特征码反推校准过的：

        push            → 保留（寄存器号就在操作码里，跨版本稳定）
        sub rsp, imm32  → 保留 48 81 EC，imm32 通配   （栈帧大小随版本变）
        lea rbp,[rsp+x] → 保留 48 8D AC 24，disp32 通配
        mov [rbp+d],d   → 保留 48 C7 85，disp32 + imm32 通配
        mov [rbp+d], r  → 保留 44 88 8D，disp32 通配
        mov rN, <参数>  → 整条保留 ← 版本落款，跨版本最稳

    实测 1.26.60 那条特征码的 28 个固定字节，在 1.26.65.1 上全中 —— 说明公版
    这个策略是有效的，本函数照抄即可，不要自作聪明多通配或漏通配。
    tools/test_selfcheck.py 会逐字节对照这条特征码，改这里必须让它继续通过。
    """
    toks: list[str] = []
    for _rva, ins in prologue:
        cls = classify(ins)

        def keep_all():
            toks.extend(f"{b:02X}" for b in ins.raw)

        def keep(n_keep: int, n_wild: int):
            raw = ins.raw
            toks.extend(f"{b:02X}" for b in raw[:n_keep])
            toks.extend("?" * n_wild)

        # 版本落款：整条固定
        if cls == "mov_reg" and mov_reg_is_arg(ins):
            keep_all()
        elif cls == "push":
            keep_all()
        elif cls == "push_imm":
            keep(1, ins.imm_size)
        elif cls == "sub_rsp":
            # 48 81 EC + imm32
            keep(len(ins.raw) - ins.imm_size, ins.imm_size)
        elif cls == "lea_rbp":
            # 48 8D AC 24 + disp32
            keep(len(ins.raw) - ins.disp_size, ins.disp_size)
        elif cls == "mov_slot_imm":
            # 48 C7 85 + disp32 + imm32：操作码保留，后面两个字段都通配
            keep(len(ins.raw) - ins.disp_size - ins.imm_size,
                 ins.disp_size + ins.imm_size)
        elif cls == "mov_slot_byte":
            # 44 88 8D + disp32
            keep(len(ins.raw) - ins.disp_size, ins.disp_size)
        elif cls in ("mov_mem", "mov_stack", "sse_mov"):
            # 操作码 + ModRM 保留，位移通配
            keep(len(ins.raw) - ins.disp_size, ins.disp_size)
        elif cls in ("mov_reg", "xor_reg", "alu_reg", "movzx"):
            # ModRM 里的寄存器号通配，其余保留
            n = len(ins.raw)
            modrm_local = (ins.modrm - ins.start) if ins.modrm is not None else -1
            for k, b in enumerate(ins.raw):
                toks.append("?" if k == modrm_local else f"{b:02X}")
        else:
            toks.extend("?" * len(ins.raw))
    return " ".join(toks)


# --------------------------------------------------------------------------
# 特征码扫描（与 Android 版一致的 anchor 加速）
# --------------------------------------------------------------------------
def parse_pattern(sig: str) -> list[int]:
    """'? 41 57' -> [-1, 0x41, 0x57]"""
    return [-1 if t == "?" else int(t, 16) for t in sig.split()]


def anchor_of(pat: list[int]) -> tuple[int, bytes]:
    """最长连续固定字节段 —— 把逐字节比对降到 C 层 find。"""
    best_off = best_len = 0
    i, n = 0, len(pat)
    while i < n:
        if pat[i] < 0:
            i += 1
            continue
        j = i
        while j < n and pat[j] >= 0:
            j += 1
        if j - i > best_len:
            best_off, best_len = i, j - i
        i = j
    return best_off, bytes(pat[best_off:best_off + best_len])


def scan(blob: bytes, sig: str, max_hits: int = 6) -> list[int]:
    """在 blob 里扫特征码，返回偏移列表。"""
    pat = parse_pattern(sig)
    if not pat:
        return []
    aoff, anc = anchor_of(pat)
    plen = len(pat)
    end = len(blob) - plen
    hits: list[int] = []
    start = 0
    while len(hits) < max_hits:
        j = blob.find(anc, start, end + aoff + len(anc))
        if j < 0:
            break
        pos = j - aoff
        if pos >= 0 and pos <= end and all(
            b < 0 or blob[pos + k] == b for k, b in enumerate(pat)
        ):
            hits.append(pos)
        start = j + 1
    return hits

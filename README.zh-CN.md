<div align="center">

<h1>windows-closeoreUI-signature</h1>

<p>从 <code>Minecraft.Windows.exe</code> 推导并校验 OreUI 配置函数的<b>字节特征码</b><br>
纯静态分析，不用 IDA、不用反编译器、不用注入游戏 —— 一个 exe 十几秒。</p>

<p>
<a href="./README.md">English</a> · <b>中文</b>
</p>

</div>

<br/>

> [!NOTE]
> 本仓库只包含**工具与工作流**。不附带任何 Minecraft 二进制文件或其衍生物，
> 也没有任何特征码预置表 —— 你提供自己的 exe。

这是 [closeoreUI-signature](https://github.com/yinghuajimew/closeoreUI-signature)（Android）
的 Windows 移植版。Android 版处理 `libminecraftpe.so`（ELF/AArch64），这里处理
`Minecraft.Windows.exe`（PE/x64）。两者的**问题**一样，**解法**不同。

## 为什么

`ForceCloseOreUI` 这类 mod 需要一条字节特征码来定位 OreUI 配置函数：

```
55 41 57 41 56 41 55 41 54 56 57 53 48 81 EC ? ? ? ? 48 8D AC 24 ? ? ? ?
48 C7 85 ? ? ? ? ? ? ? ? 44 88 8D ? ? ? ? 45 89 C6
```

每次游戏更新，函数的寄存器分配和栈布局都会变，旧特征码就扫不到了。与其等人
一条条试，不如从新版 exe 自动推出来。

## 快速开始

### 1. 找出你的 exe

```
C:\Program Files\WindowsApps\Microsoft.MinecraftUWP_<版本>_x64__8wekyb3d8bbwe\Minecraft.Windows.exe
```

### 2. 看现有特征码还命中什么

```bash
python tools/scan_win.py Minecraft.Windows.exe
```

```
=== Minecraft.Windows.exe ===
    .text rva=0x1000 size=0x250,377,728  .pdata 936,726 个函数
    1.26.60                HIT 1 (入口 1)      0x10DDA0✓(5798B)
```

`✓` 表示命中处是 `.pdata` 里登记的函数入口；`✗` 表示落在了函数中间，**不能用**。

### 3. 推导新特征码

```bash
python tools/derive_sig_win.py Minecraft.Windows.exe --json out.json
```

### 4. 在 GitHub Actions 上跑（不用装任何东西）

见 `.github/workflows/derive-signature.yml`：把 exe 传到 Release（约 300MB，
超过 Git 单文件 100MB 限制），然后 Actions → `derive-signature` → Run workflow。

## 原理

### 第 1 步 — 靠字符串定位，不靠特征码

在数据段里找 OreUI 路由串：

```
/oreui-marketplace/search    /oreui-marketplace/wishlist
/start-from-template         /create-new-world
/player-permissions          /send-invites
/gameplay/bedtime            /main-menu
```

Windows 版实测（1.26.65.1）：这 8 条在 `.rdata` 里**各只出现 1 次**。

### 第 2 步 — 找 RIP 相对引用

这个函数不是用 `LEA` 一次加载字符串，而是用 **16 字节 SSE 块拷贝**：

```
0F 28 05 disp32      movaps xmm0, [rip+disp32]
0F 11 47 09          movaps [rdi+9], xmm0
```

只扫 `48 8D`/`48 8B` 会漏掉 6 条里的 4 条。所以工具**不限定操作码**，只要
ModRM 是 `mod=00, rm=101` 就解 disp32：

```
目标 = rva(ModRM) + 5 + disp32
```

这个公式与指令长度、前缀字节数无关。

### 第 3 步 — 用 `.pdata` 查函数边界（Windows 版的核心优势）

Android 版最麻烦的一步是「从引用处往回扫，看谁像函数头」，误命中就是这么来的：

| 版本 | 命中地址 | 前一条指令 | 是函数入口？ |
|---|---|---|---|
| 1.21.132.1 | `0x907E4BC` | `bl` | ❌ 真正入口是 `0x907E3D4` |
| 1.26.0.2 | `0x913DF54` | `bl` | ❌ |

**Windows 不需要猜。** PE 异常目录（data directory #3）指向 `.pdata`，里面是
`RUNTIME_FUNCTION` 数组，每项 12 字节：

```c
struct RUNTIME_FUNCTION {
    DWORD BeginAddress;      // 函数起始 RVA
    DWORD EndAddress;        // 函数结束 RVA（不含）
    DWORD UnwindInfoAddress;
};
```

本机实测 **936,726 个函数，平均 240 字节**。工具用它把引用归到所属函数
（二分查找），并确认命中处是函数入口。

### 第 4 步 — 打分挑目标

先看每个候选函数引用了**几种不同**的路由：

```
func 0x10DDA0    anchors=6  ← 真目标
func 0x4FC9920   anchors=2
func 0xF5C970    anchors=1
```

再按序言形态加权。**不要只看引用条数** —— 1.26.65.1 上引用最多的是个 34KB
的巨型函数，但它只覆盖 2 种路由，是分发器不是配置入口。

### 第 5 步 — 按字段通配

x64 是变长指令，没有 Android 那种「操作码在高字节」的规律，所以通配策略
完全不同 —— **按解码出的字段逐字节决定**：

| 指令 | 处理 | 理由 |
|---|---|---|
| `push r64` | 整条保留 | 寄存器号就在操作码里 |
| `sub rsp, imm32` | 保留 `48 81 EC`，imm32 通配 | 栈帧大小随版本变 |
| `lea rbp, [rsp+d]` | 保留 `48 8D AC 24`，disp32 通配 | 栈帧布局随版本变 |
| `mov [rbp+d], imm32` | 保留 `48 C7 85`，disp32 + imm32 通配 | 栈哨兵 |
| `mov [rbp+d], r8b` | 保留 `44 88 8D`，disp32 通配 | 参数落栈位置变 |
| `mov rN, <参数寄存器>` | **整条保留** ← 版本落款 | 不同构建搬进不同寄存器 |

这条策略是拿 mod 里**已在用**的 1.26.60 特征码反推校准的：它的 31 个固定
字节，在 1.26.65.1 上全部吻合。

`mov` 方向必须分清：

```
89 /r   MOV r/m, r   → 源在 reg 字段     45 89 C6 = mov r14d, r8d  ✓ 落款
8B /r   MOV r, r/m   → 源在 rm  字段     48 8B D7 = mov rdx, rdi
```

x64 传参：`rcx, rdx, r8, r9` = `1, 2, 8, 9`。

## 验证

在 1.26.65.1 上：

| 检查 | 结果 |
|---|---|
| 推导选中的函数 | `0x10DDA0` |
| 该函数引用的路由种类 | 6 / 8 |
| 与 mod 内置 1.26.60 的固定字节 | 28 个**全部吻合** |
| 生成的特征码命中数 | 1 处，且是 `.pdata` 函数入口 |
| 模拟下一版本改写栈帧/偏移后 | **仍命中** |
| `1.26.60` 特征码对 1.26.65.1 | `HIT 1 (入口 1)` → 本来就能用 |

最后一行值得展开：**1.26.65.1 用 1.26.60 的特征码就能工作。** 说明对 Windows
而言，版本号差几个不必然意味着特征码失效 —— 真正变的是栈帧大小和栈槽偏移，
它们早被通配了。会失手的是 `mov rN, <参数>` 那几条落款换了寄存器。

## 已知限制

1. **只支持 x64 PE**。ARM64 版（部分 Surface）不支持，会直接报错退出。
2. **特征码只到序言**。若某版本把落款移到序言之后，生成的特征码会变短、
   更容易撞车。自验的「唯一命中」就是兜这个的。
3. **「命中」不等于「可用」**。始终看 `scan_win.py` 的 `✓/✗`。x64 变长指令
   下钩错位置会覆盖半条指令、破坏栈帧。
4. **路由串可能改名**。工具失败时先手工在 exe 里找 `oreui`，看实际用的哪批串，
   再改 `winpe.ANCHOR_STRINGS`。
5. **`scan_win.py` 的 `SIGS` 是手抄 mod 的**。改一边就要改另一边。

## 仓库结构

```
tools/winpe.py            PE 解析、引用查找、.pdata 函数表、x64 解码、通配化
tools/derive_sig_win.py   从 exe 推导新特征码
tools/scan_win.py         校验现有特征码，并用 .pdata 判定是否函数入口
.github/workflows/derive-signature.yml   手动触发的轻量工作流
```

无第三方依赖，只用标准库。需要 Python 3.10+。

## 致谢

思路来自 [closeoreUI-signature](https://github.com/yinghuajimew/closeoreUI-signature)
（Android），以及它验证的目标项目
[ForceCloseOreUI](https://github.com/QYCottage/ForceCloseOreUI)。

## 许可

MIT。

## 免责

本工具只做 PE 静态分析，不修改、不分发任何游戏文件。exe 需自行提供，
获取方式由你负责。

# native 层（JNIC 3.7.0，Windows x64）

样本代码从未在宿主 CPU 上执行：解包是静态的，脱壳与 JNI 注册在进程内 Unicorn 模拟器中完成。数据见 `deobf/native-analysis/out/{extract,pe}.json`。

## 解包
- 资源 `dev/jnic/lib/81aa2301-d95e-4de4-ba87-4e08211426cc.dat`：13,659,714 B，裸 LZMA2 流（字典 8 MiB），**没有额外加密**。
- 取解压结果的 `[0, 15333888)`，即整个 DLL；流正常结束，无尾随数据。
- `jnic.dll`：15,333,888 B，SHA-256 `042b292d0ca06f27b59fd48463ff8966c50f5d2a698e7fefef5046e0b48edfd4`
- 加载器往 64 字节缓冲区写 14 个整数（8 个在平台分支内，6 个在 `System.load` 之前）。`JNI_OnLoad` 会读取它，并填充一块 74,416 B 的表；表的用途（推测是字符串/常量解密）尚未验证。

## 加壳
| 证据 | 值 |
|---|---|
| `.text` / `.rdata` / `.data` / `.pdata` | 文件内大小均为 0，运行时才填充 |
| `.8mW` | 虚拟大小 9,704,917，文件内大小 0，可执行 |
| `.^t4` | 15,330,304 B，熵 7.883，可执行，含入口点 |
| 入口 `0xcff99c` | `push / pushfq / movabs …` 混淆 stub 后 `call 0x1945abd` |
| TLS 回调 | 3 个，第一个 `0xda80f4` 在 `.^t4`，早于入口执行 |

形态与 VMProtect 3.x 一致（随机节名、三段式布局、stub 风格），但文件里没有 `VMProtect` 字样，**具体产品和版本是推断**。

## 脱壳
| 项 | 值 |
|---|---|
| 环境 | Unicorn 2.1.4，Python 3.14；系统 DLL 只作数据映射，API/系统调用由脚本桩处理 |
| 耗时 | 初始化约 40 秒；`JNI_OnLoad` 有约 90 秒的虚拟化填表循环（结果有快照缓存） |
| 初始化结果 | TLS 回调与 `DllMain` 均返回 1；`JNI_OnLoad` 返回 `0x10006`（JNI 1.6），10 个 `$jnicLoader` 全部正常返回 |
| 产物 | `out/image.bin`（内存镜像）、`out/jnic-unpacked.dll`（SHA-256 `940ad16ca3c9c154c34a4cf22bd463d5f2d3f8b5cf2f66313840e788692b592a`，供 IDA/Ghidra 打开，**不可加载运行**） |

原始 `.text` 的 602 个函数（按异常函数表）：

| 类别 | 数量 | 说明 |
|---|---|---|
| 完整机器码 | 584 | 100% 可解码，不跳入壳段 |
| 完整机器码，个别调用经过壳段 | 6 | 都是 CRT 启动代码 |
| 跳入壳段的桩 | 12 | `JNI_OnLoad`、10 个 `$jnicLoader`、1 个 CRT 函数 `0x2a5bd0` |

**结论：120 个功能方法和 10 个 `$jnicClinit` 全部是未虚拟化的正常机器码**（共约 2.47 MB，最大 144,154 B，中位数 8,374 B），
且方法体的直接跳转、调用与 RIP 相对访问都不指向壳段。壳只虚拟化了注册与初始化代码。

抽样核对：`g/j.a(FFF)F` @ `0x169e60` 为 `a + (b - a) * c`，`a/f.a(String)Z` @ `0x230bf0` 为 `return false`，寄存器用法与 Java 签名一致。

## 绑定范围
140 个 `native` 声明 = 120 个功能方法（10 个类）+ 20 个 `$jnicLoader` / `$jnicClinit`。见 `mappings/native-methods.tsv`。

方法 → 地址见 `mappings/native-bindings.tsv`，来自仿真中捕获的 `RegisterNatives`：130 / 130，与 Java 声明逐项一致（其余 10 个是按导出名绑定的 `$jnicLoader`）。

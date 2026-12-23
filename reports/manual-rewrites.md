# 手工改写复核记录（26.3 / 1.1.1-sword-skin）

本文件记录 `rebuild/src/main/java` 相对早先还原字节码的手工改写，以及 2026-12-23 接手后的差分／冒烟复核结果。

## 1. 本轮发现并修复的问题

| 文件 | 问题 | 修复 | 证据 |
|---|---|---|---|
| `animation/HumanoidMocapLibrary.java` | `MAGIC` 写成 `0x42444831`（"BDH1"），`motion.bin` 实际是 `0x42445031`（"BDP1"） | 改为 `0x42445031` | 原始 JAR 的 `assets/blockdelta/player/motion.bin` 前 4 字节 `42 44 50 31`；旧 stage2 `a/c` 常量池为 `0x42445031`；修复前 `JniHost` 场景加载抛“真人动作格式无效” |
| `animation/CameraAnimationSet.java` | `MAGIC` 写成 `0x52424131`（"RBA1"），`camera.bin` 实际是 `0x52424331`（"RBC1"） | 改为 `0x52424331` | 原始 JAR 与 rebuild 的全部 `camera.bin` 前 4 字节均为 `RBC1`；旧 stage2 `a/j` 常量池为 `0x52424331` |
| `deobf/rebuild-diff/lambda-aliases.tsv` | 手工改写改了外层方法名，javac 生成的合成 lambda 名与原版不同：`lambda$flattenAt$0`、`lambda$attach$0`、`lambda$evaluate$0` | 映射表对回原版 `lambda$atHeight$0`、`lambda$attached$0`、`lambda$sampleFrame$1` | 三者均在 `mappings/native-bindings.tsv` 的 120 个功能方法内，描述符逐一相同；补别名后 120/120 绑定方法全部可解析 |

另外：`EffectPixelShader` 的三个方法名此前已更正为 `shadePearl` / `shadeHologram` / `shadeElegy`，本轮由 JUnit 反射断言守护。

## 2. 手工改写类与复核状态

### 2.1 含 native 层方法的类（由 native 差分直接覆盖）

`diff.py` 用原始 JAR 内的原始机器码（Unicorn 仿真）与重建版编译产物（反向映射回混淆名）逐用例对比。结果：**120/120 方法、1651/1651 用例一致**（见 `verification/rebuild-native-diff.tsv`）。

| 类 | 原生方法数 | 差分结果 |
|---|---:|---|
| `animation/ThirdPersonPoseSolver` | 34 | 全部一致 |
| `model/SkinPartModel` | 29 | 全部一致 |
| `animation/HumanoidMocapLibrary` | 25 | 全部一致（含修复后的 `MAGIC`） |
| `animation/WeaponMovementPoseBlender` | 9 | 全部一致 |
| `model/LimbMeshSplitter` | 7 | 全部一致（含 lambda 别名） |
| `combat/WeaponCombatProfiles` | 5 | 全部一致 |
| `model/MeshSkinning` | 4 | 全部一致 |
| `model/SkinningWorkspace` | 3 | 全部一致 |
| `resource/ProtectedResources` | 3 | 全部一致 |
| `animation/HeadPoseMath` | 1 | 全部一致 |

### 2.2 非 native 的手工改写类（JVM 对 JVM 行为对照，2026-12-23）

对象：反混淆 JAR `6d88c935…72c80` 与重建 JAR `be7e0789…b1708f`。工具在 `deobf/jvm-diff/`，证据在 `verification/jvm-diff/`。

1. **静态比对**（`StaticCompare`，`static-compare.tsv`）：把方法体写成“副作用序列 + 数据流表达式”再比较。1580 个方法中 1496 个相同，84 个不同（含 native 还原方法）；没有只存在于反混淆版的方法。mixin 和渲染类中只剩 `PlayerLimbMeshes.buildLeggings`、`DisclaimerScreen.drawPanel` 两个不同，逐条核对后确认分别只是 lambda 捕获参数顺序、循环变量写法（`x += 11` 与临时变量）的差别（人工自审，未运行）。
2. **动态对照**（`run.py` / `Driver`，`summary.tsv`）：两侧各用独立 JVM、默认 JIT 参数，固定种子跑同一组用例，比较返回值、对象状态、桥接调用顺序、异常类型与信息、资源流是否关闭。最终用例集 63169/63169 一致，其中异常路径 5388。扩充用例前另用一组种子和 Map 遍历盐跑过 31074/31074 一致。
3. **覆盖率**（`coverage.tsv`）：非 native 差异方法的分支探针 767/800，未覆盖的逐条列在表中。
4. **灵敏度**（`mutants.py`，`mutants.txt`）：在重建版里把随机抽取的条件跳转取反，53 个中发现 52 个；剩下 1 个（`ModelLodSet.load` 缺文件路径）是抽样时没有分配对应用例组，单独运行 `asset` 组可以发现。

| 类 | 对照用例组 | 状态 |
|---|---|---|
| `client/WeaponHandSession`（含 `setWeapon` 删除的恒假分支）、`client/InspectInputGate` | `session` | 通过 |
| `weapon/WeaponDefinition`、`combat/WeaponCombatProfiles` | `defs`、`json` | 通过 |
| `model/SkinnedModelAsset`、`model/ModelLodSet`、`model/SkinnedSubMesh` | `defs`、`binary`、`asset`、`misc` | 通过 |
| `model/WeaponMechanism`、`model/WeaponProps`、`model/WorldAttachments` | `target`、`json`、`pose` | 通过 |
| `model/SlashTrail`、`animation/ThirdPersonPlayerPose` | `pose` | 通过 |
| `model/FirstPersonArmSolver`、`animation/WeaponAnimationStateMachine`、`render/MaterialCurve` | `misc` | 通过 |
| `animation/CameraAnimationSet` | `defs` | 通过 |
| `render/WeaponTextureEntry`、`render/WeaponShaderpackTextures`、`render/WeaponEffectBaker` | `texture`、`target` | 通过 |
| `resource/ProtectedResources` | `misc` | 通过 |
| `model/WeaponDisplayMeshes`、`render/WeaponMaterial`、`render/WeaponMaterialUniforms`、`bridge/IrisCompat`、`profiling/PerformanceRecorder`、`platform/render/PlayerArmRenderer` | 静态比对相同 | 通过 |

已知的写法差异，不影响正常行为：
- `WeaponHandSession` 构造函数先调 `super()` 再写字段；原版顺序相反，父类是 `Object`，无法观察到。
- 枚举 `switch` 的兜底分支抛 `MatchException`，原版是 `IncompatibleClassChangeError`；只有枚举类与使用方版本不一致时才会走到。

用例写法说明：`Map.copyOf` 的遍历顺序由 JVM 启动时的随机盐决定，多个错误并存时原版先报哪一个本来就不固定，对照时两侧固定同一个盐。

## 3. 差分 harness 适配

- 新增 `deobf/rebuild-diff/ReverseRename.java`：将 rebuild 编译产物按 `mappings/symbols.tsv` 反向映射回原混淆类名、方法名、字段名，并重建 record `ObjectMethods` 的字段列表；支持 lambda 别名表。
- 修复 `deobf/native-diff/Cases.java` 的 `instrument`：插桩探针会移动 `new` 指令位置，若该位置被栈帧的 `uninitialized` 类型引用，仅 `COMPUTE_MAXS` 会产生错误偏移；改为 `COMPUTE_FRAMES`（自定义 `getCommonSuperClass`，类型层级取自待测 jar 与类路径）。

## 4. 复现

```powershell
pwsh -File "D:\Work\deobf\PC\blockdelta\1223 26.3\deobf\rebuild-diff\run-native-diff.ps1"
```

JVM 对 JVM 对照（约 1 分钟，默认 4 个进程）：

```powershell
& $py -X utf8 deobf\jvm-diff\run.py <工作目录> <反混淆.jar> <重建.jar>
```

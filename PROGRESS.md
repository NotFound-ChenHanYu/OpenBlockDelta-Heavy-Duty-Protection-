# 进度（2026-12-23，接手后更新）

状态：**PARTIAL**。Java 层反混淆、native 层 120 方法还原、重建源码编译／测试／native 差分均已完成复核；非 native 手工改写也已完成 JVM 对 JVM 行为对照；真实客户端已启动并抽查通过（未覆盖全部武器和功能），验收文档未齐。

## 本轮已完成

### 1. 重新生成反混淆 JAR

- 命令：`gradlew --offline "-Ppython=..." deobf`，退出 0，24s。
- lift：120/120 OK；字符串 1307（内联读取 1407，未内联 0）；控制流标志 19；native 还原 120；命名 165 类 / 1818 成员 / 未命名 0；ASM 校验 1783 通过 / 0 失败。
- 产物 `BlockDelta-fabric-26.3-1.1.1-sword-skin-obf-deobf.jar`：641,033,739 B，SHA-256 `6d88c9357cab8b44de69250c1d9f090974d3ccfdde840f8a322cd91e41572c80`。
- 与接手前旧 JAR（已备份为 `...-obf-deobf.old.jar`，SHA-256 `83d8caa21063a50c9739ec3451236463c7c3045d55d4ff4aadd700b34c7bf8c9`）相比，仅 4 个 class 不同：`AttachmentPose`、`EffectPixelShader`、`TwoBoneIkResult`、`BoneTransform`，对应 PROGRESS 记录的命名修正。
- `source-tools/chk.py`：资源 1890，缺失仅主动移除的 `dev/jnic/lib/81aa2301-...dat`，资源改动 0；输出类 182；`ControlFlowState` 由 `FlowPass.java:52` 主动移除；动态残留 `[]`。
- 日志：`reports/gradle-deobf-run1.log`、`verification/deobf-jar-check.txt`。

### 2. 重建版 native 差分（120 方法）

- 新增 `deobf/rebuild-diff/ReverseRename.java`：按 `mappings/symbols.tsv` 把语义类名／成员名映射回原混淆名；重建 record `ObjectMethods` 的字段名列表；支持 lambda 别名表。
- 新增 `deobf/rebuild-diff/lambda-aliases.tsv`：3 个合成 lambda 对回原版名（`lambda$flattenAt$0→lambda$atHeight$0`、`lambda$attach$0→lambda$attached$0`、`lambda$evaluate$0→lambda$sampleFrame$1`）。
- 修复 `deobf/native-diff/Cases.java` 插桩：探针会移动 `new` 指令，若被栈帧 `uninitialized` 引用只重算 maxs 会留下错误偏移；改为 `COMPUTE_FRAMES` 并自定义 `getCommonSuperClass`。
- `diff.py` 支持 `DIFF_WORKERS` 环境变量控制并行度；`run-native-diff.ps1` 为完整复现入口。
- 差分过程中发现并修复 2 个源码错误：
  - `HumanoidMocapLibrary.MAGIC`：`0x42444831`（"BDH1"）→ `0x42445031`（"BDP1"）。
  - `CameraAnimationSet.MAGIC`：`0x52424131`（"RBA1"）→ `0x52424331`（"RBC1"）。
- 限制 JIT（`-XX:TieredStopAtLevel=1`，700ms / 6 extra）：**120/120 方法、1651/1651 用例一致**，异常路径 291，分支 906/998，28s。见 `reports/rebuild-native-diff.tsv`。
- 默认 JVM 参数（Tiered/C2）检查：**NOT_VERIFIED（harness 限制）**。
  - 14 worker 并发运行曾产出 **120/120 方法、1654/1654 用例一致**（异常路径 278，分支 912/998，167s），见 `reports/rebuild-native-diff-default-jvm-14w.tsv/.log`；同次日志中另有部分 worker 启动时解压快照 `MemoryError`。
  - 随后以 6 / 3 / 1 worker 复跑，JVM 每次都在 Scenario 第 3 节（手持武器姿态混合）触发进程退出码 `3221226505`（`0xC0000409`，无 Java 异常）；用旧 `stage2.jar` 替换重建产物可复现同样崩溃，说明是 harness／JDK 25 C2 环境问题，不是重建源码缺陷。失败日志见 `reports/rebuild-native-diff-default-jvm-3w-failed.log`、`...-6w-failed.log`。
  - 稳定可复现的结论均基于 `-XX:TieredStopAtLevel=1`。
- `run-native-diff.ps1` 已用过滤正则（4 个方法、37 用例）端到端验证通过（7s）。

### 3. 测试与构建

- 新增 `rebuild/src/test/java/dev/nachoneko/blockdelta/RestorationParityTest.java`（9 个 JUnit 测试）：19 个武器定义、playback/profile/effects 解析、HumanoidMocapLibrary（27 骨／448 clip）、CameraAnimationSet RBC1、SkinnedModelAsset 二进制资源、WeaponPlaybackConfig/StateMachine、DisclaimerReadTimer、ProtectedResources、EffectPixelShader 方法名。
- `gradlew --offline test`：**9/9 通过**（3s），见 `reports/gradle-test.log`。
- `gradlew --offline clean build`：**BUILD SUCCESSFUL**，67s，产出 `rebuild/build/libs/BlockDelta-fabric-26.3-1.1.1-sword-skin.jar`（589,427,911 B，SHA-256 `be7e07890495321e759ab26c15ae5ab628f14e0c391305063b0fbbf30b81708f`），见 `reports/gradle-build.log`。
- 干净目录二次构建（复制 `rebuild` 时排除 `build` 与 `.gradle`）：**BUILD SUCCESSFUL**，73s，产物 SHA-256 与首次完全一致（可复现），见 `reports/gradle-build-clean-dir.log`。

### 4. 文档

- `reports/manual-rewrites.md`：问题修复记录、手工改写类复核状态、方法处置表。
- `README.md` 更新为当前目录结构与复现步骤。
- `verification/`：`rebuild-native-diff.tsv/.log`、`deobf-jar-check.txt`。

### 5. 非 native 手工改写的行为对照

- 静态比对 1496/1580 个方法相同；其余由动态对照（63169/63169 用例一致）、native 差分或人工核对处理。
- 非 native 差异方法分支探针 767/800；灵敏度检验 53 个变异发现 52 个，余下 1 个单独运行 `asset` 组可发现。
- 本轮没有发现新的行为差异，未改动 `rebuild/` 源码，JAR 与构建证据仍然有效。
- 细节见 `reports/manual-rewrites.md` 2.2 节，证据在 `verification/jvm-diff/`，工具在 `deobf/jvm-diff/`。

## 仍未验证／待办

1. 真实客户端已启动，基本流程和 W13–W17 通过；剩余画面检查（W04–W12、W18/W19/W01–W03 画面、盔甲、声音、光影、多人）见 `verification/client-run/RESULT.md`。
2. `SCOPE.md`／`ACCEPTANCE.md`／`scripts/verify`：用户决定不做，以 `README.md` 代替。
3. IntelliJ IDEA 导入与 Inspection：`NOT_VERIFIED`。
4. 默认 JVM 参数（C2）下的 native 差分 harness 会崩溃（旧 stage2 同样）；不带该 harness 插桩的 JVM 对照用默认参数运行，没有崩溃。

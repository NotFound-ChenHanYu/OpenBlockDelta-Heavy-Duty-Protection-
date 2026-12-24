# OpenBlockDelta Heavy Duty Protection™

> 一份关于 Block Delta `1.1.1-sword-skin`（Minecraft 26.3）重型防护的尸检报告。

很显然笔者在看到这个体积高达 576MiB 的 JAR 时就已经隐约察觉到事情不太对劲一个功能是把原版剑换成刀的 Fabric 模组居然在肚子里揣了一个 15.3MB 的 DLL 外面裹一层 JNIC 3.7.0 再裹一层形似 VMProtect 3.x 的壳然后还要在 Java 这边撒上异或字符串和假分支来确保万无一失。

它万了。

## 防护一览

| 层 | 宣传效果（笔者代拟） | 实际情况 |
|---|---|---|
| 类名混淆 | 无法阅读 | 165 个类、1818 个成员，已全部重新起名 |
| 字符串加密 | 无法搜索 | 1307 条异或字符串，钥匙和锁在同一个 `<clinit>` 里 |
| 控制流混淆 | 无法分析 | 19 个永远等于零的变量 |
| JNIC | 无法反编译 | 120 个方法，全部还原成 Java |
| 疑似 VMP 的壳 | 无法脱壳 | 虚拟化了门卫，没虚拟化保险柜 |
| 资源保护 | 无法提取 | 379 张 PNG 全是明文 |

## 一、把保险柜放在门卫室外面

先说最贵的那层[壳](https://zh.wikipedia.org/wiki/%E8%B4%9D%E5%A3%B3)。节名随机，入口点混淆，`.text` 在文件里的大小是 0，三个 TLS 回调抢在入口之前起跑，气势非常到位。

笔者怀着崇敬的心情等它跑完初始化，然后数了一下：原始 `.text` 里 602 个函数，590 个是完整的正常机器码。剩下 12 个要跳进壳里的，是 `JNI_OnLoad`、10 个 `$jnicLoader` 和 1 个 CRT 函数。

也就是说你花大价钱请来的虚拟机兢兢业业地守护着“怎么注册方法”这个秘密而真正的动画骨骼蒙皮姿态逻辑共计 2.47MB 机器码就这么一丝不挂地站在旁边等人来抄。

建议给门卫加薪。

## 二、价值 8 字节的商业机密

JNIC 一共保护了 120 个功能方法。笔者挑出其中最机密的一个，它在 DLL 里占 8 字节，还原后如下：

```java
private static boolean isMedicalItem(String weaponId) {
    return false;
}
```

为了防止竞争对手得知“这不是医疗用品”，它被翻译成 C，编译成机器码，加壳，用 LZMA 压缩，塞进 JAR，启动时解压、装载、注册，最后跨越 JNI 边界庄严地返回一个 `false`。

[俄罗斯套娃](https://zh.wikipedia.org/wiki/%E4%BF%84%E7%BD%97%E6%96%AF%E5%A5%97%E5%A8%83)的最里层好歹还有个娃。

第二名是 22 字节的 `a + (b - a) * c`。学名[线性插值](https://zh.wikipedia.org/wiki/%E7%BA%BF%E6%80%A7%E6%8F%92%E5%80%BC)，初中数学内容。更令人[蒙古](https://zh.wikipedia.org/wiki/%E8%92%99%E5%8F%A4%E5%9B%BD)的是同一个 `lerp` 在另外两个类里还各有一份，那两份没进 native，用 Java 写得明明白白。

## 三、十九个零

控制流混淆的核心科技是 19 个静态变量。它们的初值是 0，全程没有任何可达的代码给它们赋过别的值，但程序每走几步就要停下来深情地问一句“你现在还是零吗”，一共问了 362 次。

它还是零。

证明这件事之后，1501 个分支原地蒸发，同时陪葬的还有 1908 个异常处理块，它们的全部工作内容是把异常接住，看一眼，再原样扔出去。这种工作态度笔者在某些客服热线里也见过。

## 四、钥匙在脚垫底下，脚垫上写着“钥匙”

78 个类里藏了 1307 条[异或](https://zh.wikipedia.org/wiki/%E9%80%BB%E8%BE%91%E5%BC%82%E6%88%96)字符串。密文、密钥、解密循环三位一体，全部住在同一个静态初始化块里，不联网，不查环境，不依赖任何外部状态。

解密结果中最有价值的情报是一份免责声明，其中第五条写着禁止“反混淆”。把“禁止反混淆”本身加密起来，意味着你必须先反混淆才能在代码里读到不许反混淆。

逻辑上无懈可击。

## 五、至少资源还是保护了的吧

笔者本着实事求是的态度认为，代码防不住也算人之常情。抛开 JNIC 和壳不谈，只要那六百多兆的模型贴图好歹随便加个密，拦一拦只会用压缩软件的路人，这套防护也算功德一件。

什么？你把 JAR 后缀改成 zip 就能双击预览全部 379 张 PNG。？那没事了。！里面 1132 个音频文件开头也都端端正正写着 `OggS`。负责这件事的类名叫 `ProtectedResources`（笔者起的，现在有点后悔），它的职责是检查一个 8 字节的标记，没有标记就原样放行。而这一版的 JAR 里，全部贴图和音频加起来一个标记都没有。

保险柜装了指纹锁，但是没有装背板。

## 结算

- 从已脱壳的快照出发，全自动生成反混淆 JAR 用时 24 秒。脱壳本身另需约两分钟，主要是在等壳自己把自己解开。
- 120 / 120 个 native 方法还原，对照原机器码跑了 1654 个用例，全部一致。
- 反混淆版与重建版对照 63169 个用例，全部一致。
- 重建版不带 DLL，在真实的 Minecraft 26.3 里正常启动，进世界，刀也能检视。

平心而论，JNIC 是这里面唯一让笔者认真加班的东西。把一百多个动画函数从机器码逐条提升回字节码不是轻松活，最大的一个有 144154 字节。如果当初壳虚拟化的是它们，这篇文章会晚很多，语气也会客气很多。

客户端代码终究要在别人的机器上跑起来，能拖延时间，藏不住答案。与其给 `return false` 穿三层防弹衣，不如把力气花在刀上。毕竟刀的动作做得确实不错，这句没有反讽。

至于这份防护，它至少没有让游戏蓝屏，但笔者暂时不打算因此给它颁发[诺贝尔和平奖](https://zh.wikipedia.org/wiki/%E8%AF%BA%E8%B4%9D%E5%B0%94%E5%92%8C%E5%B9%B3%E5%A5%96)。

---

## blockdelta开发组的丑恶嘴脸

<img width="1080" height="1459" alt="blockdelta" src="https://github.com/user-attachments/assets/f65b3e30-8dbf-4e73-bc25-58c64dfa1b70" />  

如图所示， [Object](https://baike.baidu.com/item/object/16169759)大神 与 Herta1337大神联合羞辱他人并对其进行一个私下羞辱，对自己的 [重型混淆](https://zelix.com)保护-区块增量点JAR 感到十分的自信，最令笔者蒙古的是这位在区块增量的仓库内混吃等死的Herta1337大神为向主子 [Object](https://baike.baidu.com/item/object/16169759) 证明自己强大的Vibe coding能力 通过区块增量仓库产出了一个区块增量-分支 哇我好厉害我有区块增量的源码诶 然后兴致冲冲的发布了由 [jnic](https://jnic.dev)+ ​ ​[VMProtect](https://vmpsoft.com/)   保护 [重型混淆](https://zelix.com)保护-区块增量点JAR 并对他混上了 ​ ​​[VMProtect](https://vmpsoft.com/) 的 .dat 文件进行了莫须有的自豪 领笔者蒙古      



注意看[区块增量](https://www.bilibili.com/video/BV1RqyazVE6C)开发组的**Herta1337**大神进行了一个名为后知后觉的动作，他们在看到本仓库后惊觉，我操我的[狗屁通](https://chatgpt.com)没给我上[VMP](https://vmpsoft.com/)  
<img width="397" height="330" alt="3ff2756d59485b98ef5b44a3bf6732c3" src="https://github.com/user-attachments/assets/de64ab30-f0da-4736-b06e-54b7f15f8819" /><img width="307" height="257" alt="ddd30a8299c6e5022e9b56802717b53b" src="https://github.com/user-attachments/assets/d6f728f0-c81e-4f70-970e-77e84e89f298" />  

<img width="1080" height="1076" alt="107c7de3d4278d6bb66b6c554071335e" src="https://github.com/user-attachments/assets/76b4625d-b482-4510-8468-0a17543d39a2" />  
<img width="800" height="800" alt="97e10492ba197b2bb9ce95d634711101" src="https://github.com/user-attachments/assets/5e6a204c-67e0-4f90-b8c7-63cb0c98688d" />  
<img width="1920" height="1080" alt="8102b2abfed36c473d42a2f73c0a4478" src="https://github.com/user-attachments/assets/805b50dc-911f-4ed7-84cd-2666f872ab1e" />  


## 仓库内容

| 路径 | 内容 |
|---|---|
| `deobf/` | 反混淆流水线、native 分析与提升工具、差分测试工具 |
| `mappings/` | 类、方法、字段的名称映射 |

本仓库不包含原版 JAR、DLL、模型贴图音频，也不包含还原后的模组源码，它们的权利属于各自的权利人。文档中提到的 `rebuild/` 和 `*.jar` 因此不在仓库里，运行日志也没有上传。

已知没测的：W01–W12、W18、W19 的画面，以及盔甲、声音、光影和多人。壳的具体产品和版本是根据特征推断的，文件里没有写。

## 致谢

- 巴结且爱装逼使用gptdot混淆的护卫犬兼装逼犯**Herta1337**   
- 惨遭crk的[jnic](https://jnic.dev)  
- 负责[重型混淆](https://zelix.com)却被**Herta1337**大神指责的[GPTdot](https://chatgpt.com)  
- [Blockdelta](https://www.bilibili.com/video/BV1RqyazVE6C)项目原始作者[Object](https://baike.baidu.com/item/object/16169759)  
- 没有被加上却被Herta1337拿来装逼的无辜加壳器[VMProtect](https://vmpsoft.com/)  
- [Blockdelta](https://www.bilibili.com/video/BV1RqyazVE6C)教的宗教教徒们  
- 原始JAR本体 **[Blockdelta](https://www.bilibili.com/video/BV1RqyazVE6C)**  
- 受到人工监督并负责本次完全反混淆的溜溜梅[Claude](https://Claude.com)  

## Object大神与Herta1337大神你别急

本仓库将会对[Object](https://baike.baidu.com/item/object/16169759)大神的持续更新[Blockdelta](https://www.bilibili.com/video/BV1RqyazVE6C)开源版本以体现出本仓库的开源精神  

你如果要询问我为什么[Object](https://baike.baidu.com/item/object/16169759)有超链接而**Herta1337**没有？。  

很显而易见的答案：**Herta1337是废物在百度百科没词条**

"""对照灵敏度检验。用法: mutants.py 工作目录 重建.jar cov.tsv 数量 种子
在已覆盖的差异方法中抽样，把一个条件跳转取反，只跑相关用例组，与反混淆侧已有结果逐用例比较。"""
import sys, random, subprocess, os
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
W = Path(sys.argv[1]); JAR = sys.argv[2]; N = int(sys.argv[4]); R = random.Random(int(sys.argv[5])); JDK = Path(os.environ.get("DEOBF_JDK", Path.home() / ".jdks/jdk-25.0.5+8")) / "bin"
G = {"client": ["session:1"], "weapon": ["json:1", "defs:6"], "combat": ["json:1"], "model.WorldAttachments": ["target:1", "pose:1"], "model.WeaponProps": ["target:1", "pose:1"], "model.WeaponMechanism": ["target:1"], "model.SkinnedModelAsset": ["asset:1", "binary:1"],
     "model.ModelLodSet": ["binary:1", "asset:1"], "model.SlashTrail": ["pose:1"], "model.FirstPersonArmSolver": ["misc:1"], "model.SkinnedSubMesh": ["misc:1"], "render.WeaponEffectBaker": ["target:1"], "render": ["misc:1", "texture:1"], "resource": ["misc:1"], "animation.CameraAnimationSet": ["defs:1"], "animation.ThirdPersonPlayerPose": ["pose:1"], "animation.WeaponAnimationStateMachine": ["misc:1"]}
rows = [l.split("\t") for l in open(sys.argv[3], encoding="utf8").read().splitlines()[1:]]
def groups(c):
    while c:
        if c in G: return G[c]
        c = c.rpartition(".")[0]
pool = [(r[0], r[1], i) for r in rows if r[3].isdigit() and int(r[3]) and groups(r[0]) for i in range(int(r[4]) // 2)]
pick = R.sample(pool, min(N, len(pool)))
base = {}
def baseline(g):
    if g not in base: base[g] = {x[0]: x[1] for x in (l.split("\t") for l in open(W / f"deobf-{g.replace(':', '_')}.tsv", encoding="utf8"))}
    return base[g]
def run(a):
    n, (c, m, i) = a; applied = False
    for g in groups(c):
        o = W / f"mut-{n}.tsv"
        try: r = subprocess.run([JDK / "java.exe", "-Xmx1200m", "-Xss2m", "-XX:-ShowCodeDetailsInExceptionMessages", "-XX:-OmitStackTraceInFastThrow", "--add-opens", "java.base/java.lang=ALL-UNNAMED", "-Djava.awt.headless=true", f"-Dmutate={c}|{m}|{i}", f"@{W/'cp.args'}", "Driver", JAR, str(o), g, "0.35"], capture_output=True, text=True, encoding="utf8", errors="replace", timeout=40)
        except subprocess.TimeoutExpired: return a[1], "发现(超时)"
        applied |= "mutated" in r.stdout
        if r.returncode: return a[1], "发现(异常退出)"
        B = baseline(g); d = sum(B.get(x[0]) != x[1] for x in (l.split("\t") for l in open(o, encoding="utf8")))
        if d: return a[1], f"发现({g} {d})"
    return a[1], "存活" if applied else "未应用"
with ThreadPoolExecutor(4) as ex: res = list(ex.map(run, enumerate(pick)))
for f in W.glob("mut-*.tsv"): f.unlink()
ok = [r for r in res if r[1] != "未应用"]; dead = [r for r in ok if r[1] != "存活"]
print(f"变异 {len(ok)} 发现 {len(dead)} 存活 {len(ok)-len(dead)}")
for (c, m, i), s in res:
    if s == "存活": print("存活", c, m.split("(")[0], i)

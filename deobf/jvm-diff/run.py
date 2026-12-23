"""JVM 对 JVM 行为对照。用法: run.py 工作目录 反混淆.jar 重建.jar [倍率] [组正则] [种子偏移]
两侧各用独立 JVM；重建侧带分支探针（反混淆侧不带，避免探针本身掩盖差异）。"""
import sys, re, subprocess, time, os, collections
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
H = Path(__file__).resolve().parent; D = H.parent; W = Path(sys.argv[1]); W.mkdir(parents=True, exist_ok=True)
JARS = {"deobf": sys.argv[2], "rebuild": sys.argv[3]}; scale = sys.argv[4] if len(sys.argv) > 4 else "1"; only = sys.argv[5] if len(sys.argv) > 5 else "."; off = int(sys.argv[6]) if len(sys.argv) > 6 else 0
JDK = Path(os.environ.get("DEOBF_JDK", Path.home() / ".jdks/jdk-25.0.5+8")) / "bin"
cp = [l.strip() for l in (D / "build/host-classpath.txt").read_text(encoding="utf8").splitlines() if l.strip()] + [str(p) for p in (D / "lib").glob("asm*.jar")]
(W / "cp.args").write_text('-cp "' + ";".join([str(W / "classes").replace("\\", "/")] + [c.replace("\\", "/") for c in cp]) + '"', encoding="utf8")
subprocess.run([JDK / "javac.exe", "-encoding", "UTF-8", "-nowarn", "-proc:none", "-d", W / "classes", f"@{W/'cp.args'}", H / "Driver.java"], check=True)
groups = [f"defs:{i}" for i in (1, 6, 11, 16)] + [f"{g}:{i+off}" for g in ("json", "binary", "session", "pose") for i in (1, 2)] + [f"misc:{1+off}", f"texture:{1+off}", f"target:{1+off}", f"asset:{1+off}"]
groups = [g for g in groups if re.search(only, g)]
def run(job):
    side, g = job; n = W / f"{side}-{g.replace(':', '_')}"
    opt = [f"-Dcov={n}.cov"] if side == "rebuild" else []
    if os.environ.get("DIFF_SALT"): opt.append("-Dsalt=" + os.environ["DIFF_SALT"])
    if os.environ.get("DIFF_FULL"): opt.append("-Dfull=" + os.environ["DIFF_FULL"])
    r = subprocess.run([JDK / "java.exe", "-Xmx1500m", "-Xss2m", "-XX:-ShowCodeDetailsInExceptionMessages", "-XX:-OmitStackTraceInFastThrow", "--add-opens", "java.base/java.lang=ALL-UNNAMED", "-Dstdout.encoding=UTF-8", "-Djava.awt.headless=true", *opt, f"@{W/'cp.args'}", "Driver", JARS[side], f"{n}.tsv", g, scale], capture_output=True, text=True, encoding="utf8", errors="replace")
    return side, g, r.returncode, (r.stdout.strip().splitlines() or [""])[-1], r.stderr
t = time.time(); fail = []
with ThreadPoolExecutor(int(os.environ.get("DIFF_WORKERS", "4"))) as ex:
    for side, g, rc, o, e in ex.map(run, [(s, g) for g in groups for s in JARS]):
        print(f"{side:8}{o}" if rc == 0 else f"{side:8}{g} 退出 {rc}\n" + "\n".join(l for l in e.splitlines() if "WARNING" not in l)[:900]); fail += [g] if rc else []
tot = same = thr = 0; bad = []; lines = ["group\tcases\tsame\tthrows"]
for g in groups:
    if g in fail: continue
    A, B = ([l.rstrip("\n").split("\t") for l in open(W / f"{s}-{g.replace(':', '_')}.tsv", encoding="utf8")] for s in JARS)
    ok = sum(x[:2] == y[:2] for x, y in zip(A, B)); tot += max(len(A), len(B)); same += ok; th = sum(x[2].startswith("THROW") for x in A); thr += th
    lines.append(f"{g}\t{len(A)}\t{ok}\t{th}"); bad += [(x, y) for x, y in zip(A, B) if x[:2] != y[:2]]
    if len(A) != len(B): print("用例数不同", g, len(A), len(B)); fail.append(g)
(W / "summary.tsv").write_text("\n".join(lines) + "\n", encoding="utf8")
print(f"用例 {tot} 一致 {same} 异常路径 {thr} 失败组 {fail} 用时 {time.time()-t:.0f}s")
seen = collections.Counter()
for x, y in bad:
    k = re.sub(r"\d+", "#", x[0]); seen[k] += 1
    if seen[k] <= 2: print("差异", x[0], "\n  -", x[2][:300], "\n  +", y[2][:300])
print(len(bad), dict(seen))

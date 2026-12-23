"""把全部功能 native 方法还原成 JVM 指令,写 build/ssa/<rva>.json。用法: lift_ssa.py <秒> [正则]"""
import json, os, re, subprocess, sys, collections, traceback, hashlib, pickle
from probe_ssa import *

KEEP = ("split", "forks", "headers", "globals", "handles", "hinfo")

def warm(m):
    """求值会因发现新的特化点而反复重来;收敛后的特化点按代码指纹缓存,下次一轮即可收敛"""
    r = boot(m); h = hashlib.sha256(b"".join(p.read_bytes() for p in (HERE / "ssa/run.py", HERE / "ssa/machine.py", HERE / "probe_ssa.py", HERE.parent.parent / "mappings/native-statics.tsv"))).hexdigest()[:16]
    f = HERE / "build/hints" / f"{m['rva']}.pkl"
    if f.exists():
        d = pickle.loads(f.read_bytes())
        if d["key"] == h: r.__dict__.update({k: d[k] for k in KEEP})
    r.analyze(); f.parent.mkdir(parents=True, exist_ok=True); f.write_bytes(pickle.dumps({"key": h, **{k: getattr(r, k) for k in KEEP}}))
    return r

def work(m, q):
    try:
        from backend import lift
        r = lift(warm(m)); (HERE / "build/ssa").mkdir(parents=True, exist_ok=True)
        (HERE / "build/ssa" / (m["rva"] + ".json")).write_text(json.dumps({**{k: m[k] for k in ("owner", "name", "desc", "rva")}, **r}, ensure_ascii=True), encoding="utf8")
        q.put(("OK", f"指令={len(r['code'])} try={len(r['tries'])} {r['notes']}"))
    except Exception as e:
        q.put(("FAIL", f"{type(e).__name__}: {e} " + ("" if type(e).__name__ == "Unsupported" else traceback.format_exc()[-260:].replace("\n", " "))))

if __name__ == "__main__":
    if os.environ.get("PYTHONHASHSEED") != "0": os.environ["PYTHONHASHSEED"] = "0"; sys.exit(subprocess.call([sys.executable, "-X", "utf8", *sys.argv]))  # 输出可复现
    pat = re.compile(sys.argv[2] if len(sys.argv) > 2 else "")
    rows = pool([m for m in jobs() if m["name"] != "$jnicLoader" and pat.search(m["owner"][25:] + "." + m["name"] + "@" + m["rva"])], work, float(sys.argv[1]))
    for m, res, t in rows: print(m["owner"][25:], m["name"], m["rva"], m["size"], *res, t)
    print(collections.Counter(r[1][0] for r in rows))

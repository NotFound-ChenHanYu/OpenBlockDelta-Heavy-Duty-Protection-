"""逐方法运行部分求值,汇总覆盖情况。用法: probe_ssa.py <秒> [正则]"""
import json, multiprocessing as mp, pickle, re, sys, time, traceback, zlib, bisect
from pathlib import Path
HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE / "ssa")]; sys.setrecursionlimit(50000)
from lift_all import jobs
OUT = HERE.parent / "native-analysis/out"

def boot(m):
    from machine import HEAP, BASE
    from run import Runner
    import pefile
    img = (OUT / "image.bin").read_bytes()[:0x2C7000]
    st = pickle.loads((OUT / "state-onload.pkl").read_bytes())
    heap = zlib.decompress(next(z for a, z in st["mem"] if a == HEAP))[:st["heap"] - HEAP]
    names = json.loads((HERE / "jnicfucker/jni-table.json").read_text())
    pd = [l.split("\t") for l in (OUT / "functions.tsv").read_text(encoding="utf8").splitlines()[1:]]
    pd = sorted((BASE + int(r[0], 16), BASE + int(r[0], 16) + int(r[1])) for r in pd); st_ = [a for a, _ in pd]
    def func(pc):
        i = bisect.bisect_right(st_, pc) - 1
        return pd[i] if i >= 0 and pd[i][0] <= pc < pd[i][1] else None
    flags = {tuple(l.split("\t")[:2]) for l in (HERE.parent.parent / "mappings/opaque-flags.tsv").read_text(encoding="utf8").splitlines()[1:]}
    r = Runner(img, heap, names, m, flags, func)
    for l in (HERE.parent.parent / "mappings/native-statics.tsv").read_text(encoding="utf8").splitlines()[1:]:
        o, n, d, *v = l.split("\t")
        if (o[-3:], n) == ("a/f", "a") or d not in ("Ljava/lang/String;", "[Ljava/lang/String;"): continue  # a/f.a 是程序自己的数组
        v = [bytes.fromhex(x[1:]).decode("utf-16-le", "surrogatepass") for x in v]; r.strings[o, n] = v if d[0] == "[" else v[0]
    boot_ = {0x5: ("class", "java/lang/invoke/MethodHandles"), 0x6: ("v", "java/lang/invoke/MethodHandles", "lookup", "()Ljava/lang/invoke/MethodHandles$Lookup;"), 0x7: ("lookup",)}
    for off in range(0x2C2000, 0x2C2000 + 5456, 8):
        v = int.from_bytes(img[off:off + 8], "little")
        if v >> 32 == 0x22: r.globals[BASE + off] = r.handle(*boot_[(v & 0xFFFFFFFF) >> 8])
        elif v and off != 0x2C2018 and not 0x3508 == off & 0xFFFF: r.globals[BASE + off] = v
    return r

def work(m, q):
    try:
        r = boot(m); r.analyze()
        q.put(("OK", f"轮次={r.rounds} 节点={len(r.nodes)} 处理={r.nproc} 写静态={getattr(r, 'static_writes', '')}"))
    except Exception as e:
        tb = "" if type(e).__name__ == "Unsupported" else traceback.format_exc()[-220:].replace("\n", " ")
        q.put(("FAIL", f"{type(e).__name__}: {e} {tb}"))

def pool(todo, fn, limit, n=18):
    todo = sorted(todo, key=lambda m: -m["size"]); run, rows = [], []
    while todo or run:
        while todo and len(run) < n:
            m = todo.pop(0); q = mp.Queue(); p = mp.Process(target=fn, args=(m, q), daemon=True); p.start(); run.append((m, p, q, time.time()))
        for r in run[:]:
            m, p, q, t = r; res = None
            if not q.empty(): res = q.get()
            elif time.time() - t > limit: res = ("TIMEOUT", "")
            elif not p.is_alive() and q.empty(): res = ("CRASH", "")
            if res: p.terminate(); run.remove(r); rows.append((m, res, round(time.time() - t, 1)))
        time.sleep(0.03)
    return sorted(rows, key=lambda r: r[0]["size"])

if __name__ == "__main__":
    pat = re.compile(sys.argv[2] if len(sys.argv) > 2 else "")
    rows = pool([m for m in jobs() if m["name"][0] != "$" and pat.search(m["owner"][25:] + "." + m["name"] + "@" + m["rva"])], work, float(sys.argv[1]))
    import collections
    for m, res, t in rows: print(m["owner"][25:], m["name"], m["rva"], m["size"], *res, t)
    print(collections.Counter(r[1][0] for r in rows))

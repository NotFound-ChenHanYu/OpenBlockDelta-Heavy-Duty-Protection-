"""批量提升 native 方法。用法: python lift_all.py <每方法秒数> [方法过滤正则]
每个方法一个独立进程,超时即放弃;结果写 build/lifted/*.json 与 build/lift-report.tsv"""
import json, multiprocessing as mp, re, sys, time, traceback
from pathlib import Path
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE)); sys.setrecursionlimit(20000)

def jobs():
    inv = json.loads((HERE / "build/inventory.json").read_text(encoding="utf8"))
    acc = {(c["name"], m["name"], m["desc"]): m["access"] for c in inv["classes"] for m in c["methods"]}
    for l in (HERE.parent.parent / "mappings/native-bindings.tsv").read_text(encoding="utf8").splitlines()[1:]:
        o, n, d, rva, size, _ = l.split("\t")
        yield dict(owner=o, name=n, desc=d, address=0x180000000 + int(rva, 16), rva=rva, size=int(size), access=acc[o, n, d])

def work(m, q):
    try:
        from snapshot_image import SnapshotImage
        from jnicfucker.lifter import Lifter
        from jnicfucker.bytecode import Emitter
        from jnicfucker.native import descriptor
        from unicorn.x86_const import UC_X86_REG_RIP
        inv = json.loads((HERE / "build/inventory.json").read_text(encoding="utf8"))["classes"]
        img = SnapshotImage(); lf = None
        try:
            lf = Lifter(img, m, inv, max_steps=3000000, max_branches=4000)
            ev = lf.lift()
            code = Emitter(descriptor(m["desc"])[1]).emit(ev["tree"])
            (HERE / "build/lifted").mkdir(exist_ok=True)
            (HERE / "build/lifted" / (m["rva"] + ".json")).write_text(json.dumps({**m, **ev, "code": code}), encoding="utf8")
            q.put(("LIFTED", len(code), lf.branches))
        except Exception as e:
            pc = img.u.reg_read(UC_X86_REG_RIP) - img.base
            q.put(("FAIL", f"{type(e).__name__}: {e} @{pc:#x}", lf.branches if lf else -1))
    except Exception: q.put(("ERROR", traceback.format_exc()[-300:].replace("\n", " "), -1))

if __name__ == "__main__":
    limit = float(sys.argv[1]); pat = re.compile(sys.argv[2] if len(sys.argv) > 2 else "")
    todo = sorted((m for m in jobs() if m["name"] != "$jnicLoader" and pat.search(m["owner"] + "." + m["name"] + m["desc"])), key=lambda m: m["size"])
    running, rows, n = [], [], max(2, mp.cpu_count() - 4)
    while todo or running:
        while todo and len(running) < n:
            m = todo.pop(0); q = mp.Queue(); p = mp.Process(target=work, args=(m, q), daemon=True); p.start(); running.append((m, p, q, time.time()))
        for r in running[:]:
            m, p, q, t = r; res = None
            if not q.empty(): res = q.get()
            elif time.time() - t > limit: res = ("TIMEOUT", "", -1)
            elif not p.is_alive() and q.empty(): res = ("CRASH", str(p.exitcode), -1)
            if res:
                p.terminate(); running.remove(r)
                rows.append((m["owner"].replace("dev/nachoneko/blockdelta/", ""), m["name"], m["desc"], m["rva"], m["size"], *res, round(time.time() - t, 1)))
        time.sleep(0.05)
    if len(sys.argv) < 3: (HERE / "build/lift-report.tsv").write_text("\n".join("\t".join(map(str, r)) for r in rows), encoding="utf8")
    for r in rows: print(*r)
    import collections; print(collections.Counter(r[5] for r in rows))

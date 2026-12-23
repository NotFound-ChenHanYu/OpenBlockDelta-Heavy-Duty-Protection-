"""差分测试。用法: diff.py 类目录 还原.jar 原始.jar 类路径清单 [方法正则] [变异毫秒] [附加样本数]
结果写入 build/diff.tsv: 方法 rva 用例数 一致数 覆盖分支 总分支 原生JNI调用数 首个差异"""
import sys, re, time, threading
from emu import *
A = sys.argv; BIND = HERE.parent.parent / "mappings/native-bindings.tsv"
rows = [l.split("\t") for l in BIND.read_text(encoding="utf8").splitlines()[1:]]; rows = [r for r in rows if not r[1].startswith("$jnic")]
name = lambda r: f"{r[0][24:]}.{r[1]}{r[2]}@{r[3]}"

def worker(w, q, conn):
    try:
        host = Host(*A[1:5]); vm = Vm(host); host.text("tables\t" + str(BIND.with_name("native-statics.tsv"))); host.text("scenario"); out = []
        if w == 0: conn.send(("seen", host.text("seen")))
        while (i := q.get()) is not None:
            r = rows[i]; t0 = time.time(); n, cov, tot, seen = map(int, host.text(f"pick\t{i}\t{A[6] if len(A) > 6 else 1500}\t{A[7] if len(A) > 7 else 8}").split("\t")); ok = ex = calls = lim = 0; bad = []
            for k in range(n):
                if time.time() - t0 > 20: break
                vm.begin(r[0]); args = [int(x) & (1 << 64) - 1 for x in host.text(f"prep\t{i}\t{k}").split("\t")]
                try: ret = vm.run(vm.base + int(r[3], 16), r[2], args, 60000)
                except RuntimeError as e:
                    if "超限" in str(e): lim += 1; continue
                    if host.p.poll() is not None or "退出" in str(e): raise
                    bad.append((k, "原生执行: " + str(e))); continue
                calls += vm.calls; res = host.text(f"check\t{ret}"); host.text("free")
                if res.startswith("OK"): ok += 1; ex += res != "OK"
                else: bad.append((k, res))
            conn.send(("row", i, seen, n, ok, ex, lim, cov, tot, calls, round(time.time() - t0, 1), bad))
        conn.send(("end",))
    except BaseException as e:
        import traceback; conn.send(("err", w, traceback.format_exc()[-260:]))
    finally:
        try: host.p.kill()
        except Exception: pass

if __name__ == "__main__":
    import multiprocessing as mp
    from multiprocessing.connection import wait
    sel = [i for i, r in enumerate(rows) if re.search(A[5] if len(A) > 5 else ".", name(r))]; W = min(int(os.environ.get("DIFF_WORKERS", "14")), len(sel)); t = time.time(); conns = []; q = mp.Queue()
    heavy = ("a/f.a(D)", "g/m.", "a/l.a", "a/f.a(Ldev/nachoneko/blockdelta/a/e;Ljava", "c/a.", "g/e.")
    for i in sorted(sel, key=lambda i: not any(h in name(rows[i]) for h in heavy)): q.put(i)
    for _ in range(W): q.put(None)
    for w in range(W):
        a, b = mp.Pipe(); mp.Process(target=worker, args=(w, q, b), daemon=True).start(); b.close(); conns.append(a)
    res = {}
    while conns:
        for c in wait(conns):
            try: m = c.recv()
            except EOFError: conns.remove(c); continue
            if m[0] == "row": res[m[1]] = m[2:]
            elif m[0] == "err": print("进程失败", m[1], m[2])
            elif m[0] == "seen": (HERE / "build").mkdir(exist_ok=True); (HERE / "build/seen.tsv").write_text(m[1], encoding="utf8")
    out = ["方法\t录制\t用例\t一致\t其中异常\t超限\t覆盖\t分支\tJNI调用\t秒\t首个差异"]
    lost = []
    for i in sel:
        if i not in res: lost.append(name(rows[i])); continue
        *v, bad = res[i]; out.append("\t".join(map(str, [name(rows[i]), *v, bad[0] if bad else ""])))
        if bad or v[2] == 0: print(name(rows[i]).replace("java/lang/", "").replace("dev/nachoneko/blockdelta/", ""), *v, "| 差异", len(bad), str(bad[:1])[:330])
    if lost: print("无结果", len(lost), lost[:3])
    (HERE / "build/diff.tsv").write_text("\n".join(out) + "\n", encoding="utf8")
    R = list(res.values()); print(f"方法 {len(R)}/{len(sel)} 有用例 {sum(r[2] > 0 for r in R)} 全部一致 {sum(r[2] > 0 and not r[-1] for r in R)} 用例 {sum(r[1] for r in R)} 一致 {sum(r[2] for r in R)} 异常路径 {sum(r[3] for r in R)} 分支 {sum(r[5] for r in R)}/{sum(r[6] for r in R)} 用时 {time.time() - t:.0f}s")

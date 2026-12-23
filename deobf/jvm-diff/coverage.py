"""合并各组分支探针，列出静态比对判为不同的方法的覆盖情况。用法: coverage.py 工作目录 static.tsv 输出.tsv"""
import sys, glob, collections
W, st, out = sys.argv[1:4]; hit = {}; stat = {}
for l in open(st, encoding="utf8").read().splitlines()[1:]:
    c, m, s, *_ = l.split("\t")
    if s in ("DIFF", "ONLY_REBUILD"): stat[(c.strip("/").replace("/", "."), m)] = s
for f in glob.glob(W + "/rebuild-*.cov"):
    for l in open(f, encoding="utf8"):
        c, m, i, h = l.rstrip("\n").split("\t"); k = (c.replace("/", "."), m); hit.setdefault(k, {}); hit[k][int(i)] = hit[k].get(int(i), 0) | int(h)
rows = []; H = T = 0
for k, s in sorted(stat.items()):
    v = hit.get(k)
    if v is None: rows.append((*k, s, "-", "-", "类未加载或无分支")); continue
    h = sum(v.values()); H += h; T += len(v); rows.append((*k, s, h, len(v), ",".join(str(i) for i, x in sorted(v.items()) if not x)))
open(out, "w", encoding="utf8").write("class\tmethod\tstatic\thit\ttotal\tmissing\n" + "\n".join("\t".join(map(str, r)) for r in rows) + "\n")
print(f"差异方法 {len(rows)} 分支探针 {H}/{T}")
for r in rows:
    if r[3] == "-" or r[3] < r[4]: print(r[0], r[1].split("(")[0], r[3], "/", r[4], r[5][:60])

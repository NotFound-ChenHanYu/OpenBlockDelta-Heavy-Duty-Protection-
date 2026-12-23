"""单个方法的逐用例明细: one.py 类目录 还原.jar 原始.jar 类路径清单 rva [变异毫秒] [附加样本数]"""
import sys
from diff import *
i = next(i for i, r in enumerate(rows) if r[3] == A[5]); r = rows[i]; host = Host(*A[1:5]); vm = Vm(host); host.text("tables\t" + str(BIND.with_name("native-statics.tsv"))); host.text("scenario")
n = int(host.text(f"pick\t{i}\t{A[6] if len(A) > 6 else 700}\t{A[7] if len(A) > 7 else 6}").split("\t")[0])
trace = []; jni = vm.jni
def spy(name, a):
    v = jni(name, a)
    if name.startswith(("Call", "Get", "Set")) and "ID" not in name and "String" not in name and "Array" not in name and name[:3] != "Del": trace.append((name, vm.ids.get(a[3] if "Nonvirtual" in name else a[2]), v if not isinstance(v, tuple) else struct.unpack("<d" if v[0] == "D" else "<f", v[1].to_bytes(8 if v[0] == "D" else 4, "little"))[0]))
    return v
vm.jni = spy
for k in range(n):
    trace.clear(); vm.begin(r[0]); args = [int(x) & (1 << 64) - 1 for x in host.text(f"prep\t{i}\t{k}").split("\t")]
    ret = vm.run(vm.base + int(r[3], 16), r[2], args, 60000); res = host.text(f"check\t{ret}")
    if not res.startswith("OK"): print(k, res, "\n", host.text("show")); print(*trace, sep="\n"); break

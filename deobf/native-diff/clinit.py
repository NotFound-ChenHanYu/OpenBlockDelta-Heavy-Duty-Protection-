"""执行各类的 $jnicClinit,导出解密后的静态常量到 mappings/native-statics.tsv。用法: clinit.py 类目录 还原.jar 原始.jar 类路径清单"""
import sys
from emu import *
rows = [l.split("\t") for l in (HERE.parent.parent / "mappings/native-bindings.tsv").read_text(encoding="utf8").splitlines()[1:]]
vm = Vm(Host(*sys.argv[1:5])); out = ["class\tfield\tdesc\tvalues(utf-16le hex)"]
for o, n, d, rva, size, _ in rows:
    if n != "$jnicClinit": continue
    before = vm.host.text("statics\t" + o); vm.begin(o)
    vm.run(vm.base + int(rva, 16), d, [vm.host.ask(1, Host.utf(o))]); assert not vm.host.pending, o
    new = [l for l in vm.host.text("statics\t" + o).splitlines() if l not in before.splitlines()]
    print(o, "JNI调用", vm.calls, [(l.split("\t")[0], l.split("\t")[1], len(l.split("\t")) - 2) for l in new])
    out += [o + "\t" + l for l in new]
(HERE.parent.parent / "mappings/native-statics.tsv").write_text("\n".join(out) + "\n", encoding="utf8")

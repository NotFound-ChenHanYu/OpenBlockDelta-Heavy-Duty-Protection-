"""按函数表检查脱壳镜像里 .text 的每个函数: 正常代码 / 跳入壳段的桩 / 无法解码。

用法: python -I classify.py <image.bin> <pe.json> <functions.tsv>
"""
import collections
import json
import struct
import sys
from pathlib import Path

import capstone
from capstone.x86 import X86_OP_IMM

image = Path(sys.argv[1]).read_bytes()
report = json.loads(Path(sys.argv[2]).read_text(encoding="utf-8"))
sections = [(s["name"], int(s["rva"], 16), s["vsize"]) for s in report["sections"]]
BASE = int(report["image_base"], 16)
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
md.detail = True


def section(rva):
    return next((n for n, a, z in sections if a <= rva < a + z), None)


pe_off = struct.unpack_from("<I", image, 0x3C)[0]
rva, size = struct.unpack_from("<II", image, pe_off + 24 + 112 + 3 * 8)
table = [struct.unpack_from("<III", image, rva + i) for i in range(0, size // 12 * 12, 12)]
rows, kinds = [], collections.Counter()
covered = collections.Counter()
for begin, end, unwind in table:
    if section(begin) != ".text": continue
    code, decoded, escapes, first = image[begin:end], 0, [], None
    for ins in md.disasm(code, BASE + begin):
        decoded += ins.size
        if ins.mnemonic in ("call", "jmp") and ins.operands[0].type == X86_OP_IMM:
            target = ins.operands[0].imm - BASE
            if section(target) not in (".text", None):
                escapes.append((ins.address - BASE - begin, target))
    ratio = decoded / (end - begin)
    early = bool(escapes) and escapes[0][0] <= 32
    kind = "stub" if early else "undecodable" if ratio < 0.98 else "clean" if not escapes else "clean+import-thunks"
    kinds[kind] += 1
    covered[kind] += end - begin
    rows.append((hex(begin), end - begin, kind, f"{ratio:.3f}", len(escapes), hex(escapes[0][1]) if escapes else ""))
Path(sys.argv[3]).write_text("rva\tsize\tkind\tdecoded\tescapes\tfirst_escape\n" +
                             "\n".join("\t".join(map(str, r)) for r in rows) + "\n", encoding="utf-8")
print("functions", len(rows), dict(kinds), "bytes", dict(covered))

"""静态 PE 报告: 节区/熵/导入/导出/入口反汇编/壳特征。不加载、不执行 DLL。

用法: python -I pe_report.py <dll> <report.json>
"""
import json
import re
import struct
import sys
from pathlib import Path

import capstone
import pefile

dll, out = Path(sys.argv[1]), Path(sys.argv[2])
data = dll.read_bytes()
pe = pefile.PE(data=data)
base = pe.OPTIONAL_HEADER.ImageBase
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)


def section_of(rva):
    s = pe.get_section_by_rva(rva)
    return s.Name.rstrip(b"\0").decode("latin1") if s else None


def disasm(rva, count):
    code = pe.get_data(rva, count * 15)
    return [f"{i.address:#x} {i.mnemonic} {i.op_str}".strip()
            for _, i in zip(range(count), md.disasm(code, rva))]


exports = [{"name": (e.name or b"").decode(), "rva": hex(e.address), "section": section_of(e.address),
            "head": disasm(e.address, 25)}
           for e in getattr(pe, "DIRECTORY_ENTRY_EXPORT", None).symbols] \
    if hasattr(pe, "DIRECTORY_ENTRY_EXPORT") else []
imports = {d.dll.decode(): [(i.name or b"#%d" % (i.ordinal or 0)).decode() for i in d.imports]
           for d in getattr(pe, "DIRECTORY_ENTRY_IMPORT", [])}
entry = pe.OPTIONAL_HEADER.AddressOfEntryPoint
pdata = pe.OPTIONAL_HEADER.DATA_DIRECTORY[3]
raw_pdata = pe.get_data(pdata.VirtualAddress, pdata.Size) if pdata.Size else b""
funcs = [(b, e) for b, e, _ in struct.iter_unpack("<III", raw_pdata[:len(raw_pdata) // 12 * 12]) if b]
tls = getattr(pe, "DIRECTORY_ENTRY_TLS", None)
tls_callbacks = []
if tls and tls.struct.AddressOfCallBacks:
    rva = tls.struct.AddressOfCallBacks - base
    while va := struct.unpack("<Q", pe.get_data(rva, 8).ljust(8, b"\0"))[0]:
        tls_callbacks.append({"rva": hex(va - base), "section": section_of(va - base)})
        rva += 8
per_section = {}
for b, e in funcs:
    c = per_section.setdefault(section_of(b), [0, 0])
    c[0] += 1
    c[1] += e - b
overlay = pe.get_overlay_data_start_offset()
report = {
    "size": len(data), "image_base": hex(base), "timestamp": pe.FILE_HEADER.TimeDateStamp,
    "linker": f"{pe.OPTIONAL_HEADER.MajorLinkerVersion}.{pe.OPTIONAL_HEADER.MinorLinkerVersion}",
    "sections": [{"name": s.Name.rstrip(b"\0").decode("latin1"), "rva": hex(s.VirtualAddress),
                  "vsize": s.Misc_VirtualSize, "raw": s.SizeOfRawData,
                  "entropy": round(s.get_entropy(), 3), "flags": hex(s.Characteristics)} for s in pe.sections],
    "entry": {"rva": hex(entry), "section": section_of(entry), "head": disasm(entry, 25)},
    "tls_directory": bool(tls), "tls_callbacks": tls_callbacks,
    "overlay_offset": overlay,
    "imports": imports, "exports": exports,
    "runtime_functions": {"section": section_of(pdata.VirtualAddress), "directory_size": pdata.Size, "count": len(funcs), "by_section": per_section,
                          "largest": sorted(((e - b, hex(b)) for b, e in funcs), reverse=True)[:15]},
    "markers": {m: len(re.findall(m.encode(), data, re.I))
                for m in ("vmp", "VMProtect", "Themida", "WinLicense", "Enigma", "UPX", "jnic", "clang", "LLVM",
                          "mingw", "MSVC", "nachoneko")},
}
out.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
print(json.dumps(report, indent=1, ensure_ascii=False))

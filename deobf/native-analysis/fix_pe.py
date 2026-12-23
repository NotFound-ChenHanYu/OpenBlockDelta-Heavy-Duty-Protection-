"""把脱壳后的内存镜像写成按内存布局对齐的 PE,供 IDA/Ghidra 静态分析(不可用于加载运行)。

用法: python -I fix_pe.py <image.bin> <out.dll>
"""
import struct
import sys
from pathlib import Path

import pefile

image = bytearray(Path(sys.argv[1]).read_bytes())
pe = struct.unpack_from("<I", image, 0x3C)[0]
count, opt_size = struct.unpack_from("<H", image, pe + 6)[0], struct.unpack_from("<H", image, pe + 20)[0]
struct.pack_into("<I", image, pe + 24 + 36, 0x1000)  # FileAlignment = SectionAlignment
struct.pack_into("<I", image, pe + 24 + 60, 0x1000)  # SizeOfHeaders
for i in range(count):
    h = pe + 24 + opt_size + i * 40
    vsize, rva = struct.unpack_from("<II", image, h + 8)
    struct.pack_into("<II", image, h + 16, (vsize + 0xFFF) & ~0xFFF, rva)
Path(sys.argv[2]).write_bytes(image)

check = pefile.PE(data=bytes(image))
for s in check.sections:
    assert s.get_data()[:64] == bytes(image[s.VirtualAddress:s.VirtualAddress + 64]), s.Name
print("ok", len(image), "exports", len(check.DIRECTORY_ENTRY_EXPORT.symbols),
      "imports", sum(len(d.imports) for d in check.DIRECTORY_ENTRY_IMPORT))

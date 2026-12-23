"""从 JNIC 3.7.0 加载器静态解出 Windows x64 DLL。不加载、不执行样本代码。

用法: python -I extract_native.py <input.jar> <out-dir>

加载器: 资源是裸 LZMA2 流(字典 8 MiB),解压后跳过 offset,取到 end 为止。
offset / end / 资源路径 / 密钥整数全部从 JNICLoader 的字节码读取。
"""
import hashlib
import json
import lzma
import struct
import sys
import zipfile
from pathlib import Path

LOADER_SUFFIX = "/JNICLoader.class"


def constant_pool(data):
    """返回 {index: (tag, value)}。"""
    pool, pos, i = {}, 10, 1
    count = struct.unpack_from(">H", data, 8)[0]
    while i < count:
        tag = data[pos]
        pos += 1
        if tag == 1:
            n = struct.unpack_from(">H", data, pos)[0]
            pool[i] = (tag, data[pos + 2:pos + 2 + n].decode("utf-8", "replace"))
            pos += 2 + n
        elif tag in (3, 4, 5, 6):
            fmt = {3: ">i", 4: ">f", 5: ">q", 6: ">d"}[tag]
            pool[i] = (tag, struct.unpack_from(fmt, data, pos)[0])
            pos += struct.calcsize(fmt)
            if tag in (5, 6):
                i += 1
        elif tag in (7, 8, 16, 19, 20):
            pool[i] = (tag, struct.unpack_from(">H", data, pos)[0])
            pos += 2
        elif tag == 15:
            pool[i] = (tag, None)
            pos += 3
        elif tag in (9, 10, 11, 12, 17, 18):
            pool[i] = (tag, struct.unpack_from(">HH", data, pos))
            pos += 4
        else:
            raise ValueError(f"未知常量池标签 {tag}")
        i += 1
    return pool


def loader_config(data):
    pool = constant_pool(data)
    ints = [v for t, v in pool.values() if t == 3]
    longs = [v for t, v in pool.values() if t == 5]
    paths = [v for t, v in pool.values() if t == 1 and v.endswith(".dat")]
    dict_size = ints.pop(0)  # 构造器里的字典大小先于 <clinit> 的密钥出现
    if dict_size != 8 << 20 or len(longs) != 2 or len(paths) != 1:
        raise ValueError(f"加载器结构与预期不符: {dict_size=} {longs=} {paths=}")
    return {"resource": paths[0].lstrip("/"), "dict_size": dict_size,
            "offset": longs[0], "end": longs[1], "key_ints": ints}


def main():
    jar, out = Path(sys.argv[1]), Path(sys.argv[2])
    out.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(jar) as z:
        loader = [n for n in z.namelist() if n.endswith(LOADER_SUFFIX)]
        if len(loader) != 1:
            raise ValueError(f"加载器数量异常: {loader}")
        config = loader_config(z.read(loader[0]))
        packed = z.read(config["resource"])

    decoder = lzma.LZMADecompressor(lzma.FORMAT_RAW, filters=[
        {"id": lzma.FILTER_LZMA2, "dict_size": config["dict_size"]}])
    plain = decoder.decompress(packed)
    if not decoder.eof:
        raise ValueError("LZMA2 流没有正常结束")
    dll = plain[config["offset"]:config["end"]]
    if len(dll) != config["end"] - config["offset"]:
        raise ValueError(f"长度不足: {len(dll)}")
    if dll[:2] != b"MZ":
        raise ValueError(f"不是 PE: {dll[:16].hex()}")

    (out / "jnic.dll").write_bytes(dll)
    report = {**config, "loader": loader[0], "packed_size": len(packed),
              "packed_sha256": hashlib.sha256(packed).hexdigest(),
              "plain_size": len(plain), "trailing_packed_bytes": len(decoder.unused_data),
              "dll_size": len(dll), "dll_sha256": hashlib.sha256(dll).hexdigest()}
    (out / "extract.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()

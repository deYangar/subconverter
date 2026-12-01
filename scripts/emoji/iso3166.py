#!/usr/bin/env python3
"""ISO 3166-1 地区码名单，用来核对词表有没有漏掉地区。

名单见同目录 iso3166_codes.txt（249 个正式分配的两位码，取自 pycountry），
外加常用但不是正式成员的科索沃 XK、阿森松岛 AC。平时不依赖 pycountry。
"""
import sys
from pathlib import Path

EXTRA = {"XK": "Kosovo", "AC": "Ascension"}
LIST_PATH = Path(__file__).with_name("iso3166_codes.txt")
_CODES = None


def _load():
    global _CODES
    if _CODES is None:
        _CODES = {}
        for line in LIST_PATH.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if line and not line.startswith("#"):
                code, _, name = line.partition("\t")
                _CODES[code] = name
        _CODES.update(EXTRA)
    return _CODES


def is_known(code):
    return code.upper() in _load()


def known_count():
    return len(_load())


def missing(covered):
    return ", ".join(sorted(set(_load()) - {c.upper() for c in covered}))


def dump(path):
    """从 pycountry 导出名单，只在更新名单时用。"""
    import pycountry

    rows = sorted((c.alpha_2, c.name) for c in pycountry.countries)
    with open(path, "w", encoding="utf-8", newline="\n") as handle:
        handle.write("# ISO 3166-1 alpha-2\t英文名\n")
        for code, name in rows:
            handle.write(f"{code}\t{name}\n")
    print(f"写出 {len(rows)} 个地区码 -> {path}")


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")
    if len(sys.argv) == 2:
        dump(sys.argv[1])
    else:
        print("iso3166_codes.txt 的生成：python iso3166.py <输出路径>")

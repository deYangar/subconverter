#!/usr/bin/env python3
"""subconverter emoji 处理流程的 Python 等价实现，用同一个正则引擎（PCRE2）跑。

对应 subconverter 的三处代码：
- regFind            src/utils/regexp.cpp      （子串搜索，命中即可）
- trim               src/utils/string.cpp      （只去掉首尾空格）
- removeEmoji        src/generator/config/nodemanip.cpp
- addEmoji           src/generator/config/nodemanip.cpp（按表顺序，首条命中即返回）
线上 preprocessNodes 的顺序：trim(removeEmoji(名字)) -> 改名 -> addEmoji。
"""
import sys
import tomllib

import pcre2

# 编译选项必须与 subconverter 的 regFind 同语义：PCRE2_UTF | PCRE2_MULTILINE | PCRE2_ALT_BSUX，不开 PCRE2_UCP。
# 这个绑定对字符串模式默认会开 UCP（汉字也算单词字符，\b 的含义就变了）；它的 ASCII 选项正好是把 UCP 关掉，
# 底层则恒定开着 UTF 和 ALT_BSUX。subconverter 没开 UCP，所以这里必须用 ASCII。
FLAGS = pcre2.ASCII | pcre2.MULTILINE | 0x2


def compile_rule(pattern):
    # jit=False：subconverter 没开 JIT，这里保持一致
    return pcre2.compile(pattern, FLAGS, jit=False)


def load_table_toml(path):
    """[[emoji]] match/emoji -> [(match, emoji)]，保持文件顺序。"""
    with open(path, "rb") as handle:
        doc = tomllib.load(handle)
    return [(item["match"], item["emoji"]) for item in doc.get("emoji", [])]


def load_table_txt(path):
    """ini 用的逗号分隔格式：match,emoji（从最后一个逗号切）。"""
    table = []
    with open(path, encoding="utf-8") as handle:
        for line in handle:
            line = line.rstrip("\r\n")
            if not line or line.startswith("#"):
                continue
            match, _, emoji = line.rpartition(",")
            table.append((match, emoji))
    return table


def trim_spaces(remark):
    """subconverter 的 trim()：只去掉首尾的空格。"""
    return remark.strip(" ")


def remove_emoji_before(remark):
    """线上 removeEmoji 的逐字节等价：只剥离开头 F0 9F 起头的 4 字节字符；剥空则返回原值。"""
    raw = remark.encode("utf-8")
    while raw[:2] == b"\xf0\x9f":
        raw = raw[4:]
    return remark if not raw else raw.decode("utf-8", errors="replace")


def preprocess_before(remark):
    """线上 preprocessNodes 的前半段：trim(removeEmoji(名字))。"""
    return trim_spaces(remove_emoji_before(remark))


def add_emoji(remark, table):
    """返回 (emoji, 命中的规则序号)；没命中返回 (None, None)。"""
    for index, (match, emoji) in enumerate(table):
        if not emoji:
            continue
        if re_search(match, remark):
            return emoji, index
    return None, None


def re_search(pattern, subject):
    try:
        regex = compile_rule(pattern)
    except Exception as error:  # noqa: BLE001  编译失败要暴露出来，不能当成不匹配
        raise RuntimeError(f"正则编译失败：{pattern!r}：{error}") from error
    return regex.search(subject) is not None


def process(remark, table):
    """preprocessNodes 对单个节点名的完整效果（不改名）：返回 (最终名字, emoji, 命中序号)。"""
    remark = preprocess_before(remark)
    emoji, index = add_emoji(remark, table)
    if emoji:
        return f"{emoji} {remark}", emoji, index
    return remark, None, None


def main():
    sys.stdout.reconfigure(encoding="utf-8")
    if len(sys.argv) < 3:
        print("用法：python emoji_engine.py <emoji.toml> <名字>...")
        return 1
    table = load_table_toml(sys.argv[1])
    for name in sys.argv[2:]:
        result, emoji, index = process(name, table)
        print(f"{name!r} -> {result!r}  [{index}]")


if __name__ == "__main__":
    main()

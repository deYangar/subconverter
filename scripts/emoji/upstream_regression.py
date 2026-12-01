#!/usr/bin/env python3
"""上游回归：把上游 emoji 表里每个规则的写法抠出来，在新词表上逐个比对，结果不能变。

上游表是正则，这里只认得几种固定写法：
  字面量、\\bHK[G]?\\d*\\b 这类带可选字母的码、\\bD[N]?K\\b 中间可选、X[^-]、[^-]X、^X$、
  德(国|意志)、Hong.*?Kong、Guinea[-]Bissza、外层 (?:...) / (?i:...) / (?<!...) 前缀。
认不出来的分支单独列出来，由人确认，不算通过。

输出只到地区码，不打印旗帜。「旗帜口径差异」（词表里用 airport_alias 声明过的）只计数。
有意变更的写法写在 INTENTIONAL 里，比对时跳过并说明原因。

用法：python upstream_regression.py <上游 emoji.toml> <词表目录>
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import build_emoji_table  # noqa: E402
import emoji_engine  # noqa: E402
from audit_flags import flag_code  # noqa: E402

# 上游有、新词表有意不再这样判的写法
INTENTIONAL = {
    "back": "上游把 back 当回国，Fallback 这类策略名会被误标；新词表只认 back to CN/China",
}
# 上游的单字简称 [^-]港 只要前面有一个字符就命中，所以「平台」「最新」「完美」全会误标；
# 新词表要求单字简称两侧不是汉字，汉字开头的复合词不再命中（「深港」作为固定搭配仍单独收在香港里）
LEADING_HAN_INTENTIONAL = "上游单字简称没有汉字边界；新词表要求两侧不是汉字，避免「平台」「最新」「完美」误标"


def split_top(text):
    """按深度为 0 的竖线切分。"""
    parts, depth, cur, i = [], 0, "", 0
    while i < len(text):
        ch = text[i]
        if ch == "\\":
            cur += text[i : i + 2]
            i += 2
            continue
        if ch == "[" and depth == 0:
            # 字符类里的 ] 之前不切
            j = text.find("]", i)
            if j == -1:
                j = len(text) - 1
            cur += text[i : j + 1]
            i = j + 1
            continue
        if ch in "(":
            depth += 1
        elif ch in ")":
            depth -= 1
        if ch == "|" and depth == 0:
            parts.append(cur)
            cur = ""
        else:
            cur += ch
        i += 1
    parts.append(cur)
    return parts


def strip_wrappers(branch):
    """反复剥掉整体包裹的外层：(?i:...)、(?:...)、(...) 和开头的 (?<!...)。"""
    changed = True
    while changed:
        changed = False
        branch = branch.strip()
        while branch.startswith("(?<!"):
            depth, i = 0, 0
            for i, ch in enumerate(branch):
                depth += ch == "("
                depth -= ch == ")"
                if depth == 0:
                    break
            branch = branch[i + 1 :].strip()
            changed = True
        if branch.startswith("(") and branch.endswith(")"):
            depth, i = 0, -1
            for i, ch in enumerate(branch):
                depth += ch == "("
                depth -= ch == ")"
                if depth == 0:
                    break
            if i == len(branch) - 1:
                inner = branch[1:-1]
                if inner.startswith("?i:") or inner.startswith("?:") or not inner.startswith("?"):
                    branch = inner[3:] if inner.startswith("?i:") or inner.startswith("?:") else inner
                    changed = True
    return branch


def cases_of(branch):
    """一个分支 -> 节点名列表；认不出来返回 None。"""
    b = branch
    # \bHK[G]?\d*\b、\bUS[A]?\d*\b：可选字母在后面
    m = _CODE_TAIL.match(b)
    if m:
        base, optional = m.group(1), m.group(3)
        return [base] + ([base + optional] if optional else [])
    # \bD[N]?K\b、\bP[O]?L\b：可选字母在中间
    m = _CODE_MID.match(b)
    if m:
        return [m.group(1) + m.group(4), m.group(1) + m.group(3) + m.group(4)]
    # \bUAE\b、\bHKT\b
    m = _CODE.match(b)
    if m:
        return [m.group(1)]
    # ^德$
    m = _ANCHORED.match(b)
    if m:
        return [m.group(1)]
    # Guinea[-]Bissau
    m = _CLASS_HYPHEN.match(b)
    if m:
        return [m.group(1) + "-" + m.group(2)]
    # 德(国|意志)
    m = _GROUP.match(b)
    if m:
        return [m.group(1) + alt for alt in m.group(2).split("|")]
    # Hong.*?Kong
    m = _LAZY.match(b)
    if m:
        return [m.group(1) + " " + m.group(2)]
    # 中国[^-]：上游要求后面再跟一个字符
    m = _TRAILING_ANY.match(b)
    if m:
        return [m.group(1) + "01"]
    # 刚果[^-]布：中间隔一个字符
    m = _MIDDLE_ANY.match(b)
    if m:
        return [m.group(1) + "（" + m.group(2) + "）"]
    # [^-]港：上游只要求前面有一个字符。非汉字前缀两边都该认；汉字前缀新词表有意不认
    m = _LEADING_ANY.match(b)
    if m:
        return ["/" + m.group(1), "深" + m.group(1)]
    # 纯字面量
    if _LITERAL.fullmatch(b):
        return [b]
    return None


def _patterns():
    import re

    return {
        "_CODE_TAIL": re.compile(r"^\^?\\b([A-Z]{2,4})(?:\[([A-Z])\]\?)?(\\d\*)?\\b\$?$"),
        "_CODE_MID": re.compile(r"^\^?\\b([A-Z])(\[([A-Z])\]\?)([A-Z])(\\d\*)?\\b\$?$"),
        "_CODE": re.compile(r"^\^?\\b([A-Z]{2,5})\\b\$?$"),
        "_ANCHORED": re.compile(r"^\^([^\^\$\\]+)\$$"),
        "_CLASS_HYPHEN": re.compile(r"^([A-Za-z]+)\[-\]([A-Za-z]+)$"),
        "_GROUP": re.compile(r"^([^\(\)\|]+)\(([^\(\)]+\|[^\(\)]+)\)$"),
        "_LAZY": re.compile(r"^([A-Za-z]+?)\.\*\?([A-Za-z]+)$"),
        "_TRAILING_ANY": re.compile(r"^([^\[\]\\]+)\[\^-\]$"),
        "_MIDDLE_ANY": re.compile(r"^([^\[\]\\]+)\[\^-\]([^\[\]\\]+)$"),
        "_LEADING_ANY": re.compile(r"^\[\^-\]([^\[\]\\]+)$"),
        "_LITERAL": re.compile(r"[^\^\$\.\*\+\?\(\)\[\]\{\}\|\\]+"),
    }


globals().update(_patterns())


def main():
    sys.stdout.reconfigure(encoding="utf-8")
    upstream_path, vocab_dir = sys.argv[1], sys.argv[2]
    rules, errors = build_emoji_table.build_rules(vocab_dir)
    if errors:
        print("词表校验未通过，先修词表：")
        for error in errors:
            print("  " + error)
        return 1
    upstream = emoji_engine.load_table_toml(upstream_path)

    same, display_diff, changed, unparsed, intentional = 0, 0, [], [], []
    leading_han = []
    tested = 0
    for index, (match, emoji) in enumerate(upstream):
        # 上游的短标识：旗帜反推地区码；不是旗帜的（信息节点）用 INFO
        expect = flag_code(emoji) or "INFO"
        for branch in split_top(strip_wrappers(match)):
            names = cases_of(branch)
            if names is None:
                unparsed.append((expect, branch))
                continue
            for name in names:
                tested += 1
                got_emoji, who = build_emoji_table.hit(name, rules)
                got = build_emoji_table.key_of(who) if who else "none"
                # 泛指条目和具体国家可以共用一面旗（Africa 和南非），所以比的是旗帜，显示用地区码
                if got_emoji == emoji:
                    same += 1
                elif who and expect in who.get("airport_alias", []):
                    display_diff += 1
                elif name in INTENTIONAL:
                    intentional.append((name, expect, got, INTENTIONAL[name]))
                elif name.startswith("深") and len(name) == 2 and got == "none":
                    leading_han.append(name)
                else:
                    changed.append((name, expect, got, who.get("name", "") if who else "无规则"))

    print(f"上游规则 {len(upstream)} 条，抠出写法 {tested} 个（另有 {len(unparsed)} 个分支认不出，见末尾）")
    print(
        f"结果一致 {same}，旗帜口径差异 {display_diff}，有意变更 {len(intentional)}，"
        f"单字简称加汉字边界后不再命中 {len(leading_han)}，意外变更 {len(changed)}"
    )
    for name, expect, got, rule_name in changed:
        print(f"  [意外变更] {name!r} 上游 {expect}，现在 {got}，命中规则：{rule_name}")
    for name, expect, got, why in intentional:
        print(f"  [有意变更] {name!r} 上游 {expect}，现在 {got}：{why}")
    if leading_han:
        print(f"  [有意变更] {leading_han}：{LEADING_HAN_INTENTIONAL}")
    if unparsed:
        print("认不出的分支（需人工确认）：")
        for expect, branch in unparsed:
            print(f"  [{expect}] {branch}")
    return 1 if changed or unparsed else 0


if __name__ == "__main__":
    sys.exit(main())

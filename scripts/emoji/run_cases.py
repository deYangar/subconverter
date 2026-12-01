#!/usr/bin/env python3
"""跑人工用例集：每条用例是一个节点名和它该判给的地区。

用例格式（tests/cases.toml）：
    [[case]]
    name = "新西兰"        # 节点名
    expect = "NZ"          # 地区码；没有地区码的条目用 tag（INFO / EU / AFR）；不该命中写 "none"
    note = "不该被「新」抢成新加坡"

每条用例除了原名，还自动套三种常见装饰再测一遍（首尾空白、方括号、竖线倍率后缀），结果必须不变。
输出只到地区码，不打印旗帜。

用法：python run_cases.py <词表目录> <cases.toml>
"""
import sys
from pathlib import Path

import tomllib

sys.path.insert(0, str(Path(__file__).resolve().parent))
import build_emoji_table  # noqa: E402

WRAPPERS = [
    ("原名", lambda name: name),
    ("首尾空白", lambda name: f"  {name}  "),
    ("方括号", lambda name: f"[{name}]"),
    ("竖线后缀", lambda name: f"{name}丨2x"),
]


def load_cases(path):
    with open(path, "rb") as handle:
        doc = tomllib.load(handle)
    return doc.get("case", [])


def run(rules, cases):
    passed, failed, display_diff = 0, [], 0
    for case in cases:
        expect = case["expect"]
        for wrapper_name, wrap in WRAPPERS:
            remark = wrap(case["name"])
            _, who = build_emoji_table.hit(remark, rules)
            got = build_emoji_table.key_of(who) if who else "none"
            if got == expect:
                passed += 1
                continue
            # 期望的地区与实际判给的地区只是旗帜口径不同：算口径差异，不算失败
            if expect != "none" and who and expect in who.get("airport_alias", []):
                display_diff += 1
                continue
            rule_name = who.get("name", "") if who else "无规则"
            failed.append((case["name"], wrapper_name, expect, got, rule_name, case.get("note", "")))
    return passed, failed, display_diff


def main():
    sys.stdout.reconfigure(encoding="utf-8")
    vocab_dir, cases_path = sys.argv[1], sys.argv[2]
    rules, errors = build_emoji_table.build_rules(vocab_dir)
    if errors:
        print("词表校验未通过，先修词表：")
        for error in errors:
            print("  " + error)
        return 1
    cases = load_cases(cases_path)
    passed, failed, display_diff = run(rules, cases)
    total = len(cases) * len(WRAPPERS)
    print(f"用例 {len(cases)} 条 × {len(WRAPPERS)} 种装饰 = {total} 个样本：通过 {passed}，口径差异 {display_diff}，失败 {len(failed)}")
    for name, wrapper_name, expect, got, rule_name, note in failed:
        print(f"  [失败] {name!r}（{wrapper_name}）期望 {expect}，实际 {got}，命中规则：{rule_name}" + (f"  # {note}" if note else ""))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())

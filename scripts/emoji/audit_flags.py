#!/usr/bin/env python3
"""拿「机场自己写在节点名里的国旗」当标准答案，检查一份词表有没有标错。

逻辑：节点名开头若带国旗（两个区域指示符），说明机场认为它属于这个地区；
词表判出来的地区和它不一样，就是一条疑似误标。

输出只到地区码这一层，不打印旗帜，也不打印正则：
  - 命中了本地区的规则、只是旗帜显示与机场不同：算「显示口径差异」，只计数不列明细
  - 命中了别的地区或没命中：算「误标 / 漏标」，列明细（节点名、机场码、判定码、命中规则名）

用法：python audit_flags.py <语料.jsonl> <词表目录> [--baseline <旧的 emoji.toml>]
给了 --baseline 就同时跑旧表，输出新旧对比。
"""
import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import build_emoji_table  # noqa: E402
import emoji_engine  # noqa: E402

RIS = range(0x1F1E6, 0x1F200)
# 节点名的来源段：proxies 是配置里的节点，uri 是订阅链接里的节点；策略组名不算
NODE_SECTIONS = ("proxies", "uri")


def flag_code(flag):
    """两面区域指示符 -> 两位地区码；不是国旗返回空串。"""
    if len(flag) == 2 and all(ord(ch) in RIS for ch in flag):
        return "".join(chr(ord(ch) - 0x1F1E6 + ord("A")) for ch in flag)
    return ""


def leading_flag_code(name):
    """名字开头的国旗对应的两位地区码；开头不是国旗返回 None。"""
    if len(name) >= 2 and ord(name[0]) in RIS and ord(name[1]) in RIS:
        return flag_code(name[:2])
    return None


def rules_from_table(path):
    """把一份现成的 emoji.toml 包成规则列表；旧表没有地区码，用旗帜反推。"""
    return [
        ({"code": flag_code(emoji) or f"#{index}", "name": f"旧规则#{index}"}, emoji, match)
        for index, (match, emoji) in enumerate(emoji_engine.load_table_toml(path))
    ]


def audit(names, rules):
    """返回 (判定一致数, 显示口径差异数, 误标漏标明细, 不带国旗的名字)。"""
    mismatch, unflagged, agree, display_diff = [], [], 0, 0
    for name in names:
        airport = leading_flag_code(name)
        stripped = emoji_engine.preprocess_before(name)
        got, who = build_emoji_table.hit(stripped, rules)
        code = build_emoji_table.key_of(who) if who else ""
        rule_name = who.get("name", "") if who else "无规则"
        if airport is None:
            unflagged.append((stripped, code, rule_name))
            continue
        if got == build_emoji_table.flag_of(airport):
            agree += 1
        elif code == airport or (who and airport in who.get("airport_alias", [])):
            display_diff += 1
        else:
            mismatch.append((stripped, airport, code or "无", rule_name))
    return agree, display_diff, mismatch, unflagged


def load_node_names(corpus_path):
    by_source = {}
    with open(corpus_path, encoding="utf-8") as handle:
        for line in handle:
            if not line.strip():
                continue
            record = json.loads(line)
            if record["section"] in NODE_SECTIONS:
                by_source.setdefault(record["source"], set()).add(record["name"])
    return {source: sorted(names) for source, names in sorted(by_source.items())}


def run(label, rules, by_source, show_mismatch):
    total = [0, 0, []]
    print(f"\n===== {label}：{len(rules)} 条规则 =====")
    for source, names in by_source.items():
        agree, display_diff, mismatch, _ = audit(names, rules)
        print(f"{source}：节点名 {len(names)}，判定地区一致 {agree}，显示口径差异 {display_diff}，误标/漏标 {len(mismatch)}")
        if show_mismatch:
            for stripped, airport, code, rule_name in mismatch:
                print(f"    机场={airport}  判定={code}  名字={stripped!r}  命中规则：{rule_name}")
        total[0] += agree
        total[1] += display_diff
        total[2] += mismatch
    print(f"合计：判定地区一致 {total[0]}，显示口径差异 {total[1]}，误标/漏标 {len(total[2])}")
    return total


def main():
    sys.stdout.reconfigure(encoding="utf-8")
    parser = argparse.ArgumentParser()
    parser.add_argument("corpus")
    parser.add_argument("vocab")
    parser.add_argument("--baseline")
    args = parser.parse_args()

    rules, errors = build_emoji_table.build_rules(args.vocab)
    if errors:
        print("词表校验未通过，先修词表：")
        for error in errors:
            print("  " + error)
        return 1
    by_source = load_node_names(args.corpus)
    if args.baseline:
        run("旧表 " + Path(args.baseline).name, rules_from_table(args.baseline), by_source, show_mismatch=False)
    run("新词表 " + args.vocab, rules, by_source, show_mismatch=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())

#!/usr/bin/env python3
"""由国家/地区词表生成 subconverter 的 emoji 匹配表（emoji.toml 与 emoji.txt）。

词表是唯一数据源，两份产物都由它生成，避免各改各的走样。
生成的同时做校验，任何一项不过就不落盘：
  - 地区代码合法、不重复；旗帜 emoji 由地区代码推出
  - 同一个写法不能同时属于两个地区
  - 每条规则都能用 subconverter 同款引擎与选项编译
  - 词表里每个写法单独当节点名，必须命中它自己的地区（防止被排在前面的规则抢走）
  - 声明了互斥的写法：名字里出现对方的写法时，必须判给对方

词表格式（regions/*.toml，按文件名顺序拼接，文件内顺序即匹配优先级）：

    [[item]]
    group = "东亚"            # 分节标题
    code = "HK"               # ISO 3166-1 两位码；有它就不用写 emoji
    emoji = "🌍"              # 没有地区码的条目（泛指、信息节点）手工给；有地区码时用来覆盖默认旗帜
    tag = "INFO"              # 没有地区码的条目必须给：审计和用例比对用的短标识
    name = "中国香港"          # 给人看的注释
    zh = ["香港"]             # 中文写法：子串匹配
    en = ["Hong Kong", "HK"]  # 拉丁字母写法：自动加词边界、允许后跟序号；空格和连字符互通、撇号和点可省略
                              # 两位码只认大写；其余不分大小写
    short = ["港"]            # 单字简称：两侧都不是汉字时才算
    cs = ["Nice"]             # 必须区分大小写的英文（与普通单词同形的城市）
    raw = ['(?<!South )America']  # 正则片段，原样拼入，用 cases 里的用例验证
    cases = ["America"]       # 额外用例：每个都应命中本条
    airport_alias = ["XX"]    # 只影响审计：有的机场给这个地区的节点挂另一个地区的旗，
                              # 审计时算显示口径差异，不算误标

    # 一个写法同时是别的地区的码（LA 既是洛杉矶也是老挝）
    [[item.conflict]]
    word = "LA"               # 本条目 en 里的写法
    other = "LA"              # 对方的地区码：名字里出现对方的任何写法时，这个写法不判给本条目

用法：
  python build_emoji_table.py <词表目录> --out-dir <产物目录> [--no-write]
"""
import argparse
import sys
import unicodedata
from pathlib import Path

import pcre2
import tomllib

sys.path.insert(0, str(Path(__file__).resolve().parent))
import iso3166  # noqa: E402

BS = chr(92)
# 汉字范围：扩展 A、基本区、兼容区。写字面字符而不是 \x{...}，两种编译选项下含义都一样
HAN = "[㐀-䶿一-鿿豈-﫿]"
# 引擎的 \b 只认 ASCII 字母数字，带重音的写法首尾要用显式断言代替：要求那边不是「字母数字或非 ASCII 字符」。
# 「非 ASCII 字符」在字符类里放不下（\x{...} 在字符类内不可靠），改写成补集的否定：
# 前一个字符不属于「ASCII 里除字母数字以外的字符」= 前一个字符是 ASCII 字母数字或非 ASCII 字符
ASCII_NON_ALNUM = (
    BS + "x00-" + BS + "x2f" + BS + "x3a-" + BS + "x40" + BS + "x5b-" + BS + "x60" + BS + "x7b-" + BS + "x7f"
)
NOT_AFTER_LETTER = "(?<![^" + ASCII_NON_ALNUM + "])"
NOT_BEFORE_LETTER = "(?![^" + ASCII_NON_ALNUM + "])"
# 与 subconverter 的 regFind 保持同一语义：PCRE2_UTF | PCRE2_MULTILINE | PCRE2_ALT_BSUX，且不开 PCRE2_UCP。
# 这个绑定对字符串模式默认会开 UCP（汉字也算单词字符，\b 的含义就变了）；它的 ASCII 选项正好是把 UCP 关掉，
# 底层则恒定开着 UTF 和 ALT_BSUX。subconverter 没开 UCP，所以这里必须用 ASCII。
FLAGS = pcre2.ASCII | pcre2.MULTILINE | 0x2
REGEX_META = set(".^$*+?()[]{}|") | {BS}
KNOWN_FIELDS = {
    "group", "code", "emoji", "tag", "name", "zh", "en", "short", "cs", "raw", "cases", "conflict",
    "airport_alias", "note", "_file",
}


def compile_rule(pattern):
    # jit=False：subconverter 没开 JIT，这里保持一致，计时才有可比性
    return pcre2.compile(pattern, FLAGS, jit=False)


def literal(text):
    """字面写法 -> 正则片段。"""
    return "".join(BS + ch if ch in REGEX_META else ch for ch in text)


def deaccent(text):
    decomposed = unicodedata.normalize("NFD", text)
    return unicodedata.normalize("NFC", "".join(ch for ch in decomposed if not unicodedata.combining(ch)))


def en_body(word):
    """英文写法的正文：空格可省略或写成连字符、连字符可写成空格、撇号可省略、点可省略。"""
    out = []
    for ch in word:
        if ch in " -":
            out.append("[-" + BS + "s]*")
        elif ch == "'":
            out.append("['’]?" + BS + "s*")
        elif ch == ".":
            out.append(BS + ".?")
        elif ch in REGEX_META:
            out.append(BS + ch)
        else:
            out.append(ch)
    return "".join(out)


def is_ascii_alnum(ch):
    return ch.isascii() and ch.isalnum()


def edge_left(text):
    """写法左边的边界。首字符是 ASCII 字母数字用 \\b；否则 \\b 不成立（引擎只认 ASCII），改成显式断言。"""
    if is_ascii_alnum(text[0]):
        return BS + "b"
    return NOT_AFTER_LETTER


def edge_right(text):
    """写法右边的边界：ASCII 字母数字结尾可接序号；否则后面不能再跟 ASCII 字母数字。

    这边不排除汉字和全角符号：外语片段的误伤只会出现在左边（Curaçao 结尾的 ao、Liège 结尾的 ge），
    右边挡掉「São Tomé丨2x」这种常见装饰就因小失大了。
    """
    if is_ascii_alnum(text[-1]):
        return BS + "d*" + BS + "b"
    return "(?![0-9A-Za-z])"


def en_pattern(word):
    variants = []
    for candidate in (word, deaccent(word)):
        if candidate not in variants:
            variants.append(candidate)
    return "(?:" + "|".join(edge_left(v) + en_body(v) + edge_right(v) for v in variants) + ")"


def short_pattern(char):
    return "(?<!" + HAN + ")" + literal(char) + "(?!" + HAN + ")"


def cs_pattern(word):
    text = word.rstrip(".")
    return edge_left(text) + en_body(word) + edge_right(text)


def is_two_letter_code(word):
    return len(word) == 2 and word.isascii() and word.isalpha()


# 两位码默认全大写、全小写都认（hk-01 也算香港），但小写形式的左边不能是任何字母（含带重音的）：
# Curaçao 结尾的 ao、Genève 结尾的 ve 不能当两位码。下面这些的全小写是英文、西文里的常用词
# （us la es de au in is my ...），只认大写：不分大小写时 Dar es Salaam、Rio de Janeiro、
# La Paz、Port au Prince 全会标错
UPPER_ONLY = {
    "US", "LA", "ES", "DE", "AU", "IN", "IS", "MY", "NA", "MO", "PS", "NE", "CM", "MG", "MU", "AR", "BO",
    "PE", "CO", "CC", "HM", "EH", "NI", "NU", "TH", "IE", "AE", "SE", "FI", "SI", "LB", "AW", "PH", "IL",
    "MN", "IM", "JE",
}


def code_pattern(code):
    if code in UPPER_ONLY:
        return cs_pattern(code)
    strict = NOT_AFTER_LETTER + code.lower() + BS + "d*" + BS + "b"
    return "(?:" + cs_pattern(code) + "|" + strict + ")"


def mergeable(word):
    """首尾都是 ASCII 字母数字的写法（允许尾部带点）：可以和同条目的其它写法共用一层边界。"""
    for text in (word, deaccent(word)):
        if not is_ascii_alnum(text[0]) or not is_ascii_alnum(text.rstrip(".")[-1]):
            return False
    return True


def en_bodies(word):
    bodies = [en_body(word)]
    plain = deaccent(word)
    if plain != word:
        bodies.append(en_body(plain))
    return bodies


def merge(bodies):
    """一组写法共用一层边界：\\b(?:A|B|C)\\d*\\b。"""
    return BS + "b(?:" + "|".join(bodies) + ")" + BS + "d*" + BS + "b"


def alternatives(item):
    """一个条目的全部写法 -> (不分大小写的片段, 区分大小写的片段)。"""
    insensitive, sensitive = [], []
    insensitive += [short_pattern(w) for w in item.get("short", [])]
    plain_insensitive, plain_sensitive = [], []
    for word in item.get("en", []):
        if is_two_letter_code(word):
            sensitive.append(code_pattern(word))
        elif mergeable(word):
            plain_insensitive += en_bodies(word)
        else:
            insensitive.append(en_pattern(word))
    for word in item.get("cs", []):
        if mergeable(word):
            plain_sensitive.append(en_body(word))
        else:
            sensitive.append(cs_pattern(word))
    if plain_insensitive:
        insensitive.append(merge(plain_insensitive))
    if plain_sensitive:
        sensitive.append(merge(plain_sensitive))
    insensitive += [literal(w) for w in item.get("zh", [])]
    insensitive += list(item.get("raw", []))
    return insensitive, sensitive


def guard(pattern, other_insensitive, other_sensitive):
    """包一层：整条节点名里没出现对方的任何写法时，才匹配。"""
    others = ["(?i:" + p + ")" for p in other_insensitive] + ["(?-i:" + p + ")" for p in other_sensitive]
    absent = "(?![" + BS + "s" + BS + "S]*(?:" + "|".join(others) + "))"
    return "^" + "(?:" + absent + "[" + BS + "s" + BS + "S])*?" + pattern + absent


def build_match(item, index_by_code):
    insensitive, sensitive = alternatives(item)
    for conflict in item.get("conflict", []):
        other_insensitive, other_sensitive = alternatives(index_by_code[conflict["other"]])
        plain = code_pattern(conflict["word"]) if is_two_letter_code(conflict["word"]) else en_pattern(conflict["word"])
        # 把这一个写法的片段换成带互斥的版本；它可能在任意一组里
        insensitive = [guard(p, other_insensitive, other_sensitive) if p == plain else p for p in insensitive]
        sensitive = [guard(p, other_insensitive, other_sensitive) if p == plain else p for p in sensitive]
    parts = ["(?i:" + "|".join(insensitive) + ")"]
    parts += sensitive
    return parts[0] if len(parts) == 1 else "(?:" + "|".join(parts) + ")"


def toml_basic_string(text):
    """TOML 基本字符串：只转义反斜杠、双引号和控制字符，中文和 emoji 原样输出。"""
    out = []
    for ch in text:
        if ch in (BS, '"'):
            out.append(BS + ch)
        elif ord(ch) < 0x20 or ord(ch) == 0x7F:
            out.append(BS + "u%04X" % ord(ch))
        else:
            out.append(ch)
    return '"' + "".join(out) + '"'


def flag_of(code):
    return "".join(chr(0x1F1E6 + ord(ch) - ord("A")) for ch in code)


def load_vocabulary(directory):
    items = []
    for path in sorted(Path(directory).glob("*.toml")):
        with open(path, "rb") as handle:
            doc = tomllib.load(handle)
        for raw in doc.get("item", []):
            item = dict(raw)
            item["_file"] = path.name
            items.append(item)
    return items


def check_fields(items):
    """只查字段合法性，不拼正则。返回 (错误列表, [(item, emoji)])。"""
    errors, checked, seen_codes = [], [], {}
    for index, item in enumerate(items):
        where = f"{item['_file']} 第 {index + 1} 个条目「{item.get('name', '?')}」"
        code = item.get("code")
        if code is not None:
            if code in seen_codes:
                errors.append(f"{where}：地区码 {code} 与「{seen_codes[code]}」重复")
            seen_codes[code] = item.get("name", "?")
            if not iso3166.is_known(code):
                errors.append(f"{where}：不是已知的地区码 {code}")
            # 默认由地区码推出旗帜；条目里显式写了 emoji 就以它为准
            emoji = item.get("emoji") or flag_of(code)
        else:
            emoji = item.get("emoji", "")
            if not emoji:
                errors.append(f"{where}：没有地区码，必须给 emoji")
            # 没有地区码的条目（信息节点、泛指）用一个短标识参加审计和用例比对
            if not isinstance(item.get("tag"), str) or not item.get("tag"):
                errors.append(f"{where}：没有地区码，必须给 tag（审计和用例用的短标识）")
            elif item["tag"] in seen_codes:
                errors.append(f"{where}：tag {item['tag']} 与「{seen_codes[item['tag']]}」重复")
            else:
                seen_codes[item["tag"]] = item.get("name", "?")
        unknown = set(item) - KNOWN_FIELDS
        if unknown:
            errors.append(f"{where}：未知字段 {sorted(unknown)}")
        if not item.get("name"):
            errors.append(f"{where}：缺 name")
        for field in ("zh", "en", "short", "cs", "raw", "cases", "airport_alias"):
            value = item.get(field, [])
            if not isinstance(value, list) or not all(isinstance(x, str) and x for x in value):
                errors.append(f"{where}：{field} 必须是非空字符串数组")
        for word in item.get("short", []):
            if len(word) != 1:
                errors.append(f"{where}：short 里只能是单字，收到「{word}」")
        for field in ("en", "cs"):
            for word in item.get(field, []):
                for ch in word:
                    if not (ch.isalnum() or ch in " .-'"):
                        errors.append(f"{where}：{field} 写法「{word}」里有不允许的字符 {ch!r}（正则请放 raw）")
        conflicts = item.get("conflict", [])
        if not isinstance(conflicts, list):
            errors.append(f"{where}：conflict 必须是 [[item.conflict]] 数组")
            conflicts = []
        for conflict in conflicts:
            if set(conflict) != {"word", "other"}:
                errors.append(f"{where}：conflict 只能有 word 和 other 两个字段")
                continue
            if conflict["word"] not in item.get("en", []):
                errors.append(f"{where}：conflict 的写法「{conflict['word']}」不在本条目的 en 里")
        checked.append((item, emoji))
    return errors, checked


def check_structure(items):
    """检查字段并拼出正则。返回 (错误列表, 规则列表)。规则 = (item, emoji, match)。"""
    errors, checked = check_fields(items)
    index_by_code = {item["code"]: item for item, _ in checked if item.get("code")}
    rules = []
    for index, (item, emoji) in enumerate(checked):
        where = f"{item['_file']} 第 {index + 1} 个条目「{item.get('name', '?')}」"
        try:
            match = build_match(item, index_by_code)
        except Exception as error:  # noqa: BLE001
            errors.append(f"{where}：拼不出正则：{error}")
            continue
        try:
            compile_rule(match)
        except Exception as error:  # noqa: BLE001
            errors.append(f"{where}：正则编译失败：{error}")
            continue
        if any(ch in match for ch in ";#"):
            errors.append(f"{where}：正则里不能有分号或井号（ini 格式会把后面当注释）")
        rules.append((item, emoji, match))
    return errors, rules


def hit(remark, rules):
    for item, emoji, match in rules:
        if compile_rule(match).search(remark):
            return emoji, item
    return "", None


def label(item):
    """报错用的标签：地区码（或短标识）加名字，不带旗帜。"""
    code = item.get("code") or item.get("tag") or "-"
    return f"{code}「{item.get('name', '?')}」"


def key_of(item):
    """条目的短标识：有地区码用地区码，否则用 tag。"""
    return item.get("code") or item.get("tag") or ""


def check_vocabulary(rules):
    """写法不能同时属于两个地区；每个写法单独当节点名必须命中自己的地区；互斥写法要判给对方。"""
    errors, owners = [], {}
    by_code = {item["code"]: item for item, _, _ in rules if item.get("code")}

    def remember(key, word, item):
        if key in owners and owners[key][0] is not item:
            errors.append(f"{label(item)} 的写法「{word}」已属于 {label(owners[key][0])}")
        else:
            owners[key] = (item, item.get("name"))

    for item, emoji, match in rules:
        for word in item.get("zh", []):
            remember(("zh", word), word, item)
        for word in item.get("en", []):
            remember(("en", deaccent(word).lower().replace(" ", "")), word, item)
        for word in item.get("cs", []):
            remember(("en", word.lower().replace(" ", "")), word, item)
        for word in item.get("short", []):
            remember(("short", word), word, item)

    for item, emoji, match in rules:
        # 每个写法单独当节点名；raw 是正则片段，本身不是节点名，靠 cases 里的用例验证
        samples = [(w, w) for w in item.get("zh", [])]
        samples += [(w, w) for w in item.get("en", [])]
        samples += [(w, w) for w in item.get("cs", [])]
        samples += [(w, w + " 01") for w in item.get("short", [])]
        samples += [(w, w) for w in item.get("cases", [])]
        for word, remark in samples:
            got, who = hit(remark, rules)
            if got != emoji:
                errors.append(
                    f"{label(item)} 的写法「{word}」被 {label(who) if who else '无规则'} 抢走"
                )
        for conflict in item.get("conflict", []):
            other = by_code[conflict["other"]]
            for clue in (other.get("zh") or [])[:1] + (other.get("en") or [])[-1:]:
                for remark in (f"{conflict['word']} {clue}", f"{clue} {conflict['word']}"):
                    got, who = hit(remark, rules)
                    if who is not other:
                        errors.append(
                            f"{label(item)} 的互斥写法「{conflict['word']}」：名字「{remark}」"
                            f"判给了 {label(who) if who else '无规则'}，应判给 {label(other)}"
                        )
    return errors


def render_toml(rules):
    lines = [
        "# 由 scripts/emoji/build_emoji_table.py 从 scripts/emoji/regions/ 生成，不要手改；要增删写法请改词表后重新生成。",
        "# 规则从上到下匹配节点名，命中第一条就在名字前加上对应的图标，之后不再往下看。",
        "",
    ]
    group = None
    for item, emoji, match in rules:
        if item.get("group") != group:
            group = item.get("group")
            lines += [f"# ==================== {group} ====================", ""]
        lines.append(f"# {item.get('name')}")
        lines.append("[[emoji]]")
        lines.append("match = " + toml_basic_string(match))
        lines.append("emoji = " + toml_basic_string(emoji))
        lines.append("")
    return "\n".join(lines) + "\n"


def render_txt(rules):
    lines = ["# 由 scripts/emoji/build_emoji_table.py 生成，不要手改；每行 = 匹配正则,图标"]
    group = None
    for item, emoji, match in rules:
        if item.get("group") != group:
            group = item.get("group")
            lines.append(f"# ==================== {group} ====================")
        lines.append(f"# {item.get('name')}")
        lines.append(match + "," + emoji)
    return "\n".join(lines) + "\n"


def build_rules(directory):
    """给别的脚本用：读词表 -> 校验 -> 返回 (规则列表, 错误列表)。规则 = (item, emoji, match)。"""
    items = load_vocabulary(directory)
    errors, rules = check_structure(items)
    if rules:
        errors += check_vocabulary(rules)
    return rules, errors


def main():
    sys.stdout.reconfigure(encoding="utf-8")
    parser = argparse.ArgumentParser()
    parser.add_argument("vocab")
    parser.add_argument("--out-dir")
    parser.add_argument("--no-write", action="store_true")
    args = parser.parse_args()

    rules, errors = build_rules(args.vocab)
    for error in errors:
        print("[错误] " + error)
    codes = [item["code"] for item, _, _ in rules if item.get("code")]
    print(
        f"条目 {len(rules)}，规则 {len(rules)}，覆盖地区码 {len(codes)}"
        f"（iso3166 名单 {iso3166.known_count()} 个，未覆盖 {iso3166.missing(codes) or '无'}）"
    )
    if errors:
        print(f"校验未通过（{len(errors)} 项），没有写出任何文件")
        return 1
    if args.no_write or not args.out_dir:
        print("校验通过（未写出文件）")
        return 0
    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "emoji.toml").write_bytes(render_toml(rules).encode("utf-8"))
    (out_dir / "emoji.txt").write_bytes(render_txt(rules).encode("utf-8"))
    print(f"校验通过，已写出 {out_dir / 'emoji.toml'} 与 {out_dir / 'emoji.txt'}")
    return 0


if __name__ == "__main__":
    sys.exit(main())

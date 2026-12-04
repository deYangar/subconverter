#!/usr/bin/env python3
"""端到端验证：订阅 UA 与规则 UA 相互独立。

在已编译好的 subconverter 旁边起一个回显服务器，它同时充当订阅源、远程配置、
规则集、!!import 目标、外部模板和脚本下载源，并记录每个请求实际收到的 User-Agent。
随后驱动真实的 /sub 接口，按用例断言各来源收到的 UA。

用法：python3 run.py --binary /subconverter/subconverter --base /subconverter/base --out /out
"""
import argparse
import base64
import http.server
import json
import os
import shutil
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

SOURCE_PORT = 18080
SOURCE = "http://127.0.0.1:%d" % SOURCE_PORT
API = "http://127.0.0.1:25500"
TOKEN = "ci_token"

GLOBAL_SUB = "GLOBAL-SUB/1.0"
GLOBAL_RULE = "GLOBAL-RULE/2.0"

# 规则类来源：远程配置、模板、规则集、!!import 目标、被 import 进来的第二个规则集、脚本下载
RULE_PATHS = ["/config", "/tpl", "/imported", "/ruleset", "/ruleset2", "/script"]
SUB_PATHS = ["/sub-source"]

# 每个来源路径返回的内容。普通订阅内容会先被整体 base64 解码（subparser explodeSub），
# 所以订阅源给整段 base64，和真实机场一致
SUB_LINKS = "ss://YWVzLTEyOC1nY206dGVzdA==@198.51.100.1:8888#CI-Node\n"

CONTENT = {
    "/sub-source": base64.urlsafe_b64encode(SUB_LINKS.encode("utf-8")).decode("ascii"),
    "/config": """[custom]
enable_rule_generator=true
overwrite_original_rules=true
clash_rule_base=http://127.0.0.1:%d/tpl
custom_proxy_group=CI-Group`select`[]DIRECT
ruleset=CI-Rule,http://127.0.0.1:%d/ruleset
ruleset=!!import:http://127.0.0.1:%d/imported
""" % (SOURCE_PORT, SOURCE_PORT, SOURCE_PORT),
    "/tpl": "proxies: {{proxies}}\nproxy-groups: {{proxy_groups}}\nrules: {{rules}}\n",
    "/imported": "CI-Imported,http://127.0.0.1:%d/ruleset2\n" % SOURCE_PORT,
    "/ruleset": "DOMAIN,rule-a.example,DIRECT\n",
    "/ruleset2": "DOMAIN,rule-b.example,DIRECT\n",
    "/script": "keep\n",
}

records = []  # [(path, user_agent)]
records_lock = threading.Lock()


class SourceHandler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        path = self.path.split("?", 1)[0]
        with records_lock:
            records.append((path, self.headers.get("User-Agent", "")))
        body = CONTENT.get(path)
        if body is None:
            self.send_response(404)
            self.end_headers()
            self.wfile.write(b"not found")
            return
        data = body.encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, fmt, *args):
        pass


class Server(http.server.ThreadingHTTPServer):
    daemon_threads = True


def start_source():
    server = Server(("127.0.0.1", SOURCE_PORT), SourceHandler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


def write(path, text):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(text)


def start_subconverter(args, name, advanced):
    """用给定的 [advanced] 配置起一个实例，返回 (进程, 工作目录, 日志路径)。"""
    workdir = os.path.join(args.work, name)
    log_path = os.path.join(args.out, name, "subconverter.log")
    os.makedirs(workdir, exist_ok=True)
    os.makedirs(os.path.dirname(log_path), exist_ok=True)
    # 二进制按相对路径 base/ 找基础文件，工作目录里放一份副本，缓存等运行期产物也落在这里
    if not os.path.isdir(os.path.join(workdir, "base")):
        shutil.copytree(args.base, os.path.join(workdir, "base"))
    # 模板渲染会去 canonical 路径 templates/，目录不存在会报错
    os.makedirs(os.path.join(workdir, "templates"), exist_ok=True)
    pref_path = os.path.join(workdir, "pref.ini")
    write(pref_path, "[common]\napi_mode=true\napi_access_token=%s\n\n[advanced]\nlog_level=debug\n%s\n" % (TOKEN, advanced))
    log = open(log_path, "wb")
    proc = subprocess.Popen([args.binary, "-f", pref_path, "-l", log_path], cwd=workdir,
                            stdout=log, stderr=log)
    deadline = time.time() + 40
    while time.time() < deadline:
        if proc.poll() is not None:
            raise RuntimeError("subconverter(%s) exited early with code %s, see %s" % (name, proc.returncode, log_path))
        try:
            with urllib.request.urlopen(API + "/version", timeout=2) as resp:
                if resp.status == 200:
                    return proc, workdir, log_path
        except (urllib.error.URLError, OSError):
            pass
        time.sleep(0.3)
    proc.kill()
    raise RuntimeError("subconverter(%s) not ready after 40s, see %s" % (name, log_path))


def stop(proc):
    if proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            proc.kill()


def fetch_sub(params):
    """请求一次 /sub，返回 (状态码, 正文)。参数自动做 URL 编码。"""
    query = urllib.parse.urlencode(params)
    try:
        with urllib.request.urlopen(API + "/sub?" + query, timeout=60) as resp:
            return resp.status, resp.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as err:
        return err.code, err.read().decode("utf-8", "replace")


def source_params():
    return {"target": "clash", "url": SOURCE + "/sub-source", "config": SOURCE + "/config"}


def snapshot(paths):
    with records_lock:
        return [ua for path, ua in records if path in paths]


class Report:
    def __init__(self):
        self.passed = 0
        self.failed = 0
        self.details = []

    def check(self, case, name, actual, expected):
        ok = actual == expected
        if ok:
            self.passed += 1
        else:
            self.failed += 1
        self.details.append({"case": case, "check": name, "ok": ok, "actual": actual, "expected": expected})
        print("  [%s] %s -> %s%s" % ("PASS" if ok else "FAIL", name, actual, "" if ok else "  (expected %s)" % expected))


def clear_records():
    with records_lock:
        records.clear()


def run_case(report, title, params, expect_sub, expect_rule, need_token=False):
    """清空记录、请求一次 /sub，然后断言订阅源与规则类来源各自收到的 UA。"""
    print("== %s" % title)
    clear_records()
    query = dict(params)
    if need_token:
        query["token"] = TOKEN
    status, body = fetch_sub(query)
    report.check(title, "/sub HTTP status", status, 200)
    if status != 200:
        print(body[:800])
        return
    report.check(title, "output contains the node", "CI-Node" in body, True)
    report.check(title, "output contains fetched rules", "rule-a.example" in body and "rule-b.example" in body, True)
    report.check(title, "subscription source UA", snapshot(SUB_PATHS), [expect_sub])
    for path in RULE_PATHS:
        report.check(title, "%s UA" % path, snapshot([path]), [expect_rule])


def records_by_path(path):
    with records_lock:
        return [(p, ua) for p, ua in records if p == path]


def records_by_path(path):
    with records_lock:
        return [(p, ua) for p, ua in records if p == path]


def script_filter(own_ua=None):
    lines = ["function filter(node) {", "  var r = new Request();",
             "  r.url = '%s/script';" % SOURCE]
    if own_ua:
        lines.append("  r.headers.append('User-Agent', '%s');" % own_ua)
    lines += ["  var resp = fetch(r);", "  return resp.data.indexOf('keep') >= 0;", "}"]
    return "\n".join(lines)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--binary", required=True)
    parser.add_argument("--base", required=True)
    parser.add_argument("--out", required=True)
    parser.add_argument("--work", default="/tmp/e2e-work")
    args = parser.parse_args()
    os.makedirs(args.out, exist_ok=True)

    server = start_source()
    report = Report()

    # 实例 A：全局规则 UA 留空，规则类回退到订阅 UA
    proc, _, log_a = start_subconverter(args, "a-default", "enable_cache=false\nrequest_user_agent=%s\n" % GLOBAL_SUB)
    try:
        base = source_params()
        run_case(report, "A1 nothing passed -> both use the global subscription UA", base, GLOBAL_SUB, GLOBAL_SUB)
        run_case(report, "A2 ua + rule_ua -> independent", dict(base, ua="SUB-A/1.0", rule_ua="RULE-B/1.0"), "SUB-A/1.0", "RULE-B/1.0")
        run_case(report, "A3 ua only -> rules fall back to the global subscription UA", dict(base, ua="SUB-C/1.0"), "SUB-C/1.0", GLOBAL_SUB)
        run_case(report, "A4 rule_ua only -> subscription untouched", dict(base, rule_ua="RULE-D/1.0"), GLOBAL_SUB, "RULE-D/1.0")
        run_case(report, "A5 legacy diyua name -> subscription only", dict(base, diyua="SUB-DIY/1.0", rule_ua="RULE-E/1.0"), "SUB-DIY/1.0", "RULE-E/1.0")
        run_case(report, "A6 script fetch without its own UA -> rule UA", dict(base, rule_ua="RULE-F/1.0", filter_script=script_filter()), GLOBAL_SUB, "RULE-F/1.0", need_token=True)
        # 脚本自带 User-Agent 时以脚本为准，规则 UA 不覆盖它
        print("== A7 script fetch with its own UA -> script wins")
        clear_records()
        status, body = fetch_sub(dict(base, rule_ua="RULE-G/1.0", filter_script=script_filter("ScriptOwn/1.0"), token=TOKEN))
        report.check("A7", "/sub HTTP status", status, 200)
        report.check("A7", "output contains the node", "CI-Node" in body, True)
        report.check("A7", "script UA wins over rule UA", snapshot(["/script"]), ["ScriptOwn/1.0"])
        report.check("A7", "other rule sources still use the rule UA", snapshot(["/config", "/tpl", "/ruleset"]), ["RULE-G/1.0"] * 3)
    finally:
        stop(proc)

    # 实例 B：全局规则 UA 已配置，且规则集走异步拉取（thread_local 不跨线程，验证派发线程取值）
    proc, _, log_b = start_subconverter(args, "b-global-rule-async",
                                        "enable_cache=false\nasync_fetch_ruleset=true\nrequest_user_agent=%s\nrequest_rule_user_agent=%s\n"
                                        % (GLOBAL_SUB, GLOBAL_RULE))
    try:
        base = source_params()
        run_case(report, "B1 nothing passed -> global rule UA wins for rules", base, GLOBAL_SUB, GLOBAL_RULE)
        run_case(report, "B2 rule_ua overrides the global rule UA", dict(base, rule_ua="RULE-X/1.0"), GLOBAL_SUB, "RULE-X/1.0")
        run_case(report, "B3 ua does not leak into rules when a global rule UA exists", dict(base, ua="SUB-Y/1.0"), "SUB-Y/1.0", GLOBAL_RULE)
    finally:
        stop(proc)

    # 实例 C：开启缓存，验证缓存键带 UA（不同 UA 不串用，同 UA 命中）
    proc, _, log_c = start_subconverter(args, "c-cache", "enable_cache=true\ncache_config=60\ncache_ruleset=60\nrequest_user_agent=%s\n" % GLOBAL_SUB)
    try:
        print("== C1 cache key includes the UA")
        base = source_params()
        seen = []
        for ua in ["CACHE-U1", "CACHE-U2", "CACHE-U1"]:
            clear_records()
            status, body = fetch_sub(dict(base, rule_ua=ua))
            report.check("C1", "/sub HTTP status (%s)" % ua, status, 200)
            report.check("C1", "output contains fetched rules (%s)" % ua, "rule-a.example" in body, True)
            seen.extend(snapshot(["/ruleset"]))
        report.check("C1", "different UAs miss each other's cache, same UA hits",
                     seen, ["CACHE-U1", "CACHE-U2"])
    finally:
        stop(proc)

    server.shutdown()
    for log in (log_a, log_b, log_c):
        print("---- tail of %s" % log)
        try:
            with open(log, encoding="utf-8", errors="replace") as fh:
                lines = fh.read().splitlines()
            for line in lines[-12:]:
                print("  " + line)
        except OSError as err:
            print("  (cannot read: %s)" % err)

    with open(os.path.join(args.out, "result.json"), "w", encoding="utf-8") as fh:
        json.dump({"passed": report.passed, "failed": report.failed, "details": report.details}, fh, ensure_ascii=False, indent=2)
    print("e2e: %d passed, %d failed" % (report.passed, report.failed))
    return 1 if report.failed else 0


if __name__ == "__main__":
    sys.exit(main())

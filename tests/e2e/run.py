#!/usr/bin/env python3
"""端到端验证：订阅 UA 与规则 UA 相互独立。

在已编译好的 subconverter 旁边起一个回显服务器，它同时充当订阅源、远程配置、
规则集、!!import 目标、外部模板和脚本下载源，并记录每个请求实际收到的 User-Agent。
随后驱动真实的 /sub 接口，按用例断言各来源收到的 UA。

用法：python3 run.py --binary /subconverter/subconverter --base /subconverter/base --out /out

两类 UA 的既定行为（断言依据）：
  订阅 UA  ：/sub?ua=（旧名 diyua） > 请求方客户端自己的 User-Agent > 全局 request_user_agent
  规则 UA  ：/sub?rule_ua= > 全局 request_rule_user_agent > 全局 request_user_agent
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
CLIENT_UA = "ci-client/1.0"  # 请求方客户端（本脚本）自己的 User-Agent

# 规则类来源：远程配置、模板、!!import 目标、被 import 进来的两个规则集、脚本下载
RULE_PATHS = ["/config", "/tpl", "/imported", "/ruleset", "/ruleset2", "/script"]
SUB_PATHS = ["/sub-source"]

# 普通订阅内容会先被整体 base64 解码（subparser explodeSub），所以订阅源给整段 base64，和真实机场一致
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
    # 外部模板用仓库自带的真实模板，main() 里从 base/base/all_base.tpl 载入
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
        # 未单独定义内容的路径（脚本下载探针）统一回 keep
        body = CONTENT.get(path, "keep\n")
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
    """用给定的 [advanced] 配置起一个实例，返回 (进程, 日志路径)。"""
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
    log.close()
    deadline = time.time() + 40
    while time.time() < deadline:
        if proc.poll() is not None:
            raise RuntimeError("subconverter(%s) exited early with code %s, see %s" % (name, proc.returncode, log_path))
        try:
            with urllib.request.urlopen(API + "/version", timeout=2) as resp:
                if resp.status == 200:
                    return proc, log_path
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


def fetch_sub(params, client_ua=CLIENT_UA):
    """请求一次 /sub，返回 (状态码, 正文)。参数自动做 URL 编码。client_ua=None 表示不带 User-Agent。"""
    url = API + "/sub?" + urllib.parse.urlencode(params)
    opener = urllib.request.build_opener()
    opener.addheaders = []  # 去掉 urllib 默认的 Python-urllib/x.y
    if client_ua:
        opener.addheaders = [("User-Agent", client_ua)]
    try:
        with opener.open(url, timeout=60) as resp:
            return resp.status, resp.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as err:
        return err.code, err.read().decode("utf-8", "replace")


def source_params():
    return {"target": "clash", "url": SOURCE + "/sub-source", "config": SOURCE + "/config"}


def snapshot(paths):
    with records_lock:
        return [ua for path, ua in records if path in paths]


def clear_records():
    with records_lock:
        records.clear()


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


def assert_output(report, title, status, body):
    """/sub 成功且规则确实进了产物，否则后面的 UA 断言没有意义。返回是否可继续。"""
    report.check(title, "/sub HTTP status", status, 200)
    if status != 200:
        print(body[:600])
        return False
    report.check(title, "output contains the node", "CI-Node" in body, True)
    report.check(title, "output contains fetched rules", "rule-a.example" in body and "rule-b.example" in body, True)
    return True


def assert_uas(report, title, expect_sub, expect_rule, rule_paths=RULE_PATHS):
    report.check(title, "subscription source UA", snapshot(SUB_PATHS), [expect_sub])
    for path in rule_paths:
        report.check(title, "%s UA" % path, snapshot([path]), [expect_rule])


def run_case(report, title, params, expect_sub, expect_rule, client_ua=CLIENT_UA, need_token=False):
    """清空记录、请求一次 /sub，然后断言订阅源与规则类来源各自收到的 UA。"""
    print("== %s" % title)
    clear_records()
    query = dict(params)
    if need_token:
        query["token"] = TOKEN
    status, body = fetch_sub(query, client_ua)
    if assert_output(report, title, status, body):
        assert_uas(report, title, expect_sub, expect_rule)


def script_filter():
    """节点筛选脚本：用三种写法各下载一次，哪种写法能发出请求、带的是什么 UA 由回显记录说话。

    a: new Request() 对象；b: 普通对象字面量；c: 对象字面量 + 自带 User-Agent
    """
    return """function filter(node) {
  try {
    var a = new Request();
    a.url = '%(s)s/script-a';
    a.method = 'GET';
    fetch(a);
  } catch (e) {}
  try {
    fetch({url: '%(s)s/script-b', method: 'GET'});
  } catch (e) {}
  try {
    fetch({url: '%(s)s/script-c', method: 'GET', headers: {headers: {'User-Agent': 'ScriptOwn/1.0'}}});
  } catch (e) {}
  return true;
}
""" % {"s": SOURCE}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--binary", required=True)
    parser.add_argument("--base", required=True)
    parser.add_argument("--out", required=True)
    parser.add_argument("--work", default="/tmp/e2e-work")
    args = parser.parse_args()
    os.makedirs(args.out, exist_ok=True)

    with open(os.path.join(args.base, "base", "all_base.tpl"), encoding="utf-8") as fh:
        CONTENT["/tpl"] = fh.read()

    server = start_source()
    report = Report()
    base = source_params()
    logs = []

    # 实例 A：全局规则 UA 留空，规则类回退到订阅 UA
    proc, log = start_subconverter(args, "a-default", "enable_cache=false\nrequest_user_agent=%s\n" % GLOBAL_SUB)
    logs.append(log)
    try:
        run_case(report, "A1 nothing passed -> rules use the global subscription UA, subscription follows the client UA",
                 base, CLIENT_UA, GLOBAL_SUB)
        run_case(report, "A2 ua + rule_ua -> independent", dict(base, ua="SUB-A/1.0", rule_ua="RULE-B/1.0"), "SUB-A/1.0", "RULE-B/1.0")
        run_case(report, "A3 ua only -> rules unaffected", dict(base, ua="SUB-C/1.0"), "SUB-C/1.0", GLOBAL_SUB)
        run_case(report, "A4 rule_ua only -> subscription unaffected", dict(base, rule_ua="RULE-D/1.0"), CLIENT_UA, "RULE-D/1.0")
        run_case(report, "A5 legacy diyua name -> subscription only", dict(base, diyua="SUB-DIY/1.0", rule_ua="RULE-E/1.0"), "SUB-DIY/1.0", "RULE-E/1.0")
        run_case(report, "A6 client sends no User-Agent and no ua -> global subscription UA",
                 base, GLOBAL_SUB, GLOBAL_SUB, client_ua=None)
        run_case(report, "A7 rule UA never follows the client UA even with rule_ua absent and a browser-like client",
                 base, "Mozilla/5.0 (X11; Linux x86_64) ci-browser/1.0", GLOBAL_SUB, client_ua="Mozilla/5.0 (X11; Linux x86_64) ci-browser/1.0")

        print("== A8 script fetch -> which spellings work and with which UA")
        clear_records()
        status, body = fetch_sub(dict(base, rule_ua="RULE-F/1.0", filter_script=script_filter(), token=TOKEN))
        if assert_output(report, "A8", status, body):
            assert_uas(report, "A8", CLIENT_UA, "RULE-F/1.0", RULE_PATHS[:5])
            seen = snapshot(["/script-a", "/script-b", "/script-c"])
            print("  script probes seen (path, ua): %s" % [r for r in records if r[0].startswith("/script-")])
            report.check("A8", "at least one script fetch spelling reached the source", len(seen) > 0, True)
            for path in ["/script-a", "/script-b"]:
                got = snapshot([path])
                # 能发出请求的写法，UA 必须是规则 UA；发不出请求的写法记录为空、不算失败，下一轮固化为唯一写法
                if got:
                    report.check("A8", "%s UA" % path, got, ["RULE-F/1.0"] * len(got))
            own = snapshot(["/script-c"])
            if own:
                report.check("A8", "script's own User-Agent wins", own, ["ScriptOwn/1.0"] * len(own))
    finally:
        stop(proc)

    # 实例 B：全局规则 UA 已配置，且规则集走异步拉取（thread_local 不跨线程，验证派发线程取值）
    proc, log = start_subconverter(args, "b-global-rule-async",
                                        "enable_cache=false\nasync_fetch_ruleset=true\nrequest_user_agent=%s\nrequest_rule_user_agent=%s\n"
                                        % (GLOBAL_SUB, GLOBAL_RULE))
    logs.append(log)
    try:
        run_case(report, "B1 nothing passed -> global rule UA wins for rules", base, CLIENT_UA, GLOBAL_RULE)
        run_case(report, "B2 rule_ua overrides the global rule UA", dict(base, rule_ua="RULE-X/1.0"), CLIENT_UA, "RULE-X/1.0")
        run_case(report, "B3 ua does not leak into rules when a global rule UA exists", dict(base, ua="SUB-Y/1.0"), "SUB-Y/1.0", GLOBAL_RULE)
        browser_ua = "Mozilla/5.0 (X11; Linux x86_64) ci-browser/1.0"
        run_case(report, "B4 browser-like client UA goes to the subscription side only", base, browser_ua, GLOBAL_RULE,
                 client_ua=browser_ua)
    finally:
        stop(proc)

    # 实例 C：开启缓存，验证缓存键带 UA（不同 UA 不串用，同 UA 命中）
    proc, log = start_subconverter(args, "c-cache", "enable_cache=true\ncache_config=60\ncache_ruleset=60\nrequest_user_agent=%s\n" % GLOBAL_SUB)
    logs.append(log)
    try:
        print("== C1 cache key includes the UA")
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
    for log in logs:
        print("---- tail of %s" % log)
        try:
            with open(log, encoding="utf-8", errors="replace") as fh:
                lines = fh.read().splitlines()
            for line in lines[-10:]:
                print("  " + line)
        except OSError as err:
            print("  (cannot read: %s)" % err)

    with open(os.path.join(args.out, "result.json"), "w", encoding="utf-8") as fh:
        json.dump({"passed": report.passed, "failed": report.failed, "details": report.details}, fh, ensure_ascii=False, indent=2)
    print("e2e: %d passed, %d failed" % (report.passed, report.failed))
    return 1 if report.failed else 0


if __name__ == "__main__":
    sys.exit(main())

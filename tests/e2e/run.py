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
import re
import shutil
import ssl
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

# 规则类来源：远程配置、模板、!!import 目标、被 import 进来的两个规则集
RULE_PATHS = ["/config", "/tpl", "/imported", "/ruleset", "/ruleset2"]
SUB_PATHS = ["/sub-source"]

# 真实外网规则：kelee 的 Loon 规则集，站点 WAF 按 UA 白名单放行（真实 Loon / Surge / clash.meta 的 UA 才拿得到，
# 浏览器、sing-box 等 UA 是 403）。用来验证默认 UA 拉不到时，rule_ua 换成 Loon UA 能拉到
LOON_RULE_URL = "https://kelee.one/Tool/Loon/Lsr/SpeedtestChina.lsr"
LOON_UA = "Loon/764 CFNetwork/1410.0.3 Darwin/23.1.0"
BLOCKED_UA = "sing-box/1.9.0"
LOON_RULE_MARK = "speedtest1.online.sh.cn"  # 该规则集里的一条域名，进了产物就说明拉取成功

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
    # 真实外网规则集那条用例的远程配置：只有模板是本地的，规则集指向 kelee
    "/config-loon": """[custom]
enable_rule_generator=true
overwrite_original_rules=true
clash_rule_base=http://127.0.0.1:%d/tpl
custom_proxy_group=CI-Group`select`[]DIRECT
ruleset=LoonSpeed,%s
""" % (SOURCE_PORT, LOON_RULE_URL),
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


def start_subconverter(args, name, advanced, log_level="debug"):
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
    write(pref_path, "[common]\napi_mode=true\napi_access_token=%s\n\n[advanced]\nlog_level=%s\n%s\n" % (TOKEN, log_level, advanced))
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
        self.skipped = 0
        self.details = []

    def skip(self, case, reason):
        self.skipped += 1
        self.details.append({"case": case, "skipped": True, "reason": reason})
        print("  [SKIP] %s: %s" % (case, reason))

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
    """节点筛选脚本里发起一次下载。

    只有 new Request() 这种写法能发出请求（第三轮 CI 实测）：普通对象字面量发不出去，
    想在脚本里自带 User-Agent 的写法也发不出去，属上游既有行为，所以脚本下载恒用规则 UA。
    subconverter 的 filter_script 约定：返回 true 表示移除该节点。
    """
    return """function filter(node) {
  var r = new Request();
  r.url = '%(s)s/script';
  r.method = 'GET';
  var resp = fetch(r);
  return resp.data.indexOf('keep') === -1;
}
""" % {"s": SOURCE}


RE_KELEE_SENT = re.compile(r"Fetching 'https://kelee\.one[^']*' with User-Agent '([^']*)'")


def curl_loon_probe():
    """装 curl 命令行（与镜像内 libcurl 同包同版本），用 Loon UA 探测这个站在当前环境对两种 TLS 的反应。

    返回 (默认 TLS 的状态码, 限 TLS 1.2 的状态码)；装不上 curl 返回 None。
    第五轮 CI 实测：本镜像 curl 8.5.0 + OpenSSL 1.1.1w 的 TLS 1.3 握手被该站 Cloudflare 挑战（403，
    cf-mitigated: challenge），换成 Surge / clash.meta 的 UA 同样 403；限 TLS 1.2 则 200。拦的是 TLS 指纹，不是 UA。
    """
    try:
        subprocess.run(["apk", "add", "--no-cache", "curl"], stdout=subprocess.DEVNULL, stderr=subprocess.STDOUT,
                       timeout=120, check=True)
    except (OSError, subprocess.TimeoutExpired, subprocess.CalledProcessError) as err:
        print("  (cannot install curl for the probe: %s)" % err)
        return None
    codes = []
    for extra in ([], ["--tls-max", "1.2"]):
        cmd = ["curl", "-sS", "-o", "/dev/null", "-w", "%{http_code}", "--max-time", "30", "-A", LOON_UA] + extra + [LOON_RULE_URL]
        try:
            out = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=60).stdout
            codes.append(out.decode("ascii", "replace").strip())
        except (OSError, subprocess.TimeoutExpired):
            codes.append("000")
    return tuple(codes)


def kelee_requests_in_log(log_path, offset):
    """从日志的指定字节偏移之后，取出对 kelee 的请求实际带出的 UA 列表，以及是否收到 Cloudflare 挑战。"""
    try:
        with open(log_path, "rb") as fh:
            fh.seek(offset)
            segment = fh.read().decode("utf-8", "replace")
    except OSError:
        return [], False
    sent = RE_KELEE_SENT.findall(segment)
    return sent, "cf-mitigated: challenge" in segment.lower()


def run_loon_case(report, title, params, log_path, expect_rule_ua, expect_fetched):
    """真实外网规则集用例：远程配置和模板仍来自回显服务器，规则集来自 kelee。

    UA 送达是硬断言。expect_fetched 为 True 时规则必须进产物；为 None 表示当前环境对本镜像的 TLS 指纹发起挑战，
    拉不到只如实记为 SKIP，其它原因拉不到仍算失败。
    """
    print("== %s" % title)
    clear_records()
    offset = os.path.getsize(log_path)
    status, body = fetch_sub(params)
    report.check(title, "/sub HTTP status", status, 200)
    if status != 200:
        print(body[:600])
        return False
    report.check(title, "output contains the node", "CI-Node" in body, True)
    report.check(title, "subscription source UA", snapshot(SUB_PATHS), [CLIENT_UA])
    report.check(title, "remote config UA", snapshot(["/config-loon"]), [expect_rule_ua])
    report.check(title, "template UA", snapshot(["/tpl"]), [expect_rule_ua])
    sent, challenged = kelee_requests_in_log(log_path, offset)
    report.check(title, "requests to the rule site carried the expected UA (%d attempt(s), got %s)" % (len(sent), sent),
                 bool(sent) and set(sent) == {expect_rule_ua}, True)
    fetched = LOON_RULE_MARK in body
    if expect_fetched is None and not fetched and challenged:
        report.skip(title + " / rule fetched",
                    "the rule site answered a Cloudflare challenge to this image's TLS 1.3 handshake; the UA was delivered correctly")
    else:
        report.check(title, "output contains the Loon rule fetched from the internet", fetched, bool(expect_fetched))
    return fetched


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

        for title, extra, rule_ua in [("A8a script fetch follows rule_ua", {"rule_ua": "RULE-F/1.0"}, "RULE-F/1.0"),
                                      ("A8b script fetch without rule_ua -> global subscription UA", {}, GLOBAL_SUB)]:
            print("== %s" % title)
            clear_records()
            status, body = fetch_sub(dict(base, filter_script=script_filter(), token=TOKEN, **extra))
            if assert_output(report, title, status, body):
                assert_uas(report, title, CLIENT_UA, rule_ua)
                report.check(title, "/script UA", snapshot(["/script"]), [rule_ua])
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

    # 实例 D：真实外网规则集。站点有两层拦截：UA 白名单，以及针对本镜像 TLS 1.3 握手指纹的 Cloudflare 挑战。
    # 先探测当前环境属于哪种，再决定 D2 对「规则是否拉到」的要求；UA 是否送达始终是硬断言。
    print("== D0 probe the Loon rule site from this runner (curl from the same image)")
    probe = curl_loon_probe()
    default_code, tls12_code = probe if probe else ("000", "000")
    print("  Loon UA, default TLS -> HTTP %s; Loon UA, TLS 1.2 -> HTTP %s" % (default_code, tls12_code))
    if probe is None:
        report.skip("D", "curl is not available for the environment probe")
    elif default_code == "200":
        d2_expect = True
    elif tls12_code == "200":
        d2_expect = None
        print("  this environment challenges the image's TLS 1.3 handshake; the Loon rule cannot be fetched here whatever the UA")
    else:
        d2_expect = None
        report.skip("D", "the Loon rule site does not answer the Loon UA from this runner under any TLS version; external site, not under test")
    if probe is not None and (default_code == "200" or tls12_code == "200"):
        # verbose 级别下 subconverter 会让 curl 输出完整的响应状态行和响应头，被拦时能直接看到原因
        proc, log = start_subconverter(args, "d-loon-rule", "enable_cache=false\nrequest_user_agent=%s\n" % BLOCKED_UA,
                                       log_level="verbose")
        logs.append(log)
        try:
            loon_base = {"target": "clash", "url": SOURCE + "/sub-source", "config": SOURCE + "/config-loon"}
            run_loon_case(report, "D1 default UA is not on the site's UA whitelist -> rule missing, rule request carries the default UA",
                          dict(loon_base), log, BLOCKED_UA, False)
            run_loon_case(report, "D2 rule_ua = Loon UA -> rule request carries the Loon UA, subscription UA untouched",
                          dict(loon_base, rule_ua=LOON_UA), log, LOON_UA, d2_expect)
        finally:
            stop(proc)

    server.shutdown()
    for log in logs:
        print("---- tail of %s" % log)
        try:
            with open(log, encoding="utf-8", errors="replace") as fh:
                lines = fh.read().splitlines()
            if "d-loon-rule" in log:
                # verbose 级别下 curl 的往来都在日志里，挑出外网规则站那几次请求的请求头和响应头
                picked = [ln for ln in lines if ("kelee.one" in ln and "> " in ln) or "< HTTP" in ln
                          or "< cf-" in ln.lower() or "< server:" in ln.lower() or "Failed to fetch ruleset" in ln
                          or "Fetch failed with code" in ln]
                lines = picked[-45:]
            else:
                lines = lines[-10:]
            for line in lines:
                print("  " + line)
        except OSError as err:
            print("  (cannot read: %s)" % err)

    with open(os.path.join(args.out, "result.json"), "w", encoding="utf-8") as fh:
        json.dump({"passed": report.passed, "failed": report.failed, "skipped": report.skipped,
                   "details": report.details}, fh, ensure_ascii=False, indent=2)
    print("e2e: %d passed, %d failed, %d skipped" % (report.passed, report.failed, report.skipped))
    return 1 if report.failed else 0


if __name__ == "__main__":
    sys.exit(main())

// sourceconfig 纯逻辑单测。MSVC 单编命令（工作站，无其它依赖）：
//   cl /nologo /utf-8 /EHsc /std:c++20 /W4 /I src tests/sourceconfig_test.cpp src/parser/sourceconfig.cpp
// 用例清单对应 passthrough_plan_20261130 方案 7.1 节。
#include "parser/config/sourceconfig.h"

#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <iostream>
#include <map>
#include <sstream>
#include <string>
#include <vector>

#ifdef _WIN32
#include <windows.h>
#endif

static int g_pass = 0, g_fail = 0;

#define CHECK(cond)                                                                                                    \
    do                                                                                                                 \
    {                                                                                                                  \
        if(cond)                                                                                                       \
            g_pass++;                                                                                                  \
        else                                                                                                           \
        {                                                                                                              \
            g_fail++;                                                                                                  \
            std::cout << "  [FAIL] " << __func__ << " line " << __LINE__ << ": " << #cond << std::endl;                \
        }                                                                                                              \
    } while(0)

#define CHECK_EQ(a, b)                                                                                                 \
    do                                                                                                                 \
    {                                                                                                                  \
        if((a) == (b))                                                                                                 \
            g_pass++;                                                                                                  \
        else                                                                                                           \
        {                                                                                                              \
            g_fail++;                                                                                                  \
            std::cout << "  [FAIL] " << __func__ << " line " << __LINE__ << ": " << #a << " == " << #b << " (" << (a)   \
                      << " vs " << (b) << ")" << std::endl;                                                            \
        }                                                                                                              \
    } while(0)

static std::map<std::string, std::string> mk(const std::vector<std::pair<std::string, std::string>> &kv)
{
    std::map<std::string, std::string> m;
    for(auto &p : kv)
        m[p.first] = p.second;
    return m;
}

// ---------- hosts 匹配：精确 / +. / *. / 优先级 / 大小写 / 末尾点 ----------
static void test_match_basic()
{
    auto hosts = mk({{"a.com", "b.com"}, {"+.c.com", "d.com"}, {"*.e.com", "f.com"}});
    std::string t;
    CHECK(matchSourceHosts(hosts, "a.com", t) && t == "b.com");
    CHECK(matchSourceHosts(hosts, "A.COM", t) && t == "b.com");   //不分大小写
    CHECK(matchSourceHosts(hosts, "a.com.", t) && t == "b.com");  //忽略末尾点
    CHECK(matchSourceHosts(hosts, "c.com", t) && t == "d.com");   //+. 匹配自身
    CHECK(matchSourceHosts(hosts, "x.c.com", t) && t == "d.com");
    CHECK(matchSourceHosts(hosts, "x.y.c.com", t) && t == "d.com"); //+. 匹配任意深度子域
    CHECK(matchSourceHosts(hosts, "c.com.evil.com", t) == false);   //后缀必须边界完整
    CHECK(matchSourceHosts(hosts, "x.e.com", t) && t == "f.com");   //*. 一级子域
    CHECK(matchSourceHosts(hosts, "x.y.e.com", t) == false);        //*. 不匹配多级子域
    CHECK(matchSourceHosts(hosts, "e.com", t) == false);            //*. 不匹配自身
    CHECK(matchSourceHosts(hosts, "1.2.3.4", t) == false);          //IP 字面量不查表
    CHECK(matchSourceHosts(hosts, "", t) == false);
    CHECK(matchSourceHosts(mk({}), "a.com", t) == false);
}

static void test_match_priority()
{
    std::string t;
    //+. 优先于 *.（同深度）
    auto hosts = mk({{"+.a.com", "plus"}, {"*.a.com", "star"}});
    CHECK(matchSourceHosts(hosts, "x.a.com", t) && t == "plus");
    //更深后缀优先
    auto hosts2 = mk({{"+.a.com", "shallow"}, {"+.b.a.com", "deep"}});
    CHECK(matchSourceHosts(hosts2, "x.b.a.com", t) && t == "deep");
    CHECK(matchSourceHosts(hosts2, "y.x.b.a.com", t) && t == "deep");
    CHECK(matchSourceHosts(hosts2, "x.a.com", t) && t == "shallow");
    //更深 *. 仍优先于浅 +.（按后缀深度比）
    auto hosts3 = mk({{"+.a.com", "shallow"}, {"*.c.a.com", "deep_star"}});
    CHECK(matchSourceHosts(hosts3, "x.c.a.com", t) && t == "deep_star");
}

// ---------- 域名→域名 / 域名→IP ----------
static void test_match_value_types()
{
    auto hosts = mk({{"a.com", "b.com"}, {"ip.com", "1.2.3.4"}, {"v6.com", "::1"}});
    std::string t;
    CHECK(matchSourceHosts(hosts, "a.com", t) && t == "b.com");
    CHECK(matchSourceHosts(hosts, "ip.com", t) && t == "1.2.3.4");
    CHECK(matchSourceHosts(hosts, "v6.com", t) && t == "::1");
}

// ---------- 链解析：成链 / 环 / lan / 映射回自己 ----------
static void test_chain()
{
    auto chain = mk({{"a.com", "b.com"}, {"b.com", "c.com"}});
    CHECK(resolveSourceHostsChain(chain, "a.com") == "c.com");
    CHECK(resolveSourceHostsChain(chain, "b.com") == "c.com");
    CHECK(resolveSourceHostsChain(chain, "c.com") == "c.com"); //查不到映射，原样

    auto ring = mk({{"a.com", "b.com"}, {"b.com", "a.com"}});
    CHECK(resolveSourceHostsChain(ring, "a.com") == "b.com"); //环：停在当前值（A 确实指向 B）
    auto selfring = mk({{"a.com", "a.com"}});
    CHECK(resolveSourceHostsChain(selfring, "a.com") == "a.com"); //映射回自己：不改

    auto lan = mk({{"a.com", "lan"}});
    CHECK(resolveSourceHostsChain(lan, "a.com") == "a.com"); //目标 lan：不改
    auto longchain = mk({{"d1", "d2"}, {"d2", "d3"}, {"d3", "d4"}, {"d4", "d5"}, {"d5", "d6"}, {"d6", "d7"}, {"d7", "d8"}, {"d8", "d9"}, {"d9", "d10"}});
    CHECK(resolveSourceHostsChain(longchain, "d1") == "d9"); //超过 8 跳停在当前值
    CHECK(resolveSourceHostsChain(mk({}), "a.com") == "a.com");
}

// ---------- 节点改写决策 ----------
static void test_node_rewrite()
{
    SourceConfig sc;
    sc.hosts = mk({{"hc.entry.net", "hb.real.net"}});
    auto r = computeNodeRewrite(sc, "hc.entry.net", false);
    CHECK(r.changed && r.new_server == "hb.real.net" && r.sni_value == "hc.entry.net"); //无 SNI 回填原域名
    auto r2 = computeNodeRewrite(sc, "hc.entry.net", true);
    CHECK(r2.changed && r2.new_server == "hb.real.net" && r2.sni_value.empty()); //显式 SNI 不回填
    auto r3 = computeNodeRewrite(sc, "10.0.0.1", false);
    CHECK(!r3.changed); //server 是 IP：不改
    auto r4 = computeNodeRewrite(sc, "", false);
    CHECK(!r4.changed);
    auto r5 = computeNodeRewrite(SourceConfig(), "hc.entry.net", false);
    CHECK(!r5.changed); //空对照表
    auto r6 = computeNodeRewrite(sc, "unknown.net", false);
    CHECK(!r6.changed); //查不到映射
}

// ---------- 切块 ----------
static void test_extract_positions()
{
    //块在文件头
    std::string head = "hosts:\n  'a.com': b.com\nproxies:\n  - name: x\n";
    SourceConfig sc;
    CHECK(extractSourceConfig(head, sc) && sc.has_hosts && sc.hosts.at("a.com") == "b.com" && !sc.has_dns);
    //块在文件尾
    std::string tail = "proxies:\n  - name: x\nhosts:\n  'a.com': b.com\n";
    CHECK(extractSourceConfig(tail, sc) && sc.has_hosts && sc.hosts.at("a.com") == "b.com");
    //三段并存
    std::string all = "port: 7890\nproxies:\n  - name: x\n    server: a.com\nhosts:\n  'a.com': b.com\ndns:\n  enable: true\n  nameserver:\n    - https://223.5.5.5/dns-query\nrules:\n  - MATCH,DIRECT\n";
    CHECK(extractSourceConfig(all, sc) && sc.has_hosts && sc.has_dns);
    CHECK(sc.hosts.at("a.com") == "b.com");
    CHECK(sc.dns_text.find("enable: true") != std::string::npos);
    CHECK(sc.dns_text.find("nameserver") != std::string::npos);
    CHECK(sc.dns_text.find("proxies") == std::string::npos); //不串块
    CHECK(sc.hosts_text.find("proxies") == std::string::npos);
    //不存在该键
    SourceConfig sc2;
    CHECK(!extractSourceConfig("proxies:\n  - name: x\n", sc2) && !sc2.has_hosts && !sc2.has_dns);
    //proxies 块里出现子串 hosts 不会误切（顶格判定）
    SourceConfig sc3;
    CHECK(!extractSourceConfig("proxies:\n  - name: myhosts:xxx\n", sc3));
}

static void test_extract_crlf_and_flow()
{
    SourceConfig sc;
    //CRLF 行尾
    std::string crlf = "hosts:\r\n  'a.com': b.com\r\ndns:\r\n  enable: true\r\n";
    CHECK(extractSourceConfig(crlf, sc) && sc.has_hosts && sc.hosts.at("a.com") == "b.com");
    CHECK(sc.dns_text.find('\r') == std::string::npos); //行尾统一 \n
    //一行流式写法
    std::string flow = "dns: {enable: true, listen: 0.0.0.0:5353}\nproxies:\n  - name: x\n";
    CHECK(extractSourceConfig(flow, sc) && sc.has_dns);
    CHECK(sc.dns_text.find("listen: 0.0.0.0:5353") != std::string::npos);
    CHECK(!sc.has_hosts);
    //hosts 一行流式
    std::string hflow = "hosts: {a.com: b.com, +.c.com: d.com}\nproxies: []\n";
    CHECK(extractSourceConfig(hflow, sc) && sc.has_hosts && sc.hosts.at("a.com") == "b.com" && sc.hosts.at("+.c.com") == "d.com");
    //夹注释和空行
    std::string noisy = "port: 7890\n\n# a comment line\nhosts:\n  # inline comment\n  'a.com': b.com\n\n  '+.c.com': d.com\n# tail comment\ndns:\n  enable: true\n";
    CHECK(extractSourceConfig(noisy, sc) && sc.has_hosts && sc.hosts.at("a.com") == "b.com" && sc.hosts.at("+.c.com") == "d.com");
    CHECK(sc.has_dns);
    //rules 块里顶格出现 "dns" 字样的行不会破坏切块（顶格 key 判定要求恰好是键名+冒号）
    std::string tricky = "rules:\n  - DOMAIN,cdn.example.com,DIRECT\ndns:\n  enable: true\n";
    CHECK(extractSourceConfig(tricky, sc) && sc.has_dns && sc.dns_text.find("DOMAIN") == std::string::npos);
}

static void test_parse_hosts_values()
{
    //值是列表取第一个；空值跳过；lan 跳过；引号剥除
    std::string block = "hosts:\n"
                        "  'quoted.com': 'target1.com'\n"
                        "  multi.com:\n"
                        "    - 1.2.3.4\n"
                        "    - 5.6.7.8\n"
                        "  empty.com:\n"
                        "  lan.com: lan\n"
                        "  normal.com: target2.com\n";
    auto hosts = parseSourceHosts(block);
    CHECK_EQ(hosts.size(), 3u);
    CHECK(hosts.at("quoted.com") == "target1.com");
    CHECK(hosts.at("multi.com") == "1.2.3.4"); //列表取第一个
    CHECK(hosts.at("normal.com") == "target2.com");
    CHECK(hosts.find("empty.com") == hosts.end());
    CHECK(hosts.find("lan.com") == hosts.end());
}

// ---------- 回环判定 ----------
static void test_loopback_detect()
{
    CHECK(isLoopbackNameserver("udp://127.0.0.1:7874"));
    CHECK(isLoopbackNameserver("127.0.0.1:53"));
    CHECK(isLoopbackNameserver("127.0.0.1"));
    CHECK(isLoopbackNameserver("[::1]:53"));
    CHECK(isLoopbackNameserver("::1"));
    CHECK(isLoopbackNameserver("localhost"));
    CHECK(isLoopbackNameserver("tls://127.8.8.8:853"));
    CHECK(isLoopbackNameserver("https://127.0.0.1/dns-query"));
    CHECK(isLoopbackNameserver("udp://localhost:5353"));
    CHECK(!isLoopbackNameserver("1.1.1.1:853"));
    CHECK(!isLoopbackNameserver("system"));
    CHECK(!isLoopbackNameserver("https://223.5.5.5/dns-query#h3=true"));
    CHECK(!isLoopbackNameserver("https://doh.pub/dns-query"));
    CHECK(!isLoopbackNameserver("udp://[::2]:53"));
    CHECK(!isLoopbackNameserver("dhcp://en0"));
    CHECK(!isLoopbackNameserver(""));
}

// ---------- 回环处理：五列表 + 三策略表 ----------
static void test_strip_loopback()
{
    //还原真实订阅的 dns 形态：proxy-server-nameserver 整条回环，键应消失；其余键保留
    std::string dns_block = "dns:\n"
                            "  enable: true\n"
                            "  listen: 0.0.0.0:7874\n"
                            "  ipv6: false\n"
                            "  default-nameserver:\n"
                            "    - 223.5.5.5\n"
                            "    - 119.29.29.29\n"
                            "  enhanced-mode: fake-ip\n"
                            "  fake-ip-range: 198.18.0.1/16\n"
                            "  use-hosts: true\n"
                            "  use-system-hosts: true\n"
                            "  nameserver:\n"
                            "    - https://223.5.5.5/dns-query\n"
                            "    - https://doh.pub/dns-query\n"
                            "  fallback:\n"
                            "    - tls://8.8.8.8:853\n"
                            "    - udp://127.0.0.2:53\n"
                            "  proxy-server-nameserver:\n"
                            "    - udp://127.0.0.1:7874\n"
                            "  direct-nameserver:\n"
                            "    - system\n"
                            "  nameserver-policy:\n"
                            "    'geosite:cn': https://doh.pub/dns-query\n"
                            "    '+.loop.example':\n"
                            "      - 127.0.0.5\n"
                            "    '+.ok.example':\n"
                            "      - 9.9.9.9\n"
                            "  fake-ip-filter:\n"
                            "    - +.lan\n";
    std::vector<std::string> warnings;
    std::string out = stripLoopbackNameservers(dns_block, warnings);
    CHECK(out.find("proxy-server-nameserver") == std::string::npos); //整条回环 → 键消失
    CHECK(out.find("listen: 0.0.0.0:7874") != std::string::npos);    //listen 原样保留
    CHECK(out.find("enable: true") != std::string::npos);
    CHECK(out.find("https://223.5.5.5/dns-query") != std::string::npos);
    CHECK(out.find("119.29.29.29") != std::string::npos);
    CHECK(out.find("127.0.0.1") == std::string::npos);
    CHECK(out.find("127.0.0.2") == std::string::npos); //fallback 里的回环条目被剔除
    CHECK(out.find("tls://8.8.8.8:853") != std::string::npos);
    CHECK(out.find("127.0.0.5") == std::string::npos);      //策略表里的回环组被剔除
    CHECK(out.find("'+.loop.example'") == std::string::npos);
    CHECK(out.find("9.9.9.9") != std::string::npos);        //策略表里的正常组保留
    CHECK(out.find("fake-ip-filter") != std::string::npos); //无关键原样
    CHECK(out.find("fake-ip-range") != std::string::npos);
    CHECK(warnings.empty());
    //剔除后文本应是合法 YAML 形态（键都在二级缩进上）
    CHECK(out.find("dns:") == 0);
}

static void test_strip_required_keys()
{
    //nameserver 整条回环 → 原样保留 + warning
    std::string block = "dns:\n"
                        "  nameserver:\n"
                        "    - udp://127.0.0.1:5353\n"
                        "    - 127.0.0.9\n";
    std::vector<std::string> warnings;
    std::string out = stripLoopbackNameservers(block, warnings);
    CHECK(out.find("udp://127.0.0.1:5353") != std::string::npos); //原样保留
    CHECK(out.find("127.0.0.9") != std::string::npos);
    CHECK_EQ(warnings.size(), 1u);
    CHECK(warnings[0].find("dns.nameserver") != std::string::npos);
    //default-nameserver 整条回环 → 原样保留 + warning
    std::string block2 = "dns:\n"
                         "  default-nameserver:\n"
                         "    - localhost\n";
    out = stripLoopbackNameservers(block2, warnings);
    CHECK(out.find("localhost") != std::string::npos);
    CHECK_EQ(warnings.size(), 1u);
    CHECK(warnings[0].find("dns.default-nameserver") != std::string::npos);
    //部分回环正常剔除
    std::string block3 = "dns:\n"
                         "  nameserver:\n"
                         "    - udp://127.0.0.1:5353\n"
                         "    - https://doh.pub/dns-query\n";
    out = stripLoopbackNameservers(block3, warnings);
    CHECK(out.find("127.0.0.1") == std::string::npos);
    CHECK(out.find("https://doh.pub/dns-query") != std::string::npos);
    CHECK(warnings.empty());
    //无回环时原样
    std::string block4 = "dns:\n"
                         "  nameserver:\n"
                         "    - system\n";
    out = stripLoopbackNameservers(block4, warnings);
    CHECK(out.find("system") != std::string::npos && warnings.empty());
}

static void test_strip_policy_and_flow()
{
    //策略表：标量值回环剔除、整组剔空删键、组列表部分剔除
    std::string block = "dns:\n"
                        "  nameserver-policy:\n"
                        "    'a.example': 127.0.0.10\n"
                        "    'b.example': 8.8.8.8\n"
                        "  direct-nameserver-policy:\n"
                        "    '+.only-loop.example':\n"
                        "      - ::1\n"
                        "  proxy-server-nameserver-policy:\n"
                        "    'c.example':\n"
                        "      - 127.0.0.11\n"
                        "      - 9.9.9.9\n";
    std::vector<std::string> warnings;
    std::string out = stripLoopbackNameservers(block, warnings);
    CHECK(out.find("a.example") == std::string::npos); //标量回环整行删
    CHECK(out.find("b.example") != std::string::npos);
    CHECK(out.find("only-loop.example") == std::string::npos); //组剔空删键
    CHECK(out.find("direct-nameserver-policy") == std::string::npos); //整表剔空键删除
    CHECK(out.find("proxy-server-nameserver-policy") != std::string::npos); //混合组有正常值，键保留
    CHECK(out.find("9.9.9.9") != std::string::npos);  //混合组剔回环保正常
    CHECK(out.find("127.0.0.11") == std::string::npos);
    CHECK(warnings.empty()); //整键/整表剔除是设计行为，不产生 warning
    //flow 列表值
    std::string flow = "dns:\n"
                       "  fallback: [udp://127.0.0.1:53, tls://8.8.8.8:853]\n"
                       "  nameserver: ['https://doh.pub/dns-query']\n";
    out = stripLoopbackNameservers(flow, warnings);
    CHECK(out.find("tls://8.8.8.8:853") != std::string::npos);
    CHECK(out.find("127.0.0.1") == std::string::npos);
    CHECK(out.find("https://doh.pub/dns-query") != std::string::npos);
    //整条 flow 回环 → 键消失
    std::string flow2 = "dns:\n"
                        "  fallback: ['127.0.0.1', '127.0.0.2']\n";
    out = stripLoopbackNameservers(flow2, warnings);
    CHECK(out.find("fallback") == std::string::npos);
}

// ---------- policy 段复杂键（"? key" 显式键写法）保序与保留 ----------
static void test_strip_explicit_key()
{
    //真实订阅形态：nameserver-policy 用 "? key" 复杂键。剔除回环的同时必须保持行序（键行先于内容输出）
    std::string block = "dns:\n"
                        "  nameserver:\n"
                        "    - https://223.5.5.5/dns-query\n"
                        "    - https://doh.pub/dns-query\n"
                        "  nameserver-policy:\n"
                        "    ? '+.captive.apple.com,+.msftconnecttest.com'\n"
                        "    : - '119.29.29.29'\n"
                        "      - '223.5.5.5'\n"
                        "      - '114.114.114.114'\n"
                        "  proxy-server-nameserver:\n"
                        "    - udp://127.0.0.1:7874\n"
                        "  fake-ip-filter:\n"
                        "    - '*.lan'\n";
    std::vector<std::string> warnings;
    std::string out = stripLoopbackNameservers(block, warnings);
    CHECK(warnings.empty());
    size_t policy_pos = out.find("nameserver-policy:");
    size_t qmark_pos = out.find("? '+.captive.apple.com");
    size_t colon_pos = out.find(": - '119.29.29.29'");
    CHECK(policy_pos != std::string::npos);
    CHECK(qmark_pos != std::string::npos);
    CHECK(colon_pos != std::string::npos);
    CHECK(policy_pos < qmark_pos && qmark_pos < colon_pos); //键行在内容之前，顺序不颠倒
    CHECK(out.find("'223.5.5.5'") != std::string::npos);
    CHECK(out.find("'114.114.114.114'") != std::string::npos);
    CHECK(out.find("proxy-server-nameserver") == std::string::npos); //回环键仍被剔除
    CHECK(out.find("fake-ip-filter") != std::string::npos);
    //复杂键的组值条目不做条目级剔除（结构保真优先）：含回环也原样保留，退回现状（方案风险表口径）
    std::string block2 = "dns:\n"
                         "  nameserver-policy:\n"
                         "    ? '+.x.example'\n"
                         "    : - '127.0.0.55'\n"
                         "    '+.y.example': 9.9.9.9\n";
    out = stripLoopbackNameservers(block2, warnings);
    CHECK(out.find("'127.0.0.55'") != std::string::npos); //复杂键组原样保留
    CHECK(out.find("9.9.9.9") != std::string::npos);
}

// ---------- 多订阅先到先得 ----------
static void test_select_merge_source()
{
    std::map<int, SourceConfig> scs;
    scs[0].has_dns = true;
    scs[0].dns_text = "dns:\n  enable: true\n";
    scs[1].has_hosts = true;
    scs[1].has_dns = true;
    scs[1].hosts_text = "hosts:\n  'a.com': b.com\n";
    scs[2].has_hosts = true;
    scs[2].hosts_text = "hosts:\n  'c.com': d.com\n";
    const SourceConfig *hosts_src = nullptr, *dns_src = nullptr;
    int hosts_dup = 0, dns_dup = 0;
    selectMergeSource(scs, hosts_src, dns_src, hosts_dup, dns_dup);
    CHECK(hosts_src != nullptr && hosts_src == &scs[1]); //hosts 取第一个带该段的订阅
    CHECK(dns_src != nullptr && dns_src == &scs[0]);     //dns 取第一个订阅
    CHECK_EQ(hosts_dup, 1);                              //后续带 hosts 的订阅被跳过
    CHECK_EQ(dns_dup, 1);
    //容器里只有带 hosts 的订阅
    std::map<int, SourceConfig> scs2;
    scs2[3].has_hosts = true;
    scs2[3].hosts_text = "hosts:\n  'x.com': y.com\n";
    const SourceConfig *h2 = nullptr, *d2 = nullptr;
    selectMergeSource(scs2, h2, d2, hosts_dup, dns_dup);
    CHECK(h2 != nullptr && h2->has_hosts && d2 == nullptr);
    CHECK_EQ(hosts_dup, 0);
    CHECK_EQ(dns_dup, 0);
    std::map<int, SourceConfig> empty;
    selectMergeSource(empty, h2, d2, hosts_dup, dns_dup);
    CHECK(h2 == nullptr && d2 == nullptr);
}

// ---------- 产物顶层块删除 ----------
static void test_remove_top_level_block()
{
    //块在中间
    std::string s = "port: 7890\ndns:\n  enable: true\n  fallback:\n    - 8.8.8.8\nproxies: []\n";
    CHECK(removeTopLevelBlock(s, "dns"));
    CHECK(s == "port: 7890\nproxies: []\n");
    //块在末尾
    std::string s2 = "port: 7890\nhosts:\n  'a.com': b.com\n  '+.c.com': d.com\n";
    CHECK(removeTopLevelBlock(s2, "hosts"));
    CHECK(s2 == "port: 7890\n");
    //不存在该键
    std::string s3 = "port: 7890\n";
    CHECK(!removeTopLevelBlock(s3, "dns"));
    CHECK(s3 == "port: 7890\n");
    //flow 一行式
    std::string s4 = "port: 7890\ndns: {enable: true}\nproxies: []\n";
    CHECK(removeTopLevelBlock(s4, "dns"));
    CHECK(s4 == "port: 7890\nproxies: []\n");
    //同名前缀键不误删
    std::string s5 = "port: 7890\ndnsport: 1053\n";
    CHECK(!removeTopLevelBlock(s5, "dns"));
    //块内含复杂键（"? key" / ": value"）也能整体删除
    std::string s6 = "port: 7890\ndns:\n  nameserver-policy:\n    ? '+.a.com'\n    : - '1.1.1.1'\nrules:\n  - MATCH,DIRECT\n";
    CHECK(removeTopLevelBlock(s6, "dns"));
    CHECK(s6 == "port: 7890\nrules:\n  - MATCH,DIRECT\n");
    //缩进行的 blank 判定：删除中的注释行随块删除，顶格非空行恢复输出
    std::string s7 = "dns:\n  enable: true\n# comment\nport: 7890\n";
    CHECK(removeTopLevelBlock(s7, "dns"));
    CHECK(s7 == "port: 7890\n");
}

// ---------- 真实订阅对照（方案第 6 节数字，oracle = preview_summary.json） ----------
static bool read_file(const std::string &path, std::string &content)
{
    std::ifstream f(path, std::ios::binary);
    if(!f)
        return false;
    std::ostringstream ss;
    ss << f.rdbuf();
    content = ss.str();
    return true;
}

//从 proxies 块提取 server 值的简易统计（对照用；只认 "server:" 紧跟空白且前面不是字母数字的形态）
static void count_servers(const std::string &proxies_block, std::map<std::string, int> &dist)
{
    size_t pos = 0;
    while(true)
    {
        pos = proxies_block.find("server:", pos);
        if(pos == std::string::npos)
            break;
        //词边界：前一个字符不能是字母数字（排除 servername: 等）
        if(pos > 0)
        {
            char prev = proxies_block[pos - 1];
            if(std::isalnum(static_cast<unsigned char>(prev)) || prev == '-')
            {
                pos += 7;
                continue;
            }
        }
        size_t vbegin = pos + 7;
        while(vbegin < proxies_block.size() && (proxies_block[vbegin] == ' ' || proxies_block[vbegin] == '\t'))
            vbegin++;
        size_t vend = vbegin;
        while(vend < proxies_block.size() && proxies_block[vend] != '\n' && proxies_block[vend] != ',')
            vend++;
        std::string val = proxies_block.substr(vbegin, vend - vbegin);
        while(!val.empty() && (val.back() == '\r' || val.back() == ' '))
            val.erase(val.size() - 1);
        if(!val.empty())
            dist[val]++;
        pos = vend;
    }
}

static void test_real_subscription()
{
    const std::string src_path = "C:/Users/Yang/AppData/Roaming/sparkle/profiles/1a22a8486bf.yaml";
    std::string content;
    if(!read_file(src_path, content))
    {
        std::cout << "  [SKIP] 真实订阅不存在（" << src_path << "）" << std::endl;
        return;
    }
    SourceConfig sc;
    CHECK(extractSourceConfig(content, sc));
    CHECK(sc.has_hosts && sc.has_dns);
    CHECK_EQ(sc.hosts.size(), 30u); //hosts 30 条

    //dns 键数量（一级缩进键）
    int dns_keys = 0;
    {
        std::vector<std::string> lines;
        size_t pos = 0;
        std::string block = sc.dns_text;
        while(pos <= block.size())
        {
            size_t eol = block.find('\n', pos);
            std::string line = (eol == std::string::npos) ? block.substr(pos) : block.substr(pos, eol - pos);
            if(line.size() > 2 && line[0] == ' ' && line[1] == ' ' && line[2] != ' ' && line.find(':') != std::string::npos)
                dns_keys++;
            if(eol == std::string::npos)
                break;
            pos = eol + 1;
        }
        //第一行是 "dns:" 不算键；源订阅原始 11 个键（preview_summary 里的 10 是 proxy-server-nameserver 剔除后的输出键数）
        CHECK_EQ(dns_keys, 11);
    }
    CHECK(sc.dns_text.find("proxy-server-nameserver") != std::string::npos); //代入前存在
    std::vector<std::string> warnings;
    std::string dns_stripped = stripLoopbackNameservers(sc.dns_text, warnings);
    CHECK(dns_stripped.find("proxy-server-nameserver") == std::string::npos); //整条回环被整键剔除
    CHECK(dns_stripped.find("127.") == std::string::npos);                    //产物里没有 127 开头的 nameserver 条目
    CHECK(dns_stripped.find("udp://[::1]") == std::string::npos);
    CHECK(warnings.empty());

    //节点改写统计（对照 preview_summary.json：228 节点全改写，before/after 分布 60/84/84）
    size_t proxies_pos = content.find("proxies:");
    CHECK(proxies_pos != std::string::npos);
    std::map<std::string, int> before, after;
    count_servers(content.substr(proxies_pos), before);
    int total = 0, changed = 0;
    std::map<std::string, int> after_dist;
    for(const auto &p : before)
    {
        total += p.second;
        auto r = computeNodeRewrite(sc, p.first, true);
        if(r.changed)
        {
            changed += p.second;
            after_dist[r.new_server] += p.second;
        }
        else
            after_dist[p.first] += p.second;
    }
    CHECK_EQ(total, 228);
    CHECK_EQ(changed, 228); //228/228 被改写
    CHECK_EQ(before.at("hc5728rx29.feishupkg.net"), 60);
    CHECK_EQ(before.at("bm5728xc93.ibytedapm.net"), 84);
    CHECK_EQ(before.at("vc4852lk17.feishucdn.net"), 84);
    CHECK_EQ(after_dist.at("hb3548tw26.larkenterprise.net"), 60);
    CHECK_EQ(after_dist.at("nw9174qx36.bytehwm.net"), 84);
    CHECK_EQ(after_dist.at("xm3748qn65.ibytedapmo.com"), 84);
    std::cout << "  真实订阅对照：hosts=" << sc.hosts.size() << " 条，节点 " << total << " 个，改写 " << changed
              << " 个，dns 回环剔除后键数正常，warnings=" << warnings.size() << std::endl;
}

int main()
{
#ifdef _WIN32
    SetConsoleOutputCP(65001); //中文输出不乱码
#endif
    test_match_basic();
    test_match_priority();
    test_match_value_types();
    test_chain();
    test_node_rewrite();
    test_extract_positions();
    test_extract_crlf_and_flow();
    test_parse_hosts_values();
    test_loopback_detect();
    test_strip_loopback();
    test_strip_required_keys();
    test_strip_policy_and_flow();
    test_strip_explicit_key();
    test_remove_top_level_block();
    test_select_merge_source();
    test_real_subscription();

    std::cout << "\n===== sourceconfig 单测：" << g_pass << " 通过，" << g_fail << " 失败 =====" << std::endl;
    return g_fail == 0 ? 0 : 1;
}

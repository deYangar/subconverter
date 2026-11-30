#ifndef SOURCECONFIG_H_INCLUDED
#define SOURCECONFIG_H_INCLUDED

#include <map>
#include <string>
#include <vector>

// 源订阅（Clash/mihomo 配置）里的 hosts / dns 顶层段。
// 解析侧认出并保存（见 nodemanip.cpp 的 applySourceConfig），导出侧整段代入产物（见 subexport.cpp 的 mergeSourceConfig）。
// 本模块为纯逻辑实现，不依赖 yaml-cpp / PCRE，可在工作站上单独编译做单测（tests/sourceconfig_test.cpp）。
struct SourceConfig
{
    std::map<std::string, std::string> hosts; // 对照表：键小写化、保留 "+."/"*." 前缀形态；值为首个非空项（mihomo 允许多 IP）
    std::string hosts_text;                   // hosts 块原文（行尾统一 \n），导出侧整段代入用
    std::string dns_text;                     // dns 块原文（行尾统一 \n），导出侧整段代入用
    bool has_hosts = false;
    bool has_dns = false;
};

// 节点改写决策结果
struct SourceNodeRewrite
{
    bool changed = false;
    std::string new_server;
    std::string sni_value; // 需要回填 SNI 时为原 server 域名，调用方按协议写入对应字段
};

// 从订阅原文提取顶层 hosts / dns 块并解析对照表。成功填充（has_hosts 或 has_dns）返回 true。
bool extractSourceConfig(const std::string &content, SourceConfig &sc);

// 解析 hosts 块文本为对照表（键小写化；值取列表首项；空值与 "lan" 跳过）。
std::map<std::string, std::string> parseSourceHosts(const std::string &hosts_block);

// hosts 匹配，mihomo 语义：精确 > 更深后缀 > "+." 优先 "*."；"+.x" 匹配 x 及全部子域，"*.x" 只匹配一级子域；
// 不分大小写，忽略末尾点。命中返回 true 并给出目标值。
bool matchSourceHosts(const std::map<std::string, std::string> &hosts, const std::string &hostname, std::string &target);

// 别名成链走到头（A→B→C）；有环或超过 8 跳停在当前值；目标为 "lan" 或空时不前进。
std::string resolveSourceHostsChain(const std::map<std::string, std::string> &hosts, const std::string &hostname);

// server 是否为 IP 字面量（IPv4 点分或 IPv6 含冒号无字母）。
bool isIPLiteral(const std::string &host);

// nameserver 条目的地址部分是否回环（127.0.0.0/8、::1、localhost；剥协议头、路径与 #/? 参数）。
bool isLoopbackNameserver(const std::string &addr);

// dns 块剔除回环 nameserver 条目（口径：别写 127，改正确）。
// 范围：nameserver / fallback / proxy-server-nameserver / direct-nameserver / default-nameserver 五个列表，
// 加 nameserver-policy / proxy-server-nameserver-policy / direct-nameserver-policy 三个策略表的每一组值。
// 列表剔空整个键删掉，解析回落到默认解析器；nameserver / default-nameserver 整条回环时原样保留并记 warning。
// 返回处理后的 dns 块文本（保留原形态，行尾 \n）。
std::string stripLoopbackNameservers(const std::string &dns_text, std::vector<std::string> &warnings);

// 从转换产物文本中删除顶层键块（如模板自带的 "dns:" / "hosts:" 段）。
// 整段代入必须做文本级手术：机场配置里可能出现 yaml-cpp 解析不了的合法 YAML（如 nameserver-policy
// 的 "? key" 复杂键），解析再 dump 的路线会把合法配置弄丢。返回是否发生了删除。
bool removeTopLevelBlock(std::string &content, const std::string &key);

// 节点改写决策：按链解析查目标；server 是 IP 或查不到映射则不改；
// 节点没有显式 SNI 时把 SNI 回填成原 server 域名（CDN 校验 SNI 的场景，只改域名会断线）。
SourceNodeRewrite computeNodeRewrite(const SourceConfig &sc, const std::string &server, bool has_explicit_sni);

// 多订阅先到先得：hosts / dns 各取第一个带该段的订阅（两者可来自不同订阅），
// 后续订阅带同一段时跳过。hosts_dup / dns_dup 记录被跳过的重复订阅数（调用方据此记 warning）。
// 指针为 nullptr 表示没有任何订阅带该段。
void selectMergeSource(const std::map<int, SourceConfig> &source_configs, const SourceConfig *&hosts_source,
                       const SourceConfig *&dns_source, int &hosts_dup, int &dns_dup);

#endif // SOURCECONFIG_H_INCLUDED

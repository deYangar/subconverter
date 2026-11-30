// 源订阅 hosts / dns 透传的纯逻辑实现。设计口径见 passthrough_plan_20261130/更新方案-源订阅hosts与DNS透传.md：
// 解析时把源订阅的 hosts（入口域名 → 真实线路域名对照表）和 dns 段认出来，命中对照表的节点直接改 server，
// 导出时上游有这两段就整段代入产物。本文件不依赖 yaml-cpp / PCRE，可单独编译。

#include "parser/config/sourceconfig.h"

#include <algorithm>
#include <cctype>

static std::string trimBoth(const std::string &str)
{
    size_t begin = 0, end = str.size();
    while(begin < end && std::isspace(static_cast<unsigned char>(str[begin]))) begin++;
    while(end > begin && std::isspace(static_cast<unsigned char>(str[end - 1]))) end--;
    return str.substr(begin, end - begin);
}

static std::string toLowerCopy(const std::string &str)
{
    std::string result = str;
    std::transform(result.begin(), result.end(), result.begin(),
                   [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    return result;
}

// 剥掉一对外层引号（只处理外侧配对，不解析内嵌转义；YAML 单引号转义成 '' 的罕见写法认不出就原样保留）
static std::string stripOuterQuotes(const std::string &str)
{
    if(str.size() >= 2 && ((str.front() == '\'' && str.back() == '\'') || (str.front() == '"' && str.back() == '"')))
        return str.substr(1, str.size() - 2);
    return str;
}

static bool startsWith(const std::string &str, const char *prefix, size_t prefix_len)
{
    return str.size() >= prefix_len && str.compare(0, prefix_len, prefix, prefix_len) == 0;
}

static bool endsWith(const std::string &str, const std::string &suffix)
{
    return str.size() >= suffix.size() && str.compare(str.size() - suffix.size(), suffix.size(), suffix) == 0;
}

bool isIPLiteral(const std::string &host)
{
    std::string name = trimBoth(host);
    if(name.empty())
        return false;
    //IPv4：四段 1-3 位数字点分
    size_t pos = 0, segments = 0;
    while(true)
    {
        size_t digits = 0;
        while(pos < name.size() && std::isdigit(static_cast<unsigned char>(name[pos])))
        {
            digits++;
            pos++;
        }
        if(digits == 0 || digits > 3)
            return false;
        segments++;
        if(pos == name.size())
            break;
        if(name[pos] != '.')
            return false;
        pos++;
        if(segments > 4)
            return false;
    }
    if(segments == 4)
        return true;
    //IPv6：含冒号且不含字母（带方括号形式剥括号后再判）
    std::string bare = name;
    if(!bare.empty() && bare.front() == '[' && bare.back() == ']')
        bare = bare.substr(1, bare.size() - 2);
    if(bare.find(':') == std::string::npos)
        return false;
    return std::none_of(bare.begin(), bare.end(), [](unsigned char c) { return std::isalpha(c); });
}

bool matchSourceHosts(const std::map<std::string, std::string> &hosts, const std::string &hostname, std::string &target)
{
    std::string name = trimBoth(hostname);
    if(!name.empty() && name.back() == '.')
        name.erase(name.size() - 1);
    name = toLowerCopy(name);
    if(name.empty() || isIPLiteral(name))
        return false;
    if(name == "lan") //mihomo 保留名，hosts 表不该接住它
        return false;

    //精确优先
    auto exact = hosts.find(name);
    if(exact != hosts.end())
    {
        target = exact->second;
        return true;
    }

    //通配：更深后缀优先，同深度 "+." 优先 "*."
    bool found = false;
    size_t best_suffix_len = 0;
    bool best_is_plus = false;
    for(const auto &entry : hosts)
    {
        const std::string &key = entry.first;
        size_t suffix_len = 0;
        bool is_plus = false;
        if(startsWith(key, "+.", 2))
        {
            std::string suffix = key.substr(2);
            if(name == suffix || endsWith(name, "." + suffix))
            {
                suffix_len = suffix.size();
                is_plus = true;
            }
        }
        else if(startsWith(key, "*.", 2))
        {
            std::string suffix = key.substr(2);
            if(name.size() > suffix.size() + 1 && endsWith(name, "." + suffix))
            {
                std::string label = name.substr(0, name.size() - suffix.size() - 1);
                if(!label.empty() && label.find('.') == std::string::npos) //只匹配一级子域
                {
                    suffix_len = suffix.size();
                    is_plus = false;
                }
            }
        }
        else
            continue;
        if(suffix_len == 0)
            continue;
        if(!found || suffix_len > best_suffix_len || (suffix_len == best_suffix_len && is_plus && !best_is_plus))
        {
            found = true;
            best_suffix_len = suffix_len;
            best_is_plus = is_plus;
            target = entry.second;
        }
    }
    return found;
}

std::string resolveSourceHostsChain(const std::map<std::string, std::string> &hosts, const std::string &hostname)
{
    std::string current = trimBoth(hostname);
    std::string seen_key = toLowerCopy(current);
    std::vector<std::string> seen;
    seen.push_back(seen_key);
    for(int hop = 0; hop < 8; hop++)
    {
        std::string next;
        if(!matchSourceHosts(hosts, current, next))
            return current;
        next = trimBoth(next);
        std::string next_key = toLowerCopy(next);
        if(next_key.empty() || next_key == "lan")
            return current;
        if(std::find(seen.begin(), seen.end(), next_key) != seen.end())
            return current; //环：停在当前值
        current = next;
        seen.push_back(next_key);
    }
    return current;
}

bool isLoopbackNameserver(const std::string &addr)
{
    std::string s = trimBoth(addr);
    if(s.empty())
        return false;
    //剥协议头（udp://、tls://、https:// 等）
    size_t scheme_end = std::string::npos;
    for(size_t i = 0; i + 2 < s.size(); i++)
    {
        if(s[i] == ':' && s[i + 1] == '/' && s[i + 2] == '/')
        {
            scheme_end = i;
            break;
        }
        unsigned char c = s[i];
        if(!(std::isalpha(c) || std::isdigit(c) || c == '+' || c == '.' || c == '-'))
            break;
    }
    if(scheme_end != std::string::npos && scheme_end > 0)
        s.erase(0, scheme_end + 3);
    //剥路径与 #/? 参数（DoH 的 #h3=true 之类）
    size_t cut = s.find_first_of("/#?");
    if(cut != std::string::npos)
        s.erase(cut);
    s = trimBoth(s);
    if(s.empty())
        return false;
    std::string host;
    if(s.front() == '[') //[::1]:53
    {
        size_t close = s.find(']');
        host = (close == std::string::npos) ? s.substr(1) : s.substr(1, close - 1);
    }
    else
    {
        //剥端口只在「恰好一个冒号且后面全数字」时进行；裸 IPv6（多个冒号）整体保留
        size_t first = s.find(':');
        size_t last = s.rfind(':');
        if(first != std::string::npos && first == last && last + 1 < s.size())
        {
            bool all_digits = true;
            for(size_t i = last + 1; i < s.size(); i++)
            {
                if(!std::isdigit(static_cast<unsigned char>(s[i])))
                {
                    all_digits = false;
                    break;
                }
            }
            if(all_digits)
                host = s.substr(0, last); //host:port
            else
                host = s;
        }
        else
            host = s; //裸 IPv6 / 无端口地址
    }
    host = toLowerCopy(trimBoth(host));
    if(host.empty())
        return false;
    if(host == "localhost" || host == "::1")
        return true;
    //127.0.0.0/8
    if(startsWith(host, "127.", 4))
    {
        bool ipv4_like = true;
        int dots = 0;
        for(char c : host)
        {
            if(c == '.')
                dots++;
            else if(!std::isdigit(static_cast<unsigned char>(c)))
            {
                ipv4_like = false;
                break;
            }
        }
        if(ipv4_like && dots == 3)
            return true;
    }
    return false;
}

// ============================ 切块与解析 ============================

struct ContentLine
{
    std::string text;   //去掉行尾 \r 后的原文
    size_t indent = 0;  //前导空白宽度
    bool blank = false; //空行或纯注释行
};

static void splitLines(const std::string &content, std::vector<ContentLine> &lines)
{
    if(content.empty())
        return;
    size_t pos = 0;
    while(pos < content.size())
    {
        size_t eol = content.find('\n', pos);
        std::string raw = (eol == std::string::npos) ? content.substr(pos) : content.substr(pos, eol - pos);
        if(!raw.empty() && raw.back() == '\r')
            raw.erase(raw.size() - 1);
        ContentLine cl;
        cl.text = raw;
        size_t i = 0;
        while(i < raw.size() && (raw[i] == ' ' || raw[i] == '\t'))
            i++;
        cl.indent = i;
        std::string trimmed = trimBoth(raw);
        cl.blank = trimmed.empty() || trimmed[0] == '#';
        lines.push_back(std::move(cl));
        if(eol == std::string::npos)
            break;
        pos = eol + 1;
    }
}

//裁掉块尾部多余空行
static std::string joinBlock(const std::vector<std::string> &parts)
{
    size_t end = parts.size();
    while(end > 1 && trimBoth(parts[end - 1]).empty())
        end--;
    std::string out;
    for(size_t i = 0; i < end; i++)
    {
        out += parts[i];
        out += '\n';
    }
    return out;
}

static bool extractTopLevelBlock(const std::string &content, const std::string &key, std::string &block)
{
    std::vector<ContentLine> lines;
    splitLines(content, lines);
    bool collecting = false;
    std::vector<std::string> parts;
    bool flow_line = false;
    for(const ContentLine &cl : lines)
    {
        if(!collecting)
        {
            if(cl.blank || cl.indent != 0)
                continue;
            //顶格 key 行：key 后紧跟冒号（flow 写法冒号后可带值）
            if(cl.text.compare(0, key.size(), key) != 0 || cl.text.size() <= key.size() || cl.text[key.size()] != ':')
                continue;
            collecting = true;
            parts.push_back(cl.text);
            flow_line = trimBoth(cl.text.substr(key.size() + 1)).size() > 0;
            if(flow_line) //一行流式（dns: {...}）整行就是块
                break;
        }
        else
        {
            //块内：空行和缩进行都收；遇到下一个顶格非空行停
            if(!cl.blank && cl.indent == 0)
                break;
            parts.push_back(cl.text);
        }
    }
    if(!collecting)
        return false;
    block = joinBlock(parts);
    return true;
}

//解析 "key: value" / "key" 行，返回是否解析成功（found_colon 区分纯键与带值）
static bool parseKeyLine(const std::string &text, std::string &key, std::string &value, bool &has_value)
{
    std::string t = trimBoth(text);
    if(t.empty())
        return false;
    //键可带引号；先按引号取键，再找值分隔冒号
    size_t colon = std::string::npos;
    if(t[0] == '\'' || t[0] == '"')
    {
        char quote = t[0];
        size_t close = t.find(quote, 1);
        if(close == std::string::npos)
            return false;
        key = t.substr(1, close - 1);
        colon = t.find(':', close + 1);
    }
    else
    {
        colon = t.find(':');
        if(colon == std::string::npos)
            return false;
        key = t.substr(0, colon);
    }
    key = trimBoth(stripOuterQuotes(trimBoth(key)));
    has_value = colon != std::string::npos;
    if(has_value)
        value = trimBoth(t.substr(colon + 1));
    else
        value.clear();
    return true;
}

static std::map<std::string, std::string> parseHostsBlockText(const std::string &block)
{
    std::map<std::string, std::string> hosts;
    std::vector<ContentLine> lines;
    splitLines(block, lines);
    std::string pending_key;
    bool pending_has_value = false; //列表值模式：键行无值，等后续 "- " 行
    auto flush_pending = [&](const std::string &first_item)
    {
        if(pending_key.empty())
            return;
        if(!pending_has_value && !first_item.empty())
        {
            std::string v = stripOuterQuotes(trimBoth(first_item));
            if(!v.empty() && v != "lan")
                hosts[pending_key] = v;
        }
        pending_key.clear();
    };
    for(size_t idx = 0; idx < lines.size(); idx++)
    {
        const ContentLine &cl = lines[idx];
        if(idx == 0)
        {
            //首行 "hosts:" 或一行流式 "hosts: {a: b, ...}"
            std::string key, value;
            bool has_value = false;
            if(!parseKeyLine(cl.text, key, value, has_value) || toLowerCopy(key) != "hosts")
                return hosts;
            if(has_value && !value.empty())
            {
                //flow 形式：去花括号按逗号拆
                std::string inner = value;
                if(inner.front() == '{' && inner.back() == '}')
                    inner = inner.substr(1, inner.size() - 2);
                size_t pos = 0;
                while(pos <= inner.size())
                {
                    size_t comma = inner.find(',', pos);
                    std::string item = (comma == std::string::npos) ? inner.substr(pos) : inner.substr(pos, comma - pos);
                    item = trimBoth(item);
                    if(!item.empty())
                    {
                        size_t colon = item.find(':');
                        if(colon != std::string::npos)
                        {
                            std::string k = toLowerCopy(trimBoth(stripOuterQuotes(trimBoth(item.substr(0, colon)))));
                            std::string v = trimBoth(stripOuterQuotes(trimBoth(item.substr(colon + 1))));
                            if(!k.empty() && !v.empty() && v != "lan")
                                hosts[k] = v;
                        }
                    }
                    if(comma == std::string::npos)
                        break;
                    pos = comma + 1;
                }
            }
            continue;
        }
        if(cl.blank)
            continue;
        if(cl.indent == 0)
            break; //防御：块内不应出现顶格行
        std::string text = trimBoth(cl.text);
        if(startsWith(text, "- ", 2) || text == "-")
        {
            //列表值行：只认当前键的第一个非空项
            std::string item = (text == "-") ? "" : trimBoth(text.substr(2));
            if(pending_has_value) //键自带值时列表行不属于它，忽略
                continue;
            if(item.empty())
                continue; //空项跳过，继续等第一个非空项
            flush_pending(item);
            continue;
        }
        //新的二级行：先结算上一个键
        flush_pending("");
        std::string key, value;
        bool has_value = false;
        if(!parseKeyLine(text, key, value, has_value))
            continue;
        std::string k = toLowerCopy(stripOuterQuotes(trimBoth(key)));
        if(k.empty())
            continue;
        if(has_value && !value.empty())
        {
            std::string v = stripOuterQuotes(value);
            if(!v.empty() && v != "lan")
                hosts[k] = v;
            pending_key = k;
            pending_has_value = true;
        }
        else
        {
            pending_key = k;
            pending_has_value = false;
        }
    }
    flush_pending("");
    return hosts;
}

bool extractSourceConfig(const std::string &content, SourceConfig &sc)
{
    sc = SourceConfig();
    std::string hosts_block, dns_block;
    if(extractTopLevelBlock(content, "hosts", hosts_block))
    {
        sc.hosts_text = hosts_block;
        sc.hosts = parseHostsBlockText(hosts_block);
        sc.has_hosts = !sc.hosts.empty(); //有键有条目才算认出；空段代入只会顶掉模板里的 hosts，没有意义
    }
    if(extractTopLevelBlock(content, "dns", dns_block))
    {
        sc.dns_text = dns_block;
        sc.has_dns = true;
    }
    return sc.has_hosts || sc.has_dns;
}

std::map<std::string, std::string> parseSourceHosts(const std::string &hosts_block)
{
    return parseHostsBlockText(hosts_block);
}

// ============================ dns 回环剔除 ============================

static const char *DNS_LIST_KEYS[] = {"nameserver", "fallback", "proxy-server-nameserver", "direct-nameserver", "default-nameserver"};
static const char *DNS_POLICY_KEYS[] = {"nameserver-policy", "proxy-server-nameserver-policy", "direct-nameserver-policy"};

static bool keyInList(const std::string &key, const char **keys, size_t count)
{
    for(size_t i = 0; i < count; i++)
        if(key == keys[i])
            return true;
    return false;
}

//flow 列表值（单行 "[a, b]"）：剔除回环项；返回 false 表示不是 flow 形式（调用方原样保留）。
//重写行由缩进前缀 + 键名重建（不能在原行上按冒号截断，URL 里自带冒号）
static bool rewriteFlowListLine(const std::string &indent_prefix, const std::string &key, const std::string &flow_value,
                                std::string &out_line, bool &all_removed)
{
    std::string v = trimBoth(flow_value);
    if(v.size() < 2 || v.front() != '[' || v.back() != ']')
        return false;
    std::string inner = v.substr(1, v.size() - 2);
    std::vector<std::string> kept, removed;
    size_t pos = 0;
    while(pos <= inner.size())
    {
        size_t comma = inner.find(',', pos);
        std::string item = (comma == std::string::npos) ? inner.substr(pos) : inner.substr(pos, comma - pos);
        item = trimBoth(item);
        if(!item.empty())
        {
            if(isLoopbackNameserver(stripOuterQuotes(item)))
                removed.push_back(item);
            else
                kept.push_back(item);
        }
        if(comma == std::string::npos)
            break;
        pos = comma + 1;
    }
    if(removed.empty())
    {
        all_removed = false;
        return true; //无回环，调用方原样输出
    }
    if(kept.empty())
    {
        out_line.clear(); //整条回环，键行不输出
        all_removed = true;
    }
    else
    {
        std::string joined;
        for(size_t i = 0; i < kept.size(); i++)
        {
            if(i)
                joined += ", ";
            joined += kept[i];
        }
        out_line = indent_prefix + key + ": [" + joined + "]";
        all_removed = false;
    }
    return true;
}

std::string stripLoopbackNameservers(const std::string &dns_text, std::vector<std::string> &warnings)
{
    warnings.clear();
    std::vector<ContentLine> lines;
    splitLines(dns_text, lines);

    //二级键缩进宽度（块内第一个非空缩进行）
    size_t base_indent = std::string::npos;
    for(size_t i = 1; i < lines.size(); i++)
    {
        if(!lines[i].blank && lines[i].indent > 0)
        {
            base_indent = lines[i].indent;
            break;
        }
    }
    if(base_indent == std::string::npos)
        return dns_text; //块内没有二级内容，原样返回

    std::string out;
    out.reserve(dns_text.size());

    //当前正在缓冲的键段（键行延迟输出，等条目收完才能决定剔空是否删键）
    struct KeySegment
    {
        bool active = false;
        bool is_policy = false;
        bool is_list = false;
        bool is_required = false;
        std::string key_name;
        std::string key_line;
        std::vector<std::string> kept_lines; //留下的条目行 / 子键输出
        std::vector<std::string> orig_lines; //原始条目行（required 键保底用）
        int removed = 0;
    };
    KeySegment seg;
    //policy 子键缓冲
    struct SubKeySegment
    {
        bool active = false;
        std::string sub_line;
        std::vector<std::string> kept_lines;
        std::vector<std::string> orig_lines;
        int removed = 0;
    };
    SubKeySegment sub;

    auto flush_subkey = [&]()
    {
        if(!sub.active)
            return;
        bool drop = sub.removed > 0 && sub.kept_lines.empty();
        if(!drop)
        {
            //保留的子键内容先攒进父键段缓冲，父键行由 flush_key 统一输出，保证输出顺序
            seg.kept_lines.push_back(sub.sub_line);
            for(const std::string &l : sub.kept_lines)
                seg.kept_lines.push_back(l);
        }
        else
            seg.removed++;
        sub = SubKeySegment();
    };

    auto flush_key = [&]()
    {
        flush_subkey();
        if(!seg.active)
            return;
        if(seg.is_list)
        {
            if(!seg.kept_lines.empty() || seg.removed == 0)
            {
                out += seg.key_line;
                out += '\n';
                for(const std::string &l : seg.kept_lines)
                {
                    out += l;
                    out += '\n';
                }
            }
            else if(seg.is_required)
            {
                //nameserver / default-nameserver 不允许剔空：整条回环时原样保留并记 warning
                out += seg.key_line;
                out += '\n';
                for(const std::string &l : seg.orig_lines)
                {
                    out += l;
                    out += '\n';
                }
                warnings.push_back("dns." + seg.key_name + " 整条都是回环地址，无正确值可写，原样保留");
            }
            else
            {
                //列表剔空整个键删掉，不输出空列表（设计行为，解析回落到默认解析器；导出侧打 INFO 日志）
            }
        }
        else if(seg.is_policy)
        {
            if(!seg.kept_lines.empty())
            {
                out += seg.key_line;
                out += '\n';
                for(const std::string &l : seg.kept_lines)
                {
                    out += l;
                    out += '\n';
                }
            }
            else if(seg.removed == 0)
            {
                out += seg.key_line; //空策略表原样保留
                out += '\n';
            }
            //整表剔除：键行删除
        }
        seg = KeySegment();
    };

    for(size_t idx = 0; idx < lines.size(); idx++)
    {
        const ContentLine &cl = lines[idx];
        if(idx == 0)
        {
            out += cl.text;
            out += '\n';
            continue;
        }
        if(cl.blank)
        {
            //缓冲段内的空行/注释行直接丢弃：不参与输出，也不污染剔空判定（键删了注释也随之删，避免悬挂）
            if(!seg.active)
            {
                out += cl.text;
                out += '\n';
            }
            continue;
        }
        if(cl.indent == 0)
        {
            flush_key();
            out += cl.text;
            out += '\n';
            continue;
        }
        std::string text = trimBoth(cl.text);
        if(cl.indent == base_indent)
        {
            //二级键行：结算旧段，识别新段
            flush_key();
            std::string key, value;
            bool has_value = false;
            if(!parseKeyLine(text, key, value, has_value))
            {
                out += cl.text;
                out += '\n';
                continue;
            }
            bool is_list = keyInList(key, DNS_LIST_KEYS, sizeof(DNS_LIST_KEYS) / sizeof(DNS_LIST_KEYS[0]));
            bool is_policy = keyInList(key, DNS_POLICY_KEYS, sizeof(DNS_POLICY_KEYS) / sizeof(DNS_POLICY_KEYS[0]));
            if(!is_list && !is_policy)
            {
                out += cl.text;
                out += '\n';
                continue;
            }
            seg.active = true;
            seg.is_policy = is_policy;
            seg.is_list = is_list;
            seg.is_required = (key == "nameserver" || key == "default-nameserver");
            seg.key_name = key;
            seg.key_line = cl.text;
            if(has_value && !value.empty())
            {
                //flow 列表值 / 标量值：单行处理完直接结算
                std::string rewritten;
                bool all_removed = false;
                if(rewriteFlowListLine(cl.text.substr(0, cl.indent), key, value, rewritten, all_removed))
                {
                    if(all_removed)
                    {
                        seg.removed = 1;
                        seg.orig_lines.push_back(cl.text);
                        flush_key(); //键行按剔空规则决定保留（required）或删除
                    }
                    else if(!rewritten.empty())
                    {
                        out += rewritten; //部分回环被剔除，重写该行
                        out += '\n';
                        seg.active = false;
                    }
                    else
                    {
                        out += cl.text; //无回环，原样输出
                        out += '\n';
                        seg.active = false;
                    }
                }
                else
                {
                    //标量值（罕见）：回环则删值留键没意义，整行原样输出
                    out += cl.text;
                    out += '\n';
                    seg.active = false;
                }
            }
            continue;
        }
        //条目行 / policy 子键行（缩进比二级深）
        bool is_entry = startsWith(text, "- ", 2) || text == "-";
        if(seg.active && seg.is_list && is_entry)
        {
            std::string item = (text == "-") ? "" : trimBoth(text.substr(2));
            bool loop = !item.empty() && isLoopbackNameserver(stripOuterQuotes(item));
            seg.orig_lines.push_back(cl.text);
            if(loop)
                seg.removed++;
            else
                seg.kept_lines.push_back(cl.text);
            continue;
        }
        if(seg.active && seg.is_policy && !is_entry)
        {
            //policy 子键行：可能是标量值（单行判定）、列表值（后续 "- " 行）、或复杂键（"? key" / ": value"）
            flush_subkey();
            std::string subkey, subvalue;
            bool sub_has_value = false;
            if(!parseKeyLine(text, subkey, subvalue, sub_has_value) || (sub_has_value && subkey.empty()))
            {
                //复杂键行（nameserver-policy 的 "? key" 显式键写法）不在剔除范围，入缓冲保持相对顺序
                seg.kept_lines.push_back(cl.text);
                continue;
            }
            if(sub_has_value && !subvalue.empty())
            {
                if(isLoopbackNameserver(stripOuterQuotes(subvalue)))
                    seg.removed++;
                else
                    seg.kept_lines.push_back(cl.text);
                continue;
            }
            sub.active = true;
            sub.sub_line = cl.text;
            continue;
        }
        if(seg.active && seg.is_policy && is_entry)
        {
            if(sub.active)
            {
                std::string item = (text == "-") ? "" : trimBoth(text.substr(2));
                bool loop = !item.empty() && isLoopbackNameserver(stripOuterQuotes(item));
                sub.orig_lines.push_back(cl.text);
                if(loop)
                    sub.removed++;
                else
                    sub.kept_lines.push_back(cl.text);
            }
            else
                seg.kept_lines.push_back(cl.text); //复杂键的序列值行（": - x" 之后的续行），保持顺序
            continue;
        }
        //其余（非缓冲区、更深缩进等）：缓冲段活跃时入缓冲保持顺序，否则原样保留
        if(seg.active)
            seg.kept_lines.push_back(cl.text);
        else
        {
            out += cl.text;
            out += '\n';
        }
    }
    flush_key();
    return out;
}

// ============================ 产物顶层块删除 ============================

bool removeTopLevelBlock(std::string &content, const std::string &key)
{
    std::vector<ContentLine> lines;
    splitLines(content, lines);
    std::string out;
    out.reserve(content.size());
    bool removing = false, removed = false;
    for(const ContentLine &cl : lines)
    {
        if(!removing)
        {
            if(!cl.blank && cl.indent == 0 && cl.text.size() > key.size() && cl.text.compare(0, key.size(), key) == 0
               && cl.text[key.size()] == ':')
            {
                removing = true; //命中顶层键行：跳过它和后续缩进行/空行
                removed = true;
                continue;
            }
            out += cl.text;
            out += '\n';
        }
        else
        {
            //删除中：遇到下一个顶格非空行恢复输出
            if(!cl.blank && cl.indent == 0)
            {
                removing = false;
                out += cl.text;
                out += '\n';
            }
        }
    }
    if(!removed)
        return false;
    content = std::move(out);
    return true;
}

// ============================ 节点改写决策 ============================

SourceNodeRewrite computeNodeRewrite(const SourceConfig &sc, const std::string &server, bool has_explicit_sni)
{
    SourceNodeRewrite result;
    std::string orig = trimBoth(server);
    if(orig.empty() || isIPLiteral(orig) || sc.hosts.empty())
        return result;
    std::string target = resolveSourceHostsChain(sc.hosts, orig);
    if(target.empty() || target == orig)
        return result;
    result.changed = true;
    result.new_server = target;
    if(!has_explicit_sni)
        result.sni_value = orig; //回填原 server 域名
    return result;
}

// ============================ 多订阅选择 ============================

void selectMergeSource(const std::map<int, SourceConfig> &source_configs, const SourceConfig *&hosts_source,
                       const SourceConfig *&dns_source, int &hosts_dup, int &dns_dup)
{
    hosts_source = nullptr;
    dns_source = nullptr;
    hosts_dup = 0;
    dns_dup = 0;
    for(const auto &entry : source_configs) //map 按 groupID 升序 = 订阅顺序
    {
        const SourceConfig &sc = entry.second;
        if(sc.has_hosts)
        {
            if(!hosts_source)
                hosts_source = &sc;
            else
                hosts_dup++;
        }
        if(sc.has_dns)
        {
            if(!dns_source)
                dns_source = &sc;
            else
                dns_dup++;
        }
    }
}

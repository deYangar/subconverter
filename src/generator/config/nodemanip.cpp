#include <string>
#include <vector>
#include <iostream>
#include <algorithm>

#include "handler/settings.h"
#include "handler/webget.h"
#include "parser/config/proxy.h"
#include "parser/config/sourceproxy.h"
#include "parser/infoparser.h"
#include "parser/subparser.h"
#include "script/script_quickjs.h"
#include "utils/file_extra.h"
#include "utils/logger.h"
#include "utils/map_extra.h"
#include "utils/network.h"
#include "utils/regexp.h"
#include "utils/urlencode.h"
#include "nodemanip.h"
#include "subexport.h"

extern Settings global;

bool applyMatcher(const std::string &rule, std::string &real_rule, const Proxy &node);

int explodeConf(const std::string &filepath, std::vector<Proxy> &nodes)
{
    return explodeConfContent(fileGet(filepath), nodes);
}

void copyNodes(std::vector<Proxy> &source, std::vector<Proxy> &dest)
{
    std::move(source.begin(), source.end(), std::back_inserter(dest));
}

//源订阅 hosts / dns 透传入口：切块保存（导出侧整段代入）+ 改写本次解析出的节点。
//仅对 Clash/mihomo 配置生效（沿用 explodeSub 的判定）；开关关闭或容器未接时行为与原来完全一致。
static void applySourceConfig(const std::string &content, std::vector<Proxy> &nodes, int groupID, parse_settings &parse_set)
{
    if(!parse_set.apply_source_hosts || parse_set.source_configs == nullptr)
        return;
    if(!regFind(content, "\"?(Proxy|proxies)\"?:"))
        return;
    SourceConfig sc;
    if(!extractSourceConfig(content, sc))
        return;
    (*parse_set.source_configs)[groupID] = sc;
    int changed = applySourceHostsToNodes(sc, nodes);
    if(changed > 0)
        writeLog(0, "Applied source hosts mapping to " + std::to_string(changed) + " node(s).", LOG_LEVEL_INFO);
    else
        writeLog(0, "Found source hosts/dns section (" + std::to_string(sc.hosts.size()) + " host entries, dns " + (sc.has_dns ? "present" : "absent") + "), no node matched.", LOG_LEVEL_INFO);
}

int addNodes(std::string link, std::vector<Proxy> &allNodes, int groupID, parse_settings &parse_set)
{
    std::string &proxy = *parse_set.proxy, &subInfo = *parse_set.sub_info;
    string_array &exclude_remarks = *parse_set.exclude_remarks;
    string_array &include_remarks = *parse_set.include_remarks;
    RegexMatchConfigs &stream_rules = *parse_set.stream_rules;
    RegexMatchConfigs &time_rules = *parse_set.time_rules;
    string_icase_map *request_headers = parse_set.request_header;
    bool &authorized = parse_set.authorized;

    ConfType linkType = ConfType::Unknow;
    std::vector<Proxy> nodes;
    Proxy node;
    std::string strSub, extra_headers, custom_group;

    // TODO: replace with startsWith if appropriate
    link = replaceAllDistinct(link, "\"", "");

    /// script:filepath,arg1,arg2,...
    if(authorized) script_safe_runner(parse_set.js_runtime, parse_set.js_context, [&](qjs::Context &ctx)
    {
        if(startsWith(link, "script:")) /// process subscription with script
        {
            writeLog(0, "Found script link. Start running...", LOG_LEVEL_INFO);
            string_array args = split(link.substr(7), ",");
            if(args.size() >= 1)
            {
                std::string script = fileGet(args[0], false);
                try
                {
                    ctx.eval(script);
                    args.erase(args.begin()); /// remove script path
                    auto parse = (std::function<std::string(const std::string&, const string_array&)>) ctx.eval("parse");
                    switch(args.size())
                    {
                    case 0:
                        link = parse("", string_array());
                        break;
                    case 1:
                        link = parse(args[0], string_array());
                        break;
                    default:
                        {
                            std::string first = args[0];
                            args.erase(args.begin());
                            link = parse(first, args);
                            break;
                        }
                    }
                }
                catch(qjs::exception)
                {
                    script_print_stack(ctx);
                }
            }
        }
    }, global.scriptCleanContext);
            /*
            duk_context *ctx = duktape_init();
            defer(duk_destroy_heap(ctx);)
            duktape_peval(ctx, script);
            duk_get_global_string(ctx, "parse");
            for(size_t i = 1; i < args.size(); i++)
                duk_push_string(ctx, trim(args[i]).c_str());
            if(duk_pcall(ctx, args.size() - 1) == 0)
                link = duktape_get_res_str(ctx);
            else
            {
                writeLog(0, "Error when trying to evaluate script:\n" + duktape_get_err_stack(ctx), LOG_LEVEL_ERROR);
                duk_pop(ctx); /// pop err
            }
            */

    /// tag:group_name,link
    if(startsWith(link, "tag:"))
    {
        string_size pos = link.find(",");
        if(pos != link.npos)
        {
            custom_group = link.substr(4, pos - 4);
            link.erase(0, pos + 1);
        }
    }

    if(link == "nullnode")
    {
        node.GroupId = 0;
        writeLog(0, "Adding node placeholder...");
        allNodes.emplace_back(std::move(node));
        return 0;
    }

    writeLog(LOG_TYPE_INFO, "Received Link.");
    if(startsWith(link, "https://t.me/socks") || startsWith(link, "tg://socks"))
        linkType = ConfType::SOCKS;
    else if(startsWith(link, "https://t.me/http") || startsWith(link, "tg://http"))
        linkType = ConfType::HTTP;
    else if(isLink(link) || startsWith(link, "surge:///install-config"))
        linkType = ConfType::SUB;
    else if(startsWith(link, "Netch://"))
        linkType = ConfType::Netch;
    else if(fileExist(link))
        linkType = ConfType::Local;

    switch(linkType)
    {
    case ConfType::SUB:
        writeLog(LOG_TYPE_INFO, "Downloading subscription data...");
        if(startsWith(link, "surge:///install-config")) //surge config link
            link = urlDecode(getUrlArg(link, "url"));
        strSub = webGet(link, proxy, global.cacheSubscription, &extra_headers, request_headers);
        /*
        if(strSub.size() == 0)
        {
            //try to get it again with system proxy
            writeLog(LOG_TYPE_WARN, "Cannot download subscription directly. Using system proxy.");
            strProxy = getSystemProxy();
            if(strProxy != "")
            {
                strSub = webGet(link, strProxy);
            }
            else
                writeLog(LOG_TYPE_WARN, "No system proxy is set. Skipping.");
        }
        */
        if(!strSub.empty())
        {
            writeLog(LOG_TYPE_INFO, "Parsing subscription data...");
            if(explodeConfContent(strSub, nodes) == 0)
            {
                writeLog(LOG_TYPE_ERROR, "Invalid subscription: '" + link + "'!");
                return -1;
            }
            applySourceConfig(strSub, nodes, groupID, parse_set);
            if(startsWith(strSub, "ssd://"))
            {
                getSubInfoFromSSD(strSub, subInfo);
            }
            else
            {
                if(!getSubInfoFromHeader(extra_headers, subInfo))
                    getSubInfoFromNodes(nodes, stream_rules, time_rules, subInfo);
            }
            filterNodes(nodes, exclude_remarks, include_remarks, groupID);
            for(Proxy &x : nodes)
            {
                x.GroupId = groupID;
                if(custom_group.size())
                    x.Group = custom_group;
            }
            copyNodes(nodes, allNodes);
        }
        else
        {
            writeLog(LOG_TYPE_ERROR, "Cannot download subscription data.");
            return -1;
        }
        break;
    case ConfType::Local:
        if(!authorized)
            return -1;
        writeLog(LOG_TYPE_INFO, "Parsing configuration file data...");
        if(explodeConf(link, nodes) == 0)
        {
            writeLog(LOG_TYPE_ERROR, "Invalid configuration file!");
            return -1;
        }
        applySourceConfig(fileGet(link), nodes, groupID, parse_set);
        if(startsWith(strSub, "ssd://"))
        {
            getSubInfoFromSSD(strSub, subInfo);
        }
        else
        {
            getSubInfoFromNodes(nodes, stream_rules, time_rules, subInfo);
        }
        filterNodes(nodes, exclude_remarks, include_remarks, groupID);
        for(Proxy &x : nodes)
        {
            x.GroupId = groupID;
            if(!custom_group.empty())
                x.Group = custom_group;
        }
        copyNodes(nodes, allNodes);
        break;
    default:
        explode(link, node);
        if(node.Type == ProxyType::Unknown)
        {
            writeLog(LOG_TYPE_ERROR, "No valid link found.");
            return -1;
        }
        node.GroupId = groupID;
        if(!custom_group.empty())
            node.Group = custom_group;
        allNodes.emplace_back(std::move(node));
    }
    return 0;
}

bool chkIgnore(const Proxy &node, string_array &exclude_remarks, string_array &include_remarks)
{
    bool excluded = false, included = false;
    //std::string remarks = UTF8ToACP(node.remarks);
    //std::string remarks = node.remarks;
    //writeLog(LOG_TYPE_INFO, "Comparing exclude remarks...");
    excluded = std::any_of(exclude_remarks.cbegin(), exclude_remarks.cend(), [&node](const auto &x)
    {
        std::string real_rule;
        if(applyMatcher(x, real_rule, node))
        {
            if(real_rule.empty()) return true;
            return regFind(node.Remark, real_rule);
        }
        else
            return false;
    });
    if(include_remarks.size() != 0)
    {
        //writeLog(LOG_TYPE_INFO, "Comparing include remarks...");
        included = std::any_of(include_remarks.cbegin(), include_remarks.cend(), [&node](const auto &x)
        {
            std::string real_rule;
            if(applyMatcher(x, real_rule, node))
            {
                if(real_rule.empty()) return true;
                return regFind(node.Remark, real_rule);
            }
            else
                return false;
        });
    }
    else
    {
        included = true;
    }

    return excluded || !included;
}

void filterNodes(std::vector<Proxy> &nodes, string_array &exclude_remarks, string_array &include_remarks, int groupID)
{
    int node_index = 0;
    std::vector<Proxy>::iterator iter = nodes.begin();
    while(iter != nodes.end())
    {
        if(chkIgnore(*iter, exclude_remarks, include_remarks))
        {
            writeLog(LOG_TYPE_INFO, "Node  " + iter->Group + " - " + iter->Remark + "  has been ignored and will not be added.");
            nodes.erase(iter);
        }
        else
        {
            writeLog(LOG_TYPE_INFO, "Node  " + iter->Group + " - " + iter->Remark + "  has been added.");
            iter->Id = node_index;
            iter->GroupId = groupID;
            ++node_index;
            ++iter;
        }
    }
    /*
    std::vector<std::unique_ptr<pcre2_code, decltype(&pcre2_code_free)>> exclude_patterns, include_patterns;
    std::vector<std::unique_ptr<pcre2_match_data, decltype(&pcre2_match_data_free)>> exclude_match_data, include_match_data;
    unsigned int i = 0;
    PCRE2_SIZE erroroffset;
    int errornumber, rc;

    for(i = 0; i < exclude_remarks.size(); i++)
    {
        std::unique_ptr<pcre2_code, decltype(&pcre2_code_free)> pattern(pcre2_compile(reinterpret_cast<const unsigned char*>(exclude_remarks[i].c_str()), exclude_remarks[i].size(), PCRE2_UTF | PCRE2_MULTILINE | PCRE2_ALT_BSUX, &errornumber, &erroroffset, NULL), &pcre2_code_free);
        if(!pattern)
            return;
        exclude_patterns.emplace_back(std::move(pattern));
        pcre2_jit_compile(exclude_patterns[i].get(), 0);
        std::unique_ptr<pcre2_match_data, decltype(&pcre2_match_data_free)> match_data(pcre2_match_data_create_from_pattern(exclude_patterns[i].get(), NULL), &pcre2_match_data_free);
        exclude_match_data.emplace_back(std::move(match_data));
    }
    for(i = 0; i < include_remarks.size(); i++)
    {
        std::unique_ptr<pcre2_code, decltype(&pcre2_code_free)> pattern(pcre2_compile(reinterpret_cast<const unsigned char*>(include_remarks[i].c_str()), include_remarks[i].size(), PCRE2_UTF | PCRE2_MULTILINE | PCRE2_ALT_BSUX, &errornumber, &erroroffset, NULL), &pcre2_code_free);
        if(!pattern)
            return;
        include_patterns.emplace_back(std::move(pattern));
        pcre2_jit_compile(include_patterns[i].get(), 0);
        std::unique_ptr<pcre2_match_data, decltype(&pcre2_match_data_free)> match_data(pcre2_match_data_create_from_pattern(include_patterns[i].get(), NULL), &pcre2_match_data_free);
        include_match_data.emplace_back(std::move(match_data));
    }
    writeLog(LOG_TYPE_INFO, "Filter started.");
    while(iter != nodes.end())
    {
        bool excluded = false, included = false;
        for(i = 0; i < exclude_patterns.size(); i++)
        {
            rc = pcre2_match(exclude_patterns[i].get(), reinterpret_cast<const unsigned char*>(iter->remarks.c_str()), iter->remarks.size(), 0, 0, exclude_match_data[i].get(), NULL);
            if (rc < 0)
            {
                switch(rc)
                {
                case PCRE2_ERROR_NOMATCH:
                    break;
                default:
                    return;
                }
            }
            else
                excluded = true;
        }
        if(include_patterns.size() > 0)
            for(i = 0; i < include_patterns.size(); i++)
            {
                rc = pcre2_match(include_patterns[i].get(), reinterpret_cast<const unsigned char*>(iter->remarks.c_str()), iter->remarks.size(), 0, 0, include_match_data[i].get(), NULL);
                if (rc < 0)
                {
                    switch(rc)
                    {
                    case PCRE2_ERROR_NOMATCH:
                        break;
                    default:
                        return;
                    }
                }
                else
                    included = true;
            }
        else
            included = true;
        if(excluded || !included)
        {
            writeLog(LOG_TYPE_INFO, "Node  " + iter->group + " - " + iter->remarks + "  has been ignored and will not be added.");
            nodes.erase(iter);
        }
        else
        {
            writeLog(LOG_TYPE_INFO, "Node  " + iter->group + " - " + iter->remarks + "  has been added.");
            iter->id = node_index;
            iter->groupID = groupID;
            ++node_index;
            ++iter;
        }
    }
    */
    writeLog(LOG_TYPE_INFO, "Filter done.");
}

void nodeRename(Proxy &node, const RegexMatchConfigs &rename_array, extra_settings &ext)
{
    std::string &remark = node.Remark, original_remark = node.Remark, returned_remark, real_rule;

    for(const RegexMatchConfig &x : rename_array)
    {
        if(!x.Script.empty() && ext.authorized)
        {
            script_safe_runner(ext.js_runtime, ext.js_context, [&](qjs::Context &ctx)
            {
                std::string script = x.Script;
                if(startsWith(script, "path:"))
                    script = fileGet(script.substr(5), true);
                try
                {
                    ctx.eval(script);
                    auto rename = (std::function<std::string(const Proxy&)>) ctx.eval("rename");
                    returned_remark = rename(node);
                    if(!returned_remark.empty())
                        remark = returned_remark;
                }
                catch (qjs::exception)
                {
                    script_print_stack(ctx);
                }
            }, global.scriptCleanContext);
            continue;
        }
        if(applyMatcher(x.Match, real_rule, node) && real_rule.size())
            remark = regReplace(remark, real_rule, x.Replace);
    }
    if(remark.empty())
        remark = original_remark;
    return;
}

namespace
{
    struct EmojiRange { uint32_t first, last; };

    //节点名开头可以当作旧图标剥掉的基础字符的码点范围。
    //内容 = emoji 基础字符（Unicode Extended_Pictographic 属性）+ 区域指示符（旗帜）
    //     + 杂项符号 U+2600-26FF + 装饰符号 U+2700-27BF + 杂项符号与箭头 U+2B00-2BFF。
    //© ® ™ 不在其中：它们只有后面跟着变体选择符时才是 emoji，由调用处单独处理。
    const EmojiRange kEmojiBaseRanges[] = {
        {0x0203C, 0x0203C},
        {0x02049, 0x02049},
        {0x02139, 0x02139},
        {0x02194, 0x02199},
        {0x021A9, 0x021AA},
        {0x0231A, 0x0231B},
        {0x02328, 0x02328},
        {0x023CF, 0x023CF},
        {0x023E9, 0x023F3},
        {0x023F8, 0x023FA},
        {0x024C2, 0x024C2},
        {0x025AA, 0x025AB},
        {0x025B6, 0x025B6},
        {0x025C0, 0x025C0},
        {0x025FB, 0x025FE},
        {0x02600, 0x027BF},
        {0x02934, 0x02935},
        {0x02B00, 0x02BFF},
        {0x03030, 0x03030},
        {0x0303D, 0x0303D},
        {0x03297, 0x03297},
        {0x03299, 0x03299},
        {0x1F004, 0x1F004},
        {0x1F02C, 0x1F02F},
        {0x1F094, 0x1F09F},
        {0x1F0AF, 0x1F0B0},
        {0x1F0C0, 0x1F0C0},
        {0x1F0CF, 0x1F0D0},
        {0x1F0F6, 0x1F0FF},
        {0x1F170, 0x1F171},
        {0x1F17E, 0x1F17F},
        {0x1F18E, 0x1F18E},
        {0x1F191, 0x1F19A},
        {0x1F1AF, 0x1F1FF},
        {0x1F201, 0x1F20F},
        {0x1F21A, 0x1F21A},
        {0x1F22F, 0x1F22F},
        {0x1F232, 0x1F23A},
        {0x1F23C, 0x1F23F},
        {0x1F249, 0x1F25F},
        {0x1F266, 0x1F321},
        {0x1F324, 0x1F393},
        {0x1F396, 0x1F397},
        {0x1F399, 0x1F39B},
        {0x1F39E, 0x1F3F0},
        {0x1F3F3, 0x1F3F5},
        {0x1F3F7, 0x1F3FA},
        {0x1F400, 0x1F4FD},
        {0x1F4FF, 0x1F53D},
        {0x1F549, 0x1F54E},
        {0x1F550, 0x1F567},
        {0x1F56F, 0x1F570},
        {0x1F573, 0x1F57A},
        {0x1F587, 0x1F587},
        {0x1F58A, 0x1F58D},
        {0x1F590, 0x1F590},
        {0x1F595, 0x1F596},
        {0x1F5A4, 0x1F5A5},
        {0x1F5A8, 0x1F5A8},
        {0x1F5B1, 0x1F5B2},
        {0x1F5BC, 0x1F5BC},
        {0x1F5C2, 0x1F5C4},
        {0x1F5D1, 0x1F5D3},
        {0x1F5DC, 0x1F5DE},
        {0x1F5E1, 0x1F5E1},
        {0x1F5E3, 0x1F5E3},
        {0x1F5E8, 0x1F5E8},
        {0x1F5EF, 0x1F5EF},
        {0x1F5F3, 0x1F5F3},
        {0x1F5FA, 0x1F64F},
        {0x1F680, 0x1F6C5},
        {0x1F6CB, 0x1F6D2},
        {0x1F6D5, 0x1F6E5},
        {0x1F6E9, 0x1F6E9},
        {0x1F6EB, 0x1F6F0},
        {0x1F6F3, 0x1F6FF},
        {0x1F7DC, 0x1F7F0},
        {0x1F80C, 0x1F80F},
        {0x1F848, 0x1F84F},
        {0x1F85A, 0x1F85F},
        {0x1F888, 0x1F88F},
        {0x1F8AE, 0x1F8AF},
        {0x1F8BC, 0x1F8BF},
        {0x1F8C2, 0x1F8CF},
        {0x1F8D9, 0x1F8FF},
        {0x1F90C, 0x1F93A},
        {0x1F93C, 0x1F945},
        {0x1F947, 0x1F9FF},
        {0x1FA58, 0x1FA5F},
        {0x1FA6E, 0x1FAFF},
        {0x1FC00, 0x1FFFD},
    };

    //范围表按起点升序，二分查找
    bool inEmojiBase(uint32_t cp)
    {
        size_t lo = 0, hi = sizeof(kEmojiBaseRanges) / sizeof(kEmojiBaseRanges[0]);
        while(lo < hi)
        {
            size_t mid = lo + (hi - lo) / 2;
            if(cp < kEmojiBaseRanges[mid].first)
                hi = mid;
            else if(cp > kEmojiBaseRanges[mid].last)
                lo = mid + 1;
            else
                return true;
        }
        return false;
    }

    //跟在基础字符后面的修饰、连接字符：变体选择符、零宽连接符、键帽、肤色、标签字符
    bool isEmojiExtend(uint32_t cp)
    {
        return cp == 0xFE0E || cp == 0xFE0F || cp == 0x200D || cp == 0x20E3 ||
               (cp >= 0x1F3FB && cp <= 0x1F3FF) || (cp >= 0xE0020 && cp <= 0xE007F);
    }

    //解码 src[pos] 起的一个 UTF-8 字符；越界或非法序列返回 false
    bool decodeUtf8(const std::string &src, size_t pos, uint32_t &cp, size_t &len)
    {
        if(pos >= src.size())
            return false;
        unsigned char c0 = (unsigned char)src[pos];
        if(c0 < 0x80)
        {
            cp = c0;
            len = 1;
            return true;
        }
        size_t n;
        uint32_t v;
        if((c0 & 0xE0) == 0xC0) { n = 2; v = c0 & 0x1F; }
        else if((c0 & 0xF0) == 0xE0) { n = 3; v = c0 & 0x0F; }
        else if((c0 & 0xF8) == 0xF0) { n = 4; v = c0 & 0x07; }
        else
            return false;
        if(pos + n > src.size())
            return false;
        for(size_t i = 1; i < n; i++)
        {
            unsigned char c = (unsigned char)src[pos + i];
            if((c & 0xC0) != 0x80)
                return false;
            v = (v << 6) | (c & 0x3F);
        }
        if((n == 2 && v < 0x80) || (n == 3 && v < 0x800) || (n == 4 && v < 0x10000))
            return false;
        if(v > 0x10FFFF || (v >= 0xD800 && v <= 0xDFFF))
            return false;
        cp = v;
        len = n;
        return true;
    }

    //src[pos] 起是不是键帽序列的后半段：(变体选择符)? 键帽符。是则返回长度，否则 0
    size_t keycapLength(const std::string &src, size_t pos)
    {
        uint32_t cp, next;
        size_t len, next_len;
        if(!decodeUtf8(src, pos, cp, len))
            return 0;
        if(cp == 0x20E3)
            return len;
        if(cp == 0xFE0F && decodeUtf8(src, pos + len, next, next_len) && next == 0x20E3)
            return len + next_len;
        return 0;
    }

    //名字开头可以当作旧图标剥掉的字节数
    size_t leadingEmojiLength(const std::string &text)
    {
        size_t pos = 0, len;
        uint32_t cp;
        while(decodeUtf8(text, pos, cp, len))
        {
            if(cp == 0xA9 || cp == 0xAE || cp == 0x2122)
            {
                //© ® ™ 只有后面跟着变体选择符时才是图标
                uint32_t next;
                size_t next_len;
                if(!decodeUtf8(text, pos + len, next, next_len) || next != 0xFE0F)
                    break;
                pos += len + next_len;
            }
            else if(inEmojiBase(cp))
                pos += len;
            else if(cp == '#' || cp == '*' || (cp >= '0' && cp <= '9'))
            {
                size_t cap = keycapLength(text, pos + len);
                if(cap == 0)
                    break;
                pos += len + cap;
            }
            else
                break;
            //吃掉后面的修饰、连接字符
            while(decodeUtf8(text, pos, cp, len) && isEmojiExtend(cp))
                pos += len;
        }
        return pos;
    }
}

std::string removeEmoji(const std::string &orig_remark)
{
    size_t prefix = leadingEmojiLength(orig_remark);
    //没有图标，或整个名字都是图标：原样返回，和原逻辑一致
    if(prefix == 0 || prefix == orig_remark.size())
        return orig_remark;
    return orig_remark.substr(prefix);
}

std::string addEmoji(const Proxy &node, const RegexMatchConfigs &emoji_array, extra_settings &ext)
{
    std::string real_rule, ret;

    for(const RegexMatchConfig &x : emoji_array)
    {
        if(!x.Script.empty() && ext.authorized)
        {
            std::string result;
            script_safe_runner(ext.js_runtime, ext.js_context, [&](qjs::Context &ctx)
            {
                std::string script = x.Script;
                if(startsWith(script, "path:"))
                    script = fileGet(script.substr(5), true);
                try
                {
                    ctx.eval(script);
                    auto getEmoji = (std::function<std::string(const Proxy&)>) ctx.eval("getEmoji");
                    ret = getEmoji(node);
                    if(!ret.empty())
                        result = ret + " " + node.Remark;
                }
                catch (qjs::exception)
                {
                    script_print_stack(ctx);
                }
            }, global.scriptCleanContext);
            if(!result.empty())
                return result;
            continue;
        }
        if(x.Replace.empty())
            continue;
        if(applyMatcher(x.Match, real_rule, node) && real_rule.size() && regFind(node.Remark, real_rule))
            return x.Replace + " " + node.Remark;
    }
    return node.Remark;
}

void preprocessNodes(std::vector<Proxy> &nodes, extra_settings &ext)
{
    std::for_each(nodes.begin(), nodes.end(), [&ext](Proxy &x)
    {
        if(ext.remove_emoji)
            x.Remark = trim(removeEmoji(trim(x.Remark)));

        nodeRename(x, ext.rename_array, ext);

        if(ext.add_emoji)
            x.Remark = addEmoji(x, ext.emoji_array, ext);
    });

    if(ext.sort_flag)
    {
        bool failed = true;
        if(ext.sort_script.size() && ext.authorized)
        {
            std::string script = ext.sort_script;
            if(startsWith(script, "path:"))
                script = fileGet(script.substr(5), false);
            script_safe_runner(ext.js_runtime, ext.js_context, [&](qjs::Context &ctx)
            {
                try
                {
                    ctx.eval(script);
                    auto compare = (std::function<int(const Proxy&, const Proxy&)>) ctx.eval("compare");
                    auto comparer = [&](const Proxy &a, const Proxy &b)
                    {
                        if(a.Type == ProxyType::Unknown)
                            return 1;
                        if(b.Type == ProxyType::Unknown)
                            return 0;
                        return compare(a, b);
                    };
                    std::stable_sort(nodes.begin(), nodes.end(), comparer);
                    failed = false;
                }
                catch(qjs::exception)
                {
                    script_print_stack(ctx);
                }
            }, global.scriptCleanContext);
        }
        if(failed) std::stable_sort(nodes.begin(), nodes.end(), [](const Proxy &a, const Proxy &b)
        {
            return a.Remark < b.Remark;
        });
    }
}

#ifndef FETCH_UA_H_INCLUDED
#define FETCH_UA_H_INCLUDED

#include <string>

#include "utils/map_extra.h"

//两类外呼 UA 相互独立：
//  订阅 UA：拉订阅源（/sub?ua= 或全局 request_user_agent）
//  规则 UA：拉规则/远程配置/模板/脚本（/sub?rule_ua= > 全局 request_rule_user_agent > 订阅 UA）

//规则 UA 的请求作用域（thread_local）：规则下载可能发生在请求处理链的任意深度，
//析构时恢复上一层的值，嵌套调用（getProfile -> subconverter）互不泄漏
inline thread_local std::string thread_rule_ua;

class RuleUAScope
{
public:
    explicit RuleUAScope(std::string ua) : previous(thread_rule_ua)
    {
        thread_rule_ua = std::move(ua);
    }
    ~RuleUAScope() { thread_rule_ua = std::move(previous); }
    RuleUAScope(const RuleUAScope &) = delete;
    RuleUAScope &operator=(const RuleUAScope &) = delete;

private:
    std::string previous;
};

inline std::string resolveRuleUA(const std::string &scope_ua, const std::string &global_rule_ua, const std::string &global_sub_ua)
{
    if(!scope_ua.empty())
        return scope_ua;
    //全局规则 UA 留空 = 沿用订阅 UA
    return global_rule_ua.empty() ? global_sub_ua : global_rule_ua;
}

//请求头自带 User-Agent 则以其为准，否则用订阅 UA（webGet 的缺省行为）
inline std::string resolveUserAgent(const string_icase_map *request_headers, const std::string &global_sub_ua)
{
    if(request_headers)
    {
        auto iter = request_headers->find("User-Agent");
        if(iter != request_headers->end())
            return iter->second;
    }
    return global_sub_ua;
}

//缓存键种子：同一地址对不同 UA 可能返回不同内容，缓存不能跨 UA 串用
inline std::string cacheKeySeed(const std::string &url, const string_icase_map *request_headers, const std::string &global_sub_ua)
{
    return url + "\n" + resolveUserAgent(request_headers, global_sub_ua);
}

#endif // FETCH_UA_H_INCLUDED

// fetch_ua 纯逻辑单测。MSVC 单编命令（工作站，无其它依赖）：
//   cl /nologo /utf-8 /EHsc /std:c++20 /W4 /I src tests/fetch_ua_test.cpp
#include "handler/fetch_ua.h"

#include <cstdio>
#include <iostream>
#include <stdexcept>
#include <string>
#include <thread>

#ifdef _WIN32
#include <windows.h>
#endif

static int g_pass = 0, g_fail = 0;

#define CHECK(cond)                                                                                     \
    do                                                                                                  \
    {                                                                                                   \
        if(cond)                                                                                        \
            g_pass++;                                                                                   \
        else                                                                                            \
        {                                                                                               \
            g_fail++;                                                                                   \
            std::cout << "  [FAIL] " << __func__ << " line " << __LINE__ << ": " << #cond << std::endl; \
        }                                                                                               \
    } while(0)

static void rule_ua_falls_back_to_subscription_ua()
{
    CHECK(resolveRuleUA("", "", "sub/1") == "sub/1");
    CHECK(resolveRuleUA("", "global-rule/1", "sub/1") == "global-rule/1");
    CHECK(resolveRuleUA("scope/1", "global-rule/1", "sub/1") == "scope/1");
    CHECK(resolveRuleUA("scope/1", "", "sub/1") == "scope/1");
}

static void header_ua_wins_and_is_case_insensitive()
{
    CHECK(resolveUserAgent(nullptr, "sub/1") == "sub/1");
    string_icase_map none{{"Accept", "*/*"}};
    CHECK(resolveUserAgent(&none, "sub/1") == "sub/1");
    string_icase_map lower{{"user-agent", "custom/1"}};
    CHECK(resolveUserAgent(&lower, "sub/1") == "custom/1");
    string_icase_map mixed{{"User-Agent", "custom/2"}};
    CHECK(resolveUserAgent(&mixed, "sub/1") == "custom/2");
}

static void cache_seed_separates_ua_but_keeps_same_ua_stable()
{
    string_icase_map a{{"User-Agent", "Rule/1"}}, b{{"User-Agent", "Sub/1"}};
    CHECK(cacheKeySeed("http://x/r", &a, "sub/1") != cacheKeySeed("http://x/r", &b, "sub/1"));
    CHECK(cacheKeySeed("http://x/r", &a, "sub/1") == cacheKeySeed("http://x/r", &a, "other/9"));
    //不带请求头 = 用订阅 UA，与显式写成订阅 UA 的头应命中同一份缓存
    string_icase_map same{{"User-Agent", "sub/1"}};
    CHECK(cacheKeySeed("http://x/r", nullptr, "sub/1") == cacheKeySeed("http://x/r", &same, "sub/1"));
    CHECK(cacheKeySeed("http://x/a", &a, "sub/1") != cacheKeySeed("http://x/b", &a, "sub/1"));
}

static void scope_nests_and_restores()
{
    CHECK(thread_rule_ua.empty());
    {
        RuleUAScope outer("outer/1");
        CHECK(resolveRuleUA(thread_rule_ua, "global/1", "sub/1") == "outer/1");
        {
            RuleUAScope inner("inner/1");
            CHECK(thread_rule_ua == "inner/1");
        }
        CHECK(thread_rule_ua == "outer/1");
        //内层传空规则 UA = 回退全局，不应继承外层
        {
            RuleUAScope blank("");
            CHECK(resolveRuleUA(thread_rule_ua, "global/1", "sub/1") == "global/1");
        }
        CHECK(thread_rule_ua == "outer/1");
    }
    CHECK(thread_rule_ua.empty());
}

static void scope_restores_on_exception()
{
    RuleUAScope outer("outer/1");
    try
    {
        RuleUAScope inner("inner/1");
        throw std::runtime_error("boom");
    }
    catch(const std::runtime_error &)
    {
    }
    CHECK(thread_rule_ua == "outer/1");
}

static void scope_is_thread_local()
{
    //异步线程默认看不到派发线程的作用域：规则 UA 必须在派发线程上取值再带进去
    std::string seen;
    RuleUAScope outer("outer/1");
    std::thread worker([&seen]() { seen = thread_rule_ua; });
    worker.join();
    CHECK(seen.empty());
    CHECK(thread_rule_ua == "outer/1");
}

int main()
{
#ifdef _WIN32
    SetConsoleOutputCP(CP_UTF8);
#endif
    rule_ua_falls_back_to_subscription_ua();
    header_ua_wins_and_is_case_insensitive();
    cache_seed_separates_ua_but_keeps_same_ua_stable();
    scope_nests_and_restores();
    scope_restores_on_exception();
    scope_is_thread_local();
    std::cout << "fetch_ua_test: " << g_pass << " passed, " << g_fail << " failed" << std::endl;
    return g_fail ? 1 : 0;
}

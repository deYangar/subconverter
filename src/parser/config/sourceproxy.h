#ifndef SOURCEPROXY_H_INCLUDED
#define SOURCEPROXY_H_INCLUDED

// 源订阅 hosts 透传的节点侧应用：查对照表改 server、按协议回填 SNI。
// 抽成纯头让 nodemanip.cpp 与本地 harness（passthrough_plan_20261130/local_harness）共用同一段实现。

#include <string>
#include <vector>

#include "parser/config/proxy.h"
#include "parser/config/sourceconfig.h"
#include "utils/string.h"

//节点是否已显式写了 SNI（有则一个字不动；没有明确 SNI 概念的类型按「有」处理，不触发回填）
inline bool proxyHasExplicitSNI(const Proxy &x)
{
    switch(x.Type)
    {
    case ProxyType::VMess:
    case ProxyType::Trojan:
    case ProxyType::VLESS:
    case ProxyType::Hysteria:
    case ProxyType::Hysteria2:
    case ProxyType::TUIC:
        return !x.ServerName.empty();
    case ProxyType::AnyTLS:
        return !x.SNI.empty();
    case ProxyType::Shadowsocks:
        if(x.Plugin == "v2ray-plugin")
            //PluginOption 以 ';' 分隔（导出侧才转 '&'），getUrlArg 查不到，用子串判定
            return x.PluginOption.find("host=") != std::string::npos; //plugin-opts.host 即 SNI
        return true; //obfs 等无 TLS SNI 概念，不触发回填
    default:
        return true;
    }
}

//把原 server 域名回填成节点的 SNI（按协议写对应字段；原值不为空时不动）
inline void fillProxySNI(Proxy &x, const std::string &sni)
{
    switch(x.Type)
    {
    case ProxyType::VMess:
    case ProxyType::Trojan:
    case ProxyType::VLESS:
    case ProxyType::Hysteria:
    case ProxyType::Hysteria2:
    case ProxyType::TUIC:
        if(x.ServerName.empty())
            x.ServerName = sni;
        break;
    case ProxyType::AnyTLS:
        if(x.SNI.empty())
            x.SNI = sni;
        break;
    case ProxyType::Shadowsocks:
        //ss + v2ray-plugin(tls)：plugin-opts 没写 host 才回填（';' 分隔，不能用 getUrlArg 查）
        if(x.Plugin == "v2ray-plugin" && x.PluginOption.find("tls") != std::string::npos && x.PluginOption.find("host=") == std::string::npos)
            x.PluginOption += ";host=" + sni;
        break;
    default:
        break;
    }
}

//命中对照表的节点直接改 server（SNI 留原值），返回改写节点数
inline int applySourceHostsToNodes(const SourceConfig &sc, std::vector<Proxy> &nodes)
{
    int changed = 0;
    for(Proxy &x : nodes)
    {
        std::string orig = trim(x.Hostname);
        if(orig.empty() || isIPLiteral(orig))
            continue;
        SourceNodeRewrite rewrite = computeNodeRewrite(sc, orig, proxyHasExplicitSNI(x));
        if(!rewrite.changed)
            continue;
        if(!rewrite.sni_value.empty())
            fillProxySNI(x, rewrite.sni_value);
        x.Hostname = rewrite.new_server;
        changed++;
    }
    return changed;
}

#endif // SOURCEPROXY_H_INCLUDED

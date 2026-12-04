#ifndef MULTITHREAD_H_INCLUDED
#define MULTITHREAD_H_INCLUDED

#include <mutex>
#include <future>

#include <yaml-cpp/yaml.h>

#include "config/regmatch.h"
#include "utils/ini_reader/ini_reader.h"
#include "utils/string.h"

using guarded_mutex = std::lock_guard<std::mutex>;

RegexMatchConfigs safe_get_emojis();
RegexMatchConfigs safe_get_renames();
RegexMatchConfigs safe_get_streams();
RegexMatchConfigs safe_get_times();
YAML::Node safe_get_clash_base();
INIReader safe_get_mellow_base();
void safe_set_emojis(RegexMatchConfigs data);
void safe_set_renames(RegexMatchConfigs data);
void safe_set_streams(RegexMatchConfigs data);
void safe_set_times(RegexMatchConfigs data);
//rule_fetch：这次取的是否算规则类外呼（默认是）；订阅直出等订阅类取用要显式传 false，才会用订阅 UA
std::shared_future<std::string> fetchFileAsync(const std::string &path, const std::string &proxy, int cache_ttl, bool find_local = true, bool async = false, bool rule_fetch = true);
std::string fetchFile(const std::string &path, const std::string &proxy, int cache_ttl, bool find_local = true, bool rule_fetch = true);

#endif // MULTITHREAD_H_INCLUDED

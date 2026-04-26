#pragma once
#include <string>
#include <vector>
#include <stdexcept>

namespace cloudauth {

struct AzureAdConfig {
    std::string tenant_id;
    std::string client_id;
    std::string client_secret;
    std::string authority_url;
    std::string scope;
};

struct BmcConfig {
    std::string host;
    uint16_t    port{443};
    bool        verify_ssl{true};
    std::string ca_cert_path;
};

struct CacheConfig {
    size_t   max_entries{1024};
    uint32_t ttl_slack_seconds{30}; // expire tokens this many seconds early
};

struct AppConfig {
    AzureAdConfig azure;
    BmcConfig     bmc;
    CacheConfig   cache;
    uint16_t      proxy_port{8443};
    std::string   log_level{"info"};
};

AppConfig load_config(const std::string& path);

} // namespace cloudauth

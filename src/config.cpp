#include "config.h"
#include <fstream>
#include <sstream>
#include <nlohmann/json.hpp>

using json = nlohmann::json;

namespace cloudauth {

AppConfig load_config(const std::string& path) {
    std::ifstream f(path);
    if (!f.is_open())
        throw std::runtime_error("Cannot open config file: " + path);

    json j;
    f >> j;

    AppConfig cfg;

    auto& az = j.at("azure_ad");
    cfg.azure.tenant_id     = az.at("tenant_id").get<std::string>();
    cfg.azure.client_id     = az.at("client_id").get<std::string>();
    cfg.azure.client_secret = az.at("client_secret").get<std::string>();
    cfg.azure.authority_url = az.value("authority_url",
        "https://login.microsoftonline.com/" + cfg.azure.tenant_id);
    cfg.azure.scope = az.value("scope",
        "https://management.azure.com/.default");

    auto& bmc = j.at("bmc");
    cfg.bmc.host          = bmc.at("host").get<std::string>();
    cfg.bmc.port          = bmc.value("port", 443);
    cfg.bmc.verify_ssl    = bmc.value("verify_ssl", true);
    cfg.bmc.ca_cert_path  = bmc.value("ca_cert_path", "");

    if (j.contains("cache")) {
        auto& c = j.at("cache");
        cfg.cache.max_entries       = c.value("max_entries", 1024UL);
        cfg.cache.ttl_slack_seconds = c.value("ttl_slack_seconds", 30U);
    }

    cfg.proxy_port = j.value("proxy_port", 8443);
    cfg.log_level  = j.value("log_level", "info");

    return cfg;
}

} // namespace cloudauth

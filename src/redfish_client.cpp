#include "redfish_client.h"
#include <curl/curl.h>
#include <nlohmann/json.hpp>
#include <sstream>
#include <stdexcept>

using json = nlohmann::json;

namespace cloudauth {

static size_t write_cb(char* ptr, size_t size, size_t nmemb, void* userdata) {
    auto* buf = static_cast<std::string*>(userdata);
    buf->append(ptr, size * nmemb);
    return size * nmemb;
}

static size_t header_cb(char* buffer, size_t size, size_t nitems,
                         void* userdata) {
    auto* headers = static_cast<std::vector<std::string>*>(userdata);
    std::string line(buffer, size * nitems);
    headers->push_back(line);
    return size * nitems;
}

struct RedfishClient::CurlHandle {
    CURL* h{nullptr};
    CurlHandle()  { h = curl_easy_init(); }
    ~CurlHandle() { if (h) curl_easy_cleanup(h); }
};

RedfishClient::RedfishClient(const BmcConfig& cfg)
    : cfg_(cfg), curl_(std::make_unique<CurlHandle>()) {
    if (!curl_->h)
        throw std::runtime_error("Failed to initialize libcurl");
}

RedfishClient::~RedfishClient() = default;

std::string RedfishClient::build_url(const std::string& path) const {
    return "https://" + cfg_.host + ":" + std::to_string(cfg_.port) + path;
}

void RedfishClient::check_http_error(int code, const std::string& body) const {
    if (code < 400) return;
    std::string msg = "Redfish HTTP " + std::to_string(code);
    try {
        auto j = json::parse(body);
        if (j.contains("error") && j["error"].contains("message"))
            msg = j["error"]["message"].get<std::string>();
    } catch (...) {}
    throw RedfishError(msg, code);
}

std::string RedfishClient::post(const std::string& uri,
                                const std::string& json_body,
                                std::string* location_out,
                                std::string* x_auth_token_out) const {
    CURL* c = curl_->h;
    std::string response;
    std::vector<std::string> resp_headers;

    curl_easy_reset(c);
    curl_easy_setopt(c, CURLOPT_URL, build_url(uri).c_str());
    curl_easy_setopt(c, CURLOPT_POSTFIELDS, json_body.c_str());
    curl_easy_setopt(c, CURLOPT_WRITEFUNCTION, write_cb);
    curl_easy_setopt(c, CURLOPT_WRITEDATA, &response);
    curl_easy_setopt(c, CURLOPT_HEADERFUNCTION, header_cb);
    curl_easy_setopt(c, CURLOPT_HEADERDATA, &resp_headers);
    curl_easy_setopt(c, CURLOPT_TIMEOUT, 15L);
    curl_easy_setopt(c, CURLOPT_SSL_VERIFYPEER,
                     cfg_.verify_ssl ? 1L : 0L);

    if (!cfg_.ca_cert_path.empty())
        curl_easy_setopt(c, CURLOPT_CAINFO, cfg_.ca_cert_path.c_str());

    struct curl_slist* hdrs = nullptr;
    hdrs = curl_slist_append(hdrs, "Content-Type: application/json");
    hdrs = curl_slist_append(hdrs, "OData-Version: 4.0");
    curl_easy_setopt(c, CURLOPT_HTTPHEADER, hdrs);

    CURLcode res = curl_easy_perform(c);
    curl_slist_free_all(hdrs);

    if (res != CURLE_OK)
        throw RedfishError(std::string("Curl error: ") +
                           curl_easy_strerror(res));

    long http_code = 0;
    curl_easy_getinfo(c, CURLINFO_RESPONSE_CODE, &http_code);
    check_http_error(static_cast<int>(http_code), response);

    // Extract Location and X-Auth-Token from response headers
    for (const auto& h : resp_headers) {
        if (location_out) {
            auto pos = h.find("Location:");
            if (pos != std::string::npos)
                *location_out = h.substr(pos + 9,
                    h.find_last_not_of(" \r\n") - pos - 8);
        }
        if (x_auth_token_out) {
            auto pos = h.find("X-Auth-Token:");
            if (pos != std::string::npos)
                *x_auth_token_out = h.substr(pos + 13,
                    h.find_last_not_of(" \r\n") - pos - 12);
        }
    }

    return response;
}

std::string RedfishClient::get(const RedfishSession& session,
                                const std::string& uri) const {
    CURL* c = curl_->h;
    std::string response;

    curl_easy_reset(c);
    curl_easy_setopt(c, CURLOPT_URL, build_url(uri).c_str());
    curl_easy_setopt(c, CURLOPT_WRITEFUNCTION, write_cb);
    curl_easy_setopt(c, CURLOPT_WRITEDATA, &response);
    curl_easy_setopt(c, CURLOPT_TIMEOUT, 15L);
    curl_easy_setopt(c, CURLOPT_SSL_VERIFYPEER,
                     cfg_.verify_ssl ? 1L : 0L);

    std::string auth_header = "X-Auth-Token: " + session.auth_token;
    struct curl_slist* hdrs = nullptr;
    hdrs = curl_slist_append(hdrs, auth_header.c_str());
    hdrs = curl_slist_append(hdrs, "OData-Version: 4.0");
    curl_easy_setopt(c, CURLOPT_HTTPHEADER, hdrs);

    CURLcode res = curl_easy_perform(c);
    curl_slist_free_all(hdrs);

    if (res != CURLE_OK)
        throw RedfishError(std::string("Curl error: ") +
                           curl_easy_strerror(res));

    long http_code = 0;
    curl_easy_getinfo(c, CURLINFO_RESPONSE_CODE, &http_code);
    check_http_error(static_cast<int>(http_code), response);

    return response;
}

RedfishSession RedfishClient::create_session(const std::string& username,
                                             const std::string& azure_token) {
    json body;
    body["UserName"] = username;
    // Pass Azure AD bearer token as the password; BMC-side extension validates it
    body["Password"] = "Bearer " + azure_token;

    std::string location, x_auth_token;
    std::string resp_body = post("/redfish/v1/SessionService/Sessions",
                                  body.dump(), &location, &x_auth_token);

    auto j = json::parse(resp_body);

    RedfishSession session;
    session.session_id  = j.value("Id", "");
    session.auth_token  = x_auth_token.empty()
                              ? j.value("Token", "")
                              : x_auth_token;
    session.location    = location;
    return session;
}

void RedfishClient::delete_session(const RedfishSession& session) {
    CURL* c = curl_->h;

    std::string url = build_url(!session.location.empty()
        ? session.location
        : "/redfish/v1/SessionService/Sessions/" + session.session_id);

    curl_easy_reset(c);
    curl_easy_setopt(c, CURLOPT_URL, url.c_str());
    curl_easy_setopt(c, CURLOPT_CUSTOMREQUEST, "DELETE");
    curl_easy_setopt(c, CURLOPT_TIMEOUT, 10L);
    curl_easy_setopt(c, CURLOPT_SSL_VERIFYPEER,
                     cfg_.verify_ssl ? 1L : 0L);

    std::string auth_header = "X-Auth-Token: " + session.auth_token;
    struct curl_slist* hdrs = nullptr;
    hdrs = curl_slist_append(hdrs, auth_header.c_str());
    curl_easy_setopt(c, CURLOPT_HTTPHEADER, hdrs);

    curl_easy_perform(c);
    curl_slist_free_all(hdrs);
}

RedfishSystemInfo RedfishClient::get_system_info(const RedfishSession& session) {
    // Discover the first system URI from the Systems collection
    std::string coll = get(session, "/redfish/v1/Systems");
    auto jc = json::parse(coll);

    std::string sys_uri = "/redfish/v1/Systems/1"; // default fallback
    if (jc.contains("Members") && !jc["Members"].empty())
        sys_uri = jc["Members"][0].value("@odata.id", sys_uri);

    auto j = json::parse(get(session, sys_uri));

    RedfishSystemInfo info;
    info.system_id    = j.value("Id", "");
    info.manufacturer = j.value("Manufacturer", "");
    info.model        = j.value("Model", "");
    info.bios_version = j.value("BiosVersion", "");
    info.power_state  = j.value("PowerState", "");
    if (j.contains("Status"))
        info.health = j["Status"].value("Health", "");
    return info;
}

RedfishManagerInfo RedfishClient::get_manager_info(const RedfishSession& session) {
    std::string coll = get(session, "/redfish/v1/Managers");
    auto jc = json::parse(coll);

    std::string mgr_uri = "/redfish/v1/Managers/bmc";
    if (jc.contains("Members") && !jc["Members"].empty())
        mgr_uri = jc["Members"][0].value("@odata.id", mgr_uri);

    auto j = json::parse(get(session, mgr_uri));

    RedfishManagerInfo info;
    info.manager_id       = j.value("Id", "");
    info.firmware_version = j.value("FirmwareVersion", "");
    info.manager_type     = j.value("ManagerType", "");
    if (j.contains("Status"))
        info.health = j["Status"].value("Health", "");
    return info;
}

std::string RedfishClient::patch_resource(const RedfishSession& session,
                                           const std::string& uri,
                                           const std::string& json_body) {
    CURL* c = curl_->h;
    std::string response;

    curl_easy_reset(c);
    curl_easy_setopt(c, CURLOPT_URL, build_url(uri).c_str());
    curl_easy_setopt(c, CURLOPT_CUSTOMREQUEST, "PATCH");
    curl_easy_setopt(c, CURLOPT_POSTFIELDS, json_body.c_str());
    curl_easy_setopt(c, CURLOPT_WRITEFUNCTION, write_cb);
    curl_easy_setopt(c, CURLOPT_WRITEDATA, &response);
    curl_easy_setopt(c, CURLOPT_TIMEOUT, 15L);
    curl_easy_setopt(c, CURLOPT_SSL_VERIFYPEER,
                     cfg_.verify_ssl ? 1L : 0L);

    std::string auth_header = "X-Auth-Token: " + session.auth_token;
    struct curl_slist* hdrs = nullptr;
    hdrs = curl_slist_append(hdrs, auth_header.c_str());
    hdrs = curl_slist_append(hdrs, "Content-Type: application/json");
    curl_easy_setopt(c, CURLOPT_HTTPHEADER, hdrs);

    CURLcode res = curl_easy_perform(c);
    curl_slist_free_all(hdrs);

    if (res != CURLE_OK)
        throw RedfishError(curl_easy_strerror(res));

    long http_code = 0;
    curl_easy_getinfo(c, CURLINFO_RESPONSE_CODE, &http_code);
    check_http_error(static_cast<int>(http_code), response);

    return response;
}

bool RedfishClient::ping() {
    CURL* c = curl_->h;
    curl_easy_reset(c);
    curl_easy_setopt(c, CURLOPT_URL, build_url("/redfish/v1/").c_str());
    curl_easy_setopt(c, CURLOPT_NOBODY, 1L);
    curl_easy_setopt(c, CURLOPT_TIMEOUT, 5L);
    curl_easy_setopt(c, CURLOPT_SSL_VERIFYPEER,
                     cfg_.verify_ssl ? 1L : 0L);
    return curl_easy_perform(c) == CURLE_OK;
}

} // namespace cloudauth

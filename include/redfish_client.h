#pragma once
#include "config.h"
#include <string>
#include <memory>
#include <vector>
#include <stdexcept>

namespace cloudauth {

struct RedfishSession {
    std::string session_id;
    std::string auth_token;   // X-Auth-Token header value
    std::string location;     // URI returned in Location header
};

struct RedfishSystemInfo {
    std::string system_id;
    std::string manufacturer;
    std::string model;
    std::string bios_version;
    std::string power_state;
    std::string health;
};

struct RedfishManagerInfo {
    std::string manager_id;
    std::string firmware_version;
    std::string manager_type;
    std::string health;
};

class RedfishError : public std::runtime_error {
public:
    explicit RedfishError(const std::string& msg, int http_code = 0)
        : std::runtime_error(msg), http_status(http_code) {}
    int http_status;
};

// Redfish API client for BMC management.
// Uses X-Auth-Token sessions rather than Basic auth to avoid credential replay.
class RedfishClient {
public:
    explicit RedfishClient(const BmcConfig& cfg);
    ~RedfishClient();

    // Create a Redfish session using Azure AD-validated credentials
    RedfishSession create_session(const std::string& username,
                                  const std::string& azure_token);

    // Delete an active Redfish session
    void delete_session(const RedfishSession& session);

    // Query basic system info (requires an active session)
    RedfishSystemInfo get_system_info(const RedfishSession& session);

    // Query BMC manager info
    RedfishManagerInfo get_manager_info(const RedfishSession& session);

    // Patch a Redfish resource (generic PATCH for admin operations)
    std::string patch_resource(const RedfishSession& session,
                               const std::string& uri,
                               const std::string& json_body);

    // Check if the BMC is reachable
    bool ping();

private:
    std::string build_url(const std::string& path) const;
    std::string get(const RedfishSession& session, const std::string& uri) const;
    std::string post(const std::string& uri,
                     const std::string& json_body,
                     std::string* location_out = nullptr,
                     std::string* x_auth_token_out = nullptr) const;
    void check_http_error(int code, const std::string& body) const;

    BmcConfig cfg_;

    struct CurlHandle;
    std::unique_ptr<CurlHandle> curl_;
};

} // namespace cloudauth

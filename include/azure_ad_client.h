#pragma once
#include "config.h"
#include "token_cache.h"
#include <string>
#include <memory>
#include <functional>
#include <stdexcept>

namespace cloudauth {

struct TokenResponse {
    std::string access_token;
    std::string token_type;
    int         expires_in{0};
    std::string scope;
    std::string refresh_token; // only present in delegated flows
};

struct DeviceCodeResponse {
    std::string device_code;
    std::string user_code;
    std::string verification_uri;
    int         expires_in{0};
    int         interval{5};
    std::string message;
};

struct UserPrincipal {
    std::string oid;        // Azure AD object ID
    std::string upn;        // user principal name (email)
    std::string display_name;
    bool        mfa_satisfied{false};
};

class AzureAdError : public std::runtime_error {
public:
    explicit AzureAdError(const std::string& msg, std::string code = "")
        : std::runtime_error(msg), error_code(std::move(code)) {}
    std::string error_code;
};

// OAuth 2.0 client for Azure Active Directory.
// Supports client-credentials (M2M) and device-authorization (interactive MFA) flows.
class AzureAdClient {
public:
    explicit AzureAdClient(const AzureAdConfig& cfg, std::shared_ptr<TokenCache> cache);
    ~AzureAdClient();

    // M2M: acquire token using application credentials (no user interaction)
    TokenResponse acquire_token_client_credentials();

    // Interactive: start device-code flow and return instructions for the user
    DeviceCodeResponse start_device_code_flow();

    // Poll until the user completes the device-code flow (blocks up to timeout_s seconds)
    TokenResponse poll_device_code(const DeviceCodeResponse& dc, int timeout_s = 120);

    // Validate a JWT access token and extract the user principal
    UserPrincipal validate_token(const std::string& access_token);

    // Refresh an expiring delegated token
    TokenResponse refresh_token(const std::string& refresh_token);

private:
    std::string post_form(const std::string& url,
                          const std::string& body) const;
    TokenResponse parse_token_response(const std::string& json_body) const;
    std::string build_token_url() const;
    std::string build_cache_key(const std::string& flow) const;

    AzureAdConfig              cfg_;
    std::shared_ptr<TokenCache> cache_;

    struct CurlHandle;
    std::unique_ptr<CurlHandle> curl_;
};

} // namespace cloudauth

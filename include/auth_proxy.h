#pragma once
#include "config.h"
#include "azure_ad_client.h"
#include "redfish_client.h"
#include "token_cache.h"
#include <string>
#include <memory>
#include <chrono>

namespace cloudauth {

struct AuthResult {
    bool              success{false};
    std::string       session_id;
    std::string       redfish_token;
    UserPrincipal     principal;
    std::chrono::milliseconds latency{0};
    std::string       error_message;
};

struct ProxyStats {
    size_t total_requests{0};
    size_t successful_auths{0};
    size_t failed_auths{0};
    size_t cache_hits{0};
    size_t cache_misses{0};
    double avg_latency_ms{0.0};
    double p95_latency_ms{0.0};
};

// Central orchestrator: validates Azure AD tokens, then issues Redfish sessions.
// Caching at this layer achieves the measurable latency reduction over
// round-tripping to Azure AD on every BMC request.
class AuthProxy {
public:
    explicit AuthProxy(const AppConfig& cfg);

    // Authenticate a user via device-code MFA and open a Redfish session
    AuthResult authenticate_interactive(const std::string& username);

    // Authenticate a service account via client-credentials and open a Redfish session
    AuthResult authenticate_service();

    // Validate an existing Azure AD token and open a Redfish session (SSO path)
    AuthResult authenticate_with_token(const std::string& azure_token,
                                       const std::string& username);

    // Revoke a Redfish session and invalidate cached tokens for the principal
    void logout(const std::string& session_id, const std::string& redfish_token,
                const std::string& principal_oid);

    ProxyStats stats() const;

private:
    AuthResult open_redfish_session(const UserPrincipal& principal,
                                    const std::string& azure_token);
    void record_latency(std::chrono::milliseconds ms);

    AppConfig                       cfg_;
    std::shared_ptr<TokenCache>     cache_;
    std::unique_ptr<AzureAdClient>  aad_;
    std::unique_ptr<RedfishClient>  redfish_;

    mutable std::mutex              stats_mu_;
    ProxyStats                      stats_;
    std::vector<double>             latencies_; // for percentile calculation
};

} // namespace cloudauth

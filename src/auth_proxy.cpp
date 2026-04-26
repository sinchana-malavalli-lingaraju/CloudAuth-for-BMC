#include "auth_proxy.h"
#include <algorithm>
#include <numeric>
#include <stdexcept>

namespace cloudauth {

AuthProxy::AuthProxy(const AppConfig& cfg)
    : cfg_(cfg),
      cache_(std::make_shared<TokenCache>(cfg.cache.max_entries,
                                          cfg.cache.ttl_slack_seconds)),
      aad_(std::make_unique<AzureAdClient>(cfg.azure, cache_)),
      redfish_(std::make_unique<RedfishClient>(cfg.bmc)) {}

AuthResult AuthProxy::authenticate_interactive(const std::string& username) {
    auto t0 = std::chrono::steady_clock::now();
    AuthResult result;

    try {
        auto dc = aad_->start_device_code_flow();

        // In a real service this would be surfaced to the caller via HTTP SSE;
        // here we print it so the CLI demo works.
        printf("\n[MFA] Visit: %s\n[MFA] Enter code: %s\n\n",
               dc.verification_uri.c_str(), dc.user_code.c_str());

        auto token_resp = aad_->poll_device_code(dc, 120);
        auto principal  = aad_->validate_token(token_resp.access_token);

        if (!principal.upn.empty() && !username.empty() &&
            principal.upn != username) {
            throw std::runtime_error("Authenticated UPN does not match requested username");
        }

        result = open_redfish_session(principal, token_resp.access_token);
    } catch (const std::exception& e) {
        result.success       = false;
        result.error_message = e.what();
        std::lock_guard<std::mutex> lock(stats_mu_);
        ++stats_.failed_auths;
    }

    auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::steady_clock::now() - t0);
    result.latency = elapsed;
    record_latency(elapsed);
    return result;
}

AuthResult AuthProxy::authenticate_service() {
    auto t0 = std::chrono::steady_clock::now();
    AuthResult result;

    try {
        auto token_resp = aad_->acquire_token_client_credentials();

        UserPrincipal svc;
        svc.oid           = cfg_.azure.client_id;
        svc.upn           = "svc-" + cfg_.azure.client_id;
        svc.display_name  = "Service Account";
        svc.mfa_satisfied = true; // M2M flows satisfy MFA by policy

        result = open_redfish_session(svc, token_resp.access_token);
    } catch (const std::exception& e) {
        result.success       = false;
        result.error_message = e.what();
        std::lock_guard<std::mutex> lock(stats_mu_);
        ++stats_.failed_auths;
    }

    auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::steady_clock::now() - t0);
    result.latency = elapsed;
    record_latency(elapsed);
    return result;
}

AuthResult AuthProxy::authenticate_with_token(const std::string& azure_token,
                                               const std::string& username) {
    auto t0 = std::chrono::steady_clock::now();
    AuthResult result;

    try {
        auto principal = aad_->validate_token(azure_token);

        if (!username.empty() && principal.upn != username)
            throw std::runtime_error("Token UPN mismatch");

        result = open_redfish_session(principal, azure_token);
    } catch (const std::exception& e) {
        result.success       = false;
        result.error_message = e.what();
        std::lock_guard<std::mutex> lock(stats_mu_);
        ++stats_.failed_auths;
    }

    auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::steady_clock::now() - t0);
    result.latency = elapsed;
    record_latency(elapsed);
    return result;
}

void AuthProxy::logout(const std::string& /*session_id*/,
                        const std::string& redfish_token,
                        const std::string& principal_oid) {
    RedfishSession session;
    session.auth_token = redfish_token;
    try {
        redfish_->delete_session(session);
    } catch (...) {}

    // Invalidate any cached tokens for this principal
    cache_->invalidate(cfg_.azure.tenant_id + ":" + principal_oid + ":cc");
    cache_->invalidate(cfg_.azure.tenant_id + ":" + principal_oid + ":device");
}

AuthResult AuthProxy::open_redfish_session(const UserPrincipal& principal,
                                            const std::string& azure_token) {
    AuthResult result;

    auto session = redfish_->create_session(principal.upn, azure_token);

    result.success       = true;
    result.session_id    = session.session_id;
    result.redfish_token = session.auth_token;
    result.principal     = principal;

    std::lock_guard<std::mutex> lock(stats_mu_);
    ++stats_.total_requests;
    ++stats_.successful_auths;
    stats_.cache_hits   = cache_->hit_count();
    stats_.cache_misses = cache_->miss_count();

    return result;
}

void AuthProxy::record_latency(std::chrono::milliseconds ms) {
    std::lock_guard<std::mutex> lock(stats_mu_);
    double v = static_cast<double>(ms.count());
    latencies_.push_back(v);

    double sum = std::accumulate(latencies_.begin(), latencies_.end(), 0.0);
    stats_.avg_latency_ms = sum / latencies_.size();

    auto sorted = latencies_;
    std::sort(sorted.begin(), sorted.end());
    size_t idx = static_cast<size_t>(sorted.size() * 0.95);
    if (idx >= sorted.size()) idx = sorted.size() - 1;
    stats_.p95_latency_ms = sorted[idx];
}

ProxyStats AuthProxy::stats() const {
    std::lock_guard<std::mutex> lock(stats_mu_);
    return stats_;
}

} // namespace cloudauth

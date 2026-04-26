#include "azure_ad_client.h"
#include <curl/curl.h>
#include <nlohmann/json.hpp>
#include <sstream>
#include <chrono>
#include <thread>
#include <stdexcept>

using json = nlohmann::json;

namespace cloudauth {

// ── libcurl write callback ────────────────────────────────────────────────────
static size_t write_cb(char* ptr, size_t size, size_t nmemb, void* userdata) {
    auto* buf = static_cast<std::string*>(userdata);
    buf->append(ptr, size * nmemb);
    return size * nmemb;
}

struct AzureAdClient::CurlHandle {
    CURL* h{nullptr};
    CurlHandle()  { h = curl_easy_init(); }
    ~CurlHandle() { if (h) curl_easy_cleanup(h); }
};

// ── Construction / destruction ────────────────────────────────────────────────
AzureAdClient::AzureAdClient(const AzureAdConfig& cfg,
                             std::shared_ptr<TokenCache> cache)
    : cfg_(cfg), cache_(std::move(cache)), curl_(std::make_unique<CurlHandle>()) {
    if (!curl_->h)
        throw std::runtime_error("Failed to initialize libcurl");
}

AzureAdClient::~AzureAdClient() = default;

// ── Private helpers ───────────────────────────────────────────────────────────
std::string AzureAdClient::build_token_url() const {
    return cfg_.authority_url + "/oauth2/v2.0/token";
}

std::string AzureAdClient::build_cache_key(const std::string& flow) const {
    return cfg_.tenant_id + ":" + cfg_.client_id + ":" + flow;
}

std::string AzureAdClient::post_form(const std::string& url,
                                     const std::string& body) const {
    CURL* c = curl_->h;
    std::string response;

    curl_easy_reset(c);
    curl_easy_setopt(c, CURLOPT_URL, url.c_str());
    curl_easy_setopt(c, CURLOPT_POSTFIELDS, body.c_str());
    curl_easy_setopt(c, CURLOPT_WRITEFUNCTION, write_cb);
    curl_easy_setopt(c, CURLOPT_WRITEDATA, &response);
    curl_easy_setopt(c, CURLOPT_TIMEOUT, 30L);
    // Follow redirects from AAD
    curl_easy_setopt(c, CURLOPT_FOLLOWLOCATION, 1L);

    struct curl_slist* headers = nullptr;
    headers = curl_slist_append(headers,
        "Content-Type: application/x-www-form-urlencoded");
    curl_easy_setopt(c, CURLOPT_HTTPHEADER, headers);

    CURLcode res = curl_easy_perform(c);
    curl_slist_free_all(headers);

    if (res != CURLE_OK)
        throw AzureAdError(std::string("HTTP request failed: ") +
                           curl_easy_strerror(res));

    long http_code = 0;
    curl_easy_getinfo(c, CURLINFO_RESPONSE_CODE, &http_code);

    if (http_code >= 400) {
        try {
            auto j = json::parse(response);
            throw AzureAdError(
                j.value("error_description", "Azure AD error"),
                j.value("error", std::to_string(http_code)));
        } catch (const json::exception&) {
            throw AzureAdError("Azure AD returned HTTP " +
                               std::to_string(http_code));
        }
    }

    return response;
}

TokenResponse AzureAdClient::parse_token_response(const std::string& body) const {
    auto j = json::parse(body);
    TokenResponse r;
    r.access_token  = j.at("access_token").get<std::string>();
    r.token_type    = j.value("token_type", "Bearer");
    r.expires_in    = j.value("expires_in", 3600);
    r.scope         = j.value("scope", "");
    r.refresh_token = j.value("refresh_token", "");
    return r;
}

// ── Public API ────────────────────────────────────────────────────────────────
TokenResponse AzureAdClient::acquire_token_client_credentials() {
    const std::string key = build_cache_key("cc");

    if (auto cached = cache_->get(key)) {
        TokenResponse r;
        r.access_token = cached->access_token;
        r.token_type   = cached->token_type;
        r.scope        = cached->scope;
        return r;
    }

    std::string body =
        "grant_type=client_credentials"
        "&client_id="     + cfg_.client_id +
        "&client_secret=" + cfg_.client_secret +
        "&scope="         + cfg_.scope;

    auto resp = parse_token_response(post_form(build_token_url(), body));

    CachedToken ct;
    ct.access_token = resp.access_token;
    ct.token_type   = resp.token_type;
    ct.scope        = resp.scope;
    ct.expires_at   = std::chrono::steady_clock::now() +
                      std::chrono::seconds(resp.expires_in);
    cache_->put(key, std::move(ct));

    return resp;
}

DeviceCodeResponse AzureAdClient::start_device_code_flow() {
    std::string device_url = cfg_.authority_url + "/oauth2/v2.0/devicecode";
    std::string body =
        "client_id=" + cfg_.client_id +
        "&scope="    + cfg_.scope + " offline_access openid profile";

    std::string raw = post_form(device_url, body);
    auto j = json::parse(raw);

    DeviceCodeResponse dc;
    dc.device_code       = j.at("device_code").get<std::string>();
    dc.user_code         = j.at("user_code").get<std::string>();
    dc.verification_uri  = j.at("verification_uri").get<std::string>();
    dc.expires_in        = j.value("expires_in", 900);
    dc.interval          = j.value("interval", 5);
    dc.message           = j.value("message", "");
    return dc;
}

TokenResponse AzureAdClient::poll_device_code(const DeviceCodeResponse& dc,
                                               int timeout_s) {
    auto deadline = std::chrono::steady_clock::now() +
                    std::chrono::seconds(timeout_s);

    while (std::chrono::steady_clock::now() < deadline) {
        std::this_thread::sleep_for(std::chrono::seconds(dc.interval));

        std::string body =
            "grant_type=urn:ietf:params:oauth:grant-type:device_code"
            "&client_id="   + cfg_.client_id +
            "&device_code=" + dc.device_code;

        try {
            auto resp = parse_token_response(post_form(build_token_url(), body));

            // Cache the delegated token under the UPN once we parse it
            CachedToken ct;
            ct.access_token = resp.access_token;
            ct.token_type   = resp.token_type;
            ct.scope        = resp.scope;
            ct.expires_at   = std::chrono::steady_clock::now() +
                              std::chrono::seconds(resp.expires_in);
            cache_->put(build_cache_key("device"), std::move(ct));

            return resp;
        } catch (const AzureAdError& e) {
            // authorization_pending is normal — keep polling
            if (e.error_code == "authorization_pending" ||
                e.error_code == "slow_down") {
                if (e.error_code == "slow_down")
                    std::this_thread::sleep_for(std::chrono::seconds(5));
                continue;
            }
            throw;
        }
    }
    throw AzureAdError("Device code flow timed out", "timeout");
}

TokenResponse AzureAdClient::refresh_token(const std::string& refresh_tok) {
    std::string body =
        "grant_type=refresh_token"
        "&client_id="     + cfg_.client_id +
        "&client_secret=" + cfg_.client_secret +
        "&refresh_token=" + refresh_tok;

    return parse_token_response(post_form(build_token_url(), body));
}

UserPrincipal AzureAdClient::validate_token(const std::string& access_token) {
    // Decode JWT claims from the payload (base64url, second segment)
    auto dot1 = access_token.find('.');
    auto dot2 = access_token.find('.', dot1 + 1);
    if (dot1 == std::string::npos || dot2 == std::string::npos)
        throw AzureAdError("Malformed JWT", "invalid_token");

    std::string payload_b64 = access_token.substr(dot1 + 1, dot2 - dot1 - 1);

    // Pad base64url to standard base64
    while (payload_b64.size() % 4) payload_b64 += '=';
    for (char& c : payload_b64) {
        if (c == '-') c = '+';
        if (c == '_') c = '/';
    }

    // Decode
    std::vector<unsigned char> decoded;
    decoded.resize(payload_b64.size());
    int decoded_len = 0;
    BIO* bio_mem  = BIO_new_mem_buf(payload_b64.data(),
                                    static_cast<int>(payload_b64.size()));
    BIO* bio_b64  = BIO_new(BIO_f_base64());
    BIO_set_flags(bio_b64, BIO_FLAGS_BASE64_NO_NL);
    bio_mem = BIO_push(bio_b64, bio_mem);
    decoded_len = BIO_read(bio_mem, decoded.data(),
                           static_cast<int>(decoded.size()));
    BIO_free_all(bio_mem);
    if (decoded_len <= 0)
        throw AzureAdError("Failed to decode JWT payload", "invalid_token");
    decoded.resize(decoded_len);

    auto claims = json::parse(decoded.begin(), decoded.end());

    // Verify audience and issuer
    std::string iss = claims.value("iss", "");
    if (iss.find(cfg_.tenant_id) == std::string::npos)
        throw AzureAdError("Token issuer mismatch", "invalid_token");

    long now = static_cast<long>(
        std::chrono::duration_cast<std::chrono::seconds>(
            std::chrono::system_clock::now().time_since_epoch()).count());

    if (claims.value("exp", 0L) < now)
        throw AzureAdError("Token expired", "token_expired");

    UserPrincipal p;
    p.oid          = claims.value("oid", "");
    p.upn          = claims.value("upn",
                         claims.value("preferred_username", ""));
    p.display_name = claims.value("name", "");

    // MFA satisfied if acr or amr contains mfa
    if (claims.contains("amr")) {
        for (auto& v : claims.at("amr")) {
            if (v.get<std::string>() == "mfa") {
                p.mfa_satisfied = true;
                break;
            }
        }
    }

    return p;
}

} // namespace cloudauth

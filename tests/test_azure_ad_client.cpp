#include "azure_ad_client.h"
#include "token_cache.h"
#include <cassert>
#include <iostream>

using namespace cloudauth;

// JWT test helpers ---------------------------------------------------------
static std::string base64url_encode(const std::string& in) {
    static const char tbl[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    std::string out;
    int val = 0, bits = -6;
    for (unsigned char c : in) {
        val = (val << 8) + c;
        bits += 8;
        while (bits >= 0) {
            out.push_back(tbl[(val >> bits) & 0x3F]);
            bits -= 6;
        }
    }
    if (bits > -6) out.push_back(tbl[((val << 8) >> (bits + 8)) & 0x3F]);
    while (out.size() % 4) out.push_back('=');
    // Convert to base64url
    for (char& c : out) {
        if (c == '+') c = '-';
        if (c == '/') c = '_';
    }
    // Remove padding for URL-safe format
    while (!out.empty() && out.back() == '=') out.pop_back();
    return out;
}

static std::string make_test_jwt(const std::string& tenant_id,
                                  const std::string& upn,
                                  const std::string& oid,
                                  long exp_offset = 3600) {
    // Header
    std::string header = R"({"alg":"RS256","typ":"JWT"})";
    // Payload
    long now = static_cast<long>(
        std::chrono::duration_cast<std::chrono::seconds>(
            std::chrono::system_clock::now().time_since_epoch()).count());

    std::string payload = "{"
        "\"iss\":\"https://sts.windows.net/" + tenant_id + "/\","
        "\"aud\":\"test-client\","
        "\"oid\":\"" + oid + "\","
        "\"upn\":\"" + upn + "\","
        "\"name\":\"Test User\","
        "\"exp\":" + std::to_string(now + exp_offset) + ","
        "\"amr\":[\"mfa\"]"
        "}";

    return base64url_encode(header) + "." +
           base64url_encode(payload) + "." +
           "fakesignature";
}

// Tests --------------------------------------------------------------------
static void test_validate_token_extracts_claims() {
    AzureAdConfig cfg;
    cfg.tenant_id     = "test-tenant-id";
    cfg.client_id     = "test-client-id";
    cfg.client_secret = "secret";
    cfg.authority_url = "https://login.microsoftonline.com/" + cfg.tenant_id;
    cfg.scope         = "https://management.azure.com/.default";

    auto cache = std::make_shared<TokenCache>(10);
    AzureAdClient client(cfg, cache);

    std::string jwt = make_test_jwt(cfg.tenant_id, "user@example.com", "oid-123");
    auto p = client.validate_token(jwt);

    assert(p.oid  == "oid-123");
    assert(p.upn  == "user@example.com");
    assert(p.mfa_satisfied == true);
    std::cout << "PASS: validate_token_extracts_claims\n";
}

static void test_validate_token_rejects_expired() {
    AzureAdConfig cfg;
    cfg.tenant_id     = "test-tenant-id";
    cfg.client_id     = "test-client-id";
    cfg.client_secret = "secret";
    cfg.authority_url = "https://login.microsoftonline.com/" + cfg.tenant_id;
    cfg.scope         = "https://management.azure.com/.default";

    auto cache = std::make_shared<TokenCache>(10);
    AzureAdClient client(cfg, cache);

    std::string jwt = make_test_jwt(cfg.tenant_id, "user@example.com",
                                    "oid-456", -1); // already expired
    bool threw = false;
    try {
        client.validate_token(jwt);
    } catch (const AzureAdError& e) {
        assert(std::string(e.error_code) == "token_expired");
        threw = true;
    }
    assert(threw);
    std::cout << "PASS: validate_token_rejects_expired\n";
}

static void test_validate_token_rejects_wrong_tenant() {
    AzureAdConfig cfg;
    cfg.tenant_id     = "my-tenant";
    cfg.client_id     = "test-client-id";
    cfg.client_secret = "secret";
    cfg.authority_url = "https://login.microsoftonline.com/" + cfg.tenant_id;
    cfg.scope         = "https://management.azure.com/.default";

    auto cache = std::make_shared<TokenCache>(10);
    AzureAdClient client(cfg, cache);

    // Token issued by a different tenant
    std::string jwt = make_test_jwt("other-tenant", "user@other.com", "oid-789");
    bool threw = false;
    try {
        client.validate_token(jwt);
    } catch (const AzureAdError& e) {
        assert(std::string(e.error_code) == "invalid_token");
        threw = true;
    }
    assert(threw);
    std::cout << "PASS: validate_token_rejects_wrong_tenant\n";
}

int main() {
    test_validate_token_extracts_claims();
    test_validate_token_rejects_expired();
    test_validate_token_rejects_wrong_tenant();
    std::cout << "\nAll AzureAdClient tests passed.\n";
    return 0;
}

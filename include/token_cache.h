#pragma once
#include <string>
#include <unordered_map>
#include <list>
#include <mutex>
#include <chrono>
#include <optional>

namespace cloudauth {

struct CachedToken {
    std::string access_token;
    std::string token_type;
    std::chrono::steady_clock::time_point expires_at;
    std::string scope;
};

// Thread-safe LRU token cache. Eliminates redundant Azure AD round-trips,
// reducing per-request auth latency once the cache is warm.
class TokenCache {
public:
    explicit TokenCache(size_t max_entries, uint32_t ttl_slack_seconds = 30);

    std::optional<CachedToken> get(const std::string& key) const;
    void put(const std::string& key, CachedToken token);
    void invalidate(const std::string& key);
    void clear();

    size_t size() const;
    size_t hit_count() const  { return hits_;  }
    size_t miss_count() const { return misses_; }

private:
    void evict_lru_locked();
    bool is_valid(const CachedToken& t) const;

    mutable std::mutex                                          mu_;
    std::unordered_map<std::string, std::list<std::pair<std::string, CachedToken>>::iterator> index_;
    std::list<std::pair<std::string, CachedToken>>             lru_;
    size_t                                                      max_entries_;
    std::chrono::seconds                                        ttl_slack_;
    mutable size_t                                              hits_{0};
    mutable size_t                                              misses_{0};
};

} // namespace cloudauth

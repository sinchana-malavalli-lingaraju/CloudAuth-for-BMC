#include "token_cache.h"

namespace cloudauth {

TokenCache::TokenCache(size_t max_entries, uint32_t ttl_slack_seconds)
    : max_entries_(max_entries), ttl_slack_(ttl_slack_seconds) {}

bool TokenCache::is_valid(const CachedToken& t) const {
    return std::chrono::steady_clock::now() < t.expires_at;
}

std::optional<CachedToken> TokenCache::get(const std::string& key) const {
    std::lock_guard<std::mutex> lock(mu_);

    auto it = index_.find(key);
    if (it == index_.end()) {
        ++misses_;
        return std::nullopt;
    }

    if (!is_valid(it->second->second)) {
        // Expired — remove and report miss
        lru_.erase(it->second);
        index_.erase(it);
        ++misses_;
        return std::nullopt;
    }

    // Move to front (most recently used)
    lru_.splice(lru_.begin(), lru_, it->second);
    ++hits_;
    return it->second->second;
}

void TokenCache::put(const std::string& key, CachedToken token) {
    std::lock_guard<std::mutex> lock(mu_);

    auto it = index_.find(key);
    if (it != index_.end()) {
        lru_.erase(it->second);
        index_.erase(it);
    }

    if (index_.size() >= max_entries_)
        evict_lru_locked();

    lru_.emplace_front(key, std::move(token));
    index_[key] = lru_.begin();
}

void TokenCache::invalidate(const std::string& key) {
    std::lock_guard<std::mutex> lock(mu_);
    auto it = index_.find(key);
    if (it != index_.end()) {
        lru_.erase(it->second);
        index_.erase(it);
    }
}

void TokenCache::clear() {
    std::lock_guard<std::mutex> lock(mu_);
    lru_.clear();
    index_.clear();
}

size_t TokenCache::size() const {
    std::lock_guard<std::mutex> lock(mu_);
    return index_.size();
}

void TokenCache::evict_lru_locked() {
    if (lru_.empty()) return;
    index_.erase(lru_.back().first);
    lru_.pop_back();
}

} // namespace cloudauth

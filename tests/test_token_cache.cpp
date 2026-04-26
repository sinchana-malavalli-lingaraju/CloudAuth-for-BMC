#include "token_cache.h"
#include <cassert>
#include <iostream>
#include <thread>
#include <vector>

using namespace cloudauth;
using namespace std::chrono;

static CachedToken make_token(const std::string& val, int ttl_s) {
    CachedToken t;
    t.access_token = val;
    t.token_type   = "Bearer";
    t.scope        = "test";
    t.expires_at   = steady_clock::now() + seconds(ttl_s);
    return t;
}

static void test_basic_put_get() {
    TokenCache cache(10);
    cache.put("k1", make_token("tok1", 60));
    auto v = cache.get("k1");
    assert(v.has_value());
    assert(v->access_token == "tok1");
    std::cout << "PASS: basic_put_get\n";
}

static void test_miss_on_unknown_key() {
    TokenCache cache(10);
    assert(!cache.get("missing").has_value());
    std::cout << "PASS: miss_on_unknown_key\n";
}

static void test_expiry() {
    TokenCache cache(10, 0);
    CachedToken t;
    t.access_token = "expired";
    t.expires_at   = steady_clock::now() - seconds(1); // already expired
    cache.put("k", t);
    assert(!cache.get("k").has_value());
    std::cout << "PASS: expiry\n";
}

static void test_lru_eviction() {
    TokenCache cache(3);
    cache.put("a", make_token("ta", 60));
    cache.put("b", make_token("tb", 60));
    cache.put("c", make_token("tc", 60));
    // Access "a" so "b" becomes LRU
    cache.get("a");
    // Insert "d" — should evict "b"
    cache.put("d", make_token("td", 60));
    assert(cache.size() == 3);
    assert(!cache.get("b").has_value());
    assert(cache.get("a").has_value());
    assert(cache.get("c").has_value());
    assert(cache.get("d").has_value());
    std::cout << "PASS: lru_eviction\n";
}

static void test_invalidate() {
    TokenCache cache(10);
    cache.put("k1", make_token("tok1", 60));
    cache.invalidate("k1");
    assert(!cache.get("k1").has_value());
    std::cout << "PASS: invalidate\n";
}

static void test_hit_miss_counters() {
    TokenCache cache(10);
    cache.put("k", make_token("t", 60));
    cache.get("k");  // hit
    cache.get("k");  // hit
    cache.get("x");  // miss
    assert(cache.hit_count()  == 2);
    assert(cache.miss_count() == 1);
    std::cout << "PASS: hit_miss_counters\n";
}

static void test_thread_safety() {
    TokenCache cache(256);
    std::vector<std::thread> threads;

    for (int i = 0; i < 8; ++i) {
        threads.emplace_back([&cache, i]() {
            for (int j = 0; j < 100; ++j) {
                std::string key = "k" + std::to_string((i * 100 + j) % 50);
                cache.put(key, make_token("t" + key, 60));
                cache.get(key);
            }
        });
    }
    for (auto& t : threads) t.join();
    // No race condition = no crash
    std::cout << "PASS: thread_safety\n";
}

int main() {
    test_basic_put_get();
    test_miss_on_unknown_key();
    test_expiry();
    test_lru_eviction();
    test_invalidate();
    test_hit_miss_counters();
    test_thread_safety();
    std::cout << "\nAll token cache tests passed.\n";
    return 0;
}

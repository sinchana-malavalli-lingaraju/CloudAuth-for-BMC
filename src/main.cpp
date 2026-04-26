#include "auth_proxy.h"
#include "config.h"
#include <iostream>
#include <string>
#include <cstring>

static void print_usage(const char* prog) {
    fprintf(stderr,
        "Usage: %s <config.json> <command>\n"
        "Commands:\n"
        "  service      Authenticate as service account (client credentials)\n"
        "  interactive  Authenticate interactively via device-code MFA\n"
        "  ping         Check BMC reachability\n",
        prog);
}

static void print_auth_result(const cloudauth::AuthResult& r) {
    if (r.success) {
        printf("Authentication successful\n");
        printf("  Principal   : %s (%s)\n",
               r.principal.display_name.c_str(),
               r.principal.upn.c_str());
        printf("  MFA         : %s\n",
               r.principal.mfa_satisfied ? "satisfied" : "not satisfied");
        printf("  Session ID  : %s\n", r.session_id.c_str());
        printf("  Redfish Tok : %.8s...\n", r.redfish_token.c_str());
        printf("  Latency     : %lld ms\n",
               static_cast<long long>(r.latency.count()));
    } else {
        fprintf(stderr, "Authentication failed: %s\n",
                r.error_message.c_str());
    }
}

int main(int argc, char* argv[]) {
    if (argc < 3) {
        print_usage(argv[0]);
        return 1;
    }

    const std::string config_path = argv[1];
    const std::string command     = argv[2];

    cloudauth::AppConfig cfg;
    try {
        cfg = cloudauth::load_config(config_path);
    } catch (const std::exception& e) {
        fprintf(stderr, "Config error: %s\n", e.what());
        return 1;
    }

    cloudauth::AuthProxy proxy(cfg);

    if (command == "ping") {
        // Use a temporary RedfishClient just for the ping check
        cloudauth::RedfishClient rc(cfg.bmc);
        bool up = rc.ping();
        printf("BMC %s:%u is %s\n",
               cfg.bmc.host.c_str(), cfg.bmc.port,
               up ? "reachable" : "unreachable");
        return up ? 0 : 2;

    } else if (command == "service") {
        auto result = proxy.authenticate_service();
        print_auth_result(result);
        if (result.success) {
            auto stats = proxy.stats();
            printf("\nCache stats: %zu hits / %zu misses\n",
                   stats.cache_hits, stats.cache_misses);
        }
        return result.success ? 0 : 1;

    } else if (command == "interactive") {
        std::string username;
        if (argc >= 4) username = argv[3];
        auto result = proxy.authenticate_interactive(username);
        print_auth_result(result);
        return result.success ? 0 : 1;

    } else {
        fprintf(stderr, "Unknown command: %s\n", command.c_str());
        print_usage(argv[0]);
        return 1;
    }
}

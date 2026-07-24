#pragma once

#include <string>
#include <unordered_map>
#include <mutex>

namespace haql_insight {
namespace security {

class SecurityMonitor {
public:
    SecurityMonitor();

    bool check_rate_limit(const std::string& action);
    void record_failed_auth(const std::string& provider);
    void reset_failed_auths(const std::string& provider);
    bool check_path_traversal(const std::string& path);
    bool detect_sql_injection(const std::string& sql);

private:
    struct RateCounter {
        int count{0};
        double window_start{0};
        double window_s{60.0};
        int limit{1000};
    };

    std::unordered_map<std::string, RateCounter> rate_counters_;
    std::unordered_map<std::string, int> failed_auths_;
    std::mutex mtx_;
};

} // namespace security
} // namespace haql_insight

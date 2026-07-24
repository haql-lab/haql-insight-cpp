#include "haql_insight/security/monitor.h"

#include <chrono>
#include <algorithm>
#include <cctype>
#include <regex>

namespace haql_insight {
namespace security {

namespace {

double now_seconds() {
    using namespace std::chrono;
    return duration_cast<duration<double>>(steady_clock::now().time_since_epoch()).count();
}

bool starts_with_home(const std::string& path) {
    const char* home = std::getenv("HOME");
    if (!home) return false;
    return path.size() >= strlen(home) &&
           path.compare(0, strlen(home), home) == 0 &&
           (path.size() == strlen(home) || path[strlen(home)] == '/');
}

} // anonymous namespace

SecurityMonitor::SecurityMonitor() {}

bool SecurityMonitor::check_rate_limit(const std::string& action) {
    std::lock_guard<std::mutex> lock(mtx_);
    auto& rc = rate_counters_[action];
    double now = now_seconds();

    if (now - rc.window_start > rc.window_s) {
        rc.count = 0;
        rc.window_start = now;
    }

    if (rc.count >= rc.limit) return false;

    ++rc.count;
    return true;
}

void SecurityMonitor::record_failed_auth(const std::string& provider) {
    std::lock_guard<std::mutex> lock(mtx_);
    int count = ++failed_auths_[provider];
    if (count >= 5) {
        // Logging would happen through AuditLog but we don't have a ref here;
        // threshold detection is the responsibility of the caller
    }
}

void SecurityMonitor::reset_failed_auths(const std::string& provider) {
    std::lock_guard<std::mutex> lock(mtx_);
    failed_auths_[provider] = 0;
}

bool SecurityMonitor::check_path_traversal(const std::string& path) {
    std::lock_guard<std::mutex> lock(mtx_);

    if (path.find("../") != std::string::npos ||
        path.find("..\\") != std::string::npos)
        return true;

    if (path.find('~') != std::string::npos) {
        if (!starts_with_home(path)) return true;
    }

    return false;
}

bool SecurityMonitor::detect_sql_injection(const std::string& sql) {
    std::lock_guard<std::mutex> lock(mtx_);

    static const std::regex sqli_patterns(
        R"((\bOR\b|\bAND\b|\bUNION\b|\bSELECT\b|\bFROM\b|\bWHERE\b|\bDROP\b|\bDELETE\b|\bINSERT\b|\bUPDATE\b|\bALTER\b|\bCREATE\b|\bEXEC\b|\bGRANT\b|\bREVOKE\b))",
        std::regex::icase | std::regex::optimize
    );

    if (sql.find('\'') != std::string::npos)
        return true;

    if (sql.find("--") != std::string::npos)
        return true;

    if (sql.find("/*") != std::string::npos)
        return true;

    if (sql.find(';') != std::string::npos)
        return true;

    if (std::regex_search(sql, sqli_patterns))
        return true;

    static const std::regex tautology(
        R"(\d+\s*=\s*\d+)",
        std::regex::optimize
    );
    if (std::regex_search(sql, tautology))
        return true;

    return false;
}

} // namespace security
} // namespace haql_insight

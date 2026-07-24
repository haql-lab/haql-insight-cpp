#include "haql_insight/security/sanitizer.h"

#include <cstdlib>
#include <unistd.h>
#include <pwd.h>
#include <algorithm>
#include <cstring>

namespace haql_insight {
namespace security {

namespace {

std::string get_home_dir() {
    const char* home = std::getenv("HOME");
    if (home) return home;
    struct passwd* pw = getpwuid(getuid());
    if (pw && pw->pw_dir) return pw->pw_dir;
    return {};
}

std::string expand_tilde(const std::string& path) {
    if (path.empty() || path[0] != '~') return path;
    auto home = get_home_dir();
    if (home.empty()) return {};
    if (path.size() == 1) return home;
    if (path[1] == '/' || path[1] == '\0') return home + path.substr(1);
    return {};
}

bool starts_with_dir(const std::string& path, const std::string& dir) {
    if (path.size() < dir.size()) return false;
    if (path.compare(0, dir.size(), dir) != 0) return false;
    return path.size() == dir.size() || path[dir.size()] == '/';
}

} // anonymous namespace

const std::vector<std::string>& Sanitizer::allowed_data_dirs() {
    static const std::vector<std::string> dirs = []{
        auto home = get_home_dir();
        std::vector<std::string> d;
        d.push_back(home + "/.opd");
        d.push_back(home + "/Desktop");
        d.push_back(home + "/Desktop/Haql-insight");
        d.push_back(home + "/Desktop/haql-insight-cpp");
        d.push_back("/tmp");
        return d;
    }();
    return dirs;
}

std::string Sanitizer::sanitize_path(const std::string& user_path) {
    if (user_path.empty()) return {};

    auto expanded = expand_tilde(user_path);
    if (expanded.empty()) return {};

    char* raw = realpath(expanded.c_str(), nullptr);
    std::string resolved;
    if (raw) {
        resolved = raw;
        std::free(raw);
    } else {
        auto slash = expanded.rfind('/');
        if (slash == std::string::npos) return {};
        std::string parent = expanded.substr(0, slash);
        if (parent.empty()) parent = "/";
        char* parent_raw = realpath(parent.c_str(), nullptr);
        if (!parent_raw) return {};
        resolved = std::string(parent_raw) + "/" + expanded.substr(slash + 1);
        std::free(parent_raw);
    }

    for (const auto& dir : allowed_data_dirs()) {
        if (starts_with_dir(resolved, dir)) return resolved;
    }
    return {};
}

std::string Sanitizer::sanitize_sql(const std::string& sql) {
    if (sql.empty()) return {};

    std::string upper;
    upper.reserve(sql.size());
    for (unsigned char ch : sql) {
        upper.push_back(static_cast<char>(std::toupper(ch)));
    }

    if (sql.find("--") != std::string::npos ||
        sql.find("/*") != std::string::npos ||
        sql.find("*/") != std::string::npos)
        return {};

    static const char* blocked[] = {
        "DROP", "DELETE", "TRUNCATE", "ALTER", "CREATE",
        "INSERT", "UPDATE", "GRANT", "REVOKE", "EXEC"
    };

    for (auto kw : blocked) {
        size_t pos = 0;
        size_t klen = std::strlen(kw);
        while ((pos = upper.find(kw, pos)) != std::string::npos) {
            bool word_start = (pos == 0 || !std::isalpha(static_cast<unsigned char>(upper[pos - 1])));
            bool word_end   = (pos + klen >= upper.size() || !std::isalpha(static_cast<unsigned char>(upper[pos + klen])));
            if (word_start && word_end) return {};
            pos += klen;
        }
    }

    bool in_single = false, in_double = false;
    int stmt_count = 0;
    for (size_t i = 0; i < sql.size(); ++i) {
        char c = sql[i];
        if (c == '\'' && !in_double) in_single = !in_single;
        else if (c == '"' && !in_single) in_double = !in_double;
        else if (c == ';' && !in_single && !in_double) {
            if (++stmt_count > 1) return {};
        }
    }

    return sql;
}

std::string Sanitizer::sanitize_command(const std::string& input) {
    if (input.empty()) return {};

    static const char metachars[] = {
        ';', '&', '|', '`', '$', '(', ')', '{', '}', '!', '<', '>', '\n', '\r'
    };

    for (char mc : metachars) {
        if (input.find(mc) != std::string::npos) return {};
    }

    if (input.find("\\n") != std::string::npos) return {};
    if (input.find("\\r") != std::string::npos) return {};

    return input;
}

std::string Sanitizer::validate_filename(const std::string& name) {
    if (name.empty()) return {};
    if (name.size() > 255) return {};
    if (name[0] == '.') return {};
    if (name.find('/') != std::string::npos) return {};
    if (name.find('\\') != std::string::npos) return {};
    if (name.find('\0') != std::string::npos) return {};

    for (unsigned char c : name) {
        if (c < 32 || c == 127) return {};
    }

    return name;
}

} // namespace security
} // namespace haql_insight

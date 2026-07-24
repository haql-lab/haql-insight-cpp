#pragma once

#include <string>
#include <vector>

namespace haql_insight {
namespace security {

struct Sanitizer {
    static std::string sanitize_path(const std::string& user_path);
    static std::string sanitize_sql(const std::string& sql);
    static std::string sanitize_command(const std::string& input);
    static std::string validate_filename(const std::string& name);

    static const std::vector<std::string>& allowed_data_dirs();
};

} // namespace security
} // namespace haql_insight

#pragma once

#include <string>

namespace haql_insight {
namespace security {

class FileSandbox {
public:
    std::string read_path(const std::string& user_path) const;
    std::string write_path(const std::string& user_path) const;
};

} // namespace security
} // namespace haql_insight

#include "haql_insight/security/sandbox.h"
#include "haql_insight/security/sanitizer.h"

namespace haql_insight {
namespace security {

std::string FileSandbox::read_path(const std::string& user_path) const {
    return Sanitizer::sanitize_path(user_path);
}

std::string FileSandbox::write_path(const std::string& user_path) const {
    return Sanitizer::sanitize_path(user_path);
}

} // namespace security
} // namespace haql_insight

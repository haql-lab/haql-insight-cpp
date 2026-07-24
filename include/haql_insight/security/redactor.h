#pragma once

#include <string>
#include <vector>

namespace haql_insight {
namespace security {

class Redactor {
public:
    std::string redact_text(const std::string& text) const;
    std::string redact_table(const std::string& text) const;

    void add_pattern(const std::string& regex_str, const std::string& replacement);

private:
    struct Pattern {
        std::string regex_str;
        std::string replacement;
    };
    std::vector<Pattern> patterns_;
    std::string apply_patterns(const std::string& text) const;
};

extern Redactor global_redactor;

} // namespace security
} // namespace haql_insight

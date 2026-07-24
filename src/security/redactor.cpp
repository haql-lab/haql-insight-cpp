#include "haql_insight/security/redactor.h"

#include <regex>
#include <sstream>

namespace haql_insight {
namespace security {

namespace {

using PatternPair = std::pair<std::string, std::string>;

const std::vector<PatternPair>& default_pattern_pairs() {
    static const std::vector<PatternPair> pats = {
        {"sk-[A-Za-z0-9]{20,}",              "API KEY"},
        {"sk-ant-[A-Za-z0-9]{20,}",          "API KEY"},
        {"AIza[0-9A-Za-z_-]{10,}",           "API KEY"},
        {"ghp_[A-Za-z0-9]{36,}",             "API KEY"},
        {"AKIA[0-9A-Z]{16}",                 "API KEY"},
        {"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\\.[a-zA-Z]{2,}", "EMAIL"},
        {"\\b\\d{3}[-.]?\\d{3}[-.]?\\d{4}\\b", "PHONE"},
        {"\\b\\d{3}-\\d{2}-\\d{4}\\b",      "SSN"},
        {"\\b(?:\\d{4}[ -]?){3}\\d{4}\\b",  "CREDIT CARD"},
        {"-----BEGIN.*?KEY-----",            "PEM KEY"},
    };
    return pats;
}

} // anonymous namespace

void Redactor::add_pattern(const std::string& regex_str, const std::string& replacement) {
    patterns_.push_back({regex_str, replacement});
}

std::string Redactor::redact_text(const std::string& text) const {
    return apply_patterns(text);
}

std::string Redactor::redact_table(const std::string& text) const {
    return apply_patterns(text);
}

std::string Redactor::apply_patterns(const std::string& text) const {
    std::string result = text;

    for (const auto& pp : default_pattern_pairs()) {
        try {
            std::regex re(pp.first);
            result = std::regex_replace(result, re, "[" + pp.second + "]");
        } catch (const std::regex_error&) {
        }
    }

    for (const auto& pat : patterns_) {
        try {
            std::regex re(pat.regex_str);
            result = std::regex_replace(result, re, "[" + pat.replacement + "]");
        } catch (const std::regex_error&) {
        }
    }

    return result;
}

Redactor global_redactor;

} // namespace security
} // namespace haql_insight

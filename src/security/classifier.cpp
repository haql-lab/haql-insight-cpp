#include "haql_insight/security/classifier.h"

#include <regex>
#include <unordered_map>
#include <algorithm>
#include <cctype>

namespace haql_insight {
namespace security {

namespace {

struct PipelinePattern {
    std::string keyword;
    Sensitivity sens;
};

const std::vector<PipelinePattern>& pipeline_patterns() {
    static const std::vector<PipelinePattern> pats = {
        {"pressure",   Sensitivity::Confidential},
        {"press",      Sensitivity::Confidential},
        {"flow_rate",  Sensitivity::Internal},
        {"flow",       Sensitivity::Internal},
        {"corrosion",  Sensitivity::Confidential},
        {"corrosion_rate", Sensitivity::Confidential},
        {"leak",       Sensitivity::Critical},
        {"leak_status",Sensitivity::Critical},
        {"temperature",Sensitivity::Internal},
        {"temp",       Sensitivity::Internal},
        {"composition",Sensitivity::Confidential},
        {"chemical",   Sensitivity::Confidential},
        {"reservoir",  Sensitivity::Restricted},
        {"well",       Sensitivity::Internal},
    };
    return pats;
}

bool icontains(const std::string& haystack, const std::string& needle) {
    if (needle.size() > haystack.size()) return false;
    auto it = std::search(
        haystack.begin(), haystack.end(),
        needle.begin(), needle.end(),
        [](char a, char b) { return std::tolower(static_cast<unsigned char>(a)) == std::tolower(static_cast<unsigned char>(b)); }
    );
    return it != haystack.end();
}

Sensitivity max_sens(const std::string& colname) {
    Sensitivity s = Sensitivity::Public;
    for (const auto& pp : pipeline_patterns()) {
        if (icontains(colname, pp.keyword)) {
            if (static_cast<int>(pp.sens) > static_cast<int>(s))
                s = pp.sens;
        }
    }
    return s;
}

const std::vector<std::pair<std::string, std::regex>>& pii_patterns() {
    static const auto pats = new std::vector<std::pair<std::string, std::regex>>({
        {"email",     std::regex(R"([a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,})")},
        {"phone",     std::regex(R"(\b\d{3}[-.]?\d{3}[-.]?\d{4}\b)")},
        {"ssn",       std::regex(R"(\b\d{3}-\d{2}-\d{4}\b)")},
        {"credit_card", std::regex(R"(\b(?:\d{4}[ -]?){3}\d{4}\b)")},
        {"zip_code",  std::regex(R"(\b\d{5}(?:-\d{4})?\b)")},
    });
    return *pats;
}

const std::vector<std::pair<std::string, std::regex>>& secret_patterns() {
    static const auto pats = new std::vector<std::pair<std::string, std::regex>>({
        {"openai_key",    std::regex(R"(sk-[A-Za-z0-9]{20,})")},
        {"anthropic_key", std::regex(R"(sk-ant-[A-Za-z0-9]{20,})")},
        {"gemini_key",    std::regex(R"(AIza[0-9A-Za-z_-]{10,})")},
        {"github_token",  std::regex(R"(ghp_[A-Za-z0-9]{36,})")},
        {"aws_key",       std::regex(R"(AKIA[0-9A-Z]{16})")},
        {"pem_key",       std::regex(R"(-----BEGIN.*?KEY-----)")},
    });
    return *pats;
}

} // anonymous namespace

ClassificationResult DataClassifier::classify_columns(const std::vector<std::string>& column_names) {
    ClassificationResult res;
    Sensitivity max_s = Sensitivity::Public;

    for (const auto& col : column_names) {
        auto s = max_sens(col);
        if (static_cast<int>(s) > static_cast<int>(max_s)) {
            max_s = s;
        }
        if (s > Sensitivity::Public) {
            res.sensitive_columns.push_back(col);
        }
    }

    res.sensitivity = max_s;
    res.contains_pii = false;
    res.contains_secrets = false;
    res.ai_safe = (static_cast<int>(max_s) < static_cast<int>(Sensitivity::Confidential));
    return res;
}

ClassificationResult DataClassifier::classify_dataframe(const DataFrame& df) {
    ClassificationResult res = classify_columns(df.columns);

    for (const auto& col : df.columns) {
        auto vals = df.get_string_column(col);
        size_t limit = std::min<size_t>(vals.size(), 100);
        for (size_t i = 0; i < limit; ++i) {
            std::string pii_type = detect_pii_type(vals[i]);
            if (!pii_type.empty()) {
                res.contains_pii = true;
                if (std::find(res.pii_types.begin(), res.pii_types.end(), pii_type) == res.pii_types.end())
                    res.pii_types.push_back(pii_type);
            }
            std::string sec_type = detect_secret_type(vals[i]);
            if (!sec_type.empty()) {
                res.contains_secrets = true;
                if (std::find(res.secret_types.begin(), res.secret_types.end(), sec_type) == res.secret_types.end())
                    res.secret_types.push_back(sec_type);
            }
        }
    }

    if (res.contains_pii || res.contains_secrets)
        res.ai_safe = false;

    return res;
}

ClassificationResult DataClassifier::check_text_for_secrets(const std::string& text) {
    ClassificationResult res;
    for (const auto& [type, re] : secret_patterns()) {
        if (std::regex_search(text, re)) {
            res.contains_secrets = true;
            if (std::find(res.secret_types.begin(), res.secret_types.end(), type) == res.secret_types.end())
                res.secret_types.push_back(type);
        }
    }
    res.ai_safe = !res.contains_secrets;
    return res;
}

bool DataClassifier::is_ai_safe(const std::vector<std::string>& column_names) {
    auto res = classify_columns(column_names);
    return res.ai_safe;
}

std::string DataClassifier::detect_pii_type(const std::string& val) {
    for (const auto& [type, re] : pii_patterns()) {
        if (std::regex_search(val, re)) return type;
    }
    return {};
}

std::string DataClassifier::detect_secret_type(const std::string& val) {
    for (const auto& [type, re] : secret_patterns()) {
        if (std::regex_search(val, re)) return type;
    }
    return {};
}

DataClassifier global_classifier;

} // namespace security
} // namespace haql_insight

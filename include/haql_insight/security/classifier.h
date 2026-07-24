#pragma once

#include <string>
#include <vector>
#include "../types.h"

namespace haql_insight {
namespace security {

struct ClassificationResult {
    Sensitivity sensitivity{Sensitivity::Public};
    bool contains_pii{false};
    bool contains_secrets{false};
    std::vector<std::string> pii_types;
    std::vector<std::string> secret_types;
    std::vector<std::string> sensitive_columns;
    bool ai_safe{true};
};

class DataClassifier {
public:
    ClassificationResult classify_columns(const std::vector<std::string>& column_names);
    ClassificationResult classify_dataframe(const DataFrame& df);
    ClassificationResult check_text_for_secrets(const std::string& text);
    bool is_ai_safe(const std::vector<std::string>& column_names);

private:
    std::string detect_pii_type(const std::string& val);
    std::string detect_secret_type(const std::string& val);
};

extern DataClassifier global_classifier;

} // namespace security
} // namespace haql_insight

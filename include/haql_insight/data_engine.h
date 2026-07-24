#pragma once

#include <string>
#include "types.h"

namespace haql_insight {

class DataEngine {
public:
    DataFrame load(const std::string& path);
    DataFrame query(const std::string& sql);
    void save(const DataFrame& df, const std::string& path, const std::string& compression = "zstd");
    DataFrame from_csv(const std::string& path);
    DataFrame from_json(const std::string& path);

private:
    DataFrame parse_csv(const std::string& content);
    DataFrame parse_json(const std::string& content);
    std::string read_file(const std::string& path);
    void write_file(const std::string& path, const std::string& content);
};

} // namespace haql_insight

#include "haql_insight/data_engine.h"
#include <nlohmann/json.hpp>
#include <fstream>
#include <sstream>
#include <algorithm>

namespace haql_insight {

// ---------------------------------------------------------------------------
// CSV line parser (file-local helper)
// ---------------------------------------------------------------------------
static std::vector<std::string> split_csv(const std::string& line) {
    std::vector<std::string> fields;
    std::string field;
    bool in_quotes = false;

    for (size_t i = 0; i < line.size(); ++i) {
        char c = line[i];
        if (c == '"') {
            if (in_quotes && i + 1 < line.size() && line[i + 1] == '"') {
                field += '"';
                ++i;
            } else {
                in_quotes = !in_quotes;
            }
        } else if (c == ',' && !in_quotes) {
            fields.push_back(field);
            field.clear();
        } else {
            field += c;
        }
    }
    fields.push_back(field);
    return fields;
}

// ---------------------------------------------------------------------------
// DataEngine
// ---------------------------------------------------------------------------
DataFrame DataEngine::load(const std::string& path) {
    if (path.size() >= 4 && path.substr(path.size() - 4) == ".csv")
        return from_csv(path);
    if (path.size() >= 5 && path.substr(path.size() - 5) == ".json")
        return from_json(path);
    return {};
}

DataFrame DataEngine::from_csv(const std::string& path) {
    return parse_csv(read_file(path));
}

DataFrame DataEngine::from_json(const std::string& path) {
    return parse_json(read_file(path));
}

// ---------------------------------------------------------------------------
// CSV parsing
// ---------------------------------------------------------------------------
DataFrame DataEngine::parse_csv(const std::string& content) {
    DataFrame df;
    std::istringstream stream(content);
    std::string line;

    // Header row
    if (!std::getline(stream, line))
        return df;
    if (line.empty())
        return df;

    auto headers = split_csv(line);
    df.columns = headers;
    for (const auto& h : headers)
        df.col_info.push_back({h, ColumnType::String});

    // Data rows
    while (std::getline(stream, line)) {
        if (line.empty())
            continue;
        auto fields = split_csv(line);
        Row row;
        for (size_t i = 0; i < headers.size() && i < fields.size(); ++i)
            row[headers[i]] = fields[i];
        df.rows.push_back(std::move(row));
    }

    // Infer numeric columns
    for (size_t ci = 0; ci < df.columns.size() && ci < df.col_info.size(); ++ci) {
        bool all_num = true;
        bool has_dot = false;
        int checked = 0;
        for (auto& row : df.rows) {
            auto it = row.find(df.columns[ci]);
            if (it == row.end() || it->second.empty()) continue;
            ++checked;
            const auto& s = it->second;
            bool is_num = true;
            bool saw_dot = false;
            for (size_t si = 0; si < s.size(); ++si) {
                char c = s[si];
                if ((c == '-' || c == '+') && si == 0) continue;
                if (c == '.') { saw_dot = true; continue; }
                if (c < '0' || c > '9') { is_num = false; break; }
            }
            if (!is_num) { all_num = false; break; }
            if (saw_dot) has_dot = true;
        }
        if (all_num && checked > 0)
            df.col_info[ci].type = has_dot ? ColumnType::Float : ColumnType::Integer;
    }

    return df;
}

// ---------------------------------------------------------------------------
// JSON parsing  (nlohmann/json, array of objects)
// ---------------------------------------------------------------------------
DataFrame DataEngine::parse_json(const std::string& content) {
    DataFrame df;
    auto j = nlohmann::json::parse(content, nullptr, false);
    if (j.is_discarded() || !j.is_array() || j.empty())
        return df;

    // Columns from first object keys
    for (auto it = j[0].begin(); it != j[0].end(); ++it) {
        df.columns.push_back(it.key());
        df.col_info.push_back({it.key(), ColumnType::String});
    }

    for (const auto& obj : j) {
        if (!obj.is_object()) continue;
        Row row;
        for (const auto& col : df.columns) {
            auto it = obj.find(col);
            if (it != obj.end() && !it->is_null()) {
                if (it->is_string())
                    row[col] = it->get<std::string>();
                else
                    row[col] = it->dump();
            }
        }
        df.rows.push_back(std::move(row));
    }

    // Infer numeric types from JSON value types
    for (size_t ci = 0; ci < j[0].size() && ci < df.columns.size(); ++ci) {
        auto& key = df.columns[ci];
        bool all_num = true;
        bool is_int = true;
        for (const auto& obj : j) {
            if (!obj.is_object()) continue;
            auto it = obj.find(key);
            if (it == obj.end() || it->is_null()) continue;
            if (!it->is_number()) { all_num = false; break; }
            if (!it->is_number_integer()) is_int = false;
        }
        if (all_num)
            df.col_info[ci].type = is_int ? ColumnType::Integer : ColumnType::Float;
    }

    return df;
}

// ---------------------------------------------------------------------------
// Query (DuckDB not available in this build)
// ---------------------------------------------------------------------------
DataFrame DataEngine::query(const std::string& sql) {
    (void)sql;
    DataFrame df;
    df.columns = {"error"};
    df.col_info = {{"error", ColumnType::String}};
    Row err_row;
    err_row["error"] = "Query requires DuckDB which is not linked in this build";
    df.rows.push_back(std::move(err_row));
    return df;
}

// ---------------------------------------------------------------------------
// Save (CSV output)
// ---------------------------------------------------------------------------
void DataEngine::save(const DataFrame& df, const std::string& path,
                      const std::string& /*compression*/) {
    std::ostringstream out;

    // Header
    for (size_t i = 0; i < df.columns.size(); ++i) {
        if (i > 0) out << ',';
        out << df.columns[i];
    }
    out << '\n';

    // Rows
    for (const auto& row : df.rows) {
        for (size_t i = 0; i < df.columns.size(); ++i) {
            if (i > 0) out << ',';
            auto it = row.find(df.columns[i]);
            if (it == row.end()) continue;

            bool needs_quoting = it->second.find(',') != std::string::npos ||
                                 it->second.find('"') != std::string::npos ||
                                 it->second.find('\n') != std::string::npos;
            if (needs_quoting) {
                out << '"';
                for (char c : it->second) {
                    if (c == '"') out << "\"\"";
                    else         out << c;
                }
                out << '"';
            } else {
                out << it->second;
            }
        }
        out << '\n';
    }

    write_file(path, out.str());
}

// ---------------------------------------------------------------------------
// File I/O
// ---------------------------------------------------------------------------
std::string DataEngine::read_file(const std::string& path) {
    std::ifstream f(path);
    if (!f) return {};
    return std::string((std::istreambuf_iterator<char>(f)),
                        std::istreambuf_iterator<char>());
}

void DataEngine::write_file(const std::string& path, const std::string& content) {
    std::ofstream f(path);
    f << content;
}

} // namespace haql_insight

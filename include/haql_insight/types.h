#pragma once

#include <string>
#include <vector>
#include <unordered_map>
#include <variant>
#include <optional>
#include <chrono>

namespace haql_insight {

// ---------------------------------------------------------------------------
// Core data types
// ---------------------------------------------------------------------------
using Row = std::unordered_map<std::string, std::string>;
using Table = std::vector<Row>;
using ColumnNames = std::vector<std::string>;

enum class ColumnType { String, Integer, Float, Bool, Null };

struct ColumnInfo {
    std::string name;
    ColumnType type{ColumnType::Null};
};

struct DataFrame {
    ColumnNames columns;
    std::vector<ColumnInfo> col_info;
    Table rows;

    size_t num_rows() const { return rows.size(); }
    size_t num_cols() const { return columns.size(); }

    std::vector<double> get_double_column(const std::string& name) const {
        std::vector<double> out;
        for (const auto& row : rows) {
            auto it = row.find(name);
            if (it != row.end() && !it->second.empty()) {
                try { out.push_back(std::stod(it->second)); }
                catch (...) {}
            }
        }
        return out;
    }

    std::vector<int64_t> get_int_column(const std::string& name) const {
        std::vector<int64_t> out;
        for (const auto& row : rows) {
            auto it = row.find(name);
            if (it != row.end() && !it->second.empty()) {
                try { out.push_back(std::stoll(it->second)); }
                catch (...) {}
            }
        }
        return out;
    }

    std::vector<std::string> get_string_column(const std::string& name) const {
        std::vector<std::string> out;
        for (const auto& row : rows) {
            auto it = row.find(name);
            if (it != row.end()) out.push_back(it->second);
        }
        return out;
    }
};

// ---------------------------------------------------------------------------
// Sensitivity classification
// ---------------------------------------------------------------------------
enum class Sensitivity {
    Public = 0,
    Internal = 1,
    Confidential = 2,
    Restricted = 3,
    Critical = 4
};

std::string sensitivity_to_string(Sensitivity s);
Sensitivity string_to_sensitivity(const std::string& s);

// ---------------------------------------------------------------------------
// Result types
// ---------------------------------------------------------------------------
struct CmdResult {
    std::string title;
    std::string text_body;
    bool is_table{false};
};

// ---------------------------------------------------------------------------
// Timestamp
// ---------------------------------------------------------------------------
inline std::string now_iso8601() {
    auto now = std::chrono::system_clock::now();
    auto tt = std::chrono::system_clock::to_time_t(now);
    auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(
        now.time_since_epoch()) % 1000;
    char buf[32];
    std::strftime(buf, sizeof(buf), "%Y-%m-%dT%H:%M:%S", std::gmtime(&tt));
    return std::string(buf) + "." + std::to_string(ms.count()) + "Z";
}

} // namespace haql_insight

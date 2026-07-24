#include "haql_insight/commands.h"
#include "haql_insight/data_engine.h"
#include "haql_insight/math_util.h"
#include "haql_insight/vault.h"
#include "haql_insight/security/sanitizer.h"
#include "haql_insight/security/sandbox.h"
#include "haql_insight/security/audit.h"
#include "haql_insight/security/monitor.h"

#include <fmt/core.h>
#include <nlohmann/json.hpp>

#include <algorithm>
#include <cctype>
#include <cmath>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <functional>
#include <numeric>
#include <sstream>
#include <vector>

namespace haql_insight {

namespace {

std::string trim(const std::string& s) {
    auto start = s.begin();
    while (start != s.end() && std::isspace(static_cast<unsigned char>(*start)))
        ++start;
    auto end = s.end();
    while (end != start && std::isspace(static_cast<unsigned char>(*(end - 1))))
        --end;
    return std::string(start, end);
}

std::vector<std::string> split(const std::string& s, char delim) {
    std::vector<std::string> parts;
    std::string cur;
    for (char c : s) {
        if (c == delim) {
            if (!cur.empty()) {
                parts.push_back(cur);
                cur.clear();
            }
        } else {
            cur += c;
        }
    }
    if (!cur.empty())
        parts.push_back(cur);
    return parts;
}

bool starts_with(const std::string& str, const std::string& prefix) {
    return str.size() >= prefix.size() &&
           str.compare(0, prefix.size(), prefix) == 0;
}

struct TableBuilder {
    std::vector<std::string> headers;
    std::vector<std::vector<std::string>> rows;
    std::vector<size_t> widths;

    void add_header(std::vector<std::string> h) {
        headers = std::move(h);
        widths.resize(headers.size(), 0);
        for (size_t i = 0; i < headers.size(); ++i)
            widths[i] = headers[i].size();
    }

    void add_row(std::vector<std::string> r) {
        if (r.size() > widths.size())
            widths.resize(r.size(), 0);
        for (size_t i = 0; i < r.size(); ++i) {
            if (r[i].size() > widths[i])
                widths[i] = r[i].size();
        }
        rows.push_back(std::move(r));
    }

    std::string render() const {
        if (headers.empty() && rows.empty())
            return {};

        auto sep = [&]() -> std::string {
            std::string s = "+";
            for (auto w : widths)
                s += std::string(w + 2, '-') + "+";
            return s + "\n";
        };

        auto fmt_row = [&](const std::vector<std::string>& cells) -> std::string {
            std::string s = "|";
            for (size_t i = 0; i < widths.size(); ++i) {
                auto val = i < cells.size() ? cells[i] : "";
                s += " " + val + std::string(widths[i] - val.size(), ' ') + " |";
            }
            return s + "\n";
        };

        std::string result;
        result += sep();
        if (!headers.empty())
            result += fmt_row(headers);
        result += sep();
        for (auto& r : rows)
            result += fmt_row(r);
        result += sep();
        return result;
    }
};

std::string fmt_double(double v) {
    if (std::isnan(v) || std::isinf(v))
        return "N/A";
    char buf[32];
    auto len = std::snprintf(buf, sizeof(buf), "%.4f", v);
    return std::string(buf, static_cast<size_t>(len));
}

bool is_numeric_column(const DataFrame& df, const std::string& col) {
    for (auto& ci : df.col_info) {
        if (ci.name == col)
            return ci.type == ColumnType::Integer || ci.type == ColumnType::Float;
    }
    return false;
}

std::vector<double> get_col(const DataFrame& df, const std::string& col) {
    return df.get_double_column(col);
}

bool is_temporal_col(const std::string& name) {
    auto lc = name;
    std::transform(lc.begin(), lc.end(), lc.begin(), ::tolower);
    return lc == "index" || lc == "timestamp" || lc == "time" || lc == "date";
}

} // anonymous namespace

// =========================================================================
// CommandExecutor
// =========================================================================

CmdResult CommandExecutor::execute(const std::string& user_input) {
    auto input = trim(user_input);
    if (input.empty())
        return CmdResult{};

    auto tokens = split(input, ' ');
    if (tokens.empty())
        return CmdResult{};

    auto cmd_name = tokens[0];
    std::vector<std::string> args(tokens.begin() + 1, tokens.end());

    using Handler = std::function<CmdResult(const std::vector<std::string>&)>;

    Handler best_handler;
    std::string best_name;

    auto try_dispatch = [&](const std::string& prefix, Handler h) {
        if (cmd_name == prefix) {
            best_handler = std::move(h);
            best_name = prefix;
            return true;
        }
        if (cmd_name.size() >= 2 && starts_with(prefix, cmd_name)) {
            if (best_name.empty() || prefix.size() < best_name.size()) {
                best_handler = std::move(h);
                best_name = prefix;
            }
        }
        return false;
    };

    try_dispatch("/analyze",  [this](auto& a) { return cmd_analyze(a); });
    try_dispatch("/detect",   [this](auto& a) { return cmd_detect(a); });
    try_dispatch("/patterns", [this](auto& a) { return cmd_patterns(a); });
    try_dispatch("/forecast", [this](auto& a) { return cmd_forecast(a); });
    try_dispatch("/report",   [this](auto& a) { return cmd_report(a); });
    try_dispatch("/query",    [this](auto& a) { return cmd_query(a); });
    try_dispatch("/ingest",   [this](auto& a) { return cmd_ingest(a); });
    try_dispatch("/configure",[this](auto& a) { return cmd_configure(a); });
    try_dispatch("/vault",    [this](auto& a) { return cmd_vault(a); });
    try_dispatch("/chat",     [this](auto& a) { return cmd_chat(a); });
    try_dispatch("/benchmark",[this](auto& a) { return cmd_benchmark(a); });
    try_dispatch("/help",     [this](auto& a) { return cmd_help(a); });
    try_dispatch("/version",  [this](auto& a) { return cmd_version(a); });
    try_dispatch("/clear",    [](auto&) -> CmdResult { return {"/clear", "", false}; });
    try_dispatch("/exit",     [](auto&) -> CmdResult { return {"/exit", "", false}; });

    if (best_handler) {
        security::AuditLog audit("commands");
        audit.command(user_input, cmd_name, "ok");
        return best_handler(args);
    }

    return CmdResult{
        "Unknown command",
        fmt::format("Unknown command '{}'. Type /help for available commands.", cmd_name),
        false
    };
}

std::vector<std::pair<std::string, std::string>> CommandExecutor::command_list() const {
    return {
        {"/analyze <path> [-o output]", "Compute basic statistics per numeric column"},
        {"/detect <path> [-t threshold]", "Z-score anomaly detection on numeric columns"},
        {"/patterns <path>", "Trend analysis and pattern detection"},
        {"/forecast <path> [-h horizon] [--seasonal period]", "Time series forecasting"},
        {"/report <path> [-f fmt] [-o output]", "Comprehensive statistical report"},
        {"/query <path> [sql]", "Execute DuckDB SQL query on file"},
        {"/ingest <path> [-f csv|json] [--compression zstd]", "Convert CSV/JSON to our format"},
        {"/configure", "Configure providers and settings"},
        {"/vault <list|set|delete> [key] [value]", "Manage encrypted key-value storage"},
        {"/chat <message>", "Send message to LLM chat"},
        {"/benchmark", "Run performance benchmarks"},
        {"/help", "Show this help"},
        {"/version", "Show version"},
        {"/clear", "Clear the screen"},
        {"/exit", "Exit the application"},
    };
}

std::pair<std::string, std::string> CommandExecutor::parse_flags(
    const std::vector<std::string>& args,
    std::vector<std::string>& positional)
{
    positional.clear();
    std::string flag_name;
    std::string flag_value;

    for (size_t i = 0; i < args.size(); ++i) {
        if (starts_with(args[i], "-")) {
            flag_name = args[i];
            if (i + 1 < args.size() && !starts_with(args[i + 1], "-")) {
                flag_value = args[i + 1];
                ++i;
            } else {
                flag_value.clear();
            }
        } else {
            positional.push_back(args[i]);
        }
    }

    return {flag_name, flag_value};
}

// =========================================================================
// /analyze
// =========================================================================

CmdResult CommandExecutor::cmd_analyze(const std::vector<std::string>& args) {
    std::vector<std::string> positional;
    auto flags = parse_flags(args, positional);

    if (positional.empty())
        return {"Analyze Error", "Usage: /analyze <path> [-o output]", false};

    security::FileSandbox sandbox;
    auto path = sandbox.read_path(positional[0]);

    DataEngine engine;
    DataFrame df;
    try {
        df = engine.load(path);
    } catch (const std::exception& e) {
        return {"Analyze Error",
                fmt::format("Failed to load '{}': {}", positional[0], e.what()), false};
    }

    std::string out;
    out += fmt::format("File: {}\n", positional[0]);
    out += fmt::format("Records: {}  Columns: {}\n\n", df.num_rows(), df.num_cols());

    for (auto& col : df.columns) {
        if (!is_numeric_column(df, col))
            continue;
        auto vals = get_col(df, col);
        if (vals.empty())
            continue;

        auto m = MathUtil::mean(vals);
        auto s = MathUtil::stddev(vals);
        auto anoms = MathUtil::find_anomalies(vals, 3.0);

        out += fmt::format("  {}:\n", col);
        out += fmt::format("    Mean:        {}\n", fmt_double(m));
        out += fmt::format("    StdDev:      {}\n", fmt_double(s));
        out += fmt::format("    Anomalies:   {} (|z|>3)\n", anoms.size());
    }

    bool has_pin = false, has_pout = false;
    for (auto& col : df.columns) {
        if (col == "pressure_in")  has_pin = true;
        if (col == "pressure_out") has_pout = true;
    }
    if (has_pin && has_pout) {
        auto pin  = get_col(df, "pressure_in");
        auto pout = get_col(df, "pressure_out");
        std::vector<double> delta;
        size_t n = std::min(pin.size(), pout.size());
        delta.reserve(n);
        for (size_t i = 0; i < n; ++i)
            delta.push_back(pin[i] - pout[i]);

        out += "\n  Delta P (pressure_in - pressure_out):\n";
        out += fmt::format("    Mean:        {}\n", fmt_double(MathUtil::mean(delta)));
        out += fmt::format("    StdDev:      {}\n", fmt_double(MathUtil::stddev(delta)));
        out += fmt::format("    Anomalies:   {}\n", MathUtil::find_anomalies(delta, 3.0).size());
    }

    auto [flag, fval] = flags;
    if (flag == "-o" && !fval.empty()) {
        auto out_path = sandbox.write_path(fval);
        std::ofstream ofs(out_path);
        if (ofs) {
            ofs << out;
            out += fmt::format("\nOutput written to: {}\n", out_path);
        }
    }

    return {"Analyze", out, false};
}

// =========================================================================
// /detect
// =========================================================================

CmdResult CommandExecutor::cmd_detect(const std::vector<std::string>& args) {
    if (args.empty())
        return {"Detect Error", "Usage: /detect <path> [-t threshold]", false};

    auto path = args[0];
    double threshold = 3.0;
    for (size_t i = 1; i < args.size(); ++i) {
        if (args[i] == "-t" && i + 1 < args.size()) {
            try { threshold = std::stod(args[i + 1]); } catch (...) {}
            ++i;
        }
    }

    security::FileSandbox sandbox;
    DataEngine engine;
    DataFrame df;
    try {
        df = engine.load(sandbox.read_path(path));
    } catch (const std::exception& e) {
        return {"Detect Error",
                fmt::format("Failed to load '{}': {}", path, e.what()), false};
    }

    TableBuilder tb;
    tb.add_header({"Column", "Count", "Anomalies", "Percentage"});

    size_t total_anomalies = 0;
    size_t total_values = 0;

    for (auto& col : df.columns) {
        if (!is_numeric_column(df, col))
            continue;
        auto vals = get_col(df, col);
        if (vals.empty())
            continue;

        auto anoms = MathUtil::find_anomalies(vals, threshold);
        double pct = (static_cast<double>(anoms.size()) / vals.size()) * 100.0;

        char pct_buf[16];
        std::snprintf(pct_buf, sizeof(pct_buf), "%.2f%%", pct);

        tb.add_row({col, std::to_string(vals.size()),
                     std::to_string(anoms.size()), pct_buf});
        total_anomalies += anoms.size();
        total_values += vals.size();
    }

    std::string body = tb.render();
    body += fmt::format("\nTotal anomalies: {} / {} values ({:.2f}%)\n",
                        total_anomalies, total_values,
                        total_values > 0
                            ? (static_cast<double>(total_anomalies) / total_values) * 100.0
                            : 0.0);
    body += fmt::format("Threshold: z-score > {:.1f}\n", threshold);

    return {"Anomaly Detection", body, true};
}

// =========================================================================
// /patterns
// =========================================================================

CmdResult CommandExecutor::cmd_patterns(const std::vector<std::string>& args) {
    if (args.empty())
        return {"Patterns Error", "Usage: /patterns <path>", false};

    security::FileSandbox sandbox;
    DataEngine engine;
    DataFrame df;
    try {
        df = engine.load(sandbox.read_path(args[0]));
    } catch (const std::exception& e) {
        return {"Patterns Error",
                fmt::format("Failed to load '{}': {}", args[0], e.what()), false};
    }

    std::string out;
    out += fmt::format("File: {}\nRecords: {}\n\n", args[0], df.num_rows());

    int found = 0;
    for (auto& col : df.columns) {
        if (found >= 5)
            break;
        if (!is_numeric_column(df, col))
            continue;
        auto vals = get_col(df, col);
        if (vals.size() < 10)
            continue;

        std::vector<double> idx(vals.size());
        for (size_t i = 0; i < vals.size(); ++i)
            idx[i] = static_cast<double>(i);

        auto m  = MathUtil::mean(vals);
        auto s  = MathUtil::stddev(vals);
        auto lr = MathUtil::linear_regression(idx, vals);

        size_t distance = std::max<size_t>(vals.size() / 10, 1);
        auto peaks = MathUtil::find_peaks(vals, distance);

        out += fmt::format("  {}:\n", col);
        out += fmt::format("    Mean:         {}\n", fmt_double(m));
        out += fmt::format("    StdDev:       {}\n", fmt_double(s));
        out += fmt::format("    Trend slope:  {}\n", fmt_double(lr.slope));
        out += fmt::format("    R²:           {}\n", fmt_double(lr.r_squared));
        out += fmt::format("    Peaks:        {} (distance={})\n", peaks.size(), distance);
        ++found;
    }

    if (found == 0)
        out += "No numeric columns with >=10 values found.\n";

    return {"Pattern Analysis", out, false};
}

// =========================================================================
// /forecast
// =========================================================================

CmdResult CommandExecutor::cmd_forecast(const std::vector<std::string>& args) {
    if (args.empty())
        return {"Forecast Error", "Usage: /forecast <path> [-h horizon] [--seasonal period]", false};

    auto path = args[0];
    size_t horizon = 10;
    size_t seasonal_period = 24;

    for (size_t i = 1; i < args.size(); ++i) {
        if (args[i] == "-h" && i + 1 < args.size()) {
            try { horizon = std::stoul(args[i + 1]); } catch (...) {}
            ++i;
        } else if (args[i] == "--seasonal" && i + 1 < args.size()) {
            try { seasonal_period = std::stoul(args[i + 1]); } catch (...) {}
            ++i;
        }
    }

    security::FileSandbox sandbox;
    DataEngine engine;
    DataFrame df;
    try {
        df = engine.load(sandbox.read_path(path));
    } catch (const std::exception& e) {
        return {"Forecast Error",
                fmt::format("Failed to load '{}': {}", path, e.what()), false};
    }

    std::string target_col;
    for (auto& col : df.columns) {
        if (!is_numeric_column(df, col))
            continue;
        if (is_temporal_col(col))
            continue;
        target_col = col;
        break;
    }

    if (target_col.empty())
        return {"Forecast Error", "No suitable numeric column found for forecasting.", false};

    auto vals = get_col(df, target_col);
    if (vals.empty())
        return {"Forecast Error", "Column is empty.", false};

    ForecastResult fc;
    if (vals.size() < seasonal_period * 2) {
        std::vector<double> idx(vals.size());
        for (size_t i = 0; i < vals.size(); ++i)
            idx[i] = static_cast<double>(i);
        auto lr = MathUtil::linear_regression(idx, vals);
        double err = MathUtil::stddev(vals) * 1.96;
        for (size_t i = 0; i < horizon; ++i) {
            double x = static_cast<double>(vals.size() + i);
            double y = lr.slope * x + lr.intercept;
            fc.values.push_back(y);
            fc.lower_ci.push_back(y - err);
            fc.upper_ci.push_back(y + err);
        }
    } else {
        fc = MathUtil::forecast(vals, horizon, seasonal_period);
    }

    TableBuilder tb;
    tb.add_header({"Step", "Forecast", "Lower CI", "Upper CI"});

    for (size_t i = 0; i < horizon && i < fc.values.size(); ++i) {
        auto lc = i < fc.lower_ci.size() ? fmt_double(fc.lower_ci[i]) : "N/A";
        auto uc = i < fc.upper_ci.size() ? fmt_double(fc.upper_ci[i]) : "N/A";
        tb.add_row({std::to_string(i + 1), fmt_double(fc.values[i]), lc, uc});
    }

    std::string body = fmt::format("Column: {}  Horizon: {}  Seasonal: {}\n\n",
                                   target_col, horizon, seasonal_period);
    body += tb.render();

    return {"Forecast", body, true};
}

// =========================================================================
// /report
// =========================================================================

CmdResult CommandExecutor::cmd_report(const std::vector<std::string>& args) {
    std::vector<std::string> positional;
    parse_flags(args, positional);

    if (positional.empty())
        return {"Report Error", "Usage: /report <path> [-f markdown|json|html] [-o output]", false};

    auto path = positional[0];
    std::string format = "markdown";
    std::string out_path;

    for (size_t i = 1; i < args.size(); ++i) {
        if (args[i] == "-f" && i + 1 < args.size()) {
            format = args[i + 1];
            ++i;
        } else if (args[i] == "-o" && i + 1 < args.size()) {
            out_path = args[i + 1];
            ++i;
        }
    }

    security::FileSandbox sandbox;
    DataEngine engine;
    DataFrame df;
    try {
        df = engine.load(sandbox.read_path(path));
    } catch (const std::exception& e) {
        return {"Report Error",
                fmt::format("Failed to load '{}': {}", path, e.what()), false};
    }

    struct ColStats {
        std::string name;
        size_t count;
        double mean, stdv, minv, maxv, p25, p50, p75, skew, kurt;
    };
    std::vector<ColStats> stats;

    for (auto& col : df.columns) {
        if (!is_numeric_column(df, col))
            continue;
        auto vals = get_col(df, col);
        if (vals.empty())
            continue;

        stats.push_back({
            col, vals.size(),
            MathUtil::mean(vals),
            MathUtil::stddev(vals),
            MathUtil::min(vals),
            MathUtil::max(vals),
            MathUtil::percentile(vals, 25),
            MathUtil::percentile(vals, 50),
            MathUtil::percentile(vals, 75),
            MathUtil::skewness(vals),
            MathUtil::kurtosis(vals)
        });
    }

    std::string body;

    if (format == "json") {
        nlohmann::json j;
        j["file"] = path;
        j["records"] = df.num_rows();
        j["columns"] = df.num_cols();
        j["numeric_columns"] = stats.size();

        for (auto& cs : stats) {
            nlohmann::json cj;
            cj["count"]    = cs.count;
            cj["mean"]     = cs.mean;
            cj["std"]      = cs.stdv;
            cj["min"]      = cs.minv;
            cj["max"]      = cs.maxv;
            cj["p25"]      = cs.p25;
            cj["p50"]      = cs.p50;
            cj["p75"]      = cs.p75;
            cj["skewness"] = cs.skew;
            cj["kurtosis"] = cs.kurt;
            j["columns"][cs.name] = cj;
        }
        body = j.dump(2);
    } else if (format == "html") {
        body += "<!DOCTYPE html>\n<html>\n<head><title>Statistical Report</title></head>\n<body>\n";
        body += fmt::format("<h1>Statistical Report</h1>\n");
        body += fmt::format("<p>File: {} | Records: {} | Columns: {}</p>\n",
                            path, df.num_rows(), df.num_cols());
        body += "<table border='1'>\n<tr>"
                "<th>Column</th><th>Count</th><th>Mean</th><th>Std</th>"
                "<th>Min</th><th>Max</th><th>P25</th><th>P50</th><th>P75</th>"
                "<th>Skew</th><th>Kurtosis</th>"
                "</tr>\n";
        for (auto& cs : stats) {
            body += fmt::format(
                "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td>"
                "<td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td>"
                "<td>{}</td><td>{}</td></tr>\n",
                cs.name, cs.count,
                fmt_double(cs.mean), fmt_double(cs.stdv),
                fmt_double(cs.minv), fmt_double(cs.maxv),
                fmt_double(cs.p25), fmt_double(cs.p50), fmt_double(cs.p75),
                fmt_double(cs.skew), fmt_double(cs.kurt));
        }
        body += "</table>\n</body>\n</html>\n";
    } else {
        body += fmt::format("## Statistical Report\n\n");
        body += fmt::format("**File:** {}  \n", path);
        body += fmt::format("**Records:** {}  **Columns:** {}  **Numeric:** {}\n\n",
                            df.num_rows(), df.num_cols(), stats.size());

        TableBuilder tb;
        tb.add_header({"Column", "Count", "Mean", "Std", "Min", "Max",
                       "P25", "P50", "P75", "Skew", "Kurt"});
        for (auto& cs : stats) {
            tb.add_row({
                cs.name, std::to_string(cs.count),
                fmt_double(cs.mean), fmt_double(cs.stdv),
                fmt_double(cs.minv), fmt_double(cs.maxv),
                fmt_double(cs.p25), fmt_double(cs.p50), fmt_double(cs.p75),
                fmt_double(cs.skew), fmt_double(cs.kurt)
            });
        }
        body += tb.render();
    }

    if (!out_path.empty()) {
        auto out_full = sandbox.write_path(out_path);
        std::ofstream ofs(out_full);
        if (ofs) {
            ofs << body;
            body += fmt::format("\nReport written to: {}\n", out_full);
        }
    }

    return {"Statistical Report", body, format == "markdown"};
}

// =========================================================================
// /query
// =========================================================================

CmdResult CommandExecutor::cmd_query(const std::vector<std::string>& args) {
    if (args.empty())
        return {"Query Error", "Usage: /query <path> [sql]", false};

    auto path = security::FileSandbox().read_path(args[0]);

    std::string sql;
    if (args.size() == 1) {
        sql = "SELECT * FROM read_parquet('" + security::Sanitizer::sanitize_path(path) + "') LIMIT 10";
    } else {
        for (size_t i = 1; i < args.size(); ++i) {
            if (i > 1) sql += " ";
            sql += args[i];
        }
    }

    if (security::SecurityMonitor().detect_sql_injection(sql)) {
        return {"Query Error", "SQL injection detected in query.", false};
    }

    sql = security::Sanitizer::sanitize_sql(sql);

    DataEngine engine;
    DataFrame result;
    try {
        result = engine.query(sql);
    } catch (const std::exception& e) {
        return {"Query Error", fmt::format("Query failed: {}", e.what()), false};
    }

    if (result.columns.empty())
        return {"Query", "Query returned no columns.", false};

    TableBuilder tb;
    tb.add_header(result.columns);

    size_t display = std::min<size_t>(result.rows.size(), 50);
    for (size_t i = 0; i < display; ++i) {
        std::vector<std::string> row;
        row.reserve(result.columns.size());
        for (auto& col : result.columns) {
            auto it = result.rows[i].find(col);
            row.push_back(it != result.rows[i].end() ? it->second : "");
        }
        tb.add_row(std::move(row));
    }

    std::string body = tb.render();
    body += fmt::format("\nShowing {} of {} rows\n", display, result.rows.size());

    return {"Query Result", body, true};
}

// =========================================================================
// /ingest
// =========================================================================

CmdResult CommandExecutor::cmd_ingest(const std::vector<std::string>& args) {
    if (args.empty())
        return {"Ingest Error", "Usage: /ingest <path> [-f csv|json] [--compression zstd]", false};

    auto path = args[0];
    std::string format = "csv";
    std::string compression = "zstd";

    for (size_t i = 1; i < args.size(); ++i) {
        if (args[i] == "-f" && i + 1 < args.size()) {
            format = args[i + 1];
            ++i;
        } else if (args[i] == "--compression" && i + 1 < args.size()) {
            compression = args[i + 1];
            ++i;
        }
    }

    security::FileSandbox sandbox;
    auto safe_path = sandbox.read_path(path);

    bool is_dir = std::filesystem::is_directory(safe_path);

    std::vector<std::string> files;
    if (is_dir) {
        std::string ext = (format == "json") ? ".json" : ".csv";
        for (auto& entry : std::filesystem::directory_iterator(safe_path)) {
            auto p = entry.path().string();
            if (p.size() >= ext.size() &&
                p.compare(p.size() - ext.size(), ext.size(), ext) == 0) {
                files.push_back(entry.path().filename().string());
            }
        }
    } else {
        files.push_back(safe_path);
    }

    if (files.empty())
        return {"Ingest", "No matching files found.", false};

    size_t processed = 0;
    size_t total_rows = 0;
    size_t max_cols  = 0;
    DataEngine engine;

    auto out_ext = (format == "json") ? ".json" : ".csv";

    for (auto& f : files) {
        std::string in_path = is_dir ? (std::filesystem::path(safe_path) / f).string() : f;

        DataFrame df;
        try {
            if (format == "json")
                df = engine.from_json(in_path);
            else
                df = engine.from_csv(in_path);
        } catch (const std::exception&) {
            continue;
        }

        auto p = std::filesystem::path(f);
        std::string stem = p.stem().string();
        std::string out_name = stem + "_converted" + out_ext;

        std::string out_path;
        if (is_dir)
            out_path = (std::filesystem::path(safe_path) / out_name).string();
        else
            out_path = (p.parent_path() / out_name).string();

        try {
            engine.save(df, out_path, compression);
        } catch (const std::exception&) {
            continue;
        }

        ++processed;
        total_rows += df.num_rows();
        if (df.num_cols() > max_cols)
            max_cols = df.num_cols();
    }

    std::string body = fmt::format(
        "Ingestion complete.\n"
        "  Files processed: {}\n"
        "  Total rows:      {}\n"
        "  Max columns:     {}\n"
        "  Format:          {}\n"
        "  Compression:     {}\n",
        processed, total_rows, max_cols, format, compression);

    return {"Ingest", body, false};
}

// =========================================================================
// /vault
// =========================================================================

CmdResult CommandExecutor::cmd_vault(const std::vector<std::string>& args) {
    if (args.empty())
        return {"Vault Error", "Usage: /vault <list|set|delete> [key] [value]", false};

    KeyVault vault;
    auto subcmd = args[0];

    if (subcmd == "list") {
        auto keys = vault.list_keys();
        TableBuilder tb;
        tb.add_header({"Key"});
        for (auto& k : keys)
            tb.add_row({k});
        std::string body = tb.render();
        body += fmt::format("\n{} keys total\n", keys.size());
        return {"Vault - List Keys", body, true};
    }

    if (subcmd == "set") {
        if (args.size() < 3)
            return {"Vault Error", "Usage: /vault set <key> <value>", false};
        vault.set(args[1], args[2]);
        return {"Vault", fmt::format("Key '{}' set successfully.", args[1]), false};
    }

    if (subcmd == "delete") {
        if (args.size() < 2)
            return {"Vault Error", "Usage: /vault delete <key>", false};
        vault.delete_key(args[1]);
        return {"Vault", fmt::format("Key '{}' deleted.", args[1]), false};
    }

    return {"Vault Error",
            fmt::format("Unknown subcommand '{}'. Use: list, set, delete", subcmd), false};
}

// =========================================================================
// /chat, /benchmark, /configure, /help, /version
// =========================================================================

CmdResult CommandExecutor::cmd_chat(const std::vector<std::string>&) {
    return {"Chat", "[LLM chat requires configured provider. Run /configure first.]", false};
}

CmdResult CommandExecutor::cmd_benchmark(const std::vector<std::string>&) {
    return {"Benchmark", "Benchmark not yet implemented in C++", false};
}

CmdResult CommandExecutor::cmd_configure(const std::vector<std::string>&) {
    return {"Configure",
            "Configuration management not yet implemented in C++. "
            "Use the JSON config file directly.", false};
}

CmdResult CommandExecutor::cmd_help(const std::vector<std::string>&) {
    auto cmds = command_list();
    TableBuilder tb;
    tb.add_header({"Command", "Description"});
    for (auto& [cmd, desc] : cmds)
        tb.add_row({cmd, desc});
    return {"Help", tb.render(), true};
}

CmdResult CommandExecutor::cmd_version(const std::vector<std::string>&) {
    return {"Version", "haql-insight v0.2.0", false};
}

} // namespace haql_insight

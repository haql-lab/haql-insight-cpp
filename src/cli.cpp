#include "haql_insight/cli.h"
#include "haql_insight/commands.h"
#include "CLI/CLI11.hpp"
#include <fmt/core.h>
#include <fmt/color.h>

#include <iostream>
#include <string>
#include <csignal>

namespace haql_insight {

int run_cli(int argc, char** argv) {
    CLI::App app{"haql-insight \342\200\224 Pipeline Data Intelligence"};

    std::string analyze_path, analyze_output;
    auto* analyze = app.add_subcommand("analyze", "Analyze a data file");
    analyze->add_option("path", analyze_path, "Path to data file")->required();
    analyze->add_option("-o,--output", analyze_output, "Output file");

    std::string detect_path;
    double detect_threshold = 3.0;
    auto* detect = app.add_subcommand("detect", "Detect anomalies in data");
    detect->add_option("path", detect_path, "Path to data file")->required();
    detect->add_option("-t,--threshold", detect_threshold, "Anomaly threshold (z-score)");

    std::string patterns_path;
    auto* patterns = app.add_subcommand("patterns", "Discover patterns in data");
    patterns->add_option("path", patterns_path, "Path to data file")->required();

    std::string forecast_path;
    int forecast_horizon = 30, forecast_seasonal = 24;
    auto* forecast = app.add_subcommand("forecast", "Generate time-series forecast");
    forecast->add_option("path", forecast_path, "Path to data file")->required();
    forecast->add_option("-n,--horizon", forecast_horizon, "Forecast horizon (steps)");
    forecast->add_option("--seasonal", forecast_seasonal, "Seasonal period");

    std::string report_path, report_format = "txt", report_output;
    auto* report = app.add_subcommand("report", "Generate a report");
    report->add_option("path", report_path, "Path to data file")->required();
    report->add_option("-f,--format", report_format, "Output format (txt|json|html)");
    report->add_option("-o,--output", report_output, "Output file path");

    std::string query_path, query_sql;
    auto* query = app.add_subcommand("query", "Run a SQL query against data");
    query->add_option("path", query_path, "Path to data file")->required();
    query->add_option("sql", query_sql, "SQL query string");

    std::string ingest_path, ingest_format = "csv", ingest_compression;
    auto* ingest = app.add_subcommand("ingest", "Ingest data into the engine");
    ingest->add_option("path", ingest_path, "Path to data file")->required();
    ingest->add_option("-f,--format", ingest_format, "Input format (csv|json)");
    ingest->add_option("--compression", ingest_compression, "Compression (zstd|gzip|none)");

    std::string vault_action, vault_key, vault_value;
    auto* vault = app.add_subcommand("vault", "Manage the secure key vault");
    vault->add_option("action", vault_action, "Action: list | set | delete")->required();
    vault->add_option("key", vault_key, "Key name");
    vault->add_option("value", vault_value, "Value (required for set action)");

    std::string chat_message;
    auto* chat = app.add_subcommand("chat", "Chat with the AI assistant");
    chat->add_option("message", chat_message, "Message to send")->required();

    auto* version = app.add_subcommand("version", "Show version information");
    auto* tui = app.add_subcommand("tui", "Launch the terminal UI");

    app.require_subcommand(0, 1);
    app.set_help_flag("-?,--help", "Show help"); // avoid -h conflict

    try {
        app.parse(argc, argv);
    } catch (const CLI::ParseError& e) {
        return app.exit(e);
    }

    if (app.get_subcommands().empty()) {
        fmt::print("{}", app.help());
        return 0;
    }

    CommandExecutor executor;
    auto dispatch = [&](const std::string& input) -> int {
        auto res = executor.execute(input);
        if (res.is_table) {
            fmt::print("{}\n", res.text_body);
        } else {
            if (!res.title.empty())
                fmt::print(fmt::emphasis::bold, "{}\n", res.title);
            if (!res.text_body.empty())
                fmt::print("{}\n", res.text_body);
        }
        return 0;
    };

    if (analyze->parsed()) {
        std::string cmd = "/analyze " + analyze_path;
        if (!analyze_output.empty()) cmd += " -o " + analyze_output;
        return dispatch(cmd);
    }
    if (detect->parsed()) {
        std::string cmd = "/detect " + detect_path + " -t " + std::to_string(detect_threshold);
        return dispatch(cmd);
    }
    if (patterns->parsed()) {
        return dispatch("/patterns " + patterns_path);
    }
    if (forecast->parsed()) {
        std::string cmd = "/forecast " + forecast_path
            + " -n " + std::to_string(forecast_horizon)
            + " --seasonal " + std::to_string(forecast_seasonal);
        return dispatch(cmd);
    }
    if (report->parsed()) {
        std::string cmd = "/report " + report_path + " -f " + report_format;
        if (!report_output.empty()) cmd += " -o " + report_output;
        return dispatch(cmd);
    }
    if (query->parsed()) {
        std::string cmd = "/query " + query_path;
        if (!query_sql.empty()) cmd += " " + query_sql;
        return dispatch(cmd);
    }
    if (ingest->parsed()) {
        std::string cmd = "/ingest " + ingest_path + " -f " + ingest_format;
        if (!ingest_compression.empty()) cmd += " --compression " + ingest_compression;
        return dispatch(cmd);
    }
    if (vault->parsed()) {
        std::string cmd = "/vault " + vault_action;
        if (!vault_key.empty()) cmd += " " + vault_key;
        if (!vault_value.empty()) cmd += " " + vault_value;
        return dispatch(cmd);
    }
    if (chat->parsed()) {
        return dispatch("/chat " + chat_message);
    }
    if (version->parsed()) {
        return dispatch("/version");
    }
    if (tui->parsed()) {
        return run_tui();
    }

    fmt::print(stderr, "error: unknown subcommand\n");
    return 1;
}

int run_tui() {
    fmt::print("\n\033[38;2;0;255;135m"
               "  \342\225\220\342\225\220\342\225\220 haql-insight v0.2.0 \342\200\224 Pipeline Data Intelligence"
               " \342\225\220\342\225\220\342\225\220\033[0m\n\n");

    CommandExecutor executor;
    std::string line;

    fmt::print("Type /help for commands, /exit to quit.\n\n");

    while (true) {
        fmt::print("\033[38;2;0;255;135m>\033[0m ");
        if (!std::getline(std::cin, line)) break;

        if (line.empty()) continue;

        if (line == "/exit" || line == "/quit") {
            fmt::print("Goodbye.\n");
            break;
        }

        if (line == "/clear") {
            fmt::print("\033[2J\033[H");
            continue;
        }

        try {
            auto res = executor.execute(line);
            if (!res.title.empty())
                fmt::print("\033[1m{}\033[0m\n", res.title);
            if (!res.text_body.empty())
                fmt::print("{}\n", res.text_body);
        } catch (const std::exception& e) {
            fmt::print("\033[31merror: {}\033[0m\n", e.what());
        }
    }

    return 0;
}

} // namespace haql_insight

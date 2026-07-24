#pragma once

#include <string>
#include <vector>
#include "types.h"

namespace haql_insight {

class CommandExecutor {
public:
    CmdResult execute(const std::string& user_input);
    std::vector<std::pair<std::string, std::string>> command_list() const;

private:
    std::pair<std::string, std::string> parse_flags(const std::vector<std::string>& args, std::vector<std::string>& positional);

    CmdResult cmd_analyze(const std::vector<std::string>& args);
    CmdResult cmd_detect(const std::vector<std::string>& args);
    CmdResult cmd_patterns(const std::vector<std::string>& args);
    CmdResult cmd_forecast(const std::vector<std::string>& args);
    CmdResult cmd_report(const std::vector<std::string>& args);
    CmdResult cmd_query(const std::vector<std::string>& args);
    CmdResult cmd_ingest(const std::vector<std::string>& args);
    CmdResult cmd_configure(const std::vector<std::string>& args);
    CmdResult cmd_vault(const std::vector<std::string>& args);
    CmdResult cmd_chat(const std::vector<std::string>& args);
    CmdResult cmd_benchmark(const std::vector<std::string>& args);
    CmdResult cmd_help(const std::vector<std::string>& args);
    CmdResult cmd_version(const std::vector<std::string>& args);
};

} // namespace haql_insight

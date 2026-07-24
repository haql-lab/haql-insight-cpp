#pragma once

#include <string>
#include <fstream>
#include <mutex>

namespace haql_insight {
namespace security {

class AuditLog {
public:
    explicit AuditLog(const std::string& component);
    ~AuditLog();

    void info(const std::string& msg);
    void warn(const std::string& msg);
    void error(const std::string& msg);
    void critical(const std::string& msg);
    void command(const std::string& raw, const std::string& cmd, const std::string& status);

private:
    std::string component_;
    std::ofstream file_;
    std::mutex mtx_;
    void write(const std::string& level, const std::string& msg);
    std::string log_path() const;
};

} // namespace security
} // namespace haql_insight

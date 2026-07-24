#include "haql_insight/security/audit.h"
#include "haql_insight/types.h"

#include <cstdlib>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>
#include <pwd.h>

namespace haql_insight {
namespace security {

namespace {

std::string data_dir() {
    const char* home = std::getenv("HOME");
    if (!home) {
        struct passwd* pw = getpwuid(getuid());
        if (pw && pw->pw_dir) home = pw->pw_dir;
    }
    if (!home) return "/tmp/haql-insight";
    return std::string(home) + "/.local/share/haql-insight";
}

void ensure_dir(const std::string& dir) {
    size_t pos = 0;
    while ((pos = dir.find('/', pos + 1)) != std::string::npos) {
        std::string sub = dir.substr(0, pos);
        mkdir(sub.c_str(), 0755);
    }
    mkdir(dir.c_str(), 0755);
}

} // anonymous namespace

AuditLog::AuditLog(const std::string& component)
    : component_(component)
{}

AuditLog::~AuditLog() {
    std::lock_guard<std::mutex> lock(mtx_);
    if (file_.is_open()) file_.close();
}

void AuditLog::info(const std::string& msg) {
    write("INFO", msg);
}

void AuditLog::warn(const std::string& msg) {
    write("WARN", msg);
}

void AuditLog::error(const std::string& msg) {
    write("ERROR", msg);
}

void AuditLog::critical(const std::string& msg) {
    write("CRITICAL", msg);
}

void AuditLog::command(const std::string& raw, const std::string& cmd, const std::string& status) {
    std::string msg = raw + " | " + cmd + " | " + status;
    write("COMMAND", msg);
}

std::string AuditLog::log_path() const {
    return data_dir() + "/audit.log";
}

void AuditLog::write(const std::string& level, const std::string& msg) {
    std::lock_guard<std::mutex> lock(mtx_);

    if (!file_.is_open()) {
        ensure_dir(data_dir());
        file_.open(log_path(), std::ios::app);
        if (!file_) return;
    }

    file_ << now_iso8601() << " | " << level << " | "
          << component_ << " | " << msg << std::endl;
}

} // namespace security
} // namespace haql_insight

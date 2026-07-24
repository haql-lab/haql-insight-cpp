#pragma once

#include <string>
#include <vector>

namespace haql_insight {
namespace security {

struct EgressRule {
    std::string hostname_pattern;
    std::string ip_network;
    int port{0};
    bool allow{true};
    std::string reason;

    bool matches(const std::string& hostname, const std::string& ip, int port) const;
};

class EgressFirewall {
public:
    EgressFirewall();
    ~EgressFirewall();

    bool check_egress(const std::string& url);
    void add_rule(const EgressRule& rule);
    void block_host(const std::string& hostname);
    void allow_host(const std::string& hostname);
    std::vector<EgressRule> rules() const;

private:
    std::vector<EgressRule> rules_;
    bool resolve_hostname(const std::string& hostname, std::string& ip) const;
};

extern EgressFirewall global_firewall;

} // namespace security
} // namespace haql_insight

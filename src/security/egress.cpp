#include "haql_insight/security/egress.h"

#include <netdb.h>
#include <arpa/inet.h>
#include <sys/socket.h>
#include <netinet/in.h>

#include <cstring>
#include <algorithm>
#include <sstream>
#include <regex>

namespace haql_insight {
namespace security {

namespace {

// ---------------------------------------------------------------------------
// IP helpers
// ---------------------------------------------------------------------------
uint32_t ip_to_u32(const std::string& ip_str) {
    struct in_addr addr;
    if (inet_pton(AF_INET, ip_str.c_str(), &addr) != 1)
        return 0;
    return ntohl(addr.s_addr);
}

bool ip_in_network(const std::string& ip_str, const std::string& cidr) {
    auto slash = cidr.find('/');
    if (slash == std::string::npos) return ip_str == cidr;

    std::string net_str = cidr.substr(0, slash);
    int prefix = std::stoi(cidr.substr(slash + 1));

    uint32_t ip = ip_to_u32(ip_str);
    uint32_t net = ip_to_u32(net_str);
    if (ip == 0 || net == 0) return false;

    uint32_t mask = (prefix == 0) ? 0 : (0xFFFFFFFFu << (32 - prefix));
    return (ip & mask) == (net & mask);
}

// ---------------------------------------------------------------------------
// URL parsing
// ---------------------------------------------------------------------------
bool parse_url(const std::string& url, std::string& hostname, int& port) {
    std::string u = url;
    size_t scheme_end = u.find("://");
    if (scheme_end != std::string::npos) {
        std::string scheme = u.substr(0, scheme_end);
        if (scheme == "https") port = 443;
        else if (scheme == "http") port = 80;
        u = u.substr(scheme_end + 3);
    }

    size_t path_start = u.find('/');
    std::string hostpart;
    if (path_start != std::string::npos)
        hostpart = u.substr(0, path_start);
    else
        hostpart = u;

    size_t colon = hostpart.rfind(':');
    if (colon != std::string::npos) {
        try {
            port = std::stoi(hostpart.substr(colon + 1));
        } catch (...) {
            return false;
        }
        hostname = hostpart.substr(0, colon);
    } else {
        hostname = hostpart;
    }

    return !hostname.empty();
}

} // anonymous namespace

// ---------------------------------------------------------------------------
// EgressRule::matches
// ---------------------------------------------------------------------------
bool EgressRule::matches(const std::string& hostname, const std::string& ip, int p) const {
    if (port != 0 && port != p) return false;

    if (!hostname_pattern.empty()) {
        if (hostname.find(hostname_pattern) == std::string::npos)
            return false;
    }

    if (!ip_network.empty()) {
        if (!ip_in_network(ip, ip_network))
            return false;
    }

    return true;
}

// ---------------------------------------------------------------------------
// EgressFirewall
// ---------------------------------------------------------------------------
EgressFirewall::EgressFirewall() {
    rules_.push_back({"", "10.0.0.0/8",     0, false, "RFC 1918 private"});
    rules_.push_back({"", "172.16.0.0/12",  0, false, "RFC 1918 private"});
    rules_.push_back({"", "192.168.0.0/16", 0, false, "RFC 1918 private"});
    rules_.push_back({"", "127.0.0.0/8",    0, false, "Loopback"});
    rules_.push_back({"", "",               22, false, "SSH port blocked"});
}

EgressFirewall::~EgressFirewall() {}

bool EgressFirewall::check_egress(const std::string& url) {
    std::string hostname;
    int port = 80;
    if (!parse_url(url, hostname, port)) return false;

    std::string ip;
    if (!resolve_hostname(hostname, ip)) return false;

    for (const auto& rule : rules_) {
        if (rule.matches(hostname, ip, port)) return rule.allow;
    }

    return false;
}

void EgressFirewall::add_rule(const EgressRule& rule) {
    rules_.push_back(rule);
}

void EgressFirewall::block_host(const std::string& hostname) {
    rules_.push_back({hostname, "", 0, false, "Blocked host"});
}

void EgressFirewall::allow_host(const std::string& hostname) {
    rules_.push_back({hostname, "", 0, true, "Allowed host"});
}

std::vector<EgressRule> EgressFirewall::rules() const {
    return rules_;
}

bool EgressFirewall::resolve_hostname(const std::string& hostname, std::string& ip) const {
    struct addrinfo hints, *res;
    std::memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;

    int err = getaddrinfo(hostname.c_str(), nullptr, &hints, &res);
    if (err != 0) return false;

    bool found = false;
    for (struct addrinfo* p = res; p; p = p->ai_next) {
        if (p->ai_family == AF_INET) {
            struct sockaddr_in* sin = reinterpret_cast<struct sockaddr_in*>(p->ai_addr);
            char buf[INET_ADDRSTRLEN];
            if (inet_ntop(AF_INET, &sin->sin_addr, buf, sizeof(buf))) {
                ip = buf;
                found = true;
                break;
            }
        }
    }

    freeaddrinfo(res);
    return found;
}

EgressFirewall global_firewall;

} // namespace security
} // namespace haql_insight

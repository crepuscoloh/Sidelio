#pragma once

#include "sidelio/types.hpp"

#include <map>
#include <string>
#include <vector>

namespace sidelio {

enum class ClientInfoMode {
    WindowsICloud,   // Late-2026 GSA -80045 workaround profile (Windows iCloud/iTunes)
    MacXcode,        // Classic macOS Xcode Client-Info
    Custom,
};

struct AnisetteData {
    std::string machine_id;      // X-Apple-I-MD-M
    std::string one_time_pwd;    // X-Apple-I-MD
    std::string routing_info;    // X-Apple-I-MD-RINFO
    std::string device_id;       // X-Mme-Device-Id
    std::string local_user_id;   // X-Apple-I-MD-LU
    std::string serial_number;   // X-Apple-I-SRL-NO
    std::string timestamp;       // X-Apple-I-Client-Time
    std::string locale;          // X-Apple-Locale
    std::string timezone;        // X-Apple-I-TimeZone
    std::string client_info;     // X-MMe-Client-Info (reported by Anisette v3 server)
    std::string user_agent;      // User-Agent (reported by Anisette v3 /v3/client_info)
    bool valid = false;

    std::string effective_client_info(ClientInfoMode mode = ClientInfoMode::WindowsICloud,
                                      const std::string& custom_client_info = "") const;
    std::string effective_user_agent(ClientInfoMode mode = ClientInfoMode::WindowsICloud) const;
    std::map<std::string, std::string> to_headers(ClientInfoMode mode = ClientInfoMode::WindowsICloud,
                                                  const std::string& custom_client_info = "") const;
};

struct AnisetteServerStatus {
    std::string url;
    bool online = false;
    int latency_ms = -1;
    std::string detail;
};

class AnisetteClient {
public:
    // Built-in resilient multi-server pool (updated for late 2026)
    static std::vector<std::string> default_servers();

    // Fetch Anisette headers from a specific server URL (supports Anisette v1/v3 JSON formats)
    static bool fetch(const std::string& server_url,
                      AnisetteData& out_data,
                      std::string* err = nullptr);

    // Fetch with automatic failover across server pool (+ native macOS AOSKit if on macOS)
    static bool fetch_with_failover(const std::vector<std::string>& servers,
                                    AnisetteData& out_data,
                                    std::string* used_server = nullptr,
                                    std::string* err = nullptr);

    // Probe server latency and availability
    static AnisetteServerStatus test_server(const std::string& server_url);
};

} // namespace sidelio

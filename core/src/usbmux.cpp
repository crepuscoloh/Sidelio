#include "sidelio/usbmux.hpp"
#include "json.hpp"

#include <cstring>
#include <fstream>
#include <mutex>

#if defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <sys/un.h>
#include <unistd.h>
#endif

namespace sidelio {

namespace {

#pragma pack(push, 1)
struct UsbmuxHeader {
    uint32_t length;
    uint32_t version; // 1 = plist protocol
    uint32_t message; // 8 = plist
    uint32_t tag;
};
#pragma pack(pop)

constexpr uint32_t kUsbmuxVersionPlist = 1;
constexpr uint32_t kUsbmuxMessagePlist = 8;

bool send_usbmux_plist(SocketHandle fd, const PlistValue& dict, uint32_t tag, std::string* err) {
    std::string xml = Plist::to_xml(dict, true);
    UsbmuxHeader hdr{};
    hdr.length = static_cast<uint32_t>(sizeof(UsbmuxHeader) + xml.size());
    hdr.version = kUsbmuxVersionPlist;
    hdr.message = kUsbmuxMessagePlist;
    hdr.tag = tag;

    Bytes packet(sizeof(UsbmuxHeader) + xml.size());
    std::memcpy(packet.data(), &hdr, sizeof(UsbmuxHeader));
    std::memcpy(packet.data() + sizeof(UsbmuxHeader), xml.data(), xml.size());
    if (!UsbmuxClient::send_all(fd, packet.data(), packet.size())) {
        if (err) *err = "Failed to send plist request to usbmuxd";
        return false;
    }
    return true;
}

std::optional<PlistValue> recv_usbmux_plist(SocketHandle fd, std::string* err) {
    UsbmuxHeader hdr{};
    if (!UsbmuxClient::recv_all(fd, reinterpret_cast<uint8_t*>(&hdr), sizeof(hdr), 5000)) {
        if (err) *err = "Failed to read usbmuxd header";
        return std::nullopt;
    }
    if (hdr.length < sizeof(UsbmuxHeader) || hdr.length > 16 * 1024 * 1024) {
        if (err) *err = "Invalid usbmuxd response length";
        return std::nullopt;
    }
    size_t body_len = hdr.length - sizeof(UsbmuxHeader);
    Bytes body(body_len);
    if (!UsbmuxClient::recv_all(fd, body.data(), body_len, 5000)) {
        if (err) *err = "Failed to read usbmuxd plist body";
        return std::nullopt;
    }
    return Plist::parse(body, err);
}

std::string decode_sockaddr_bytes(const Bytes& raw) {
    if (raw.size() >= 8) {
        // Apple usbmuxd stores BSD sockaddr struct (sin_len, sin_family, sin_port, sin_addr)
        uint8_t family = raw[1];
        if (family == AF_INET && raw.size() >= 8) {
            char buf[INET_ADDRSTRLEN]{};
            if (inet_ntop(AF_INET, raw.data() + 4, buf, sizeof(buf))) return buf;
        } else if (family == AF_INET6 && raw.size() >= 24) {
            char buf[INET6_ADDRSTRLEN]{};
            if (inet_ntop(AF_INET6, raw.data() + 8, buf, sizeof(buf))) return buf;
        }
    }
    return {};
}

} // namespace

namespace {

Bytes extract_pem_or_bytes_from_string(const std::string& s) {
    if (s.empty()) return {};
    if (s.find("-----BEGIN") != std::string::npos) {
        return Bytes(s.begin(), s.end());
    }
    Bytes dec = Plist::base64_decode(s);
    if (!dec.empty()) return dec;
    return Bytes(s.begin(), s.end());
}

Bytes extract_plist_bytes_field(const PlistValue* dict, std::initializer_list<const char*> keys) {
    if (!dict) return {};
    for (const char* k : keys) {
        if (auto* v = dict->get(k)) {
            if (v->is_bytes() && !v->as_bytes().empty()) return v->as_bytes();
            if (v->is_string() && !v->as_string().empty()) return extract_pem_or_bytes_from_string(v->as_string());
        }
    }
    return {};
}

std::string extract_plist_string_field(const PlistValue* dict, std::initializer_list<const char*> keys) {
    if (!dict) return {};
    for (const char* k : keys) {
        if (auto* v = dict->get(k)) {
            if (v->is_string() && !v->as_string().empty()) return v->as_string();
        }
    }
    return {};
}

} // namespace

std::optional<PairRecord> PairRecord::from_plist_bytes(const Bytes& raw, std::string* err) {
    if (raw.empty()) {
        if (err) *err = "Pairing file is empty";
        return std::nullopt;
    }

    PairRecord rec;
    rec.raw_plist = raw;

    // Try XML or Binary plist first (handles Apple .mobiledevicepairing, usbmuxd PairRecord, StosVPN, SideStore)
    std::string plist_err;
    if (auto pv = Plist::parse(raw, &plist_err); pv && pv->is_dict()) {
        const PlistValue* dict = &(*pv);
        if (auto* nested = dict->get("PairRecord"); nested && nested->is_dict()) {
            dict = nested;
        }
        rec.host_id         = extract_plist_string_field(dict, {"HostID", "host_id", "hostId"});
        rec.system_buid     = extract_plist_string_field(dict, {"SystemBUID", "system_buid", "systemBuid"});
        rec.wifi_mac        = extract_plist_string_field(dict, {"WiFiMACAddress", "wifi_mac_address", "WiFiMacAddress"});
        rec.device_cert_pem = extract_plist_bytes_field(dict, {"DeviceCertificate", "device_certificate"});
        rec.host_cert_pem   = extract_plist_bytes_field(dict, {"HostCertificate", "host_certificate"});
        rec.host_key_pem    = extract_plist_bytes_field(dict, {"HostPrivateKey", "host_private_key"});
        rec.root_cert_pem   = extract_plist_bytes_field(dict, {"RootCertificate", "root_certificate"});
        rec.root_key_pem    = extract_plist_bytes_field(dict, {"RootPrivateKey", "root_private_key"});
        rec.escrow_bag      = extract_plist_bytes_field(dict, {"EscrowBag", "escrow_bag"});
    }

    // Fallback: JSON pairing file format (JitterbugPair, pymobiledevice3, idevice_pair, StikDebug!)
    if (!rec.is_valid()) {
        try {
            std::string raw_str(reinterpret_cast<const char*>(raw.data()), raw.size());
            auto j = nlohmann::json::parse(raw_str);
            const nlohmann::json* obj = &j;
            if (j.is_object() && j.contains("PairRecord") && j["PairRecord"].is_object()) {
                obj = &j["PairRecord"];
            }
            if (obj->is_object()) {
                auto get_jstr = [&](std::initializer_list<const char*> keys) -> std::string {
                    for (const char* k : keys) {
                        if (obj->contains(k) && (*obj)[k].is_string()) {
                            return (*obj)[k].get<std::string>();
                        }
                    }
                    return {};
                };
                auto get_jbytes = [&](std::initializer_list<const char*> keys) -> Bytes {
                    for (const char* k : keys) {
                        if (!obj->contains(k)) continue;
                        if ((*obj)[k].is_string()) {
                            return extract_pem_or_bytes_from_string((*obj)[k].get<std::string>());
                        }
                        if ((*obj)[k].is_array()) {
                            Bytes out;
                            for (const auto& b : (*obj)[k]) {
                                if (b.is_number_integer()) out.push_back(static_cast<uint8_t>(b.get<int>() & 0xFF));
                            }
                            if (!out.empty()) return out;
                        }
                    }
                    return {};
                };
                if (rec.host_id.empty())         rec.host_id         = get_jstr({"HostID", "host_id", "hostId"});
                if (rec.system_buid.empty())     rec.system_buid     = get_jstr({"SystemBUID", "system_buid", "systemBuid"});
                if (rec.wifi_mac.empty())        rec.wifi_mac        = get_jstr({"WiFiMACAddress", "wifi_mac_address", "WiFiMacAddress"});
                if (rec.device_cert_pem.empty()) rec.device_cert_pem = get_jbytes({"DeviceCertificate", "device_certificate"});
                if (rec.host_cert_pem.empty())   rec.host_cert_pem   = get_jbytes({"HostCertificate", "host_certificate"});
                if (rec.host_key_pem.empty())    rec.host_key_pem    = get_jbytes({"HostPrivateKey", "host_private_key"});
                if (rec.root_cert_pem.empty())   rec.root_cert_pem   = get_jbytes({"RootCertificate", "root_certificate"});
                if (rec.root_key_pem.empty())    rec.root_key_pem    = get_jbytes({"RootPrivateKey", "root_private_key"});
                if (rec.escrow_bag.empty())      rec.escrow_bag      = get_jbytes({"EscrowBag", "escrow_bag"});
            }
        } catch (...) {}
    }

    if (!rec.is_valid()) {
        if (err) {
            std::string missing;
            if (rec.host_id.empty()) missing += "HostID";
            if (rec.host_cert_pem.empty()) missing += (missing.empty() ? "" : ", ") + std::string("HostCertificate");
            if (rec.host_key_pem.empty()) missing += (missing.empty() ? "" : ", ") + std::string("HostPrivateKey");
            *err = "Pairing record missing " + missing +
                   " (tip: usa la modalita 'KSign (Zero-Pair)' per installare senza pairing file!)";
        }
        return std::nullopt;
    }
    return rec;
}

std::optional<PairRecord> PairRecord::load_file(const std::string& path, std::string* err) {
    if (path.empty()) {
        if (err) *err = "Nessun file .mobiledevicepairing configurato (usa la modalita 'KSign (Zero-Pair)' per installare senza pairing file!)";
        return std::nullopt;
    }
    std::ifstream ifs(path, std::ios::binary);
    if (!ifs) {
        if (err) *err = "Cannot open pairing file: " + path;
        return std::nullopt;
    }
    Bytes raw(std::istreambuf_iterator<char>(ifs), {});
    return from_plist_bytes(raw, err);
}

bool PairRecord::save_file(const std::string& path, std::string* err) const {
    Bytes out = raw_plist;
    if (out.empty()) {
        PlistDict d;
        d["HostID"] = PlistValue(host_id);
        d["SystemBUID"] = PlistValue(system_buid);
        if (!wifi_mac.empty()) d["WiFiMACAddress"] = PlistValue(wifi_mac);
        if (!device_cert_pem.empty()) d["DeviceCertificate"] = PlistValue(device_cert_pem);
        if (!host_cert_pem.empty()) d["HostCertificate"] = PlistValue(host_cert_pem);
        if (!host_key_pem.empty()) d["HostPrivateKey"] = PlistValue(host_key_pem);
        if (!root_cert_pem.empty()) d["RootCertificate"] = PlistValue(root_cert_pem);
        if (!root_key_pem.empty()) d["RootPrivateKey"] = PlistValue(root_key_pem);
        if (!escrow_bag.empty()) d["EscrowBag"] = PlistValue(escrow_bag);
        std::string xml = Plist::to_xml(PlistValue(std::move(d)), true);
        out.assign(xml.begin(), xml.end());
    }
    std::ofstream ofs(path, std::ios::binary | std::ios::trunc);
    if (!ofs) {
        if (err) *err = "Cannot write pairing file: " + path;
        return false;
    }
    ofs.write(reinterpret_cast<const char*>(out.data()), static_cast<std::streamsize>(out.size()));
    return ofs.good();
}

void UsbmuxClient::ensure_sockets_initialized() {
#if defined(_WIN32)
    static std::once_flag once;
    std::call_once(once, []() {
        WSADATA wsa{};
        WSAStartup(MAKEWORD(2, 2), &wsa);
    });
#endif
}

void UsbmuxClient::close_socket(SocketHandle fd) {
    if (fd == kInvalidSocket) return;
#if defined(_WIN32)
    ::closesocket(static_cast<SOCKET>(fd));
#else
    ::close(static_cast<int>(fd));
#endif
}

bool UsbmuxClient::send_all(SocketHandle fd, const uint8_t* data, size_t len) {
    size_t sent = 0;
    while (sent < len) {
#if defined(_WIN32)
        int n = ::send(static_cast<SOCKET>(fd), reinterpret_cast<const char*>(data + sent),
                       static_cast<int>(len - sent), 0);
#else
        ssize_t n = ::send(static_cast<int>(fd), data + sent, len - sent, 0);
#endif
        if (n <= 0) return false;
        sent += static_cast<size_t>(n);
    }
    return true;
}

bool UsbmuxClient::recv_all(SocketHandle fd, uint8_t* data, size_t len, int timeout_ms) {
    size_t got = 0;
    while (got < len) {
#if defined(_WIN32)
        fd_set rfds;
        FD_ZERO(&rfds);
        FD_SET(static_cast<SOCKET>(fd), &rfds);
        timeval tv{};
        tv.tv_sec = timeout_ms / 1000;
        tv.tv_usec = (timeout_ms % 1000) * 1000;
        int ready = ::select(0, &rfds, nullptr, nullptr, &tv);
        if (ready <= 0) return false;
        int n = ::recv(static_cast<SOCKET>(fd), reinterpret_cast<char*>(data + got),
                       static_cast<int>(len - got), 0);
#else
        pollfd pfd{};
        pfd.fd = static_cast<int>(fd);
        pfd.events = POLLIN;
        int ready = ::poll(&pfd, 1, timeout_ms);
        if (ready <= 0) return false;
        ssize_t n = ::recv(static_cast<int>(fd), data + got, len - got, 0);
#endif
        if (n <= 0) return false;
        got += static_cast<size_t>(n);
    }
    return true;
}

SocketHandle UsbmuxClient::connect_tcp(const std::string& host, uint16_t port, int timeout_ms, std::string* err) {
    ensure_sockets_initialized();
    addrinfo hints{};
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;

    std::string port_str = std::to_string(port);
    addrinfo* res = nullptr;
    if (::getaddrinfo(host.c_str(), port_str.c_str(), &hints, &res) != 0 || !res) {
        if (err) *err = "Failed to resolve host: " + host;
        return kInvalidSocket;
    }

    SocketHandle sock = kInvalidSocket;
    for (addrinfo* p = res; p != nullptr; p = p->ai_next) {
#if defined(_WIN32)
        SOCKET s = ::socket(p->ai_family, p->ai_socktype, p->ai_protocol);
        if (s == INVALID_SOCKET) continue;
        u_long nb = 1;
        ioctlsocket(s, FIONBIO, &nb);
        int rc = ::connect(s, p->ai_addr, static_cast<int>(p->ai_addrlen));
        if (rc != 0 && WSAGetLastError() == WSAEWOULDBLOCK) {
            fd_set wfds;
            FD_ZERO(&wfds);
            FD_SET(s, &wfds);
            timeval tv{timeout_ms / 1000, (timeout_ms % 1000) * 1000};
            if (::select(0, nullptr, &wfds, nullptr, &tv) > 0) {
                int so_err = 0;
                int slen = sizeof(so_err);
                getsockopt(s, SOL_SOCKET, SO_ERROR, reinterpret_cast<char*>(&so_err), &slen);
                if (so_err == 0) rc = 0;
            }
        }
        nb = 0;
        ioctlsocket(s, FIONBIO, &nb);
        if (rc == 0) {
            sock = static_cast<SocketHandle>(s);
            break;
        }
        ::closesocket(s);
#else
        int s = ::socket(p->ai_family, p->ai_socktype, p->ai_protocol);
        if (s < 0) continue;
        int flags = ::fcntl(s, F_GETFL, 0);
        ::fcntl(s, F_SETFL, flags | O_NONBLOCK);
        int rc = ::connect(s, p->ai_addr, p->ai_addrlen);
        if (rc != 0 && errno == EINPROGRESS) {
            pollfd pfd{s, POLLOUT, 0};
            if (::poll(&pfd, 1, timeout_ms) > 0) {
                int so_err = 0;
                socklen_t slen = sizeof(so_err);
                ::getsockopt(s, SOL_SOCKET, SO_ERROR, &so_err, &slen);
                if (so_err == 0) rc = 0;
            }
        }
        ::fcntl(s, F_SETFL, flags);
        if (rc == 0) {
            sock = static_cast<SocketHandle>(s);
            break;
        }
        ::close(s);
#endif
    }
    ::freeaddrinfo(res);
    if (sock == kInvalidSocket && err) {
        *err = "Unable to connect to " + host + ":" + port_str;
    }
    return sock;
}

SocketHandle UsbmuxClient::connect_usbmuxd(std::string* err) {
#if defined(_WIN32)
    return connect_tcp("127.0.0.1", 27015, 2500, err);
#else
    int s = ::socket(AF_UNIX, SOCK_STREAM, 0);
    if (s < 0) {
        if (err) *err = "Failed to create Unix socket for usbmuxd";
        return kInvalidSocket;
    }
    sockaddr_un addr{};
    addr.sun_family = AF_UNIX;
    std::strncpy(addr.sun_path, "/var/run/usbmuxd", sizeof(addr.sun_path) - 1);
    if (::connect(s, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0) {
        ::close(s);
        if (err) *err = "usbmuxd daemon not running (/var/run/usbmuxd). Install & start usbmuxd (or Apple Mobile Device Service on Windows).";
        return kInvalidSocket;
    }
    return static_cast<SocketHandle>(s);
#endif
}

bool UsbmuxClient::list_devices(std::vector<UsbmuxDevice>& out_devices, std::string* err) {
    out_devices.clear();
    SocketHandle fd = connect_usbmuxd(err);
    if (fd == kInvalidSocket) return false;

    PlistDict req;
    req["MessageType"] = PlistValue("ListDevices");
    req["ClientVersionString"] = PlistValue("Sidelio 1.0");
    req["ProgName"] = PlistValue("Sidelio");

    if (!send_usbmux_plist(fd, PlistValue(std::move(req)), 1, err)) {
        close_socket(fd);
        return false;
    }
    auto resp = recv_usbmux_plist(fd, err);
    close_socket(fd);
    if (!resp) return false;

    if (auto* list = resp->get("DeviceList")) {
        for (const auto& entry : list->as_array()) {
            const PlistValue* props = entry.get("Properties");
            if (!props) continue;
            UsbmuxDevice d;
            if (auto* v = props->get("DeviceID")) d.device_id = static_cast<uint32_t>(v->as_int());
            if (auto* v = props->get("SerialNumber")) d.udid = v->as_string();
            if (auto* v = props->get("ConnectionType")) d.connection_type = v->as_string();
            if (auto* v = props->get("ProductID")) d.product_id = static_cast<uint32_t>(v->as_int());
            if (auto* v = props->get("NetworkAddress")) {
                d.network_address = decode_sockaddr_bytes(v->as_bytes());
            }
            if (!d.udid.empty()) out_devices.push_back(std::move(d));
        }
    }
    return true;
}

bool UsbmuxClient::read_pair_record(const std::string& udid, PairRecord& out_record, std::string* err) {
    SocketHandle fd = connect_usbmuxd(err);
    if (fd == kInvalidSocket) return false;

    PlistDict req;
    req["MessageType"] = PlistValue("ReadPairRecord");
    req["PairRecordID"] = PlistValue(udid);
    req["ClientVersionString"] = PlistValue("Sidelio 1.0");
    req["ProgName"] = PlistValue("Sidelio");

    if (!send_usbmux_plist(fd, PlistValue(std::move(req)), 2, err)) {
        close_socket(fd);
        return false;
    }
    auto resp = recv_usbmux_plist(fd, err);
    close_socket(fd);
    if (!resp) return false;

    const PlistValue* data = resp->get("PairRecordData");
    if (!data || !data->is_bytes()) {
        if (err) *err = "Device is not paired/trusted with this computer yet. Tap 'Trust' on your iPhone.";
        return false;
    }
    auto parsed = PairRecord::from_plist_bytes(data->as_bytes(), err);
    if (!parsed) return false;
    out_record = std::move(*parsed);
    return true;
}

std::string UsbmuxClient::read_buid(std::string* err) {
    SocketHandle fd = connect_usbmuxd(err);
    if (fd == kInvalidSocket) return {};

    PlistDict req;
    req["MessageType"] = PlistValue("ReadBUID");
    req["ClientVersionString"] = PlistValue("Sidelio 1.0");
    req["ProgName"] = PlistValue("Sidelio");
    if (!send_usbmux_plist(fd, PlistValue(std::move(req)), 3, err)) {
        close_socket(fd);
        return {};
    }
    auto resp = recv_usbmux_plist(fd, err);
    close_socket(fd);
    if (resp && resp->get("BUID")) return resp->get("BUID")->as_string();
    return {};
}

SocketHandle UsbmuxClient::connect_device_port(uint32_t device_id, uint16_t device_port, std::string* err) {
    SocketHandle fd = connect_usbmuxd(err);
    if (fd == kInvalidSocket) return kInvalidSocket;

    // Apple usbmuxd expects PortNumber in network byte order (big-endian 16-bit integer!)
    uint16_t port_be = static_cast<uint16_t>(((device_port & 0xFF) << 8) | ((device_port >> 8) & 0xFF));

    PlistDict req;
    req["MessageType"] = PlistValue("Connect");
    req["DeviceID"] = PlistValue(static_cast<int64_t>(device_id));
    req["PortNumber"] = PlistValue(static_cast<int64_t>(port_be));
    req["ClientVersionString"] = PlistValue("Sidelio 1.0");
    req["ProgName"] = PlistValue("Sidelio");

    if (!send_usbmux_plist(fd, PlistValue(std::move(req)), 4, err)) {
        close_socket(fd);
        return kInvalidSocket;
    }
    auto resp = recv_usbmux_plist(fd, err);
    if (!resp) {
        close_socket(fd);
        return kInvalidSocket;
    }
    int64_t num = resp->get("Number") ? resp->get("Number")->as_int(-1) : -1;
    if (num != 0) {
        close_socket(fd);
        if (err) *err = "usbmuxd Connect to port " + std::to_string(device_port) +
                        " failed (code " + std::to_string(num) + ")";
        return kInvalidSocket;
    }
    return fd;
}

} // namespace sidelio

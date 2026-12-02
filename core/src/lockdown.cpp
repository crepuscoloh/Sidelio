#define OPENSSL_SUPPRESS_DEPRECATED

#include "sidelio/lockdown.hpp"

#include <openssl/bio.h>
#include <openssl/err.h>
#include <openssl/pem.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>

#include <cstring>
#include <map>

namespace sidelio {

struct DeviceStream::TlsState {
    SSL_CTX* ctx = nullptr;
    SSL* ssl = nullptr;
    ~TlsState() {
        if (ssl) {
            SSL_shutdown(ssl);
            SSL_free(ssl);
        }
        if (ctx) SSL_CTX_free(ctx);
    }
};

DeviceStream::DeviceStream() = default;
DeviceStream::DeviceStream(SocketHandle fd) : fd_(fd) {}
DeviceStream::~DeviceStream() { close(); }

DeviceStream::DeviceStream(DeviceStream&& other) noexcept
    : fd_(other.fd_), tls_(std::move(other.tls_)) {
    other.fd_ = kInvalidSocket;
}

DeviceStream& DeviceStream::operator=(DeviceStream&& other) noexcept {
    if (this != &other) {
        close();
        fd_ = other.fd_;
        tls_ = std::move(other.tls_);
        other.fd_ = kInvalidSocket;
    }
    return *this;
}

void DeviceStream::close() {
    tls_.reset();
    if (fd_ != kInvalidSocket) {
        UsbmuxClient::close_socket(fd_);
        fd_ = kInvalidSocket;
    }
}

bool DeviceStream::upgrade_tls(const PairRecord& pair, std::string* err) {
    if (fd_ == kInvalidSocket) {
        if (err) *err = "Socket closed";
        return false;
    }
    auto st = std::make_unique<TlsState>();
    st->ctx = SSL_CTX_new(TLS_client_method());
    if (!st->ctx) {
        if (err) *err = "SSL_CTX_new failed";
        return false;
    }
    SSL_CTX_set_min_proto_version(st->ctx, TLS1_1_VERSION);
    SSL_CTX_set_verify(st->ctx, SSL_VERIFY_NONE, nullptr);

    // Load HostCertificate and HostPrivateKey from PairRecord
    BIO* cbio = BIO_new_mem_buf(pair.host_cert_pem.data(), static_cast<int>(pair.host_cert_pem.size()));
    X509* cert = PEM_read_bio_X509(cbio, nullptr, nullptr, nullptr);
    BIO_free(cbio);

    BIO* kbio = BIO_new_mem_buf(pair.host_key_pem.data(), static_cast<int>(pair.host_key_pem.size()));
    EVP_PKEY* pkey = PEM_read_bio_PrivateKey(kbio, nullptr, nullptr, nullptr);
    BIO_free(kbio);

    if (!cert || !pkey ||
        SSL_CTX_use_certificate(st->ctx, cert) != 1 ||
        SSL_CTX_use_PrivateKey(st->ctx, pkey) != 1) {
        if (cert) X509_free(cert);
        if (pkey) EVP_PKEY_free(pkey);
        if (err) *err = "Failed to load PairRecord HostCertificate / HostPrivateKey into TLS context";
        return false;
    }
    X509_free(cert);
    EVP_PKEY_free(pkey);

    st->ssl = SSL_new(st->ctx);
    SSL_set_fd(st->ssl, static_cast<int>(fd_));
    if (SSL_connect(st->ssl) != 1) {
        char ebuf[256];
        ERR_error_string_n(ERR_get_error(), ebuf, sizeof(ebuf));
        if (err) *err = std::string("Lockdown TLS handshake failed: ") + ebuf;
        return false;
    }
    tls_ = std::move(st);
    return true;
}

bool DeviceStream::write_all(const uint8_t* data, size_t len) {
    if (fd_ == kInvalidSocket) return false;
    if (!tls_) return UsbmuxClient::send_all(fd_, data, len);
    size_t sent = 0;
    while (sent < len) {
        int n = SSL_write(tls_->ssl, data + sent, static_cast<int>(len - sent));
        if (n <= 0) return false;
        sent += static_cast<size_t>(n);
    }
    return true;
}

bool DeviceStream::read_all(uint8_t* data, size_t len, int timeout_ms) {
    if (fd_ == kInvalidSocket) return false;
    if (!tls_) return UsbmuxClient::recv_all(fd_, data, len, timeout_ms);
    size_t got = 0;
    while (got < len) {
        int n = SSL_read(tls_->ssl, data + got, static_cast<int>(len - got));
        if (n <= 0) return false;
        got += static_cast<size_t>(n);
    }
    return true;
}

bool DeviceStream::send_plist(const PlistValue& val, std::string* err) {
    std::string xml = Plist::to_xml(val, true);
    uint32_t len = static_cast<uint32_t>(xml.size());
    uint8_t hdr[4] = {
        static_cast<uint8_t>((len >> 24) & 0xFF),
        static_cast<uint8_t>((len >> 16) & 0xFF),
        static_cast<uint8_t>((len >> 8) & 0xFF),
        static_cast<uint8_t>(len & 0xFF),
    };
    if (!write_all(hdr, 4) || !write_all(reinterpret_cast<const uint8_t*>(xml.data()), xml.size())) {
        if (err) *err = "Failed to send lockdown plist message";
        return false;
    }
    return true;
}

std::optional<PlistValue> DeviceStream::recv_plist(int timeout_ms, std::string* err) {
    uint8_t hdr[4];
    if (!read_all(hdr, 4, timeout_ms)) {
        if (err) *err = "Timeout or disconnect reading plist length";
        return std::nullopt;
    }
    uint32_t len = (static_cast<uint32_t>(hdr[0]) << 24) |
                   (static_cast<uint32_t>(hdr[1]) << 16) |
                   (static_cast<uint32_t>(hdr[2]) << 8) |
                   static_cast<uint32_t>(hdr[3]);
    if (len == 0 || len > 32 * 1024 * 1024) {
        if (err) *err = "Invalid plist packet size: " + std::to_string(len);
        return std::nullopt;
    }
    Bytes body(len);
    if (!read_all(body.data(), len, timeout_ms)) {
        if (err) *err = "Failed reading plist payload";
        return std::nullopt;
    }
    return Plist::parse(body, err);
}

// LockdownClient
LockdownClient::~LockdownClient() {
    stop_session();
}

bool LockdownClient::connect_usb(uint32_t mux_device_id, const std::string& udid, std::string* err) {
    stop_session();
    is_network_ = false;
    mux_device_id_ = mux_device_id;

    // Pair record may not exist yet if untrusted; still allow basic GetValue queries
    UsbmuxClient::read_pair_record(udid, pair_record_, nullptr);

    SocketHandle fd = UsbmuxClient::connect_device_port(mux_device_id, 62078, err);
    if (fd == kInvalidSocket) return false;
    stream_ = DeviceStream(fd);
    return true;
}

bool LockdownClient::connect_network(const std::string& host,
                                     const PairRecord& pair_record,
                                     uint16_t port,
                                     std::string* err) {
    stop_session();
    is_network_ = true;
    network_host_ = host;
    pair_record_ = pair_record;

    SocketHandle fd = UsbmuxClient::connect_tcp(host, port, 5000, err);
    if (fd == kInvalidSocket) return false;
    stream_ = DeviceStream(fd);
    return true;
}

bool LockdownClient::start_session(std::string* err) {
    if (!stream_.is_open()) {
        if (err) *err = "Lockdown not connected";
        return false;
    }
    if (!pair_record_.is_valid()) {
        if (err) *err = "Valid pairing file required to start TLS session";
        return false;
    }

    PlistDict req;
    req["Label"] = PlistValue("Sidelio");
    req["ProtocolVersion"] = PlistValue("2");
    req["Request"] = PlistValue("StartSession");
    req["HostID"] = PlistValue(pair_record_.host_id);
    if (!pair_record_.system_buid.empty()) {
        req["SystemBUID"] = PlistValue(pair_record_.system_buid);
    }

    if (!stream_.send_plist(PlistValue(std::move(req)), err)) return false;
    auto resp = stream_.recv_plist(10000, err);
    if (!resp) return false;

    if (auto* e = resp->get("Error")) {
        if (err) *err = "Lockdown StartSession error: " + e->as_string();
        return false;
    }
    if (auto* sid = resp->get("SessionID")) session_id_ = sid->as_string();
    bool enable_ssl = resp->get("EnableSessionSSL") ? resp->get("EnableSessionSSL")->as_bool(true) : true;
    if (enable_ssl) {
        if (!stream_.upgrade_tls(pair_record_, err)) return false;
    }
    return true;
}

void LockdownClient::stop_session() {
    if (!session_id_.empty() && stream_.is_open()) {
        PlistDict req;
        req["Label"] = PlistValue("Sidelio");
        req["ProtocolVersion"] = PlistValue("2");
        req["Request"] = PlistValue("StopSession");
        req["SessionID"] = PlistValue(session_id_);
        stream_.send_plist(PlistValue(std::move(req)));
        stream_.recv_plist(1500);
    }
    session_id_.clear();
    stream_.close();
}

bool LockdownClient::query_device_info(DeviceInfo& out_info, std::string* err) {
    if (!stream_.is_open()) {
        if (err) *err = "Lockdown not connected";
        return false;
    }
    auto get_val = [&](const std::string& domain, const std::string& key) -> std::optional<PlistValue> {
        PlistDict req;
        req["Label"] = PlistValue("Sidelio");
        req["ProtocolVersion"] = PlistValue("2");
        req["Request"] = PlistValue("GetValue");
        if (!domain.empty()) req["Domain"] = PlistValue(domain);
        if (!key.empty()) req["Key"] = PlistValue(key);
        if (!stream_.send_plist(PlistValue(std::move(req)), nullptr)) return std::nullopt;
        auto resp = stream_.recv_plist(4000, nullptr);
        if (!resp || !resp->get("Value")) return std::nullopt;
        return *resp->get("Value");
    };

    if (auto all = get_val("", "")) {
        if (auto* v = all->get("DeviceName")) out_info.name = v->as_string();
        if (auto* v = all->get("ProductType")) {
            out_info.product_type = v->as_string();
            out_info.product_name = friendly_product_name(out_info.product_type);
        }
        if (auto* v = all->get("ProductVersion")) out_info.ios_version = v->as_string();
        if (auto* v = all->get("BuildVersion")) out_info.build_version = v->as_string();
        if (auto* v = all->get("UniqueDeviceID")) out_info.udid = v->as_string();
        if (auto* v = all->get("SerialNumber")) out_info.serial_number = v->as_string();
        if (auto* v = all->get("WiFiAddress")) out_info.wifi_address = v->as_string();
    }
    if (is_session_active()) {
        if (auto bat = get_val("com.apple.mobile.battery", "BatteryCurrentCapacity")) {
            out_info.battery_percent = static_cast<int>(bat->as_int(-1));
        }
    }
    out_info.paired = pair_record_.is_valid();
    return true;
}

std::unique_ptr<DeviceStream> LockdownClient::start_service(const std::string& service_name, std::string* err) {
    if (!is_session_active()) {
        if (!start_session(err)) return nullptr;
    }

    PlistDict req;
    req["Label"] = PlistValue("Sidelio");
    req["ProtocolVersion"] = PlistValue("2");
    req["Request"] = PlistValue("StartService");
    req["Service"] = PlistValue(service_name);

    if (!stream_.send_plist(PlistValue(std::move(req)), err)) return nullptr;
    auto resp = stream_.recv_plist(10000, err);
    if (!resp) return nullptr;

    if (auto* e = resp->get("Error")) {
        if (err) *err = "StartService(" + service_name + ") error: " + e->as_string();
        return nullptr;
    }
    uint16_t port = static_cast<uint16_t>(resp->get("Port") ? resp->get("Port")->as_int(0) : 0);
    if (port == 0) {
        if (err) *err = "StartService returned invalid port for " + service_name;
        return nullptr;
    }
    bool ssl = resp->get("EnableServiceSSL") ? resp->get("EnableServiceSSL")->as_bool(false) : false;

    SocketHandle svc_fd = is_network_
                              ? UsbmuxClient::connect_tcp(network_host_, port, 5000, err)
                              : UsbmuxClient::connect_device_port(mux_device_id_, port, err);
    if (svc_fd == kInvalidSocket) return nullptr;

    auto svc_stream = std::make_unique<DeviceStream>(svc_fd);
    if (ssl) {
        if (!svc_stream->upgrade_tls(pair_record_, err)) return nullptr;
    }
    return svc_stream;
}

std::vector<DeviceInfo> LockdownClient::discover_devices(std::string* err) {
    std::vector<DeviceInfo> out;
    std::vector<UsbmuxDevice> mux_devs;
    if (!UsbmuxClient::list_devices(mux_devs, err)) return out;

    for (const auto& md : mux_devs) {
        DeviceInfo info;
        info.mux_device_id = md.device_id;
        info.udid = md.udid;
        info.connection_type = (md.connection_type == "Network") ? "Wi-Fi" : "USB";
        info.network_address = md.network_address;
        info.name = "iOS Device";

        LockdownClient ld;
        if (ld.connect_usb(md.device_id, md.udid, nullptr)) {
            ld.start_session(nullptr);
            ld.query_device_info(info, nullptr);
        }
        out.push_back(std::move(info));
    }
    return out;
}

bool LockdownClient::export_pairing_file(const std::string& udid, const std::string& output_path, std::string* err) {
    PairRecord rec;
    if (!UsbmuxClient::read_pair_record(udid, rec, err)) return false;
    return rec.save_file(output_path, err);
}

std::string LockdownClient::friendly_product_name(const std::string& t) {
    static const std::map<std::string, std::string> kModels = {
        {"iPhone11,2", "iPhone XS"}, {"iPhone11,6", "iPhone XS Max"}, {"iPhone11,8", "iPhone XR"},
        {"iPhone12,1", "iPhone 11"}, {"iPhone12,3", "iPhone 11 Pro"}, {"iPhone12,5", "iPhone 11 Pro Max"},
        {"iPhone12,8", "iPhone SE (2nd gen)"},
        {"iPhone13,1", "iPhone 12 mini"}, {"iPhone13,2", "iPhone 12"}, {"iPhone13,3", "iPhone 12 Pro"}, {"iPhone13,4", "iPhone 12 Pro Max"},
        {"iPhone14,2", "iPhone 13 Pro"}, {"iPhone14,3", "iPhone 13 Pro Max"}, {"iPhone14,4", "iPhone 13 mini"}, {"iPhone14,5", "iPhone 13"},
        {"iPhone14,6", "iPhone SE (3rd gen)"}, {"iPhone14,7", "iPhone 14"}, {"iPhone14,8", "iPhone 14 Plus"},
        {"iPhone15,2", "iPhone 14 Pro"}, {"iPhone15,3", "iPhone 14 Pro Max"},
        {"iPhone15,4", "iPhone 15"}, {"iPhone15,5", "iPhone 15 Plus"},
        {"iPhone16,1", "iPhone 15 Pro"}, {"iPhone16,2", "iPhone 15 Pro Max"},
        {"iPhone17,1", "iPhone 16 Pro"}, {"iPhone17,2", "iPhone 16 Pro Max"},
        {"iPhone17,3", "iPhone 16"}, {"iPhone17,4", "iPhone 16 Plus"}, {"iPhone17,5", "iPhone 16e"},
        {"iPhone18,1", "iPhone 17 Pro"}, {"iPhone18,2", "iPhone 17 Pro Max"},
        {"iPhone18,3", "iPhone 17"}, {"iPhone18,4", "iPhone 17 Air"},
    };
    auto it = kModels.find(t);
    return (it != kModels.end()) ? it->second : t;
}

} // namespace sidelio

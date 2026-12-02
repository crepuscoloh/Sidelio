#include "sidelio/afc.hpp"

#include <algorithm>
#include <cstring>
#include <filesystem>
#include <fstream>

namespace sidelio {

namespace {

#pragma pack(push, 1)
struct AfcPacketHeader {
    char     magic[8];        // "CFA6LPAA"
    uint64_t entire_length;   // total bytes (40 + header_payload + body_payload)
    uint64_t this_length;     // 40 + header_payload
    uint64_t packet_num;
    uint64_t operation;
};
#pragma pack(pop)

constexpr char kAfcMagic[8] = {'C', 'F', 'A', '6', 'L', 'P', 'A', 'A'};
constexpr uint64_t kAfcModeWrOnly = 3; // AFC_FOPEN_WR (create/truncate write)

} // namespace

AfcClient::AfcClient(std::unique_ptr<DeviceStream> stream)
    : stream_(std::move(stream)) {}

bool AfcClient::send_packet(Operation op,
                            const uint8_t* header_payload, size_t header_payload_len,
                            const uint8_t* body_payload, size_t body_payload_len,
                            std::string* err) {
    if (!stream_ || !stream_->is_open()) {
        if (err) *err = "AFC stream is closed";
        return false;
    }
    AfcPacketHeader hdr{};
    std::memcpy(hdr.magic, kAfcMagic, 8);
    hdr.this_length = sizeof(AfcPacketHeader) + header_payload_len;
    hdr.entire_length = hdr.this_length + body_payload_len;
    hdr.packet_num = packet_num_++;
    hdr.operation = static_cast<uint64_t>(op);

    Bytes buf;
    buf.reserve(hdr.this_length);
    const uint8_t* hp = reinterpret_cast<const uint8_t*>(&hdr);
    buf.insert(buf.end(), hp, hp + sizeof(hdr));
    if (header_payload && header_payload_len > 0) {
        buf.insert(buf.end(), header_payload, header_payload + header_payload_len);
    }

    if (!stream_->write_all(buf.data(), buf.size())) {
        if (err) *err = "AFC failed sending packet header";
        return false;
    }
    if (body_payload && body_payload_len > 0) {
        if (!stream_->write_all(body_payload, body_payload_len)) {
            if (err) *err = "AFC failed sending packet payload";
            return false;
        }
    }
    return true;
}

bool AfcClient::recv_packet(Operation& out_op, Bytes& out_data, std::string* err) {
    out_data.clear();
    if (!stream_ || !stream_->is_open()) {
        if (err) *err = "AFC stream is closed";
        return false;
    }
    AfcPacketHeader hdr{};
    if (!stream_->read_all(reinterpret_cast<uint8_t*>(&hdr), sizeof(hdr), 30000)) {
        if (err) *err = "AFC timeout reading response header";
        return false;
    }
    if (std::memcmp(hdr.magic, kAfcMagic, 8) != 0 || hdr.entire_length < sizeof(hdr)) {
        if (err) *err = "AFC protocol error: invalid magic or packet length";
        return false;
    }
    out_op = static_cast<Operation>(hdr.operation);
    size_t remaining = static_cast<size_t>(hdr.entire_length - sizeof(hdr));
    if (remaining > 0) {
        out_data.resize(remaining);
        if (!stream_->read_all(out_data.data(), remaining, 30000)) {
            if (err) *err = "AFC timeout reading response body";
            return false;
        }
    }
    return true;
}

bool AfcClient::make_dir(const std::string& remote_path, std::string* err) {
    Bytes payload(remote_path.begin(), remote_path.end());
    payload.push_back(0);
    if (!send_packet(Operation::MakeDir, payload.data(), payload.size(), nullptr, 0, err)) return false;
    Operation op{};
    Bytes resp;
    if (!recv_packet(op, resp, err)) return false;
    if (op == Operation::Status && resp.size() >= 8) {
        uint64_t code = 0;
        std::memcpy(&code, resp.data(), 8);
        // 0 = OK, 10 = object already exists (fine for PublicStaging!)
        if (code != 0 && code != 10) {
            if (err) *err = "AFC MakeDir failed with status " + std::to_string(code);
            return false;
        }
    }
    return true;
}

bool AfcClient::remove_path(const std::string& remote_path, std::string* err) {
    Bytes payload(remote_path.begin(), remote_path.end());
    payload.push_back(0);
    if (!send_packet(Operation::RemovePath, payload.data(), payload.size(), nullptr, 0, err)) return false;
    Operation op{};
    Bytes resp;
    return recv_packet(op, resp, err);
}

bool AfcClient::upload_file(const std::string& local_path,
                            const std::string& remote_path,
                            const ProgressCallback& progress,
                            std::string* err) {
    std::error_code ec;
    uint64_t total_size = std::filesystem::file_size(local_path, ec);
    std::ifstream ifs(local_path, std::ios::binary);
    if (!ifs) {
        if (err) *err = "Cannot open local IPA for AFC upload: " + local_path;
        return false;
    }

    // Open remote file via AFC FileRefOpen
    Bytes open_hdr(8 + remote_path.size() + 1, 0);
    uint64_t mode = kAfcModeWrOnly;
    std::memcpy(open_hdr.data(), &mode, 8);
    std::memcpy(open_hdr.data() + 8, remote_path.data(), remote_path.size());

    if (!send_packet(Operation::FileRefOpen, open_hdr.data(), open_hdr.size(), nullptr, 0, err)) return false;
    Operation op{};
    Bytes resp;
    if (!recv_packet(op, resp, err)) return false;
    if (op != Operation::FileRefOpenResult || resp.size() < 8) {
        if (err) *err = "AFC FileRefOpen failed for " + remote_path;
        return false;
    }
    uint64_t handle = 0;
    std::memcpy(&handle, resp.data(), 8);

    // Stream file in 256 KB chunks for peak USB/Wi-Fi throughput
    constexpr size_t kChunkSize = 256 * 1024;
    Bytes chunk(kChunkSize);
    uint64_t uploaded = 0;

    while (ifs) {
        ifs.read(reinterpret_cast<char*>(chunk.data()), static_cast<std::streamsize>(kChunkSize));
        std::streamsize n = ifs.gcount();
        if (n <= 0) break;

        uint8_t handle_buf[8];
        std::memcpy(handle_buf, &handle, 8);
        if (!send_packet(Operation::FileRefWrite, handle_buf, 8, chunk.data(), static_cast<size_t>(n), err)) {
            return false;
        }
        if (!recv_packet(op, resp, err)) return false;
        if (op == Operation::Status && resp.size() >= 8) {
            uint64_t code = 0;
            std::memcpy(&code, resp.data(), 8);
            if (code != 0) {
                if (err) *err = "AFC FileRefWrite error code " + std::to_string(code);
                return false;
            }
        }
        uploaded += static_cast<uint64_t>(n);
        if (progress && total_size > 0) {
            float pct = static_cast<float>(uploaded) / static_cast<float>(total_size);
            progress(std::min(1.0f, pct), "Uploading IPA to device (" +
                     std::to_string(uploaded / (1024 * 1024)) + "/" +
                     std::to_string(std::max<uint64_t>(1, total_size / (1024 * 1024))) + " MB)");
        }
    }

    // Close remote file handle
    uint8_t handle_buf[8];
    std::memcpy(handle_buf, &handle, 8);
    send_packet(Operation::FileRefClose, handle_buf, 8, nullptr, 0, nullptr);
    recv_packet(op, resp, nullptr);
    return true;
}

} // namespace sidelio

#pragma once

#include "sidelio/lockdown.hpp"
#include "sidelio/types.hpp"

#include <cstdint>
#include <memory>
#include <string>

namespace sidelio {

// Apple File Conduit (AFC / com.apple.afc) CFA6LPAA binary protocol client
class AfcClient {
public:
    explicit AfcClient(std::unique_ptr<DeviceStream> stream);

    bool make_dir(const std::string& remote_path, std::string* err = nullptr);
    bool remove_path(const std::string& remote_path, std::string* err = nullptr);
    bool upload_file(const std::string& local_path,
                     const std::string& remote_path,
                     const ProgressCallback& progress = nullptr,
                     std::string* err = nullptr);

private:
    enum class Operation : uint64_t {
        Status       = 0x00000001,
        Data         = 0x00000002,
        RemovePath   = 0x00000008,
        MakeDir      = 0x00000009,
        FileRefOpen  = 0x0000000D,
        FileRefOpenResult = 0x0000000E,
        FileRefWrite = 0x00000010,
        FileRefClose = 0x00000014,
    };

    bool send_packet(Operation op,
                     const uint8_t* header_payload, size_t header_payload_len,
                     const uint8_t* body_payload, size_t body_payload_len,
                     std::string* err);
    bool recv_packet(Operation& out_op, Bytes& out_data, std::string* err);

    std::unique_ptr<DeviceStream> stream_;
    uint64_t packet_num_ = 1;
};

} // namespace sidelio

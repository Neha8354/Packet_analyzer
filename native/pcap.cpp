#include "packet.hpp"

#include <stdexcept>

namespace capture {
namespace {

std::uint32_t decode(const std::uint8_t* bytes, unsigned count, bool little) {
    std::uint32_t value = 0;
    for (unsigned i = 0; i < count; ++i) {
        const unsigned index = little ? count - i - 1 : i;
        value = (value << 8) | bytes[index];
    }
    return value;
}

} // namespace

Reader::Reader(const std::string& path) : input_(path, std::ios::binary) {
    if (!input_) throw std::runtime_error("Cannot open capture: " + path);
    if (!input_.read(reinterpret_cast<char*>(header_.data()), header_.size())) {
        throw std::runtime_error("Incomplete PCAP file header");
    }

    const auto magic = decode(header_.data(), 4, false);
    little_endian_ = magic == 0xd4c3b2a1 || magic == 0x4d3cb2a1;
    if (!little_endian_ && magic != 0xa1b2c3d4 && magic != 0xa1b23c4d) {
        throw std::runtime_error("Expected a classic PCAP file");
    }
    if (decode(header_.data() + 4, 2, little_endian_) != 2 ||
        decode(header_.data() + 6, 2, little_endian_) != 4) {
        throw std::runtime_error("Expected PCAP version 2.4");
    }
    if ((decode(header_.data() + 20, 4, little_endian_) & 0xffff) != 1) {
        throw std::runtime_error("Expected an Ethernet capture");
    }

    snap_length_ = decode(header_.data() + 16, 4, little_endian_);
    if (snap_length_ == 0) throw std::runtime_error("Invalid PCAP snapshot length");
}

bool Reader::next(Record& record) {
    if (!input_.read(reinterpret_cast<char*>(record.header.data()), record.header.size())) {
        if (input_.eof() && !input_.bad() && input_.gcount() == 0) return false;
        throw std::runtime_error("Incomplete PCAP record header");
    }

    const auto length = decode(record.header.data() + 8, 4, little_endian_);
    const auto wire_length = decode(record.header.data() + 12, 4, little_endian_);
    if (length > snap_length_ || length > wire_length || length > 1024 * 1024) {
        throw std::runtime_error("Invalid PCAP packet length");
    }
    record.bytes.resize(length);
    if (length && !input_.read(reinterpret_cast<char*>(record.bytes.data()), length)) {
        throw std::runtime_error("Incomplete PCAP packet data");
    }
    return true;
}

Writer::Writer(const std::string& path, const std::array<std::uint8_t, 24>& header)
    : output_(path, std::ios::binary | std::ios::trunc) {
    if (!output_.write(reinterpret_cast<const char*>(header.data()), header.size())) {
        throw std::runtime_error("Cannot write capture: " + path);
    }
}

void Writer::write(const Record& record) {
    output_.write(reinterpret_cast<const char*>(record.header.data()), record.header.size());
    if (!record.bytes.empty()) {
        output_.write(reinterpret_cast<const char*>(record.bytes.data()), record.bytes.size());
    }
    if (!output_) throw std::runtime_error("Could not write packet record");
}

void Writer::finish() {
    output_.close();
    if (!output_) throw std::runtime_error("Could not finish writing capture");
}

} // namespace capture

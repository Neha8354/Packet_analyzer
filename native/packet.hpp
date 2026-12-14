#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <fstream>
#include <iosfwd>
#include <map>
#include <string>
#include <vector>

namespace capture {

using Bytes = std::vector<std::uint8_t>;

struct Record {
    std::array<std::uint8_t, 16> header{};
    Bytes bytes;
};

class Reader {
public:
    explicit Reader(const std::string& path);
    bool next(Record& record);

    const auto& header() const { return header_; }

private:
    std::ifstream input_;
    std::array<std::uint8_t, 24> header_{};
    bool little_endian_ = false;
    std::uint32_t snap_length_ = 0;
};

class Writer {
public:
    Writer(const std::string& path, const std::array<std::uint8_t, 24>& header);
    void write(const Record& record);
    void finish();

private:
    std::ofstream output_;
};

struct Packet {
    std::string protocol;
    std::string source;
    std::string destination;
    std::uint16_t source_port = 0;
    std::uint16_t destination_port = 0;
    std::uint8_t ip_protocol = 0;
    bool has_ports = false;
    std::string domain;
    std::string application;
};

Packet inspect(const Bytes& frame);
std::string normalize_ip(const std::string& input);

struct Options {
    std::vector<std::string> block_ips;
    std::vector<std::string> block_apps;
    std::vector<std::string> block_domains;
    unsigned workers = 1;
    std::size_t preview = 0;
};

struct Report {
    std::uint64_t packets = 0;
    std::uint64_t bytes = 0;
    std::uint64_t forwarded = 0;
    std::uint64_t dropped = 0;
    std::size_t flows = 0;
    std::map<std::string, std::uint64_t> protocols;
    std::map<std::string, std::uint64_t> applications;
    std::map<std::string, std::string> domains;
};

Report analyze(Reader& reader, Writer* writer, const Options& options, std::ostream& preview);
void print(const Report& report, std::ostream& output);

} // namespace capture

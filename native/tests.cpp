#include "packet.hpp"

#include <algorithm>
#include <cstdio>
#include <iostream>
#include <sstream>
#include <stdexcept>

namespace {

void expect(bool condition, const char* message) {
    if (!condition) throw std::runtime_error(message);
}

capture::Bytes http_frame() {
    const std::string request = "GET / HTTP/1.1\r\nHost: GitHub.com:80\r\n\r\n";
    capture::Bytes frame(54 + request.size());
    frame[12] = 8;
    frame[14] = 0x45;
    frame[17] = static_cast<std::uint8_t>(40 + request.size());
    frame[23] = 6;
    frame[26] = 192;
    frame[28] = 2;
    frame[29] = 1;
    frame[30] = 198;
    frame[31] = 51;
    frame[32] = 100;
    frame[33] = 1;
    frame[34] = 0xc3;
    frame[35] = 0x50;
    frame[37] = 80;
    frame[46] = 0x50;
    std::copy(request.begin(), request.end(), frame.begin() + 54);
    return frame;
}

void test_inspection() {
    capture::Bytes frame = http_frame();
    auto packet = capture::inspect(frame);
    expect(packet.protocol == "TCP", "Expected IPv4 TCP");
    expect(packet.source == "192.0.2.1", "Expected source address");
    expect(packet.source_port == 50000 && packet.destination_port == 80, "Expected TCP ports");
    expect(packet.domain == "github.com" && packet.application == "GitHub", "Expected HTTP host");

    frame.insert(frame.begin() + 14, {0, 7, 8, 0});
    frame[12] = 0x81;
    frame[13] = 0x00;
    expect(capture::inspect(frame).domain == "github.com", "Expected VLAN payload");
    expect(capture::inspect({0}).protocol == "Incomplete", "Expected short frame classification");
}

void test_parallel_filtering() {
    const std::array<std::uint8_t, 24> header{
        0xd4, 0xc3, 0xb2, 0xa1, 2, 0, 4, 0, 0, 0, 0, 0,
        0, 0, 0, 0, 0xff, 0xff, 0, 0, 1, 0, 0, 0
    };
    const std::string input = "native-test-input.pcap";
    const std::string output = "native-test-filtered.pcap";
    capture::Record record;
    record.bytes = http_frame();
    record.header[8] = record.header[12] = static_cast<std::uint8_t>(record.bytes.size());
    {
        capture::Writer build(input, header);
        build.write(record);
        build.write(record);
        build.finish();
    }
    {
        capture::Reader reader(input);
        capture::Writer writer(output, reader.header());
        capture::Options options;
        options.workers = 2;
        options.block_apps = {"gItHuB"};
        std::ostringstream preview;
        const auto result = capture::analyze(reader, &writer, options, preview);
        writer.finish();
        expect(result.packets == 2 && result.flows == 1, "Packets should share the same flow");
        expect(result.dropped == 2 && result.forwarded == 0, "Both packets should be filtered");
        capture::Reader filtered(output);
        expect(!filtered.next(record), "Output should contain no packet records");
    }
    std::remove(input.c_str());
    std::remove(output.c_str());
}

void test_ipv6_headers() {
    capture::Bytes frame(14 + 40 + 16 + 8);
    frame[12] = 0x86;
    frame[13] = 0xdd;
    frame[14] = 0x60;
    frame[19] = 24;

    // Destination Options, followed by a Fragment header, then UDP.
    frame[20] = 60;
    frame[22] = 0x20;
    frame[23] = 0x01;
    frame[24] = 0x0d;
    frame[25] = 0xb8;
    frame[37] = 1;
    frame[54] = 44;
    frame[62] = 17;
    frame[70] = 0xc3;
    frame[71] = 0x50;
    frame[73] = 53;
    frame[75] = 8;
    const auto first = capture::inspect(frame);
    expect(first.protocol == "UDP" && first.has_ports && first.destination_port == 53,
           "Expected UDP ports after IPv6 extension headers");
    expect(capture::normalize_ip("2001:DB8::1") == first.source,
           "Expected compressed and packet IPv6 addresses to match");
    expect(capture::normalize_ip("192.0.2.1") == "192.0.2.1",
           "Expected IPv4 address parsing");

    frame[65] = 8;
    const auto later = capture::inspect(frame);
    expect(later.protocol == "UDP" && !later.has_ports,
           "Later IPv6 fragments should not be read as UDP headers");
}

} // namespace

int main() {
    try {
        test_inspection();
        test_parallel_filtering();
        test_ipv6_headers();
        return 0;
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}

#include "packet.hpp"

#include <algorithm>
#include <array>
#include <cctype>
#include <optional>
#include <sstream>
#include <stdexcept>
#include <string_view>
#include <utility>

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#endif

namespace capture {
namespace {

using View = std::string_view;

unsigned octet(View bytes, std::size_t index) {
    return static_cast<unsigned char>(bytes[index]);
}

unsigned be16(View bytes, std::size_t index) {
    return (octet(bytes, index) << 8) | octet(bytes, index + 1);
}

struct Cursor {
    View remaining;

    std::optional<View> take(std::size_t count) {
        if (count > remaining.size()) return std::nullopt;
        const auto value = remaining.substr(0, count);
        remaining.remove_prefix(count);
        return value;
    }

    std::optional<View> sized(bool wide) {
        const auto size = take(wide ? 2 : 1);
        if (!size) return std::nullopt;
        return take(wide ? be16(*size, 0) : octet(*size, 0));
    }
};

std::string hostname(View name) {
    if (!name.empty() && name.back() == '.') name.remove_suffix(1);
    if (name.empty() || name.size() > 253) return {};
    std::string result;
    for (const unsigned char c : name) {
        if (c >= 'A' && c <= 'Z') {
            result.push_back(static_cast<char>(c + ('a' - 'A')));
        } else if ((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '.') {
            result.push_back(static_cast<char>(c));
        } else {
            return {};
        }
    }
    return result;
}

std::string tls_name(View payload) {
    if (payload.size() < 9 || octet(payload, 0) != 22) return {};
    const auto record_size = be16(payload, 3);
    if (record_size < 4 || record_size > payload.size() - 5 || octet(payload, 5) != 1) return {};
    const auto hello_size = (octet(payload, 6) << 16) | (octet(payload, 7) << 8) | octet(payload, 8);
    if (hello_size > record_size - 4) return {};

    Cursor hello{payload.substr(9, hello_size)};
    if (!hello.take(34) || !hello.sized(false) || !hello.sized(true) || !hello.sized(false)) {
        return {};
    }
    auto extensions = hello.sized(true);
    if (!extensions) return {};
    Cursor entries{*extensions};
    while (!entries.remaining.empty()) {
        const auto kind = entries.take(2);
        const auto value = entries.sized(true);
        if (!kind || !value) return {};
        if (be16(*kind, 0) != 0) continue;

        Cursor extension{*value};
        const auto list = extension.sized(true);
        if (!list) return {};
        Cursor names{*list};
        while (!names.remaining.empty()) {
            const auto type = names.take(1);
            const auto name = names.sized(true);
            if (!type || !name) return {};
            if (octet(*type, 0) == 0) return hostname(*name);
        }
    }
    return {};
}

std::string http_name(View payload) {
    const auto end = payload.find("\r\n\r\n");
    if (end == View::npos) return {};
    const auto headers = payload.substr(0, end);
    const auto first_line = headers.find("\r\n");
    if (first_line == View::npos || headers.substr(0, first_line).find(" HTTP/1.") == View::npos) {
        return {};
    }
    auto lines = headers.substr(first_line + 2);
    while (!lines.empty()) {
        const auto newline = lines.find("\r\n");
        auto line = lines.substr(0, newline);
        if (line.size() >= 5 && line[4] == ':' && hostname(line.substr(0, 4)) == "host") {
            line.remove_prefix(5);
            const auto start = line.find_first_not_of(" \t");
            if (start == View::npos) return {};
            line.remove_prefix(start);
            return hostname(line.substr(0, line.find_first_of(": \t")));
        }
        if (newline == View::npos) break;
        lines.remove_prefix(newline + 2);
    }
    return {};
}

std::string dns_question(View payload) {
    if (payload.size() < 12 || be16(payload, 4) == 0) return {};
    Cursor labels{payload.substr(12)};
    std::string name;
    while (const auto length = labels.take(1)) {
        const auto size = octet(*length, 0);
        if (size == 0) return labels.take(4) ? hostname(name) : std::string{};
        if (size > 63 || name.size() + size + 1 > 254) return {};
        const auto label = labels.take(size);
        if (!label) return {};
        if (!name.empty()) name += '.';
        name += *label;
    }
    return {};
}

std::string identify(View domain, const std::string& fallback) {
    static constexpr std::pair<View, View> services[] = {
        {"youtube.com", "YouTube"}, {"youtu.be", "YouTube"}, {"googlevideo.com", "YouTube"},
        {"google.com", "Google"}, {"facebook.com", "Facebook"}, {"fbcdn.net", "Facebook"},
        {"instagram.com", "Instagram"}, {"whatsapp.com", "WhatsApp"}, {"whatsapp.net", "WhatsApp"},
        {"tiktok.com", "TikTok"}, {"netflix.com", "Netflix"}, {"nflxvideo.net", "Netflix"},
        {"twitter.com", "Twitter"}, {"x.com", "Twitter"}, {"amazon.com", "Amazon"},
        {"apple.com", "Apple"}, {"icloud.com", "Apple"}, {"microsoft.com", "Microsoft"},
        {"office.com", "Microsoft"}, {"spotify.com", "Spotify"}, {"zoom.us", "Zoom"},
        {"discord.com", "Discord"}, {"github.com", "GitHub"}, {"telegram.org", "Telegram"},
    };
    for (const auto& service : services) {
        const auto suffix = service.first;
        if (domain == suffix || (domain.size() > suffix.size() &&
            domain[domain.size() - suffix.size() - 1] == '.' &&
            domain.substr(domain.size() - suffix.size()) == suffix)) {
            return std::string(service.second);
        }
    }
    return fallback;
}

std::string address(View bytes, bool ipv4) {
    std::ostringstream text;
    if (!ipv4) text << std::hex;
    const std::size_t step = ipv4 ? 1 : 2;
    for (std::size_t i = 0; i < bytes.size(); i += step) {
        if (i) text << (ipv4 ? '.' : ':');
        text << (ipv4 ? octet(bytes, i) : be16(bytes, i));
    }
    return text.str();
}

void transport(Packet& packet, View data, bool first_fragment) {
    const bool tcp = packet.ip_protocol == 6;
    const bool udp = packet.ip_protocol == 17;
    if (tcp) packet.protocol = "TCP";
    else if (udp) packet.protocol = "UDP";
    else if (packet.ip_protocol == 1) packet.protocol = "ICMP";
    else if (packet.ip_protocol == 58) packet.protocol = "ICMPv6";
    else packet.protocol = "IP " + std::to_string(packet.ip_protocol);

    if (!first_fragment || (!tcp && !udp) || data.size() < (tcp ? 20u : 8u)) return;
    const auto header_size = tcp ? (octet(data, 12) >> 4) * 4 : 8;
    if (header_size < (tcp ? 20u : 8u) || header_size > data.size()) return;

    if (udp) {
        const auto udp_size = be16(data, 4);
        if (udp_size < 8) return;
        data = data.substr(0, udp_size);
    }

    packet.source_port = static_cast<std::uint16_t>(be16(data, 0));
    packet.destination_port = static_cast<std::uint16_t>(be16(data, 2));
    packet.has_ports = true;
    const auto payload = data.substr(header_size);
    const auto port = [&](unsigned value) {
        return packet.source_port == value || packet.destination_port == value;
    };

    if (udp && port(53)) {
        packet.domain = dns_question(payload);
        packet.application = "DNS";
    } else if (tcp && port(443)) {
        packet.domain = tls_name(payload);
        packet.application = identify(packet.domain, "HTTPS");
    } else if (tcp && port(80)) {
        packet.domain = http_name(payload);
        packet.application = identify(packet.domain, "HTTP");
    } else if (tcp) {
        packet.domain = tls_name(payload);
        if (!packet.domain.empty()) packet.application = identify(packet.domain, "HTTPS");
    }
}

void ipv6_transport(Packet& packet, View data) {
    for (;;) {
        const unsigned kind = packet.ip_protocol;
        if (kind != 0 && kind != 43 && kind != 44 && kind != 51 && kind != 60) {
            transport(packet, data, true);
            return;
        }

        if (data.size() < 8) return;
        const unsigned next = octet(data, 0);
        std::size_t length = 8;
        if (kind == 44) {
            if ((be16(data, 2) & 0xfff8) != 0) {
                packet.ip_protocol = static_cast<std::uint8_t>(next);
                transport(packet, {}, false);
                return;
            }
        } else if (kind == 51) {
            length = (octet(data, 1) + 2) * 4;
            if (length < 12) return;
        } else {
            length = (octet(data, 1) + 1) * 8;
        }
        if (length > data.size()) return;
        packet.ip_protocol = static_cast<std::uint8_t>(next);
        data.remove_prefix(length);
    }
}

} // namespace

std::string normalize_ip(const std::string& input) {
    std::array<char, 16> bytes{};
#ifdef _WIN32
    const auto parse_address = InetPtonA;
#else
    const auto parse_address = inet_pton;
#endif
    if (parse_address(AF_INET, input.c_str(), bytes.data()) == 1) {
        return address(View(bytes.data(), 4), true);
    }
    if (parse_address(AF_INET6, input.c_str(), bytes.data()) == 1) {
        return address(View(bytes.data(), bytes.size()), false);
    }
    throw std::runtime_error("Invalid IP address: " + input);
}

Packet inspect(const Bytes& frame) {
    Packet packet;
    packet.protocol = "Incomplete";
    if (frame.size() < 14) return packet;

    const View bytes(reinterpret_cast<const char*>(frame.data()), frame.size());
    auto type = be16(bytes, 12);
    std::size_t start = 14;
    while (type == 0x8100 || type == 0x88a8) {
        if (start + 4 > bytes.size()) return packet;
        type = be16(bytes, start + 2);
        start += 4;
    }
    if (type != 0x0800 && type != 0x86dd) {
        packet.protocol = type == 0x0806 ? "ARP" : "Other Ethernet";
        return packet;
    }

    const bool ipv4 = type == 0x0800;
    const auto ip = bytes.substr(start);
    if (ip.size() < (ipv4 ? 20u : 40u) || (octet(ip, 0) >> 4) != (ipv4 ? 4u : 6u)) {
        return packet;
    }
    const unsigned header = ipv4 ? (octet(ip, 0) & 15) * 4 : 40;
    const unsigned length = ipv4 ? be16(ip, 2) : 40 + be16(ip, 4);
    if (header < (ipv4 ? 20u : 40u) || header > length || header > ip.size()) return packet;

    packet.source = address(ip.substr(ipv4 ? 12 : 8, ipv4 ? 4 : 16), ipv4);
    packet.destination = address(ip.substr(ipv4 ? 16 : 24, ipv4 ? 4 : 16), ipv4);
    packet.ip_protocol = static_cast<std::uint8_t>(octet(ip, ipv4 ? 9 : 6));
    const auto data = ip.substr(header, length - header);
    if (ipv4) {
        const bool first_fragment = (be16(ip, 6) & 0x1fff) == 0;
        transport(packet, data, first_fragment);
    } else {
        ipv6_transport(packet, data);
    }
    return packet;
}

} // namespace capture

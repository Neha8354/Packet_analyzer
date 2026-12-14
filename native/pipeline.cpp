#include "packet.hpp"

#include <algorithm>
#include <future>
#include <ostream>
#include <tuple>
#include <utility>

namespace capture {
namespace {

using Endpoint = std::pair<std::string, std::uint16_t>;
using FlowKey = std::tuple<Endpoint, Endpoint, std::uint8_t, bool>;

struct Flow {
    std::string domain;
    std::string application;
};

std::string lower(std::string value) {
    for (auto& c : value) {
        if (c >= 'A' && c <= 'Z') c = static_cast<char>(c + ('a' - 'A'));
    }
    return value;
}

bool contains(const std::vector<std::string>& list, const std::string& value) {
    return !value.empty() && std::find(list.begin(), list.end(), value) != list.end();
}

bool domain_blocked(const std::vector<std::string>& rules, const std::string& domain) {
    if (domain.empty()) return false;
    for (const auto& rule : rules) {
        if (domain == rule || (domain.size() > rule.size() &&
            domain[domain.size() - rule.size() - 1] == '.' &&
            domain.compare(domain.size() - rule.size(), rule.size(), rule) == 0)) {
            return true;
        }
    }
    return false;
}

FlowKey key_for(const Packet& packet) {
    Endpoint a{packet.source, packet.source_port};
    Endpoint b{packet.destination, packet.destination_port};
    if (b < a) std::swap(a, b);
    return {std::move(a), std::move(b), packet.ip_protocol, packet.has_ports};
}

std::vector<Packet> inspect_batch(const std::vector<Record>& records, unsigned workers) {
    std::vector<Packet> decoded(records.size());
    const auto jobs = std::min<std::size_t>(records.size(), std::max(1u, workers));
    const auto chunk = (records.size() + jobs - 1) / jobs;
    const auto inspect_range = [&](std::size_t begin, std::size_t end) {
        for (auto i = begin; i < end; ++i) decoded[i] = inspect(records[i].bytes);
    };

    std::vector<std::future<void>> futures;
    for (auto begin = chunk; begin < records.size(); begin += chunk) {
        futures.push_back(std::async(std::launch::async, inspect_range,
                                    begin, std::min(begin + chunk, records.size())));
    }
    inspect_range(0, std::min(chunk, records.size()));
    for (auto& future : futures) future.get();
    return decoded;
}

} // namespace

Report analyze(Reader& reader, Writer* writer, const Options& options, std::ostream& preview) {
    Report report;
    std::map<FlowKey, Flow> flows;
    auto apps = options.block_apps;
    auto domains = options.block_domains;
    for (auto& app : apps) app = lower(app);
    for (auto& domain : domains) {
        domain = lower(domain);
        if (!domain.empty() && domain.back() == '.') domain.pop_back();
    }

    std::vector<Record> records;
    records.reserve(256);
    for (;;) {
        records.clear();
        std::size_t batch_bytes = 0;
        while (records.size() < 256 && batch_bytes < 8 * 1024 * 1024) {
            Record record;
            if (!reader.next(record)) break;
            batch_bytes += record.bytes.size();
            records.push_back(std::move(record));
        }
        if (records.empty()) break;

        auto decoded = inspect_batch(records, options.workers);
        for (std::size_t i = 0; i < records.size(); ++i) {
            auto& packet = decoded[i];
            ++report.packets;
            report.bytes += records[i].bytes.size();
            ++report.protocols[packet.protocol];

            if (!packet.source.empty()) {
                auto& flow = flows[key_for(packet)];
                if (!packet.domain.empty()) {
                    flow.domain = packet.domain;
                    flow.application = packet.application;
                } else if (flow.application.empty()) {
                    flow.application = packet.application;
                }

                if (packet.domain.empty()) packet.domain = flow.domain;
                if (!flow.application.empty()) packet.application = flow.application;
            }
            if (!packet.application.empty()) ++report.applications[packet.application];
            if (!packet.domain.empty()) report.domains[packet.domain] = packet.application;

            const bool drop = contains(options.block_ips, packet.source) ||
                              contains(options.block_ips, packet.destination) ||
                              contains(apps, lower(packet.application)) ||
                              domain_blocked(domains, packet.domain);
            if (drop) {
                ++report.dropped;
            } else {
                ++report.forwarded;
                if (writer) writer->write(records[i]);
            }

            if (report.packets <= options.preview) {
                preview << report.packets << "  " << packet.protocol << "  "
                        << (packet.source.empty() ? "-" : packet.source);
                if (packet.has_ports) preview << " port " << packet.source_port;
                preview << " -> " << (packet.destination.empty() ? "-" : packet.destination);
                if (packet.has_ports) preview << " port " << packet.destination_port;
                if (!packet.domain.empty()) preview << "  " << packet.domain;
                preview << "  (" << records[i].bytes.size() << " bytes)\n";
            }
        }
    }
    report.flows = flows.size();
    return report;
}

void print(const Report& report, std::ostream& output) {
    output << "Packets: " << report.packets << "\nCaptured bytes: " << report.bytes
           << "\nFlows: " << report.flows << "\nForwarded: " << report.forwarded
           << "\nDropped: " << report.dropped << '\n';

    output << "\nProtocols\n";
    for (const auto& [name, count] : report.protocols) output << "  " << name << ": " << count << '\n';
    if (!report.applications.empty()) {
        output << "\nApplications\n";
        for (const auto& [name, count] : report.applications) output << "  " << name << ": " << count << '\n';
    }
    if (!report.domains.empty()) {
        output << "\nDetected domains\n";
        for (const auto& [name, app] : report.domains) output << "  " << name << " (" << app << ")\n";
    }
}

} // namespace capture

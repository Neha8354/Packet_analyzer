#include "packet.hpp"

#include <algorithm>
#include <condition_variable>
#include <future>
#include <mutex>
#include <ostream>
#include <thread>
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

class BatchDecoder {
public:
    explicit BatchDecoder(unsigned workers) : worker_limit_(std::max(1u, workers)) {}

    ~BatchDecoder() {
        {
            std::lock_guard<std::mutex> lock(mutex_);
            stopping_ = true;
        }
        ready_.notify_all();
        for (auto& worker : workers_) worker.join();
    }

    std::vector<Packet> decode(const std::vector<Record>& records) {
        std::vector<Packet> decoded(records.size());
        const auto inspect_range = [&](std::size_t begin, std::size_t end) {
            for (auto i = begin; i < end; ++i) decoded[i] = inspect(records[i].bytes);
        };

        const auto count = std::min<std::size_t>(records.size(), worker_limit_);
        if (count <= 1) {
            inspect_range(0, records.size());
            return decoded;
        }

        if (workers_.empty()) {
            workers_.reserve(count);
            for (std::size_t i = 0; i < count; ++i) {
                workers_.emplace_back(&BatchDecoder::work, this);
            }
        }

        std::vector<Task> tasks;
        std::vector<std::future<void>> done;
        const auto chunk = (records.size() + count - 1) / count;
        for (std::size_t begin = 0; begin < records.size(); begin += chunk) {
            const auto end = std::min(begin + chunk, records.size());
            tasks.emplace_back([&, begin, end] { inspect_range(begin, end); });
            done.push_back(tasks.back().get_future());
        }
        {
            std::lock_guard<std::mutex> lock(mutex_);
            pending_.swap(tasks);
            next_ = 0;
        }
        ready_.notify_all();

        // Keep batch storage alive until every worker finishes, even if one throws.
        for (auto& completion : done) completion.wait();
        for (auto& completion : done) completion.get();
        return decoded;
    }

private:
    using Task = std::packaged_task<void()>;

    void work() {
        for (;;) {
            Task task;
            {
                std::unique_lock<std::mutex> lock(mutex_);
                ready_.wait(lock, [&] { return stopping_ || next_ < pending_.size(); });
                if (stopping_) return;
                task = std::move(pending_[next_++]);
            }
            task();
        }
    }

    const unsigned worker_limit_;
    std::mutex mutex_;
    std::condition_variable ready_;
    std::vector<std::thread> workers_;
    std::vector<Task> pending_;
    std::size_t next_ = 0;
    bool stopping_ = false;
};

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
    BatchDecoder decoder(options.workers);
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

        auto decoded = decoder.decode(records);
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

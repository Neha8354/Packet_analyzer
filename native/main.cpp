#include "packet.hpp"

#include <charconv>
#include <filesystem>
#include <iostream>
#include <stdexcept>
#include <string_view>

namespace {

void usage(std::ostream& out) {
    out << "Packet Analyzer\n"
        << "  dpi_engine analyze <input.pcap> [-n <count>] [--threads <count>]\n"
        << "  dpi_engine stats <input.pcap> [--threads <count>]\n"
        << "  dpi_engine [dpi] <input.pcap> <output.pcap> [rules]\n"
        << "  Rules: --block-ip <address> --block-app <app> --block-domain <domain>\n"
        << "  Parallel parsing: --threads <1-64> or --lbs <n> --fps <n>\n";
}

unsigned count_from(std::string_view value, unsigned limit) {
    unsigned count = 0;
    const auto end = value.data() + value.size();
    const auto parsed = std::from_chars(value.data(), end, count);
    if (parsed.ec != std::errc{} || parsed.ptr != end || count == 0 || count > limit) {
        throw std::runtime_error("Expected a positive integer up to " + std::to_string(limit));
    }
    return count;
}

void protect_input(const std::string& input, const std::string& output) {
    namespace fs = std::filesystem;
    std::error_code error;
    const auto same = fs::equivalent(input, output, error);
    if (same || fs::absolute(input).lexically_normal() == fs::absolute(output).lexically_normal()) {
        throw std::runtime_error("Input and output must be different files");
    }
}

} // namespace

int main(int argc, char** argv) {
    try {
        const std::string_view command = argc > 1 ? argv[1] : "";
        if (command.empty() || command == "--help" || command == "-h") {
            usage(std::cout);
            return command.empty() ? 1 : 0;
        }
        if (command == "--version") {
            std::cout << "Packet Analyzer 1.0\n";
            return 0;
        }

        const bool inspect = command == "analyze";
        const bool stats = command == "stats";
        const bool filtering = !inspect && !stats;
        int arg = (inspect || stats || command == "dpi") ? 2 : 1;
        if (argc < arg + (filtering ? 2 : 1)) {
            usage(std::cerr);
            return 1;
        }

        const std::string input = argv[arg++];
        const std::string output = filtering ? argv[arg++] : "";
        capture::Options options;
        if (inspect) options.preview = 25;
        unsigned lbs = 0;
        unsigned fps = 0;
        bool thread_count_specified = false;

        while (arg < argc) {
            const std::string_view flag = argv[arg++];
            if (arg == argc) throw std::runtime_error("Missing value for " + std::string(flag));
            const std::string_view value = argv[arg++];
            if (flag == "--threads") {
                options.workers = count_from(value, 64);
                thread_count_specified = true;
            } else if (flag == "--lbs") {
                lbs = count_from(value, 64);
            } else if (flag == "--fps") {
                fps = count_from(value, 64);
            } else if (inspect && (flag == "-n" || flag == "--max-packets")) {
                options.preview = count_from(value, 1000000);
            } else if (filtering && flag == "--block-ip") {
                options.block_ips.emplace_back(value);
            } else if (filtering && flag == "--block-app") {
                options.block_apps.emplace_back(value);
            } else if (filtering && flag == "--block-domain") {
                options.block_domains.emplace_back(value);
            } else {
                throw std::runtime_error("Unknown option: " + std::string(flag));
            }
        }

        if (lbs || fps) {
            if (thread_count_specified) throw std::runtime_error("Choose --threads or --lbs/--fps");
            options.workers = (lbs ? lbs : 1) * (fps ? fps : 1);
            if (options.workers > 64) throw std::runtime_error("Use at most 64 workers");
        }

        capture::Reader reader(input);
        if (filtering) {
            protect_input(input, output);
            capture::Writer writer(output, reader.header());
            const auto report = capture::analyze(reader, &writer, options, std::cout);
            writer.finish();
            capture::print(report, std::cout);
        } else {
            capture::print(capture::analyze(reader, nullptr, options, std::cout), std::cout);
        }
        return 0;
    } catch (const std::exception& error) {
        std::cerr << "Error: " << error.what() << '\n';
        return 1;
    }
}

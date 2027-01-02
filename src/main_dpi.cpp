#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#endif

#include <atomic>
#include <cctype>
#include <cerrno>
#include <climits>
#include <csignal>
#include <cstdlib>
#include <iostream>
#include <sstream>
#include <string>
#include <vector>
#include "dpi_engine.h"
#include "live_capture.h"

#ifdef _WIN32
#include <fcntl.h>
#include <io.h>
#endif

using namespace DPI;

namespace {

std::atomic<DPIEngine*> g_active_engine{nullptr};

void signalStopHandler(int /*sig*/) {
    DPIEngine* engine = g_active_engine.load();
    if (engine) {
        engine->requestStop();
    }
}

#ifdef _WIN32
BOOL WINAPI consoleCtrlHandler(DWORD ctrl_type) {
    if (ctrl_type == CTRL_C_EVENT ||
        ctrl_type == CTRL_BREAK_EVENT ||
        ctrl_type == CTRL_CLOSE_EVENT) {
        DPIEngine* engine = g_active_engine.load();
        if (engine) {
            engine->requestStop();
            return TRUE;
        }
    }
    return FALSE;
}
#endif

int printInterfaces() {
    std::string error;
    auto interfaces = PacketAnalyzer::LiveCapture::listInterfaces(error);
    if (!error.empty()) {
        std::cerr << "Error listing network interfaces: " << error << "\n";
        return 1;
    }
    if (interfaces.empty()) {
        std::cout << "No capture interfaces found.\n";
        return 0;
    }

    std::cout << "\nAvailable Network Interfaces (" << interfaces.size() << "):\n";
    std::cout << "----------------------------------------------------------------\n";
    for (size_t i = 0; i < interfaces.size(); i++) {
        const auto& iface = interfaces[i];
        std::cout << "[" << (i + 1) << "] "
                  << (iface.description.empty() ? "(No description)" : iface.description);
        if (iface.is_loopback) {
            std::cout << " [Loopback]";
        }
        std::cout << "\n    Device: " << iface.name << "\n";
        if (!iface.addresses.empty()) {
            std::cout << "    IPs:    ";
            for (size_t j = 0; j < iface.addresses.size(); j++) {
                if (j > 0) std::cout << ", ";
                std::cout << iface.addresses[j];
            }
            std::cout << "\n";
        }
    }
    std::cout << "\nUse an index (e.g. --live 1), adapter name, or exact device string.\n";
    return interfaces.empty() ? 0 : 0;
}

bool requireArgValue(const std::string& flag, int& index, int argc, char* argv[], const char*& out_val) {
    if (index + 1 >= argc) {
        std::cerr << "Error: Missing value for " << flag << "\n";
        return false;
    }
    out_val = argv[++index];
    return true;
}

bool parseIntArg(const std::string& flag,
                 const char* raw,
                 long long min_val,
                 long long max_val,
                 int& out_val) {
    if (!raw || raw[0] == '\0') {
        std::cerr << "Error: Empty integer value for " << flag << "\n";
        return false;
    }
    const unsigned char first = static_cast<unsigned char>(raw[0]);
    if (!std::isdigit(first) && raw[0] != '-' && raw[0] != '+') {
        std::cerr << "Error: Invalid integer value '" << raw << "' for " << flag << "\n";
        return false;
    }
    errno = 0;
    char* end = nullptr;
    long long parsed = std::strtoll(raw, &end, 10);
    if (errno == ERANGE || end == raw || *end != '\0' || parsed < INT_MIN || parsed > INT_MAX) {
        std::cerr << "Error: Invalid or out-of-range integer '" << raw << "' for " << flag << "\n";
        return false;
    }
    if (parsed < min_val || parsed > max_val) {
        std::cerr << "Error: Value " << parsed << " for " << flag
                  << " must be between " << min_val << " and " << max_val << "\n";
        return false;
    }
    out_val = static_cast<int>(parsed);
    return true;
}

} // namespace

void printUsage(const char* program) {
    std::cout << R"(
╔══════════════════════════════════════════════════════════════╗
║                    DPI ENGINE v1.0                            ║
║               Deep Packet Inspection System                   ║
╚══════════════════════════════════════════════════════════════╝

Usage:
  Offline PCAP mode:
    )" << program << R"( <input.pcap> <output.pcap> [options]

  Live capture mode (Npcap):
    )" << program << R"( --list-interfaces
    )" << program << R"( --live <interface> [options]

  Stream mode (continuous PCAP via stdin, e.g. dumpcap.exe -F pcap -w -):
    )" << program << R"( --stdin [options]

Live & Stream Mode Options:
  --list-interfaces      List available Npcap capture interfaces
  --live <interface>     Capture live packets (index, description, or device name)
  --stdin                Read continuous PCAP packet stream from standard input
  --output <file.pcap>   Optional output PCAP file for forwarded packets
  --duration <seconds>   Stop capture/stream automatically after N seconds (0 = unlimited)
  --stats-interval <sec> Live status interval in stream mode (default: 5, range: 1-3600)
  --json-stream          Emit NDJSON packet and stats telemetry to stdout

Filtering & Engine Options:
  --block-ip <ip>        Block packets from source IP
  --block-app <app>      Block application (e.g., YouTube, Facebook)
  --block-domain <dom>   Block domain (supports wildcards: *.facebook.com)
  --rules <file>         Load blocking rules from file
  --lbs <n>              Number of load balancer threads (default: 2)
  --fps <n>              FP threads per LB (default: 2)
  --verbose              Enable verbose output
  --help, -h             Show this help message

Examples:
  )" << program << R"( capture.pcap filtered.pcap
  )" << program << R"( capture.pcap filtered.pcap --block-app YouTube
  )" << program << R"( --list-interfaces
  )" << program << R"( --live 1 --duration 10
  )" << program << R"( --live "Wi-Fi" --output live_filtered.pcap --block-app YouTube
)";
}

int main(int argc, char* argv[]) {
    if (argc < 2) {
        printUsage(argv[0]);
        return 1;
    }

    bool list_interfaces = false;
    bool live_mode = false;
    bool stdin_mode = false;
    std::string live_interface;
    std::string input_file;
    std::string output_file;
    int duration_seconds = 0;
    int stats_interval_seconds = 5;
    bool stats_interval_set = false;

    DPIEngine::Config config;
    config.num_load_balancers = 2;
    config.fps_per_lb = 2;

    std::vector<std::string> block_ips;
    std::vector<std::string> block_apps;
    std::vector<std::string> block_domains;
    std::string rules_file;

    std::vector<std::string> positional;
    for (int i = 1; i < argc; i++) {
        std::string arg = argv[i];
        const char* val = nullptr;

        if (arg == "--help" || arg == "-h") {
            printUsage(argv[0]);
            return 0;
        } else if (arg == "--list-interfaces") {
            list_interfaces = true;
        } else if (arg == "--live") {
            if (!requireArgValue(arg, i, argc, argv, val)) return 1;
            live_mode = true;
            live_interface = val;
        } else if (arg == "--stdin") {
            stdin_mode = true;
        } else if (arg == "--output" || arg == "-o") {
            if (!requireArgValue(arg, i, argc, argv, val)) return 1;
            output_file = val;
        } else if (arg == "--duration") {
            if (!requireArgValue(arg, i, argc, argv, val)) return 1;
            if (!parseIntArg(arg, val, 0, 2592000, duration_seconds)) return 1;
        } else if (arg == "--stats-interval") {
            if (!requireArgValue(arg, i, argc, argv, val)) return 1;
            if (!parseIntArg(arg, val, 1, 3600, stats_interval_seconds)) return 1;
            stats_interval_set = true;
        } else if (arg == "--json-stream") {
            config.json_stream = true;
            if (!stats_interval_set) {
                stats_interval_seconds = 1;
            }
        } else if (arg == "--block-ip") {
            if (!requireArgValue(arg, i, argc, argv, val)) return 1;
            block_ips.push_back(val);
        } else if (arg == "--block-app") {
            if (!requireArgValue(arg, i, argc, argv, val)) return 1;
            block_apps.push_back(val);
        } else if (arg == "--block-domain") {
            if (!requireArgValue(arg, i, argc, argv, val)) return 1;
            block_domains.push_back(val);
        } else if (arg == "--rules") {
            if (!requireArgValue(arg, i, argc, argv, val)) return 1;
            rules_file = val;
        } else if (arg == "--lbs") {
            if (!requireArgValue(arg, i, argc, argv, val)) return 1;
            if (!parseIntArg(arg, val, 1, 64, config.num_load_balancers)) return 1;
        } else if (arg == "--fps") {
            if (!requireArgValue(arg, i, argc, argv, val)) return 1;
            if (!parseIntArg(arg, val, 1, 64, config.fps_per_lb)) return 1;
        } else if (arg == "--verbose") {
            config.verbose = true;
        } else if (!arg.empty() && arg[0] == '-') {
            std::cerr << "Unknown or incomplete option: " << arg << "\n";
            printUsage(argv[0]);
            return 1;
        } else {
            positional.push_back(arg);
        }
    }

    if (static_cast<long long>(config.num_load_balancers) * config.fps_per_lb > 256) {
        std::cerr << "Error: Total worker threads (--lbs * --fps) cannot exceed 256\n";
        return 1;
    }

    if (list_interfaces) {
        return printInterfaces();
    }

    if (live_mode && stdin_mode) {
        std::cerr << "Error: --live and --stdin cannot be used together\n";
        return 1;
    }

    if (live_mode) {
        if (live_interface.empty()) {
            std::cerr << "Error: --live requires an interface name or index\n";
            return 1;
        }
    } else if (!stdin_mode) {
        if (positional.size() < 2) {
            printUsage(argv[0]);
            return 1;
        }
        input_file = positional[0];
        output_file = positional[1];
    }

    // Create DPI engine
    DPIEngine engine(config);

    // Initialize
    if (!engine.initialize()) {
        std::cerr << "Failed to initialize DPI engine\n";
        return 1;
    }

    // Load rules from file if specified
    if (!rules_file.empty()) {
        engine.loadRules(rules_file);
    }

    // Apply command-line blocking rules
    for (const auto& ip : block_ips) {
        engine.blockIP(ip);
    }

    for (const auto& app : block_apps) {
        engine.blockApp(app);
    }

    for (const auto& domain : block_domains) {
        engine.blockDomain(domain);
    }

    if (stdin_mode) {
#ifdef _WIN32
        _setmode(_fileno(stdin), _O_BINARY);
#else
        std::ios::sync_with_stdio(false);
        std::cin.tie(nullptr);
        std::cin.rdbuf()->pubsetbuf(nullptr, 0);
#endif
        g_active_engine.store(&engine);
#ifndef _WIN32
        struct sigaction sa{};
        sa.sa_handler = signalStopHandler;
        sigemptyset(&sa.sa_mask);
        sigaction(SIGINT, &sa, nullptr);
        sigaction(SIGTERM, &sa, nullptr);
#else
        std::signal(SIGINT, signalStopHandler);
        SetConsoleCtrlHandler(consoleCtrlHandler, TRUE);
#endif
        bool ok = engine.processStream(
            std::cin,
            "stdin",
            output_file,
            duration_seconds,
            stats_interval_seconds
        );
#ifdef _WIN32
        SetConsoleCtrlHandler(consoleCtrlHandler, FALSE);
#endif
        g_active_engine.store(nullptr);

        if (!ok) {
            std::cerr << "Stream processing failed\n";
            return 1;
        }
        if (!config.json_stream) {
            std::cout << "\nStream processing complete!\n";
            if (!output_file.empty()) {
                std::cout << "Output written to: " << output_file << "\n";
            }
        }
        return 0;
    }

    if (live_mode) {
        g_active_engine.store(&engine);
        std::signal(SIGINT, signalStopHandler);
#ifdef _WIN32
        SetConsoleCtrlHandler(consoleCtrlHandler, TRUE);
#endif
        bool ok = engine.processLive(live_interface, output_file, duration_seconds);
#ifdef _WIN32
        SetConsoleCtrlHandler(consoleCtrlHandler, FALSE);
#endif
        g_active_engine.store(nullptr);

        if (!ok) {
            std::cerr << "Live capture failed\n";
            return 1;
        }
        std::cout << "\nLive capture complete!\n";
        if (!output_file.empty()) {
            std::cout << "Output written to: " << output_file << "\n";
        }
        return 0;
    }

    // Offline PCAP mode
    if (!engine.processFile(input_file, output_file)) {
        std::cerr << "Failed to process file\n";
        return 1;
    }

    std::cout << "\nProcessing complete!\n";
    std::cout << "Output written to: " << output_file << "\n";

    return 0;
}

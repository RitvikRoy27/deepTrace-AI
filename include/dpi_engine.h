#ifndef DPI_ENGINE_H
#define DPI_ENGINE_H

#include "types.h"
#include "pcap_reader.h"
#include "live_capture.h"
#include "packet_parser.h"
#include "load_balancer.h"
#include "fast_path.h"
#include "rule_manager.h"
#include "connection_tracker.h"
#include <memory>
#include <thread>
#include <atomic>
#include <fstream>
#include <istream>
#include <mutex>
#include <chrono>
#include <unordered_map>

namespace DPI {

// ============================================================================
// DPI Engine - Main orchestrator
// ============================================================================
//
// Architecture Overview:
//
//   +------------------+
//   |   PCAP Reader    |  (Reads packets from input file)
//   +--------+---------+
//            |
//            v (hash to select LB)
//   +--------+----------+
//   |   Load Balancers  |  (2 LB threads)
//   |   LB0      LB1    |
//   +----+--------+-----+
//        |        |
//        v        v (hash to select FP within LB's pool)
//   +----+--------+-----+
//   |  Fast Path Procs  |  (4 FP threads, 2 per LB)
//   |  FP0 FP1  FP2 FP3 |
//   +----+--------+-----+
//        |        |
//        v        v
//   +----+--------+-----+
//   |   Output Queue    |  (Packets to forward)
//   +----+--------+-----+
//        |
//        v
//   +----+--------+-----+
//   |   Output Writer   |  (Writes to output PCAP)
//   +-------------------+
//
// ============================================================================

class DPIEngine {
public:
    // Configuration
    struct Config {
        int num_load_balancers = 2;
        int fps_per_lb = 2;
        size_t queue_size = 10000;
        std::string rules_file;
        bool verbose = false;
        bool json_stream = false;
    };
    
    DPIEngine(const Config& config);
    ~DPIEngine();
    
    // Initialize the engine (create threads, queues)
    bool initialize();
    
    // Process a PCAP file
    // input_file: Path to input PCAP (user traffic)
    // output_file: Path to output PCAP (forwarded traffic)
    bool processFile(const std::string& input_file, 
                     const std::string& output_file);

    // Capture and inspect live packets from a network interface (Npcap).
    // output_file is optional; if empty, packets are inspected without writing a PCAP.
    // duration_seconds <= 0 runs until requestStop() is called (e.g. Ctrl+C).
    bool processLive(const std::string& interface_name,
                     const std::string& output_file = "",
                     int duration_seconds = 0);

    // Process a continuous binary PCAP stream (e.g. dumpcap.exe -F pcap -w - | dpi_engine --stdin).
    // output_file is optional; duration_seconds <= 0 runs until stream EOF or requestStop().
    bool processStream(std::istream& input_stream,
                       const std::string& source_name = "<stdin>",
                       const std::string& output_file = "",
                       int duration_seconds = 0,
                       int stats_interval_seconds = 5);

    // Thread-safe request to stop an active capture (e.g. from Ctrl+C handler)
    void requestStop();
    
    // Start the engine (starts all threads)
    void start();
    
    // Stop the engine (stops all threads)
    void stop();
    
    // Wait for processing to complete
    void waitForCompletion();
    
    // ========== Rule Management ==========
    
    // Block an IP address
    void blockIP(const std::string& ip);
    
    // Unblock an IP address
    void unblockIP(const std::string& ip);
    
    // Block an application
    void blockApp(AppType app);
    void blockApp(const std::string& app_name);
    
    // Unblock an application
    void unblockApp(AppType app);
    void unblockApp(const std::string& app_name);
    
    // Block a domain
    void blockDomain(const std::string& domain);
    
    // Unblock a domain
    void unblockDomain(const std::string& domain);
    
    // Load rules from file
    bool loadRules(const std::string& filename);
    
    // Save rules to file
    bool saveRules(const std::string& filename);
    
    // ========== Reporting ==========
    
    // Generate full statistics report
    std::string generateReport() const;
    
    // Generate classification report (app distribution)
    std::string generateClassificationReport() const;
    
    // Get real-time statistics
    const DPIStats& getStats() const;
    
    // Print live status
    void printStatus() const;
    
    // ========== Accessors ==========
    
    RuleManager& getRuleManager() { return *rule_manager_; }
    const Config& getConfig() const { return config_; }
    bool isRunning() const { return running_; }

private:
    Config config_;
    
    // Shared components
    std::unique_ptr<RuleManager> rule_manager_;
    std::unique_ptr<GlobalConnectionTable> global_conn_table_;
    
    // Thread pools
    std::unique_ptr<FPManager> fp_manager_;
    std::unique_ptr<LBManager> lb_manager_;
    
    // Output handling
    ThreadSafeQueue<PacketJob> output_queue_;
    std::thread output_thread_;
    std::ofstream output_file_;
    std::mutex output_mutex_;
    mutable std::mutex json_mutex_;
    mutable std::string json_out_buffer_;
    mutable size_t json_buffered_lines_ = 0;
    mutable std::chrono::steady_clock::time_point last_json_flush_{std::chrono::steady_clock::now()};
    static constexpr size_t JSON_FLUSH_BATCH_PACKETS = 32;
    static constexpr size_t JSON_FLUSH_BUFFER_BYTES = 16384;
    static constexpr std::chrono::milliseconds JSON_FLUSH_MAX_INTERVAL{50};
    static constexpr size_t MAX_EMITTED_TOP_DOMAINS = 200;
    
    // Statistics
    DPIStats stats_;
    struct ProtocolCounter {
        uint64_t packets = 0;
        uint64_t bytes = 0;
    };
    mutable std::mutex proto_mutex_;
    std::unordered_map<uint16_t, ProtocolCounter> ethertype_stats_;
    std::unordered_map<std::string, ProtocolCounter> unsupported_stats_;
    static constexpr size_t MAX_PROTO_BUCKETS = 64;
    
    // Control
    std::atomic<bool> running_{false};
    std::atomic<bool> processing_complete_{false};
    std::atomic<bool> stop_requested_{false};
    
    // Reader thread (separate for PCAP input or live capture)
    std::thread reader_thread_;
    std::unique_ptr<PacketAnalyzer::LiveCapture> live_capture_;
    
    // Output handling
    void outputThreadFunc();
    void handleOutput(const PacketJob& job, PacketAction action);
    
    // Write PCAP header to output file
    bool writeOutputHeader(const PacketAnalyzer::PcapGlobalHeader& header);
    
    // Write a packet to output file
    void writeOutputPacket(const PacketJob& job);
    void writeRawOutputPacket(const PacketAnalyzer::RawPacket& raw);
    void recordEtherType(uint16_t ether_type, size_t packet_bytes);
    void recordUnsupportedProtocol(const std::string& label, size_t packet_bytes);
    
    // Reader functions
    void readerThreadFunc(const std::string& input_file);
    void liveReaderThreadFunc(int duration_seconds);
    void streamReaderThreadFunc(std::istream* input_stream,
                                const std::string& source_name,
                                int duration_seconds);
    void dispatchParsedPacket(const PacketAnalyzer::RawPacket& raw,
                              const PacketAnalyzer::ParsedPacket& parsed,
                              uint32_t& packet_id);
    void emitJsonPacket(const PacketJob& job, PacketAction action);
    void emitJsonOtherPacket(uint32_t packet_id,
                             const PacketAnalyzer::RawPacket& raw,
                             const PacketAnalyzer::ParsedPacket& parsed);
    void emitJsonStats() const;
    void appendJsonLineLocked(const std::string& line, bool force_flush) const;
    void flushJsonOutput() const;
    void flushJsonIfDue() const;
    
    // Convert ParsedPacket to PacketJob
    PacketJob createPacketJob(const PacketAnalyzer::RawPacket& raw,
                               const PacketAnalyzer::ParsedPacket& parsed,
                               uint32_t packet_id);
};

} // namespace DPI

#endif // DPI_ENGINE_H

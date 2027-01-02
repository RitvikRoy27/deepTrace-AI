#include "dpi_engine.h"
#include <iostream>
#include <sstream>
#include <iomanip>
#include <chrono>
#include <cstring>
#include <algorithm>
#ifndef _WIN32
#include <poll.h>
#include <unistd.h>
#endif

namespace DPI {

// ============================================================================
// DPIEngine Implementation
// ============================================================================

DPIEngine::DPIEngine(const Config& config)
    : config_(config), output_queue_(config.queue_size) {
    
    if (!config.json_stream) {
        std::cout << "\n";
        std::cout << "╔══════════════════════════════════════════════════════════════╗\n";
        std::cout << "║                    DPI ENGINE v1.0                            ║\n";
        std::cout << "║               Deep Packet Inspection System                   ║\n";
        std::cout << "╠══════════════════════════════════════════════════════════════╣\n";
        std::cout << "║ Configuration:                                                ║\n";
        std::cout << "║   Load Balancers:    " << std::setw(3) << config.num_load_balancers << "                                       ║\n";
        std::cout << "║   FPs per LB:        " << std::setw(3) << config.fps_per_lb << "                                       ║\n";
        std::cout << "║   Total FP threads:  " << std::setw(3) << (config.num_load_balancers * config.fps_per_lb) << "                                       ║\n";
        std::cout << "╚══════════════════════════════════════════════════════════════╝\n";
    }
}

DPIEngine::~DPIEngine() {
    stop();
}

bool DPIEngine::initialize() {
    if (config_.num_load_balancers < 1 || config_.fps_per_lb < 1) {
        std::cerr << "[DPIEngine] Error: Load balancers and FPs per LB must both be >= 1\n";
        return false;
    }

    // Create rule manager
    rule_manager_ = std::make_unique<RuleManager>();
    
    // Load rules if specified
    if (!config_.rules_file.empty()) {
        rule_manager_->loadRules(config_.rules_file);
    }
    
    // Create output callback
    auto output_cb = [this](const PacketJob& job, PacketAction action) {
        handleOutput(job, action);
    };
    
    // Create FP manager (creates FP threads and their queues)
    int total_fps = config_.num_load_balancers * config_.fps_per_lb;
    fp_manager_ = std::make_unique<FPManager>(total_fps, rule_manager_.get(), output_cb);
    
    // Create LB manager (creates LB threads, connects to FP queues)
    lb_manager_ = std::make_unique<LBManager>(
        config_.num_load_balancers,
        config_.fps_per_lb,
        fp_manager_->getQueuePtrs()
    );
    
    // Create global connection table
    global_conn_table_ = std::make_unique<GlobalConnectionTable>(total_fps);
    for (int i = 0; i < total_fps; i++) {
        global_conn_table_->registerTracker(i, &fp_manager_->getFP(i).getConnectionTracker());
    }
    
    if (!config_.json_stream) {
        std::cout << "[DPIEngine] Initialized successfully\n";
    }
    return true;
}

void DPIEngine::start() {
    if (running_) return;
    
    running_ = true;
    processing_complete_ = false;
    
    // Start output thread
    output_thread_ = std::thread(&DPIEngine::outputThreadFunc, this);
    
    // Start FP threads
    fp_manager_->startAll();
    
    // Start LB threads
    lb_manager_->startAll();
    
    if (!config_.json_stream) {
        std::cout << "[DPIEngine] All threads started\n";
    }
}

void DPIEngine::stop() {
    if (!running_) return;
    
    running_ = false;
    
    // Stop LB threads first (they feed FPs)
    if (lb_manager_) {
        lb_manager_->stopAll();
    }
    
    // Stop FP threads
    if (fp_manager_) {
        fp_manager_->stopAll();
    }
    
    // Stop output thread
    output_queue_.shutdown();
    if (output_thread_.joinable()) {
        output_thread_.join();
    }

    if (config_.json_stream) {
        flushJsonOutput();
    }
    
    if (!config_.json_stream) {
        std::cout << "[DPIEngine] All threads stopped\n";
    }
}

void DPIEngine::waitForCompletion() {
    // Wait for reader to finish
    if (reader_thread_.joinable()) {
        reader_thread_.join();
    }
    
    // Drain queued flow packets cleanly unless early stop was requested
    const uint64_t expected_flow_pkts =
        stats_.tcp_packets.load() + stats_.udp_packets.load();
    const auto drain_start = std::chrono::steady_clock::now();
    while (!stop_requested_ && fp_manager_) {
        if (fp_manager_->getAggregatedStats().total_processed >= expected_flow_pkts) {
            break;
        }
        if (std::chrono::steady_clock::now() - drain_start > std::chrono::seconds(15)) {
            break;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(5));
    }

    if (output_file_.is_open()) {
        const auto out_start = std::chrono::steady_clock::now();
        while (!stop_requested_ && !output_queue_.empty()) {
            if (std::chrono::steady_clock::now() - out_start > std::chrono::seconds(5)) {
                break;
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(5));
        }
    }
    
    // Signal completion
    processing_complete_ = true;
}

bool DPIEngine::processFile(const std::string& input_file,
                            const std::string& output_file) {
    
    std::cout << "\n[DPIEngine] Processing: " << input_file << "\n";
    std::cout << "[DPIEngine] Output to:  " << output_file << "\n\n";
    
    stop_requested_ = false;
    
    // Initialize if not already done
    if (!rule_manager_) {
        if (!initialize()) {
            return false;
        }
    }
    
    // Open output file
    output_file_.open(output_file, std::ios::binary);
    if (!output_file_.is_open()) {
        std::cerr << "[DPIEngine] Error: Cannot open output file\n";
        return false;
    }
    
    // Start processing threads
    start();
    
    // Start reader thread
    reader_thread_ = std::thread(&DPIEngine::readerThreadFunc, this, input_file);
    
    // Wait for completion
    waitForCompletion();
    
    // Give some time for final packets to process
    std::this_thread::sleep_for(std::chrono::milliseconds(200));
    
    // Stop all threads
    stop();
    
    // Close output file
    if (output_file_.is_open()) {
        output_file_.close();
    }
    
    // Print final report
    std::cout << generateReport();
    std::cout << fp_manager_->generateClassificationReport();
    
    return true;
}

bool DPIEngine::processLive(const std::string& interface_name,
                            const std::string& output_file,
                            int duration_seconds) {
    stop_requested_ = false;

    if (!rule_manager_) {
        if (!initialize()) {
            return false;
        }
    }

    live_capture_ = std::make_unique<PacketAnalyzer::LiveCapture>();
    if (!live_capture_->open(interface_name)) {
        std::cerr << "[LiveCapture] Error: " << live_capture_->getLastError() << "\n";
        live_capture_.reset();
        return false;
    }

    std::cout << "\n[DPIEngine] Live capture interface: "
              << live_capture_->getActiveInterfaceName() << "\n";
    if (!live_capture_->getActiveInterfaceDescription().empty()) {
        std::cout << "[DPIEngine] Adapter description:    "
                  << live_capture_->getActiveInterfaceDescription() << "\n";
    }
    if (!output_file.empty()) {
        output_file_.open(output_file, std::ios::binary);
        if (!output_file_.is_open()) {
            std::cerr << "[DPIEngine] Error: Cannot open output file: " << output_file << "\n";
            live_capture_->close();
            live_capture_.reset();
            return false;
        }
        PacketAnalyzer::PcapGlobalHeader header{};
        header.magic_number = 0xa1b2c3d4;
        header.version_major = 2;
        header.version_minor = 4;
        header.thiszone = 0;
        header.sigfigs = 0;
        header.snaplen = 65535;
        header.network = static_cast<uint32_t>(live_capture_->getDatalink());
        writeOutputHeader(header);
        std::cout << "[DPIEngine] Output to:              " << output_file << "\n";
    }
    if (duration_seconds > 0) {
        std::cout << "[DPIEngine] Capture duration:       " << duration_seconds << "s\n";
    } else {
        std::cout << "[DPIEngine] Press Ctrl+C to stop live capture...\n";
    }
    std::cout << "\n";

    start();
    reader_thread_ = std::thread(&DPIEngine::liveReaderThreadFunc, this, duration_seconds);

    waitForCompletion();
    std::this_thread::sleep_for(std::chrono::milliseconds(200));
    stop();

    if (output_file_.is_open()) {
        output_file_.close();
    }
    live_capture_.reset();

    std::cout << generateReport();
    std::cout << fp_manager_->generateClassificationReport();

    return true;
}

bool DPIEngine::processStream(std::istream& input_stream,
                              const std::string& source_name,
                              const std::string& output_file,
                              int duration_seconds,
                              int stats_interval_seconds) {
    stop_requested_ = false;

    if (!rule_manager_) {
        if (!initialize()) {
            return false;
        }
    }

    if (!output_file.empty()) {
        output_file_.open(output_file, std::ios::binary);
        if (!output_file_.is_open()) {
            std::cerr << "[DPIEngine] Error: Cannot open output file: " << output_file << "\n";
            return false;
        }
        std::cout << "[DPIEngine] Output to: " << output_file << "\n";
    }

    if (!config_.json_stream) {
        std::cout << "\n[DPIEngine] Streaming PCAP input from: " << source_name << "\n";
        if (duration_seconds > 0) {
            std::cout << "[DPIEngine] Stream duration limit: " << duration_seconds << "s\n";
        } else {
            std::cout << "[DPIEngine] Waiting for stream EOF or Ctrl+C...\n";
        }
        std::cout << "\n";
    }

    start();
    reader_thread_ = std::thread(
        &DPIEngine::streamReaderThreadFunc,
        this,
        &input_stream,
        source_name,
        duration_seconds
    );

    if (stats_interval_seconds > 0) {
        auto last_print = std::chrono::steady_clock::now();
        while (!processing_complete_ && !stop_requested_) {
            std::this_thread::sleep_for(std::chrono::milliseconds(50));
            if (processing_complete_ || stop_requested_) {
                break;
            }
            if (config_.json_stream) {
                flushJsonIfDue();
            }
            auto now = std::chrono::steady_clock::now();
            auto elapsed = std::chrono::duration_cast<std::chrono::seconds>(now - last_print);
            if (elapsed.count() >= stats_interval_seconds) {
                if (config_.json_stream) {
                    emitJsonStats();
                } else {
                    printStatus();
                }
                last_print = now;
            }
        }
    }

    waitForCompletion();
    stop();

    if (output_file_.is_open()) {
        output_file_.close();
    }

    if (config_.json_stream) {
        emitJsonStats();
        flushJsonOutput();
    } else {
        std::cout << generateReport();
        std::cout << fp_manager_->generateClassificationReport();
    }

    return true;
}

void DPIEngine::requestStop() {
    stop_requested_ = true;
    if (live_capture_) {
        live_capture_->stop();
    }
}

void DPIEngine::recordEtherType(uint16_t ether_type, size_t packet_bytes) {
    std::lock_guard<std::mutex> lock(proto_mutex_);
    auto it = ethertype_stats_.find(ether_type);
    if (it != ethertype_stats_.end()) {
        it->second.packets++;
        it->second.bytes += packet_bytes;
        return;
    }
    if (ethertype_stats_.size() < MAX_PROTO_BUCKETS) {
        ethertype_stats_[ether_type] = {1, packet_bytes};
    } else {
        auto& overflow = ethertype_stats_[0xFFFF];
        overflow.packets++;
        overflow.bytes += packet_bytes;
    }
}

void DPIEngine::recordUnsupportedProtocol(const std::string& label, size_t packet_bytes) {
    std::lock_guard<std::mutex> lock(proto_mutex_);
    auto it = unsupported_stats_.find(label);
    if (it != unsupported_stats_.end()) {
        it->second.packets++;
        it->second.bytes += packet_bytes;
        return;
    }
    if (unsupported_stats_.size() < MAX_PROTO_BUCKETS) {
        unsupported_stats_[label] = {1, packet_bytes};
    } else {
        auto& overflow = unsupported_stats_["Other Unsupported"];
        overflow.packets++;
        overflow.bytes += packet_bytes;
    }
}

void DPIEngine::dispatchParsedPacket(const PacketAnalyzer::RawPacket& raw,
                                     const PacketAnalyzer::ParsedPacket& parsed,
                                     uint32_t& packet_id) {
    const size_t pkt_size = raw.data.size();
    stats_.total_packets++;
    stats_.total_bytes += pkt_size;

    recordEtherType(parsed.ether_type, pkt_size);

    if (parsed.has_ip && parsed.ip_version == 4) {
        stats_.ipv4_packets++;
        stats_.ipv4_bytes += pkt_size;
    } else if (parsed.has_ip && parsed.ip_version == 6) {
        stats_.ipv6_packets++;
        stats_.ipv6_bytes += pkt_size;
    } else if (parsed.has_arp) {
        stats_.arp_packets++;
        stats_.arp_bytes += pkt_size;
        if (parsed.arp_opcode == 1) {
            stats_.arp_requests++;
        } else if (parsed.arp_opcode == 2) {
            stats_.arp_replies++;
        }
    } else {
        stats_.other_ethertype_packets++;
        stats_.other_ethertype_bytes += pkt_size;
    }

    // Route both IPv4 and IPv6 TCP/UDP through LoadBalancer -> FastPath -> ConnectionTracker
    if (parsed.has_ip &&
        (parsed.ip_version == 4 || parsed.ip_version == 6) &&
        (parsed.has_tcp || parsed.has_udp)) {
        PacketJob job = createPacketJob(raw, parsed, packet_id++);
        if (parsed.has_tcp) {
            stats_.tcp_packets++;
            stats_.tcp_bytes += pkt_size;
        } else {
            stats_.udp_packets++;
            stats_.udp_bytes += pkt_size;
        }
        LoadBalancer& lb = lb_manager_->getLBForPacket(job.tuple);
        lb.getInputQueue().push(std::move(job));
        return;
    }

    // Non-flow traffic (ICMP, ICMPv6, ARP, unsupported IP/EtherTypes): keep out of TCP/UDP flow table
    stats_.other_packets++;
    stats_.forwarded_packets++;

    if (parsed.has_ip && parsed.has_icmp) {
        if (parsed.ip_version == 6) {
            stats_.icmpv6_packets++;
            stats_.icmpv6_bytes += pkt_size;
        } else {
            stats_.icmp_packets++;
            stats_.icmp_bytes += pkt_size;
        }
    } else if (!parsed.has_arp) {
        stats_.unsupported_packets++;
        stats_.unsupported_bytes += pkt_size;
        if (parsed.has_ip) {
            std::ostringstream lbl;
            lbl << "IPv" << static_cast<int>(parsed.ip_version)
                << " " << PacketAnalyzer::PacketParser::protocolToString(parsed.protocol);
            recordUnsupportedProtocol(lbl.str(), pkt_size);
        } else {
            std::ostringstream lbl;
            lbl << "EtherType " << PacketAnalyzer::PacketParser::etherTypeToString(parsed.ether_type);
            recordUnsupportedProtocol(lbl.str(), pkt_size);
        }
    }

    uint32_t id = packet_id++;
    if (output_file_.is_open()) {
        writeRawOutputPacket(raw);
    }
    if (config_.json_stream) {
        emitJsonOtherPacket(id, raw, parsed);
    }
}

void DPIEngine::liveReaderThreadFunc(int duration_seconds) {
    PacketAnalyzer::RawPacket raw;
    PacketAnalyzer::ParsedPacket parsed;
    uint32_t packet_id = 0;

    auto start_time = std::chrono::steady_clock::now();
    std::cout << "[LiveReader] Listening for packets...\n";

    while (!stop_requested_ && live_capture_ && !live_capture_->isStopped()) {
        if (duration_seconds > 0) {
            auto elapsed = std::chrono::duration_cast<std::chrono::seconds>(
                std::chrono::steady_clock::now() - start_time);
            if (elapsed.count() >= duration_seconds) {
                break;
            }
        }

        int rc = live_capture_->readNextPacket(raw);
        if (rc == 0) {
            continue;
        }
        if (rc < 0) {
            if (!stop_requested_ && !live_capture_->isStopped()) {
                std::cerr << "[LiveReader] Capture stopped with error: "
                          << live_capture_->getLastError() << "\n";
            }
            break;
        }

        if (!PacketAnalyzer::PacketParser::parse(raw, parsed)) {
            continue;
        }

        dispatchParsedPacket(raw, parsed, packet_id);
    }

    if (live_capture_) {
        live_capture_->close();
    }
    std::cout << "[LiveReader] Stopped after capturing " << packet_id << " IP/transport packets\n";
}

void DPIEngine::streamReaderThreadFunc(std::istream* input_stream,
                                       const std::string& source_name,
                                       int duration_seconds) {
    if (!input_stream) {
        processing_complete_ = true;
        return;
    }

    PacketAnalyzer::PcapReader reader;
    if (!reader.openStream(*input_stream, source_name, config_.json_stream)) {
        std::cerr << "[StreamReader] Error: Failed to initialize PCAP stream from "
                  << source_name << "\n";
        processing_complete_ = true;
        return;
    }

    if (output_file_.is_open()) {
        PacketAnalyzer::PcapGlobalHeader out_hdr = reader.getGlobalHeader();
        // PcapReader converts nanosecond timestamps to microseconds
        out_hdr.magic_number = 0xa1b2c3d4;
        writeOutputHeader(out_hdr);
    }

    PacketAnalyzer::RawPacket raw;
    PacketAnalyzer::ParsedPacket parsed;
    uint32_t packet_id = 0;
    auto start_time = std::chrono::steady_clock::now();

    if (!config_.json_stream) {
        std::cout << "[StreamReader] Receiving continuous PCAP stream...\n";
    }

    while (!stop_requested_) {
        if (duration_seconds > 0) {
            auto elapsed = std::chrono::duration_cast<std::chrono::seconds>(
                std::chrono::steady_clock::now() - start_time);
            if (elapsed.count() >= duration_seconds) {
                break;
            }
        }

#ifndef _WIN32
        if (input_stream == &std::cin && input_stream->rdbuf()->in_avail() == 0) {
            struct pollfd pfd{};
            pfd.fd = STDIN_FILENO;
            pfd.events = POLLIN;
            int prc = ::poll(&pfd, 1, 100);
            if (prc == 0) {
                continue;  // Idle pipe timeout; re-check stop/duration
            }
            if (prc < 0) {
                if (stop_requested_) {
                    break;
                }
                continue;
            }
            if ((pfd.revents & (POLLIN | POLLHUP | POLLERR)) == 0) {
                continue;
            }
        }
#endif

        if (!reader.readNextPacket(raw)) {
            break;  // Stream EOF or invalid/corrupted record
        }

        if (!PacketAnalyzer::PacketParser::parse(raw, parsed)) {
            continue;
        }

        dispatchParsedPacket(raw, parsed, packet_id);
    }

    reader.close();
    processing_complete_ = true;
    if (!config_.json_stream) {
        std::cout << "[StreamReader] Stream ended after " << packet_id << " IP/transport packets\n";
    }
}

void DPIEngine::readerThreadFunc(const std::string& input_file) {
    PacketAnalyzer::PcapReader reader;
    
    if (!reader.open(input_file)) {
        std::cerr << "[Reader] Error: Cannot open input file\n";
        return;
    }
    
    // Write PCAP header to output
    writeOutputHeader(reader.getGlobalHeader());
    
    PacketAnalyzer::RawPacket raw;
    PacketAnalyzer::ParsedPacket parsed;
    uint32_t packet_id = 0;
    
    std::cout << "[Reader] Starting packet processing...\n";
    
    while (reader.readNextPacket(raw)) {
        // Parse the packet
        if (!PacketAnalyzer::PacketParser::parse(raw, parsed)) {
            continue;  // Skip unparseable packets
        }
        
        dispatchParsedPacket(raw, parsed, packet_id);
    }
    
    std::cout << "[Reader] Finished reading " << packet_id << " packets\n";
    reader.close();
}

PacketJob DPIEngine::createPacketJob(const PacketAnalyzer::RawPacket& raw,
                                      const PacketAnalyzer::ParsedPacket& parsed,
                                      uint32_t packet_id) {
    PacketJob job;
    job.packet_id = packet_id;
    job.ts_sec = raw.header.ts_sec;
    job.ts_usec = raw.header.ts_usec;
    
    if (parsed.ip_version == 6) {
        job.tuple.src_ip = IPAddress::fromIPv6(parsed.src_ip_bytes.data());
        job.tuple.dst_ip = IPAddress::fromIPv6(parsed.dest_ip_bytes.data());
    } else {
        uint32_t src4 = 0, dst4 = 0;
        std::memcpy(&src4, parsed.src_ip_bytes.data(), 4);
        std::memcpy(&dst4, parsed.dest_ip_bytes.data(), 4);
        job.tuple.src_ip = IPAddress::fromIPv4(src4);
        job.tuple.dst_ip = IPAddress::fromIPv4(dst4);
    }
    job.tuple.src_port = parsed.src_port;
    job.tuple.dst_port = parsed.dest_port;
    job.tuple.protocol = parsed.protocol;
    
    // TCP flags
    job.tcp_flags = parsed.tcp_flags;
    
    // Copy packet data and preserve parser-computed offsets (handles IPv4 options & IPv6 extensions)
    job.data = raw.data;
    job.eth_offset = 0;
    job.ip_offset = parsed.ip_header_offset;
    job.transport_offset = parsed.transport_header_offset;
    job.payload_offset = parsed.payload_offset;
    job.payload_length = parsed.payload_length;
    if (job.payload_length > 0 && job.payload_offset < job.data.size()) {
        job.payload_data = job.data.data() + job.payload_offset;
    } else {
        job.payload_length = 0;
        job.payload_data = nullptr;
    }
    
    return job;
}

void DPIEngine::outputThreadFunc() {
    while (running_ || !output_queue_.empty()) {
        auto job_opt = output_queue_.popWithTimeout(std::chrono::milliseconds(100));
        
        if (job_opt) {
            writeOutputPacket(*job_opt);
        }
    }
}

void DPIEngine::handleOutput(const PacketJob& job, PacketAction action) {
    if (action == PacketAction::DROP) {
        stats_.dropped_packets++;
    } else {
        stats_.forwarded_packets++;
    }

    if (config_.json_stream) {
        emitJsonPacket(job, action);
    }

    if (action != PacketAction::DROP && output_file_.is_open()) {
        output_queue_.push(job);
    }
}

namespace {

std::string formatIPv4(uint32_t ip) {
    std::ostringstream s;
    s << ((ip >> 0) & 0xFF) << "."
      << ((ip >> 8) & 0xFF) << "."
      << ((ip >> 16) & 0xFF) << "."
      << ((ip >> 24) & 0xFF);
    return s.str();
}

std::string escapeJson(const std::string& input) {
    std::ostringstream out;
    for (unsigned char c : input) {
        switch (c) {
            case '\"': out << "\\\""; break;
            case '\\': out << "\\\\"; break;
            case '\b': out << "\\b"; break;
            case '\f': out << "\\f"; break;
            case '\n': out << "\\n"; break;
            case '\r': out << "\\r"; break;
            case '\t': out << "\\t"; break;
            default:
                if (c < 0x20) {
                    out << "\\u" << std::hex << std::setw(4) << std::setfill('0') << static_cast<int>(c);
                } else {
                    out << static_cast<char>(c);
                }
        }
    }
    return out.str();
}

} // namespace

void DPIEngine::appendJsonLineLocked(const std::string& line, bool force_flush) const {
    if (!json_out_buffer_.empty() &&
        json_out_buffer_.size() + line.size() > JSON_FLUSH_BUFFER_BYTES) {
        std::cout.write(json_out_buffer_.data(), static_cast<std::streamsize>(json_out_buffer_.size()));
        std::cout.flush();
        json_out_buffer_.clear();
        json_buffered_lines_ = 0;
        last_json_flush_ = std::chrono::steady_clock::now();
    }

    json_out_buffer_.append(line);
    json_buffered_lines_++;

    const auto now = std::chrono::steady_clock::now();
    if (force_flush ||
        json_buffered_lines_ >= JSON_FLUSH_BATCH_PACKETS ||
        json_out_buffer_.size() >= JSON_FLUSH_BUFFER_BYTES ||
        (now - last_json_flush_) >= JSON_FLUSH_MAX_INTERVAL) {
        std::cout.write(json_out_buffer_.data(), static_cast<std::streamsize>(json_out_buffer_.size()));
        std::cout.flush();
        json_out_buffer_.clear();
        json_buffered_lines_ = 0;
        last_json_flush_ = now;
    }
}

void DPIEngine::flushJsonOutput() const {
    std::lock_guard<std::mutex> lock(json_mutex_);
    if (!json_out_buffer_.empty()) {
        std::cout.write(json_out_buffer_.data(), static_cast<std::streamsize>(json_out_buffer_.size()));
        std::cout.flush();
        json_out_buffer_.clear();
        json_buffered_lines_ = 0;
        last_json_flush_ = std::chrono::steady_clock::now();
    }
}

void DPIEngine::flushJsonIfDue() const {
    std::lock_guard<std::mutex> lock(json_mutex_);
    if (json_buffered_lines_ == 0) {
        return;
    }
    const auto now = std::chrono::steady_clock::now();
    if ((now - last_json_flush_) >= JSON_FLUSH_MAX_INTERVAL) {
        std::cout.write(json_out_buffer_.data(), static_cast<std::streamsize>(json_out_buffer_.size()));
        std::cout.flush();
        json_out_buffer_.clear();
        json_buffered_lines_ = 0;
        last_json_flush_ = now;
    }
}

void DPIEngine::emitJsonPacket(const PacketJob& job, PacketAction action) {
    const uint8_t ip_ver = job.tuple.src_ip.version;
    std::string proto = "OTHER";
    if (ip_ver == 6) {
        proto = (job.tuple.protocol == 6) ? "IPv6-TCP"
              : (job.tuple.protocol == 17) ? "IPv6-UDP"
              : "IPv6-OTHER";
    } else {
        proto = (job.tuple.protocol == 6) ? "TCP"
              : (job.tuple.protocol == 17) ? "UDP"
              : "OTHER";
    }
    std::string act = (action == PacketAction::DROP) ? "DROP" : "FORWARD";
    std::string flags = (job.tuple.protocol == 6)
                      ? PacketAnalyzer::PacketParser::tcpFlagsToString(job.tcp_flags)
                      : "";

    std::ostringstream ss;
    ss << "{\"type\":\"packet\""
       << ",\"id\":" << job.packet_id
       << ",\"ts_sec\":" << job.ts_sec
       << ",\"ts_usec\":" << job.ts_usec
       << ",\"ip_version\":" << static_cast<int>(ip_ver)
       << ",\"src_ip\":\"" << escapeJson(job.tuple.src_ip.toString()) << "\""
       << ",\"dst_ip\":\"" << escapeJson(job.tuple.dst_ip.toString()) << "\""
       << ",\"src_port\":" << job.tuple.src_port
       << ",\"dst_port\":" << job.tuple.dst_port
       << ",\"protocol\":\"" << proto << "\""
       << ",\"tcp_flags\":\"" << escapeJson(flags) << "\""
       << ",\"size\":" << job.data.size()
       << ",\"payload_len\":" << job.payload_length
       << ",\"action\":\"" << act << "\""
       << ",\"app\":\"" << escapeJson(appTypeToString(job.app_type)) << "\""
       << ",\"sni\":\"" << escapeJson(job.sni) << "\""
       << ",\"inspection_source\":\"" << inspectionSourceToString(job.inspection_source) << "\"";

    if (job.has_dns) {
        ss << ",\"dns_qr\":" << static_cast<int>(job.dns_qr)
           << ",\"dns_rcode\":" << static_cast<int>(job.dns_rcode)
           << ",\"dns_qtype\":" << job.dns_qtype;
    }

    ss << "}\n";

    std::lock_guard<std::mutex> lock(json_mutex_);
    appendJsonLineLocked(ss.str(), false);
}

void DPIEngine::emitJsonOtherPacket(uint32_t packet_id,
                                    const PacketAnalyzer::RawPacket& raw,
                                    const PacketAnalyzer::ParsedPacket& parsed) {
    std::string proto = "OTHER";
    std::string src = parsed.src_mac.empty() ? "-" : parsed.src_mac;
    std::string dst = parsed.dest_mac.empty() ? "-" : parsed.dest_mac;
    int ip_ver = parsed.has_ip ? static_cast<int>(parsed.ip_version) : 0;
    std::string app = "Unsupported";
    std::string insp = "NONE";
    bool unsupported = false;

    std::ostringstream eth_hex;
    eth_hex << "0x" << std::hex << std::setfill('0') << std::setw(4) << parsed.ether_type;
    std::string eth_name = PacketAnalyzer::PacketParser::etherTypeToString(parsed.ether_type);

    if (parsed.has_ip) {
        src = parsed.src_ip;
        dst = parsed.dest_ip;
        if (parsed.has_icmp) {
            proto = (parsed.ip_version == 6) ? "ICMPv6" : "ICMP";
            app = proto;
            insp = "ICMP_HEADER";
        } else {
            proto = "IPv" + std::to_string(parsed.ip_version) + "-" +
                    PacketAnalyzer::PacketParser::protocolToString(parsed.protocol);
            unsupported = true;
        }
    } else if (parsed.has_arp) {
        proto = "ARP";
        app = "ARP";
        insp = "ARP_HEADER";
        if (!parsed.arp_sender_ip.empty()) src = parsed.arp_sender_ip;
        if (!parsed.arp_target_ip.empty()) dst = parsed.arp_target_ip;
    } else {
        proto = eth_name;
        unsupported = true;
    }

    std::ostringstream ss;
    ss << "{\"type\":\"packet\""
       << ",\"id\":" << packet_id
       << ",\"ts_sec\":" << raw.header.ts_sec
       << ",\"ts_usec\":" << raw.header.ts_usec
       << ",\"ip_version\":" << ip_ver
       << ",\"src_ip\":\"" << escapeJson(src) << "\""
       << ",\"dst_ip\":\"" << escapeJson(dst) << "\""
       << ",\"src_port\":0"
       << ",\"dst_port\":0"
       << ",\"protocol\":\"" << escapeJson(proto) << "\""
       << ",\"tcp_flags\":\"\""
       << ",\"size\":" << raw.data.size()
       << ",\"payload_len\":" << parsed.payload_length
       << ",\"action\":\"FORWARD\""
       << ",\"app\":\"" << escapeJson(app) << "\""
       << ",\"sni\":\"\""
       << ",\"inspection_source\":\"" << insp << "\""
       << ",\"ether_type\":\"" << eth_hex.str() << "\""
       << ",\"ether_type_name\":\"" << escapeJson(eth_name) << "\"";

    if (parsed.has_icmp) {
        ss << ",\"icmp_type\":" << static_cast<int>(parsed.icmp_type)
           << ",\"icmp_code\":" << static_cast<int>(parsed.icmp_code);
        if (parsed.icmp_has_id_seq) {
            ss << ",\"icmp_id\":" << parsed.icmp_id
               << ",\"icmp_seq\":" << parsed.icmp_seq;
        }
    } else if (parsed.has_arp) {
        std::string arp_op = (parsed.arp_opcode == 1) ? "request"
                           : (parsed.arp_opcode == 2) ? "reply"
                           : "other";
        ss << ",\"arp_opcode\":" << parsed.arp_opcode
           << ",\"arp_op\":\"" << arp_op << "\""
           << ",\"sender_mac\":\"" << escapeJson(parsed.arp_sender_mac.empty() ? parsed.src_mac : parsed.arp_sender_mac) << "\""
           << ",\"sender_ip\":\"" << escapeJson(parsed.arp_sender_ip) << "\""
           << ",\"target_mac\":\"" << escapeJson(parsed.arp_target_mac.empty() ? parsed.dest_mac : parsed.arp_target_mac) << "\""
           << ",\"target_ip\":\"" << escapeJson(parsed.arp_target_ip) << "\"";
    }
    if (unsupported) {
        ss << ",\"unsupported\":true";
    }

    ss << "}\n";

    std::lock_guard<std::mutex> lock(json_mutex_);
    appendJsonLineLocked(ss.str(), false);
}

void DPIEngine::emitJsonStats() const {
    uint64_t active_conns = 0;
    uint64_t total_flows_seen = 0;
    uint64_t ipv4_flows = 0;
    uint64_t ipv6_flows = 0;
    uint64_t tcp_flows = 0;
    uint64_t udp_flows = 0;
    std::vector<std::pair<AppType, GlobalConnectionTable::AppMetrics>> sorted_apps;
    std::vector<GlobalConnectionTable::DomainMetrics> top_domains;

    if (global_conn_table_) {
        auto gstats = global_conn_table_->getGlobalStats();
        active_conns = gstats.total_active_connections;
        total_flows_seen = gstats.total_connections_seen;
        ipv4_flows = gstats.ipv4_flows;
        ipv6_flows = gstats.ipv6_flows;
        tcp_flows = gstats.tcp_flows;
        udp_flows = gstats.udp_flows;
        sorted_apps.assign(gstats.app_metrics.begin(), gstats.app_metrics.end());
        std::sort(sorted_apps.begin(), sorted_apps.end(),
                  [](const auto& a, const auto& b) {
                      if (a.second.packets != b.second.packets) {
                          return a.second.packets > b.second.packets;
                      }
                      return a.second.flows > b.second.flows;
                  });
        top_domains = std::move(gstats.top_domain_metrics);
    } else if (fp_manager_) {
        active_conns = fp_manager_->getAggregatedStats().total_connections;
    }

    std::vector<std::pair<uint16_t, ProtocolCounter>> ethertypes;
    std::vector<std::pair<std::string, ProtocolCounter>> unsupported_items;
    {
        std::lock_guard<std::mutex> p_lock(proto_mutex_);
        ethertypes.assign(ethertype_stats_.begin(), ethertype_stats_.end());
        unsupported_items.assign(unsupported_stats_.begin(), unsupported_stats_.end());
    }
    std::sort(ethertypes.begin(), ethertypes.end(),
              [](const auto& a, const auto& b) { return a.second.packets > b.second.packets; });
    std::sort(unsupported_items.begin(), unsupported_items.end(),
              [](const auto& a, const auto& b) { return a.second.packets > b.second.packets; });

    const uint64_t arp_pkts = stats_.arp_packets.load();
    const uint64_t arp_bytes = stats_.arp_bytes.load();
    const uint64_t other_eth_pkts = stats_.other_ethertype_packets.load();
    const uint64_t other_eth_bytes = stats_.other_ethertype_bytes.load();

    std::ostringstream ss;
    ss << "{\"type\":\"stats\""
       << ",\"total_packets\":" << stats_.total_packets.load()
       << ",\"total_bytes\":" << stats_.total_bytes.load()
       << ",\"tcp_packets\":" << stats_.tcp_packets.load()
       << ",\"udp_packets\":" << stats_.udp_packets.load()
       << ",\"other_packets\":" << stats_.other_packets.load()
       << ",\"forwarded_packets\":" << stats_.forwarded_packets.load()
       << ",\"dropped_packets\":" << stats_.dropped_packets.load()
       << ",\"active_connections\":" << active_conns
       << ",\"total_flows_seen\":" << total_flows_seen
       << ",\"protocol_stats\":{"
       << "\"ip_versions\":{"
       << "\"ipv4\":{\"packets\":" << stats_.ipv4_packets.load() << ",\"bytes\":" << stats_.ipv4_bytes.load() << "},"
       << "\"ipv6\":{\"packets\":" << stats_.ipv6_packets.load() << ",\"bytes\":" << stats_.ipv6_bytes.load() << "},"
       << "\"non_ip\":{\"packets\":" << (arp_pkts + other_eth_pkts) << ",\"bytes\":" << (arp_bytes + other_eth_bytes) << "}"
       << "},"
       << "\"protocols\":{"
       << "\"tcp\":{\"packets\":" << stats_.tcp_packets.load() << ",\"bytes\":" << stats_.tcp_bytes.load() << "},"
       << "\"udp\":{\"packets\":" << stats_.udp_packets.load() << ",\"bytes\":" << stats_.udp_bytes.load() << "},"
       << "\"icmp\":{\"packets\":" << stats_.icmp_packets.load() << ",\"bytes\":" << stats_.icmp_bytes.load() << "},"
       << "\"icmpv6\":{\"packets\":" << stats_.icmpv6_packets.load() << ",\"bytes\":" << stats_.icmpv6_bytes.load() << "},"
       << "\"arp\":{\"packets\":" << arp_pkts << ",\"bytes\":" << arp_bytes
       << ",\"requests\":" << stats_.arp_requests.load()
       << ",\"replies\":" << stats_.arp_replies.load() << "},"
       << "\"other_ethertype\":{\"packets\":" << other_eth_pkts << ",\"bytes\":" << other_eth_bytes << "},"
       << "\"unsupported\":{\"packets\":" << stats_.unsupported_packets.load() << ",\"bytes\":" << stats_.unsupported_bytes.load() << "}"
       << "},"
       << "\"flows\":{"
       << "\"ipv4_flows\":" << ipv4_flows
       << ",\"ipv6_flows\":" << ipv6_flows
       << ",\"tcp_flows\":" << tcp_flows
       << ",\"udp_flows\":" << udp_flows
       << ",\"active_flows\":" << active_conns
       << ",\"total_flows_seen\":" << total_flows_seen
       << "},"
       << "\"ethertypes\":[";

    const size_t et_cap = std::min(ethertypes.size(), MAX_PROTO_BUCKETS);
    for (size_t i = 0; i < et_cap; i++) {
        if (i > 0) ss << ",";
        uint16_t et = ethertypes[i].first;
        std::ostringstream hex_et;
        hex_et << "0x" << std::hex << std::setfill('0') << std::setw(4) << et;
        bool is_supported = (et == PacketAnalyzer::EtherType::IPv4 ||
                             et == PacketAnalyzer::EtherType::IPv6 ||
                             et == PacketAnalyzer::EtherType::ARP);
        std::string et_name = (et == 0xFFFF && ethertypes.size() >= MAX_PROTO_BUCKETS)
                            ? "Overflow EtherTypes"
                            : PacketAnalyzer::PacketParser::etherTypeToString(et);
        ss << "{\"ether_type\":\"" << hex_et.str() << "\""
           << ",\"name\":\"" << escapeJson(et_name) << "\""
           << ",\"packets\":" << ethertypes[i].second.packets
           << ",\"bytes\":" << ethertypes[i].second.bytes
           << ",\"supported\":" << (is_supported ? "true" : "false") << "}";
    }

    ss << "],\"unsupported_breakdown\":[";
    const size_t unsup_cap = std::min(unsupported_items.size(), MAX_PROTO_BUCKETS);
    for (size_t i = 0; i < unsup_cap; i++) {
        if (i > 0) ss << ",";
        ss << "{\"label\":\"" << escapeJson(unsupported_items[i].first) << "\""
           << ",\"packets\":" << unsupported_items[i].second.packets
           << ",\"bytes\":" << unsupported_items[i].second.bytes << "}";
    }
    ss << "]"
       << "}"
       << ",\"app_breakdown\":[";

    for (size_t i = 0; i < sorted_apps.size(); i++) {
        if (i > 0) ss << ",";
        ss << "{\"app\":\"" << escapeJson(appTypeToString(sorted_apps[i].first)) << "\""
           << ",\"flows\":" << sorted_apps[i].second.flows
           << ",\"packets\":" << sorted_apps[i].second.packets
           << ",\"bytes\":" << sorted_apps[i].second.bytes << "}";
    }

    ss << "],\"top_domains\":[";
    const size_t dom_cap = std::min(top_domains.size(), MAX_EMITTED_TOP_DOMAINS);
    for (size_t i = 0; i < dom_cap; i++) {
        if (i > 0) ss << ",";
        ss << "{\"domain\":\"" << escapeJson(top_domains[i].domain) << "\""
           << ",\"app\":\"" << escapeJson(appTypeToString(top_domains[i].app)) << "\""
           << ",\"flows\":" << top_domains[i].flows
           << ",\"packets\":" << top_domains[i].packets
           << ",\"bytes\":" << top_domains[i].bytes << "}";
    }

    ss << "]}\n";

    std::lock_guard<std::mutex> lock(json_mutex_);
    appendJsonLineLocked(ss.str(), true);
}

bool DPIEngine::writeOutputHeader(const PacketAnalyzer::PcapGlobalHeader& header) {
    std::lock_guard<std::mutex> lock(output_mutex_);
    
    if (!output_file_.is_open()) return false;
    
    output_file_.write(reinterpret_cast<const char*>(&header), sizeof(header));
    return output_file_.good();
}

void DPIEngine::writeOutputPacket(const PacketJob& job) {
    std::lock_guard<std::mutex> lock(output_mutex_);
    
    if (!output_file_.is_open()) return;
    
    // Write packet header
    PacketAnalyzer::PcapPacketHeader pkt_header;
    pkt_header.ts_sec = job.ts_sec;
    pkt_header.ts_usec = job.ts_usec;
    pkt_header.incl_len = job.data.size();
    pkt_header.orig_len = job.data.size();
    
    output_file_.write(reinterpret_cast<const char*>(&pkt_header), sizeof(pkt_header));
    output_file_.write(reinterpret_cast<const char*>(job.data.data()), job.data.size());
}

void DPIEngine::writeRawOutputPacket(const PacketAnalyzer::RawPacket& raw) {
    std::lock_guard<std::mutex> lock(output_mutex_);

    if (!output_file_.is_open()) return;

    PacketAnalyzer::PcapPacketHeader pkt_header;
    pkt_header.ts_sec = raw.header.ts_sec;
    pkt_header.ts_usec = raw.header.ts_usec;
    pkt_header.incl_len = raw.data.size();
    pkt_header.orig_len = raw.data.size();

    output_file_.write(reinterpret_cast<const char*>(&pkt_header), sizeof(pkt_header));
    output_file_.write(reinterpret_cast<const char*>(raw.data.data()), raw.data.size());
}

// ============================================================================
// Rule Management API
// ============================================================================

void DPIEngine::blockIP(const std::string& ip) {
    if (rule_manager_) {
        rule_manager_->blockIP(ip);
    }
}

void DPIEngine::unblockIP(const std::string& ip) {
    if (rule_manager_) {
        rule_manager_->unblockIP(ip);
    }
}

void DPIEngine::blockApp(AppType app) {
    if (rule_manager_) {
        rule_manager_->blockApp(app);
    }
}

void DPIEngine::blockApp(const std::string& app_name) {
    for (int i = 0; i < static_cast<int>(AppType::APP_COUNT); i++) {
        if (appTypeToString(static_cast<AppType>(i)) == app_name) {
            blockApp(static_cast<AppType>(i));
            return;
        }
    }
    std::cerr << "[DPIEngine] Unknown app: " << app_name << "\n";
}

void DPIEngine::unblockApp(AppType app) {
    if (rule_manager_) {
        rule_manager_->unblockApp(app);
    }
}

void DPIEngine::unblockApp(const std::string& app_name) {
    for (int i = 0; i < static_cast<int>(AppType::APP_COUNT); i++) {
        if (appTypeToString(static_cast<AppType>(i)) == app_name) {
            unblockApp(static_cast<AppType>(i));
            return;
        }
    }
}

void DPIEngine::blockDomain(const std::string& domain) {
    if (rule_manager_) {
        rule_manager_->blockDomain(domain);
    }
}

void DPIEngine::unblockDomain(const std::string& domain) {
    if (rule_manager_) {
        rule_manager_->unblockDomain(domain);
    }
}

bool DPIEngine::loadRules(const std::string& filename) {
    if (rule_manager_) {
        return rule_manager_->loadRules(filename);
    }
    return false;
}

bool DPIEngine::saveRules(const std::string& filename) {
    if (rule_manager_) {
        return rule_manager_->saveRules(filename);
    }
    return false;
}

// ============================================================================
// Reporting
// ============================================================================

std::string DPIEngine::generateReport() const {
    std::ostringstream ss;
    
    ss << "\n╔══════════════════════════════════════════════════════════════╗\n";
    ss << "║                    DPI ENGINE STATISTICS                      ║\n";
    ss << "╠══════════════════════════════════════════════════════════════╣\n";
    
    ss << "║ PACKET STATISTICS                                             ║\n";
    ss << "║   Total Packets:      " << std::setw(12) << stats_.total_packets.load() << "                        ║\n";
    ss << "║   Total Bytes:        " << std::setw(12) << stats_.total_bytes.load() << "                        ║\n";
    ss << "║   IPv4 / IPv6:        " << std::setw(5) << stats_.ipv4_packets.load()
       << " / " << std::setw(5) << stats_.ipv6_packets.load() << "                       ║\n";
    ss << "║   TCP Packets:        " << std::setw(12) << stats_.tcp_packets.load() << "                        ║\n";
    ss << "║   UDP Packets:        " << std::setw(12) << stats_.udp_packets.load() << "                        ║\n";
    ss << "║   ICMP / ICMPv6:      " << std::setw(5) << stats_.icmp_packets.load()
       << " / " << std::setw(5) << stats_.icmpv6_packets.load() << "                       ║\n";
    ss << "║   ARP (Req/Reply):    " << std::setw(5) << stats_.arp_requests.load()
       << " / " << std::setw(5) << stats_.arp_replies.load() << "                       ║\n";
    ss << "║   Unsupported:        " << std::setw(12) << stats_.unsupported_packets.load() << "                        ║\n";
    
    ss << "╠══════════════════════════════════════════════════════════════╣\n";
    ss << "║ FILTERING STATISTICS                                          ║\n";
    ss << "║   Forwarded:          " << std::setw(12) << stats_.forwarded_packets.load() << "                        ║\n";
    ss << "║   Dropped/Blocked:    " << std::setw(12) << stats_.dropped_packets.load() << "                        ║\n";
    
    if (stats_.total_packets > 0) {
        double drop_rate = 100.0 * stats_.dropped_packets.load() / stats_.total_packets.load();
        ss << "║   Drop Rate:          " << std::setw(11) << std::fixed << std::setprecision(2) << drop_rate << "%                        ║\n";
    }
    
    if (lb_manager_) {
        auto lb_stats = lb_manager_->getAggregatedStats();
        ss << "╠══════════════════════════════════════════════════════════════╣\n";
        ss << "║ LOAD BALANCER STATISTICS                                      ║\n";
        ss << "║   LB Received:        " << std::setw(12) << lb_stats.total_received << "                        ║\n";
        ss << "║   LB Dispatched:      " << std::setw(12) << lb_stats.total_dispatched << "                        ║\n";
    }
    
    if (fp_manager_) {
        auto fp_stats = fp_manager_->getAggregatedStats();
        ss << "╠══════════════════════════════════════════════════════════════╣\n";
        ss << "║ FAST PATH STATISTICS                                          ║\n";
        ss << "║   FP Processed:       " << std::setw(12) << fp_stats.total_processed << "                        ║\n";
        ss << "║   FP Forwarded:       " << std::setw(12) << fp_stats.total_forwarded << "                        ║\n";
        ss << "║   FP Dropped:         " << std::setw(12) << fp_stats.total_dropped << "                        ║\n";
        ss << "║   Active Connections: " << std::setw(12) << fp_stats.total_connections << "                        ║\n";
    }
    
    if (rule_manager_) {
        auto rule_stats = rule_manager_->getStats();
        ss << "╠══════════════════════════════════════════════════════════════╣\n";
        ss << "║ BLOCKING RULES                                                ║\n";
        ss << "║   Blocked IPs:        " << std::setw(12) << rule_stats.blocked_ips << "                        ║\n";
        ss << "║   Blocked Apps:       " << std::setw(12) << rule_stats.blocked_apps << "                        ║\n";
        ss << "║   Blocked Domains:    " << std::setw(12) << rule_stats.blocked_domains << "                        ║\n";
        ss << "║   Blocked Ports:      " << std::setw(12) << rule_stats.blocked_ports << "                        ║\n";
    }
    
    ss << "╚══════════════════════════════════════════════════════════════╝\n";
    
    return ss.str();
}

std::string DPIEngine::generateClassificationReport() const {
    if (fp_manager_) {
        return fp_manager_->generateClassificationReport();
    }
    return "";
}

const DPIStats& DPIEngine::getStats() const {
    return stats_;
}

void DPIEngine::printStatus() const {
    std::cout << "\n--- Live Status ---\n";
    std::cout << "Packets: " << stats_.total_packets.load()
              << " | Forwarded: " << stats_.forwarded_packets.load()
              << " | Dropped: " << stats_.dropped_packets.load() << "\n";
    
    if (fp_manager_) {
        auto fp_stats = fp_manager_->getAggregatedStats();
        std::cout << "Connections: " << fp_stats.total_connections << "\n";
    }
}

} // namespace DPI

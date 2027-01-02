#ifndef DPI_TYPES_H
#define DPI_TYPES_H

#include <cstdint>
#include <string>
#include <array>
#include <functional>
#include <chrono>
#include <vector>
#include <atomic>
#include <optional>
#include <tuple>
#include <mutex>

namespace DPI {

inline std::mutex& diagnosticStderrMutex() {
    static std::mutex mtx;
    return mtx;
}

// ============================================================================
// IPAddress: Unified IPv4 (4-byte) and IPv6 (16-byte) representation
// ============================================================================
struct IPAddress {
    uint8_t version = 4;               // 4 for IPv4, 6 for IPv6, 0 for unset
    std::array<uint8_t, 16> bytes{};   // IPv4 uses bytes[0..3], IPv6 uses bytes[0..15]

    static IPAddress fromIPv4(uint32_t ipv4);
    static IPAddress fromIPv6(const uint8_t* addr16);
    uint32_t toIPv4() const;
    std::string toString() const;

    bool operator==(const IPAddress& other) const {
        if (version != other.version) return false;
        size_t n = (version == 4) ? 4 : 16;
        for (size_t i = 0; i < n; ++i) {
            if (bytes[i] != other.bytes[i]) return false;
        }
        return true;
    }

    bool operator<(const IPAddress& other) const {
        if (version != other.version) return version < other.version;
        size_t n = (version == 4) ? 4 : 16;
        for (size_t i = 0; i < n; ++i) {
            if (bytes[i] != other.bytes[i]) return bytes[i] < other.bytes[i];
        }
        return false;
    }
};

// ============================================================================
// Five-Tuple: Uniquely identifies a TCP/UDP connection/flow (IPv4 or IPv6)
// ============================================================================
struct FiveTuple {
    IPAddress src_ip;
    IPAddress dst_ip;
    uint16_t src_port = 0;
    uint16_t dst_port = 0;
    uint8_t  protocol = 0;  // TCP=6, UDP=17
    
    bool operator==(const FiveTuple& other) const {
        return src_ip == other.src_ip &&
               dst_ip == other.dst_ip &&
               src_port == other.src_port &&
               dst_port == other.dst_port &&
               protocol == other.protocol;
    }
    
    // Create reverse tuple (for matching bidirectional flows)
    FiveTuple reverse() const {
        return {dst_ip, src_ip, dst_port, src_port, protocol};
    }

    // Canonical bidirectional flow key (independent of packet direction)
    FiveTuple canonical() const {
        if (std::tie(src_ip, src_port, dst_ip, dst_port) <=
            std::tie(dst_ip, dst_port, src_ip, src_port)) {
            return *this;
        }
        return reverse();
    }
    
    std::string toString() const;
};

// Hash function for FiveTuple (used for load balancing and flow lookup)
struct FiveTupleHash {
    size_t operator()(const FiveTuple& tuple) const {
        auto hashAddr = [](const IPAddress& addr, size_t& h) {
            h ^= std::hash<uint8_t>{}(addr.version) + 0x9e3779b9 + (h << 6) + (h >> 2);
            size_t n = (addr.version == 4) ? 4 : 16;
            for (size_t i = 0; i < n; ++i) {
                h ^= std::hash<uint8_t>{}(addr.bytes[i]) + 0x9e3779b9 + (h << 6) + (h >> 2);
            }
        };

        size_t h = 0;
        hashAddr(tuple.src_ip, h);
        hashAddr(tuple.dst_ip, h);
        h ^= std::hash<uint16_t>{}(tuple.src_port) + 0x9e3779b9 + (h << 6) + (h >> 2);
        h ^= std::hash<uint16_t>{}(tuple.dst_port) + 0x9e3779b9 + (h << 6) + (h >> 2);
        h ^= std::hash<uint8_t>{}(tuple.protocol) + 0x9e3779b9 + (h << 6) + (h >> 2);
        return h;
    }
};

// ============================================================================
// Application Classification
// ============================================================================
enum class AppType {
    UNKNOWN = 0,
    HTTP,
    HTTPS,
    DNS,
    TLS,
    QUIC,
    // Specific applications (detected via SNI)
    GOOGLE,
    FACEBOOK,
    YOUTUBE,
    TWITTER,
    INSTAGRAM,
    NETFLIX,
    AMAZON,
    MICROSOFT,
    APPLE,
    WHATSAPP,
    TELEGRAM,
    TIKTOK,
    SPOTIFY,
    ZOOM,
    DISCORD,
    GITHUB,
    CLOUDFLARE,
    // Add more as needed
    APP_COUNT  // Keep this last for counting
};

std::string appTypeToString(AppType type);
AppType sniToAppType(const std::string& sni);

enum class InspectionSource {
    NONE = 0,
    PORT_FALLBACK,
    TLS_SNI,
    HTTP_HOST,
    DNS_QUERY,
    QUIC_SNI
};

std::string inspectionSourceToString(InspectionSource source);

// ============================================================================
// Connection State
// ============================================================================
enum class ConnectionState {
    NEW,
    ESTABLISHED,
    CLASSIFIED,
    BLOCKED,
    CLOSED
};

// ============================================================================
// Packet Action (what to do with the packet)
// ============================================================================
enum class PacketAction {
    FORWARD,    // Send to internet
    DROP,       // Block/drop the packet
    INSPECT,    // Needs further inspection
    LOG_ONLY    // Forward but log
};

// ============================================================================
// Connection Entry (tracked per flow)
// ============================================================================
struct Connection {
    FiveTuple tuple;
    ConnectionState state = ConnectionState::NEW;
    AppType app_type = AppType::UNKNOWN;
    InspectionSource inspection_source = InspectionSource::NONE;
    std::string sni;
    bool has_dns = false;
    uint8_t dns_qr = 0;
    uint8_t dns_rcode = 0;
    uint16_t dns_qtype = 0;  // Server Name Indication (if detected)
    
    uint64_t packets_in = 0;
    uint64_t packets_out = 0;
    uint64_t bytes_in = 0;
    uint64_t bytes_out = 0;
    
    std::chrono::steady_clock::time_point first_seen;
    std::chrono::steady_clock::time_point last_seen;
    
    PacketAction action = PacketAction::FORWARD;
    
    // For TCP state tracking
    bool syn_seen = false;
    bool syn_ack_seen = false;
    bool fin_seen = false;
};

// ============================================================================
// Packet wrapper for queue passing
// ============================================================================
struct PacketJob {
    uint32_t packet_id;
    FiveTuple tuple;
    std::vector<uint8_t> data;
    size_t eth_offset = 0;
    size_t ip_offset = 0;
    size_t transport_offset = 0;
    size_t payload_offset = 0;
    size_t payload_length = 0;
    uint8_t tcp_flags = 0;
    const uint8_t* payload_data = nullptr;
    AppType app_type = AppType::UNKNOWN;
    InspectionSource inspection_source = InspectionSource::NONE;
    std::string sni;
    bool has_dns = false;
    uint8_t dns_qr = 0;
    uint8_t dns_rcode = 0;
    uint16_t dns_qtype = 0;
    
    // Timestamps
    uint32_t ts_sec;
    uint32_t ts_usec;
};

// ============================================================================
// Statistics - uses regular uint64_t, protected by mutex externally
// ============================================================================
struct DPIStats {
    std::atomic<uint64_t> total_packets{0};
    std::atomic<uint64_t> total_bytes{0};
    std::atomic<uint64_t> forwarded_packets{0};
    std::atomic<uint64_t> dropped_packets{0};

    // Network/link layer partition (ipv4 + ipv6 + arp + other_ethertype == total)
    std::atomic<uint64_t> ipv4_packets{0};
    std::atomic<uint64_t> ipv4_bytes{0};
    std::atomic<uint64_t> ipv6_packets{0};
    std::atomic<uint64_t> ipv6_bytes{0};
    std::atomic<uint64_t> other_ethertype_packets{0};
    std::atomic<uint64_t> other_ethertype_bytes{0};

    // Protocol partition (tcp + udp + icmp + icmpv6 + arp + unsupported == total)
    std::atomic<uint64_t> tcp_packets{0};
    std::atomic<uint64_t> tcp_bytes{0};
    std::atomic<uint64_t> udp_packets{0};
    std::atomic<uint64_t> udp_bytes{0};
    std::atomic<uint64_t> icmp_packets{0};
    std::atomic<uint64_t> icmp_bytes{0};
    std::atomic<uint64_t> icmpv6_packets{0};
    std::atomic<uint64_t> icmpv6_bytes{0};
    std::atomic<uint64_t> arp_packets{0};
    std::atomic<uint64_t> arp_bytes{0};
    std::atomic<uint64_t> arp_requests{0};
    std::atomic<uint64_t> arp_replies{0};
    std::atomic<uint64_t> unsupported_packets{0};
    std::atomic<uint64_t> unsupported_bytes{0};

    // Backward-compatible non-TCP/UDP summary (= icmp + icmpv6 + arp + unsupported)
    std::atomic<uint64_t> other_packets{0};
    std::atomic<uint64_t> active_connections{0};
    
    // Non-copyable due to atomics
    DPIStats() = default;
    DPIStats(const DPIStats&) = delete;
    DPIStats& operator=(const DPIStats&) = delete;
};

} // namespace DPI

#endif // DPI_TYPES_H

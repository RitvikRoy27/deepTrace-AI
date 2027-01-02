#include "packet_parser.h"
#include "platform.h"
#include <sstream>
#include <iomanip>
#include <cstring>

// Use portable byte order functions
using PortableNet::netToHost16;
using PortableNet::netToHost32;

// Wrapper macros for compatibility
#define ntohs(x) netToHost16(x)
#define ntohl(x) netToHost32(x)

namespace PacketAnalyzer {

bool PacketParser::parse(const RawPacket& raw, ParsedPacket& parsed) {
    // Initialize parsed packet
    parsed = ParsedPacket();
    parsed.timestamp_sec = raw.header.ts_sec;
    parsed.timestamp_usec = raw.header.ts_usec;
    
    const uint8_t* data = raw.data.data();
    size_t len = raw.data.size();
    size_t offset = 0;
    
    // Parse Ethernet header first
    if (!parseEthernet(data, len, parsed, offset)) {
        return false;
    }
    
    // Parse IP / ARP / other EtherTypes
    if (parsed.ether_type == EtherType::IPv4) {
        if (!parseIPv4(data, len, parsed, offset)) {
            return false;
        }
        
        if (parsed.protocol == Protocol::TCP) {
            if (!parseTCP(data, len, parsed, offset)) {
                return false;
            }
        } else if (parsed.protocol == Protocol::UDP) {
            if (!parseUDP(data, len, parsed, offset)) {
                return false;
            }
        } else if (parsed.protocol == Protocol::ICMP) {
            if (!parseICMP(data, len, parsed, offset, false)) {
                return false;
            }
        }
    } else if (parsed.ether_type == EtherType::IPv6) {
        if (!parseIPv6(data, len, parsed, offset)) {
            return false;
        }

        if (parsed.protocol == Protocol::TCP) {
            if (!parseTCP(data, len, parsed, offset)) {
                return false;
            }
        } else if (parsed.protocol == Protocol::UDP) {
            if (!parseUDP(data, len, parsed, offset)) {
                return false;
            }
        } else if (parsed.protocol == Protocol::ICMPV6) {
            if (!parseICMP(data, len, parsed, offset, true)) {
                return false;
            }
        }
    } else if (parsed.ether_type == EtherType::ARP) {
        parseARP(data, len, parsed, offset);
    }
    
    // Set payload information
    parsed.payload_offset = offset;
    if (offset < len) {
        parsed.payload_length = len - offset;
        parsed.payload_data = data + offset;
    } else {
        parsed.payload_length = 0;
        parsed.payload_data = nullptr;
    }
    
    return true;
}

bool PacketParser::parseEthernet(const uint8_t* data, size_t len, 
                                  ParsedPacket& parsed, size_t& offset) {
    // Ethernet header is 14 bytes
    constexpr size_t ETH_HEADER_LEN = 14;
    
    if (len < ETH_HEADER_LEN) {
        return false;  // Packet too short
    }
    
    // Parse destination MAC (bytes 0-5)
    parsed.dest_mac = macToString(data);
    
    // Parse source MAC (bytes 6-11)
    parsed.src_mac = macToString(data + 6);
    
    // Parse EtherType (bytes 12-13, big-endian)
    parsed.ether_type = ntohs(*reinterpret_cast<const uint16_t*>(data + 12));
    
    offset = ETH_HEADER_LEN;
    return true;
}

bool PacketParser::parseIPv4(const uint8_t* data, size_t len, 
                              ParsedPacket& parsed, size_t& offset) {
    // Minimum IPv4 header is 20 bytes
    constexpr size_t MIN_IP_HEADER_LEN = 20;
    
    if (len < offset + MIN_IP_HEADER_LEN) {
        return false;  // Packet too short
    }
    
    const uint8_t* ip_data = data + offset;
    
    // First byte: version (4 bits) + IHL (4 bits)
    uint8_t version_ihl = ip_data[0];
    parsed.ip_version = (version_ihl >> 4) & 0x0F;
    uint8_t ihl = version_ihl & 0x0F;  // Header length in 32-bit words
    
    if (parsed.ip_version != 4) {
        return false;  // Not IPv4
    }
    
    size_t ip_header_len = ihl * 4;  // Convert to bytes
    if (ip_header_len < MIN_IP_HEADER_LEN || len < offset + ip_header_len) {
        return false;
    }
    
    parsed.ip_header_offset = offset;
    parsed.ttl = ip_data[8];
    parsed.protocol = ip_data[9];
    
    // Source IP (bytes 12-15)
    uint32_t src_ip;
    std::memcpy(&src_ip, ip_data + 12, 4);
    std::memcpy(parsed.src_ip_bytes.data(), ip_data + 12, 4);
    parsed.src_ip = ipToString(src_ip);
    
    // Destination IP (bytes 16-19)
    uint32_t dest_ip;
    std::memcpy(&dest_ip, ip_data + 16, 4);
    std::memcpy(parsed.dest_ip_bytes.data(), ip_data + 16, 4);
    parsed.dest_ip = ipToString(dest_ip);
    
    parsed.has_ip = true;
    offset += ip_header_len;
    parsed.transport_header_offset = offset;
    
    return true;
}

bool PacketParser::parseIPv6(const uint8_t* data, size_t len,
                              ParsedPacket& parsed, size_t& offset) {
    constexpr size_t IPV6_HEADER_LEN = 40;

    if (len < offset + IPV6_HEADER_LEN) {
        return false;
    }

    const uint8_t* ip6 = data + offset;
    uint8_t version = (ip6[0] >> 4) & 0x0F;
    if (version != 6) {
        return false;
    }

    parsed.ip_header_offset = offset;
    parsed.ip_version = 6;
    uint8_t next_header = ip6[6];
    parsed.ttl = ip6[7];
    std::memcpy(parsed.src_ip_bytes.data(), ip6 + 8, 16);
    std::memcpy(parsed.dest_ip_bytes.data(), ip6 + 24, 16);
    parsed.src_ip = ipv6ToString(ip6 + 8);
    parsed.dest_ip = ipv6ToString(ip6 + 24);
    offset += IPV6_HEADER_LEN;

    // Walk standard IPv6 extension headers with bounds checks (max 8 headers)
    for (int depth = 0; depth < 8; depth++) {
        if (next_header == 0 || next_header == 43 || next_header == 60) {
            if (len < offset + 2) return false;
            uint8_t ext_next = data[offset];
            size_t ext_len = (static_cast<size_t>(data[offset + 1]) + 1) * 8;
            if (len < offset + ext_len) return false;
            next_header = ext_next;
            offset += ext_len;
        } else if (next_header == 44) {
            // Fragment header is fixed 8 bytes
            if (len < offset + 8) return false;
            next_header = data[offset];
            offset += 8;
        } else {
            break;
        }
    }

    parsed.protocol = next_header;
    parsed.has_ip = true;
    parsed.transport_header_offset = offset;
    return true;
}

bool PacketParser::parseTCP(const uint8_t* data, size_t len, 
                             ParsedPacket& parsed, size_t& offset) {
    // Minimum TCP header is 20 bytes
    constexpr size_t MIN_TCP_HEADER_LEN = 20;
    
    if (len < offset + MIN_TCP_HEADER_LEN) {
        return false;
    }
    
    const uint8_t* tcp_data = data + offset;
    
    // Source port (bytes 0-1)
    parsed.src_port = ntohs(*reinterpret_cast<const uint16_t*>(tcp_data));
    
    // Destination port (bytes 2-3)
    parsed.dest_port = ntohs(*reinterpret_cast<const uint16_t*>(tcp_data + 2));
    
    // Sequence number (bytes 4-7)
    parsed.seq_number = ntohl(*reinterpret_cast<const uint32_t*>(tcp_data + 4));
    
    // Acknowledgment number (bytes 8-11)
    parsed.ack_number = ntohl(*reinterpret_cast<const uint32_t*>(tcp_data + 8));
    
    // Data offset (upper 4 bits of byte 12) - header length in 32-bit words
    uint8_t data_offset = (tcp_data[12] >> 4) & 0x0F;
    size_t tcp_header_len = data_offset * 4;
    
    // Flags (byte 13)
    parsed.tcp_flags = tcp_data[13];
    
    if (tcp_header_len < MIN_TCP_HEADER_LEN || len < offset + tcp_header_len) {
        return false;
    }
    
    parsed.has_tcp = true;
    offset += tcp_header_len;
    
    return true;
}

bool PacketParser::parseUDP(const uint8_t* data, size_t len, 
                             ParsedPacket& parsed, size_t& offset) {
    // UDP header is always 8 bytes
    constexpr size_t UDP_HEADER_LEN = 8;
    
    if (len < offset + UDP_HEADER_LEN) {
        return false;
    }
    
    const uint8_t* udp_data = data + offset;
    
    // Source port (bytes 0-1)
    parsed.src_port = ntohs(*reinterpret_cast<const uint16_t*>(udp_data));
    
    // Destination port (bytes 2-3)
    parsed.dest_port = ntohs(*reinterpret_cast<const uint16_t*>(udp_data + 2));
    
    parsed.has_udp = true;
    offset += UDP_HEADER_LEN;
    
    return true;
}

bool PacketParser::parseICMP(const uint8_t* data, size_t len,
                             ParsedPacket& parsed, size_t& offset, bool is_v6) {
    constexpr size_t MIN_ICMP_LEN = 4;
    if (len < offset + MIN_ICMP_LEN) {
        return false;
    }

    const uint8_t* icmp = data + offset;
    parsed.icmp_type = icmp[0];
    parsed.icmp_code = icmp[1];
    parsed.has_icmp = true;

    const bool has_echo_fields = is_v6
        ? (parsed.icmp_type == 128 || parsed.icmp_type == 129)
        : (parsed.icmp_type == 0 || parsed.icmp_type == 8 ||
           parsed.icmp_type == 13 || parsed.icmp_type == 14 ||
           parsed.icmp_type == 15 || parsed.icmp_type == 16 ||
           parsed.icmp_type == 17 || parsed.icmp_type == 18);

    if (has_echo_fields && len >= offset + 8) {
        uint16_t raw_id = 0;
        uint16_t raw_seq = 0;
        std::memcpy(&raw_id, icmp + 4, 2);
        std::memcpy(&raw_seq, icmp + 6, 2);
        parsed.icmp_id = ntohs(raw_id);
        parsed.icmp_seq = ntohs(raw_seq);
        parsed.icmp_has_id_seq = true;
        offset += 8;
    } else if (len >= offset + 8) {
        // Common ICMP/ICMPv6 header size is 8 bytes before inner/body payload
        offset += 8;
    } else {
        offset += MIN_ICMP_LEN;
    }
    return true;
}

bool PacketParser::parseARP(const uint8_t* data, size_t len,
                            ParsedPacket& parsed, size_t& offset) {
    constexpr size_t ARP_IPV4_LEN = 28;
    if (len < offset + 8) {
        return false;
    }

    const uint8_t* arp = data + offset;
    uint16_t htype = 0, ptype = 0, opcode = 0;
    std::memcpy(&htype, arp + 0, 2);
    std::memcpy(&ptype, arp + 2, 2);
    std::memcpy(&opcode, arp + 6, 2);
    htype = ntohs(htype);
    ptype = ntohs(ptype);
    parsed.arp_opcode = ntohs(opcode);

    uint8_t hlen = arp[4];
    uint8_t plen = arp[5];

    if (htype == 1 && ptype == EtherType::IPv4 && hlen == 6 && plen == 4 &&
        len >= offset + ARP_IPV4_LEN) {
        parsed.arp_sender_mac = macToString(arp + 8);
        uint32_t sip = 0;
        std::memcpy(&sip, arp + 14, 4);
        parsed.arp_sender_ip = ipToString(sip);

        parsed.arp_target_mac = macToString(arp + 18);
        uint32_t tip = 0;
        std::memcpy(&tip, arp + 24, 4);
        parsed.arp_target_ip = ipToString(tip);

        parsed.has_arp = true;
        offset += ARP_IPV4_LEN;
        return true;
    }

    parsed.has_arp = true;
    offset += 8;
    return true;
}

std::string PacketParser::macToString(const uint8_t* mac) {
    std::ostringstream ss;
    ss << std::hex << std::setfill('0');
    for (int i = 0; i < 6; i++) {
        if (i > 0) ss << ":";
        ss << std::setw(2) << static_cast<int>(mac[i]);
    }
    return ss.str();
}

std::string PacketParser::ipToString(uint32_t ip) {
    // IP is stored in network byte order (big-endian)
    // We need to extract each byte
    std::ostringstream ss;
    ss << ((ip >> 0) & 0xFF) << "."
       << ((ip >> 8) & 0xFF) << "."
       << ((ip >> 16) & 0xFF) << "."
       << ((ip >> 24) & 0xFF);
    return ss.str();
}

std::string PacketParser::protocolToString(uint8_t protocol) {
    switch (protocol) {
        case Protocol::ICMP:   return "ICMP";
        case Protocol::TCP:    return "TCP";
        case Protocol::UDP:    return "UDP";
        case Protocol::ICMPV6: return "ICMPv6";
        default: return "Proto(" + std::to_string(protocol) + ")";
    }
}

std::string PacketParser::etherTypeToString(uint16_t ether_type) {
    switch (ether_type) {
        case EtherType::IPv4: return "IPv4";
        case EtherType::IPv6: return "IPv6";
        case EtherType::ARP:  return "ARP";
        case 0x8100:          return "802.1Q VLAN";
        case 0x88A8:          return "802.1ad QinQ";
        case 0x88CC:          return "LLDP";
        case 0x88E5:          return "MACsec";
        case 0x888E:          return "802.1X EAPOL";
        case 0x8863:          return "PPPoE Discovery";
        case 0x8864:          return "PPPoE Session";
        case 0x8035:          return "RARP";
        default: {
            std::ostringstream ss;
            ss << "0x" << std::hex << std::setfill('0') << std::setw(4) << ether_type;
            return ss.str();
        }
    }
}

std::string PacketParser::ipv6ToString(const uint8_t* addr16) {
    uint16_t groups[8];
    for (int i = 0; i < 8; i++) {
        groups[i] = (static_cast<uint16_t>(addr16[i * 2]) << 8) | addr16[i * 2 + 1];
    }

    // Find longest run of consecutive zero hextets for RFC 5952 '::' compression
    int best_start = -1;
    int best_len = 0;
    int cur_start = -1;
    int cur_len = 0;
    for (int i = 0; i < 8; i++) {
        if (groups[i] == 0) {
            if (cur_start == -1) {
                cur_start = i;
                cur_len = 1;
            } else {
                cur_len++;
            }
            if (cur_len > best_len) {
                best_start = cur_start;
                best_len = cur_len;
            }
        } else {
            cur_start = -1;
            cur_len = 0;
        }
    }
    if (best_len < 2) {
        best_start = -1;
        best_len = 0;
    }

    std::ostringstream ss;
    ss << std::hex;
    for (int i = 0; i < 8; ) {
        if (i == best_start) {
            ss << "::";
            i += best_len;
            continue;
        }
        if (i > 0 && !(best_start != -1 && i == best_start + best_len)) {
            ss << ":";
        }
        ss << groups[i];
        i++;
    }
    return ss.str();
}

std::string PacketParser::tcpFlagsToString(uint8_t flags) {
    std::string result;
    if (flags & TCPFlags::SYN) result += "SYN ";
    if (flags & TCPFlags::ACK) result += "ACK ";
    if (flags & TCPFlags::FIN) result += "FIN ";
    if (flags & TCPFlags::RST) result += "RST ";
    if (flags & TCPFlags::PSH) result += "PSH ";
    if (flags & TCPFlags::URG) result += "URG ";
    if (!result.empty()) result.pop_back();  // Remove trailing space
    return result.empty() ? "none" : result;
}

} // namespace PacketAnalyzer

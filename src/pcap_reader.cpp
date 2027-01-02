#include "pcap_reader.h"
#include <iostream>
#include <cstring>

namespace PacketAnalyzer {

// Magic numbers for PCAP files/streams
constexpr uint32_t PCAP_MAGIC_NATIVE      = 0xa1b2c3d4;  // Microsecond, native byte order
constexpr uint32_t PCAP_MAGIC_SWAPPED     = 0xd4c3b2a1;  // Microsecond, swapped byte order
constexpr uint32_t PCAP_MAGIC_NSEC_NATIVE = 0xa1b23c4d;  // Nanosecond, native byte order (e.g. dumpcap -F pcap)
constexpr uint32_t PCAP_MAGIC_NSEC_SWAPPED= 0x4d3cb2a1;  // Nanosecond, swapped byte order

PcapReader::~PcapReader() {
    close();
}

bool PcapReader::open(const std::string& filename) {
    // Close any previously opened file/stream
    close();
    
    // Open in binary mode - this is crucial for reading raw bytes
    file_.open(filename, std::ios::binary);
    if (!file_.is_open()) {
        std::cerr << "Error: Could not open file: " << filename << std::endl;
        return false;
    }

    stream_ = &file_;
    return readGlobalHeader(filename);
}

bool PcapReader::openStream(std::istream& stream, const std::string& source_name, bool quiet) {
    close();
    if (!stream.good()) {
        std::cerr << "Error: Input stream is not readable: " << source_name << std::endl;
        return false;
    }

    stream_ = &stream;
    return readGlobalHeader(source_name, quiet);
}

bool PcapReader::readGlobalHeader(const std::string& source_name, bool quiet) {
    if (!stream_) {
        return false;
    }

    // Read the global header (first 24 bytes)
    stream_->read(reinterpret_cast<char*>(&global_header_), sizeof(PcapGlobalHeader));
    if (!stream_->good() || stream_->gcount() != sizeof(PcapGlobalHeader)) {
        std::cerr << "Error: Could not read PCAP global header from " << source_name << std::endl;
        close();
        return false;
    }
    
    // Check the magic number to determine byte order and timestamp precision
    if (global_header_.magic_number == PCAP_MAGIC_NATIVE) {
        needs_byte_swap_ = false;
        is_nanosecond_ = false;
    } else if (global_header_.magic_number == PCAP_MAGIC_SWAPPED) {
        needs_byte_swap_ = true;
        is_nanosecond_ = false;
    } else if (global_header_.magic_number == PCAP_MAGIC_NSEC_NATIVE) {
        needs_byte_swap_ = false;
        is_nanosecond_ = true;
    } else if (global_header_.magic_number == PCAP_MAGIC_NSEC_SWAPPED) {
        needs_byte_swap_ = true;
        is_nanosecond_ = true;
    } else {
        std::cerr << "Error: Invalid PCAP magic number: 0x" 
                  << std::hex << global_header_.magic_number << std::dec << std::endl;
        close();
        return false;
    }

    if (needs_byte_swap_) {
        global_header_.version_major = maybeSwap16(global_header_.version_major);
        global_header_.version_minor = maybeSwap16(global_header_.version_minor);
        global_header_.snaplen = maybeSwap32(global_header_.snaplen);
        global_header_.network = maybeSwap32(global_header_.network);
    }
    
    if (!quiet) {
        std::cout << "Opened PCAP source: " << source_name << std::endl;
        std::cout << "  Version: " << global_header_.version_major << "." 
                  << global_header_.version_minor
                  << (is_nanosecond_ ? " (ns)" : " (us)") << std::endl;
        std::cout << "  Snaplen: " << global_header_.snaplen << " bytes" << std::endl;
        std::cout << "  Link type: " << global_header_.network 
                  << (global_header_.network == 1 ? " (Ethernet)" : "") << std::endl;
    }
    
    return true;
}

void PcapReader::close() {
    if (file_.is_open()) {
        file_.close();
    }
    stream_ = nullptr;
    needs_byte_swap_ = false;
    is_nanosecond_ = false;
}

bool PcapReader::readNextPacket(RawPacket& packet) {
    if (!isOpen()) {
        return false;
    }
    
    // Read the packet header (16 bytes)
    stream_->read(reinterpret_cast<char*>(&packet.header), sizeof(PcapPacketHeader));
    if (!stream_->good() || stream_->gcount() != sizeof(PcapPacketHeader)) {
        // End of stream/file or error
        return false;
    }
    
    // Swap bytes if needed
    if (needs_byte_swap_) {
        packet.header.ts_sec = maybeSwap32(packet.header.ts_sec);
        packet.header.ts_usec = maybeSwap32(packet.header.ts_usec);
        packet.header.incl_len = maybeSwap32(packet.header.incl_len);
        packet.header.orig_len = maybeSwap32(packet.header.orig_len);
    }

    if (is_nanosecond_) {
        packet.header.ts_usec /= 1000;
    }
    
    // Sanity check on packet length
    uint32_t max_len = global_header_.snaplen > 0 ? global_header_.snaplen : 65535;
    if (packet.header.incl_len > max_len || packet.header.incl_len > 65535) {
        std::cerr << "Error: Invalid packet length: " << packet.header.incl_len << std::endl;
        return false;
    }
    
    // Read the packet data
    packet.data.resize(packet.header.incl_len);
    if (packet.header.incl_len > 0) {
        stream_->read(reinterpret_cast<char*>(packet.data.data()), packet.header.incl_len);
        if (!stream_->good() || static_cast<uint32_t>(stream_->gcount()) != packet.header.incl_len) {
            std::cerr << "Error: Truncated packet data in PCAP stream" << std::endl;
            return false;
        }
    }
    
    return true;
}

uint16_t PcapReader::maybeSwap16(uint16_t value) {
    if (!needs_byte_swap_) return value;
    return ((value & 0xFF00) >> 8) | ((value & 0x00FF) << 8);
}

uint32_t PcapReader::maybeSwap32(uint32_t value) {
    if (!needs_byte_swap_) return value;
    return ((value & 0xFF000000) >> 24) |
           ((value & 0x00FF0000) >> 8)  |
           ((value & 0x0000FF00) << 8)  |
           ((value & 0x000000FF) << 24);
}

} // namespace PacketAnalyzer

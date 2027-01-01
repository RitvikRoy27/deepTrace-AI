#ifndef LIVE_CAPTURE_H
#define LIVE_CAPTURE_H

#include "pcap_reader.h"
#include <atomic>
#include <string>
#include <vector>

namespace PacketAnalyzer {

// Metadata describing a local network interface discovered via Npcap
struct NetworkInterface {
    std::string name;
    std::string description;
    std::vector<std::string> addresses;
    bool is_loopback = false;
};

// Live network packet capture wrapper backed by Npcap (Windows) / libpcap.
// Produces RawPacket instances compatible with PacketParser::parse().
class LiveCapture {
public:
    LiveCapture() = default;
    ~LiveCapture();

    LiveCapture(const LiveCapture&) = delete;
    LiveCapture& operator=(const LiveCapture&) = delete;

    // Enumerate available capture interfaces. Returns empty vector on failure
    // and writes diagnostics to error_out.
    static std::vector<NetworkInterface> listInterfaces(std::string& error_out);

    // Open an interface by exact Npcap device name, 1-based index ("1"),
    // or case-insensitive substring of its description/name.
    bool open(const std::string& interface_name,
              int snaplen = 65535,
              bool promiscuous = true,
              int timeout_ms = 100);

    // Close the active capture handle.
    void close();

    // Thread-safe request to break out of an active capture loop.
    void stop();

    // Retrieve the next captured packet into RawPacket.
    // Returns:
    //   1  when a packet was read,
    //   0  on read timeout (no packet within timeout_ms),
    //  -1  on stop/breakloop or capture error (inspect getLastError()).
    int readNextPacket(RawPacket& packet);

    bool isOpen() const { return handle_ != nullptr; }
    bool isStopped() const { return stop_requested_.load(); }
    int getDatalink() const;
    const std::string& getLastError() const { return last_error_; }
    const std::string& getActiveInterfaceName() const { return active_name_; }
    const std::string& getActiveInterfaceDescription() const { return active_description_; }

private:
    void* handle_ = nullptr;  // Opaque pcap_t* to isolate <pcap.h>/<winsock2.h>
    std::atomic<bool> stop_requested_{false};
    std::string last_error_;
    std::string active_name_;
    std::string active_description_;
};

} // namespace PacketAnalyzer

#endif // LIVE_CAPTURE_H

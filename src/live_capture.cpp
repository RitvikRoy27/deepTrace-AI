#ifndef ENABLE_LIVE_CAPTURE
#define ENABLE_LIVE_CAPTURE 1
#endif

#if ENABLE_LIVE_CAPTURE
#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#else
#include <arpa/inet.h>
#include <sys/socket.h>
#endif
#include <pcap.h>
#endif

#include "live_capture.h"
#include <algorithm>
#include <cctype>
#include <cstring>

namespace PacketAnalyzer {

#if ENABLE_LIVE_CAPTURE

namespace {

void ensureNpcapDllPath() {
#ifdef _WIN32
    static const bool initialized = []() {
        // Npcap installs wpcap.dll in System32\Npcap when WinPcap-compatible mode is off.
        SetDllDirectoryA("C:\\Windows\\System32\\Npcap");
        return true;
    }();
    (void)initialized;
#endif
}

std::string toLowerCopy(std::string value) {
    std::transform(value.begin(), value.end(), value.begin(),
                   [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    return value;
}

std::string formatSockAddr(const struct sockaddr* addr) {
    if (!addr) return "";

    char buf[INET6_ADDRSTRLEN] = {};
    if (addr->sa_family == AF_INET) {
        const auto* sin = reinterpret_cast<const struct sockaddr_in*>(addr);
        if (inet_ntop(AF_INET, &sin->sin_addr, buf, sizeof(buf))) {
            return std::string(buf);
        }
    } else if (addr->sa_family == AF_INET6) {
        const auto* sin6 = reinterpret_cast<const struct sockaddr_in6*>(addr);
        if (inet_ntop(AF_INET6, &sin6->sin6_addr, buf, sizeof(buf))) {
            return std::string(buf);
        }
    }
    return "";
}

bool isNumericIndex(const std::string& s, size_t& index_out) {
    if (s.empty()) return false;
    for (unsigned char c : s) {
        if (!std::isdigit(c)) return false;
    }
    try {
        index_out = std::stoul(s);
        return index_out > 0;
    } catch (...) {
        return false;
    }
}

} // namespace

LiveCapture::~LiveCapture() {
    close();
}

std::vector<NetworkInterface> LiveCapture::listInterfaces(std::string& error_out) {
    ensureNpcapDllPath();
    error_out.clear();

    std::vector<NetworkInterface> interfaces;
    pcap_if_t* alldevs = nullptr;
    char errbuf[PCAP_ERRBUF_SIZE] = {};

    if (pcap_findalldevs(&alldevs, errbuf) == -1) {
        error_out = errbuf[0] ? errbuf : "pcap_findalldevs failed";
        return interfaces;
    }

    for (pcap_if_t* dev = alldevs; dev != nullptr; dev = dev->next) {
        NetworkInterface iface;
        iface.name = dev->name ? dev->name : "";
        iface.description = dev->description ? dev->description : "";
        iface.is_loopback = (dev->flags & PCAP_IF_LOOPBACK) != 0;

        for (pcap_addr_t* a = dev->addresses; a != nullptr; a = a->next) {
            std::string formatted = formatSockAddr(a->addr);
            if (!formatted.empty()) {
                iface.addresses.push_back(formatted);
            }
        }
        interfaces.push_back(std::move(iface));
    }

    pcap_freealldevs(alldevs);
    return interfaces;
}

bool LiveCapture::open(const std::string& interface_name,
                       int snaplen,
                       bool promiscuous,
                       int timeout_ms) {
    close();
    ensureNpcapDllPath();
    stop_requested_ = false;
    last_error_.clear();

    if (interface_name.empty()) {
        last_error_ = "Interface name cannot be empty";
        return false;
    }

    std::string list_error;
    std::vector<NetworkInterface> interfaces = listInterfaces(list_error);
    if (!list_error.empty()) {
        last_error_ = "Failed to enumerate interfaces: " + list_error;
        return false;
    }
    if (interfaces.empty()) {
        last_error_ = "No capture interfaces found (check Npcap/libpcap service and permissions)";
        return false;
    }

    std::string resolved_name;
    std::string resolved_desc;

    size_t one_based_idx = 0;
    if (isNumericIndex(interface_name, one_based_idx)) {
        if (one_based_idx <= interfaces.size()) {
            resolved_name = interfaces[one_based_idx - 1].name;
            resolved_desc = interfaces[one_based_idx - 1].description;
        } else {
            last_error_ = "Interface index out of range (1-" +
                          std::to_string(interfaces.size()) + ")";
            return false;
        }
    } else {
        for (const auto& iface : interfaces) {
            if (iface.name == interface_name) {
                resolved_name = iface.name;
                resolved_desc = iface.description;
                break;
            }
        }

        if (resolved_name.empty()) {
            std::string needle = toLowerCopy(interface_name);
            std::vector<const NetworkInterface*> matches;
            for (const auto& iface : interfaces) {
                if (toLowerCopy(iface.name).find(needle) != std::string::npos ||
                    toLowerCopy(iface.description).find(needle) != std::string::npos) {
                    matches.push_back(&iface);
                }
            }
            if (matches.size() == 1) {
                resolved_name = matches[0]->name;
                resolved_desc = matches[0]->description;
            } else if (matches.size() > 1) {
                last_error_ = "Ambiguous interface selector '" + interface_name +
                              "'; use --list-interfaces and specify exact name or index";
                return false;
            }
        }
    }

    if (resolved_name.empty()) {
        last_error_ = "Interface not found: " + interface_name;
        return false;
    }

    char errbuf[PCAP_ERRBUF_SIZE] = {};
    pcap_t* opened = pcap_open_live(
        resolved_name.c_str(),
        snaplen,
        promiscuous ? 1 : 0,
        timeout_ms,
        errbuf
    );

    if (!opened) {
        last_error_ = errbuf[0] ? errbuf : "pcap_open_live failed";
        return false;
    }

    int dlt = pcap_datalink(opened);
    if (dlt != DLT_EN10MB) {
        last_error_ = "Unsupported link-layer type (" + std::to_string(dlt) +
                      "); Ethernet (DLT_EN10MB) is required by PacketParser";
        pcap_close(opened);
        return false;
    }

    handle_ = opened;
    active_name_ = resolved_name;
    active_description_ = resolved_desc;
    return true;
}

void LiveCapture::close() {
    if (handle_) {
        pcap_close(static_cast<pcap_t*>(handle_));
        handle_ = nullptr;
    }
    active_name_.clear();
    active_description_.clear();
}

void LiveCapture::stop() {
    stop_requested_ = true;
    if (handle_) {
        pcap_breakloop(static_cast<pcap_t*>(handle_));
    }
}

int LiveCapture::readNextPacket(RawPacket& packet) {
    if (!handle_) {
        last_error_ = "Capture handle is not open";
        return -1;
    }
    if (stop_requested_) {
        return -1;
    }

    struct pcap_pkthdr* header = nullptr;
    const u_char* data = nullptr;
    int rc = pcap_next_ex(static_cast<pcap_t*>(handle_), &header, &data);

    if (rc == 1 && header && data) {
        packet.header.ts_sec = static_cast<uint32_t>(header->ts.tv_sec);
        packet.header.ts_usec = static_cast<uint32_t>(header->ts.tv_usec);
        packet.header.incl_len = static_cast<uint32_t>(header->caplen);
        packet.header.orig_len = static_cast<uint32_t>(header->len);
        packet.data.assign(data, data + header->caplen);
        return 1;
    }

    if (rc == 0) {
        return 0;  // Read timeout
    }

    if (rc == -2 || stop_requested_) {
        stop_requested_ = true;
        return -1;  // Broken out of loop cleanly
    }

    const char* err = pcap_geterr(static_cast<pcap_t*>(handle_));
    last_error_ = (err && err[0]) ? err : "pcap_next_ex failed";
    return -1;
}

int LiveCapture::getDatalink() const {
    if (!handle_) return -1;
    return pcap_datalink(static_cast<pcap_t*>(handle_));
}

#else

LiveCapture::~LiveCapture() {
    close();
}

std::vector<NetworkInterface> LiveCapture::listInterfaces(std::string& error_out) {
    error_out = "Live capture is disabled in this build (ENABLE_LIVE_CAPTURE=OFF)";
    return {};
}

bool LiveCapture::open(const std::string& /*interface_name*/,
                       int /*snaplen*/,
                       bool /*promiscuous*/,
                       int /*timeout_ms*/) {
    close();
    stop_requested_ = false;
    last_error_ = "Live capture is disabled in this build (ENABLE_LIVE_CAPTURE=OFF)";
    return false;
}

void LiveCapture::close() {
    handle_ = nullptr;
    active_name_.clear();
    active_description_.clear();
}

void LiveCapture::stop() {
    stop_requested_ = true;
}

int LiveCapture::readNextPacket(RawPacket& /*packet*/) {
    last_error_ = "Live capture is disabled in this build (ENABLE_LIVE_CAPTURE=OFF)";
    return -1;
}

int LiveCapture::getDatalink() const {
    return -1;
}

#endif

} // namespace PacketAnalyzer

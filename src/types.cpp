#include "types.h"
#include "packet_parser.h"
#include <sstream>
#include <iomanip>
#include <algorithm>
#include <cctype>
#include <cstring>

namespace DPI {

IPAddress IPAddress::fromIPv4(uint32_t ipv4) {
    IPAddress addr;
    addr.version = 4;
    std::memcpy(addr.bytes.data(), &ipv4, 4);
    return addr;
}

IPAddress IPAddress::fromIPv6(const uint8_t* addr16) {
    IPAddress addr;
    addr.version = 6;
    if (addr16) {
        std::memcpy(addr.bytes.data(), addr16, 16);
    }
    return addr;
}

uint32_t IPAddress::toIPv4() const {
    if (version != 4) return 0;
    uint32_t ipv4 = 0;
    std::memcpy(&ipv4, bytes.data(), 4);
    return ipv4;
}

std::string IPAddress::toString() const {
    if (version == 4) {
        return PacketAnalyzer::PacketParser::ipToString(toIPv4());
    }
    if (version == 6) {
        return PacketAnalyzer::PacketParser::ipv6ToString(bytes.data());
    }
    return "0.0.0.0";
}

std::string FiveTuple::toString() const {
    std::ostringstream ss;
    ss << src_ip.toString() << ":" << src_port
       << " -> "
       << dst_ip.toString() << ":" << dst_port
       << " (" << (protocol == 6 ? "TCP" : protocol == 17 ? "UDP" : "?") << ")";
    return ss.str();
}

std::string appTypeToString(AppType type) {
    switch (type) {
        case AppType::UNKNOWN:    return "Unknown";
        case AppType::HTTP:       return "HTTP";
        case AppType::HTTPS:      return "HTTPS";
        case AppType::DNS:        return "DNS";
        case AppType::TLS:        return "TLS";
        case AppType::QUIC:       return "QUIC";
        case AppType::GOOGLE:     return "Google";
        case AppType::FACEBOOK:   return "Facebook";
        case AppType::YOUTUBE:    return "YouTube";
        case AppType::TWITTER:    return "Twitter/X";
        case AppType::INSTAGRAM:  return "Instagram";
        case AppType::NETFLIX:    return "Netflix";
        case AppType::AMAZON:     return "Amazon";
        case AppType::MICROSOFT:  return "Microsoft";
        case AppType::APPLE:      return "Apple";
        case AppType::WHATSAPP:   return "WhatsApp";
        case AppType::TELEGRAM:   return "Telegram";
        case AppType::TIKTOK:     return "TikTok";
        case AppType::SPOTIFY:    return "Spotify";
        case AppType::ZOOM:       return "Zoom";
        case AppType::DISCORD:    return "Discord";
        case AppType::GITHUB:     return "GitHub";
        case AppType::CLOUDFLARE: return "Cloudflare";
        default:                  return "Unknown";
    }
}

std::string inspectionSourceToString(InspectionSource source) {
    switch (source) {
        case InspectionSource::PORT_FALLBACK: return "PORT_FALLBACK";
        case InspectionSource::TLS_SNI:       return "TLS_SNI";
        case InspectionSource::HTTP_HOST:     return "HTTP_HOST";
        case InspectionSource::DNS_QUERY:     return "DNS_QUERY";
        case InspectionSource::QUIC_SNI:      return "QUIC_SNI";
        case InspectionSource::NONE:
        default:                              return "NONE";
    }
}

// Map SNI/domain to application type
AppType sniToAppType(const std::string& sni) {
    if (sni.empty()) return AppType::UNKNOWN;
    
    // Convert to lowercase for matching
    std::string lower_sni = sni;
    std::transform(lower_sni.begin(), lower_sni.end(), lower_sni.begin(),
                   [](unsigned char c) { return std::tolower(c); });
    
    // Check YouTube before Google so yt3.ggpht matches YouTube instead of Google's ggpht
    if (lower_sni.find("youtube") != std::string::npos ||
        lower_sni.find("ytimg") != std::string::npos ||
        lower_sni.find("youtu.be") != std::string::npos ||
        lower_sni.find("yt3.ggpht") != std::string::npos) {
        return AppType::YOUTUBE;
    }

    // Google
    if (lower_sni.find("google") != std::string::npos ||
        lower_sni.find("gstatic") != std::string::npos ||
        lower_sni.find("googleapis") != std::string::npos ||
        lower_sni.find("ggpht") != std::string::npos ||
        lower_sni.find("gvt1") != std::string::npos) {
        return AppType::GOOGLE;
    }
    
    // Facebook/Meta
    if (lower_sni.find("facebook") != std::string::npos ||
        lower_sni.find("fbcdn") != std::string::npos ||
        lower_sni.find("fb.com") != std::string::npos ||
        lower_sni.find("fbsbx") != std::string::npos ||
        lower_sni.find("meta.com") != std::string::npos) {
        return AppType::FACEBOOK;
    }
    
    // Instagram (owned by Meta)
    if (lower_sni.find("instagram") != std::string::npos ||
        lower_sni.find("cdninstagram") != std::string::npos) {
        return AppType::INSTAGRAM;
    }
    
    // WhatsApp (owned by Meta)
    if (lower_sni.find("whatsapp") != std::string::npos ||
        lower_sni.find("wa.me") != std::string::npos) {
        return AppType::WHATSAPP;
    }
    
    // Twitter/X
    if (lower_sni.find("twitter") != std::string::npos ||
        lower_sni.find("twimg") != std::string::npos ||
        lower_sni.find("x.com") != std::string::npos ||
        lower_sni.find("t.co") != std::string::npos) {
        return AppType::TWITTER;
    }
    
    // Netflix
    if (lower_sni.find("netflix") != std::string::npos ||
        lower_sni.find("nflxvideo") != std::string::npos ||
        lower_sni.find("nflximg") != std::string::npos) {
        return AppType::NETFLIX;
    }
    
    // Amazon
    if (lower_sni.find("amazon") != std::string::npos ||
        lower_sni.find("amazonaws") != std::string::npos ||
        lower_sni.find("cloudfront") != std::string::npos ||
        lower_sni.find("aws") != std::string::npos) {
        return AppType::AMAZON;
    }
    
    // Microsoft
    if (lower_sni.find("microsoft") != std::string::npos ||
        lower_sni.find("msn.com") != std::string::npos ||
        lower_sni.find("office") != std::string::npos ||
        lower_sni.find("azure") != std::string::npos ||
        lower_sni.find("live.com") != std::string::npos ||
        lower_sni.find("outlook") != std::string::npos ||
        lower_sni.find("bing") != std::string::npos) {
        return AppType::MICROSOFT;
    }
    
    // Apple
    if (lower_sni.find("apple") != std::string::npos ||
        lower_sni.find("icloud") != std::string::npos ||
        lower_sni.find("mzstatic") != std::string::npos ||
        lower_sni.find("itunes") != std::string::npos) {
        return AppType::APPLE;
    }
    
    // Telegram
    if (lower_sni.find("telegram") != std::string::npos ||
        lower_sni.find("t.me") != std::string::npos) {
        return AppType::TELEGRAM;
    }
    
    // TikTok
    if (lower_sni.find("tiktok") != std::string::npos ||
        lower_sni.find("tiktokcdn") != std::string::npos ||
        lower_sni.find("musical.ly") != std::string::npos ||
        lower_sni.find("bytedance") != std::string::npos) {
        return AppType::TIKTOK;
    }
    
    // Spotify
    if (lower_sni.find("spotify") != std::string::npos ||
        lower_sni.find("scdn.co") != std::string::npos) {
        return AppType::SPOTIFY;
    }
    
    // Zoom
    if (lower_sni.find("zoom") != std::string::npos) {
        return AppType::ZOOM;
    }
    
    // Discord
    if (lower_sni.find("discord") != std::string::npos ||
        lower_sni.find("discordapp") != std::string::npos) {
        return AppType::DISCORD;
    }
    
    // GitHub
    if (lower_sni.find("github") != std::string::npos ||
        lower_sni.find("githubusercontent") != std::string::npos) {
        return AppType::GITHUB;
    }
    
    // Cloudflare
    if (lower_sni.find("cloudflare") != std::string::npos ||
        lower_sni.find("cf-") != std::string::npos) {
        return AppType::CLOUDFLARE;
    }
    
    // If SNI is present but not recognized, still mark as TLS/HTTPS
    return AppType::HTTPS;
}

} // namespace DPI

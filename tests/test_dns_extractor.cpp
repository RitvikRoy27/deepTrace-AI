#include "sni_extractor.h"

#include <cassert>
#include <cstdint>
#include <iostream>
#include <string>
#include <vector>

using namespace DPI;

static std::vector<uint8_t> buildDnsPacket(
    uint8_t flags1,
    uint8_t flags2,
    uint16_t qdcount,
    const std::vector<std::string>& labels,
    uint16_t qtype,
    uint16_t qclass = 1) {
    std::vector<uint8_t> pkt = {
        0x12, 0x34,
        flags1, flags2,
        static_cast<uint8_t>((qdcount >> 8) & 0xFF),
        static_cast<uint8_t>(qdcount & 0xFF),
        0x00, 0x00,
        0x00, 0x00,
        0x00, 0x00
    };
    for (const auto& lbl : labels) {
        pkt.push_back(static_cast<uint8_t>(lbl.size()));
        pkt.insert(pkt.end(), lbl.begin(), lbl.end());
    }
    pkt.push_back(0x00);
    pkt.push_back(static_cast<uint8_t>((qtype >> 8) & 0xFF));
    pkt.push_back(static_cast<uint8_t>(qtype & 0xFF));
    pkt.push_back(static_cast<uint8_t>((qclass >> 8) & 0xFF));
    pkt.push_back(static_cast<uint8_t>(qclass & 0xFF));
    return pkt;
}

int main() {
    // 1. Normal DNS query (QR=0, RD=1, AAAA qtype=28)
    auto query = buildDnsPacket(0x01, 0x00, 1, {"api", "github", "com"}, 28);
    auto q_info = DNSExtractor::parse(query.data(), query.size());
    assert(q_info.has_value());
    assert(q_info->qr == 0);
    assert(q_info->rcode == 0);
    assert(q_info->qtype == 28);
    assert(q_info->domain == "api.github.com");
    assert(DNSExtractor::isDNSQuery(query.data(), query.size()));
    std::cout << "[PASS] Normal DNS query\n";

    // 2. Query with non-zero bits in low nibble of byte 3 must still report rcode=0
    auto query_dirty = buildDnsPacket(0x01, 0x03, 1, {"example", "com"}, 1);
    auto qd_info = DNSExtractor::parse(query_dirty.data(), query_dirty.size());
    assert(qd_info.has_value());
    assert(qd_info->qr == 0);
    assert(qd_info->rcode == 0);
    std::cout << "[PASS] Query rcode normalized to 0\n";

    // 3. Successful DNS response (QR=1, NOERROR=0, A qtype=1)
    auto resp_ok = buildDnsPacket(0x81, 0x80, 1, {"www", "youtube", "com"}, 1);
    auto ok_info = DNSExtractor::parse(resp_ok.data(), resp_ok.size());
    assert(ok_info.has_value());
    assert(ok_info->qr == 1);
    assert(ok_info->rcode == 0);
    assert(ok_info->qtype == 1);
    assert(ok_info->domain == "www.youtube.com");
    assert(!DNSExtractor::isDNSQuery(resp_ok.data(), resp_ok.size()));
    std::cout << "[PASS] Successful DNS response (NOERROR)\n";

    // 4. NXDOMAIN response (QR=1, RCODE=3)
    auto resp_nx = buildDnsPacket(0x81, 0x83, 1, {"missing", "host", "local"}, 1);
    auto nx_info = DNSExtractor::parse(resp_nx.data(), resp_nx.size());
    assert(nx_info.has_value());
    assert(nx_info->qr == 1);
    assert(nx_info->rcode == 3);
    assert(nx_info->qtype == 1);
    assert(nx_info->domain == "missing.host.local");
    std::cout << "[PASS] NXDOMAIN DNS response\n";

    // 5. SERVFAIL response (QR=1, RCODE=2)
    auto resp_sf = buildDnsPacket(0x81, 0x82, 1, {"broken", "example", "org"}, 15);
    auto sf_info = DNSExtractor::parse(resp_sf.data(), resp_sf.size());
    assert(sf_info.has_value());
    assert(sf_info->qr == 1);
    assert(sf_info->rcode == 2);
    assert(sf_info->qtype == 15);
    assert(sf_info->domain == "broken.example.org");
    std::cout << "[PASS] SERVFAIL DNS response\n";

    // 6. Truncated / malformed DNS data checks
    assert(!DNSExtractor::parse(nullptr, 20).has_value());
    assert(!DNSExtractor::parse(query.data(), 11).has_value());  // < 12 byte header

    auto zero_qd = buildDnsPacket(0x81, 0x83, 0, {"example", "com"}, 1);
    assert(!DNSExtractor::parse(zero_qd.data(), zero_qd.size()).has_value());  // qdcount=0

    auto bad_opcode = buildDnsPacket(0x89, 0x80, 1, {"example", "com"}, 1);  // opcode=1
    assert(!DNSExtractor::parse(bad_opcode.data(), bad_opcode.size()).has_value());

    // Truncated label length exceeding packet boundary
    std::vector<uint8_t> trunc_label = {
        0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        10, 'a', 'b', 'c'
    };
    assert(!DNSExtractor::parse(trunc_label.data(), trunc_label.size()).has_value());

    // Missing null terminator / incomplete QNAME
    std::vector<uint8_t> no_term = {
        0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        3, 'w', 'w', 'w'
    };
    assert(!DNSExtractor::parse(no_term.data(), no_term.size()).has_value());

    // Invalid reserved label length bits (0x40..0xBF)
    std::vector<uint8_t> bad_bits = {
        0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x41, 'a', 0x00, 0x00, 0x01, 0x00, 0x01
    };
    assert(!DNSExtractor::parse(bad_bits.data(), bad_bits.size()).has_value());

    // Empty QNAME (single root zero byte)
    std::vector<uint8_t> root_only = {
        0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x01, 0x00, 0x01
    };
    assert(!DNSExtractor::parse(root_only.data(), root_only.size()).has_value());

    std::cout << "[PASS] Truncated and malformed DNS bounds checks\n";
    return 0;
}

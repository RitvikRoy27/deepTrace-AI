import assert from "node:assert/strict";
import test from "node:test";
import { LIVE_MONITOR_FILTERS, matchesPacketFilter } from "./packetFilters.js";

const SAMPLE_PACKETS = [
  {
    id: 1,
    ip_version: 4,
    src_ip: "10.216.223.247",
    dst_ip: "142.250.185.110",
    src_port: 51000,
    dst_port: 443,
    protocol: "TCP",
    app: "YouTube",
    sni: "www.youtube.com",
    tcp_flags: "ACK PSH",
    inspection_source: "TLS_SNI",
  },
  {
    id: 2,
    ip_version: 4,
    src_ip: "10.216.223.247",
    dst_ip: "8.8.8.8",
    src_port: 51001,
    dst_port: 53,
    protocol: "UDP",
    app: "DNS",
    sni: "www.google.com",
    inspection_source: "DNS_QUERY",
  },
  {
    id: 3,
    ip_version: 4,
    src_ip: "10.216.223.247",
    dst_ip: "8.8.8.8",
    src_port: 0,
    dst_port: 0,
    protocol: "ICMP",
    app: "Unknown",
    sni: "",
  },
  {
    id: 4,
    ip_version: 6,
    src_ip: "2001:db8::1",
    dst_ip: "2606:4700:4700::1111",
    src_port: 52000,
    dst_port: 443,
    protocol: "IPv6-TCP",
    app: "GitHub",
    sni: "github.com",
    inspection_source: "TLS_SNI",
  },
  {
    id: 5,
    ip_version: 6,
    src_ip: "2001:db8::1",
    dst_ip: "2606:4700:4700::1111",
    src_port: 52001,
    dst_port: 53,
    protocol: "IPv6-UDP",
    app: "DNS",
    sni: "www.cloudflare.com",
  },
  {
    id: 6,
    ip_version: 6,
    src_ip: "2001:db8::1",
    dst_ip: "fe80::1",
    src_port: 0,
    dst_port: 0,
    protocol: "ICMPv6",
    app: "Unknown",
    sni: "",
  },
  {
    id: 7,
    ip_version: 0,
    src_ip: "10.216.223.247",
    dst_ip: "10.216.223.1",
    src_port: 0,
    dst_port: 0,
    protocol: "ARP",
    arp_op: "request",
    sender_ip: "10.216.223.247",
    target_ip: "10.216.223.1",
  },
  {
    id: 8,
    ip_version: 0,
    src_ip: "00:11:22:33:44:55",
    dst_ip: "01:80:c2:00:00:0e",
    src_port: 0,
    dst_port: 0,
    protocol: "LLDP",
    ether_type: "0x88cc",
    ether_type_name: "LLDP",
  },
  {
    id: 9,
    ip_version: 4,
    src_ip: "10.216.223.247",
    dst_ip: "198.51.100.1",
    src_port: 0,
    dst_port: 0,
    protocol: "IPv4-Proto(47)",
  },
];

const byFilter = (filterId, search = "") =>
  SAMPLE_PACKETS.filter((pkt) => matchesPacketFilter(pkt, filterId, search)).map((p) => p.id);

test("exposes exact Live Monitor filter options", () => {
  assert.deepEqual(
    LIVE_MONITOR_FILTERS.map((f) => f.label),
    ["All", "IPv4", "IPv6", "TCP", "UDP", "ICMP", "ARP", "Other"]
  );
});

test("filters All, IPv4, IPv6, TCP, UDP, ICMP, ARP, and Other accurately", () => {
  assert.deepEqual(byFilter("ALL"), [1, 2, 3, 4, 5, 6, 7, 8, 9]);
  assert.deepEqual(byFilter("IPV4"), [1, 2, 3, 9]);
  assert.deepEqual(byFilter("IPV6"), [4, 5, 6]);
  assert.deepEqual(byFilter("TCP"), [1, 4]);
  assert.deepEqual(byFilter("UDP"), [2, 5]);
  assert.deepEqual(byFilter("ICMP"), [3, 6]);
  assert.deepEqual(byFilter("ARP"), [7]);
  assert.deepEqual(byFilter("OTHER"), [8, 9]);
});

test("combines protocol/IP-version filters cleanly with search queries", () => {
  assert.deepEqual(byFilter("IPV4", "youtube"), [1]);
  assert.deepEqual(byFilter("IPV6", "youtube"), []);
  assert.deepEqual(byFilter("TCP", "github.com"), [4]);
  assert.deepEqual(byFilter("ARP", "10.216.223.1"), [7]);
  assert.deepEqual(byFilter("OTHER", "lldp"), [8]);
});

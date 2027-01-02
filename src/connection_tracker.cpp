#include "connection_tracker.h"
#include <algorithm>
#include <sstream>
#include <iomanip>
#include <mutex>

namespace DPI {

// ============================================================================
// ConnectionTracker Implementation
// ============================================================================

ConnectionTracker::ConnectionTracker(int fp_id, size_t max_connections)
    : fp_id_(fp_id), max_connections_(max_connections) {
}

Connection* ConnectionTracker::getOrCreateConnection(const FiveTuple& tuple) {
    if (max_connections_ == 0) {
        return nullptr;
    }

    std::lock_guard<std::mutex> lock(mutex_);
    FiveTuple key = tuple.canonical();
    auto it = connections_.find(key);
    
    if (it != connections_.end()) {
        // O(1) LRU promotion to front (list iterators and Connection* remain valid)
        if (it->second != lru_list_.begin()) {
            lru_list_.splice(lru_list_.begin(), lru_list_, it->second);
        }
        return &it->second->conn;
    }
    
    // Check if we need to evict least-recently-used connections in O(1)
    while (connections_.size() >= max_connections_) {
        evictOldest();
    }
    
    // Create new connection (store first-seen directional tuple for outbound tracking)
    Connection conn;
    conn.tuple = tuple;
    conn.state = ConnectionState::NEW;
    conn.first_seen = std::chrono::steady_clock::now();
    conn.last_seen = conn.first_seen;
    
    lru_list_.push_front(LRUEntry{key, std::move(conn)});
    connections_.emplace(key, lru_list_.begin());
    total_seen_++;
    
    return &lru_list_.front().conn;
}

Connection* ConnectionTracker::getConnection(const FiveTuple& tuple) {
    std::lock_guard<std::mutex> lock(mutex_);
    auto it = connections_.find(tuple.canonical());
    if (it != connections_.end()) {
        return &it->second->conn;
    }
    return nullptr;
}

void ConnectionTracker::applyTCPStateLocked(Connection* conn, uint8_t tcp_flags) {
    constexpr uint8_t SYN = 0x02;
    constexpr uint8_t ACK = 0x10;
    constexpr uint8_t FIN = 0x01;
    constexpr uint8_t RST = 0x04;

    if (tcp_flags & SYN) {
        if (tcp_flags & ACK) {
            conn->syn_ack_seen = true;
        } else {
            conn->syn_seen = true;
        }
    }

    if (conn->syn_seen && conn->syn_ack_seen && (tcp_flags & ACK)) {
        if (conn->state == ConnectionState::NEW) {
            conn->state = ConnectionState::ESTABLISHED;
        }
    }

    if (tcp_flags & FIN) {
        conn->fin_seen = true;
    }

    if (tcp_flags & RST) {
        conn->state = ConnectionState::CLOSED;
    }

    if (conn->fin_seen && (tcp_flags & ACK)) {
        conn->state = ConnectionState::CLOSED;
    }
}

ConnectionTracker::FlowStateSnapshot ConnectionTracker::updateConnectionAndTCPState(
    Connection* conn,
    const FiveTuple& tuple,
    size_t packet_size,
    bool is_tcp,
    uint8_t tcp_flags) {
    FlowStateSnapshot snapshot;
    if (!conn) return snapshot;

    std::lock_guard<std::mutex> lock(mutex_);
    conn->last_seen = std::chrono::steady_clock::now();

    const bool is_outbound = (tuple == conn->tuple);
    if (is_outbound) {
        conn->packets_out++;
        conn->bytes_out += packet_size;
    } else {
        conn->packets_in++;
        conn->bytes_in += packet_size;
    }

    if (is_tcp) {
        applyTCPStateLocked(conn, tcp_flags);
    }

    snapshot.state = conn->state;
    snapshot.app_type = conn->app_type;
    snapshot.inspection_source = conn->inspection_source;
    snapshot.sni = conn->sni;
    return snapshot;
}

void ConnectionTracker::updateTCPState(Connection* conn, uint8_t tcp_flags) {
    if (!conn) return;
    std::lock_guard<std::mutex> lock(mutex_);
    applyTCPStateLocked(conn, tcp_flags);
}

ConnectionTracker::FlowStateSnapshot ConnectionTracker::getFlowState(const Connection* conn) const {
    FlowStateSnapshot snapshot;
    if (!conn) return snapshot;
    std::lock_guard<std::mutex> lock(mutex_);
    snapshot.state = conn->state;
    snapshot.app_type = conn->app_type;
    snapshot.inspection_source = conn->inspection_source;
    snapshot.sni = conn->sni;
    return snapshot;
}

void ConnectionTracker::updateConnection(Connection* conn, size_t packet_size, bool is_outbound) {
    if (!conn) return;
    std::lock_guard<std::mutex> lock(mutex_);
    
    conn->last_seen = std::chrono::steady_clock::now();
    
    if (is_outbound) {
        conn->packets_out++;
        conn->bytes_out += packet_size;
    } else {
        conn->packets_in++;
        conn->bytes_in += packet_size;
    }
}

void ConnectionTracker::classifyConnection(Connection* conn,
                                           AppType app,
                                           const std::string& sni,
                                           InspectionSource source) {
    if (!conn) return;
    std::lock_guard<std::mutex> lock(mutex_);
    
    if (conn->state != ConnectionState::CLASSIFIED) {
        conn->app_type = app;
        conn->sni = sni;
        conn->inspection_source = source;
        conn->state = ConnectionState::CLASSIFIED;
        classified_count_++;
    } else if (conn->sni.empty() && !sni.empty()) {
        // Upgrade an earlier port-fallback classification once SNI/Host/DNS is extracted
        conn->app_type = app;
        conn->sni = sni;
        conn->inspection_source = source;
    }
}

void ConnectionTracker::blockConnection(Connection* conn) {
    if (!conn) return;
    std::lock_guard<std::mutex> lock(mutex_);
    
    conn->state = ConnectionState::BLOCKED;
    conn->action = PacketAction::DROP;
    blocked_count_++;
}

void ConnectionTracker::closeConnection(const FiveTuple& tuple) {
    std::lock_guard<std::mutex> lock(mutex_);
    auto it = connections_.find(tuple.canonical());
    if (it != connections_.end()) {
        it->second->conn.state = ConnectionState::CLOSED;
    }
}

size_t ConnectionTracker::cleanupStale(std::chrono::seconds timeout) {
    std::lock_guard<std::mutex> lock(mutex_);
    auto now = std::chrono::steady_clock::now();
    size_t removed = 0;
    
    for (auto it = lru_list_.begin(); it != lru_list_.end(); ) {
        auto age = std::chrono::duration_cast<std::chrono::seconds>(
            now - it->conn.last_seen);
        
        // Keep closed flows for a short grace period so trailing FIN/ACK packets and stats intervals observe them
        if (age > timeout ||
            (it->conn.state == ConnectionState::CLOSED && age > std::chrono::seconds(30))) {
            connections_.erase(it->key);
            it = lru_list_.erase(it);
            removed++;
        } else {
            ++it;
        }
    }
    
    return removed;
}

std::vector<Connection> ConnectionTracker::getAllConnections() const {
    std::lock_guard<std::mutex> lock(mutex_);
    std::vector<Connection> result;
    result.reserve(lru_list_.size());
    
    for (const auto& entry : lru_list_) {
        result.push_back(entry.conn);
    }
    
    return result;
}

size_t ConnectionTracker::getActiveCount() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return connections_.size();
}

ConnectionTracker::TrackerStats ConnectionTracker::getStats() const {
    std::lock_guard<std::mutex> lock(mutex_);
    TrackerStats stats;
    stats.active_connections = connections_.size();
    stats.total_connections_seen = total_seen_;
    stats.classified_connections = classified_count_;
    stats.blocked_connections = blocked_count_;
    return stats;
}

void ConnectionTracker::clear() {
    std::lock_guard<std::mutex> lock(mutex_);
    connections_.clear();
    lru_list_.clear();
}

void ConnectionTracker::forEach(std::function<void(const Connection&)> callback) const {
    std::lock_guard<std::mutex> lock(mutex_);
    for (const auto& entry : lru_list_) {
        callback(entry.conn);
    }
}

void ConnectionTracker::evictOldest() {
    if (lru_list_.empty()) return;
    connections_.erase(lru_list_.back().key);
    lru_list_.pop_back();
}

// ============================================================================
// GlobalConnectionTable Implementation
// ============================================================================

GlobalConnectionTable::GlobalConnectionTable(size_t num_fps) {
    trackers_.resize(num_fps, nullptr);
}

void GlobalConnectionTable::registerTracker(int fp_id, ConnectionTracker* tracker) {
    std::unique_lock<std::shared_mutex> lock(mutex_);
    if (fp_id < static_cast<int>(trackers_.size())) {
        trackers_[fp_id] = tracker;
    }
}

GlobalConnectionTable::GlobalStats GlobalConnectionTable::getGlobalStats() const {
    std::shared_lock<std::shared_mutex> lock(mutex_);
    static constexpr size_t MAX_TRACKED_DOMAINS = 2048;
    static constexpr size_t MAX_EMITTED_TOP_DOMAINS = 200;
    
    GlobalStats stats;
    stats.total_active_connections = 0;
    stats.total_connections_seen = 0;
    
    std::unordered_map<std::string, size_t> domain_counts;
    std::unordered_map<std::string, DomainMetrics> domain_metrics_map;
    domain_counts.reserve(256);
    domain_metrics_map.reserve(256);
    
    for (const auto* tracker : trackers_) {
        if (!tracker) continue;
        
        auto tracker_stats = tracker->getStats();
        stats.total_active_connections += tracker_stats.active_connections;
        stats.total_connections_seen += tracker_stats.total_connections_seen;
        
        // Collect app distribution, protocol/IP-version flow counts, and bounded domain metrics
        tracker->forEach([&](const Connection& conn) {
            uint64_t pkts = conn.packets_in + conn.packets_out;
            uint64_t bytes = conn.bytes_in + conn.bytes_out;

            if (conn.tuple.src_ip.version == 6) {
                stats.ipv6_flows++;
            } else {
                stats.ipv4_flows++;
            }
            if (conn.tuple.protocol == 6) {
                stats.tcp_flows++;
            } else if (conn.tuple.protocol == 17) {
                stats.udp_flows++;
            }

            stats.app_distribution[conn.app_type]++;
            auto& app_m = stats.app_metrics[conn.app_type];
            app_m.flows++;
            app_m.packets += pkts;
            app_m.bytes += bytes;

            if (!conn.sni.empty()) {
                auto cnt_it = domain_counts.find(conn.sni);
                if (cnt_it != domain_counts.end() || domain_counts.size() < MAX_TRACKED_DOMAINS) {
                    domain_counts[conn.sni]++;
                    auto& dom_m = domain_metrics_map[conn.sni];
                    dom_m.domain = conn.sni;
                    if (dom_m.app == AppType::UNKNOWN || conn.app_type != AppType::UNKNOWN) {
                        dom_m.app = conn.app_type;
                    }
                    dom_m.flows++;
                    dom_m.packets += pkts;
                    dom_m.bytes += bytes;
                }
            }
        });
    }
    
    // Select top domains efficiently using partial_sort (capped at MAX_EMITTED_TOP_DOMAINS = 200)
    std::vector<std::pair<std::string, size_t>> domain_vec(
        domain_counts.begin(), domain_counts.end());
    size_t count = std::min(domain_vec.size(), static_cast<size_t>(20));
    if (count > 0) {
        std::partial_sort(domain_vec.begin(), domain_vec.begin() + count, domain_vec.end(),
                          [](const auto& a, const auto& b) { return a.second > b.second; });
    }
    stats.top_domains.assign(domain_vec.begin(), domain_vec.begin() + count);

    std::vector<DomainMetrics> dom_vec;
    dom_vec.reserve(domain_metrics_map.size());
    for (auto& kv : domain_metrics_map) {
        dom_vec.push_back(std::move(kv.second));
    }
    size_t top_dom_count = std::min(dom_vec.size(), MAX_EMITTED_TOP_DOMAINS);
    if (top_dom_count > 0) {
        std::partial_sort(dom_vec.begin(), dom_vec.begin() + top_dom_count, dom_vec.end(),
                          [](const DomainMetrics& a, const DomainMetrics& b) {
                              if (a.packets != b.packets) return a.packets > b.packets;
                              return a.flows > b.flows;
                          });
    }
    stats.top_domain_metrics.assign(dom_vec.begin(), dom_vec.begin() + top_dom_count);
    
    return stats;
}

std::string GlobalConnectionTable::generateReport() const {
    auto stats = getGlobalStats();
    
    std::ostringstream ss;
    ss << "\n╔══════════════════════════════════════════════════════════════╗\n";
    ss << "║               CONNECTION STATISTICS REPORT                    ║\n";
    ss << "╠══════════════════════════════════════════════════════════════╣\n";
    
    ss << "║ Active Connections:     " << std::setw(10) << stats.total_active_connections << "                          ║\n";
    ss << "║ Total Connections Seen: " << std::setw(10) << stats.total_connections_seen << "                          ║\n";
    
    ss << "╠══════════════════════════════════════════════════════════════╣\n";
    ss << "║                    APPLICATION BREAKDOWN                      ║\n";
    ss << "╠══════════════════════════════════════════════════════════════╣\n";
    
    // Calculate total for percentages
    size_t total = 0;
    for (const auto& pair : stats.app_distribution) {
        total += pair.second;
    }
    
    // Sort by count
    std::vector<std::pair<AppType, size_t>> sorted_apps(
        stats.app_distribution.begin(), stats.app_distribution.end());
    std::sort(sorted_apps.begin(), sorted_apps.end(),
              [](const auto& a, const auto& b) { return a.second > b.second; });
    
    for (const auto& pair : sorted_apps) {
        double pct = total > 0 ? (100.0 * pair.second / total) : 0;
        ss << "║ " << std::setw(20) << std::left << appTypeToString(pair.first)
           << std::setw(10) << std::right << pair.second
           << " (" << std::fixed << std::setprecision(1) << std::setw(5) << pct << "%)           ║\n";
    }
    
    if (!stats.top_domains.empty()) {
        ss << "╠══════════════════════════════════════════════════════════════╣\n";
        ss << "║                      TOP DOMAINS                             ║\n";
        ss << "╠══════════════════════════════════════════════════════════════╣\n";
        
        for (const auto& pair : stats.top_domains) {
            std::string domain = pair.first;
            if (domain.length() > 35) {
                domain = domain.substr(0, 32) + "...";
            }
            ss << "║ " << std::setw(40) << std::left << domain
               << std::setw(10) << std::right << pair.second << "           ║\n";
        }
    }
    
    ss << "╚══════════════════════════════════════════════════════════════╝\n";
    
    return ss.str();
}

} // namespace DPI

#ifndef CONNECTION_TRACKER_H
#define CONNECTION_TRACKER_H

#include "types.h"
#include <unordered_map>
#include <shared_mutex>
#include <mutex>
#include <list>
#include <vector>
#include <chrono>
#include <functional>

namespace DPI {

// ============================================================================
// Connection Tracker - Maintains flow table for all active connections
// ============================================================================
//
// Each FP thread has its own ConnectionTracker instance (no sharing needed
// since connections are consistently hashed to the same FP).
//
// Features:
// - Track connection state (NEW -> ESTABLISHED -> CLASSIFIED -> CLOSED)
// - Store classification results (app type, SNI)
// - Maintain per-flow statistics
// - Timeout inactive connections
// ============================================================================

class ConnectionTracker {
public:
    ConnectionTracker(int fp_id, size_t max_connections = 100000);
    
    // Get or create connection entry
    // Returns pointer to existing or newly created connection
    Connection* getOrCreateConnection(const FiveTuple& tuple);
    
    // Get existing connection (returns nullptr if not found)
    Connection* getConnection(const FiveTuple& tuple);
    
    struct FlowStateSnapshot {
        ConnectionState state = ConnectionState::NEW;
        AppType app_type = AppType::UNKNOWN;
        InspectionSource inspection_source = InspectionSource::NONE;
        std::string sni;
    };

    // Update connection counters (and TCP state when is_tcp is true) under mutex_
    FlowStateSnapshot updateConnectionAndTCPState(Connection* conn,
                                                  const FiveTuple& tuple,
                                                  size_t packet_size,
                                                  bool is_tcp,
                                                  uint8_t tcp_flags);

    // Update TCP connection state under mutex_
    void updateTCPState(Connection* conn, uint8_t tcp_flags);

    // Read a thread-safe snapshot of classification/blocking/lifecycle state
    FlowStateSnapshot getFlowState(const Connection* conn) const;

    // Update connection with new packet
    void updateConnection(Connection* conn, size_t packet_size, bool is_outbound);
    
    // Mark connection as classified
    void classifyConnection(Connection* conn,
                            AppType app,
                            const std::string& sni,
                            InspectionSource source = InspectionSource::NONE);
    
    // Mark connection as blocked
    void blockConnection(Connection* conn);
    
    // Mark connection as closed
    void closeConnection(const FiveTuple& tuple);
    
    // Remove timed-out connections
    // Returns number of connections removed
    size_t cleanupStale(std::chrono::seconds timeout = std::chrono::seconds(300));
    
    // Get all connections (for reporting)
    std::vector<Connection> getAllConnections() const;
    
    // Get active connection count
    size_t getActiveCount() const;
    
    // Get statistics
    struct TrackerStats {
        size_t active_connections;
        size_t total_connections_seen;
        size_t classified_connections;
        size_t blocked_connections;
    };
    
    TrackerStats getStats() const;
    
    // Clear all connections
    void clear();
    
    // Iteration callback for all connections
    void forEach(std::function<void(const Connection&)> callback) const;

private:
    int fp_id_;
    size_t max_connections_;
    
    // Intrusive O(1) LRU node: MRU at lru_list_.begin(), LRU at prev(lru_list_.end())
    struct LRUEntry {
        FiveTuple key;
        Connection conn;
    };
    std::list<LRUEntry> lru_list_;
    // Connection index keyed by canonical bidirectional FiveTuple
    std::unordered_map<FiveTuple, std::list<LRUEntry>::iterator, FiveTupleHash> connections_;
    mutable std::mutex mutex_;
    
    // Statistics
    size_t total_seen_ = 0;
    size_t classified_count_ = 0;
    size_t blocked_count_ = 0;
    
    // O(1) eviction of least-recently-used connection
    void evictOldest();

    // Caller must hold mutex_
    static void applyTCPStateLocked(Connection* conn, uint8_t tcp_flags);
};

// ============================================================================
// Global Connection Table - Aggregates stats from all FP trackers
// ============================================================================
class GlobalConnectionTable {
public:
    GlobalConnectionTable(size_t num_fps);
    
    // Register an FP's tracker
    void registerTracker(int fp_id, ConnectionTracker* tracker);
    
    // Get aggregated statistics
    struct AppMetrics {
        uint64_t flows = 0;
        uint64_t packets = 0;
        uint64_t bytes = 0;
    };

    struct DomainMetrics {
        std::string domain;
        AppType app = AppType::UNKNOWN;
        uint64_t flows = 0;
        uint64_t packets = 0;
        uint64_t bytes = 0;
    };

    struct GlobalStats {
        size_t total_active_connections;
        size_t total_connections_seen;
        size_t ipv4_flows = 0;
        size_t ipv6_flows = 0;
        size_t tcp_flows = 0;
        size_t udp_flows = 0;
        std::unordered_map<AppType, size_t> app_distribution;
        std::vector<std::pair<std::string, size_t>> top_domains;
        std::unordered_map<AppType, AppMetrics> app_metrics;
        std::vector<DomainMetrics> top_domain_metrics;
    };
    
    GlobalStats getGlobalStats() const;
    
    // Generate report
    std::string generateReport() const;

private:
    std::vector<ConnectionTracker*> trackers_;
    mutable std::shared_mutex mutex_;
};

} // namespace DPI

#endif // CONNECTION_TRACKER_H

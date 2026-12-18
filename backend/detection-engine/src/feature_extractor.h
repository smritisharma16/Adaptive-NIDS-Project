#ifndef FEATURE_EXTRACTOR_H
#define FEATURE_EXTRACTOR_H

#include "traffic_features.h"
#include <cstdint>
#include <vector>
#include <string>
#include <map>
#include <sstream>
#include <algorithm>
#include <cmath>
#include <set>

namespace FeatureExtractor {

// Raw packet/byte statistics (simulating PCAP-style input)
struct RawPacketStats {
    uint64_t packet_count;
    uint64_t byte_count;
    uint16_t src_port;
    uint16_t dst_port;
    uint8_t protocol;  // 6=TCP, 17=UDP, 1=ICMP
    std::string src_ip;
    std::string dst_ip;
    double timestamp_ms;  // arrival time
};

struct FlowStats {
    uint64_t packet_count = 0;
    uint64_t byte_count = 0;
    std::map<uint16_t, uint64_t> port_packet_counts;
    std::map<std::string, uint64_t> src_ip_counts;
    std::map<uint8_t, uint64_t> protocol_counts;
    uint64_t dst_port_reuse_count = 0;  // repeated connections to same port
    std::string recent_src_ip;
    uint64_t src_ip_reuse_count = 0;
    double first_timestamp = 0;
    double last_timestamp = 0;
};

// Feature extractor that computes all 8 traffic features from raw packet data
class FeatureExtractor {
private:
    FlowStats flow_stats_;
    double window_duration_ms_ = 1000.0;  // 1 second default
    double last_update_ms_ = 0.0;

    uint64_t prev_packet_count_ = 0;
    uint64_t prev_byte_count_ = 0;
    double prev_timestamp_ = 0.0;

public:
    explicit FeatureExtractor(double window_ms = 1000.0) : window_duration_ms_(window_ms) {}

    // Reset all statistics
    void reset() {
        flow_stats_ = FlowStats();
        last_update_ms_ = 0.0;
        prev_packet_count_ = 0;
        prev_byte_count_ = 0;
        prev_timestamp_ = 0.0;
    }

    // Add a packet flow/event to the extractor
    void addFlow(const RawPacketStats& stats) {
        flow_stats_.packet_count += stats.packet_count;
        flow_stats_.byte_count += stats.byte_count;

        flow_stats_.port_packet_counts[stats.dst_port] += stats.packet_count;
        flow_stats_.src_ip_counts[stats.src_ip] += stats.packet_count;
        flow_stats_.protocol_counts[stats.protocol]++;

        // Track port reuse (repeated connection attempts concept)
        if (stats.src_port == flow_stats_.recent_src_ip.empty() ? 0 :
            static_cast<uint16_t>(std::hash<std::string>{}(stats.src_ip) % 65536)) {
            flow_stats_.dst_port_reuse_count++;
        }
        flow_stats_.recent_src_ip = stats.src_ip;

        // Track source IP reuse
        if (!flow_stats_.src_ip_counts.empty()) {
            auto it = flow_stats_.src_ip_counts.find(stats.src_ip);
            if (it != flow_stats_.src_ip_counts.end()) {
                flow_stats_.src_ip_reuse_count = it->second;
            }
        }

        flow_stats_.first_timestamp = std::min(flow_stats_.first_timestamp, stats.timestamp_ms);
        flow_stats_.last_timestamp = std::max(flow_stats_.last_timestamp, stats.timestamp_ms);
    }

    // Add individual packet (for detailed analysis)
    void addPacket(uint16_t src_port, uint16_t dst_port, uint8_t protocol,
                   const std::string& src_ip, const std::string& dst_ip,
                   size_t bytes, double timestamp_ms) {
        RawPacketStats stats{1, bytes, src_port, dst_port, protocol, src_ip, dst_ip, timestamp_ms};
        addFlow(stats);
        updateRateCounters(stats);
    }

    void updateRateCounters(const RawPacketStats& stats) {
        if (prev_timestamp_ == 0.0) {
            prev_timestamp_ = stats.timestamp_ms;
            prev_packet_count_ = stats.packet_count;
            prev_byte_count_ = stats.byte_count;
        }
    }

    // Get time window duration in seconds
    double getWindowDurationSeconds() const {
        if (flow_stats_.last_timestamp > flow_stats_.first_timestamp) {
            return (flow_stats_.last_timestamp - flow_stats_.first_timestamp) / 1000.0;
        }
        return window_duration_ms_ / 1000.0;
    }

    // Feature 1: packet_rate - packets per second
    double computePacketRate() const {
        double duration = getWindowDurationSeconds();
        if (duration <= 0) duration = 0.001;  // protect against division by zero

        // Rate from previous window delta
        double delta_time = (last_update_ms_ - prev_timestamp_) / 1000.0;
        if (delta_time > 0) {
            return static_cast<double>(flow_stats_.packet_count - prev_packet_count_) / delta_time;
        }
        return static_cast<double>(flow_stats_.packet_count) / duration;
    }

    // Feature 2: connection_rate - unique destination ports per second (proxy for connections)
    double computeConnectionRate() const {
        double duration = getWindowDurationSeconds();
        if (duration <= 0) duration = 0.001;
        return static_cast<double>(flow_stats_.port_packet_counts.size()) / duration;
    }

    // Feature 3: destination_port_diversity - count of unique ports used
    double computePortDiversity() const {
        return static_cast<double>(flow_stats_.port_packet_counts.size());
    }

    // Feature 4: byte_rate - bytes per second
    double computeByteRate() const {
        double duration = getWindowDurationSeconds();
        if (duration <= 0) duration = 0.001;

        double delta_time = (last_update_ms_ - prev_timestamp_) / 1000.0;
        if (delta_time > 0) {
            return static_cast<double>(flow_stats_.byte_count - prev_byte_count_) / delta_time;
        }
        return static_cast<double>(flow_stats_.byte_count) / duration;
    }

    // Feature 5: source_ip_diversity - count of unique source IPs
    double computeSourceIpDiversity() const {
        return static_cast<double>(flow_stats_.src_ip_counts.size());
    }

    // Feature 6: repeated_connection_attempts - connections to same port from different source IPs
    double computeRepeatedConnectionAttempts() const {
        // Count ports with multiple source IPs (potential brute force)
        std::map<uint16_t, std::set<std::string>> port_sources;
        // This would require tracking per-port source IPs - using proxy metric
        double reuse_count = static_cast<double>(flow_stats_.dst_port_reuse_count);
        double unique_ports = static_cast<double>(flow_stats_.port_packet_counts.size());
        if (unique_ports > 0) {
            return reuse_count / unique_ports;
        }
        return reuse_count;
    }

    // Feature 7: avg_packet_size - average bytes per packet
    double computeAvgPacketSize() const {
        if (flow_stats_.packet_count == 0) return 0.0;
        return static_cast<double>(flow_stats_.byte_count) / flow_stats_.packet_count;
    }

    // Feature 8: protocol_distribution - number of distinct protocols seen
    double computeProtocolDistribution() const {
        return static_cast<double>(flow_stats_.protocol_counts.size());
    }

    // Extract all 8 features at once as TrafficFeatures object
    TrafficFeatures extractAll() const {
        return TrafficFeatures(
            computePacketRate(),
            computeConnectionRate(),
            computePortDiversity(),
            computeByteRate(),
            computeSourceIpDiversity(),
            computeRepeatedConnectionAttempts(),
            computeAvgPacketSize(),
            computeProtocolDistribution()
        );
    }

    // Extract all 8 features with values for testing/persistence
    std::map<std::string, double> extractAllWithNames() const {
        return {
            {"packet_rate", computePacketRate()},
            {"connection_rate", computeConnectionRate()},
            {"destination_port_diversity", computePortDiversity()},
            {"byte_rate", computeByteRate()},
            {"source_ip_diversity", computeSourceIpDiversity()},
            {"repeated_connection_attempts", computeRepeatedConnectionAttempts()},
            {"avg_packet_size", computeAvgPacketSize()},
            {"protocol_distribution", computeProtocolDistribution()}
        };
    }

    // Get current flow statistics summary
    std::string getStatsSummary() const {
        std::ostringstream oss;
        oss << "Packets: " << flow_stats_.packet_count
            << ", Bytes: " << flow_stats_.byte_count
            << ", Unique ports: " << flow_stats_.port_packet_counts.size()
            << ", Unique src IPs: " << flow_stats_.src_ip_counts.size()
            << ", Protocols: " << flow_stats_.protocol_counts.size();
        return oss.str();
    }

    // Getters for internal state
    uint64_t totalPackets() const { return flow_stats_.packet_count; }
    uint64_t totalBytes() const { return flow_stats_.byte_count; }
    size_t uniqueDestPorts() const { return flow_stats_.port_packet_counts.size(); }
    size_t uniqueSrcIps() const { return flow_stats_.src_ip_counts.size(); }
    size_t protocolTypes() const { return flow_stats_.protocol_counts.size(); }
};

} // namespace FeatureExtractor

#endif // FEATURE_EXTRACTOR_H
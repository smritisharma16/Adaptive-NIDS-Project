#ifndef TRAFFIC_FEATURES_H
#define TRAFFIC_FEATURES_H

#include <array>
#include <cmath>
#include <stdexcept>
#include <vector>
#include <string>

// Feature indices for array-based access
enum class FeatureIndex : size_t {
    PACKET_RATE = 0,
    CONNECTION_RATE = 1,
    PORT_DIVERSITY = 2,
    BYTE_RATE = 3,
    SOURCE_IP_DIVERSITY = 4,
    REPEATED_CONNECTION_ATTEMPTS = 5,
    AVG_PACKET_SIZE = 6,
    PROTOCOL_DISTRIBUTION = 7,
    COUNT = 8
};

struct TrafficFeatures {
private:
    std::array<double, 8> values_;
    std::array<bool, 8> present_;

public:
    static constexpr size_t NUM_FEATURES = 8;
    static constexpr size_t CORE_FEATURES = 3;

    // Default constructor for empty initialization
    TrafficFeatures()
        : values_{{0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0}},
          present_{{true, true, true, false, false, false, false, false}} {}

    // 3-feature constructor (legacy / core features only; extended features marked absent)
    TrafficFeatures(double packet_rate,
                    double connection_rate,
                    double port_diversity)
        : values_{{packet_rate, connection_rate, port_diversity, 0.0, 0.0, 0.0, 0.0, 0.0}},
          present_{{true, true, true, false, false, false, false, false}} {
        validate();
    }

    // Full 8-feature constructor
    TrafficFeatures(double packet_rate,
                    double connection_rate,
                    double port_diversity,
                    double byte_rate,
                    double source_ip_diversity,
                    double repeated_connection_attempts,
                    double avg_packet_size,
                    double protocol_distribution)
        : values_{{packet_rate, connection_rate, port_diversity, byte_rate,
                   source_ip_diversity, repeated_connection_attempts,
                   avg_packet_size, protocol_distribution}},
          present_{{true, true, true, true, true, true, true, true}} {
        validate();
    }

    // Explicit presence-aware constructor for partial extended observations
    TrafficFeatures(const std::array<double, 8>& values,
                    const std::array<bool, 8>& present)
        : values_(values),
          present_(present) {
        if (!present_[0] || !present_[1] || !present_[2]) {
            throw std::invalid_argument("Core features (packet_rate, connection_rate, port_diversity) are required");
        }
        for (size_t i = 0; i < NUM_FEATURES; i++) {
            if (!present_[i]) {
                values_[i] = 0.0;
            }
        }
        validate();
    }

    void validate() const {
        for (size_t i = 0; i < NUM_FEATURES; i++) {
            if (!present_[i]) {
                continue;
            }
            if (!std::isfinite(values_[i]) || values_[i] < 0) {
                throw std::invalid_argument(std::string(featureName(static_cast<FeatureIndex>(i))) +
                                            " must be finite and non-negative");
            }
        }
    }

    // Accessors
    double packetRate() const { return values_[0]; }
    double connectionRate() const { return values_[1]; }
    double portDiversity() const { return values_[2]; }
    double byteRate() const { return values_[3]; }
    double sourceIpDiversity() const { return values_[4]; }
    double repeatedConnectionAttempts() const { return values_[5]; }
    double avgPacketSize() const { return values_[6]; }
    double protocolDistribution() const { return values_[7]; }

    bool hasFeature(size_t idx) const {
        if (idx >= NUM_FEATURES) {
            throw std::out_of_range("Feature index out of range");
        }
        return present_[idx];
    }

    // Array-style access for iteration
    double operator[](FeatureIndex idx) const {
        size_t i = static_cast<size_t>(idx);
        if (i >= NUM_FEATURES) {
            throw std::out_of_range("Invalid feature index");
        }
        return values_[i];
    }

    double at(size_t idx) const {
        if (idx >= NUM_FEATURES) {
            throw std::out_of_range("Feature index out of range");
        }
        return values_[idx];
    }

    // Get feature name by index
    static const char* featureName(FeatureIndex idx) {
        switch (idx) {
            case FeatureIndex::PACKET_RATE: return "packet_rate";
            case FeatureIndex::CONNECTION_RATE: return "connection_rate";
            case FeatureIndex::PORT_DIVERSITY: return "port_diversity";
            case FeatureIndex::BYTE_RATE: return "byte_rate";
            case FeatureIndex::SOURCE_IP_DIVERSITY: return "source_ip_diversity";
            case FeatureIndex::REPEATED_CONNECTION_ATTEMPTS: return "repeated_connection_attempts";
            case FeatureIndex::AVG_PACKET_SIZE: return "avg_packet_size";
            case FeatureIndex::PROTOCOL_DISTRIBUTION: return "protocol_distribution";
            default: return "unknown";
        }
    }

    static std::string featureName(size_t idx) {
        if (idx >= NUM_FEATURES) {
            return "unknown";
        }
        return featureName(static_cast<FeatureIndex>(idx));
    }

    // All feature names as vector
    static std::vector<std::string> allFeatureNames() {
        return {
            "packet_rate",
            "connection_rate",
            "port_diversity",
            "byte_rate",
            "source_ip_diversity",
            "repeated_connection_attempts",
            "avg_packet_size",
            "protocol_distribution"
        };
    }
};

#endif

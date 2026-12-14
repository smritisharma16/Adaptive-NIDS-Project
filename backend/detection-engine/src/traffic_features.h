#ifndef TRAFFIC_FEATURES_H
#define TRAFFIC_FEATURES_H

#include <cmath>
#include <stdexcept>

struct TrafficFeatures {
private:
    const double packet_rate_;
    const double connection_rate_;
    const double port_diversity_;

public:
    TrafficFeatures(double packets, double connections, double ports)
        : packet_rate_(packets),
          connection_rate_(connections),
          port_diversity_(ports) {
        if (!std::isfinite(packet_rate_) || packet_rate_ < 0) {
            throw std::invalid_argument("packet_rate must be finite and non-negative");
        }
        if (!std::isfinite(connection_rate_) || connection_rate_ < 0) {
            throw std::invalid_argument("connection_rate must be finite and non-negative");
        }
        if (!std::isfinite(port_diversity_) || port_diversity_ < 0) {
            throw std::invalid_argument("port_diversity must be finite and non-negative");
        }
    }

    double packetRate() const { return packet_rate_; }
    double connectionRate() const { return connection_rate_; }
    double portDiversity() const { return port_diversity_; }
};

#endif
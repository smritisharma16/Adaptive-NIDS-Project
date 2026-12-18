#include "detector.h"
#include "traffic_features.h"
#include <iostream>
#include <iomanip>

static TrafficFeatures createSteadyState(double base) {
    return TrafficFeatures(
        base + 100.0,
        base + 50.0,
        base + 10.0,
        base + 5000.0,
        base + 20.0,
        base + 5.0,
        base + 500.0,
        base + 3.0
    );
}

int main() {
    AnomalyDetector detector(2.0);
    std::cout << std::fixed << std::setprecision(4);

    for (size_t i = 0; i < 10; i++) {
        TrafficFeatures features = createSteadyState(0);
        double mu[8] = {0};
        double sigma[8] = {0};

        for (int j = 0; j < 8; j++) {
            mu[j] = detector.baselineAt(j).mean();
            sigma[j] = detector.baselineAt(j).effectiveStandardDeviation(1.0);
        }

        std::cout << "\n=== Observation " << i << " ===" << std::endl;
        std::cout << "Features: " << features.at(0) << ", " << features.at(1) << ", " << features.at(2) << std::endl;
        for (int j = 0; j < 8; j++) {
            std::cout << "Feature " << j << ": mean=" << mu[j] << ", sigma=" << sigma[j]
                      << ", Tupper=" << (mu[j] + 2.0 * sigma[j])
                      << ", Tlower=" << (mu[j] - 2.0 * sigma[j]) << std::endl;
        }

        PreparedResult result = detector.process(features, ("evt-" + std::to_string(i)).c_str(), (std::to_string(i + 1)).c_str());
        std::cout << "After process: status = " << static_cast<int>(result.status)
                  << ", warmupCount = " << detector.getWarmupCount()
                  << ", max_z = " << result.max_z_score << std::endl;
    }
    return 0;
}
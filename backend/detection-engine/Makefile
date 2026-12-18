CXX = g++
CXXFLAGS = -std=c++14 -Wall -Wextra -O2 -Isrc

TESTS = test_features test_rolling_baseline test_detector test_integration test_protocol test_p0_integration test_simulator

# Engine executable
ENGINE = detection_engine

all: bin $(TESTS) $(ENGINE)

bin:
	mkdir -p bin

engine: src/engine.cpp src/detector.h src/traffic_features.h src/rolling_baseline.h
	$(CXX) $(CXXFLAGS) -o bin/$@ src/engine.cpp

test_features: tests/test_features.cpp
	$(CXX) $(CXXFLAGS) -o tests/$@.exe $<

test_rolling_baseline: tests/test_rolling_baseline.cpp
	$(CXX) $(CXXFLAGS) -o tests/$@.exe $<

test_detector: tests/test_detector.cpp src/detector.h
	$(CXX) $(CXXFLAGS) -o tests/$@.exe $<

test_integration: tests/test_integration.cpp src/detector.h
	$(CXX) $(CXXFLAGS) -o tests/$@.exe $<

test_protocol: tests/test_protocol.cpp
	$(CXX) $(CXXFLAGS) -o tests/$@.exe $<

test_p0_integration: tests/test_p0_integration.cpp src/detector.h
	$(CXX) $(CXXFLAGS) -o tests/$@.exe $<

test_simulator: tests/test_simulator.cpp src/traffic_simulator.h src/traffic_features.h src/detector.h
	$(CXX) $(CXXFLAGS) -o tests/$@.exe $<

test: all
	./tests/test_features.exe
	./tests/test_rolling_baseline.exe
	./tests/test_detector.exe
	./tests/test_integration.exe
	./tests/test_protocol.exe
	./tests/test_p0_integration.exe
	./tests/test_simulator.exe

engine-run: all
	./bin/detection_engine

clean:
	rm -f tests/*.exe
	rm -rf bin

.PHONY: all test clean engine-run bin

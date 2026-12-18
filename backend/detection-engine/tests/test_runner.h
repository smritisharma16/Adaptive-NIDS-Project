#ifndef TEST_RUNNER_H
#define TEST_RUNNER_H

#include <iostream>
#include <cmath>

class TestRunner {
private:
    int passed;
    int failed;

public:
    TestRunner() : passed(0), failed(0) {}

    void ASSERT_EQ(const char* description, int expected, int actual) {
        if (expected != actual) {
            std::cerr << "FAIL: " << description << " - Expected " << expected << ", got " << actual << std::endl;
            failed++;
        } else {
            passed++;
        }
    }

    void ASSERT_NEAR(const char* description, double expected, double actual, double tolerance = 0.001) {
        if (std::abs(expected - actual) > tolerance) {
            std::cerr << "FAIL: " << description << " - Expected " << expected << ", got " << actual << " (diff > " << tolerance << ")" << std::endl;
            failed++;
        } else {
            passed++;
        }
    }

    void ASSERT_THROW(const char* description, auto expected) {
        try {
            expected();
            std::cerr << "FAIL: " << description << " - Expected exception but none was thrown" << std::endl;
            failed++;
        } catch (const std::invalid_argument& e) {
            passed++;
        } catch (...) {
            std::cerr << "FAIL: " << description << " - Expected std::invalid_argument but got other exception" << std::endl;
            failed++;
        }
    }

    void ASSERT_TRUE(const char* description, bool condition) {
        if (!condition) {
            std::cerr << "FAIL: " << description << " - Expected true, got false" << std::endl;
            failed++;
        } else {
            passed++;
        }
    }

    void ASSERT_FALSE(const char* description, bool condition) {
        if (condition) {
            std::cerr << "FAIL: " << description << " - Expected false, got true" << std::endl;
            failed++;
        } else {
            passed++;
        }
    }

    int result() const {
        return failed == 0 ? 0 : 1;
    }

    void printResult() const {
        std::cout << "Test Results: " << passed << " passed, " << failed << " failed" << std::endl;
    }

    void summary() const {
        std::cout << "Summary: " << passed << " tests passed, " << failed << " tests failed" << std::endl;
    }
};

#endif
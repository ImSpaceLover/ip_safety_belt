// Minimal dependency-free test harness.
#pragma once

#include <functional>
#include <iostream>
#include <sstream>
#include <string>
#include <vector>

namespace isbtest {

struct TestCase {
    const char* name;
    std::function<void()> fn;
};

inline std::vector<TestCase>& registry() {
    static std::vector<TestCase> r;
    return r;
}

struct Registrar {
    Registrar(const char* name, std::function<void()> fn) { registry().push_back({name, std::move(fn)}); }
};

inline int& failures() {
    static int f = 0;
    return f;
}

inline void report(const char* file, int line, const std::string& what) {
    ++failures();
    std::cerr << "  FAILED " << file << ":" << line << ": " << what << "\n";
}

}  // namespace isbtest

#define ISB_CAT2(a, b) a##b
#define ISB_CAT(a, b) ISB_CAT2(a, b)
#define TEST(name)                                                                     \
    static void name();                                                                \
    static ::isbtest::Registrar ISB_CAT(registrar_, name)(#name, &name);               \
    static void name()

#define CHECK(cond)                                                        \
    do {                                                                   \
        if (!(cond)) ::isbtest::report(__FILE__, __LINE__, "CHECK(" #cond ")"); \
    } while (0)

#define CHECK_EQ(a, b)                                                                              \
    do {                                                                                            \
        const auto va_ = (a);                                                                           \
        const auto vb_ = (b);                                                                           \
        if (!(va_ == vb_)) {                                                                        \
            std::ostringstream os_;                                                                 \
            os_ << "CHECK_EQ(" #a ", " #b ") got [" << va_ << "] vs [" << vb_ << "]";               \
            ::isbtest::report(__FILE__, __LINE__, os_.str());                                       \
        }                                                                                           \
    } while (0)

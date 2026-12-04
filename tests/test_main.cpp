#include "test_framework.hpp"

int main() {
    int failed_tests = 0;
    for (const auto& t : ipsbtest::registry()) {
        int before = ipsbtest::failures();
        t.fn();
        bool ok = ipsbtest::failures() == before;
        if (!ok) ++failed_tests;
        std::cout << (ok ? "[ OK ] " : "[FAIL] ") << t.name << "\n";
    }
    std::cout << "\n" << ipsbtest::registry().size() - static_cast<std::size_t>(failed_tests) << "/"
              << ipsbtest::registry().size() << " tests passed\n";
    return failed_tests == 0 ? 0 : 1;
}

#include "test_framework.hpp"

int main() {
    int failed_tests = 0;
    for (const auto& t : isbtest::registry()) {
        int before = isbtest::failures();
        t.fn();
        bool ok = isbtest::failures() == before;
        if (!ok) ++failed_tests;
        std::cout << (ok ? "[ OK ] " : "[FAIL] ") << t.name << "\n";
    }
    std::cout << "\n" << isbtest::registry().size() - static_cast<std::size_t>(failed_tests) << "/"
              << isbtest::registry().size() << " tests passed\n";
    return failed_tests == 0 ? 0 : 1;
}

#include <cstdio>
#include <string>
#include <vector>
#include <stdexcept>
#include <thread>
#include <mutex>
#include <memory>
struct Guard { const char *n; ~Guard() { std::printf("dtor %s\n", n); } };
static int depth(int n) { Guard g{"frame"}; if (n == 0) throw std::runtime_error("deep throw"); return depth(n - 1) + 1; }
int main() {
    std::vector<std::string> v; for (int i = 0; i < 5; i++) v.push_back("item" + std::to_string(i));
    std::printf("vector: %s .. %s (%zu)\n", v.front().c_str(), v.back().c_str(), v.size());
    try { depth(3); } catch (const std::exception &e) { std::printf("caught: %s\n", e.what()); }
    try { throw 42; } catch (int x) { std::printf("caught int %d\n", x); }
    std::mutex m; int total = 0; std::vector<std::thread> ts;
    for (int i = 0; i < 4; i++) ts.emplace_back([&, i] { for (int k = 0; k < 1000; k++) { std::lock_guard<std::mutex> l(m); total += 1; } });
    for (auto &t : ts) t.join();
    std::printf("std::thread total=%d\n", total);
    auto p = std::make_shared<std::string>("shared"); std::printf("%s %ld\n", p->c_str(), p.use_count());
    std::printf("CXX OK\n");
    return 0;
}

#include <cstdio>
#include <string>
#include <vector>
#include <stdexcept>
#include <thread>
#include <mutex>
#include <memory>
#include <malloc.h>
#include <windows.h>
struct Guard { const char *n; ~Guard() { std::printf("dtor %s\n", n); } };
static int depth(int n) { Guard g{"frame"}; if (n == 0) throw std::runtime_error("deep throw"); return depth(n - 1) + 1; }
/* the first throw of a new thread, at every offset inside a stack page */
static __attribute__((noinline)) int throw_at(int i) { volatile char *a = (char *)_alloca(16 + i * 64); a[0] = 1; try { depth(1); } catch (const std::exception &) { return a[0]; } return 0; }
/* how often Titania walked its own frames for an exception (x64): a throw with no API in between needs none */
static unsigned walks() { auto f = (DWORD (WINAPI *)(void *, void *, DWORD))(void *)GetProcAddress(GetModuleHandleA("kernel32"), "TitaniaSehGuardTest"); return sizeof(void *) == 8 && f ? f(NULL, NULL, 0x7E570003) : 0; }
static int cheap_throws() { unsigned w = walks(); int n = 0; for (int i = 0; i < 4; i++) try { throw i; } catch (int) { n++; } return n == 4 && walks() == w; }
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
    if (!cheap_throws()) { std::printf("FAIL: a throw walks the frames of the runtime\n"); return 1; }
    std::fflush(stdout);
    int caught = 0;
    for (int i = 0; i < 64; i++) std::thread([&, i] { caught += throw_at(i); }).join();
    if (caught != 64) { std::printf("FAIL: %d of 64 first throws caught\n", caught); return 1; }
    std::printf("CXX OK\n");
    return 0;
}

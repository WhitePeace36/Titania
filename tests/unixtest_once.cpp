/* A host library with its own static libstdc++, as EOS Easy Anti-Cheat's Linux module: tests/unixtest_once.map exports
 * __once_proxy and the __cxa_* functions but not the __once_call it reads. Its std::call_once called address 0 when
 * the host libstdc++ was in the runtime's global symbol scope, whose __once_proxy took the place of its own
 * (BattleBit Remastered: the game died at its first dlopen after the module was loaded; src/hostlibs.cpp). */
#include <mutex>
static std::once_flag flag;
static int value;
extern "C" int lib_once(void) { std::call_once(flag, [] { value = 42; }); return value; }

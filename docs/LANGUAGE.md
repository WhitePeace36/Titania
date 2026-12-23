# Language: a C++20 subset

**Decision: C++20, used as a disciplined subset** (`-std=gnu++20 -fno-exceptions -fno-rtti`).
Why not C:
- Most of the API games need is COM (audio, input, Media Foundation, WMI, shell). A C++ class
  with only `ms_abi` virtual methods is exactly a COM vtable (vptr at offset 0, methods in
  declaration order; mingw-w64 g++ and DXVK rely on the same). `src/audio.cpp` implements its interfaces without vtable boilerplate; `tests/audio.c` calls them through the SDK's C
  `lpVtbl` macros, which checks the binary compatibility.
- RAII (`tt::ScopedLock`, `tt::Ref<T>`, `tt::U8`/`tt::U16`) removes the leaked-lock and
  leaked-string bugs that every early return risked in the C version.
- A/W pairs become one adapter line per function; containers (`std::vector`,
  `std::unordered_map`, `std::u16string` = UTF-16) replace hand-rolled arrays.

Rejected: staying in C (COM-heavy work several times larger, as in Wine); Rust (the runtime is
FFI throughout: guest pointers, futex words in guest memory, register-level SEH, hand-built
vtables, so most of it would be `unsafe`).

## Rules

| Risk | Rule |
|---|---|
| C++ exceptions cannot unwind through PE frames | `-fno-exceptions -fno-rtti`. SEH is the only unwinding model that crosses the ABI. |
| Static-initialization order | Exports register through constant tables (`TT_EXPORTS`) and constructor functions that only link nodes into lists. Nothing reads another TU's globals during startup. |
| Signal handlers must be async-signal-safe | The fault handler stays plain code: no allocation, no locks, no STL. |
| Function-local statics race on first use | Thread-safe statics  (never `-fno-threadsafe-statics`): the inline check is one byte load; `src/cxa_guard.cpp` provides the guard (futex, aborts with a message on a recursive initialisation instead of hanging). A cached value is the static's initialiser, not a later assignment. Signal handlers and what they call use only constant-initialised statics. |
| Every function PE code calls uses the Microsoft ABI | `WINAPI` (`ms_abi` on x86-64, `stdcall` on i386) on free functions and COM virtual methods. Lambdas are never exported (they cannot carry the attribute reliably). |
| Hidden costs in hot paths | Futex primitives stay hand-written. STL only for bookkeeping, never inside `EnterCriticalSection` or a Vulkan thunk. The ms_abi/SysV spill rule ([arch/process.md](arch/process.md)) applies. |
| C libraries | libwayland, xkbcommon, Vulkan and PipeWire headers are C with `extern "C"`; generated Wayland glue stays C; symbols referenced from assembly are `extern "C"`. |

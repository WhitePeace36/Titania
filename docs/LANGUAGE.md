# C or C++ for Titania?

**Decision: C++20, used as a disciplined subset.** The argument for C++ is strong for this
particular project. The reasons are concrete, and so are the rules that keep it safe.

## Why C++ fits a Windows compatibility runtime

1. **Most of the Windows API surface that games still need is COM.** Audio (MMDevAPI,
   WASAPI, XAudio2), input (DirectInput, Windows.Gaming.Input), media (Media Foundation),
   WMI, DXGI-adjacent factories and shell interfaces are all COM objects: a vtable pointer
   followed by ms_abi methods in declaration order. A C++ class with only virtual methods
   produces exactly that vtable (Itanium ABI puts the vptr at offset 0 and the methods in
   declaration order; mingw-w64's g++ and therefore DXVK rely on the same fact). With
   `__attribute__((ms_abi))` on the virtual methods, a COM server becomes an ordinary
   class. In C you write the vtable structs, the casts and the `This->lpVtbl->` plumbing by
   hand, which is what Wine does with macros, for thousands of interfaces.
2. **RAII removes a whole class of bugs that the C version already had.** The C code was
   full of `lock(); ... if (err) { unlock(); return; } ... unlock();`, `char *s = w2u(x);
   ... free(s);` and handle `get()/release()` pairs. Every early return was a potential leak
   or a lock left held. Scoped locks, a ref-counted handle pointer and owning string
   converters make those mistakes impossible rather than merely unlikely.
3. **Half of Win32 comes in A/W pairs.** Templates and small adapters turn "convert
   arguments, call the W version, convert results back" into one line per function
   instead of a copy of the body.
4. **Data structures.** Handle tables, window lists, the registry tree, timers and
   device lists want real containers. `std::vector`, `std::unordered_map` and
   `std::u16string` (exactly UTF-16, like `WCHAR`) replace hand-rolled arrays and `realloc`.
5. **Ecosystem.** DXVK, gamescope and KWin are C++; VKD3D-Proton and Mesa are C. Wine is C
   for historical and portability reasons, which do not apply to a new Linux-only runtime.

## What C++ costs here, and the rules that contain it

| Risk | Rule |
|---|---|
| C++ exceptions cannot unwind through PE frames (they would need SEH, and PE code cannot catch them) | Built with `-fno-exceptions -fno-rtti`. SEH is the only unwinding model that crosses the ABI. |
| Static-initialization order | Exports register through `constinit`/`inline` tables and constructor functions that only link nodes into lists. Nothing reads another TU's globals during startup. |
| Signal handlers must be async-signal-safe | The fault handler stays plain code: no allocation, no locks, no STL. |
| Every function PE code calls must use the Microsoft ABI | `TT_WINAPI` (`__attribute__((ms_abi))`) on free functions and on COM virtual methods. Lambdas are never exported (they cannot carry the attribute reliably). |
| Hidden costs in hot paths | Futex-based primitives stay hand-written. STL containers are used for bookkeeping, never inside `EnterCriticalSection` or a Vulkan thunk. The ms_abi/SysV spill rule from ARCHITECTURE.md §2 still applies. |
| Compile time and binary size | Acceptable: a few seconds for a full build, and about 10% larger. |
| Interop with C libraries | libwayland, xkbcommon, Vulkan and libpulse headers are C and include `extern "C"`. Generated Wayland protocol glue stays C. Symbols referenced from assembly are `extern "C"`. |

## Alternatives considered

- **Stay in C.** Viable (Wine proves it), but the COM-heavy work ahead (audio, input,
  media) would be several times larger and the resource-management bugs would keep
  coming back.
- **Rust.** Memory safety is attractive, and `extern "win64"` covers the calling
  convention. But a runtime like this is FFI from top to bottom: raw guest pointers,
  in-place futex words on guest memory, register-level SEH and hand-built vtables. Most of
  the code would be `unsafe`, and the C headers (Wayland, Vulkan, PipeWire) need binding
  generation. The safety payoff is small for the cost.

## How the port was done

1. Every `src/*.c` became `src/*.cpp`, compiled with `-std=gnu++20 -fno-exceptions
   -fno-rtti`, with identical behaviour, and the test suite was kept green.
2. Core idioms were introduced where they remove real risk: `tt::ScopedLock`,
   `tt::Ref<T>` for kernel objects, the `tt::U8`/`tt::U16` string converters, and
   registry, sockets and audio written as C++ classes.
3. New subsystems (registry, Winsock, MMDevAPI audio, XInput) were written in C++ from the
   start. The COM classes are plain C++ classes with ms_abi virtual methods.

In practice, `src/audio.cpp` implements eleven COM interfaces (enumerator, device,
property store, `IAudioClient3`, render client, clock, two volume interfaces, session
control, ...) with no vtable boilerplate at all. `tests/audio.c` calls them from C through
mingw-w64's SDK headers (`COBJMACROS`, `This->lpVtbl->...`), which checks the claim in
point 1 directly: the C++ objects are binary-compatible COM objects.

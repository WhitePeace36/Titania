/*
 * Direct system calls: Windows programs that make system calls themselves (review G5).
 *
 * Games, launchers and DRM (Red Dead Redemption 2 and its launcher, Detroit: Become Human, Arxan- and
 * Denuvo-protected code) execute the x86-64 "syscall" instruction with Windows' system call numbers instead of
 * calling ntdll, read the numbers out of ntdll's Nt* stubs, copy a stub and run the copy, or jump to the
 * "syscall" inside ntdll's stub ("indirect" system calls). Without help the instruction is a Linux system call
 * with a wrong number. Three parts, all here (docs/arch/process.md "Direct system calls"):
 *
 *  - Syscall User Dispatch (Linux 5.11, prctl PR_SET_SYSCALL_USER_DISPATCH) on every thread that runs Windows
 *    code (thread_bind: the main thread, CreateThread, the thread pool, host threads that get a TEB). A system
 *    call made from outside the one address range the kernel lets through raises SIGSYS while the thread's
 *    selector byte says BLOCK. The range is libc's code: nearly every system call of the runtime and of the host
 *    libraries comes from there (Titania's own code makes none itself), so it costs the runtime nothing but the
 *    kernel's check (measured +3-11 ns per Linux system call), and no builtin entry or return flips the selector:
 *    it says BLOCK for the thread's whole life. The handler tells the two other kinds apart by the address:
 *      * host code is an ELF object ld.so loaded or the vDSO; anything else is the program's (a PE module, a
 *        builtin's image, any memory it runs code from): a Windows system call.
 *        The thread leaves the handler into tt_sud_nt_entry, which calls the builtin Nt function of that number
 *        with the Windows x64 convention (r10 = rcx, rdx, r8, r9, stack arguments as the stub's caller left them)
 *        and continues after the instruction with the NTSTATUS in rax, as Windows' kernel does;
 *      * host code that made its own system call (ld.so while it loads a library, the vDSO's fallback, a host
 *        library's inline system call): tt_sud_host_entry repeats it with the selector at ALLOW for that one
 *        instruction. About 0.7 us instead of 0.2 (steady state of a D3D11 game: none). Not with a clocksource the
 *        vDSO cannot read (hpet, acpi_pm): every clock read is then a fallback, QueryPerformanceCounter included.
 *        The selector follows the PC: a thread moved out of that window (SetThreadContext, NtContinue, exit)
 *        gets BLOCK again (tt_syscall_pc_set), and SuspendThread stops there only on the call itself.
 *    The handler only rewrites registers (async-signal-safe); the call itself runs on the thread's stack after
 *    the signal returned, like a call the program made, with the program's signal mask.
 *  - Stubs: ntdll's Nt and Zw exports (x86-64) are Windows' stubs at 32-byte steps, in number order:
 *      00 4C 8B D1                   mov r10, rcx
 *      03 B8 nn nn 00 00             mov eax, <number>
 *      08 F6 04 25 08 03 FE 7F 01    test byte ptr [0x7FFE0308], 1     (KUSER_SHARED_DATA.SystemCall)
 *      10 75 03                      jne 0x15
 *      12 0F 05                      syscall
 *      14 C3                         ret
 *      15 EB 01                      jmp 0x18                          (Windows: int 0x2e)
 *      17 C3                         ret
 *      18 FF 24 25 <0x7FFE1000+8n>   jmp qword ptr [0x7FFE1000 + 8 * number]
 *      1F C3                         ret
 *    SystemCall is 1, as under Wine (whose stubs these follow), so a call takes the jne and jumps through the
 *    table page at 0x7FFE1000 (in KUSER_SHARED_DATA's 64 KiB) straight into the builtin: two extra jumps, no
 *    signal. The bytes up to 0x15 are Windows', where anti-tamper code reads the number and looks for the
 *    "syscall; ret"; every jump is absolute, so a copied stub runs the same way, and an indirect system call
 *    (a jump to stub + 0x12) takes the SIGSYS path. "int 0x2e" in the program's code is a system call too
 *    (seh.cpp's fault handler sends it to tt_sud_nt_entry).
 *  - The table: syscall_table.inc, Windows 10 2004-22H2's numbers (Titania reports 10.0.19045) with the argument
 *    counts; a number Titania does not implement answers STATUS_NOT_IMPLEMENTED (logged once), an unknown
 *    number STATUS_INVALID_SYSTEM_SERVICE, as on Windows. The second service table (win32k, bit 12): win32u.dll's
 *    stubs and numbers (win32u_table.inc), the same bytes and table page.
 *
 * Stubs exist for every number with a name (Windows has them all): unimplemented ones answer STATUS_NOT_IMPLEMENTED.
 * Without Syscall User Dispatch (Linux before 5.11, TITANIA_SYSCALL_DISPATCH=0, the EOS anti-cheat bootstrapper,
 * which makes Linux system calls of its own) the stubs still serve every call; only a "syscall" the program
 * executes itself runs as a Linux system call, as before (one log line under TITANIA_DEBUG).
 * 32-bit programs: WOW64's "call fs:[0xC0]" (TEB->WOW32Reserved, Wow64Transition) goes to tt_wow64_transition
 * with the same table (their numbers are the 64-bit kernel's). 32-bit ntdll keeps plain exports.
 */
#include "titania.h"
#include <dlfcn.h>
#include <elf.h>
#include <link.h>
#include <pthread.h>
#include <setjmp.h>
#include <signal.h>
#include <stdlib.h>
#include <sys/mman.h>
#include <sys/auxv.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <ucontext.h>
#include <unistd.h>

#ifndef PR_SET_SYSCALL_USER_DISPATCH
#define PR_SET_SYSCALL_USER_DISPATCH 59
#define PR_SYS_DISPATCH_OFF 0
#define PR_SYS_DISPATCH_ON 1
#endif
#ifndef SYS_USER_DISPATCH
#define SYS_USER_DISPATCH 2   /* si_code of a SIGSYS from Syscall User Dispatch */
#endif

namespace {
struct sc_entry { uint16_t num; int8_t nargs; bool stub; const char *name; };
constexpr sc_entry sc_list[] = {
#define TT_SYSCALL(n, name, a) { n, a, true, #name },
#define TT_SYSCALL_NOSTUB(n, name, a) { n, a, false, #name },
#include "syscall_table.inc"
#undef TT_SYSCALL
#undef TT_SYSCALL_NOSTUB
};
constexpr unsigned NSYS = sizeof sc_list / sizeof sc_list[0];
constexpr bool numbered_in_order()
{
    for (unsigned i = 0; i < NSYS; i++) if (sc_list[i].num != i) return false;
    return true;
}
static_assert(numbered_in_order(), "syscall_table.inc: one line per number, in order, from 0");
static_assert(NSYS * 8 <= 0x1000, "the table page holds one pointer per number");
constexpr NTSTATUS ST_NOT_IMPLEMENTED = (NTSTATUS)0xC0000002;
/* win32u.dll's system calls (the win32k table, bit 12): numbers W32_BASE + index, names in C order */
struct w32_entry { int8_t nargs; const char *name; };
constexpr w32_entry w32_list[] = {
#define TT_WIN32U(name, a) { a, #name },
#include "win32u_table.inc"
#undef TT_WIN32U
};
constexpr unsigned NW32 = sizeof w32_list / sizeof w32_list[0], W32_BASE = 0x1000;
constexpr int cstr_cmp(const char *a, const char *b) { while (*a && *a == *b) { a++; b++; } return (unsigned char)*a - (unsigned char)*b; }
constexpr bool w32_sorted()
{
    for (unsigned i = 1; i < NW32; i++) if (cstr_cmp(w32_list[i - 1].name, w32_list[i].name) >= 0) return false;
    return true;
}
static_assert(w32_sorted(), "win32u_table.inc: names in C order, each once");
static_assert(NW32 < 0x1000, "the win32k table's numbers are W32_BASE + 0..0xFFF");
constexpr int w32_max_nargs()
{
    int m = 0;
    for (unsigned i = 0; i < NW32; i++) if (w32_list[i].nargs > m) m = w32_list[i].nargs;
    return m;
}
static_assert(w32_max_nargs() <= 17, "i386 unimplemented win32u thunks cover every known argument count");
}

/* the dispatch table (tt_sud_nt_entry, tt_wow64_transition): the builtin of each number, NULL where there is none */
extern "C" {
__attribute__((visibility("hidden"))) void *tt_nt_syscall_fn[NSYS];
__attribute__((visibility("hidden"))) uint8_t tt_nt_syscall_nargs[NSYS];
__attribute__((visibility("hidden"))) extern const uint32_t tt_nt_syscall_count;
const uint32_t tt_nt_syscall_count = NSYS;
}
/* the same for win32u's numbers (index = number - W32_BASE; the SUD entry indexes from W32_BASE, so its count is the end) */
extern "C" {
__attribute__((visibility("hidden"))) void *tt_w32_syscall_fn[NW32];
__attribute__((visibility("hidden"))) uint8_t tt_w32_syscall_nargs[NW32];
__attribute__((visibility("hidden"))) extern const uint32_t tt_w32_syscall_end;
const uint32_t tt_w32_syscall_end = W32_BASE + NW32;
}
static uint16_t by_name[NSYS];   /* sc_list indices sorted by name (tt_syscall_stub_index: no locks, no allocation) */
static bool table_ready;

/* Most win32k calls return HWND, BOOL, HDC, DWORD_PTR or int where 0 means failure; only specific NTSTATUS-returning
 * families (D3DKMT, DXGK, DComposition/Composition/Compositor, FlipObject, TokenManager, RIM/MIT/Moderncore/KST,
 * NtUserBuild*List, NtUserGetPointerInfoList) return an NTSTATUS. Returning 0xC0000002 from NtUser* calls would look
 * like a valid HWND/TRUE/pointer to callers (review 271 H1). */
static bool w32_returns_ntstatus(const char *name)
{
    if (!strncmp(name, "NtUser", 6))
        return !strncmp(name, "NtUserBuild", 11) || !strcmp(name, "NtUserGetPointerInfoList");
    if (!strncmp(name, "NtGdi", 5))
        return !strncmp(name, "NtGdiDdDDI", 10);
    return !strncmp(name, "NtDComposition", 14) || !strncmp(name, "NtComposition", 13) ||
           !strncmp(name, "NtCompositor", 12) || strstr(name, "Composition") != nullptr ||
           !strncmp(name, "NtDxgk", 6) || !strncmp(name, "NtFlipObject", 12) ||
           !strncmp(name, "NtTokenManager", 14) || !strncmp(name, "NtRIM", 5) ||
           !strncmp(name, "NtMIT", 5) || !strncmp(name, "NtModerncore", 12) || !strncmp(name, "NtKST", 5);
}

/* a number without a builtin: STATUS_NOT_IMPLEMENTED for ntdll and NTSTATUS-returning win32k families, 0 for other
 * win32k calls; logged once per number */
extern "C" __attribute__((visibility("hidden"))) WINAPI ULONG_PTR tt_syscall_unimplemented(ULONG num)
{
    static uint64_t seen[(NSYS + 63) / 64], seen_w32[(NW32 + 63) / 64];
    uint64_t *bits = num < NSYS ? seen : seen_w32;
    unsigned i = num < NSYS ? num : num - W32_BASE;
    if ((num < NSYS || (num >= W32_BASE && i < NW32)) && !(__atomic_fetch_or(&bits[i / 64], 1ull << (i % 64), __ATOMIC_RELAXED) & (1ull << (i % 64))))
        tt_log("fixme: system call %#x (%s) is not implemented\n", num, num < NSYS ? sc_list[i].name : w32_list[i].name);
    if (num >= W32_BASE && i < NW32 && !w32_returns_ntstatus(w32_list[i].name))
        return 0;
    return (ULONG)ST_NOT_IMPLEMENTED;
}

/* win32u's calls that a user32 or gdi32 builtin serves directly: same argument count and types on both x64 and i386
 * (Windows 10's NtUserGetThreadDesktop takes 1 arg, matching GetThreadDesktop; NtGdiCreateSolidBrush takes 2 args and
 * NtUserSetMenu takes 3 args, so both go through adapters below). Calls whose real Windows 10 win32u signature or
 * return type differs from user32 (NtUserCallNextHookEx, NtUserDrawIconEx, NtUserGetKeyboardLayoutName,
 * NtUserMapVirtualKeyEx, NtUserPostQuitMessage, NtUserQueryDisplayConfig, NtUserSetSysColors, NtUserVkKeyScanEx) are
 * intentionally NOT aliased here. Other unimplemented calls answer 0 (or STATUS_NOT_IMPLEMENTED for NTSTATUS families). */
static const struct { const char *nt, *dll, *fn; } w32_forward[] = {
    { "NtUserActivateKeyboardLayout", "user32", "ActivateKeyboardLayout" },
    { "NtUserAddClipboardFormatListener", "user32", "AddClipboardFormatListener" },
    { "NtUserAttachThreadInput", "user32", "AttachThreadInput" }, { "NtUserBeginDeferWindowPos", "user32", "BeginDeferWindowPos" },
    { "NtUserBeginPaint", "user32", "BeginPaint" }, { "NtUserChangeClipboardChain", "user32", "ChangeClipboardChain" },
    { "NtUserCheckMenuItem", "user32", "CheckMenuItem" }, { "NtUserClipCursor", "user32", "ClipCursor" },
    { "NtUserCloseClipboard", "user32", "CloseClipboard" }, { "NtUserCloseDesktop", "user32", "CloseDesktop" },
    { "NtUserCloseWindowStation", "user32", "CloseWindowStation" },
    { "NtUserCopyAcceleratorTable", "user32", "CopyAcceleratorTableW" },
    { "NtUserCountClipboardFormats", "user32", "CountClipboardFormats" },
    { "NtUserCreateAcceleratorTable", "user32", "CreateAcceleratorTableW" }, { "NtUserCreateCaret", "user32", "CreateCaret" },
    { "NtUserCreateMenu", "user32", "CreateMenu" }, { "NtUserCreatePopupMenu", "user32", "CreatePopupMenu" },
    { "NtUserDeleteMenu", "user32", "DeleteMenu" }, { "NtUserDestroyAcceleratorTable", "user32", "DestroyAcceleratorTable" },
    { "NtUserDestroyCaret", "user32", "DestroyCaret" }, { "NtUserDestroyMenu", "user32", "DestroyMenu" },
    { "NtUserDestroyWindow", "user32", "DestroyWindow" }, { "NtUserDrawMenuBar", "user32", "DrawMenuBar" },
    { "NtUserEmptyClipboard", "user32", "EmptyClipboard" }, { "NtUserEnableMenuItem", "user32", "EnableMenuItem" },
    { "NtUserEnableMouseInPointer", "user32", "EnableMouseInPointer" },
    { "NtUserEnableScrollBar", "user32", "EnableScrollBar" }, { "NtUserEnableWindow", "user32", "EnableWindow" },
    { "NtUserEndMenu", "user32", "EndMenu" }, { "NtUserEndPaint", "user32", "EndPaint" },
    { "NtUserEnumClipboardFormats", "user32", "EnumClipboardFormats" },
    { "NtUserEnumDisplayMonitors", "user32", "EnumDisplayMonitors" }, { "NtUserFlashWindowEx", "user32", "FlashWindowEx" },
    { "NtUserGetAncestor", "user32", "GetAncestor" }, { "NtUserGetAsyncKeyState", "user32", "GetAsyncKeyState" },
    { "NtUserGetCaretBlinkTime", "user32", "GetCaretBlinkTime" }, { "NtUserGetCaretPos", "user32", "GetCaretPos" },
    { "NtUserGetClipCursor", "user32", "GetClipCursor" }, { "NtUserGetClipboardFormatName", "user32", "GetClipboardFormatNameW" },
    { "NtUserGetClipboardOwner", "user32", "GetClipboardOwner" },
    { "NtUserGetClipboardSequenceNumber", "user32", "GetClipboardSequenceNumber" },
    { "NtUserGetClipboardViewer", "user32", "GetClipboardViewer" },
    { "NtUserGetCurrentInputMessageSource", "user32", "GetCurrentInputMessageSource" },
    { "NtUserGetCursor", "user32", "GetCursor" },
    { "NtUserGetCursorInfo", "user32", "GetCursorInfo" }, { "NtUserGetDC", "user32", "GetDC" },
    { "NtUserGetDCEx", "user32", "GetDCEx" }, { "NtUserGetDisplayConfigBufferSizes", "user32", "GetDisplayConfigBufferSizes" },
    { "NtUserGetDoubleClickTime", "user32", "GetDoubleClickTime" },
    { "NtUserGetDpiForMonitor", "user32", "GetDpiForMonitorInternal" },
    { "NtUserGetForegroundWindow", "user32", "GetForegroundWindow" }, { "NtUserGetGUIThreadInfo", "user32", "GetGUIThreadInfo" },
    { "NtUserGetKeyNameText", "user32", "GetKeyNameTextW" }, { "NtUserGetKeyState", "user32", "GetKeyState" },
    { "NtUserGetKeyboardLayout", "user32", "GetKeyboardLayout" },
    { "NtUserGetKeyboardLayoutList", "user32", "GetKeyboardLayoutList" },
    { "NtUserGetKeyboardState", "user32", "GetKeyboardState" },
    { "NtUserGetLayeredWindowAttributes", "user32", "GetLayeredWindowAttributes" },
    { "NtUserGetMenuBarInfo", "user32", "GetMenuBarInfo" }, { "NtUserGetMenuItemRect", "user32", "GetMenuItemRect" },
    { "NtUserGetMessagePos", "user32", "GetMessagePos" },
    { "NtUserGetMouseMovePointsEx", "user32", "GetMouseMovePointsEx" },
    { "NtUserGetObjectInformation", "user32", "GetUserObjectInformationW" },
    { "NtUserGetOpenClipboardWindow", "user32", "GetOpenClipboardWindow" },
    { "NtUserGetPointerDeviceRects", "user32", "GetPointerDeviceRects" }, { "NtUserGetPointerType", "user32", "GetPointerType" },
    { "NtUserGetPriorityClipboardFormat", "user32", "GetPriorityClipboardFormat" },
    { "NtUserGetProcessWindowStation", "user32", "GetProcessWindowStation" },
    { "NtUserGetQueueStatus", "user32", "GetQueueStatus" }, { "NtUserGetRawInputBuffer", "user32", "GetRawInputBuffer" },
    { "NtUserGetRawInputData", "user32", "GetRawInputData" },
    { "NtUserGetRawInputDeviceInfo", "user32", "GetRawInputDeviceInfoW" },
    { "NtUserGetRawInputDeviceList", "user32", "GetRawInputDeviceList" },
    { "NtUserGetRegisteredRawInputDevices", "user32", "GetRegisteredRawInputDevices" },
    { "NtUserGetScrollBarInfo", "user32", "GetScrollBarInfo" },
    { "NtUserGetSystemDpiForProcess", "user32", "GetSystemDpiForProcess" }, { "NtUserGetSystemMenu", "user32", "GetSystemMenu" },
    { "NtUserGetThreadDesktop", "user32", "GetThreadDesktop" }, { "NtUserGetTitleBarInfo", "user32", "GetTitleBarInfo" },
    { "NtUserGetUpdateRect", "user32", "GetUpdateRect" }, { "NtUserGetUpdateRgn", "user32", "GetUpdateRgn" },
    { "NtUserGetUpdatedClipboardFormats", "user32", "GetUpdatedClipboardFormats" },
    { "NtUserGetWindowContextHelpId", "user32", "GetWindowContextHelpId" }, { "NtUserGetWindowDC", "user32", "GetWindowDC" },
    { "NtUserGetWindowDisplayAffinity", "user32", "GetWindowDisplayAffinity" },
    { "NtUserGetWindowPlacement", "user32", "GetWindowPlacement" }, { "NtUserHideCaret", "user32", "HideCaret" },
    { "NtUserHiliteMenuItem", "user32", "HiliteMenuItem" },
    { "NtUserInitializeTouchInjection", "user32", "InitializeTouchInjection" },
    { "NtUserInvalidateRect", "user32", "InvalidateRect" },
    { "NtUserInvalidateRgn", "user32", "InvalidateRgn" },
    { "NtUserIsClipboardFormatAvailable", "user32", "IsClipboardFormatAvailable" },
    { "NtUserIsMouseInPointerEnabled", "user32", "IsMouseInPointerEnabled" }, { "NtUserKillTimer", "user32", "KillTimer" },
    { "NtUserLockWindowUpdate", "user32", "LockWindowUpdate" },
    { "NtUserLogicalToPerMonitorDPIPhysicalPoint", "user32", "LogicalToPhysicalPointForPerMonitorDPI" },
    { "NtUserMessageBeep", "user32", "MessageBeep" }, { "NtUserMoveWindow", "user32", "MoveWindow" },
    { "NtUserMsgWaitForMultipleObjectsEx", "user32", "MsgWaitForMultipleObjectsEx" },
    { "NtUserNotifyWinEvent", "user32", "NotifyWinEvent" }, { "NtUserOpenInputDesktop", "user32", "OpenInputDesktop" },
    { "NtUserPerMonitorDPIPhysicalToLogicalPoint", "user32", "PhysicalToLogicalPointForPerMonitorDPI" },
    { "NtUserPostThreadMessage", "user32", "PostThreadMessageW" }, { "NtUserPrintWindow", "user32", "PrintWindow" },
    { "NtUserRedrawWindow", "user32", "RedrawWindow" }, { "NtUserRegisterHotKey", "user32", "RegisterHotKey" },
    { "NtUserRegisterRawInputDevices", "user32", "RegisterRawInputDevices" },
    { "NtUserRegisterTouchHitTestingWindow", "user32", "RegisterTouchHitTestingWindow" },
    { "NtUserReleaseCapture", "user32", "ReleaseCapture" }, { "NtUserReleaseDC", "user32", "ReleaseDC" },
    { "NtUserRemoveClipboardFormatListener", "user32", "RemoveClipboardFormatListener" },
    { "NtUserRemoveMenu", "user32", "RemoveMenu" }, { "NtUserReplyMessage", "user32", "ReplyMessage" },
    { "NtUserScrollDC", "user32", "ScrollDC" }, { "NtUserScrollWindowEx", "user32", "ScrollWindowEx" },
    { "NtUserSendInput", "user32", "SendInput" }, { "NtUserSetActiveWindow", "user32", "SetActiveWindow" },
    { "NtUserSetCapture", "user32", "SetCapture" }, { "NtUserSetCaretBlinkTime", "user32", "SetCaretBlinkTime" },
    { "NtUserSetCaretPos", "user32", "SetCaretPos" }, { "NtUserSetClassWord", "user32", "SetClassWord" },
    { "NtUserSetClipboardViewer", "user32", "SetClipboardViewer" }, { "NtUserSetCursor", "user32", "SetCursor" },
    { "NtUserSetCursorPos", "user32", "SetCursorPos" }, { "NtUserSetFocus", "user32", "SetFocus" },
    { "NtUserSetForegroundWindow", "user32", "SetForegroundWindow" }, { "NtUserSetKeyboardState", "user32", "SetKeyboardState" },
    { "NtUserSetLayeredWindowAttributes", "user32", "SetLayeredWindowAttributes" },
    { "NtUserSetMenuContextHelpId", "user32", "SetMenuContextHelpId" },
    { "NtUserSetMenuDefaultItem", "user32", "SetMenuDefaultItem" },
    { "NtUserSetMessageExtraInfo", "user32", "SetMessageExtraInfo" },
    { "NtUserSetObjectInformation", "user32", "SetUserObjectInformationW" }, { "NtUserSetParent", "user32", "SetParent" },
    { "NtUserSetProcessWindowStation", "user32", "SetProcessWindowStation" }, { "NtUserSetScrollInfo", "user32", "SetScrollInfo" },
    { "NtUserSetThreadDesktop", "user32", "SetThreadDesktop" }, { "NtUserSetTimer", "user32", "SetCoalescableTimer" },
    { "NtUserSetWindowContextHelpId", "user32", "SetWindowContextHelpId" },
    { "NtUserSetWindowPlacement", "user32", "SetWindowPlacement" }, { "NtUserSetWindowPos", "user32", "SetWindowPos" },
    { "NtUserSetWindowRgn", "user32", "SetWindowRgn" }, { "NtUserShowCaret", "user32", "ShowCaret" },
    { "NtUserShowCursor", "user32", "ShowCursor" }, { "NtUserShowOwnedPopups", "user32", "ShowOwnedPopups" },
    { "NtUserShowScrollBar", "user32", "ShowScrollBar" }, { "NtUserShowWindow", "user32", "ShowWindow" },
    { "NtUserShowWindowAsync", "user32", "ShowWindowAsync" }, { "NtUserSwitchDesktop", "user32", "SwitchDesktop" },
    { "NtUserToUnicodeEx", "user32", "ToUnicodeEx" }, { "NtUserTrackMouseEvent", "user32", "TrackMouseEvent" },
    { "NtUserTrackPopupMenuEx", "user32", "TrackPopupMenuEx" },
    { "NtUserTranslateAccelerator", "user32", "TranslateAcceleratorW" }, { "NtUserUnhookWinEvent", "user32", "UnhookWinEvent" },
    { "NtUserUnhookWindowsHookEx", "user32", "UnhookWindowsHookEx" }, { "NtUserUnregisterHotKey", "user32", "UnregisterHotKey" },
    { "NtUserValidateRect", "user32", "ValidateRect" }, { "NtUserValidateRgn", "user32", "ValidateRgn" },
    { "NtUserWaitMessage", "user32", "WaitMessage" }, { "NtUserWindowFromDC", "user32", "WindowFromDC" },
    { "NtGdiCombineRgn", "gdi32", "CombineRgn" }, { "NtGdiCreateBitmap", "gdi32", "CreateBitmap" },
    { "NtGdiCreateCompatibleBitmap", "gdi32", "CreateCompatibleBitmap" },
    { "NtGdiCreateCompatibleDC", "gdi32", "CreateCompatibleDC" }, { "NtGdiCreateEllipticRgn", "gdi32", "CreateEllipticRgn" },
    { "NtGdiCreateHalftonePalette", "gdi32", "CreateHalftonePalette" }, { "NtGdiCreateRectRgn", "gdi32", "CreateRectRgn" },
    { "NtGdiCreateRoundRectRgn", "gdi32", "CreateRoundRectRgn" },
    { "NtGdiDdDDIAcquireKeyedMutex", "gdi32", "D3DKMTAcquireKeyedMutex" },
    { "NtGdiDdDDIAcquireKeyedMutex2", "gdi32", "D3DKMTAcquireKeyedMutex2" },
    { "NtGdiDdDDICheckOcclusion", "gdi32", "D3DKMTCheckOcclusion" },
    { "NtGdiDdDDICheckVidPnExclusiveOwnership", "gdi32", "D3DKMTCheckVidPnExclusiveOwnership" },
    { "NtGdiDdDDICloseAdapter", "gdi32", "D3DKMTCloseAdapter" },
    { "NtGdiDdDDICreateAllocation", "gdi32", "D3DKMTCreateAllocation" },
    { "NtGdiDdDDICreateAllocation2", "gdi32", "D3DKMTCreateAllocation2" },
    { "NtGdiDdDDICreateDCFromMemory", "gdi32", "D3DKMTCreateDCFromMemory" },
    { "NtGdiDdDDICreateDevice", "gdi32", "D3DKMTCreateDevice" },
    { "NtGdiDdDDICreateKeyedMutex", "gdi32", "D3DKMTCreateKeyedMutex" },
    { "NtGdiDdDDICreateKeyedMutex2", "gdi32", "D3DKMTCreateKeyedMutex2" },
    { "NtGdiDdDDICreateSynchronizationObject", "gdi32", "D3DKMTCreateSynchronizationObject" },
    { "NtGdiDdDDICreateSynchronizationObject2", "gdi32", "D3DKMTCreateSynchronizationObject2" },
    { "NtGdiDdDDIDestroyAllocation", "gdi32", "D3DKMTDestroyAllocation" },
    { "NtGdiDdDDIDestroyAllocation2", "gdi32", "D3DKMTDestroyAllocation2" },
    { "NtGdiDdDDIDestroyDCFromMemory", "gdi32", "D3DKMTDestroyDCFromMemory" },
    { "NtGdiDdDDIDestroyDevice", "gdi32", "D3DKMTDestroyDevice" },
    { "NtGdiDdDDIDestroyKeyedMutex", "gdi32", "D3DKMTDestroyKeyedMutex" },
    { "NtGdiDdDDIDestroySynchronizationObject", "gdi32", "D3DKMTDestroySynchronizationObject" },
    { "NtGdiDdDDIEnumAdapters", "gdi32", "D3DKMTEnumAdapters" },
    { "NtGdiDdDDIEnumAdapters2", "gdi32", "D3DKMTEnumAdapters2" }, { "NtGdiDdDDIEscape", "gdi32", "D3DKMTEscape" },
    { "NtGdiDdDDIOpenAdapterFromDeviceName", "gdi32", "D3DKMTOpenAdapterFromDeviceName" },
    { "NtGdiDdDDIOpenAdapterFromHdc", "gdi32", "D3DKMTOpenAdapterFromHdc" },
    { "NtGdiDdDDIOpenAdapterFromLuid", "gdi32", "D3DKMTOpenAdapterFromLuid" },
    { "NtGdiDdDDIOpenKeyedMutex", "gdi32", "D3DKMTOpenKeyedMutex" },
    { "NtGdiDdDDIOpenKeyedMutex2", "gdi32", "D3DKMTOpenKeyedMutex2" },
    { "NtGdiDdDDIOpenKeyedMutexFromNtHandle", "gdi32", "D3DKMTOpenKeyedMutexFromNtHandle" },
    { "NtGdiDdDDIOpenNtHandleFromName", "gdi32", "D3DKMTOpenNtHandleFromName" },
    { "NtGdiDdDDIOpenResource", "gdi32", "D3DKMTOpenResource" }, { "NtGdiDdDDIOpenResource2", "gdi32", "D3DKMTOpenResource2" },
    { "NtGdiDdDDIOpenResourceFromNtHandle", "gdi32", "D3DKMTOpenResourceFromNtHandle" },
    { "NtGdiDdDDIOpenSyncObjectFromNtHandle", "gdi32", "D3DKMTOpenSyncObjectFromNtHandle" },
    { "NtGdiDdDDIOpenSyncObjectFromNtHandle2", "gdi32", "D3DKMTOpenSyncObjectFromNtHandle2" },
    { "NtGdiDdDDIOpenSyncObjectNtHandleFromName", "gdi32", "D3DKMTOpenSyncObjectNtHandleFromName" },
    { "NtGdiDdDDIOpenSynchronizationObject", "gdi32", "D3DKMTOpenSynchronizationObject" },
    { "NtGdiDdDDIQueryAdapterInfo", "gdi32", "D3DKMTQueryAdapterInfo" },
    { "NtGdiDdDDIQueryResourceInfo", "gdi32", "D3DKMTQueryResourceInfo" },
    { "NtGdiDdDDIQueryResourceInfoFromNtHandle", "gdi32", "D3DKMTQueryResourceInfoFromNtHandle" },
    { "NtGdiDdDDIQueryStatistics", "gdi32", "D3DKMTQueryStatistics" },
    { "NtGdiDdDDIQueryVideoMemoryInfo", "gdi32", "D3DKMTQueryVideoMemoryInfo" },
    { "NtGdiDdDDIReleaseKeyedMutex", "gdi32", "D3DKMTReleaseKeyedMutex" },
    { "NtGdiDdDDIReleaseKeyedMutex2", "gdi32", "D3DKMTReleaseKeyedMutex2" },
    { "NtGdiDdDDISetQueuedLimit", "gdi32", "D3DKMTSetQueuedLimit" },
    { "NtGdiDdDDISetVidPnSourceOwner", "gdi32", "D3DKMTSetVidPnSourceOwner" },
    { "NtGdiDdDDIShareObjects", "gdi32", "D3DKMTShareObjects" },
    { "NtGdiDdDDISignalSynchronizationObjectFromCpu", "gdi32", "D3DKMTSignalSynchronizationObjectFromCpu" },
    { "NtGdiDdDDIWaitForSynchronizationObjectFromCpu", "gdi32", "D3DKMTWaitForSynchronizationObjectFromCpu" },
    { "NtGdiDeleteObjectApp", "gdi32", "DeleteObject" },
    { "NtGdiDescribePixelFormat", "gdi32", "DescribePixelFormat" }, { "NtGdiEqualRgn", "gdi32", "EqualRgn" },
    { "NtGdiFlush", "gdi32", "GdiFlush" }, { "NtGdiGetAppClipBox", "gdi32", "GetClipBox" },
    { "NtGdiGetBitmapBits", "gdi32", "GetBitmapBits" }, { "NtGdiGetBitmapDimension", "gdi32", "GetBitmapDimensionEx" },
    { "NtGdiGetBoundsRect", "gdi32", "GetBoundsRect" }, { "NtGdiGetColorAdjustment", "gdi32", "GetColorAdjustment" },
    { "NtGdiGetDeviceCaps", "gdi32", "GetDeviceCaps" }, { "NtGdiGetDeviceGammaRamp", "gdi32", "GetDeviceGammaRamp" },
    { "NtGdiGetFontData", "gdi32", "GetFontData" }, { "NtGdiGetFontUnicodeRanges", "gdi32", "GetFontUnicodeRanges" },
    { "NtGdiGetGlyphIndicesW", "gdi32", "GetGlyphIndicesW" }, { "NtGdiGetKerningPairs", "gdi32", "GetKerningPairsW" },
    { "NtGdiGetMiterLimit", "gdi32", "GetMiterLimit" }, { "NtGdiGetNearestColor", "gdi32", "GetNearestColor" },
    { "NtGdiGetNearestPaletteIndex", "gdi32", "GetNearestPaletteIndex" }, { "NtGdiGetPath", "gdi32", "GetPath" },
    { "NtGdiGetPixel", "gdi32", "GetPixel" }, { "NtGdiGetRandomRgn", "gdi32", "GetRandomRgn" },
    { "NtGdiGetRasterizerCaps", "gdi32", "GetRasterizerCaps" }, { "NtGdiGetRegionData", "gdi32", "GetRegionData" },
    { "NtGdiGetRgnBox", "gdi32", "GetRgnBox" }, { "NtGdiGetSystemPaletteUse", "gdi32", "GetSystemPaletteUse" },
    { "NtGdiGetTextCharsetInfo", "gdi32", "GetTextCharsetInfo" }, { "NtGdiGetTransform", "gdi32", "GetTransform" },
    { "NtGdiLineTo", "gdi32", "LineTo" }, { "NtGdiOffsetRgn", "gdi32", "OffsetRgn" }, { "NtGdiPatBlt", "gdi32", "PatBlt" },
    { "NtGdiPathToRegion", "gdi32", "PathToRegion" }, { "NtGdiPtInRegion", "gdi32", "PtInRegion" },
    { "NtGdiPtVisible", "gdi32", "PtVisible" }, { "NtGdiRectInRegion", "gdi32", "RectInRegion" },
    { "NtGdiRectVisible", "gdi32", "RectVisible" }, { "NtGdiRemoveFontMemResourceEx", "gdi32", "RemoveFontMemResourceEx" },
    { "NtGdiResizePalette", "gdi32", "ResizePalette" }, { "NtGdiSetBitmapBits", "gdi32", "SetBitmapBits" },
    { "NtGdiSetBitmapDimension", "gdi32", "SetBitmapDimensionEx" }, { "NtGdiSetBoundsRect", "gdi32", "SetBoundsRect" },
    { "NtGdiSetColorAdjustment", "gdi32", "SetColorAdjustment" }, { "NtGdiSetDeviceGammaRamp", "gdi32", "SetDeviceGammaRamp" },
    { "NtGdiSetRectRgn", "gdi32", "SetRectRgn" }, { "NtGdiSetSystemPaletteUse", "gdi32", "SetSystemPaletteUse" },
    { "NtGdiUnrealizeObject", "gdi32", "UnrealizeObject" }, { "NtGdiUpdateColors", "gdi32", "UpdateColors" },
    /* P3-2 core UI win32u forwarders */
    { "NtUserArrangeIconicWindows", "user32", "ArrangeIconicWindows" },
    { "NtUserDisableThreadIme", "imm32", "ImmDisableIme" },
    { "NtUserDragObject", "user32", "DragObject" },
    { "NtUserDrawMenuBarTemp", "user32", "DrawMenuBarTemp" },
    { "NtUserExcludeUpdateRgn", "user32", "ExcludeUpdateRgn" },
    { "NtUserGetInternalWindowPos", "user32", "GetInternalWindowPos" },
    { "NtUserInternalGetWindowIcon", "user32", "InternalGetWindowIcon" },
    { "NtUserInternalGetWindowText", "user32", "InternalGetWindowText" },
    { "NtUserKillSystemTimer", "user32", "KillSystemTimer" },
    { "NtUserRealizePalette", "user32", "UserRealizePalette" },
    { "NtUserSetAdditionalForegroundBoostProcesses", "user32", "SetAdditionalForegroundBoostProcesses" },
    { "NtUserSetInternalWindowPos", "user32", "SetInternalWindowPos" },
    { "NtUserSetProcessDefaultLayout", "user32", "SetProcessDefaultLayout" },
    { "NtUserSetProgmanWindow", "user32", "SetProgmanWindow" },
    { "NtUserSetShellWindowEx", "user32", "SetShellWindowEx" },
    { "NtUserSetSystemMenu", "user32", "SetSystemMenu" },
    { "NtUserSetTaskmanWindow", "user32", "SetTaskmanWindow" },
    { "NtUserSetWindowWord", "user32", "SetWindowWord" },
    { "NtUserUnhookWindowsHook", "user32", "UnhookWindowsHook" },
    { "NtGdiDrawStream", "gdi32", "GdiDrawStream" },
    { "NtGdiFontIsLinked", "gdi32", "FontIsLinked" },
    { "NtGdiGetCharWidthInfo", "gdi32", "GetCharWidthInfo" },
    { "NtGdiGetFontFileInfo", "gdi32", "GetFontFileInfo" },
    { "NtGdiGetRealizationInfo", "gdi32", "GetFontRealizationInfo" },
    { "NtGdiGetSpoolMessage", "gdi32", "GdiGetSpoolMessage" },
    { "NtGdiInitSpool", "gdi32", "GdiInitSpool" },
    { "NtGdiSetMagicColors", "gdi32", "SetMagicColors" },
    { "NtGdiSetVirtualResolution", "gdi32", "SetVirtualResolution" },
    { "NtGdiSwapBuffers", "gdi32", "GdiSwapBuffers" },
};

/* adapters for win32u calls whose signature differs from user32/gdi32 (anti-debug window queries, 2-arg brush, 3-arg SetMenu) */
typedef BOOL (WINAPI *w32_enum_cb_t)(HWND, LPARAM);
static HANDLE (WINAPI *w32_CreateSolidBrush)(DWORD);
static BOOL (WINAPI *w32_SetMenu)(HWND, HMENU);
static HWND (WINAPI *w32_FindWindowExW)(HWND, HWND, LPCWSTR, LPCWSTR);
static DWORD (WINAPI *w32_GetWindowThreadProcessId)(HWND, DWORD *);
static BOOL (WINAPI *w32_EnumWindows)(w32_enum_cb_t, LPARAM);
static BOOL (WINAPI *w32_EnumChildWindows)(HWND, w32_enum_cb_t, LPARAM);
static BOOL (WINAPI *w32_EnumThreadWindows)(DWORD, w32_enum_cb_t, LPARAM);
static HWND (WINAPI *w32_GetAncestor)(HWND, UINT);
static HWND (WINAPI *w32_GetDesktopWindow)(void);
static BOOL (WINAPI *w32_DrawCaptionTempW)(HWND, HDC, const void *, HANDLE, HANDLE, LPCWSTR, UINT);

/* NtGdiCreateSolidBrush(color, hbr): 2 args on Windows (pops 8 bytes on i386), ignoring the second argument */
static WINAPI HANDLE tt_NtGdiCreateSolidBrush(DWORD color, HANDLE hbr)
{
    (void)hbr;
    return w32_CreateSolidBrush ? w32_CreateSolidBrush(color) : nullptr;
}
/* NtUserSetMenu(hwnd, hmenu, redraw): 3 args on Windows (pops 12 bytes on i386); user32!SetMenu supplies TRUE */
static WINAPI BOOL tt_NtUserSetMenu(HWND hwnd, HMENU hmenu, BOOL redraw)
{
    (void)redraw;
    return w32_SetMenu ? w32_SetMenu(hwnd, hmenu) : FALSE;
}
static bool w32_us_to_wstr(const UNICODE_STRING *us, bool allow_atom, WCHAR *sbuf, size_t scap, const WCHAR **out, WCHAR **heap)
{
    *out = nullptr; *heap = nullptr;
    if (!us || (!us->Length && !us->Buffer)) return true;
    if (allow_atom && !us->Length && (uintptr_t)us->Buffer <= 0xFFFF) { *out = us->Buffer; return true; }
    if (us->Length && !us->Buffer) { tt_set_last_error(ERROR_INVALID_PARAMETER); return false; }
    size_t n = us->Length / sizeof(WCHAR);
    WCHAR *dst = n < scap ? sbuf : (WCHAR *)malloc((n + 1) * sizeof(WCHAR));
    if (!dst) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return false; }
    if (n) memcpy(dst, us->Buffer, n * sizeof(WCHAR));
    dst[n] = 0;
    *out = dst;
    if (dst != sbuf) *heap = dst;
    return true;
}
/* NtUserFindWindowEx(parent, after, cls, title, type): maps counted UNICODE_STRINGs (or class atom) to FindWindowExW */
static WINAPI HWND tt_NtUserFindWindowEx(HWND parent, HWND after, UNICODE_STRING *cls, UNICODE_STRING *title, ULONG type)
{
    (void)type;
    if (!w32_FindWindowExW) return nullptr;
    WCHAR cbuf[256], tbuf[256];
    const WCHAR *c = nullptr, *t = nullptr;
    WCHAR *ch = nullptr, *th = nullptr;
    if (!w32_us_to_wstr(cls, true, cbuf, 256, &c, &ch)) return nullptr;
    if (!w32_us_to_wstr(title, false, tbuf, 256, &t, &th)) { free(ch); return nullptr; }
    HWND r = w32_FindWindowExW(parent, after, c, t);
    free(ch);
    free(th);
    return r;
}
/* NtUserQueryWindow(hwnd, cls): WindowProcess(0) / WindowProcess2(1) -> PID, WindowThread(2) -> TID */
static WINAPI ULONG_PTR tt_NtUserQueryWindow(HWND hwnd, ULONG cls)
{
    DWORD pid = 0;
    DWORD tid = w32_GetWindowThreadProcessId ? w32_GetWindowThreadProcessId(hwnd, &pid) : 0;
    if (!tid) return 0;
    switch (cls) {
    case 0: /* WindowProcess */
    case 1: /* WindowProcess2 */
        return (ULONG_PTR)pid;
    case 2: /* WindowThread */
        return (ULONG_PTR)tid;
    default:
        return 0;
    }
}
struct w32_hwnd_buf {
    HWND stack[64];
    HWND *data;
    ULONG count, cap;
    bool oom;
    HWND filter_parent;
    DWORD filter_tid;
};
static WINAPI BOOL w32_collect_hwnd(HWND h, LPARAM lp)
{
    w32_hwnd_buf *b = (w32_hwnd_buf *)lp;
    if (b->filter_parent && (!w32_GetAncestor || w32_GetAncestor(h, 1 /* GA_PARENT */) != b->filter_parent))
        return TRUE;
    if (b->filter_tid && (!w32_GetWindowThreadProcessId || w32_GetWindowThreadProcessId(h, nullptr) != b->filter_tid))
        return TRUE;
    if (b->count == b->cap) {
        ULONG ncap = b->cap * 2;
        HWND *p = b->data == b->stack ? (HWND *)malloc((size_t)ncap * sizeof(HWND)) : (HWND *)realloc(b->data, (size_t)ncap * sizeof(HWND));
        if (!p) { b->oom = true; return FALSE; }
        if (b->data == b->stack) memcpy(p, b->stack, b->count * sizeof(HWND));
        b->data = p;
        b->cap = ncap;
    }
    b->data[b->count++] = h;
    return TRUE;
}
/* NtUserBuildHwndList(desktop, parent, children, hide_immersive, tid, max_count, list, needed):
 * returns STATUS_SUCCESS (0) or STATUS_BUFFER_TOO_SMALL (0xC0000023) with *needed set to the required count */
static WINAPI NTSTATUS tt_NtUserBuildHwndList(HANDLE desktop, HWND parent, BOOLEAN children,
    BOOLEAN hide_immersive, ULONG tid, ULONG max_count, HWND *list, ULONG *needed)
{
    (void)desktop; (void)hide_immersive;
    if (!needed || (max_count && !list)) return (NTSTATUS)0xC000000D;   /* STATUS_INVALID_PARAMETER */
    w32_hwnd_buf b;
    b.data = b.stack; b.count = 0; b.cap = 64; b.oom = false;
    b.filter_parent = nullptr; b.filter_tid = 0;
    bool top = !parent || (w32_GetDesktopWindow && parent == w32_GetDesktopWindow());
    if (top) {
        if (tid) {
            if (w32_EnumThreadWindows) w32_EnumThreadWindows(tid, w32_collect_hwnd, (LPARAM)&b);
        } else {
            if (w32_EnumWindows) w32_EnumWindows(w32_collect_hwnd, (LPARAM)&b);
        }
    } else {
        b.filter_parent = children ? nullptr : parent;
        b.filter_tid = tid;
        tt_set_last_error(0);
        BOOL ok = w32_EnumChildWindows ? w32_EnumChildWindows(parent, w32_collect_hwnd, (LPARAM)&b) : FALSE;
        if (!ok && !b.oom && tt_get_last_error() == ERROR_INVALID_WINDOW_HANDLE) {
            if (b.data != b.stack) free(b.data);
            *needed = 0;
            return (NTSTATUS)0xC0000008;   /* STATUS_INVALID_HANDLE */
        }
    }
    NTSTATUS st = 0;
    if (b.oom) {
        *needed = 0;
        st = (NTSTATUS)0xC0000017;   /* STATUS_NO_MEMORY */
    } else {
        *needed = b.count;
        if (b.count > max_count) st = (NTSTATUS)0xC0000023;   /* STATUS_BUFFER_TOO_SMALL */
        else if (b.count) memcpy(list, b.data, b.count * sizeof(HWND));
    }
    if (b.data != b.stack) free(b.data);
    return st;
}
/* NtUserDrawCaptionTemp(hwnd, hdc, rect, font, icon, str, flags): param 6 is UNICODE_STRING* in win32u */
static WINAPI BOOL tt_NtUserDrawCaptionTemp(HWND hwnd, HDC hdc, const void *rect, HANDLE font, HANDLE icon,
    const UNICODE_STRING *str, UINT flags)
{
    if (!w32_DrawCaptionTempW) return FALSE;
    if (str && !tt_mem_readable(str, sizeof(UNICODE_STRING))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (str && str->Length && (!str->Buffer || !tt_mem_readable(str->Buffer, str->Length))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    WCHAR sbuf[256];
    const WCHAR *wstr = nullptr;
    WCHAR *heap = nullptr;
    if (!w32_us_to_wstr(str, false, sbuf, 256, &wstr, &heap)) return FALSE;
    BOOL r = w32_DrawCaptionTempW(hwnd, hdc, rect, font, icon, wstr, flags);
    free(heap);
    return r;
}
extern "C" WINAPI BOOL tt_NtUserCallMsgFilter(void *, int);
static const struct { const char *nt; void *fn; } w32_adapters[] = {
    { "NtGdiCreateSolidBrush", (void *)tt_NtGdiCreateSolidBrush },
    { "NtUserSetMenu", (void *)tt_NtUserSetMenu },
    { "NtUserCallMsgFilter", (void *)tt_NtUserCallMsgFilter },
    { "NtUserDrawCaptionTemp", (void *)tt_NtUserDrawCaptionTemp },
    { "NtUserFindWindowEx", (void *)tt_NtUserFindWindowEx },
    { "NtUserQueryWindow", (void *)tt_NtUserQueryWindow },
    { "NtUserBuildHwndList", (void *)tt_NtUserBuildHwndList },
};

static int w32_index(const char *name)
{
    unsigned lo = 0, hi = NW32;
    while (lo < hi) {
        unsigned mid = (lo + hi) / 2;
        int c = strcmp(w32_list[mid].name, name);
        if (!c) return (int)mid;
        if (c < 0) lo = mid + 1; else hi = mid;
    }
    return -1;
}
/* win32u's export of a call without a builtin: on x86-64 GetProcAddress/imports/directory give its stub when
 * stubs are on, these only when stubs are off; on i386 stdcall thunks indexed by known arity (0..17) pop 4*n bytes
 * (unknown arity -1 pops 0), returning 0 or STATUS_NOT_IMPLEMENTED according to family (review 271 H1, M1). */
#ifdef __x86_64__
static WINAPI ULONG_PTR tt_w32_unimpl_zero(void) { return 0; }
static WINAPI ULONG_PTR tt_w32_unimpl_ntstatus(void) { return (ULONG)ST_NOT_IMPLEMENTED; }
static void *w32_unimpl_export(unsigned i)
{
    return w32_returns_ntstatus(w32_list[i].name) ? (void *)tt_w32_unimpl_ntstatus : (void *)tt_w32_unimpl_zero;
}
#else
#define W32_THUNK(n, ...) \
    static WINAPI ULONG_PTR tt_w32_z##n(__VA_ARGS__) { return 0; } \
    static WINAPI ULONG_PTR tt_w32_s##n(__VA_ARGS__) { return (ULONG)ST_NOT_IMPLEMENTED; }
#define W32_A ULONG_PTR
W32_THUNK(0, void)
W32_THUNK(1, W32_A)
W32_THUNK(2, W32_A, W32_A)
W32_THUNK(3, W32_A, W32_A, W32_A)
W32_THUNK(4, W32_A, W32_A, W32_A, W32_A)
W32_THUNK(5, W32_A, W32_A, W32_A, W32_A, W32_A)
W32_THUNK(6, W32_A, W32_A, W32_A, W32_A, W32_A, W32_A)
W32_THUNK(7, W32_A, W32_A, W32_A, W32_A, W32_A, W32_A, W32_A)
W32_THUNK(8, W32_A, W32_A, W32_A, W32_A, W32_A, W32_A, W32_A, W32_A)
W32_THUNK(9, W32_A, W32_A, W32_A, W32_A, W32_A, W32_A, W32_A, W32_A, W32_A)
W32_THUNK(10, W32_A, W32_A, W32_A, W32_A, W32_A, W32_A, W32_A, W32_A, W32_A, W32_A)
W32_THUNK(11, W32_A, W32_A, W32_A, W32_A, W32_A, W32_A, W32_A, W32_A, W32_A, W32_A, W32_A)
W32_THUNK(12, W32_A, W32_A, W32_A, W32_A, W32_A, W32_A, W32_A, W32_A, W32_A, W32_A, W32_A, W32_A)
W32_THUNK(13, W32_A, W32_A, W32_A, W32_A, W32_A, W32_A, W32_A, W32_A, W32_A, W32_A, W32_A, W32_A, W32_A)
W32_THUNK(14, W32_A, W32_A, W32_A, W32_A, W32_A, W32_A, W32_A, W32_A, W32_A, W32_A, W32_A, W32_A, W32_A, W32_A)
W32_THUNK(15, W32_A, W32_A, W32_A, W32_A, W32_A, W32_A, W32_A, W32_A, W32_A, W32_A, W32_A, W32_A, W32_A, W32_A, W32_A)
W32_THUNK(16, W32_A, W32_A, W32_A, W32_A, W32_A, W32_A, W32_A, W32_A, W32_A, W32_A, W32_A, W32_A, W32_A, W32_A, W32_A, W32_A)
W32_THUNK(17, W32_A, W32_A, W32_A, W32_A, W32_A, W32_A, W32_A, W32_A, W32_A, W32_A, W32_A, W32_A, W32_A, W32_A, W32_A, W32_A, W32_A)
#undef W32_A
#undef W32_THUNK
static void *const w32_unimpl_z[18] = {
    (void *)tt_w32_z0, (void *)tt_w32_z1, (void *)tt_w32_z2, (void *)tt_w32_z3, (void *)tt_w32_z4, (void *)tt_w32_z5,
    (void *)tt_w32_z6, (void *)tt_w32_z7, (void *)tt_w32_z8, (void *)tt_w32_z9, (void *)tt_w32_z10, (void *)tt_w32_z11,
    (void *)tt_w32_z12, (void *)tt_w32_z13, (void *)tt_w32_z14, (void *)tt_w32_z15, (void *)tt_w32_z16, (void *)tt_w32_z17,
};
static void *const w32_unimpl_s[18] = {
    (void *)tt_w32_s0, (void *)tt_w32_s1, (void *)tt_w32_s2, (void *)tt_w32_s3, (void *)tt_w32_s4, (void *)tt_w32_s5,
    (void *)tt_w32_s6, (void *)tt_w32_s7, (void *)tt_w32_s8, (void *)tt_w32_s9, (void *)tt_w32_s10, (void *)tt_w32_s11,
    (void *)tt_w32_s12, (void *)tt_w32_s13, (void *)tt_w32_s14, (void *)tt_w32_s15, (void *)tt_w32_s16, (void *)tt_w32_s17,
};
static void *w32_unimpl_export(unsigned i)
{
    int a = w32_list[i].nargs;
    unsigned idx = (a >= 0 && a <= 17) ? (unsigned)a : 0;
    return w32_returns_ntstatus(w32_list[i].name) ? w32_unimpl_s[idx] : w32_unimpl_z[idx];
}
extern "C" char tt_wow64_transition[];
static void *w32_wow64_transition = tt_wow64_transition;   /* WOW64's win32u has its own Wow64Transition */
#endif
/* win32u.dll's export table is registered cheaply from a constructor and populated lazily on the first load or
 * system32 image read of win32u (tt_win32u_init), so processes that never touch win32u pay zero startup cost
 * (review 271 M2, L4). */
static tt_export w32_exports[NW32 + 1];
static tt_export_table w32_export_tab = { "win32u", w32_exports, 0, NULL };
__attribute__((constructor)) static void w32_export_tab_register(void) { tt_register_exports(&w32_export_tab); }
static pthread_mutex_t w32_init_lock = PTHREAD_MUTEX_INITIALIZER;
static bool w32_ready;
#ifdef __x86_64__
static void w32_fill_table_pages(void);
#endif
void tt_win32u_init(void)
{
    if (__atomic_load_n(&w32_ready, __ATOMIC_ACQUIRE)) return;
    pthread_mutex_lock(&w32_init_lock);
    if (!w32_ready) {
        w32_CreateSolidBrush = (HANDLE (WINAPI *)(DWORD))tt_builtin_lookup("gdi32", "CreateSolidBrush");
        w32_SetMenu = (BOOL (WINAPI *)(HWND, HMENU))tt_builtin_lookup("user32", "SetMenu");
        w32_FindWindowExW = (HWND (WINAPI *)(HWND, HWND, LPCWSTR, LPCWSTR))tt_builtin_lookup("user32", "FindWindowExW");
        w32_GetWindowThreadProcessId = (DWORD (WINAPI *)(HWND, DWORD *))tt_builtin_lookup("user32", "GetWindowThreadProcessId");
        w32_EnumWindows = (BOOL (WINAPI *)(w32_enum_cb_t, LPARAM))tt_builtin_lookup("user32", "EnumWindows");
        w32_EnumChildWindows = (BOOL (WINAPI *)(HWND, w32_enum_cb_t, LPARAM))tt_builtin_lookup("user32", "EnumChildWindows");
        w32_EnumThreadWindows = (BOOL (WINAPI *)(DWORD, w32_enum_cb_t, LPARAM))tt_builtin_lookup("user32", "EnumThreadWindows");
        w32_GetAncestor = (HWND (WINAPI *)(HWND, UINT))tt_builtin_lookup("user32", "GetAncestor");
        w32_GetDesktopWindow = (HWND (WINAPI *)(void))tt_builtin_lookup("user32", "GetDesktopWindow");
        w32_DrawCaptionTempW = (BOOL (WINAPI *)(HWND, HDC, const void *, HANDLE, HANDLE, LPCWSTR, UINT))tt_builtin_lookup("user32", "DrawCaptionTempW");
        for (const auto &f : w32_forward) {
            int i = w32_index(f.nt);
            void *fn = i >= 0 ? tt_builtin_lookup(f.dll, f.fn) : nullptr;
            if (i < 0 || !fn || w32_list[i].nargs < 0) { tt_log("syscall: win32u!%s: no %s!%s\n", f.nt, f.dll, f.fn); continue; }
            tt_w32_syscall_nargs[i] = (uint8_t)w32_list[i].nargs;  /* before fn: other threads may dispatch now */
            __atomic_store_n(&tt_w32_syscall_fn[i], fn, __ATOMIC_RELEASE);
        }
        for (const auto &a : w32_adapters) {
            int i = w32_index(a.nt);
            if (i < 0 || w32_list[i].nargs < 0) { tt_log("syscall: win32u!%s: adapter missing from table\n", a.nt); continue; }
            tt_w32_syscall_nargs[i] = (uint8_t)w32_list[i].nargs;  /* before fn: other threads may dispatch now */
            __atomic_store_n(&tt_w32_syscall_fn[i], a.fn, __ATOMIC_RELEASE);
        }
        extern const tt_export *tt_win32u_ext_table(size_t *count);
        bool ext_owned[NW32] = {};
        size_t ext_n = 0;
        const tt_export *ext = tt_win32u_ext_table(&ext_n);
        for (size_t k = 0; k < ext_n; k++) {
            int i = w32_index(ext[k].name);
            if (i < 0 || w32_list[i].nargs < 0 || !ext[k].fn) { tt_log("syscall: win32u_ext!%s: missing from table\n", ext[k].name); continue; }
            tt_w32_syscall_nargs[i] = (uint8_t)w32_list[i].nargs;
            __atomic_store_n(&tt_w32_syscall_fn[i], ext[k].fn, __ATOMIC_RELEASE);
            ext_owned[i] = true;
        }
        size_t n = 0;
        for (unsigned i = 0; i < NW32; i++) {
            if (ext_owned[i]) continue;   /* exported directly by win32u_ext's TT_EXPORTS("win32u", ...) */
            w32_exports[n++] = (tt_export){ w32_list[i].name, tt_w32_syscall_fn[i] ? tt_w32_syscall_fn[i] : w32_unimpl_export(i) };
        }
#ifndef __x86_64__
        w32_exports[n++] = (tt_export){ "Wow64Transition", (void *)&w32_wow64_transition };
#endif
        __atomic_store_n(&w32_export_tab.count, n, __ATOMIC_RELEASE);
#ifdef __x86_64__
        w32_fill_table_pages();
#endif
        __atomic_store_n(&w32_ready, true, __ATOMIC_RELEASE);
    }
    pthread_mutex_unlock(&w32_init_lock);
}

static void table_init(void)
{
    if (table_ready) return;
    for (unsigned i = 0; i < NSYS; i++) {
        tt_nt_syscall_fn[i] = tt_builtin_lookup("ntdll", sc_list[i].name);
        int a = sc_list[i].nargs;
        if (tt_nt_syscall_fn[i] && a < 0) { tt_log("syscall_table.inc: %s has no argument count\n", sc_list[i].name); a = 17; }
        tt_nt_syscall_nargs[i] = (uint8_t)(a < 0 ? 0 : a);
        by_name[i] = (uint16_t)i;
    }
    qsort(by_name, NSYS, sizeof by_name[0], [](const void *a, const void *b) {
        return strcmp(sc_list[*(const uint16_t *)a].name, sc_list[*(const uint16_t *)b].name); });
    table_ready = true;
}

/* The number of an Nt or Zw export (its stub in ntdll: every number with a name has one, as on Windows, so tools
 * that sort the Zw exports by address get the numbers right), else -1. Async-signal-safe (the export directory is
 * built in a fault handler). */
int tt_syscall_stub_index(int set, const char *name)
{
    if (!table_ready || !name || (strncmp(name, "Nt", 2) && strncmp(name, "Zw", 2))) return -1;
    if (set == TT_STUBS_WIN32U) return w32_index(name);   /* win32u has no Zw names */
    unsigned lo = 0, hi = NSYS;
    while (lo < hi) {
        unsigned mid = (lo + hi) / 2;
        const char *n = sc_list[by_name[mid]].name;
        int c = strcmp(n + 2, name + 2);   /* every name starts with "Nt" */
        if (!c) return (int)by_name[mid];
        if (c < 0) lo = mid + 1; else hi = mid;
    }
    return -1;
}

#ifdef __x86_64__
/* ---- the stubs (x86-64) ---- */
static const uintptr_t TABLE_PAGE = 0x7FFE1000;
static bool stubs_on;
bool tt_syscall_stubs_active(void) { return stubs_on; }
/* the table: one pointer per number of both tables (win32u's at 8 * (W32_BASE + i)), inside KUSER_SHARED_DATA's 64 KiB */
static const size_t TABLE_SPAN = (8 * (W32_BASE + NW32) + 0xFFF) & ~(size_t)0xFFF;
static const size_t W32_TABLE_OFF = 8 * W32_BASE;
static const size_t W32_TABLE_SPAN = (8 * NW32 + 0xFFF) & ~(size_t)0xFFF;
static_assert((W32_TABLE_OFF & 0xFFF) == 0 && W32_TABLE_OFF + W32_TABLE_SPAN == TABLE_SPAN, "win32u table pages are page-aligned");
static_assert(TABLE_PAGE + TABLE_SPAN <= 0x7FFF0000, "the table stays inside the 64 KiB at 0x7FFE0000");
size_t tt_syscall_stub_span(int set) { return ((set == TT_STUBS_WIN32U ? NW32 : NSYS) * 32 + 0xFFF) & ~(size_t)0xFFF; }
/* the stubs of every number of the set into at (tt_syscall_stub_span() bytes): ntdll's in number order, win32u's in
 * name order (= number order). win32u's have the same bytes as ntdll's on Windows. A number whose export is not a
 * system call stub on Windows (NtQuerySystemTime) keeps its place with "mov eax, n; jmp [table]". */
void tt_syscall_write_stubs(int set, uint8_t *at)
{
    bool w32 = set == TT_STUBS_WIN32U;
    memset(at, 0xCC, tt_syscall_stub_span(set));
    for (unsigned i = 0; i < (w32 ? NW32 : NSYS); i++) {
        uint8_t *s = at + i * 32;
        static const uint8_t head[] = { 0x4C, 0x8B, 0xD1, 0xB8, 0, 0, 0, 0, 0xF6, 0x04, 0x25, 0x08, 0x03, 0xFE, 0x7F, 0x01,
                                        0x75, 0x03, 0x0F, 0x05, 0xC3, 0xEB, 0x01, 0xC3, 0xFF, 0x24, 0x25, 0, 0, 0, 0, 0xC3 };
        static const uint8_t plain[] = { 0xB8, 0, 0, 0, 0, 0xFF, 0x24, 0x25, 0, 0, 0, 0 };
        uint32_t n = w32 ? W32_BASE + i : i, slot = (uint32_t)(TABLE_PAGE + 8 * n);
        if (w32 || sc_list[i].stub) { memcpy(s, head, 32); memcpy(s + 4, &n, 4); memcpy(s + 27, &slot, 4); }
        else { memcpy(s, plain, sizeof plain); memcpy(s + 1, &n, 4); memcpy(s + 8, &slot, 4); }
    }
}
/* the table's entry for a number without a builtin: the stubs leave the number in eax */
extern "C" char tt_syscall_unimpl_stub[];
__asm__(".pushsection .text\n"
        ".globl tt_syscall_unimpl_stub\n.hidden tt_syscall_unimpl_stub\n.type tt_syscall_unimpl_stub,@function\n"
        "tt_syscall_unimpl_stub:\n"
        "    movl %eax, %ecx\n"
        "    jmp tt_syscall_unimplemented\n"
        ".size tt_syscall_unimpl_stub, .-tt_syscall_unimpl_stub\n"
        ".popsection\n");
/* ntdll's Nt and Zw names that no builtin exports: listed in the export directory (their stubs answer
 * STATUS_NOT_IMPLEMENTED), as Windows has every one. The function only stands for the name: GetProcAddress, imports
 * and the directory give the stub (loader.cpp). */
static WINAPI NTSTATUS tt_syscall_unnamed(void) { return ST_NOT_IMPLEMENTED; }
constexpr size_t names_len()
{
    size_t n = 0;
    for (unsigned i = 0; i < NSYS; i++) { size_t l = 0; while (sc_list[i].name[l]) l++; n += 2 * (l + 1); }
    return n;
}
static void unnamed_register(void)
{
    static char names[names_len()];
    static tt_export ex[2 * NSYS];
    static tt_export_table tab = { "ntdll", ex, 0, NULL };
    size_t n = 0, at = 0;
    for (unsigned i = 0; i < NSYS; i++)
        for (char pre : { 'N', 'Z' }) {
            char *nm = names + at;
            size_t l = strlen(sc_list[i].name);
            memcpy(nm, sc_list[i].name, l + 1);
            nm[0] = pre; nm[1] = pre == 'N' ? 't' : 'w';
            at += l + 1;
            if (!tt_builtin_lookup("ntdll", nm)) ex[n++] = (tt_export){ nm, (void *)tt_syscall_unnamed };
        }
    tab.count = n;
    if (n) tt_register_exports(&tab);
}
/* the table page at 0x7FFE1000 and KUSER_SHARED_DATA.SystemCall = 1; needs the page at 0x7FFE0000.
 * Only ntdll's page is populated here; win32u's pages (0x7FFE9000..) stay untouched until tt_win32u_init. */
extern "C" char tt_instr_nt_entry[];
static pthread_mutex_t table_lock = PTHREAD_MUTEX_INITIALIZER;
static bool instr_active, w32_table_filled;
static void stubs_init(void)
{
    extern bool tt_kuser_page(void);
    extern void tt_kuser_put32(size_t off, uint32_t v);
    extern bool tt_kuser_reserved;   /* kernel32.cpp: the 64 KiB at 0x7FFE0000 are ours */
    if (!tt_kuser_page()) return;
    void *p = mmap((void *)TABLE_PAGE, TABLE_SPAN, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | (tt_kuser_reserved ? MAP_FIXED : MAP_FIXED_NOREPLACE), -1, 0);
    if (p != (void *)TABLE_PAGE) {
        if (p != MAP_FAILED) munmap(p, TABLE_SPAN);
        TT_TRACE("syscall: 0x7FFE1000 not available: ntdll's Nt exports are the functions themselves\n");
        return;
    }
    void **t = (void **)p;
    extern void *tt_relay_wrap_export(void *fn, const char *dll, const char *name);   /* TITANIA_RELAY=1: through the relay */
    for (unsigned i = 0; i < NSYS; i++)
        t[i] = tt_nt_syscall_fn[i] ? tt_relay_wrap_export(tt_nt_syscall_fn[i], "ntdll.dll", sc_list[i].name) : (void *)tt_syscall_unimpl_stub;
    mprotect(p, TABLE_SPAN, PROT_READ);
    tt_vm_hide_range(p, TABLE_SPAN);
    tt_kuser_put32(0x308, 1);   /* SystemCall: the stubs take the jne */
    unnamed_register();
    stubs_on = true;
}
/* populate win32u's table pages once (called under w32_init_lock from tt_win32u_init) */
static void w32_fill_table_pages(void)
{
    pthread_mutex_lock(&table_lock);
    if (stubs_on && !w32_table_filled) {
        void **t = (void **)TABLE_PAGE;
        extern void *tt_relay_wrap_export(void *fn, const char *dll, const char *name);
        if (!mprotect(t + W32_BASE, W32_TABLE_SPAN, PROT_READ | PROT_WRITE)) {
            for (unsigned i = 0; i < NW32; i++) {
                void *plain = tt_w32_syscall_fn[i] ? tt_relay_wrap_export(tt_w32_syscall_fn[i], "win32u.dll", w32_list[i].name) : (void *)tt_syscall_unimpl_stub;
                __atomic_store_n(&t[W32_BASE + i], instr_active ? (void *)tt_instr_nt_entry : plain, __ATOMIC_RELEASE);
            }
            mprotect(t + W32_BASE, W32_TABLE_SPAN, PROT_READ);
            w32_table_filled = true;
        }
    }
    pthread_mutex_unlock(&table_lock);
}
/* ProcessInstrumentationCallback (instrcb.cpp): while a callback is set every system call stub (ntdll and win32u)
 * goes through tt_instr_nt_entry; the stubs of exports that are no system calls on Windows keep their builtin.
 * NtContinue keeps its builtin only to save the detour: it never returns, so it would never reach the callback through
 * tt_instr_nt_entry either (Windows does not call it there; NtContinueEx would behave the same). Off: the plain table. */
bool tt_syscall_instrument(bool on)
{
    if (!stubs_on) return false;
    extern void *tt_relay_wrap_export(void *fn, const char *dll, const char *name);
    pthread_mutex_lock(&table_lock);
    void **t = (void **)TABLE_PAGE;
    if (mprotect(t, 0x1000, PROT_READ | PROT_WRITE)) { pthread_mutex_unlock(&table_lock); return false; }
    for (unsigned i = 0; i < NSYS; i++) {
        if (!sc_list[i].stub || !strcmp(sc_list[i].name, "NtContinue")) continue;
        void *plain = tt_nt_syscall_fn[i] ? tt_relay_wrap_export(tt_nt_syscall_fn[i], "ntdll.dll", sc_list[i].name) : (void *)tt_syscall_unimpl_stub;
        __atomic_store_n(&t[i], on ? (void *)tt_instr_nt_entry : plain, __ATOMIC_RELEASE);
    }
    mprotect(t, 0x1000, PROT_READ);
    if (w32_table_filled) {
        if (!mprotect(t + W32_BASE, W32_TABLE_SPAN, PROT_READ | PROT_WRITE)) {
            for (unsigned i = 0; i < NW32; i++) {
                void *plain = tt_w32_syscall_fn[i] ? tt_relay_wrap_export(tt_w32_syscall_fn[i], "win32u.dll", w32_list[i].name) : (void *)tt_syscall_unimpl_stub;
                __atomic_store_n(&t[W32_BASE + i], on ? (void *)tt_instr_nt_entry : plain, __ATOMIC_RELEASE);
            }
            mprotect(t + W32_BASE, W32_TABLE_SPAN, PROT_READ);
        }
    }
    instr_active = on;
    pthread_mutex_unlock(&table_lock);
    return true;
}

/* ---- Syscall User Dispatch (x86-64) ---- */
/* tt_sud_resume: where host code goes on after its system call, a small stack (a signal delivered right after the
 * SIGSYS handler returned, at the first instruction of tt_sud_host_entry, may make a host system call of its own:
 * that SIGSYS nests); tt_sud_sp: its next free slot. The int 0x80 form keeps every register, so it has one slot. */
enum { SUD_NEST = 8 };
extern "C" {
__attribute__((visibility("hidden"))) __thread uint8_t tt_sud_selector __attribute__((tls_model("local-exec")));
__attribute__((visibility("hidden"))) __thread uintptr_t tt_sud_resume[SUD_NEST] __attribute__((tls_model("local-exec")));
__attribute__((visibility("hidden"))) __thread uintptr_t *tt_sud_sp __attribute__((tls_model("local-exec")));
__attribute__((visibility("hidden"))) __thread uintptr_t tt_sud_resume32 __attribute__((tls_model("local-exec")));
/* the host code's stack pointer at the system call of each slot (and of the int 0x80 form's, 0 when none): a longjmp
 * of a host signal handler leaves the window only when it goes above it (sud_longjmp_leave) */
static __thread uintptr_t tt_sud_rsp[SUD_NEST] __attribute__((tls_model("local-exec")));
/* the thread's own stack (tt_syscall_thread_init) */
static __thread uintptr_t sud_stk_lo, sud_stk_hi;
__attribute__((visibility("hidden"))) __thread uintptr_t tt_sud_rsp32 __attribute__((tls_model("local-exec")));
__attribute__((visibility("hidden"))) __thread uintptr_t tt_sud_last_caller __attribute__((tls_model("local-exec")));
extern char tt_sud_nt_entry[], tt_sud_nt_entry_end[], tt_sud_host_entry[], tt_sud_host_entry_end[], tt_sud_host_syscall[], tt_sud_host_block[],
    tt_sud_host_popped[], tt_sud_host_entry32[], tt_sud_host_entry32_end[], tt_sud_host_int80[], tt_sud_host_block32[];
}
const void *tt_sud_unwrap_caller(const void *ra)
{
    uintptr_t pc = (uintptr_t)ra;
    if (pc >= (uintptr_t)tt_sud_nt_entry && pc < (uintptr_t)tt_sud_nt_entry_end) {
        uintptr_t c = tt_sud_last_caller;
        if (c) return (const void *)c;
    }
    return ra;
}
/* tt_sud_nt_entry: a Windows system call, entered from the SIGSYS handler (or the fault handler for int 0x2e)
 * with the program's registers: eax the number, rcx (= r10) rdx r8 r9 the first arguments, the rest at
 * [rsp + 0x28] (the stub's caller's frame), r11 where the program continues. The resume address is pushed as a
 * return address (the CFI shows the program's code as the caller), the stack arguments are copied below an
 * aligned frame, the builtin is called (ms_abi: it keeps rbx, rbp, rdi, rsi, r12-r15, xmm6-15), rax holds its
 * NTSTATUS on return. Windows' kernel takes the table from bit 12 and the index from bits 0-11. */
__asm__(".pushsection .text\n"
        ".globl tt_sud_nt_entry\n.hidden tt_sud_nt_entry\n.type tt_sud_nt_entry,@function\n"
        "tt_sud_nt_entry:\n"
        "    .cfi_startproc\n"
        "    .cfi_def_cfa %rsp, 0\n"             /* the caller's frame is at rsp, its return address in r11 */
        "    .cfi_register %rip, %r11\n"
        "    pushq %r11\n"                       /* from here [rsp] is the return address */
        "    .cfi_def_cfa_offset 8\n"
        "    .cfi_offset %rip, -8\n"
        "    pushq %rbp\n"
        "    .cfi_adjust_cfa_offset 8\n"
        "    .cfi_rel_offset %rbp, 0\n"
        "    movq %rsp, %rbp\n"
        "    .cfi_def_cfa_register %rbp\n"
        "    movq %fs:tt_sud_last_caller@tpoff, %r10\n"
        "    pushq %r10\n"                       /* -8(%rbp): previous caller for nested syscalls */
        "    pushfq\n"                           /* -16(%rbp): guest RFLAGS (sysretq puts RFLAGS in R11 and restores it) */
        "    cld\n"                              /* System V / Win64 ABI requires DF=0 before C calls */
        "    movq %r11, %fs:tt_sud_last_caller@tpoff\n"
        "    movl %eax, %r10d\n"
        "    andl $0x1FFF, %r10d\n"              /* bit 12: the second table (win32k, win32u's numbers) */
        "    cmpl $0x1000, %r10d\n"
        "    jae 8f\n"
        "    cmpl tt_nt_syscall_count(%rip), %r10d\n"
        "    jae 3f\n"
        "    leaq tt_nt_syscall_fn(%rip), %r11\n"
        "    leaq tt_nt_syscall_nargs(%rip), %rax\n"
        "9:  movq (%r11,%r10,8), %r11\n"
        "    testq %r11, %r11\n"
        "    jz 4f\n"
        "    movzbl (%rax,%r10), %eax\n"
        "    subl $4, %eax\n"                    /* stack arguments */
        "    jbe 2f\n"
        "    leaq 0x20(,%rax,8), %r10\n"
        "    subq %r10, %rsp\n"
        "    andq $-16, %rsp\n"
        "1:  movq 0x30(%rbp,%rax,8), %r10\n"     /* argument 4+n: [entry rsp + 0x28 + 8 (n-1)] */
        "    movq %r10, 0x18(%rsp,%rax,8)\n"
        "    decl %eax\n"
        "    jnz 1b\n"
        "    jmp 5f\n"
        "2:  subq $0x20, %rsp\n"
        "    andq $-16, %rsp\n"
        "5:  call *%r11\n"
        "    jmp 6f\n"
        "8:  cmpl tt_w32_syscall_end(%rip), %r10d\n"   /* the arrays indexed from 0x1000 */
        "    jae 3f\n"
        "    leaq tt_w32_syscall_fn-0x8000(%rip), %r11\n"
        "    leaq tt_w32_syscall_nargs-0x1000(%rip), %rax\n"
        "    jmp 9b\n"
        "3:  movl $0xC000001C, %eax\n"          /* STATUS_INVALID_SYSTEM_SERVICE */
        "    jmp 6f\n"
        "4:  movl %r10d, %ecx\n"
        "    subq $0x20, %rsp\n"
        "    andq $-16, %rsp\n"
        "    call tt_syscall_unimplemented\n"
        "6:  movq -8(%rbp), %r10\n"
        "    movq %r10, %fs:tt_sud_last_caller@tpoff\n"
        "    movq -16(%rbp), %r11\n"             /* guest RFLAGS */
        "    movq %rbp, %rsp\n"
        "    popq %rbp\n"
        "    .cfi_def_cfa %rsp, 8\n"
        /* ProcessInstrumentationCallback (instrcb.cpp): with a callback set, the program goes on in it with
         * r10 = return RIP, rcx = the callback, r11 = guest RFLAGS; without one, hardware sysretq returns to
         * return RIP with rcx = return RIP, r11 = guest RFLAGS, and RFLAGS restored. */
        "    movq tt_instr_callback(%rip), %rcx\n"
        "    testq %rcx, %rcx\n"
        "    jnz 7f\n"
        "    .cfi_remember_state\n"
        "    popq %rcx\n"
        "    .cfi_def_cfa_offset 0\n"
        "    .cfi_register %rip, %rcx\n"
        "    pushq %r11\n"
        "    .cfi_adjust_cfa_offset 8\n"
        "    popfq\n"
        "    .cfi_adjust_cfa_offset -8\n"
        "    jmp *%rcx\n"
        "7:  .cfi_restore_state\n"
        "    popq %r10\n"
        "    .cfi_def_cfa_offset 0\n"
        "    .cfi_register %rip, %r10\n"
        "    pushq %r11\n"
        "    .cfi_adjust_cfa_offset 8\n"
        "    popfq\n"
        "    .cfi_adjust_cfa_offset -8\n"
        "    jmp *%rcx\n"
        "    .cfi_endproc\n"
        ".globl tt_sud_nt_entry_end\n.hidden tt_sud_nt_entry_end\n"
        "tt_sud_nt_entry_end:\n"
        ".size tt_sud_nt_entry, .-tt_sud_nt_entry\n"
        /* host code's own system call, again, with the selector at ALLOW from tt_sud_host_syscall up to
         * tt_sud_host_block (the selector is a function of the PC: tt_syscall_pc_set). rcx and r11 are the syscall
         * instruction's anyway; the flags and the stack (a leaf's red zone) are left alone. The resume address is
         * read, the selector goes back to BLOCK, and only then is the slot given up (one instruction, up to
         * tt_sud_host_popped): selector ALLOW always means "slot held", so a host handler's longjmp from in between
         * never gives it up twice (review 172 L1). A nested SIGSYS in between takes the next slot. No caller to
         * unwind to (rip undefined). The int 0x80 form keeps every register but its result: it jumps through the
         * slot. */
        ".globl tt_sud_host_entry\n.hidden tt_sud_host_entry\n.type tt_sud_host_entry,@function\n"
        ".globl tt_sud_host_syscall\n.hidden tt_sud_host_syscall\n.globl tt_sud_host_block\n.hidden tt_sud_host_block\n"
        ".globl tt_sud_host_entry_end\n.hidden tt_sud_host_entry_end\n.globl tt_sud_host_popped\n.hidden tt_sud_host_popped\n"
        "tt_sud_host_entry:\n"
        "    .cfi_startproc\n"
        "    .cfi_undefined %rip\n"
        "    movb $0, %fs:tt_sud_selector@tpoff\n"
        "tt_sud_host_syscall:\n"
        "    syscall\n"
        "    movq %fs:tt_sud_sp@tpoff, %r11\n"
        "    movq -8(%r11), %rcx\n"
        "tt_sud_host_block:\n"
        "    movb $1, %fs:tt_sud_selector@tpoff\n"
        "    subq $8, %fs:tt_sud_sp@tpoff\n"
        "tt_sud_host_popped:\n"
        "    jmp *%rcx\n"
        "tt_sud_host_entry_end:\n"
        "    .cfi_endproc\n"
        ".size tt_sud_host_entry, .-tt_sud_host_entry\n"
        ".globl tt_sud_host_entry32\n.hidden tt_sud_host_entry32\n.type tt_sud_host_entry32,@function\n"
        ".globl tt_sud_host_int80\n.hidden tt_sud_host_int80\n.globl tt_sud_host_block32\n.hidden tt_sud_host_block32\n"
        ".globl tt_sud_host_entry32_end\n.hidden tt_sud_host_entry32_end\n"
        "tt_sud_host_entry32:\n"
        "    .cfi_startproc\n"
        "    .cfi_undefined %rip\n"
        "    movb $0, %fs:tt_sud_selector@tpoff\n"
        "tt_sud_host_int80:\n"
        "    int $0x80\n"
        "tt_sud_host_block32:\n"
        "    movb $1, %fs:tt_sud_selector@tpoff\n"
        "    movq $0, %fs:tt_sud_rsp32@tpoff\n"
        "    jmp *%fs:tt_sud_resume32@tpoff\n"
        "tt_sud_host_entry32_end:\n"
        "    .cfi_endproc\n"
        ".size tt_sud_host_entry32, .-tt_sud_host_entry32\n"
        ".popsection\n");

static bool sud_on;
static uintptr_t sud_lo, sud_len;     /* the range the kernel lets through: libc's code */
static uintptr_t vdso_lo, vdso_len;   /* the vDSO's code */
static uintptr_t sud_restorer;        /* libc's __restore_rt */
static struct sigaction prev_sigsys;

static inline bool in_span(uintptr_t pc, const char *lo, const char *hi) { return pc - (uintptr_t)lo < (uintptr_t)(hi - lo); }
/* The selector for a thread that goes on at pc: ALLOW only inside tt_sud_host_entry's window. A stopped thread
 * whose context is replaced (SetThreadContext, a stop taken there by force), NtContinue, an exit through exit_jmp:
 * the selector must not stay at ALLOW, or every later "syscall" of the program runs as a Linux system call with
 * a Windows number. Async-signal-safe; the calling thread's own selector. */
void tt_syscall_pc_set(uintptr_t pc)
{
    if (!sud_on) return;
    bool allow = in_span(pc, tt_sud_host_syscall, tt_sud_host_block + 1) || in_span(pc, tt_sud_host_int80, tt_sud_host_block32 + 1);
    __atomic_store_n(&tt_sud_selector, allow ? 0 : 1, __ATOMIC_RELAXED);
}
/* The calling thread's context is replaced while it was at old_pc (SuspendThread's stop with SetThreadContext): one
 * that had not yet given up its resume slot in tt_sud_host_entry gives it up now (review 127: each such move leaked a
 * slot, and the 9th overflowed the stack). Then the selector for the new pc. Async-signal-safe. */
void tt_syscall_context_moved(uintptr_t old_pc, uintptr_t new_pc)
{
    if (!sud_on) return;
    if (in_span(old_pc, tt_sud_host_entry, tt_sud_host_popped) && !in_span(new_pc, tt_sud_host_entry, tt_sud_host_popped) &&
        tt_sud_sp && tt_sud_sp > tt_sud_resume)
        tt_sud_sp--;
    tt_syscall_pc_set(new_pc);
}
/* tests (process.cpp TitaniaRegionTest op 43): the calling thread's resume slots in use */
long tt_syscall_resume_depth(void) { return tt_sud_sp ? (long)(tt_sud_sp - tt_sud_resume) : 0; }
uintptr_t tt_syscall_host_syscall_pc(void) { return sud_on ? (uintptr_t)tt_sud_host_syscall : 0; }
/* A host signal handler that interrupted tt_sud_host_entry's window (a host system call outside libc, the selector at
 * ALLOW) and leaves by longjmp: the selector goes back to BLOCK and the interrupted call's slot is given up (review
 * 127: the selector stayed at ALLOW, and every later "syscall" of the program ran as a Linux system call). Titania's
 * executable exports the longjmp family (src/unixlib.dynlist), so host libraries' calls come here first; Titania's
 * own go to libc directly (tt_real_siglongjmp). Only a jump to a stack pointer at or above the one the host code had
 * at its system call leaves the window: one that stays inside the handler (a fault guard, libpng-style error
 * handling, on its own stack or on the signal stack) leaves it alone (review 172 H1: the slot was given up under a
 * window still in use, which then went on at a wild address). */
static bool jb_sp_ok;      /* demangling glibc's jmp_buf works (load_jmp_fns) */
static uintptr_t jb_guard; /* glibc's pointer guard, as its jmp_bufs show it */
static inline uintptr_t ror17(uintptr_t v) { return (v >> 17) | (v << 47); }
/* the stack pointer a jmp_buf goes back to: glibc's x86-64 PTR_MANGLE (xor the pointer guard, rol 17) on
 * __jmpbuf[JB_RSP = 6] */
static uintptr_t jb_sp(const struct __jmp_buf_tag *env) { return ror17((uintptr_t)((const long *)env)[6]) ^ jb_guard; }
/* __sigsetjmp(env, 0) with a known stack pointer and return address: out[0] the stack pointer it saves, out[1] the
 * pc. The guard comes from the first and is checked against the second (the guard's place in the TCB is not ABI:
 * %fs:0x30 read 0 on glibc 2.44 while its jmp_bufs were mangled) */
extern "C" void tt_jb_probe(struct __jmp_buf_tag *env, uintptr_t out[2]);
__asm__(".pushsection .text\n"
        ".type tt_jb_probe,@function\n"
        "tt_jb_probe:\n"
        "    pushq %rbx\n"
        "    pushq %r12\n"
        "    subq $8, %rsp\n"
        "    movq %rsi, %r12\n"
        "    movq %rsp, %rbx\n"
        "    xorl %esi, %esi\n"
        "    call __sigsetjmp@PLT\n"
        "1:  movq %rbx, (%r12)\n"
        "    leaq 1b(%rip), %rax\n"
        "    movq %rax, 8(%r12)\n"
        "    addq $8, %rsp\n"
        "    popq %r12\n"
        "    popq %rbx\n"
        "    ret\n"
        ".size tt_jb_probe, .-tt_jb_probe\n"
        ".popsection\n");
/* A non-local exit of the calling thread to stack pointer to (known: jb_sp_ok, or a ucontext) and pc (0: not known):
 * the windows whose frames it drops give up their slots, the selector goes to BLOCK. BLOCK is right for every pc
 * outside the windows, and a window that is still held finds its own system call at BLOCK and makes it again at
 * ALLOW (sigsys_handler). A target inside a window (a handler's setcontext to its own signal context) keeps all. */
static void sud_leave(uintptr_t to, bool sp_known, uintptr_t pc)
{
    if (!sud_on || !tt_sud_sp) return;   /* (a thread without dispatch) */
    if (__atomic_load_n(&tt_sud_selector, __ATOMIC_RELAXED) && tt_sud_sp == tt_sud_resume && !tt_sud_rsp32) return;
    if (in_span(pc, tt_sud_host_entry, tt_sud_host_popped) || in_span(pc, tt_sud_host_entry32, tt_sud_host_entry32_end)) {
        tt_syscall_pc_set(pc);
        return;
    }
    if (!sp_known) {   /* (a libc whose jmp_buf is not known: as before, the innermost window is left) */
        if (__atomic_load_n(&tt_sud_selector, __ATOMIC_RELAXED)) return;
        if (tt_sud_sp && tt_sud_sp > tt_sud_resume) tt_sud_sp--;
    } else {
        stack_t ss;
        bool on_alt = !sigaltstack(NULL, &ss) && (ss.ss_flags & SS_ONSTACK);
        /* which stack: 1 the signal stack, 2 the thread's own, 3 the current fiber's (the TEB's bounds), 0 another
         * (a coroutine's: the frames left there may come back) */
        uintptr_t flo = *(uintptr_t *)(tt_teb() + TEB_DeallocationStack), fhi = *(uintptr_t *)(tt_teb() + TEB_StackBase);
        auto which = [&](uintptr_t x) {
            if (on_alt && x - (uintptr_t)ss.ss_sp < ss.ss_size) return 1;
            if (x - sud_stk_lo < sud_stk_hi - sud_stk_lo) return 2;
            if (fhi > flo && x - flo < fhi - flo) return 3;
            return 0;
        };
        int wt = which(to);
        /* a window whose frames the jump drops: on the same known stack below the target, or on the signal stack when
         * the target is on a thread or fiber stack. A target anywhere else gives up none (review 185 M1: a coroutine
         * stack above the thread's took a window's slot that was still in use) */
        auto gone = [&](uintptr_t w) { int ww = which(w); return ww && (ww == wt ? w <= to : ww == 1 && wt > 1); };
        /* innermost first */
        while (tt_sud_sp && tt_sud_sp > tt_sud_resume && gone(tt_sud_rsp[tt_sud_sp - tt_sud_resume - 1])) tt_sud_sp--;
        if (tt_sud_rsp32 && gone(tt_sud_rsp32)) tt_sud_rsp32 = 0;
    }
    __atomic_store_n(&tt_sud_selector, 1, __ATOMIC_RELAXED);
}
static void sud_longjmp_leave(const struct __jmp_buf_tag *env) { sud_leave(jb_sp_ok ? jb_sp(env) : 0, jb_sp_ok, 0); }
typedef void (*jmp_fn)(struct __jmp_buf_tag *, int);
static const char *const jmp_names[4] = { "longjmp", "_longjmp", "siglongjmp", "__longjmp_chk" };
static jmp_fn real_jmp[4];   /* libc's longjmp, _longjmp, siglongjmp, __longjmp_chk: resolved before main (signal handlers call them) */
static bool jb_check(void)
{
    sigjmp_buf jb;
    uintptr_t known[2];
    tt_jb_probe(jb, known);
    const uintptr_t *b = (const uintptr_t *)jb;
    jb_guard = ror17(b[6]) ^ known[0];
    return (ror17(b[7]) ^ jb_guard) == known[1];   /* JB_PC */
}
static void *real_setctx, *real_swapctx;   /* libc's setcontext and swapcontext */
static void load_ctx_fns(void)
{
    if (!real_setctx) real_setctx = dlsym(RTLD_NEXT, "setcontext");
    if (!real_swapctx) real_swapctx = dlsym(RTLD_NEXT, "swapcontext");
}
__attribute__((constructor)) static void load_jmp_fns(void)
{
    for (int i = 0; i < 4; i++) if (!real_jmp[i]) real_jmp[i] = (jmp_fn)dlsym(RTLD_NEXT, jmp_names[i]);
    jb_sp_ok = jb_check();
    load_ctx_fns();
}
/* libc's function i; before the constructor ran (a library constructor's SIGILL probe that longjmps): looked up now
 * (review 172 M2: it aborted). That thread holds the dynamic linker's recursive load lock already. */
static jmp_fn real_jmp_fn(int i)
{
    jmp_fn f = __atomic_load_n(&real_jmp[i], __ATOMIC_RELAXED);
    if (!f) { f = (jmp_fn)dlsym(RTLD_NEXT, jmp_names[i]); __atomic_store_n(&real_jmp[i], f, __ATOMIC_RELAXED); }
    if (!f && i != 2) f = real_jmp_fn(2);
    if (!f) abort();
    return f;
}
[[noreturn]] static void jump(int i, struct __jmp_buf_tag *env, int val)
{
    sud_longjmp_leave(env);
    real_jmp_fn(i)(env, val);
    __builtin_unreachable();
}
extern "C" {
__attribute__((visibility("default"))) void longjmp(struct __jmp_buf_tag *env, int val) noexcept { jump(0, env, val); }
__attribute__((visibility("default"))) void _longjmp(struct __jmp_buf_tag *env, int val) noexcept { jump(1, env, val); }
__attribute__((visibility("default"))) void siglongjmp(struct __jmp_buf_tag *env, int val) noexcept { jump(2, env, val); }
__attribute__((visibility("default"))) void __longjmp_chk(struct __jmp_buf_tag *env, int val) noexcept { jump(3, env, val); }
void tt_real_siglongjmp(struct __jmp_buf_tag *env, int val) { real_jmp_fn(2)(env, val); __builtin_unreachable(); }
}
/* setcontext and swapcontext, the same for a host signal handler that leaves by them (review 172 L2: the selector stayed
 * at ALLOW). swapcontext keeps the frames it leaves (it may come back): it gives up no slot. */
typedef int (*setctx_fn)(const ucontext_t *);
typedef int (*swapctx_fn)(ucontext_t *, const ucontext_t *);
static void *real_ctx_fn(void **slot, const char *name)
{
    void *f = __atomic_load_n(slot, __ATOMIC_RELAXED);
    if (!f) { f = dlsym(RTLD_NEXT, name); if (!f) abort(); __atomic_store_n(slot, f, __ATOMIC_RELAXED); }
    return f;
}
extern "C" {
__attribute__((visibility("default"))) int setcontext(const ucontext_t *ucp) noexcept
{
    sud_leave((uintptr_t)ucp->uc_mcontext.gregs[REG_RSP], true, (uintptr_t)ucp->uc_mcontext.gregs[REG_RIP]);
    return ((setctx_fn)real_ctx_fn(&real_setctx, "setcontext"))(ucp);
}
__attribute__((visibility("default"))) int swapcontext(ucontext_t *oucp, const ucontext_t *ucp) noexcept
{
    if (sud_on && tt_sud_sp) {
        uintptr_t pc = (uintptr_t)ucp->uc_mcontext.gregs[REG_RIP];
        if (in_span(pc, tt_sud_host_entry, tt_sud_host_popped) || in_span(pc, tt_sud_host_entry32, tt_sud_host_entry32_end)) tt_syscall_pc_set(pc);
        else __atomic_store_n(&tt_sud_selector, 1, __ATOMIC_RELAXED);
    }
    return ((swapctx_fn)real_ctx_fn(&real_swapctx, "swapcontext"))(oucp, ucp);
}
}
/* Host libraries' signal handlers (review 185 L4). One that interrupts a window and returns by sigreturn with another
 * saved pc (a GC safepoint, a libunwind-style redirect) used to leave the selector at ALLOW: every later "syscall" of
 * the program ran as a Linux system call, and the slot leaked. libc's __restore_rt is in the range, so the return is
 * never seen: the executable exports sigaction and the signal family (src/unixlib.dynlist) and installs host
 * handlers behind host_sig_entry, which runs them at BLOCK and, when they return to another pc, gives up the windows
 * the new context left with sud_leave's rules (a frame pushed below the window, an injected call that returns into
 * it, keeps it). Titania's own calls (from its executable) go to libc unchanged. On the signals Titania's handlers
 * own (SIGSYS, the faults, the suspend, stack dump and socket wake signals) a host's action is only recorded:
 * Titania's handler stays first and hands the signal on (tt_signal_host_chain) where it would have gone to the
 * previous action. sigaction's old action is always the program-visible one, never host_sig_entry. */
typedef int (*sigaction_fn)(int, const struct sigaction *, struct sigaction *);
typedef void (*sa_fn)(int, siginfo_t *, void *);
static void *real_sigact;
static struct sigaction hact[_NSIG];   /* host libraries' actions (the handler is read by host_sig_entry) */
static int hact_lock;
extern "C" char __ehdr_start[], etext[];
static int real_sigaction(int sig, const struct sigaction *act, struct sigaction *old)
{
    return ((sigaction_fn)real_ctx_fn(&real_sigact, "sigaction"))(sig, act, old);
}
/* (a fork while another thread held hact_lock: the child's only thread would spin on it in its first sigaction) */
static void hact_unlock_child(void) { __atomic_store_n(&hact_lock, 0, __ATOMIC_RELAXED); }
__attribute__((constructor)) static void load_sig_fns(void)
{
    real_ctx_fn(&real_sigact, "sigaction");
    pthread_atfork(NULL, NULL, hact_unlock_child);
}
static bool own_code(const void *ra) { return in_span((uintptr_t)ra, __ehdr_start, etext); }
static void *act_fn(const struct sigaction *a) { return (void *)a->sa_sigaction; }
static bool is_fn(void *h) { return h != (void *)SIG_DFL && h != (void *)SIG_IGN && h != (void *)SIG_ERR; }
/* the host handler h with sig's delivery; a window it interrupted is left at BLOCK while it runs (a way out the
 * interposers do not see, a C++ throw, stays safe), then the selector follows the pc it returns to */
static void host_sig_call(int sig, siginfo_t *si, void *ucv, void *h)
{
    greg_t *g = ((ucontext_t *)ucv)->uc_mcontext.gregs;
    uintptr_t pc = (uintptr_t)g[REG_RIP], rsp = (uintptr_t)g[REG_RSP];
    if (!sud_on || !tt_sud_sp ||
        (__atomic_load_n(&tt_sud_selector, __ATOMIC_RELAXED) && !in_span(pc, tt_sud_host_entry, tt_sud_host_popped) &&
         !in_span(pc, tt_sud_host_entry32, tt_sud_host_entry32_end))) {
        ((sa_fn)h)(sig, si, ucv);   /* (no window: three arguments whatever the flags, as the kernel passes them) */
        return;
    }
    __atomic_store_n(&tt_sud_selector, 1, __ATOMIC_RELAXED);
    ((sa_fn)h)(sig, si, ucv);
    uintptr_t npc = (uintptr_t)g[REG_RIP], nsp = (uintptr_t)g[REG_RSP];
    int e = errno;
    if (npc == pc && nsp == rsp) tt_syscall_pc_set(pc);
    else sud_leave(nsp, true, npc);
    errno = e;
}
/* the kernel's forced delivery of a fault (an ignored or blocked one is reset to the default and still delivered) */
static bool forced_sig(int sig, const siginfo_t *si)
{
    return si->si_code > 0 && (sig == SIGSEGV || sig == SIGBUS || sig == SIGILL || sig == SIGFPE || sig == SIGTRAP || sig == SIGSYS);
}
static void host_sig_entry(int sig, siginfo_t *si, void *ucv)
{
    void *h = __atomic_load_n((void **)&hact[sig].sa_sigaction, __ATOMIC_ACQUIRE);
    if (is_fn(h)) { host_sig_call(sig, si, ucv, h); return; }
    /* The program's action is the default or ignore (a stale host_sig_entry: seh.cpp's prev_actions, prev_sigsys,
     * a raw rt_sigaction; SIG_DFL is set kernel first otherwise). Bug: it returned, and a host crash handler's
     * signal(SIGSEGV, SIG_DFL) turned the crash into an endless fault loop. */
    if (h == (void *)SIG_IGN && !forced_sig(sig, si)) return;
    struct sigaction d;
    memset(&d, 0, sizeof d);
    d.sa_handler = SIG_DFL;
    real_sigaction(sig, &d, NULL);
    /* a fault the instruction makes again ends there; anything else is sent again (blocked here unless SA_NODEFER) */
    if (!forced_sig(sig, si) || sig == SIGTRAP || sig == SIGSYS) syscall(SYS_tgkill, getpid(), (pid_t)syscall(SYS_gettid), sig);
}
/* Titania's handler of an owned signal hands it on (where it went to the previous action): true when a host
 * library's handler took it */
bool tt_signal_host_chain(int sig, siginfo_t *si, void *ucv)
{
    if (sig <= 0 || sig >= _NSIG) return false;
    void *h = __atomic_load_n((void **)&hact[sig].sa_sigaction, __ATOMIC_ACQUIRE);
    if (h == (void *)SIG_IGN && si->si_code <= 0) return true;   /* a raised one (glib's G_BREAKPOINT): ignored */
    if (!is_fn(h)) return false;
    int flags = hact[sig].sa_flags;
    if (flags & SA_RESETHAND) __atomic_store_n((void **)&hact[sig].sa_sigaction, (void *)SIG_DFL, __ATOMIC_RELEASE);
    /* the mask the kernel would have applied: the interrupted one, sa_mask and sig (Titania's handler may block
     * everything: SIGSYS's). Never SIGSYS: a host system call in the handler would kill the process. */
    sigset_t m, old;
    sigemptyset(&m);
    memcpy(&m, &((ucontext_t *)ucv)->uc_sigmask, 8);   /* (the kernel's 64 bits) */
    sigorset(&m, &m, &hact[sig].sa_mask);
    if (!(flags & SA_NODEFER)) sigaddset(&m, sig);
    sigdelset(&m, SIGSYS);
    pthread_sigmask(SIG_SETMASK, &m, &old);
    host_sig_call(sig, si, ucv, h);
    pthread_sigmask(SIG_SETMASK, &old, NULL);
    return true;
}
/* Titania's realtime signals (suspend, stack dump, socket wake): a delivery that is not Titania's own (a tgkill or
 * rt_tgsigqueueinfo from this process) goes to a host handler recorded on it. true when one took it. */
bool tt_signal_foreign(int sig, siginfo_t *si, void *ucv)
{
    if ((si->si_code == SI_TKILL || si->si_code == SI_QUEUE) && si->si_pid == getpid()) return false;
    return tt_signal_host_chain(sig, si, ucv);
}
/* Titania's handler stays first on sig: it is installed and is one of these */
static bool owned_sig(int sig, const struct sigaction *k)
{
    bool first = sig == SIGSYS || sig == SIGSEGV || sig == SIGBUS || sig == SIGILL || sig == SIGFPE || sig == SIGTRAP ||
                 sig == SIGRTMIN + 4 /* SIG_SUSPEND */ || sig == SIGRTMIN + 6 /* SIG_STACKDUMP */ || sig == SIGRTMIN + 7 /* SIG_SOCKWAKE */;
    void *h = act_fn(k);
    return first && is_fn(h) && h != (void *)host_sig_entry && own_code(h);
}
/* (under hact_lock) the handler last: host_sig_entry reads it at any time */
static void set_hact(int sig, const struct sigaction *a)
{
    hact[sig].sa_mask = a->sa_mask;
    hact[sig].sa_flags = a->sa_flags;
    hact[sig].sa_restorer = a->sa_restorer;
    __atomic_store_n((void **)&hact[sig].sa_sigaction, act_fn(a), __ATOMIC_RELEASE);
}
static int host_sigaction(int sig, const struct sigaction *act, struct sigaction *old)
{
    if (sig <= 0 || sig >= _NSIG || sig == SIGKILL || sig == SIGSTOP) return real_sigaction(sig, act, old);
    /* every signal but the synchronous ones (a handler that calls sigaction on this thread would spin) */
    sigset_t all, mask;
    sigfillset(&all);
    for (int s : { SIGSYS, SIGSEGV, SIGBUS, SIGILL, SIGFPE, SIGTRAP }) sigdelset(&all, s);
    pthread_sigmask(SIG_BLOCK, &all, &mask);
    while (__atomic_exchange_n(&hact_lock, 1, __ATOMIC_ACQUIRE)) sched_yield();
    struct sigaction k, prev = hact[sig];
    int r = real_sigaction(sig, NULL, &k);
    if (!r && owned_sig(sig, &k)) {   /* recorded only */
        if (act) set_hact(sig, act);
        static bool rt_told;
        if (act && is_fn(act_fn(act)) && sig >= SIGRTMIN && !rt_told) {
            rt_told = true;
            TT_TRACE("syscall: a host library's handler on signal %d (Titania's): it gets only deliveries from outside\n", sig);
        }
        if (old) *old = prev;
    } else if (!r) {
        if (act && is_fn(act_fn(act))) {   /* the handler first, then host_sig_entry */
            set_hact(sig, act);
            struct sigaction a = *act;
            a.sa_sigaction = host_sig_entry;
            a.sa_flags |= SA_SIGINFO;
            sigdelset(&a.sa_mask, SIGSYS);   /* (a host system call in it would kill the process: kernel's forced SIGSYS) */
            r = real_sigaction(sig, &a, NULL);
            if (r) set_hact(sig, &prev);
        } else if (act) {                  /* SIG_DFL, SIG_IGN: the kernel first (a delivery in between runs the old handler) */
            r = real_sigaction(sig, act, NULL);
            if (!r) set_hact(sig, act);
        }
        if (!r && old) {
            *old = k;
            if (act_fn(&k) == (void *)host_sig_entry) {
                old->sa_sigaction = prev.sa_sigaction;
                old->sa_mask = prev.sa_mask;
                old->sa_flags = (k.sa_flags & ~SA_SIGINFO) | (prev.sa_flags & SA_SIGINFO);
            }
        }
    }
    __atomic_store_n(&hact_lock, 0, __ATOMIC_RELEASE);
    int e = errno;
    pthread_sigmask(SIG_SETMASK, &mask, NULL);
    errno = e;
    return r;
}
static int any_sigaction(const void *ra, int sig, const struct sigaction *act, struct sigaction *old)
{
    return own_code(ra) ? real_sigaction(sig, act, old) : host_sigaction(sig, act, old);
}
/* signal (BSD: SA_RESTART, sig blocked in it) and System V's (one shot, not blocked) on top */
static sighandler_t any_signal(const void *ra, int sig, sighandler_t h, int flags, bool self_mask)
{
    struct sigaction a, o;
    if (h == SIG_ERR || sig <= 0 || sig >= _NSIG) { errno = EINVAL; return SIG_ERR; }
    memset(&a, 0, sizeof a);
    a.sa_handler = h;
    sigemptyset(&a.sa_mask);
    if (self_mask) sigaddset(&a.sa_mask, sig);
    a.sa_flags = flags;
    return any_sigaction(ra, sig, &a, &o) ? SIG_ERR : o.sa_handler;
}
extern "C" {
extern sighandler_t bsd_signal(int, sighandler_t) noexcept;
extern sighandler_t __sysv_signal(int, sighandler_t) noexcept;
extern int __sigaction(int, const struct sigaction *, struct sigaction *) noexcept;
__attribute__((visibility("default"), noinline, noclone)) int sigaction(int sig, const struct sigaction *act, struct sigaction *old) noexcept
{
    return any_sigaction(__builtin_return_address(0), sig, act, old);
}
__attribute__((visibility("default"), noinline, noclone)) int __sigaction(int sig, const struct sigaction *act, struct sigaction *old) noexcept
{
    return any_sigaction(__builtin_return_address(0), sig, act, old);
}
__attribute__((visibility("default"), noinline, noclone)) sighandler_t signal(int sig, sighandler_t h) noexcept
{
    return any_signal(__builtin_return_address(0), sig, h, SA_RESTART, true);
}
__attribute__((visibility("default"), noinline, noclone)) sighandler_t bsd_signal(int sig, sighandler_t h) noexcept
{
    return any_signal(__builtin_return_address(0), sig, h, SA_RESTART, true);
}
__attribute__((visibility("default"), noinline, noclone)) sighandler_t ssignal(int sig, sighandler_t h) noexcept
{
    return any_signal(__builtin_return_address(0), sig, h, SA_RESTART, true);
}
__attribute__((visibility("default"), noinline, noclone)) sighandler_t sysv_signal(int sig, sighandler_t h) noexcept
{
    return any_signal(__builtin_return_address(0), sig, h, SA_RESETHAND | SA_NODEFER, false);
}
__attribute__((visibility("default"), noinline, noclone)) sighandler_t __sysv_signal(int sig, sighandler_t h) noexcept
{
    return any_signal(__builtin_return_address(0), sig, h, SA_RESETHAND | SA_NODEFER, false);
}
/* glibc's: SIG_HOLD blocks sig, anything else is installed (no flags) and unblocks it; SIG_HOLD back when it was blocked */
__attribute__((visibility("default"), noinline, noclone)) sighandler_t sigset(int sig, sighandler_t h) noexcept
{
    const void *ra = __builtin_return_address(0);
    sigset_t s, os;
    struct sigaction a, o;
    if (h == SIG_ERR || sig <= 0 || sig >= _NSIG) { errno = EINVAL; return SIG_ERR; }
    sigemptyset(&s); sigaddset(&s, sig);
    if (h == SIG_HOLD) {
        if (sigprocmask(SIG_BLOCK, &s, &os) < 0) return SIG_ERR;
        if (sigismember(&os, sig)) return SIG_HOLD;
        return any_sigaction(ra, sig, NULL, &o) ? SIG_ERR : o.sa_handler;
    }
    memset(&a, 0, sizeof a);
    a.sa_handler = h;
    sigemptyset(&a.sa_mask);
    if (any_sigaction(ra, sig, &a, &o) || sigprocmask(SIG_UNBLOCK, &s, &os) < 0) return SIG_ERR;
    return sigismember(&os, sig) ? SIG_HOLD : o.sa_handler;
}
}
/* For SuspendThread's stop (process.cpp pc_no_stop) on the calling thread: 0 not in the host entries; 1 on their
 * system call (about to make it, put back on it to restart it, or just returned from it), *caller the host code
 * that made it; 2 anywhere else in them (a few instructions: ask again). */
int tt_syscall_host_entry_pc(uintptr_t pc, uintptr_t *caller)
{
    if (in_span(pc, tt_sud_host_entry, tt_sud_host_entry_end)) {
        if (pc != (uintptr_t)tt_sud_host_syscall && pc != (uintptr_t)tt_sud_host_syscall + 2) return 2;
        uintptr_t *sp = tt_sud_sp;
        *caller = sp && sp > tt_sud_resume ? sp[-1] - 2 : 0;
        return 1;
    }
    if (in_span(pc, tt_sud_host_entry32, tt_sud_host_entry32_end)) {
        if (pc != (uintptr_t)tt_sud_host_int80 && pc != (uintptr_t)tt_sud_host_int80 + 2) return 2;
        *caller = tt_sud_resume32 - 2;
        return 1;
    }
    return 0;
}

/* host code: an ELF object ld.so has loaded (Titania, libc, ld.so, host libraries; _dl_find_object takes no lock
 * and is async-signal-safe) or the vDSO. Anything else is the program's: its modules, builtin images (ntdll's
 * stubs), memory it allocated, the process heap, host memory it made executable. */
static bool host_code(uintptr_t pc)
{
    if (pc - vdso_lo < vdso_len) return true;
    struct dl_find_object o;
    return _dl_find_object((void *)pc, &o) == 0;
}
/* Windows' system call from the program's code at pc (the address after the instruction): continue in
 * tt_sud_nt_entry. Also the fault handler's way for "int 0x2e". */
void tt_syscall_redirect(void *ucv, uintptr_t resume)
{
    greg_t *g = ((ucontext_t *)ucv)->uc_mcontext.gregs;
    /* TITANIA_RELAY=1: the program's own system calls in the ring; off, a flag load and nothing else (review 258 M1) */
    extern void tt_relay_note(const char *name);
    extern int tt_relay_ring_on;
    if (__builtin_expect(__atomic_load_n(&tt_relay_ring_on, __ATOMIC_RELAXED), 0) && (uint64_t)g[REG_RAX] < NSYS) tt_relay_note(sc_list[g[REG_RAX]].name);
    g[REG_RCX] = g[REG_R10];   /* argument 1: the stub's "mov r10, rcx" */
    g[REG_R11] = (greg_t)resume;
    g[REG_RIP] = (greg_t)(uintptr_t)tt_sud_nt_entry;
}
/* host code's system call made inside the SIGSYS handler: what goes on after it is pc, its result in rax (rcx and r11
 * as the instruction leaves them). rt_sigprocmask acts on the mask the handler's return puts back; a new thread or
 * a vfork cannot be made from here */
static void sud_call_here(ucontext_t *uc, uintptr_t pc)
{
    greg_t *g = uc->uc_mcontext.gregs;
    static int once;
    if (!__atomic_exchange_n(&once, 1, __ATOMIC_RELAXED)) {
        static const char msg[] = "titania: syscall: host system calls nested too deeply: made in the SIGSYS handler\n";
        ssize_t w = write(2, msg, sizeof msg - 1); (void)w;
    }
    long nr = (long)g[REG_RAX], r;
    if (nr == SYS_clone || nr == SYS_clone3 || nr == SYS_vfork) {
        static const char msg[] = "titania: syscall: clone nested too deeply (tt_sud_resume overflow): abort\n";
        ssize_t w = write(2, msg, sizeof msg - 1); (void)w;
        abort();
    }
    if (nr == SYS_rt_sigprocmask) {
        int how = (int)g[REG_RDI];
        const uint64_t *set = (const uint64_t *)g[REG_RSI];
        uint64_t *old = (uint64_t *)g[REG_RDX], m;
        memcpy(&m, &uc->uc_sigmask, sizeof m);
        r = 0;
        if (g[REG_R10] != 8) r = -EINVAL;
        else if (set && how != SIG_BLOCK && how != SIG_UNBLOCK && how != SIG_SETMASK) r = -EINVAL;
        else {
            if (old) *old = m;
            if (set) {
                uint64_t n = how == SIG_BLOCK ? m | *set : how == SIG_UNBLOCK ? m & ~*set : *set;
                n &= ~((1ull << (SIGKILL - 1)) | (1ull << (SIGSTOP - 1)));
                memcpy(&uc->uc_sigmask, &n, sizeof n);
            }
        }
    } else {
        int e = errno;
        r = syscall(nr, g[REG_RDI], g[REG_RSI], g[REG_RDX], g[REG_R10], g[REG_R8], g[REG_R9]);
        if (r == -1) r = -errno;
        errno = e;
    }
    g[REG_RAX] = (greg_t)r;
    g[REG_RCX] = (greg_t)pc;
    g[REG_R11] = g[REG_EFL];
    g[REG_RIP] = (greg_t)pc;
}
static void sigsys_handler(int sig, siginfo_t *si, void *ucv)
{
    ucontext_t *uc = (ucontext_t *)ucv;
    if (si->si_code != SYS_USER_DISPATCH) {   /* not ours (seccomp, kill): a host library's handler, or what was there before */
        if (tt_signal_host_chain(sig, si, ucv)) return;
        if ((prev_sigsys.sa_flags & SA_SIGINFO) && prev_sigsys.sa_sigaction) { prev_sigsys.sa_sigaction(sig, si, ucv); return; }
        if (prev_sigsys.sa_handler != SIG_DFL && prev_sigsys.sa_handler != SIG_IGN) { prev_sigsys.sa_handler(sig); return; }
        if (prev_sigsys.sa_handler == SIG_IGN) return;
        /* (libc's, not the exported signal: in this file GCC inlined it with the handler's return address, libc's
         * __restore_rt, as a host library's caller. SIG_DFL was only recorded, and raise looped for ever.) */
        struct sigaction d;
        memset(&d, 0, sizeof d);
        d.sa_handler = SIG_DFL;
        real_sigaction(SIGSYS, &d, NULL);
        raise(SIGSYS);
        return;
    }
    greg_t *g = uc->uc_mcontext.gregs;
    uintptr_t pc = (uintptr_t)g[REG_RIP];   /* after the instruction (2 bytes, either form) */
    /* a window's own system call at BLOCK: a host handler that interrupted it left by setcontext, swapcontext or a
     * longjmp inside itself and reset the selector. The window still holds its slot: ALLOW, and again (repeated
     * through the entry the int 0x80 form would jump to itself for ever) */
    if (pc - 2 == (uintptr_t)tt_sud_host_syscall || pc - 2 == (uintptr_t)tt_sud_host_int80) {
        /* the window never moves rsp: its rsp is the one its slot recorded. Anything else (the program jumped there
         * with its own registers, two windows left out of order) never runs at ALLOW nor as host code's call: an
         * execute access violation there, which the program gets when it called it (review 185 M2) */
        uintptr_t rsp = (uintptr_t)g[REG_RSP];
        bool held = pc - 2 == (uintptr_t)tt_sud_host_syscall
            ? tt_sud_sp && tt_sud_sp > tt_sud_resume && tt_sud_rsp[tt_sud_sp - tt_sud_resume - 1] == rsp
            : tt_sud_rsp32 && tt_sud_rsp32 == rsp;
        g[REG_RIP] = (greg_t)(pc - 2);
        if (held) { __atomic_store_n(&tt_sud_selector, 0, __ATOMIC_RELAXED); return; }
        extern void tt_fault_exec(void *ucv);   /* seh.cpp */
        tt_fault_exec(ucv);
        if ((uintptr_t)g[REG_RIP] != pc - 2) return;
        static const char msg[] = "titania: syscall: a host system call entry reached without its slot: abort\n";
        ssize_t w = write(2, msg, sizeof msg - 1); (void)w;
        abort();
    }
    if (si->si_arch != 0xC000003E) {        /* int 0x80 (AUDIT_ARCH_I386) */
        /* in the program's code a #GP on Windows: the access violation (bug: it ran as a Linux system call). Host code's,
         * or a fault nobody takes (the instruction would come back here): a Linux system call */
        if (!host_code(pc - 2)) {
            extern void tt_fault_gp(void *ucv, uint16_t err);   /* seh.cpp */
            g[REG_RIP] = (greg_t)(pc - 2);
            tt_fault_gp(ucv, 0x80 << 3 | 2);
            if ((uintptr_t)g[REG_RIP] != pc - 2) return;
        }
        tt_sud_resume32 = pc;
        tt_sud_rsp32 = (uintptr_t)g[REG_RSP];
        g[REG_RIP] = (greg_t)(uintptr_t)tt_sud_host_entry32;
        return;
    }
    if (!host_code(pc - 2)) { tt_syscall_redirect(ucv, pc); return; }
    /* a host signal handler's own return (its restorer outside libc): libc's, which is inside the range and
     * leaves the stack as it is (repeated in tt_sud_host_entry the call would never come back to reset the
     * selector) */
    if (g[REG_RAX] == SYS_rt_sigreturn && sud_restorer) { g[REG_RIP] = (greg_t)sud_restorer; return; }
    uintptr_t *sp = tt_sud_sp;
    if (!sp) sp = tt_sud_resume;
    if (sp >= tt_sud_resume + SUD_NEST) {
        /* nested deeper than any signal handler goes (slots leaked by windows left for good): never a wild jump (review
         * 127: the 9th level overwrote the 8th's slot, which then went on at the 7th's address). The call is made
         * here, through libc's syscall() (in the range), and the code goes on after it (review 185 L1) */
        sud_call_here(uc, pc);
        return;
    }
    *sp = pc;
    tt_sud_rsp[sp - tt_sud_resume] = (uintptr_t)g[REG_RSP];
    tt_sud_sp = sp + 1;
    g[REG_RIP] = (greg_t)(uintptr_t)tt_sud_host_entry;
}
/* the executable segment of the object that holds addr */
struct seg_find { uintptr_t addr, lo, hi; };
static int seg_cb(struct dl_phdr_info *info, size_t, void *arg)
{
    seg_find *f = (seg_find *)arg;
    for (int i = 0; i < info->dlpi_phnum; i++) {
        const ElfW(Phdr) *ph = &info->dlpi_phdr[i];
        if (ph->p_type != PT_LOAD || !(ph->p_flags & PF_X)) continue;
        uintptr_t lo = info->dlpi_addr + ph->p_vaddr, hi = lo + ph->p_memsz;
        if (f->addr >= lo && f->addr < hi) { f->lo = lo; f->hi = hi; return 1; }
    }
    return 0;
}
/* the vDSO's executable segment (its fallback system calls are host code) */
static void vdso_range(void)
{
    const uint8_t *b = (const uint8_t *)getauxval(AT_SYSINFO_EHDR);
    if (!b) return;
    const ElfW(Ehdr) *eh = (const ElfW(Ehdr) *)b;
    const ElfW(Phdr) *ph = (const ElfW(Phdr) *)(b + eh->e_phoff);
    uintptr_t load = 0, lo = 0, hi = 0;
    for (int i = 0; i < eh->e_phnum; i++) if (ph[i].p_type == PT_LOAD) { load = (uintptr_t)b - ph[i].p_vaddr + ph[i].p_offset; break; }
    for (int i = 0; i < eh->e_phnum; i++) {
        if (ph[i].p_type != PT_LOAD || !(ph[i].p_flags & PF_X)) continue;
        uintptr_t l = load + ph[i].p_vaddr, h = l + ph[i].p_memsz;
        if (!lo || l < lo) lo = l;
        if (h > hi) hi = h;
    }
    vdso_lo = lo; vdso_len = hi - lo;
}
static void sud_init(const char *exe)
{
    const char *e = getenv("TITANIA_SYSCALL_DISPATCH");
    if (e && !strcmp(e, "0")) { TT_TRACE("syscall: TITANIA_SYSCALL_DISPATCH=0: no Syscall User Dispatch\n"); return; }
    extern int tt_anticheat_main_launcher(void);   /* anticheat.cpp: process.cpp named the program's kind already */
    if (exe && tt_anticheat_main_launcher() == 2) { TT_TRACE("syscall: the EOS bootstrapper makes Linux system calls: no Syscall User Dispatch\n"); return; }
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_sigaction = sigsys_handler;
    sa.sa_flags = SA_SIGINFO | SA_ONSTACK;   /* SA_ONSTACK: the program's stack may be at its end */
    sigfillset(&sa.sa_mask);                 /* nothing nests into the few instructions of the handler */
    if (real_sigaction(SIGSYS, &sa, &prev_sigsys)) return;   /* (libc's: Titania's own) */
    /* The range: the code of the library that holds the signal return trampoline (libc's __restore_rt: a
     * sigreturn from outside the range would be dispatched itself) and the system call wrappers. */
    struct sigaction now;
    seg_find f = { 0, 0, 0 };
    if (!real_sigaction(SIGSYS, NULL, &now) && now.sa_restorer) { f.addr = (uintptr_t)now.sa_restorer; dl_iterate_phdr(seg_cb, &f); }
    seg_find g = { (uintptr_t)(void *)&syscall, 0, 0 };
    dl_iterate_phdr(seg_cb, &g);
    if (!f.lo || g.lo != f.lo) {
        TT_TRACE("syscall: libc's code not found (restorer %p, syscall %p): no Syscall User Dispatch\n", (void *)f.addr, (void *)g.addr);
        real_sigaction(SIGSYS, &prev_sigsys, NULL);
        return;
    }
    sud_lo = f.lo; sud_len = f.hi - f.lo; sud_restorer = f.addr;
    vdso_range();
    /* Linux 5.11+: probe with ON then OFF (ALLOW: no SIGSYS). For an EOS game on a thread of its own, not on the
     * original thread: the EOS bootstrapper's module traces that one and counts its prctl calls (anticheat.cpp
     * tt_anticheat_name_prepare); a probe there made it set up before the image was mapped. */
    extern bool tt_anticheat_eos_game(void);
    void *(*probe)(void *) = [](void *) -> void * {
        static uint8_t sel = 0;   /* ALLOW */
        if (prctl(PR_SET_SYSCALL_USER_DISPATCH, PR_SYS_DISPATCH_ON, sud_lo, sud_len, &sel)) return (void *)(intptr_t)errno;
        prctl(PR_SET_SYSCALL_USER_DISPATCH, PR_SYS_DISPATCH_OFF, 0, 0, 0);
        return NULL;
    };
    void *perr;
    pthread_t pt;
    pthread_attr_t a;
    bool threaded = false;
    if (tt_anticheat_eos_game() && !pthread_attr_init(&a)) {
        pthread_attr_setstacksize(&a, 64 * 1024);   /* not the default 8 MB, which glibc would keep cached */
        threaded = !pthread_create(&pt, &a, probe, NULL);
        pthread_attr_destroy(&a);
        if (!threaded) TT_TRACE("syscall: the probe thread could not start: probing on the original thread\n");
    }
    if (threaded) pthread_join(pt, &perr);
    else perr = probe(NULL);
    if (perr) {
        TT_TRACE("syscall: no Syscall User Dispatch (Linux 5.11+: %s): system calls the program makes itself run as Linux system calls\n", strerror((int)(intptr_t)perr));
        real_sigaction(SIGSYS, &prev_sigsys, NULL);
        return;
    }
    sud_on = true;
    TT_TRACE("syscall: Syscall User Dispatch on, libc's code %#lx-%#lx\n", (unsigned long)sud_lo, (unsigned long)(sud_lo + sud_len));
}
/* thread_bind (process.cpp): the calling thread runs Windows code from now on */
void tt_syscall_thread_init(void)
{
    if (!sud_on) return;
    /* A host thread given a TEB (a GL/Vulkan debug callback, unixlib) may have started with every signal blocked:
     * with SIGSYS blocked, its next system call outside libc (ld.so in a dlopen, the vDSO's fallback) would kill
     * the process (the kernel forces the signal, at its default action) */
    sigset_t s; sigemptyset(&s); sigaddset(&s, SIGSYS);
    pthread_sigmask(SIG_UNBLOCK, &s, NULL);
    pthread_attr_t a;
    if (pthread_getattr_np(pthread_self(), &a) == 0) {
        void *lo; size_t sz;
        if (!pthread_attr_getstack(&a, &lo, &sz)) { sud_stk_lo = (uintptr_t)lo; sud_stk_hi = (uintptr_t)lo + sz; }
        pthread_attr_destroy(&a);
    }
    tt_sud_sp = tt_sud_resume;
    tt_sud_selector = 1;   /* SYSCALL_DISPATCH_FILTER_BLOCK, for the thread's life */
    if (prctl(PR_SET_SYSCALL_USER_DISPATCH, PR_SYS_DISPATCH_ON, sud_lo, sud_len, &tt_sud_selector)) {
        static int once;
        if (!__atomic_exchange_n(&once, 1, __ATOMIC_RELAXED)) TT_TRACE("syscall: Syscall User Dispatch failed on a thread: %s\n", strerror(errno));
    }
}
bool tt_syscall_dispatch_active(void) { return sud_on; }
#else
/* ---- WOW64's transition (i386): "call dword ptr fs:[0xC0]" with eax = the number, [esp] the return into the
 * stub, [esp + 4] the stub's caller and the arguments from [esp + 8]. The builtins are stdcall: the arguments
 * are pushed again, the builtin pops them, and the transition returns into the stub (which pops the originals). */
extern "C" char tt_wow64_transition[];
__asm__(".pushsection .text\n"
        ".globl tt_wow64_transition\n.hidden tt_wow64_transition\n.type tt_wow64_transition,@function\n"
        "tt_wow64_transition:\n"
        "    .cfi_startproc\n"
        "    pushl %ebp\n"
        "    .cfi_adjust_cfa_offset 4\n"
        "    .cfi_rel_offset %ebp, 0\n"
        "    movl %esp, %ebp\n"
        "    .cfi_def_cfa_register %ebp\n"
        "    pushl %ebx\n"
        "    .cfi_offset %ebx, -12\n"
        "    call 6f\n"
        "6:  popl %ebx\n"
        "    addl $_GLOBAL_OFFSET_TABLE_+(.-6b), %ebx\n"
        "    andl $0x1FFF, %eax\n"               /* bit 12: the second table (win32k, win32u's numbers) */
        "    cmpl $0x1000, %eax\n"
        "    jae 8f\n"
        "    cmpl tt_nt_syscall_count@GOTOFF(%ebx), %eax\n"
        "    jae 3f\n"
        "    movl tt_nt_syscall_fn@GOTOFF(%ebx,%eax,4), %edx\n"
        "    testl %edx, %edx\n"
        "    jz 4f\n"
        "    movzbl tt_nt_syscall_nargs@GOTOFF(%ebx,%eax), %ecx\n"
        "9:\n"
        "    andl $-16, %esp\n"
        "    leal (,%ecx,4), %eax\n"
        "    subl %eax, %esp\n"
        "    andl $-16, %esp\n"
        "    testl %ecx, %ecx\n"
        "    jz 5f\n"
        "1:  movl 8(%ebp,%ecx,4), %eax\n"       /* argument n: [ebp + 12 + 4 (n-1)] */
        "    movl %eax, -4(%esp,%ecx,4)\n"
        "    decl %ecx\n"
        "    jnz 1b\n"
        "5:  call *%edx\n"
        "    jmp 7f\n"
        "8:  cmpl tt_w32_syscall_end@GOTOFF(%ebx), %eax\n"
        "    jae 3f\n"
        "    movl tt_w32_syscall_fn-0x4000@GOTOFF(%ebx,%eax,4), %edx\n"
        "    testl %edx, %edx\n"
        "    jz 4f\n"
        "    movzbl tt_w32_syscall_nargs-0x1000@GOTOFF(%ebx,%eax), %ecx\n"
        "    jmp 9b\n"
        "3:  movl $0xC000001C, %eax\n"          /* STATUS_INVALID_SYSTEM_SERVICE */
        "    jmp 7f\n"
        "4:  pushl %eax\n"
        "    call tt_syscall_unimplemented\n"
        "7:  movl -4(%ebp), %ebx\n"
        "    movl %ebp, %esp\n"
        "    popl %ebp\n"
        "    .cfi_def_cfa %esp, 4\n"
        "    ret\n"
        "    .cfi_endproc\n"
        ".size tt_wow64_transition, .-tt_wow64_transition\n"
        ".popsection\n");
void *tt_syscall_wow64_transition(void) { return tt_wow64_transition; }
/* ntdll!Wow64Transition: the pointer Windows 10's WOW64 stubs call through (code that makes its own stubs reads it) */
static void *wow64_transition_ptr = tt_wow64_transition;
TT_EXPORTS("ntdll", syscall_wow64, { "Wow64Transition", (void *)&wow64_transition_ptr })
void tt_syscall_thread_init(void) {}
void tt_syscall_pc_set(uintptr_t) {}
void tt_syscall_context_moved(uintptr_t, uintptr_t) {}
long tt_syscall_resume_depth(void) { return 0; }
uintptr_t tt_syscall_host_syscall_pc(void) { return 0; }
int tt_syscall_host_entry_pc(uintptr_t, uintptr_t *) { return 0; }
bool tt_signal_host_chain(int, siginfo_t *, void *) { return false; }
bool tt_signal_foreign(int, siginfo_t *, void *) { return false; }
bool tt_syscall_dispatch_active(void) { return false; }
bool tt_syscall_instrument(bool) { return false; }
const void *tt_sud_unwrap_caller(const void *ra) { return ra; }
/* (no longjmp of the executable's own on i386: libc's) */
extern "C" void tt_real_siglongjmp(struct __jmp_buf_tag *env, int val) { siglongjmp(env, val); }
#endif

/* process start (main, before the first Windows thread binds), after KUSER_SHARED_DATA */
void tt_syscall_init(const char *exe)
{
    table_init();
#ifdef __x86_64__
    stubs_init();
    sud_init(exe);
#else
    (void)exe;
#endif
}

/*
 * Topic 552: kernel32.dll Wave K32-3 — Final 71 kernel32-only exports (70 since ConsoleSubst left)
 * (plan-kernel-waves.md K32-3), bringing kernel32.dll to 100.0% (1,584/1,584).
 *
 * Groups (all 70 registered exclusively under TT_EXPORTS("kernel32", ...)):
 *   ConsoleSubst is gone: Windows 11 26100 exports it on neither x64 nor x86 (surface oracle).
 *   1. Console Internals (23):
 *      ConsoleMenuControl, GetConsoleCharType, GetConsoleCursorMode,
 *      GetConsoleHardwareState, GetConsoleHistoryInfo, InvalidateConsoleDIBits,
 *      RegisterConsoleIME, RegisterConsoleOS2, RegisterConsoleVDM,
 *      SetConsoleCommandHistoryMode, SetConsoleCursor, SetConsoleCursorMode,
 *      SetConsoleHardwareState, SetConsoleHistoryInfo, SetConsoleLocalEUDC,
 *      SetConsoleMaximumWindowSize, SetConsoleMenuClose,
 *      SetConsoleNumberOfCommandsA, SetConsoleNumberOfCommandsW,
 *      SetConsoleOS2OemFormat, SetConsolePalette, ShowConsoleCursor,
 *      UnregisterConsoleIME
 *   2. VDM / WOW16 / Session Path (12):
 *      DosPathToSessionPathA, DosPathToSessionPathW, ExitVDM, GetNextVDMCommand,
 *      GetVDMCurrentDirectories, RegisterWowBaseHandlers, RegisterWowExec,
 *      SetVDMCurrentDirectories, VDMConsoleOperation, VDMOperationStarted,
 *      WriteConsoleInputVDMA, WriteConsoleInputVDMW
 *   3. Base* / Basep* / AppCompat / Elevation / WER / LS-SL Callbacks (35):
 *      AllocLSCallback, BaseAttachCompleteThunk, BaseCheckRunApp,
 *      BaseCleanupAppcompatCache, BaseFormatTimeOut, BaseGenerateAppCompatData,
 *      BaseInitAppcompatCache, BaseProcessInitPostImport, BaseQueryModuleData,
 *      BaseSetLastNTError, BaseVerifyUnicodeString,
 *      Basep8BitStringToDynamicUnicodeString,
 *      BasepAllocateActivationContextActivationBlock,
 *      BasepAnsiStringToDynamicUnicodeString, BasepCheckAppCompat,
 *      BasepCheckBadapp, BasepCheckWinSaferRestrictions,
 *      BasepFreeActivationContextActivationBlock, BasepFreeAppCompatData,
 *      BasepMapModuleHandle, CheckElevation, CheckElevationEnabled,
 *      CheckForReadOnlyResource, FreeLSCallback, GetLSCallbackTarget,
 *      GetLSCallbackTemplate, GetSLCallbackTarget, GetSLCallbackTemplate,
 *      IsLSCallback, IsSLCallback, RegisterSysMsgHandler,
 *      WerpCleanupMessageMapping, WerpInitiateRemoteRecovery,
 *      WerpNotifyLoadStringResourceEx, WerpStringLookup
 */
#include "titania.h"
#include "util/k32_alloc.h"
#include "util/ascii.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/code_ptr.h"
#include "util/try_alloc.h"
#include "codepage.h"

#include <limits.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <string>
#include <unordered_map>
#include <vector>

extern int tt_console_kind(HANDLE h);
extern bool tt_file_apis_oem;

namespace {

typedef LONG HRESULT;

#ifndef S_OK
#define S_OK ((HRESULT)0)
#endif
#ifndef E_INVALIDARG
#define E_INVALIDARG ((HRESULT)0x80070057)
#endif
#ifndef E_OUTOFMEMORY
#define E_OUTOFMEMORY ((HRESULT)0x8007000E)
#endif
#ifndef E_FAIL
#define E_FAIL ((HRESULT)0x80004005)
#endif

constexpr DWORD ERR_SUCCESS_K32           = 0;
constexpr DWORD ERR_INVALID_HANDLE_K32    = 6;
constexpr DWORD ERR_NOT_ENOUGH_MEM_K32    = 8;
constexpr DWORD ERR_NOT_SUPPORTED_K32     = 50;
constexpr DWORD ERR_INVALID_PARAM_K32     = 87;
constexpr DWORD ERR_CALL_NOT_IMPL_K32     = 120;
constexpr DWORD ERR_FILENAME_RANGE_K32    = 206;
constexpr DWORD ERR_NOACCESS_K32          = 998;
constexpr DWORD ERR_NO_UNICODE_TRANS_K32  = 1113;
constexpr DWORD ERR_NOT_FOUND_K32         = 1168;

constexpr NTSTATUS ST_SUCCESS_K32         = 0;
constexpr NTSTATUS ST_ACCESS_VIOL_K32     = (NTSTATUS)0xC0000005;
constexpr NTSTATUS ST_INVALID_PARAM_K32   = (NTSTATUS)0xC000000D;
constexpr NTSTATUS ST_NO_MEMORY_K32       = (NTSTATUS)0xC0000017;
constexpr NTSTATUS ST_NOT_FOUND_K32       = (NTSTATUS)0xC0000225;

constexpr HRESULT hr_from_win32_k32(DWORD err)
{
    return err == 0 ? S_OK : (HRESULT)((err & 0xFFFFu) | 0x80070000u);
}

/* Exact Win32 ABI structures */
struct COORD_K32 {
    short X;
    short Y;
};
static_assert(sizeof(COORD_K32) == 4, "COORD ABI size");

struct SMALL_RECT_K32 {
    short Left;
    short Top;
    short Right;
    short Bottom;
};
static_assert(sizeof(SMALL_RECT_K32) == 8, "SMALL_RECT ABI size");

struct CONSOLE_HISTORY_INFO_K32 {
    UINT  cbSize;
    UINT  HistoryBufferSize;
    UINT  NumberOfHistoryBuffers;
    DWORD dwFlags;
};
static_assert(sizeof(CONSOLE_HISTORY_INFO_K32) == 16, "CONSOLE_HISTORY_INFO ABI size");

/* ============================================================================
 * Core RAII, Probing & Guest-Heap Helpers
 * ============================================================================ */

struct SaveLastError {
    DWORD saved;
    SaveLastError() : saved(tt_get_last_error()) {}
    ~SaveLastError() { tt_set_last_error(saved); }
    SaveLastError(const SaveLastError &) = delete;
    SaveLastError &operator=(const SaveLastError &) = delete;
};

struct GuestScratch {
    BYTE *ptr;
    size_t cap;
    explicit GuestScratch(size_t n) : ptr((BYTE *)tt_heap_alloc(n, true)), cap(ptr ? n : 0) {}
    ~GuestScratch() { if (ptr) tt_heap_free(ptr); }
    GuestScratch(const GuestScratch &) = delete;
    GuestScratch &operator=(const GuestScratch &) = delete;
    explicit operator bool() const { return ptr != nullptr; }
};

template <class Fn>
static Fn builtin_fn(void **slot, const char *dll, const char *name)
{
    return (Fn)tt_cached_builtin(slot, dll, name);
}

template <typename T>
static bool read_guest(const T *p, T *out)
{
    return p && tt_peek_copy(out, p, sizeof(T));
}

template <typename T>
static bool write_guest(T *p, const T &val)
{
    return p && tt_poke_copy(p, &val, sizeof(T));
}

static bool probe_copy_wstr(const WCHAR *p, std::u16string &out, size_t max_chars, DWORD *err = nullptr)
{
    return tt_probe_copy_wstr_err(p, out, max_chars < SIZE_MAX ? max_chars + 1 : SIZE_MAX, err, ERR_FILENAME_RANGE_K32);
}

static bool probe_copy_astr(const char *p, std::string &out, size_t max_chars, DWORD *err = nullptr)
{
    return tt_probe_copy_astr_err(p, out, max_chars < SIZE_MAX ? max_chars + 1 : SIZE_MAX, err, ERR_FILENAME_RANGE_K32);
}

static std::u16string to_lower_ascii(const std::u16string &s) { return tt_u16_ascii_lower(s); }

static bool is_console_output(HANDLE h)
{
    if (tt_console_kind(h) == 'o') return true;
    tt_set_last_error(ERR_INVALID_HANDLE_K32);
    return false;
}

static bool is_console_input(HANDLE h)
{
    if (tt_console_kind(h) == 'i') return true;
    tt_set_last_error(ERR_INVALID_HANDLE_K32);
    return false;
}

static bool is_wide_cjk_char(WCHAR ch)
{
    return (ch >= 0x1100u && ch <= 0x115Fu) ||
           (ch >= 0x2E80u && ch <= 0xA4CFu) ||
           (ch >= 0xAC00u && ch <= 0xD7A3u) ||
           (ch >= 0xF900u && ch <= 0xFAFFu) ||
           (ch >= 0xFE10u && ch <= 0xFE19u) ||
           (ch >= 0xFE30u && ch <= 0xFE6Fu) ||
           (ch >= 0xFF00u && ch <= 0xFF60u) ||
           (ch >= 0xFFE0u && ch <= 0xFFE6u);
}

/* ============================================================================
 * Group 1: Console Internals (24 exports)
 * ============================================================================ */

template <class Map>
static bool map_insert_oom_ok(const Map &m, size_t extra_bytes = 0)
{
    size_t need = sizeof(typename Map::value_type) + 64u, next_sz = 0;
    if (!tt::checked_add(need, extra_bytes, &need) || !tt::checked_add(m.size(), (size_t)1u, &next_sz))
        return false;
    if (next_sz >= m.bucket_count()) {
        size_t base = m.bucket_count() > (size_t)16u ? m.bucket_count() : (size_t)16u;
        size_t bbytes = 0;
        if (!tt::checked_mul(base, (size_t)3u * sizeof(void *), &bbytes) || !tt::checked_add(need, bbytes, &need))
            return false;
    }
    return tt::try_alloc_probe(need);
}

struct ConsoleExtState {
    DWORD menu_cmd_low  = 0;
    DWORD menu_cmd_high = 0;
    bool  cursor_blink  = true;
    bool  cursor_db     = false;
    int   cursor_show_count = 0;
    DWORD hw_resolution = 0;
    DWORD hw_font       = 0;
    CONSOLE_HISTORY_INFO_K32 history = { sizeof(CONSOLE_HISTORY_INFO_K32), 50u, 4u, 0u };
    DWORD cmd_history_mode = 0;
    HANDLE cursor_handle = nullptr;
    HANDLE palette_handle = nullptr;
    UINT   palette_usage = 0;
    COORD_K32 max_window_size = { 80, 25 };
    bool  menu_close = true;
    bool  os2_registered = false;
    bool  os2_oem_format = false;
    bool  ime_registered = false;
    HWND  ime_hwnd = nullptr;
    DWORD ime_tid = 0;
    std::unordered_map<std::u16string, DWORD> exe_num_commands;
    std::unordered_map<WORD, std::vector<BYTE>> eudc_glyphs;
};

static pthread_mutex_t g_con_ext_state_lock = PTHREAD_MUTEX_INITIALIZER;
static ConsoleExtState g_con_state;

/* 1. ConsoleMenuControl (i386 @12) */
static WINAPI HANDLE tt_ConsoleMenuControl(HANDLE hConsoleOutput, DWORD dwCommandIdLow, DWORD dwCommandIdHigh)
{
    if (!is_console_output(hConsoleOutput)) return nullptr;
    if (dwCommandIdLow > dwCommandIdHigh) {
        tt_set_last_error(ERR_INVALID_PARAM_K32);
        return nullptr;
    }
    tt::ScopedLock lk(g_con_ext_state_lock);
    g_con_state.menu_cmd_low = dwCommandIdLow;
    g_con_state.menu_cmd_high = dwCommandIdHigh;
    return (HANDLE)(ULONG_PTR)0x00010011u;
}

/* 3. GetConsoleCharType (i386 @12: HANDLE + COORD(4) + PDWORD) */
static WINAPI BOOL tt_GetConsoleCharType(HANDLE hConsoleOutput, COORD_K32 coordCheck, DWORD *pdwType)
{
    if (!is_console_output(hConsoleOutput)) return FALSE;
    if (!pdwType) {
        tt_set_last_error(ERR_INVALID_PARAM_K32);
        return FALSE;
    }
    if (!tt_probe_write(pdwType, sizeof(DWORD))) {
        tt_set_last_error(ERR_NOACCESS_K32);
        return FALSE;
    }
    if (coordCheck.X < 0 || coordCheck.Y < 0) {
        tt_set_last_error(ERR_INVALID_PARAM_K32);
        return FALSE;
    }

    DWORD char_type = 0; /* CHAR_TYPE_SBCS */
    static void *s_rcoc;
    typedef BOOL (WINAPI *ReadConsoleOutputCharacterW_t)(HANDLE, WCHAR *, DWORD, COORD_K32, DWORD *);
    auto pRead = builtin_fn<ReadConsoleOutputCharacterW_t>(&s_rcoc, "kernel32", "ReadConsoleOutputCharacterW");
    if (pRead) {
        SaveLastError save_le;
        GuestScratch sc(16);
        if (sc) {
            WCHAR *ch_buf = (WCHAR *)sc.ptr;
            DWORD *nread  = (DWORD *)(sc.ptr + 8);
            if (pRead(hConsoleOutput, ch_buf, 1, coordCheck, nread) && *nread == 1) {
                if (is_wide_cjk_char(*ch_buf)) char_type = 2u; /* CHAR_TYPE_LEADING */
            }
        }
    }
    write_guest(pdwType, char_type);
    return TRUE;
}

/* 4. GetConsoleCursorMode (i386 @12) */
static WINAPI BOOL tt_GetConsoleCursorMode(HANDLE hConsoleOutput, BOOL *pbBlink, BOOL *pbDbEnable)
{
    if (!is_console_output(hConsoleOutput)) return FALSE;
    if (!pbBlink || !pbDbEnable) {
        tt_set_last_error(ERR_INVALID_PARAM_K32);
        return FALSE;
    }
    if (!tt_probe_write(pbBlink, sizeof(BOOL)) || !tt_probe_write(pbDbEnable, sizeof(BOOL))) {
        tt_set_last_error(ERR_NOACCESS_K32);
        return FALSE;
    }
    BOOL blink = TRUE, db = FALSE;
    {
        tt::ScopedLock lk(g_con_ext_state_lock);
        blink = g_con_state.cursor_blink ? TRUE : FALSE;
        db    = g_con_state.cursor_db ? TRUE : FALSE;
    }
    write_guest(pbBlink, blink);
    write_guest(pbDbEnable, db);
    return TRUE;
}

/* 5. GetConsoleHardwareState (i386 @12) */
static WINAPI BOOL tt_GetConsoleHardwareState(HANDLE hConsoleOutput, DWORD *pdwResolution, DWORD *pdwFont)
{
    if (!is_console_output(hConsoleOutput)) return FALSE;
    if (!pdwResolution || !pdwFont) {
        tt_set_last_error(ERR_INVALID_PARAM_K32);
        return FALSE;
    }
    if (!tt_probe_write(pdwResolution, sizeof(DWORD)) || !tt_probe_write(pdwFont, sizeof(DWORD))) {
        tt_set_last_error(ERR_NOACCESS_K32);
        return FALSE;
    }
    DWORD res = 0, font = 0;
    {
        tt::ScopedLock lk(g_con_ext_state_lock);
        res  = g_con_state.hw_resolution;
        font = g_con_state.hw_font;
    }
    write_guest(pdwResolution, res);
    write_guest(pdwFont, font);
    return TRUE;
}

/* 6. GetConsoleHistoryInfo (i386 @4) */
static WINAPI BOOL tt_GetConsoleHistoryInfo(CONSOLE_HISTORY_INFO_K32 *lpConsoleHistoryInfo)
{
    if (!lpConsoleHistoryInfo) {
        tt_set_last_error(ERR_INVALID_PARAM_K32);
        return FALSE;
    }
    CONSOLE_HISTORY_INFO_K32 cur = {};
    if (!read_guest(lpConsoleHistoryInfo, &cur) || !tt_probe_write(lpConsoleHistoryInfo, sizeof(cur))) {
        tt_set_last_error(ERR_NOACCESS_K32);
        return FALSE;
    }
    if (cur.cbSize != sizeof(CONSOLE_HISTORY_INFO_K32)) {
        tt_set_last_error(ERR_INVALID_PARAM_K32);
        return FALSE;
    }
    CONSOLE_HISTORY_INFO_K32 out = {};
    {
        tt::ScopedLock lk(g_con_ext_state_lock);
        out = g_con_state.history;
    }
    out.cbSize = sizeof(CONSOLE_HISTORY_INFO_K32);
    write_guest(lpConsoleHistoryInfo, out);
    return TRUE;
}

/* 7. InvalidateConsoleDIBits (i386 @8: HANDLE + const SMALL_RECT*) */
static WINAPI BOOL tt_InvalidateConsoleDIBits(HANDLE hConsoleOutput, const SMALL_RECT_K32 *lpRect)
{
    if (!is_console_output(hConsoleOutput)) return FALSE;
    if (!lpRect) {
        tt_set_last_error(ERR_INVALID_PARAM_K32);
        return FALSE;
    }
    SMALL_RECT_K32 r = {};
    if (!read_guest(lpRect, &r)) {
        tt_set_last_error(ERR_NOACCESS_K32);
        return FALSE;
    }
    if (r.Left > r.Right || r.Top > r.Bottom) {
        tt_set_last_error(ERR_INVALID_PARAM_K32);
        return FALSE;
    }
    return TRUE;
}

/* 8. RegisterConsoleIME (i386 @8) */
static WINAPI BOOL tt_RegisterConsoleIME(HWND hWndConsoleIME, DWORD *lpdwThreadId)
{
    if (!hWndConsoleIME) {
        tt_set_last_error(ERR_INVALID_PARAM_K32);
        return FALSE;
    }
    if (lpdwThreadId && !tt_probe_write(lpdwThreadId, sizeof(DWORD))) {
        tt_set_last_error(ERR_NOACCESS_K32);
        return FALSE;
    }
    static void *s_gctid;
    typedef DWORD (WINAPI *GetCurrentThreadId_t)(void);
    auto pGCTID = builtin_fn<GetCurrentThreadId_t>(&s_gctid, "kernel32", "GetCurrentThreadId");
    DWORD tid = pGCTID ? pGCTID() : 1u;
    {
        tt::ScopedLock lk(g_con_ext_state_lock);
        if (g_con_state.ime_registered) {
            tt_set_last_error(ERROR_ACCESS_DENIED);
            return FALSE;
        }
        g_con_state.ime_registered = true;
        g_con_state.ime_hwnd = hWndConsoleIME;
        g_con_state.ime_tid = tid;
    }
    if (lpdwThreadId) write_guest(lpdwThreadId, tid);
    return TRUE;
}

/* 9. RegisterConsoleOS2 (i386 @4) */
static WINAPI BOOL tt_RegisterConsoleOS2(BOOL fOs2Register)
{
    tt::ScopedLock lk(g_con_ext_state_lock);
    g_con_state.os2_registered = (fOs2Register != FALSE);
    return TRUE;
}

/* 10. RegisterConsoleVDM (i386 @44: 11 x 4 bytes) */
static WINAPI BOOL tt_RegisterConsoleVDM(DWORD dwRegisterFlags,
                                         HANDLE hStartHardwareEvent,
                                         HANDLE hEndHardwareEvent,
                                         HANDLE hErrorHardwareEvent,
                                         DWORD dwReserved,
                                         DWORD *lpVideoStateLength,
                                         void **lpVideoState,
                                         void *lpUnused1,
                                         DWORD dwUnused2,
                                         COORD_K32 dwVDMBufferSize,
                                         void **lpVDMBuffer)
{
    (void)hStartHardwareEvent;
    (void)hEndHardwareEvent;
    (void)hErrorHardwareEvent;
    (void)dwReserved;
    (void)lpUnused1;
    (void)dwUnused2;
    (void)dwVDMBufferSize;

    if (lpVideoStateLength && !tt_probe_write(lpVideoStateLength, sizeof(DWORD))) {
        tt_set_last_error(ERR_NOACCESS_K32);
        return FALSE;
    }
    if (lpVideoState && !tt_probe_write(lpVideoState, sizeof(void *))) {
        tt_set_last_error(ERR_NOACCESS_K32);
        return FALSE;
    }
    if (lpVDMBuffer && !tt_probe_write(lpVDMBuffer, sizeof(void *))) {
        tt_set_last_error(ERR_NOACCESS_K32);
        return FALSE;
    }
    if (dwRegisterFlags == 0) {
        if (lpVideoStateLength) write_guest(lpVideoStateLength, (DWORD)0);
        if (lpVideoState) write_guest(lpVideoState, (void *)nullptr);
        if (lpVDMBuffer) write_guest(lpVDMBuffer, (void *)nullptr);
        return TRUE;
    }
    tt_set_last_error(ERR_NOT_SUPPORTED_K32);
    return FALSE;
}

/* 11. SetConsoleCommandHistoryMode (i386 @4) */
static WINAPI BOOL tt_SetConsoleCommandHistoryMode(DWORD Flags)
{
    if ((Flags & ~1u) != 0) {
        tt_set_last_error(ERR_INVALID_PARAM_K32);
        return FALSE;
    }
    tt::ScopedLock lk(g_con_ext_state_lock);
    g_con_state.cmd_history_mode = Flags;
    return TRUE;
}

/* 12. SetConsoleCursor (i386 @8) */
static WINAPI BOOL tt_SetConsoleCursor(HANDLE hConsoleOutput, HANDLE hCursor)
{
    if (!is_console_output(hConsoleOutput)) return FALSE;
    tt::ScopedLock lk(g_con_ext_state_lock);
    g_con_state.cursor_handle = hCursor;
    return TRUE;
}

/* 13. SetConsoleCursorMode (i386 @12) */
static WINAPI BOOL tt_SetConsoleCursorMode(HANDLE hConsoleOutput, BOOL Blink, BOOL DbEnable)
{
    if (!is_console_output(hConsoleOutput)) return FALSE;
    tt::ScopedLock lk(g_con_ext_state_lock);
    g_con_state.cursor_blink = (Blink != FALSE);
    g_con_state.cursor_db    = (DbEnable != FALSE);
    return TRUE;
}

/* 14. SetConsoleHardwareState (i386 @12) */
static WINAPI BOOL tt_SetConsoleHardwareState(HANDLE hConsoleOutput, DWORD dwResolution, DWORD dwFont)
{
    if (!is_console_output(hConsoleOutput)) return FALSE;
    tt::ScopedLock lk(g_con_ext_state_lock);
    g_con_state.hw_resolution = dwResolution;
    g_con_state.hw_font       = dwFont;
    return TRUE;
}

/* 15. SetConsoleHistoryInfo (i386 @4) */
static WINAPI BOOL tt_SetConsoleHistoryInfo(const CONSOLE_HISTORY_INFO_K32 *lpConsoleHistoryInfo)
{
    if (!lpConsoleHistoryInfo) {
        tt_set_last_error(ERR_INVALID_PARAM_K32);
        return FALSE;
    }
    CONSOLE_HISTORY_INFO_K32 in = {};
    if (!read_guest(lpConsoleHistoryInfo, &in)) {
        tt_set_last_error(ERR_NOACCESS_K32);
        return FALSE;
    }
    if (in.cbSize != sizeof(CONSOLE_HISTORY_INFO_K32) || (in.dwFlags & ~1u) != 0) {
        tt_set_last_error(ERR_INVALID_PARAM_K32);
        return FALSE;
    }
    tt::ScopedLock lk(g_con_ext_state_lock);
    g_con_state.history = in;
    return TRUE;
}

/* 16. SetConsoleLocalEUDC (i386 @16: HANDLE + WORD(4) + COORD(4) + PCHAR) */
static WINAPI BOOL tt_SetConsoleLocalEUDC(HANDLE hConsoleHandle, WORD wCodePoint, COORD_K32 cFontSize, const char *lpSB)
{
    if (!is_console_output(hConsoleHandle)) return FALSE;
    if (cFontSize.X <= 0 || cFontSize.Y <= 0 || cFontSize.X > 128 || cFontSize.Y > 128 || !lpSB) {
        tt_set_last_error(ERR_INVALID_PARAM_K32);
        return FALSE;
    }
    size_t row_bytes = ((size_t)cFontSize.X + 7u) / 8u;
    size_t total_bytes = row_bytes * (size_t)cFontSize.Y;
    if (!tt_probe_read(lpSB, total_bytes)) {
        tt_set_last_error(ERR_NOACCESS_K32);
        return FALSE;
    }
    std::vector<BYTE> glyph;
    if (!tt::try_vec_grow(glyph, total_bytes)) {
        tt_set_last_error(ERR_NOT_ENOUGH_MEM_K32);
        return FALSE;
    }
    glyph.resize(total_bytes);
    if (!tt_peek_copy(glyph.data(), lpSB, total_bytes)) {
        tt_set_last_error(ERR_NOACCESS_K32);
        return FALSE;
    }
    tt::ScopedLock lk(g_con_ext_state_lock);
    auto it = g_con_state.eudc_glyphs.find(wCodePoint);
    if (it != g_con_state.eudc_glyphs.end()) {
        it->second = std::move(glyph);
    } else {
        if (!map_insert_oom_ok(g_con_state.eudc_glyphs)) {
            tt_set_last_error(ERR_NOT_ENOUGH_MEM_K32);
            return FALSE;
        }
        g_con_state.eudc_glyphs.emplace(wCodePoint, std::move(glyph));
    }
    return TRUE;
}

/* 17. SetConsoleMaximumWindowSize (i386 @8: HANDLE + COORD(4)) */
static WINAPI BOOL tt_SetConsoleMaximumWindowSize(HANDLE hConsoleOutput, COORD_K32 dwWindowSize)
{
    if (!is_console_output(hConsoleOutput)) return FALSE;
    if (dwWindowSize.X <= 0 || dwWindowSize.Y <= 0) {
        tt_set_last_error(ERR_INVALID_PARAM_K32);
        return FALSE;
    }
    tt::ScopedLock lk(g_con_ext_state_lock);
    g_con_state.max_window_size = dwWindowSize;
    return TRUE;
}

/* 18. SetConsoleMenuClose (i386 @4) */
static WINAPI BOOL tt_SetConsoleMenuClose(BOOL fEnable)
{
    tt::ScopedLock lk(g_con_ext_state_lock);
    g_con_state.menu_close = (fEnable != FALSE);
    return TRUE;
}

static BOOL set_console_num_commands_impl(DWORD dwNumber, const std::u16string &exe)
{
    if (exe.empty()) {
        tt_set_last_error(ERR_INVALID_PARAM_K32);
        return FALSE;
    }
    std::u16string key = to_lower_ascii(exe);
    tt::ScopedLock lk(g_con_ext_state_lock);
    auto it = g_con_state.exe_num_commands.find(key);
    if (it != g_con_state.exe_num_commands.end()) {
        it->second = dwNumber;
    } else {
        if (!map_insert_oom_ok(g_con_state.exe_num_commands)) {
            tt_set_last_error(ERR_NOT_ENOUGH_MEM_K32);
            return FALSE;
        }
        g_con_state.exe_num_commands.emplace(std::move(key), dwNumber);
    }
    return TRUE;
}

/* 19. SetConsoleNumberOfCommandsW (i386 @8) */
static WINAPI BOOL tt_SetConsoleNumberOfCommandsW(DWORD dwNumber, const WCHAR *lpExeName)
{
    std::u16string exe;
    DWORD err = 0;
    if (!probe_copy_wstr(lpExeName, exe, SIZE_MAX, &err)) {
        tt_set_last_error(err);
        return FALSE;
    }
    return set_console_num_commands_impl(dwNumber, exe);
}

/* 20. SetConsoleNumberOfCommandsA (i386 @8) */
static WINAPI BOOL tt_SetConsoleNumberOfCommandsA(DWORD dwNumber, const char *lpExeName)
{
    std::string exe_a;
    DWORD err = 0;
    if (!probe_copy_astr(lpExeName, exe_a, SIZE_MAX, &err)) {
        tt_set_last_error(err);
        return FALSE;
    }
    if (exe_a.empty()) {
        tt_set_last_error(ERR_INVALID_PARAM_K32);
        return FALSE;
    }
    int need = tt_mb_to_utf16(tt_console_cp(false), exe_a.data(), (int)exe_a.size(), nullptr, 0);
    if (need <= 0) {
        tt_set_last_error(ERR_NO_UNICODE_TRANS_K32);
        return FALSE;
    }
    std::u16string exe_w;
    if (!tt::try_str_reset_resize(exe_w, (size_t)need)) {
        tt_set_last_error(ERR_NOT_ENOUGH_MEM_K32);
        return FALSE;
    }
    int got = tt_mb_to_utf16(tt_console_cp(false), exe_a.data(), (int)exe_a.size(),
                             reinterpret_cast<WCHAR *>(&exe_w[0]), need);
    if (got <= 0) {
        tt_set_last_error(ERR_NO_UNICODE_TRANS_K32);
        return FALSE;
    }
    exe_w.resize((size_t)got);
    return set_console_num_commands_impl(dwNumber, exe_w);
}

/* 21. SetConsoleOS2OemFormat (i386 @4) */
static WINAPI BOOL tt_SetConsoleOS2OemFormat(BOOL fOs2OemFormat)
{
    tt::ScopedLock lk(g_con_ext_state_lock);
    g_con_state.os2_oem_format = (fOs2OemFormat != FALSE);
    return TRUE;
}

/* 22. SetConsolePalette (i386 @12) */
static WINAPI BOOL tt_SetConsolePalette(HANDLE hConsoleOutput, HANDLE hPalette, UINT dwUsage)
{
    if (!is_console_output(hConsoleOutput)) return FALSE;
    if (!hPalette || dwUsage > 2u) {
        tt_set_last_error(ERR_INVALID_PARAM_K32);
        return FALSE;
    }
    tt::ScopedLock lk(g_con_ext_state_lock);
    g_con_state.palette_handle = hPalette;
    g_con_state.palette_usage  = dwUsage;
    return TRUE;
}

/* 23. ShowConsoleCursor (i386 @8) */
static WINAPI int tt_ShowConsoleCursor(HANDLE hConsoleOutput, BOOL bShow)
{
    if (!is_console_output(hConsoleOutput)) return -1;
    tt::ScopedLock lk(g_con_ext_state_lock);
    if (bShow) {
        if (g_con_state.cursor_show_count < INT_MAX) g_con_state.cursor_show_count++;
    } else {
        if (g_con_state.cursor_show_count > INT_MIN + 1) g_con_state.cursor_show_count--;
    }
    return g_con_state.cursor_show_count;
}

/* 24. UnregisterConsoleIME (i386 @0) */
static WINAPI BOOL tt_UnregisterConsoleIME(void)
{
    tt::ScopedLock lk(g_con_ext_state_lock);
    if (!g_con_state.ime_registered) {
        tt_set_last_error(ERROR_ACCESS_DENIED);
        return FALSE;
    }
    g_con_state.ime_registered = false;
    g_con_state.ime_hwnd = nullptr;
    g_con_state.ime_tid = 0;
    return TRUE;
}

/* ============================================================================
 * Group 2: VDM / WOW16 / Session Path (12 exports)
 * ============================================================================ */

static pthread_mutex_t g_vdm_lock = PTHREAD_MUTEX_INITIALIZER;
static std::string g_vdm_cur_dirs(1, '\0');
static void *g_wow_base_handler = nullptr;
static HANDLE g_wow_exec_handle = nullptr;
static bool g_vdm_op_started = false;

static bool starts_with_ci_ascii(const std::u16string &s, const char *prefix)
{
    size_t n = strlen(prefix);
    if (s.size() < n) return false;
    for (size_t i = 0; i < n; i++) {
        char16_t a = s[i];
        char16_t b = (char16_t)(unsigned char)prefix[i];
        if (a >= u'A' && a <= u'Z') a = (char16_t)(a + 32);
        if (b >= u'A' && b <= u'Z') b = (char16_t)(b + 32);
        if (a != b) return false;
    }
    return true;
}

static bool format_session_path_u16(DWORD session_id, const std::u16string &in_path, std::u16string &out)
{
    out.clear();
    if (starts_with_ci_ascii(in_path, "\\Sessions\\")) {
        if (!tt::try_str_reserve(out, in_path.size())) return false;
        out = in_path;
        return true;
    }
    size_t skip = 0;
    if (in_path.size() >= 4 && in_path[0] == u'\\' && in_path[1] == u'\\' &&
        (in_path[2] == u'?' || in_path[2] == u'.') && in_path[3] == u'\\') {
        skip = 4;
    }
    char hdr[64];
    int hlen = snprintf(hdr, sizeof(hdr), "\\Sessions\\%u\\DosDevices", (unsigned)session_id);
    if (hlen < 0) return false;
    size_t rest_len = in_path.size() - skip;
    bool need_sep = (rest_len == 0 || in_path[skip] != u'\\');
    size_t total = 0;
    if (!tt::checked_add((size_t)hlen, need_sep ? (size_t)1u : (size_t)0u, &total) ||
        !tt::checked_add(total, rest_len, &total) ||
        !tt::try_str_reserve(out, total)) {
        return false;
    }
    for (int i = 0; i < hlen; i++) out.push_back((char16_t)(unsigned char)hdr[i]);
    if (need_sep) out.push_back(u'\\');
    out.append(in_path, skip, rest_len);
    return true;
}

/* 25. DosPathToSessionPathW (i386 @12) */
static WINAPI BOOL tt_DosPathToSessionPathW(DWORD SessionId, const WCHAR *InPath, WCHAR **OutPath)
{
    if (!InPath || !OutPath) {
        tt_set_last_error(ERR_INVALID_PARAM_K32);
        return FALSE;
    }
    if (!tt_probe_write(OutPath, sizeof(WCHAR *))) {
        tt_set_last_error(ERR_NOACCESS_K32);
        return FALSE;
    }
    std::u16string in;
    DWORD err = 0;
    if (!probe_copy_wstr(InPath, in, 32767, &err)) {
        tt_set_last_error(err);
        return FALSE;
    }
    if (in.empty()) {
        tt_set_last_error(ERR_INVALID_PARAM_K32);
        return FALSE;
    }
    std::u16string res;
    if (!format_session_path_u16(SessionId, in, res)) {
        tt_set_last_error(ERR_NOT_ENOUGH_MEM_K32);
        return FALSE;
    }
    size_t bytes = (res.size() + 1) * sizeof(WCHAR);
    WCHAR *buf = (WCHAR *)tt_local_alloc(bytes, true);
    if (!buf) {
        tt_set_last_error(ERR_NOT_ENOUGH_MEM_K32);
        return FALSE;
    }
    memcpy(buf, res.c_str(), bytes);
    if (!write_guest(OutPath, buf)) {
        tt_LocalFree((HANDLE)buf);
        tt_set_last_error(ERR_NOACCESS_K32);
        return FALSE;
    }
    return TRUE;
}

/* 26. DosPathToSessionPathA (i386 @12) */
static WINAPI BOOL tt_DosPathToSessionPathA(DWORD SessionId, const char *InPath, char **OutPath)
{
    if (!InPath || !OutPath) {
        tt_set_last_error(ERR_INVALID_PARAM_K32);
        return FALSE;
    }
    if (!tt_probe_write(OutPath, sizeof(char *))) {
        tt_set_last_error(ERR_NOACCESS_K32);
        return FALSE;
    }
    std::string in_a;
    DWORD err = 0;
    if (!probe_copy_astr(InPath, in_a, 32767, &err)) {
        tt_set_last_error(err);
        return FALSE;
    }
    if (in_a.empty()) {
        tt_set_last_error(ERR_INVALID_PARAM_K32);
        return FALSE;
    }
    unsigned acp = tt_cp_resolve(0u);
    int need_w = tt_mb_to_utf16(acp, in_a.data(), (int)in_a.size(), nullptr, 0);
    if (need_w <= 0) {
        tt_set_last_error(ERR_NO_UNICODE_TRANS_K32);
        return FALSE;
    }
    std::u16string in_w;
    if (!tt::try_str_reset_resize(in_w, (size_t)need_w)) {
        tt_set_last_error(ERR_NOT_ENOUGH_MEM_K32);
        return FALSE;
    }
    int got_w = tt_mb_to_utf16(acp, in_a.data(), (int)in_a.size(),
                               reinterpret_cast<WCHAR *>(&in_w[0]), need_w);
    if (got_w <= 0) {
        tt_set_last_error(ERR_NO_UNICODE_TRANS_K32);
        return FALSE;
    }
    in_w.resize((size_t)got_w);
    std::u16string res_w;
    if (!format_session_path_u16(SessionId, in_w, res_w)) {
        tt_set_last_error(ERR_NOT_ENOUGH_MEM_K32);
        return FALSE;
    }
    int need_a = tt_utf16_to_acp(reinterpret_cast<const WCHAR *>(res_w.c_str()), -1, nullptr, 0);
    if (need_a <= 0) {
        tt_set_last_error(ERR_NO_UNICODE_TRANS_K32);
        return FALSE;
    }
    char *buf = (char *)tt_local_alloc((size_t)need_a, true);
    if (!buf) {
        tt_set_last_error(ERR_NOT_ENOUGH_MEM_K32);
        return FALSE;
    }
    int got_a = tt_utf16_to_acp(reinterpret_cast<const WCHAR *>(res_w.c_str()), -1, buf, need_a);
    if (got_a <= 0) {
        tt_LocalFree((HANDLE)buf);
        tt_set_last_error(ERR_NO_UNICODE_TRANS_K32);
        return FALSE;
    }
    if (!write_guest(OutPath, buf)) {
        tt_LocalFree((HANDLE)buf);
        tt_set_last_error(ERR_NOACCESS_K32);
        return FALSE;
    }
    return TRUE;
}

/* 27. ExitVDM (i386 @8) */
static WINAPI BOOL tt_ExitVDM(BOOL IsWow, ULONG iWowTask)
{
    (void)IsWow;
    (void)iWowTask;
    tt::ScopedLock lk(g_vdm_lock);
    g_vdm_op_started = false;
    return TRUE;
}

/* 28. GetNextVDMCommand (i386 @4) */
static WINAPI BOOL tt_GetNextVDMCommand(void *pVdmInfo)
{
    if (!pVdmInfo) {
        tt_set_last_error(ERR_INVALID_PARAM_K32);
        return FALSE;
    }
    if (!tt_probe_read(pVdmInfo, sizeof(DWORD)) || !tt_probe_write(pVdmInfo, sizeof(DWORD))) {
        tt_set_last_error(ERR_NOACCESS_K32);
        return FALSE;
    }
    tt_set_last_error(ERR_NOT_SUPPORTED_K32);
    return FALSE;
}

/* 29. GetVDMCurrentDirectories (i386 @8) */
static WINAPI DWORD tt_GetVDMCurrentDirectories(DWORD cch, char *lpszBuffer)
{
    if (cch > 0) {
        if (!lpszBuffer) {
            tt_set_last_error(ERR_INVALID_PARAM_K32);
            return 0;
        }
        if (!tt_probe_write(lpszBuffer, (size_t)cch)) {
            tt_set_last_error(ERR_NOACCESS_K32);
            return 0;
        }
    }
    std::string snap;
    DWORD needed = 0;
    {
        tt::ScopedLock lk(g_vdm_lock);
        needed = (DWORD)g_vdm_cur_dirs.size();
        if (cch == 0 || cch < needed) return needed;
        if (!tt::try_str_reserve(snap, g_vdm_cur_dirs.size())) {
            tt_set_last_error(ERR_NOT_ENOUGH_MEM_K32);
            return 0;
        }
        snap.assign(g_vdm_cur_dirs);
    }
    if (needed > 0 && !tt_poke_copy(lpszBuffer, snap.data(), needed)) {
        tt_set_last_error(ERR_NOACCESS_K32);
        return 0;
    }
    return needed;
}

/* 30. RegisterWowBaseHandlers (i386 @4) */
static WINAPI void tt_RegisterWowBaseHandlers(void *pfnHandler)
{
    SaveLastError save_le;
    tt::ScopedLock lk(g_vdm_lock);
    g_wow_base_handler = pfnHandler;
}

/* 31. RegisterWowExec (i386 @4) */
static WINAPI BOOL tt_RegisterWowExec(HANDLE hExec)
{
    if (hExec == INVALID_HANDLE_VALUE) {
        tt_set_last_error(ERR_INVALID_HANDLE_K32);
        return FALSE;
    }
    tt::ScopedLock lk(g_vdm_lock);
    g_wow_exec_handle = hExec;
    return TRUE;
}

/* 32. SetVDMCurrentDirectories (i386 @8) */
static WINAPI BOOL tt_SetVDMCurrentDirectories(DWORD cch, const char *lpszBuffer)
{
    if (cch > 0) {
        if (!lpszBuffer) {
            tt_set_last_error(ERR_INVALID_PARAM_K32);
            return FALSE;
        }
        if (!tt_probe_read(lpszBuffer, (size_t)cch)) {
            tt_set_last_error(ERR_NOACCESS_K32);
            return FALSE;
        }
    }
    std::string next;
    if (cch > 0) {
        if (!tt::try_str_reset_resize(next, (size_t)cch)) {
            tt_set_last_error(ERR_NOT_ENOUGH_MEM_K32);
            return FALSE;
        }
        if (!tt_peek_copy(&next[0], lpszBuffer, (size_t)cch)) {
            tt_set_last_error(ERR_NOACCESS_K32);
            return FALSE;
        }
    } else {
        next.assign(1, '\0');
    }
    tt::ScopedLock lk(g_vdm_lock);
    g_vdm_cur_dirs = std::move(next);
    return TRUE;
}

/* 33. VDMConsoleOperation (i386 @8) */
static WINAPI BOOL tt_VDMConsoleOperation(DWORD iFunction, void *lpData)
{
    if (iFunction == 0 || iFunction > 8u) {
        tt_set_last_error(ERR_INVALID_PARAM_K32);
        return FALSE;
    }
    if (lpData && !tt_probe_write(lpData, sizeof(DWORD))) {
        tt_set_last_error(ERR_NOACCESS_K32);
        return FALSE;
    }
    /* VDM_IS_ICONIC (2) and VDM_IS_HIDDEN (6): report FALSE cleanly */
    if ((iFunction == 2u || iFunction == 6u) && lpData) {
        BOOL val = FALSE;
        write_guest((BOOL *)lpData, val);
        return TRUE;
    }
    tt_set_last_error(ERR_NOT_SUPPORTED_K32);
    return FALSE;
}

/* 34. VDMOperationStarted (i386 @4) */
static WINAPI BOOL tt_VDMOperationStarted(BOOL IsWowCaller)
{
    (void)IsWowCaller;
    tt::ScopedLock lk(g_vdm_lock);
    g_vdm_op_started = true;
    return TRUE;
}

static BOOL write_console_input_vdm_impl(HANDLE hConsoleInput, const void *lpBuffer,
                                         DWORD nLength, DWORD *lpNumberOfEventsWritten, bool wide)
{
    if (!is_console_input(hConsoleInput)) return FALSE;
    if (!lpNumberOfEventsWritten) {
        tt_set_last_error(ERR_INVALID_PARAM_K32);
        return FALSE;
    }
    if (!tt_probe_write(lpNumberOfEventsWritten, sizeof(DWORD))) {
        tt_set_last_error(ERR_NOACCESS_K32);
        return FALSE;
    }
    constexpr size_t kInputRecordSize = 20u;
    if (nLength > 0) {
        if (!lpBuffer) {
            tt_set_last_error(ERR_INVALID_PARAM_K32);
            return FALSE;
        }
        if ((size_t)nLength > SIZE_MAX / kInputRecordSize ||
            !tt_probe_read(lpBuffer, (size_t)nLength * kInputRecordSize)) {
            tt_set_last_error(ERR_NOACCESS_K32);
            return FALSE;
        }
    }
    static void *s_wci_w, *s_wci_a;
    typedef BOOL (WINAPI *WriteConsoleInput_t)(HANDLE, const void *, DWORD, DWORD *);
    auto pWCI = wide ? builtin_fn<WriteConsoleInput_t>(&s_wci_w, "kernel32", "WriteConsoleInputW")
                     : builtin_fn<WriteConsoleInput_t>(&s_wci_a, "kernel32", "WriteConsoleInputA");
    if (!pWCI) {
        tt_set_last_error(ERR_CALL_NOT_IMPL_K32);
        return FALSE;
    }
    return pWCI(hConsoleInput, lpBuffer, nLength, lpNumberOfEventsWritten);
}

/* 35. WriteConsoleInputVDMA (i386 @16) */
static WINAPI BOOL tt_WriteConsoleInputVDMA(HANDLE hConsoleInput, const void *lpBuffer,
                                            DWORD nLength, DWORD *lpNumberOfEventsWritten)
{
    return write_console_input_vdm_impl(hConsoleInput, lpBuffer, nLength, lpNumberOfEventsWritten, false);
}

/* 36. WriteConsoleInputVDMW (i386 @16) */
static WINAPI BOOL tt_WriteConsoleInputVDMW(HANDLE hConsoleInput, const void *lpBuffer,
                                            DWORD nLength, DWORD *lpNumberOfEventsWritten)
{
    return write_console_input_vdm_impl(hConsoleInput, lpBuffer, nLength, lpNumberOfEventsWritten, true);
}

/* ============================================================================
 * Group 3: Base* / Basep* / AppCompat / Elevation / WER / LS-SL Callbacks (35)
 * ============================================================================ */

struct LsCallbackDesc {
    DWORD magic;
    DWORD flags;
    void *target;
    void *tmpl;
};
constexpr DWORD kLsCallbackMagic = 0x4C534342u; /* "LSCB" */

struct LsCallbackRecord {
    void *target;
    void *tmpl;
};

static pthread_mutex_t g_ls_cb_lock = PTHREAD_MUTEX_INITIALIZER;
static std::unordered_map<void *, LsCallbackRecord> g_ls_callbacks;

/* 37. AllocLSCallback (i386 @8) */
static WINAPI void *tt_AllocLSCallback(void *target, void *tmpl)
{
    if (!target) {
        tt_set_last_error(ERR_INVALID_PARAM_K32);
        return nullptr;
    }
    LsCallbackDesc *desc = (LsCallbackDesc *)tt_heap_alloc(sizeof(LsCallbackDesc), true);
    if (!desc) {
        tt_set_last_error(ERR_NOT_ENOUGH_MEM_K32);
        return nullptr;
    }
    desc->magic  = kLsCallbackMagic;
    desc->flags  = 0;
    desc->target = target;
    desc->tmpl   = tmpl;
    bool ok = false;
    {
        tt::ScopedLock lk(g_ls_cb_lock);
        if (map_insert_oom_ok(g_ls_callbacks)) {
            g_ls_callbacks.emplace(desc, LsCallbackRecord{ target, tmpl });
            ok = true;
        }
    }
    if (!ok) {
        tt_heap_free(desc);
        tt_set_last_error(ERR_NOT_ENOUGH_MEM_K32);
        return nullptr;
    }
    return desc;
}

/* 38. BaseAttachCompleteThunk (i386 @0) */
static WINAPI void tt_BaseAttachCompleteThunk(void)
{
    SaveLastError save_le;
}

/* 39. BaseCheckRunApp (i386 @52: 13 x 4 bytes) */
static WINAPI BOOL tt_BaseCheckRunApp(HANDLE FileHandle,
                                      const WCHAR *ApplicationName,
                                      void *Environment,
                                      USHORT ExeType,
                                      ULONG *pReason,
                                      void **SdbQueryAppCompatData,
                                      ULONG *SdbQueryAppCompatDataSize,
                                      void **SxsData,
                                      ULONG *SxsDataSize,
                                      ULONG *FusionFlags,
                                      ULONG *SomeFlag1,
                                      ULONG *SomeFlag2,
                                      ULONG *SomeFlag3)
{
    (void)FileHandle;
    (void)Environment;
    (void)ExeType;

    if (ApplicationName) {
        std::u16string app;
        DWORD err = 0;
        if (!probe_copy_wstr(ApplicationName, app, 32767, &err)) {
            tt_set_last_error(err);
            return FALSE;
        }
    }
    if ((pReason && !tt_probe_write(pReason, sizeof(ULONG))) ||
        (SdbQueryAppCompatData && !tt_probe_write(SdbQueryAppCompatData, sizeof(void *))) ||
        (SdbQueryAppCompatDataSize && !tt_probe_write(SdbQueryAppCompatDataSize, sizeof(ULONG))) ||
        (SxsData && !tt_probe_write(SxsData, sizeof(void *))) ||
        (SxsDataSize && !tt_probe_write(SxsDataSize, sizeof(ULONG))) ||
        (FusionFlags && !tt_probe_write(FusionFlags, sizeof(ULONG))) ||
        (SomeFlag1 && !tt_probe_write(SomeFlag1, sizeof(ULONG))) ||
        (SomeFlag2 && !tt_probe_write(SomeFlag2, sizeof(ULONG))) ||
        (SomeFlag3 && !tt_probe_write(SomeFlag3, sizeof(ULONG)))) {
        tt_set_last_error(ERR_NOACCESS_K32);
        return FALSE;
    }

    if (pReason) write_guest(pReason, (ULONG)0);
    if (SdbQueryAppCompatData) write_guest(SdbQueryAppCompatData, (void *)nullptr);
    if (SdbQueryAppCompatDataSize) write_guest(SdbQueryAppCompatDataSize, (ULONG)0);
    if (SxsData) write_guest(SxsData, (void *)nullptr);
    if (SxsDataSize) write_guest(SxsDataSize, (ULONG)0);
    if (FusionFlags) write_guest(FusionFlags, (ULONG)0);
    if (SomeFlag1) write_guest(SomeFlag1, (ULONG)0);
    if (SomeFlag2) write_guest(SomeFlag2, (ULONG)0);
    if (SomeFlag3) write_guest(SomeFlag3, (ULONG)0);
    return TRUE;
}

static pthread_mutex_t g_base_state_lock = PTHREAD_MUTEX_INITIALIZER;
static bool g_appcompat_cache_init = false;
static bool g_post_import_init = false;
static void *g_sys_msg_handler = nullptr;

/* 40. BaseCleanupAppcompatCache (i386 @0) */
static WINAPI NTSTATUS tt_BaseCleanupAppcompatCache(void)
{
    SaveLastError save_le;
    tt::ScopedLock lk(g_base_state_lock);
    g_appcompat_cache_init = false;
    return ST_SUCCESS_K32;
}

/* 41. BaseFormatTimeOut (i386 @8) */
static WINAPI int64_t *tt_BaseFormatTimeOut(int64_t *Timeout, DWORD dwMilliseconds)
{
    if (dwMilliseconds == 0xFFFFFFFFu) { /* INFINITE */
        return nullptr;
    }
    if (!Timeout) {
        tt_set_last_error(ERR_INVALID_PARAM_K32);
        return nullptr;
    }
    if (!tt_probe_write(Timeout, sizeof(int64_t))) {
        tt_set_last_error(ERR_NOACCESS_K32);
        return nullptr;
    }
    int64_t rel_100ns = -(int64_t)((uint64_t)dwMilliseconds * 10000ull);
    write_guest(Timeout, rel_100ns);
    return Timeout;
}

/* 42. BaseGenerateAppCompatData (i386 @24: 6 x 4 bytes) */
static WINAPI BOOL tt_BaseGenerateAppCompatData(const WCHAR *ApplicationName,
                                                const WCHAR *Environment,
                                                void *pAppCompatData,
                                                ULONG *pcbAppCompatData,
                                                void *pSxsData,
                                                ULONG *pcbSxsData)
{
    (void)Environment;
    if (!ApplicationName) {
        tt_set_last_error(ERR_INVALID_PARAM_K32);
        return FALSE;
    }
    std::u16string app;
    DWORD err = 0;
    if (!probe_copy_wstr(ApplicationName, app, 32767, &err)) {
        tt_set_last_error(err);
        return FALSE;
    }
    if (pcbAppCompatData && !tt_probe_write(pcbAppCompatData, sizeof(ULONG))) {
        tt_set_last_error(ERR_NOACCESS_K32);
        return FALSE;
    }
    if (pcbSxsData && !tt_probe_write(pcbSxsData, sizeof(ULONG))) {
        tt_set_last_error(ERR_NOACCESS_K32);
        return FALSE;
    }
    if (pAppCompatData && !tt_probe_write(pAppCompatData, sizeof(void *))) {
        tt_set_last_error(ERR_NOACCESS_K32);
        return FALSE;
    }
    if (pSxsData && !tt_probe_write(pSxsData, sizeof(void *))) {
        tt_set_last_error(ERR_NOACCESS_K32);
        return FALSE;
    }
    if (pAppCompatData) write_guest((void **)pAppCompatData, (void *)nullptr);
    if (pcbAppCompatData) write_guest(pcbAppCompatData, (ULONG)0);
    if (pSxsData) write_guest((void **)pSxsData, (void *)nullptr);
    if (pcbSxsData) write_guest(pcbSxsData, (ULONG)0);
    return TRUE;
}

/* 43. BaseInitAppcompatCache (i386 @0) */
static WINAPI BOOL tt_BaseInitAppcompatCache(void)
{
    tt::ScopedLock lk(g_base_state_lock);
    g_appcompat_cache_init = true;
    return TRUE;
}

/* 44. BaseProcessInitPostImport (i386 @0) */
static WINAPI NTSTATUS tt_BaseProcessInitPostImport(void)
{
    SaveLastError save_le;
    tt::ScopedLock lk(g_base_state_lock);
    g_post_import_init = true;
    return ST_SUCCESS_K32;
}

/* 45. BaseQueryModuleData (i386 @28: 7 x 4 bytes) */
static WINAPI NTSTATUS tt_BaseQueryModuleData(const char *ModuleName,
                                              const char *ModuleVersion,
                                              void *ModuleBase,
                                              void *DataBuffer,
                                              ULONG *DataBufferSize,
                                              void *Reserved1,
                                              void *Reserved2)
{
    SaveLastError save_le;
    (void)ModuleBase;
    (void)Reserved1;
    (void)Reserved2;

    if (!ModuleName) return ST_INVALID_PARAM_K32;
    std::string name;
    DWORD err = 0;
    if (!probe_copy_astr(ModuleName, name, SIZE_MAX, &err)) {
        return err == ERR_NOACCESS_K32 ? ST_ACCESS_VIOL_K32 : (err == ERR_NOT_ENOUGH_MEM_K32 ? ST_NO_MEMORY_K32 : ST_INVALID_PARAM_K32);
    }
    if (ModuleVersion) {
        std::string ver;
        if (!probe_copy_astr(ModuleVersion, ver, SIZE_MAX, &err)) {
            return err == ERR_NOACCESS_K32 ? ST_ACCESS_VIOL_K32 : (err == ERR_NOT_ENOUGH_MEM_K32 ? ST_NO_MEMORY_K32 : ST_INVALID_PARAM_K32);
        }
    }
    if (DataBufferSize) {
        ULONG sz = 0;
        if (!read_guest(DataBufferSize, &sz) || !tt_probe_write(DataBufferSize, sizeof(ULONG))) {
            return ST_ACCESS_VIOL_K32;
        }
        if (DataBuffer && sz > 0 && !tt_probe_write(DataBuffer, sz)) {
            return ST_ACCESS_VIOL_K32;
        }
    }
    return ST_NOT_FOUND_K32;
}

/* 46. BaseSetLastNTError (i386 @4) */
static WINAPI DWORD tt_BaseSetLastNTError(NTSTATUS Status)
{
    return tt_set_last_nt_error(Status);
}

/* 47. BaseVerifyUnicodeString (i386 @4) */
static WINAPI BOOL tt_BaseVerifyUnicodeString(const UNICODE_STRING *String)
{
    if (!String) {
        tt_set_last_error(ERR_INVALID_PARAM_K32);
        return FALSE;
    }
    UNICODE_STRING us = {};
    if (!read_guest(String, &us)) {
        tt_set_last_error(ERR_NOACCESS_K32);
        return FALSE;
    }
    if ((us.Length & 1u) != 0 || (us.MaximumLength & 1u) != 0 || us.Length > us.MaximumLength) {
        tt_set_last_error(ERR_INVALID_PARAM_K32);
        return FALSE;
    }
    if (us.Length > 0) {
        if (!us.Buffer) {
            tt_set_last_error(ERR_INVALID_PARAM_K32);
            return FALSE;
        }
        if (!tt_probe_read(us.Buffer, us.Length)) {
            tt_set_last_error(ERR_NOACCESS_K32);
            return FALSE;
        }
    } else if (us.MaximumLength > 0 && !us.Buffer) {
        tt_set_last_error(ERR_INVALID_PARAM_K32);
        return FALSE;
    }
    return TRUE;
}

static BOOL str_to_dynamic_unicode_string(UNICODE_STRING *UnicodeString, const char *lpSourceString, unsigned cp)
{
    cp = tt_cp_resolve(cp);
    if (!UnicodeString || !lpSourceString) {
        tt_set_last_error(ERR_INVALID_PARAM_K32);
        return FALSE;
    }
    if (!tt_probe_write(UnicodeString, sizeof(UNICODE_STRING))) {
        tt_set_last_error(ERR_NOACCESS_K32);
        return FALSE;
    }
    std::string src;
    DWORD err = 0;
    if (!probe_copy_astr(lpSourceString, src, 0xFFFEu, &err)) {
        tt_set_last_error(err);
        return FALSE;
    }
    int wchars = 0;
    if (!src.empty()) {
        wchars = tt_mb_to_utf16(cp, src.data(), (int)src.size(), nullptr, 0);
        if (wchars <= 0) {
            tt_set_last_error(ERR_NO_UNICODE_TRANS_K32);
            return FALSE;
        }
    }
    size_t max_bytes = ((size_t)wchars + 1u) * sizeof(WCHAR);
    if (max_bytes > 0xFFFEu) {
        tt_set_last_error(ERR_FILENAME_RANGE_K32);
        return FALSE;
    }
    WCHAR *buf = (WCHAR *)tt_heap_alloc(max_bytes, true);
    if (!buf) {
        tt_set_last_error(ERR_NOT_ENOUGH_MEM_K32);
        return FALSE;
    }
    int written = 0;
    if (wchars > 0) {
        written = tt_mb_to_utf16(cp, src.data(), (int)src.size(), buf, wchars);
        if (written <= 0) {
            tt_heap_free(buf);
            tt_set_last_error(ERR_NO_UNICODE_TRANS_K32);
            return FALSE;
        }
    }
    buf[written] = 0;
    UNICODE_STRING out = {};
    out.Length        = (USHORT)((size_t)written * sizeof(WCHAR));
    out.MaximumLength = (USHORT)(((size_t)written + 1u) * sizeof(WCHAR));
    out.Buffer        = buf;
    if (!write_guest(UnicodeString, out)) {
        tt_heap_free(buf);
        tt_set_last_error(ERR_NOACCESS_K32);
        return FALSE;
    }
    return TRUE;
}

/* 48. Basep8BitStringToDynamicUnicodeString (i386 @8) */
static WINAPI BOOL tt_Basep8BitStringToDynamicUnicodeString(UNICODE_STRING *UnicodeString, const char *lpSourceString)
{
    return str_to_dynamic_unicode_string(UnicodeString, lpSourceString, tt_file_apis_oem ? tt_oemcp : tt_acp);
}

struct ActCtxActivationBlock {
    DWORD  magic;
    DWORD  flags;
    void  *completion_routine;
    void  *completion_context;
    HANDLE h_actctx;
};
constexpr DWORD kActCtxBlockMagic = 0x41435442u; /* "ACTB" */

static pthread_mutex_t g_actctx_blk_lock = PTHREAD_MUTEX_INITIALIZER;
static std::unordered_map<void *, HANDLE> g_actctx_blocks;

/* 49. BasepAllocateActivationContextActivationBlock (i386 @16) */
static WINAPI NTSTATUS tt_BasepAllocateActivationContextActivationBlock(DWORD Flags,
                                                                         void *CompletionRoutine,
                                                                         void *CompletionContext,
                                                                         void **ActivationBlock)
{
    SaveLastError save_le;
    if (!ActivationBlock) return ST_INVALID_PARAM_K32;
    if (!tt_probe_write(ActivationBlock, sizeof(void *))) return ST_ACCESS_VIOL_K32;
    if ((Flags & ~3u) != 0) return ST_INVALID_PARAM_K32;

    HANDLE h_cur = nullptr;
    static void *s_get_actctx;
    typedef BOOL (WINAPI *GetCurrentActCtx_t)(HANDLE *);
    if (auto pGet = builtin_fn<GetCurrentActCtx_t>(&s_get_actctx, "kernel32", "GetCurrentActCtx")) {
        GuestScratch sc(sizeof(HANDLE));
        if (sc) {
            if (pGet((HANDLE *)sc.ptr)) {
                memcpy(&h_cur, sc.ptr, sizeof(HANDLE));
            }
        }
    }

    ActCtxActivationBlock *blk = (ActCtxActivationBlock *)tt_heap_alloc(sizeof(ActCtxActivationBlock), true);
    if (!blk) {
        if (h_cur) {
            static void *s_rel_actctx;
            typedef void (WINAPI *ReleaseActCtx_t)(HANDLE);
            if (auto pRel = builtin_fn<ReleaseActCtx_t>(&s_rel_actctx, "kernel32", "ReleaseActCtx")) pRel(h_cur);
        }
        return ST_NO_MEMORY_K32;
    }

    blk->magic              = kActCtxBlockMagic;
    blk->flags              = Flags;
    blk->completion_routine = CompletionRoutine;
    blk->completion_context = CompletionContext;
    blk->h_actctx           = h_cur;

    bool inserted = false;
    {
        tt::ScopedLock lk(g_actctx_blk_lock);
        if (map_insert_oom_ok(g_actctx_blocks)) {
            g_actctx_blocks.emplace(blk, h_cur);
            inserted = true;
        }
    }
    if (!inserted) {
        tt_heap_free(blk);
        if (h_cur) {
            static void *s_rel_actctx;
            typedef void (WINAPI *ReleaseActCtx_t)(HANDLE);
            if (auto pRel = builtin_fn<ReleaseActCtx_t>(&s_rel_actctx, "kernel32", "ReleaseActCtx")) pRel(h_cur);
        }
        return ST_NO_MEMORY_K32;
    }

    if (!write_guest(ActivationBlock, (void *)blk)) {
        bool erased = false;
        {
            tt::ScopedLock lk(g_actctx_blk_lock);
            erased = (g_actctx_blocks.erase(blk) != 0);
        }
        if (erased) {
            tt_heap_free(blk);
            if (h_cur) {
                static void *s_rel_actctx;
                typedef void (WINAPI *ReleaseActCtx_t)(HANDLE);
                if (auto pRel = builtin_fn<ReleaseActCtx_t>(&s_rel_actctx, "kernel32", "ReleaseActCtx")) pRel(h_cur);
            }
        }
        return ST_ACCESS_VIOL_K32;
    }
    return ST_SUCCESS_K32;
}

/* 50. BasepAnsiStringToDynamicUnicodeString (i386 @8) */
static WINAPI BOOL tt_BasepAnsiStringToDynamicUnicodeString(UNICODE_STRING *UnicodeString, const char *lpSourceString)
{
    return str_to_dynamic_unicode_string(UnicodeString, lpSourceString, tt_acp);
}

/* 51. BasepCheckAppCompat (i386 @16) */
static WINAPI NTSTATUS tt_BasepCheckAppCompat(HANDLE FileHandle,
                                              const WCHAR *ApplicationName,
                                              void *Environment,
                                              void **AppCompatData)
{
    SaveLastError save_le;
    (void)FileHandle;
    (void)Environment;
    if (ApplicationName) {
        std::u16string app;
        DWORD err = 0;
        if (!probe_copy_wstr(ApplicationName, app, 32767, &err)) {
            return err == ERR_NOACCESS_K32 ? ST_ACCESS_VIOL_K32 : ST_INVALID_PARAM_K32;
        }
    }
    if (AppCompatData) {
        if (!tt_probe_write(AppCompatData, sizeof(void *))) return ST_ACCESS_VIOL_K32;
        write_guest(AppCompatData, (void *)nullptr);
    }
    return ST_SUCCESS_K32;
}

/* 52. BasepCheckBadapp (i386 @56: 14 x 4 bytes) */
static WINAPI NTSTATUS tt_BasepCheckBadapp(HANDLE FileHandle,
                                           const WCHAR *ApplicationName,
                                           void *Environment,
                                           USHORT ExeType,
                                           void **SdbQueryAppCompatData,
                                           ULONG *SdbQueryAppCompatDataSize,
                                           void **SxsData,
                                           ULONG *SxsDataSize,
                                           ULONG *FusionFlags,
                                           ULONG *SomeFlag1,
                                           ULONG *SomeFlag2,
                                           ULONG *SomeFlag3,
                                           ULONG *SomeFlag4,
                                           ULONG *SomeFlag5)
{
    SaveLastError save_le;
    (void)FileHandle;
    (void)Environment;
    (void)ExeType;

    if (ApplicationName) {
        std::u16string app;
        DWORD err = 0;
        if (!probe_copy_wstr(ApplicationName, app, 32767, &err)) {
            return err == ERR_NOACCESS_K32 ? ST_ACCESS_VIOL_K32 : ST_INVALID_PARAM_K32;
        }
    }
    if ((SdbQueryAppCompatData && !tt_probe_write(SdbQueryAppCompatData, sizeof(void *))) ||
        (SdbQueryAppCompatDataSize && !tt_probe_write(SdbQueryAppCompatDataSize, sizeof(ULONG))) ||
        (SxsData && !tt_probe_write(SxsData, sizeof(void *))) ||
        (SxsDataSize && !tt_probe_write(SxsDataSize, sizeof(ULONG))) ||
        (FusionFlags && !tt_probe_write(FusionFlags, sizeof(ULONG))) ||
        (SomeFlag1 && !tt_probe_write(SomeFlag1, sizeof(ULONG))) ||
        (SomeFlag2 && !tt_probe_write(SomeFlag2, sizeof(ULONG))) ||
        (SomeFlag3 && !tt_probe_write(SomeFlag3, sizeof(ULONG))) ||
        (SomeFlag4 && !tt_probe_write(SomeFlag4, sizeof(ULONG))) ||
        (SomeFlag5 && !tt_probe_write(SomeFlag5, sizeof(ULONG)))) {
        return ST_ACCESS_VIOL_K32;
    }

    if (SdbQueryAppCompatData) write_guest(SdbQueryAppCompatData, (void *)nullptr);
    if (SdbQueryAppCompatDataSize) write_guest(SdbQueryAppCompatDataSize, (ULONG)0);
    if (SxsData) write_guest(SxsData, (void *)nullptr);
    if (SxsDataSize) write_guest(SxsDataSize, (ULONG)0);
    if (FusionFlags) write_guest(FusionFlags, (ULONG)0);
    if (SomeFlag1) write_guest(SomeFlag1, (ULONG)0);
    if (SomeFlag2) write_guest(SomeFlag2, (ULONG)0);
    if (SomeFlag3) write_guest(SomeFlag3, (ULONG)0);
    if (SomeFlag4) write_guest(SomeFlag4, (ULONG)0);
    if (SomeFlag5) write_guest(SomeFlag5, (ULONG)0);
    return ST_SUCCESS_K32;
}

/* 53. BasepCheckWinSaferRestrictions (i386 @28: 7 x 4 bytes) */
static WINAPI NTSTATUS tt_BasepCheckWinSaferRestrictions(HANDLE TokenHandle,
                                                         const WCHAR *ApplicationName,
                                                         HANDLE FileHandle,
                                                         void *PackageName,
                                                         void *Reserved1,
                                                         void *Reserved2,
                                                         void *Reserved3)
{
    SaveLastError save_le;
    (void)TokenHandle;
    (void)FileHandle;
    (void)PackageName;
    (void)Reserved1;
    (void)Reserved2;
    (void)Reserved3;

    if (ApplicationName) {
        std::u16string app;
        DWORD err = 0;
        if (!probe_copy_wstr(ApplicationName, app, 32767, &err)) {
            return err == ERR_NOACCESS_K32 ? ST_ACCESS_VIOL_K32 : ST_INVALID_PARAM_K32;
        }
    }
    return ST_SUCCESS_K32;
}

/* 54. BasepFreeActivationContextActivationBlock (i386 @4) */
static WINAPI void tt_BasepFreeActivationContextActivationBlock(void *ActivationBlock)
{
    SaveLastError save_le;
    if (!ActivationBlock) return;
    HANDLE h_actctx = nullptr;
    bool owned = false;
    {
        tt::ScopedLock lk(g_actctx_blk_lock);
        auto it = g_actctx_blocks.find(ActivationBlock);
        if (it != g_actctx_blocks.end()) {
            h_actctx = it->second;
            g_actctx_blocks.erase(it);
            owned = true;
        }
    }
    if (owned) {
        if (h_actctx) {
            static void *s_rel_actctx;
            typedef void (WINAPI *ReleaseActCtx_t)(HANDLE);
            if (auto pRel = builtin_fn<ReleaseActCtx_t>(&s_rel_actctx, "kernel32", "ReleaseActCtx")) pRel(h_actctx);
        }
        if (tt_probe_write(ActivationBlock, sizeof(ActCtxActivationBlock))) {
            ActCtxActivationBlock zero_blk = {};
            memcpy(ActivationBlock, &zero_blk, sizeof(zero_blk));
        }
        tt_heap_free(ActivationBlock);
    }
}

/* 55. BasepFreeAppCompatData (i386 @12) */
static WINAPI BOOL tt_BasepFreeAppCompatData(void *pAppCompatData, void *pSxsData, void *pContext)
{
    SaveLastError save_le;
    if (!pAppCompatData && !pSxsData && !pContext) return TRUE;
    static void *s_nt_free_vm;
    typedef NTSTATUS (WINAPI *NtFreeVirtualMemory_t)(HANDLE, void **, SIZE_T *, ULONG);
    auto pFreeVm = builtin_fn<NtFreeVirtualMemory_t>(&s_nt_free_vm, "ntdll", "NtFreeVirtualMemory");
    struct FreeVmScratch { void *base; SIZE_T sz; };
    GuestScratch sc(sizeof(FreeVmScratch));
    BOOL ok = TRUE;
    auto free_region = [&](void *p) {
        if (!p) return;
        if (!pFreeVm || !sc) { ok = FALSE; return; }
        auto *f = (FreeVmScratch *)sc.ptr;
        f->base = p;
        f->sz = 0;
        if (pFreeVm((HANDLE)(LONG_PTR)-1, &f->base, &f->sz, 0x8000u /* MEM_RELEASE */) < 0)
            ok = FALSE;
    };
    free_region(pAppCompatData);
    free_region(pSxsData);
    free_region(pContext);
    return ok;
}

/* 56. BasepMapModuleHandle (i386 @8) */
static WINAPI HMODULE tt_BasepMapModuleHandle(HMODULE hModule, BOOL bAsDataFile)
{
    SaveLastError save_le;
    if (!hModule) {
        static void *s_gmh;
        typedef HMODULE (WINAPI *GetModuleHandleW_t)(const WCHAR *);
        auto pGMH = builtin_fn<GetModuleHandleW_t>(&s_gmh, "kernel32", "GetModuleHandleW");
        return pGMH ? pGMH(nullptr) : nullptr;
    }
    if (((uintptr_t)hModule & 3u) != 0) {
        return bAsDataFile ? hModule : nullptr;
    }
    return hModule;
}

/* 57. CheckElevation (i386 @20: returns Win32 error code, preserves LastError) */
static WINAPI DWORD tt_CheckElevation(const WCHAR *ApplicationName,
                                      DWORD *pdwFlags,
                                      HANDLE ChildToken,
                                      DWORD *pdwRunLevel,
                                      DWORD *pdwReason)
{
    SaveLastError save_le;
    (void)ChildToken;

    if (!ApplicationName) return ERR_INVALID_PARAM_K32;
    std::u16string app;
    DWORD err = 0;
    if (!probe_copy_wstr(ApplicationName, app, 32767, &err)) {
        return err;
    }
    if (pdwFlags) {
        DWORD fl = 0;
        if (!read_guest(pdwFlags, &fl) || !tt_probe_write(pdwFlags, sizeof(DWORD))) {
            return ERR_NOACCESS_K32;
        }
    }
    if (pdwRunLevel && !tt_probe_write(pdwRunLevel, sizeof(DWORD))) return ERR_NOACCESS_K32;
    if (pdwReason && !tt_probe_write(pdwReason, sizeof(DWORD))) return ERR_NOACCESS_K32;

    if (pdwRunLevel) write_guest(pdwRunLevel, (DWORD)0);
    if (pdwReason) write_guest(pdwReason, (DWORD)0);
    return ERR_SUCCESS_K32;
}

/* 58. CheckElevationEnabled (i386 @4: returns Win32 error code, preserves LastError) */
static WINAPI DWORD tt_CheckElevationEnabled(BOOL *pResult)
{
    SaveLastError save_le;
    if (!pResult) return ERR_INVALID_PARAM_K32;
    if (!tt_probe_write(pResult, sizeof(BOOL))) return ERR_NOACCESS_K32;
    BOOL enabled = FALSE;
    write_guest(pResult, enabled);
    return ERR_SUCCESS_K32;
}

/* 59. CheckForReadOnlyResource (i386 @8: exception filter, preserves LastError) */
static WINAPI LONG tt_CheckForReadOnlyResource(void *lpAddress, void *lpUnused)
{
    SaveLastError save_le;
    (void)lpAddress;
    (void)lpUnused;
    return 0; /* EXCEPTION_CONTINUE_SEARCH */
}

/* 60. FreeLSCallback (i386 @4) */
static WINAPI void tt_FreeLSCallback(void *cb)
{
    SaveLastError save_le;
    if (!cb) return;
    bool owned = false;
    {
        tt::ScopedLock lk(g_ls_cb_lock);
        auto it = g_ls_callbacks.find(cb);
        if (it != g_ls_callbacks.end()) {
            g_ls_callbacks.erase(it);
            owned = true;
        }
    }
    if (owned) {
        if (tt_probe_write(cb, sizeof(LsCallbackDesc))) {
            LsCallbackDesc zero_desc = {};
            memcpy(cb, &zero_desc, sizeof(zero_desc));
        }
        tt_heap_free(cb);
    }
}

/* 61. GetLSCallbackTarget (i386 @4) */
static WINAPI void *tt_GetLSCallbackTarget(void *cb)
{
    if (!cb) {
        tt_set_last_error(ERR_INVALID_PARAM_K32);
        return nullptr;
    }
    tt::ScopedLock lk(g_ls_cb_lock);
    auto it = g_ls_callbacks.find(cb);
    if (it == g_ls_callbacks.end()) {
        tt_set_last_error(ERR_INVALID_PARAM_K32);
        return nullptr;
    }
    return it->second.target;
}

/* 62. GetLSCallbackTemplate (i386 @4) */
static WINAPI void *tt_GetLSCallbackTemplate(void *cb)
{
    if (!cb) {
        tt_set_last_error(ERR_INVALID_PARAM_K32);
        return nullptr;
    }
    tt::ScopedLock lk(g_ls_cb_lock);
    auto it = g_ls_callbacks.find(cb);
    if (it == g_ls_callbacks.end()) {
        tt_set_last_error(ERR_INVALID_PARAM_K32);
        return nullptr;
    }
    return it->second.tmpl;
}

static void *lookup_sl_callback_ptr(DWORD cb)
{
    if (!cb) return nullptr;
    static void *s_mapsl;
    typedef void *(WINAPI *MapSL_t)(DWORD);
    auto pMapSL = builtin_fn<MapSL_t>(&s_mapsl, "kernel32", "MapSL");
    return pMapSL ? pMapSL(cb) : nullptr;
}

/* 63. GetSLCallbackTarget (i386 @4) */
static WINAPI void *tt_GetSLCallbackTarget(DWORD cb)
{
    void *p = lookup_sl_callback_ptr(cb);
    if (!p) {
        tt_set_last_error(ERR_INVALID_PARAM_K32);
        return nullptr;
    }
    return p;
}

/* 64. GetSLCallbackTemplate (i386 @4) */
static WINAPI void *tt_GetSLCallbackTemplate(DWORD cb)
{
    if (!lookup_sl_callback_ptr(cb)) {
        tt_set_last_error(ERR_INVALID_PARAM_K32);
        return nullptr;
    }
    return nullptr;
}

/* 65. IsLSCallback (i386 @4) */
static WINAPI BOOL tt_IsLSCallback(void *cb)
{
    SaveLastError save_le;
    if (!cb) return FALSE;
    tt::ScopedLock lk(g_ls_cb_lock);
    return g_ls_callbacks.count(cb) ? TRUE : FALSE;
}

/* 66. IsSLCallback (i386 @4) */
static WINAPI BOOL tt_IsSLCallback(DWORD cb)
{
    SaveLastError save_le;
    return lookup_sl_callback_ptr(cb) != nullptr ? TRUE : FALSE;
}

/* 67. RegisterSysMsgHandler (i386 @8) */
static WINAPI BOOL tt_RegisterSysMsgHandler(DWORD dwFlags, void *pfnHandler)
{
    if (dwFlags != 0) {
        tt_set_last_error(ERR_INVALID_PARAM_K32);
        return FALSE;
    }
    tt::ScopedLock lk(g_base_state_lock);
    g_sys_msg_handler = pfnHandler;
    return TRUE;
}

struct WerStringEntry {
    HMODULE h_module;
    std::u16string text;
};

static pthread_mutex_t g_wer_str_lock = PTHREAD_MUTEX_INITIALIZER;
static std::unordered_map<const void *, WerStringEntry> g_wer_strings;

/* 68. WerpCleanupMessageMapping (i386 @0) */
static WINAPI void tt_WerpCleanupMessageMapping(void)
{
    SaveLastError save_le;
    tt::ScopedLock lk(g_wer_str_lock);
    g_wer_strings.clear();
}

/* 69. WerpInitiateRemoteRecovery (i386 @4) */
static WINAPI HRESULT tt_WerpInitiateRemoteRecovery(HANDLE hProcess)
{
    SaveLastError save_le;
    if (!hProcess) {
        return E_INVALIDARG;
    }
    if (hProcess != (HANDLE)(LONG_PTR)-1) {
        tt::Ref o = tt::handle(hProcess, TT_OBJ_PROCESS);
        if (!o) {
            return hr_from_win32_k32(ERR_INVALID_HANDLE_K32);
        }
    }
    return hr_from_win32_k32(ERR_NOT_FOUND_K32);
}

/* 70. WerpNotifyLoadStringResourceEx (i386 @20) */
static WINAPI HRESULT tt_WerpNotifyLoadStringResourceEx(HMODULE hModule,
                                                        const WCHAR *lpszString,
                                                        HANDLE hProcess,
                                                        DWORD dwFlags,
                                                        void *pReserved)
{
    SaveLastError save_le;
    (void)hProcess;
    (void)dwFlags;
    (void)pReserved;

    if (!hModule || !lpszString) return E_INVALIDARG;
    std::u16string str;
    DWORD err = 0;
    if (!probe_copy_wstr(lpszString, str, SIZE_MAX, &err)) {
        return err == ERR_NOACCESS_K32 ? hr_from_win32_k32(ERR_NOACCESS_K32) : (err == ERR_NOT_ENOUGH_MEM_K32 ? hr_from_win32_k32(ERR_NOT_ENOUGH_MEM_K32) : E_INVALIDARG);
    }

    tt::ScopedLock lk(g_wer_str_lock);
    auto it = g_wer_strings.find(lpszString);
    if (it != g_wer_strings.end()) {
        it->second = { hModule, std::move(str) };
    } else {
        if (!map_insert_oom_ok(g_wer_strings))
            return hr_from_win32_k32(ERR_NOT_ENOUGH_MEM_K32);
        g_wer_strings.emplace(lpszString, WerStringEntry{ hModule, std::move(str) });
    }
    return S_OK;
}

/* 71. WerpStringLookup (i386 @8) */
static WINAPI HRESULT tt_WerpStringLookup(void *pAddress, void *pOutInfo)
{
    SaveLastError save_le;
    if (!pAddress || !pOutInfo) return E_INVALIDARG;
    if (!tt_probe_write(pOutInfo, sizeof(void *))) {
        return hr_from_win32_k32(ERR_NOACCESS_K32);
    }

    HMODULE found_mod = nullptr;
    {
        tt::ScopedLock lk(g_wer_str_lock);
        auto it = g_wer_strings.find(pAddress);
        if (it == g_wer_strings.end()) {
            return hr_from_win32_k32(ERR_NOT_FOUND_K32);
        }
        found_mod = it->second.h_module;
    }
    if (!write_guest((HMODULE *)pOutInfo, found_mod))
        return hr_from_win32_k32(ERR_NOACCESS_K32);
    return S_OK;
}

} /* anonymous namespace */

TT_EXPORTS("kernel32", kernel32_console_vdm_ext,
    /* Console Internals (23) */
    TT_X(ConsoleMenuControl),
    TT_X(GetConsoleCharType),
    TT_X(GetConsoleCursorMode),
    TT_X(GetConsoleHardwareState),
    TT_X(GetConsoleHistoryInfo),
    TT_X(InvalidateConsoleDIBits),
    TT_X(RegisterConsoleIME),
    TT_X(RegisterConsoleOS2),
    TT_X(RegisterConsoleVDM),
    TT_X(SetConsoleCommandHistoryMode),
    TT_X(SetConsoleCursor),
    TT_X(SetConsoleCursorMode),
    TT_X(SetConsoleHardwareState),
    TT_X(SetConsoleHistoryInfo),
    TT_X(SetConsoleLocalEUDC),
    TT_X(SetConsoleMaximumWindowSize),
    TT_X(SetConsoleMenuClose),
    TT_X(SetConsoleNumberOfCommandsA),
    TT_X(SetConsoleNumberOfCommandsW),
    TT_X(SetConsoleOS2OemFormat),
    TT_X(SetConsolePalette),
    TT_X(ShowConsoleCursor),
    TT_X(UnregisterConsoleIME),
    /* VDM / WOW16 / Session Path (12) */
    TT_X(DosPathToSessionPathA),
    TT_X(DosPathToSessionPathW),
    TT_X(ExitVDM),
    TT_X(GetNextVDMCommand),
    TT_X(GetVDMCurrentDirectories),
    TT_X(RegisterWowBaseHandlers),
    TT_X(RegisterWowExec),
    TT_X(SetVDMCurrentDirectories),
    TT_X(VDMConsoleOperation),
    TT_X(VDMOperationStarted),
    TT_X(WriteConsoleInputVDMA),
    TT_X(WriteConsoleInputVDMW),
    /* Base* / Basep* / AppCompat / Elevation / WER / LS-SL Callbacks (35) */
    TT_X(AllocLSCallback),
    TT_X(BaseAttachCompleteThunk),
    TT_X(BaseCheckRunApp),
    TT_X(BaseCleanupAppcompatCache),
    TT_X(BaseFormatTimeOut),
    TT_X(BaseGenerateAppCompatData),
    TT_X(BaseInitAppcompatCache),
    TT_X(BaseProcessInitPostImport),
    TT_X(BaseQueryModuleData),
    TT_X(BaseSetLastNTError),
    TT_X(BaseVerifyUnicodeString),
    TT_X(Basep8BitStringToDynamicUnicodeString),
    TT_X(BasepAllocateActivationContextActivationBlock),
    TT_X(BasepAnsiStringToDynamicUnicodeString),
    TT_X(BasepCheckAppCompat),
    TT_X(BasepCheckBadapp),
    TT_X(BasepCheckWinSaferRestrictions),
    TT_X(BasepFreeActivationContextActivationBlock),
    TT_X(BasepFreeAppCompatData),
    TT_X(BasepMapModuleHandle),
    TT_X(CheckElevation),
    TT_X(CheckElevationEnabled),
    TT_X(CheckForReadOnlyResource),
    TT_X(FreeLSCallback),
    TT_X(GetLSCallbackTarget),
    TT_X(GetLSCallbackTemplate),
    TT_X(GetSLCallbackTarget),
    TT_X(GetSLCallbackTemplate),
    TT_X(IsLSCallback),
    TT_X(IsSLCallback),
    TT_X(RegisterSysMsgHandler),
    TT_X(WerpCleanupMessageMapping),
    TT_X(WerpInitiateRemoteRecovery),
    TT_X(WerpNotifyLoadStringResourceEx),
    TT_X(WerpStringLookup)
)

/* ==========================================================================
 * Wave 705: Windows Server 2025 (10.0.26100) kernel32-only additions (89):
 *   - ActCtx *Worker (11)
 *   - Quirk *Worker (10)
 *   - WER / Recovery *Worker & Werp* (14)
 *   - AppCompat *Worker & Basep*AppCompat* (13)
 *   - Elevation / VDM / Basep* Process & AppX Helpers (35)
 *   - OOBE / OpenConsoleWStub / LogUnexpectedCodepath / ReadOnlyResFilter (6)
 * ========================================================================== */
namespace {

struct K32_SA_W705 { DWORD nLength; void *lpSecurityDescriptor; BOOL bInheritHandle; };
static constexpr DWORD ERR_NOT_FOUND_W705 = 1168u;
static constexpr DWORD ERR_BAD_EXE_FMT_W705 = 193u;

static bool k32_read_wstr_w705(const WCHAR *s, std::u16string &out, size_t max_cch = 1024)
{
    return tt_read_guest_wstr(s, out, max_cch);
}

/* ---- ActCtx *Worker (11) ---- */
static WINAPI BOOL tt_ActivateActCtxWorker(HANDLE hActCtx, ULONG_PTR *lpCookie)
{
    static void *s_; auto fn = (BOOL (WINAPI *)(HANDLE, ULONG_PTR *))tt_cached_builtin(&s_, "kernel32", "ActivateActCtx");
    return fn ? fn(hActCtx, lpCookie) : FALSE;
}
static WINAPI void tt_AddRefActCtxWorker(HANDLE hActCtx)
{
    static void *s_; auto fn = (void (WINAPI *)(HANDLE))tt_cached_builtin(&s_, "kernel32", "AddRefActCtx");
    if (fn) fn(hActCtx);
}
static WINAPI HANDLE tt_CreateActCtxWWorker(const void *pActCtx)
{
    static void *s_; auto fn = (HANDLE (WINAPI *)(const void *))tt_cached_builtin(&s_, "kernel32", "CreateActCtxW");
    return fn ? fn(pActCtx) : (HANDLE)(uintptr_t)-1;
}
static WINAPI BOOL tt_DeactivateActCtxWorker(DWORD dwFlags, ULONG_PTR ulCookie)
{
    static void *s_; auto fn = (BOOL (WINAPI *)(DWORD, ULONG_PTR))tt_cached_builtin(&s_, "kernel32", "DeactivateActCtx");
    return fn ? fn(dwFlags, ulCookie) : FALSE;
}
static WINAPI BOOL tt_FindActCtxSectionGuidWorker(DWORD dwFlags, const void *lpExt, ULONG ulSectionId,
                                                  const void *lpGuidToFind, void *returnedData)
{
    static void *s_; auto fn = (BOOL (WINAPI *)(DWORD, const void *, ULONG, const void *, void *))
        tt_cached_builtin(&s_, "kernel32", "FindActCtxSectionGuid");
    return fn ? fn(dwFlags, lpExt, ulSectionId, lpGuidToFind, returnedData) : FALSE;
}
static WINAPI BOOL tt_FindActCtxSectionStringWWorker(DWORD dwFlags, const void *lpExt, ULONG ulSectionId,
                                                     const WCHAR *lpStringToFind, void *returnedData)
{
    static void *s_; auto fn = (BOOL (WINAPI *)(DWORD, const void *, ULONG, const WCHAR *, void *))
        tt_cached_builtin(&s_, "kernel32", "FindActCtxSectionStringW");
    return fn ? fn(dwFlags, lpExt, ulSectionId, lpStringToFind, returnedData) : FALSE;
}
static WINAPI BOOL tt_GetCurrentActCtxWorker(HANDLE *lphActCtx)
{
    static void *s_; auto fn = (BOOL (WINAPI *)(HANDLE *))tt_cached_builtin(&s_, "kernel32", "GetCurrentActCtx");
    return fn ? fn(lphActCtx) : FALSE;
}
static WINAPI BOOL tt_QueryActCtxSettingsWWorker(DWORD dwFlags, HANDLE hActCtx, const WCHAR *ns,
                                                 const WCHAR *name, WCHAR *buf, SIZE_T cch, SIZE_T *written)
{
    static void *s_; auto fn = (BOOL (WINAPI *)(DWORD, HANDLE, const WCHAR *, const WCHAR *, WCHAR *, SIZE_T, SIZE_T *))
        tt_cached_builtin(&s_, "kernel32", "QueryActCtxSettingsW");
    return fn ? fn(dwFlags, hActCtx, ns, name, buf, cch, written) : FALSE;
}
static WINAPI BOOL tt_QueryActCtxWWorker(DWORD dwFlags, HANDLE hActCtx, void *pvSub, ULONG infoClass,
                                         void *pvBuf, SIZE_T cbBuf, SIZE_T *pcbWritten)
{
    static void *s_; auto fn = (BOOL (WINAPI *)(DWORD, HANDLE, void *, ULONG, void *, SIZE_T, SIZE_T *))
        tt_cached_builtin(&s_, "kernel32", "QueryActCtxW");
    return fn ? fn(dwFlags, hActCtx, pvSub, infoClass, pvBuf, cbBuf, pcbWritten) : FALSE;
}
static WINAPI void tt_ReleaseActCtxWorker(HANDLE hActCtx)
{
    static void *s_; auto fn = (void (WINAPI *)(HANDLE))tt_cached_builtin(&s_, "kernel32", "ReleaseActCtx");
    if (fn) fn(hActCtx);
}
static WINAPI BOOL tt_ZombifyActCtxWorker(HANDLE hActCtx)
{
    static void *s_; auto fn = (BOOL (WINAPI *)(HANDLE))tt_cached_builtin(&s_, "kernel32", "ZombifyActCtx");
    return fn ? fn(hActCtx) : FALSE;
}

/* ---- Quirk *Worker (10) ---- */
static WINAPI LONG tt_QuirkGetDataWorker(ULONG quirk_id, void *out_data)
{
    static void *s_; auto fn = (LONG (WINAPI *)(ULONG, void *))tt_cached_builtin(&s_, "kernelbase", "QuirkGetData");
    return fn ? fn(quirk_id, out_data) : (LONG)ERR_NOT_FOUND_W705;
}
static WINAPI LONG tt_QuirkGetData2Worker(const void *quirk_desc, void *out_data)
{
    static void *s_; auto fn = (LONG (WINAPI *)(const void *, void *))tt_cached_builtin(&s_, "kernelbase", "QuirkGetData2");
    return fn ? fn(quirk_desc, out_data) : (LONG)ERR_NOT_FOUND_W705;
}
static WINAPI BOOL tt_QuirkIsEnabledWorker(ULONG_PTR quirk)
{
    static void *s_; auto fn = (BOOL (WINAPI *)(ULONG_PTR))tt_cached_builtin(&s_, "kernel32", "QuirkIsEnabled");
    return fn ? fn(quirk) : FALSE;
}
static WINAPI BOOL tt_QuirkIsEnabled2Worker(ULONG_PTR quirk_id, const void *ctx, BOOL *enabled_out)
{
    static void *s_; auto fn = (BOOL (WINAPI *)(ULONG_PTR, const void *, BOOL *))tt_cached_builtin(&s_, "kernelbase", "QuirkIsEnabled2");
    return fn ? fn(quirk_id, ctx, enabled_out) : FALSE;
}
static WINAPI BOOL tt_QuirkIsEnabled3Worker(const void *quirk_desc, ULONG_PTR quirk_id)
{
    static void *s_; auto fn = (BOOL (WINAPI *)(const void *, ULONG_PTR))tt_cached_builtin(&s_, "kernelbase", "QuirkIsEnabled3");
    if (fn) return fn(quirk_desc, quirk_id);
    (void)quirk_desc; (void)quirk_id;
    return FALSE;
}
static WINAPI LONG tt_QuirkIsEnabledForProcessWorker(HANDLE proc, ULONG_PTR quirk_id, BOOL *enabled)
{
    static void *s_; auto fn = (LONG (WINAPI *)(HANDLE, ULONG_PTR, BOOL *))
        tt_cached_builtin(&s_, "kernelbase", "QuirkIsEnabledForProcess");
    return fn ? fn(proc, quirk_id, enabled) : (LONG)ERROR_CALL_NOT_IMPLEMENTED;
}
static WINAPI LONG tt_QuirkIsEnabledForPackageWorker(const WCHAR *pfn, ULONG_PTR quirk_id, ULONG flags, BOOL *enabled)
{
    static void *s_; auto fn = (LONG (WINAPI *)(const WCHAR *, ULONG_PTR, ULONG, BOOL *))
        tt_cached_builtin(&s_, "kernelbase", "QuirkIsEnabledForPackage");
    return fn ? fn(pfn, quirk_id, flags, enabled) : (LONG)ERROR_CALL_NOT_IMPLEMENTED;
}
static WINAPI LONG tt_QuirkIsEnabledForPackage2Worker(HANDLE tok, const WCHAR *pfn, const WCHAR *app,
                                                      ULONG_PTR quirk_id, ULONG flags, BOOL *enabled)
{
    static void *s_; auto fn = (LONG (WINAPI *)(HANDLE, const WCHAR *, const WCHAR *, ULONG_PTR, ULONG, BOOL *))
        tt_cached_builtin(&s_, "kernelbase", "QuirkIsEnabledForPackage2");
    return fn ? fn(tok, pfn, app, quirk_id, flags, enabled) : (LONG)ERROR_CALL_NOT_IMPLEMENTED;
}
static WINAPI LONG tt_QuirkIsEnabledForPackage3Worker(HANDLE tok, const WCHAR *pfn, ULONG_PTR quirk_id,
                                                      ULONG flags, BOOL *enabled)
{
    static void *s_; auto fn = (LONG (WINAPI *)(HANDLE, const WCHAR *, ULONG_PTR, ULONG, BOOL *))
        tt_cached_builtin(&s_, "kernelbase", "QuirkIsEnabledForPackage3");
    return fn ? fn(tok, pfn, quirk_id, flags, enabled) : (LONG)ERROR_CALL_NOT_IMPLEMENTED;
}
static WINAPI LONG tt_QuirkIsEnabledForPackage4Worker(HANDLE tok, const WCHAR *pfn, const void *info,
                                                      ULONG flags, BOOL *enabled)
{
    static void *s_; auto fn = (LONG (WINAPI *)(HANDLE, const WCHAR *, const void *, ULONG, BOOL *))
        tt_cached_builtin(&s_, "kernelbase", "QuirkIsEnabledForPackage4");
    return fn ? fn(tok, pfn, info, flags, enabled) : (LONG)ERROR_CALL_NOT_IMPLEMENTED;
}

/* ---- WER & Recovery *Worker + Werp* (14) ---- */
static WINAPI HRESULT tt_GetApplicationRecoveryCallbackWorker(HANDLE hProc, void **pCb, void **pParam, DWORD *pPing, DWORD *pFlags)
{
    static void *s_; auto fn = (HRESULT (WINAPI *)(HANDLE, void **, void **, DWORD *, DWORD *))
        tt_cached_builtin(&s_, "kernel32", "GetApplicationRecoveryCallback");
    return fn ? fn(hProc, pCb, pParam, pPing, pFlags) : (HRESULT)0x80004005;
}
static WINAPI HRESULT tt_GetApplicationRestartSettingsWorker(HANDLE hProc, WCHAR *cmd, DWORD *pcch, DWORD *pFlags)
{
    static void *s_; auto fn = (HRESULT (WINAPI *)(HANDLE, WCHAR *, DWORD *, DWORD *))
        tt_cached_builtin(&s_, "kernel32", "GetApplicationRestartSettings");
    return fn ? fn(hProc, cmd, pcch, pFlags) : (HRESULT)0x80004005;
}
static WINAPI HRESULT tt_WerGetFlagsWorker(HANDLE hProc, DWORD *pFlags)
{
    static void *s_; auto fn = (HRESULT (WINAPI *)(HANDLE, DWORD *))tt_cached_builtin(&s_, "kernel32", "WerGetFlags");
    return fn ? fn(hProc, pFlags) : (HRESULT)0x80004005;
}
static WINAPI HRESULT tt_WerSetFlagsWorker(DWORD flags)
{
    static void *s_; auto fn = (HRESULT (WINAPI *)(DWORD))tt_cached_builtin(&s_, "kernel32", "WerSetFlags");
    return fn ? fn(flags) : (HRESULT)0x80004005;
}
static WINAPI HRESULT tt_WerRegisterFileWorker(const WCHAR *file, int type, DWORD flags)
{
    static void *s_; auto fn = (HRESULT (WINAPI *)(const WCHAR *, int, DWORD))tt_cached_builtin(&s_, "kernel32", "WerRegisterFile");
    return fn ? fn(file, type, flags) : (HRESULT)0x80004005;
}
static WINAPI HRESULT tt_WerUnregisterFileWorker(const WCHAR *file)
{
    static void *s_; auto fn = (HRESULT (WINAPI *)(const WCHAR *))tt_cached_builtin(&s_, "kernel32", "WerUnregisterFile");
    return fn ? fn(file) : (HRESULT)0x80004005;
}
static WINAPI HRESULT tt_WerRegisterMemoryBlockWorker(void *addr, DWORD size)
{
    static void *s_; auto fn = (HRESULT (WINAPI *)(void *, DWORD))tt_cached_builtin(&s_, "kernel32", "WerRegisterMemoryBlock");
    return fn ? fn(addr, size) : (HRESULT)0x80004005;
}
static WINAPI HRESULT tt_WerUnregisterMemoryBlockWorker(void *addr)
{
    static void *s_; auto fn = (HRESULT (WINAPI *)(void *))tt_cached_builtin(&s_, "kernel32", "WerUnregisterMemoryBlock");
    return fn ? fn(addr) : (HRESULT)0x80004005;
}
static WINAPI HRESULT tt_WerRegisterRuntimeExceptionModuleWorker(const WCHAR *dll, void *ctx)
{
    static void *s_; auto fn = (HRESULT (WINAPI *)(const WCHAR *, void *))
        tt_cached_builtin(&s_, "kernel32", "WerRegisterRuntimeExceptionModule");
    return fn ? fn(dll, ctx) : (HRESULT)0x80004005;
}
static WINAPI HRESULT tt_WerUnregisterRuntimeExceptionModuleWorker(const WCHAR *dll, void *ctx)
{
    static void *s_; auto fn = (HRESULT (WINAPI *)(const WCHAR *, void *))
        tt_cached_builtin(&s_, "kernel32", "WerUnregisterRuntimeExceptionModule");
    return fn ? fn(dll, ctx) : (HRESULT)0x80004005;
}
static WINAPI HRESULT tt_WerpGetDebugger(HANDLE hProc, void *pDbgInfo)
{
    (void)hProc; (void)pDbgInfo;
    return (HRESULT)0x80070002; /* HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND): no AeDebug configured */
}
static WINAPI HRESULT tt_WerpLaunchAeDebug(HANDLE hProc, HANDLE hThread, void *excInfo, const WCHAR *dbgCmd, DWORD flags)
{
    (void)hProc; (void)hThread; (void)excInfo; (void)dbgCmd; (void)flags;
    return (HRESULT)0x80004005; /* E_FAIL: no post-mortem debugger launched */
}
static WINAPI HRESULT tt_WerpNotifyLoadStringResourceWorker(HMODULE hMod, const WCHAR *str, HANDLE hProc, DWORD flags)
{
    return tt_WerpNotifyLoadStringResourceEx(hMod, str, hProc, flags, nullptr);
}
static WINAPI HRESULT tt_WerpNotifyUseStringResourceWorker(void *pInfo)
{
    (void)pInfo;
    return 0; /* S_OK */
}

/* ---- AppCompat *Worker & Basep*AppCompat* (13) ---- */
static WINAPI BOOL tt_BaseCheckAppcompatCacheWorker(const WCHAR *path, HANDLE hFile, void *env, DWORD *reason)
{
    if (reason && tt_mem_writable(reason, sizeof(*reason))) *reason = 0;
    (void)path; (void)hFile; (void)env;
    return TRUE;
}
static WINAPI BOOL tt_BaseCheckAppcompatCacheExWorker(const WCHAR *path, HANDLE hFile, void *env, USHORT flags,
                                                      void *pData, DWORD *cbData, DWORD *reason, void *a8, void *a9)
{
    (void)path; (void)hFile; (void)env; (void)flags; (void)pData; (void)cbData; (void)reason; (void)a8; (void)a9;
    return TRUE;
}
static WINAPI BOOL tt_BaseCleanupAppcompatCacheSupportWorker(void *param)
{
    (void)param;
    return tt_BaseCleanupAppcompatCache() >= 0 ? TRUE : FALSE;
}
static WINAPI BOOL tt_BaseDumpAppcompatCacheWorker(void) { return TRUE; }
static WINAPI BOOL tt_BaseFlushAppcompatCacheWorker(void) { return TRUE; }
static WINAPI BOOL tt_BaseFreeAppCompatDataForProcessWorker(void *data)
{
    (void)data;
    return TRUE;
}
static WINAPI BOOL tt_BaseInitAppcompatCacheSupportWorker(void)
{
    return tt_BaseInitAppcompatCache();
}
static WINAPI BOOL tt_BaseIsAppcompatInfrastructureDisabledWorker(void) { return FALSE; }
static WINAPI BOOL tt_BaseReadAppCompatDataForProcessWorker(HANDLE hProc, void *pData, void *pOut)
{
    (void)hProc; (void)pData;
    if (pOut && tt_mem_writable(pOut, sizeof(void *))) memset(pOut, 0, sizeof(void *));
    return FALSE;
}
static WINAPI BOOL tt_BaseUpdateAppcompatCacheWorker(const WCHAR *path, HANDLE hFile, BOOL remove)
{
    (void)path; (void)hFile; (void)remove;
    return TRUE;
}
static WINAPI NTSTATUS tt_BasepInitAppCompatData(HANDLE hProc, void *pAppCompatData, DWORD cbAppCompatData)
{
    (void)hProc; (void)pAppCompatData; (void)cbAppCompatData;
    return 0; /* STATUS_SUCCESS */
}
static WINAPI NTSTATUS tt_BasepGetAppCompatData(const WCHAR *path, const WCHAR *env, void *pFileInfo,
                                                 void *a4, void *a5, void *a6, void *a7, void *a8, void *a9,
                                                 void *a10, void *a11, void *a12, void *a13, void *a14, void *a15)
{
    (void)path; (void)env; (void)pFileInfo; (void)a4; (void)a5; (void)a6; (void)a7; (void)a8; (void)a9;
    (void)a10; (void)a11; (void)a12; (void)a13; (void)a14; (void)a15;
    return 0;
}
static WINAPI NTSTATUS tt_BasepQueryAppCompat(void *sectionInfo, DWORD flags, const WCHAR *path, HANDLE hFile,
                                              void *env, void *a6, void *a7, void *a8, void *a9, void *a10,
                                              void *a11, void *a12, void *a13, void *a14, void *a15, void *a16,
                                              void *a17, void *a18)
{
    (void)sectionInfo; (void)flags; (void)path; (void)hFile; (void)env; (void)a6; (void)a7; (void)a8; (void)a9;
    (void)a10; (void)a11; (void)a12; (void)a13; (void)a14; (void)a15; (void)a16; (void)a17; (void)a18;
    return 0;
}

/* ---- Elevation / VDM / Basep* Helpers (35) ---- */
static WINAPI NTSTATUS tt_BaseCheckElevation(HANDLE hProc, const WCHAR *path, HANDLE hFile, void *appCompat,
                                             void *a5, void *a6, void *a7, void *a8, void *a9, void *a10,
                                             void *a11, void *a12)
{
    (void)hProc; (void)path; (void)hFile; (void)appCompat; (void)a5; (void)a6; (void)a7; (void)a8; (void)a9;
    (void)a10; (void)a11; (void)a12;
    return 0;
}
static WINAPI NTSTATUS tt_BaseElevationPostProcessing(DWORD flags, DWORD type, HANDLE hProc)
{
    (void)flags; (void)type; (void)hProc;
    return 0;
}
static WINAPI NTSTATUS tt_BaseWriteErrorElevationRequiredEvent(void) { return 0; }
static WINAPI BOOL tt_BaseDestroyVDMEnvironment(void *ansiEnv, void *uniEnv)
{
    (void)ansiEnv; (void)uniEnv;
    return TRUE;
}
/* the BINARY_TYPE_* a path names by its extension (.exe 1, .com 2, .pif 3), 0 for anything else; CreateProcess
 * asks it when an image will not map (`status`, not needed for the answer) */
static WINAPI ULONG tt_BaseIsDosApplication(const UNICODE_STRING *pathName, NTSTATUS status)
{
    (void)status;
    UNICODE_STRING us = {};
    if (!pathName || !read_guest(pathName, &us) || (us.Length & 1u) || us.Length < 8 || !us.Buffer) return 0;
    WCHAR ext[4];
    if (!tt_probe_read((const BYTE *)us.Buffer + us.Length - sizeof ext, sizeof ext)) return 0;
    memcpy(ext, (const BYTE *)us.Buffer + us.Length - sizeof ext, sizeof ext);
    if (ext[0] != '.') return 0;
    char e[4] = {};
    for (int i = 1; i < 4; i++) e[i - 1] = ext[i] < 128 ? (char)(ext[i] | 0x20) : 0;
    return !strcmp(e, "exe") ? 1u : !strcmp(e, "com") ? 2u : !strcmp(e, "pif") ? 3u : 0u;
}
static WINAPI BOOL tt_BaseUpdateVDMEntry(ULONG updateIndex, HANDLE *waitHandle, ULONG indexInfo, ULONG binaryType)
{
    (void)updateIndex; (void)indexInfo; (void)binaryType;
    if (waitHandle && tt_mem_writable(waitHandle, sizeof(HANDLE))) *waitHandle = nullptr;
    tt_set_last_error(ERROR_NOT_SUPPORTED);
    return FALSE;
}
static WINAPI BOOL tt_NtVdm64CreateProcessInternalW(HANDLE tok, const WCHAR *app, WCHAR *cmd, void *pa, void *ta,
                                                    BOOL inh, DWORD flags, void *env, const WCHAR *dir,
                                                    void *si, void *pi, HANDLE *newTok)
{
    (void)tok; (void)app; (void)cmd; (void)pa; (void)ta; (void)inh; (void)flags; (void)env; (void)dir; (void)si; (void)pi;
    if (newTok && tt_mem_writable(newTok, sizeof(HANDLE))) *newTok = nullptr;
    tt_set_last_error(ERROR_NOT_SUPPORTED);
    return FALSE;
}
static WINAPI void tt_RaiseInvalid16BitExeError(const void *imageName)
{
    (void)imageName;
    tt_set_last_error(ERR_BAD_EXE_FMT_W705);
}
static WINAPI NTSTATUS tt_BasepAppContainerEnvironmentExtension(void *sid, void *env, void **outEnv)
{
    (void)sid; (void)env;
    if (outEnv && tt_mem_writable(outEnv, sizeof(void *))) *outEnv = nullptr;
    return 0;
}
static WINAPI NTSTATUS tt_BasepAppXExtension(HANDLE tok, const void *pkgName, void *info, void *a4, void *a5, void *a6)
{
    (void)tok; (void)pkgName; (void)info; (void)a4; (void)a5; (void)a6;
    return 0;
}
static WINAPI NTSTATUS tt_BasepPostSuccessAppXExtension(HANDLE hProc, void *ctx)
{
    (void)hProc; (void)ctx;
    return 0;
}
static WINAPI void tt_BasepReleaseAppXContext(void *ctx) { (void)ctx; }
static WINAPI NTSTATUS tt_BasepCheckPplSupport(const WCHAR *pkgFullName, BOOL *supported)
{
    (void)pkgFullName;
    if (!supported || !tt_mem_writable(supported, sizeof(BOOL))) return (NTSTATUS)0xC000000D;
    *supported = FALSE;
    return 0;
}
static WINAPI NTSTATUS tt_BasepCheckWebBladeHashes(HANDLE hFile) { (void)hFile; return 0; }
static WINAPI NTSTATUS tt_BasepConstructSxsCreateProcessMessage(const void *path, const void *curDir, HANDLE hFile,
                                                                HANDLE hSec, HANDLE hProc, void *sxsUtil, void *msg,
                                                                void *a8, void *a9, void *a10, void *a11, void *a12,
                                                                void *a13, void *a14, void *a15, void *a16, void *a17,
                                                                void *a18, void *a19, void *a20)
{
    (void)path; (void)curDir; (void)hFile; (void)hSec; (void)hProc; (void)sxsUtil; (void)msg;
    (void)a8; (void)a9; (void)a10; (void)a11; (void)a12; (void)a13; (void)a14; (void)a15; (void)a16;
    (void)a17; (void)a18; (void)a19; (void)a20;
    return (NTSTATUS)0xC00000BB; /* STATUS_NOT_SUPPORTED */
}
static WINAPI void tt_BasepReleaseSxsCreateProcessUtilityStruct(void *sxsUtil) { (void)sxsUtil; }
static WINAPI NTSTATUS tt_BasepCopyEncryption(const WCHAR *src, const WCHAR *dst, void *ctx)
{
    (void)src; (void)dst; (void)ctx;
    return 0;
}
static WINAPI NTSTATUS tt_BasepSetFileEncryptionCompression(HANDLE hSrc, const WCHAR *src, const WCHAR *dst,
                                                            HANDLE hDst, DWORD srcAttr, DWORD dstAttr, DWORD flags,
                                                            void *a8)
{
    (void)hSrc; (void)src; (void)dst; (void)hDst; (void)srcAttr; (void)dstAttr; (void)flags; (void)a8;
    return 0;
}
static WINAPI NTSTATUS tt_BasepFinishPackageActivation(HANDLE hProc, HANDLE hThread, void *actInfo)
{
    (void)hProc; (void)hThread; (void)actInfo;
    return 0;
}
static WINAPI NTSTATUS tt_BasepFinishPackageActivationForSxS(HANDLE hProc, HANDLE hThread, void *actInfo)
{
    (void)hProc; (void)hThread; (void)actInfo;
    return 0;
}
static WINAPI void tt_BasepFreeActivationTokenInfo(void *info) { (void)info; }
static WINAPI NTSTATUS tt_BasepGetComputerNameFromNtPath(const void *ntPath, HANDLE hFile, WCHAR *buf, DWORD *pcch)
{
    (void)ntPath; (void)hFile;
    if (!pcch || !tt_mem_writable(pcch, sizeof(DWORD))) return (NTSTATUS)0xC000000D;
    static void *s_; auto fn = (BOOL (WINAPI *)(WCHAR *, DWORD *))tt_cached_builtin(&s_, "kernel32", "GetComputerNameW");
    if (!fn || !fn(buf, pcch)) return (NTSTATUS)0xC0000023; /* STATUS_BUFFER_TOO_SMALL */
    return 0;
}
static WINAPI NTSTATUS tt_BasepGetExeArchType(USHORT *archOut, HANDLE hFile, const WCHAR *path)
{
    if (!archOut || !tt_mem_writable(archOut, sizeof(USHORT))) return (NTSTATUS)0xC000000D;
    *archOut = 0;
    if (path) {
        static void *s_; auto gbt = (BOOL (WINAPI *)(const WCHAR *, DWORD *))tt_cached_builtin(&s_, "kernel32", "GetBinaryTypeW");
        DWORD bt = 0;
        if (gbt && gbt(path, &bt)) {
            *archOut = (bt == 6 /* SCS_64BIT_BINARY */) ? (USHORT)0x8664 : (USHORT)0x014C;
            return 0;
        }
    }
    (void)hFile;
    return (NTSTATUS)0xC000000F; /* STATUS_NO_SUCH_FILE */
}
static WINAPI NTSTATUS tt_BasepGetPackageActivationTokenForFilePath(const WCHAR *path, HANDLE tok, HANDLE *outTok)
{
    (void)path; (void)tok;
    if (outTok && tt_mem_writable(outTok, sizeof(HANDLE))) *outTok = nullptr;
    return (NTSTATUS)0xC0000225; /* STATUS_NOT_FOUND */
}
static WINAPI NTSTATUS tt_BasepGetPackageActivationTokenForFilePath2(const WCHAR *path, HANDLE tok, DWORD flags, HANDLE *outTok)
{
    (void)flags;
    return tt_BasepGetPackageActivationTokenForFilePath(path, tok, outTok);
}
static WINAPI NTSTATUS tt_BasepGetPackageActivationTokenForSxS(void *sxs, HANDLE tok, HANDLE *outTok)
{
    (void)sxs; (void)tok;
    if (outTok && tt_mem_writable(outTok, sizeof(HANDLE))) *outTok = nullptr;
    return (NTSTATUS)0xC0000225;
}
static WINAPI NTSTATUS tt_BasepGetPackageActivationTokenForSxS2(void *sxs, HANDLE tok, DWORD flags, HANDLE *outTok)
{
    (void)flags;
    return tt_BasepGetPackageActivationTokenForSxS(sxs, tok, outTok);
}
static WINAPI NTSTATUS tt_BasepGetPackageActivationTokenForSxS3(void *sxs, HANDLE tok, DWORD flags, void *extra, HANDLE *outTok)
{
    (void)extra;
    return tt_BasepGetPackageActivationTokenForSxS2(sxs, tok, flags, outTok);
}
static WINAPI NTSTATUS tt_BasepGetPackagedAppInfoForFile(const WCHAR *path, HANDLE tok, void **outInfo)
{
    (void)path; (void)tok;
    if (outInfo && tt_mem_writable(outInfo, sizeof(void *))) *outInfo = nullptr;
    return (NTSTATUS)0xC0000225;
}
static WINAPI void tt_BasepReleasePackagedAppInfo(void *info) { (void)info; }
static WINAPI NTSTATUS tt_BasepIsProcessAllowed(const WCHAR *appName)
{
    (void)appName;
    return 0; /* STATUS_SUCCESS: allowed */
}
static WINAPI HRESULT tt_BasepNotifyLoadStringResource(HMODULE hMod, const WCHAR *str, HANDLE hProc, DWORD flags)
{
    return tt_WerpNotifyLoadStringResourceEx(hMod, str, hProc, flags, nullptr);
}
static WINAPI NTSTATUS tt_BasepProcessInvalidImage(NTSTATUS status, HANDLE hTok, const WCHAR *path, void *a4,
                                                   void *a5, void *a6, void *a7, void *a8, void *a9, void *a10,
                                                   void *a11, void *a12, void *a13, void *a14, void *a15, void *a16,
                                                   void *a17, void *a18, void *a19, void *a20, void *a21)
{
    (void)hTok; (void)path; (void)a4; (void)a5; (void)a6; (void)a7; (void)a8; (void)a9; (void)a10; (void)a11;
    (void)a12; (void)a13; (void)a14; (void)a15; (void)a16; (void)a17; (void)a18; (void)a19; (void)a20; (void)a21;
    return status ? status : (NTSTATUS)0xC000007B; /* STATUS_INVALID_IMAGE_FORMAT */
}
static WINAPI NTSTATUS tt_BasepQueryModuleChpeSettings(DWORD *flagsOut, DWORD mode, const WCHAR *path, void *info,
                                                       void *a5, void *a6, void *a7, void *a8, void *a9, void *a10)
{
    (void)flagsOut; (void)mode; (void)path; (void)info; (void)a5; (void)a6; (void)a7; (void)a8; (void)a9; (void)a10;
    return 0;
}
static WINAPI LONG tt_BasepReportFault(void *excPtrs, DWORD flags)
{
    (void)excPtrs; (void)flags;
    return 0; /* EXCEPTION_CONTINUE_SEARCH */
}

/* ---- OOBE / OpenConsoleWStub / LogUnexpectedCodepath / CheckForReadOnlyResourceFilter (6) ---- */
static WINAPI BOOL tt_CheckForReadOnlyResourceFilter(void *excPtrs)
{
    (void)excPtrs;
    return FALSE;
}
static WINAPI void tt_LogUnexpectedCodepath(void *addr) { (void)addr; }
static WINAPI BOOL tt_OOBEComplete(BOOL *isOOBEComplete)
{
    if (!isOOBEComplete || !tt_mem_writable(isOOBEComplete, sizeof(BOOL))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    *isOOBEComplete = TRUE;
    return TRUE;
}
static WINAPI BOOL tt_RegisterWaitUntilOOBECompleted(void (WINAPI *cb)(void *), void *ctx, void **waitHandle)
{
    if (!cb || !tt_code_callable((const void *)cb) || !waitHandle || !tt_mem_writable(waitHandle, sizeof(void *))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    *waitHandle = (void *)(uintptr_t)0x00BE0001u;
    { tt::AppCall app; cb(ctx); } /* OOBE is already complete: invoke callback immediately */
    return TRUE;
}
static WINAPI BOOL tt_UnregisterWaitUntilOOBECompleted(void *waitHandle)
{
    if (!waitHandle) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    return TRUE;
}
static WINAPI HANDLE tt_OpenConsoleWStub(const WCHAR *name, DWORD access, BOOL inherit, DWORD shareMode)
{
    std::u16string s;
    if (!k32_read_wstr_w705(name, s, 64)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return (HANDLE)(uintptr_t)-1; }
    static void *s_; auto cf = (HANDLE (WINAPI *)(const WCHAR *, DWORD, DWORD, void *, DWORD, DWORD, HANDLE))
        tt_cached_builtin(&s_, "kernel32", "CreateFileW");
    if (!cf) { tt_set_last_error(ERROR_CALL_NOT_IMPLEMENTED); return (HANDLE)(uintptr_t)-1; }
    K32_SA_W705 sa = { sizeof(sa), nullptr, inherit };
    return cf(name, access, shareMode, inherit ? &sa : nullptr, 3 /* OPEN_EXISTING */, 0, nullptr);
}

} // namespace

TT_EXPORTS("kernel32", kernel32_win26100_workers_basep,
    TT_X(ActivateActCtxWorker),
    TT_X(AddRefActCtxWorker),
    TT_X(BaseCheckAppcompatCacheExWorker),
    TT_X(BaseCheckAppcompatCacheWorker),
    TT_X(BaseCheckElevation),
    TT_X(BaseCleanupAppcompatCacheSupportWorker),
    TT_X(BaseDestroyVDMEnvironment),
    TT_X(BaseDumpAppcompatCacheWorker),
    TT_X(BaseElevationPostProcessing),
    TT_X(BaseFlushAppcompatCacheWorker),
    TT_X(BaseFreeAppCompatDataForProcessWorker),
    TT_X(BaseInitAppcompatCacheSupportWorker),
    TT_X(BaseIsAppcompatInfrastructureDisabledWorker),
    TT_X(BaseIsDosApplication),
    TT_X(BaseReadAppCompatDataForProcessWorker),
    TT_X(BaseUpdateAppcompatCacheWorker),
    TT_X(BaseUpdateVDMEntry),
    TT_X(BaseWriteErrorElevationRequiredEvent),
    TT_X(BasepAppContainerEnvironmentExtension),
    TT_X(BasepAppXExtension),
    TT_X(BasepCheckPplSupport),
    TT_X(BasepCheckWebBladeHashes),
    TT_X(BasepConstructSxsCreateProcessMessage),
    TT_X(BasepCopyEncryption),
    TT_X(BasepFinishPackageActivation),
    TT_X(BasepFinishPackageActivationForSxS),
    TT_X(BasepFreeActivationTokenInfo),
    TT_X(BasepGetAppCompatData),
    TT_X(BasepGetComputerNameFromNtPath),
    TT_X(BasepGetExeArchType),
    TT_X(BasepGetPackageActivationTokenForFilePath),
    TT_X(BasepGetPackageActivationTokenForFilePath2),
    TT_X(BasepGetPackageActivationTokenForSxS),
    TT_X(BasepGetPackageActivationTokenForSxS2),
    TT_X(BasepGetPackageActivationTokenForSxS3),
    TT_X(BasepGetPackagedAppInfoForFile),
    TT_X(BasepInitAppCompatData),
    TT_X(BasepIsProcessAllowed),
    TT_X(BasepNotifyLoadStringResource),
    TT_X(BasepPostSuccessAppXExtension),
    TT_X(BasepProcessInvalidImage),
    TT_X(BasepQueryAppCompat),
    TT_X(BasepQueryModuleChpeSettings),
    TT_X(BasepReleaseAppXContext),
    TT_X(BasepReleasePackagedAppInfo),
    TT_X(BasepReleaseSxsCreateProcessUtilityStruct),
    TT_X(BasepReportFault),
    TT_X(BasepSetFileEncryptionCompression),
    TT_X(CheckForReadOnlyResourceFilter),
    TT_X(CreateActCtxWWorker),
    TT_X(DeactivateActCtxWorker),
    TT_X(FindActCtxSectionGuidWorker),
    TT_X(FindActCtxSectionStringWWorker),
    TT_X(GetApplicationRecoveryCallbackWorker),
    TT_X(GetApplicationRestartSettingsWorker),
    TT_X(GetCurrentActCtxWorker),
    TT_X(LogUnexpectedCodepath),
    TT_X(NtVdm64CreateProcessInternalW),
    TT_X(OOBEComplete),
    TT_X(OpenConsoleWStub),
    TT_X(QueryActCtxSettingsWWorker),
    TT_X(QueryActCtxWWorker),
    TT_X(QuirkGetData2Worker),
    TT_X(QuirkGetDataWorker),
    TT_X(QuirkIsEnabled2Worker),
    TT_X(QuirkIsEnabled3Worker),
    TT_X(QuirkIsEnabledForPackage2Worker),
    TT_X(QuirkIsEnabledForPackage3Worker),
    TT_X(QuirkIsEnabledForPackage4Worker),
    TT_X(QuirkIsEnabledForPackageWorker),
    TT_X(QuirkIsEnabledForProcessWorker),
    TT_X(QuirkIsEnabledWorker),
    TT_X(RaiseInvalid16BitExeError),
    TT_X(RegisterWaitUntilOOBECompleted),
    TT_X(ReleaseActCtxWorker),
    TT_X(UnregisterWaitUntilOOBECompleted),
    TT_X(WerGetFlagsWorker),
    TT_X(WerRegisterFileWorker),
    TT_X(WerRegisterMemoryBlockWorker),
    TT_X(WerRegisterRuntimeExceptionModuleWorker),
    TT_X(WerSetFlagsWorker),
    TT_X(WerUnregisterFileWorker),
    TT_X(WerUnregisterMemoryBlockWorker),
    TT_X(WerUnregisterRuntimeExceptionModuleWorker),
    TT_X(WerpGetDebugger),
    TT_X(WerpLaunchAeDebug),
    TT_X(WerpNotifyLoadStringResourceWorker),
    TT_X(WerpNotifyUseStringResourceWorker),
    TT_X(ZombifyActCtxWorker)
)

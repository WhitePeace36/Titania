/*
 * Topic 552: kernel32.dll Wave K32-3 — Final 71 kernel32-only exports
 * (plan-kernel-waves.md K32-3), bringing kernel32.dll to 100.0% (1,584/1,584).
 *
 * Groups (all 71 registered exclusively under TT_EXPORTS("kernel32", ...)):
 *   1. Console Internals (24):
 *      ConsoleMenuControl, ConsoleSubst, GetConsoleCharType, GetConsoleCursorMode,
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

static bool probe_read(const void *p, size_t n)
{
    if (!n) return true;
    if (!p) return false;
    NTSTATUS st = 0;
    return tt_probe_read_range(p, n, &st);
}

static bool probe_write(void *p, size_t n)
{
    if (!n) return true;
    if (!p) return false;
    NTSTATUS st = 0;
    return tt_probe_write_range(p, n, &st);
}

template <typename T>
static bool read_guest(const T *p, T *out)
{
    if (!probe_read(p, sizeof(T))) return false;
    memcpy(out, p, sizeof(T));
    return true;
}

template <typename T>
static bool write_guest(T *p, const T &val)
{
    if (!probe_write(p, sizeof(T))) return false;
    memcpy(p, &val, sizeof(T));
    return true;
}

static bool probe_copy_wstr(const WCHAR *p, std::u16string &out, size_t max_chars, DWORD *err = nullptr)
{
    out.clear();
    if (!p) { if (err) *err = ERR_INVALID_PARAM_K32; return false; }
    for (size_t i = 0; i <= max_chars; i++) {
        WCHAR ch = 0;
        NTSTATUS st = 0;
        if (!tt_probe_read_val(p + i, &ch, &st)) {
            if (err) *err = ERR_NOACCESS_K32;
            return false;
        }
        if (ch == 0) return true;
        if (i == max_chars) {
            if (err) *err = ERR_FILENAME_RANGE_K32;
            return false;
        }
        out.push_back((char16_t)ch);
    }
    if (err) *err = ERR_INVALID_PARAM_K32;
    return false;
}

static bool probe_copy_astr(const char *p, std::string &out, size_t max_chars, DWORD *err = nullptr)
{
    out.clear();
    if (!p) { if (err) *err = ERR_INVALID_PARAM_K32; return false; }
    for (size_t i = 0; i <= max_chars; i++) {
        char ch = 0;
        NTSTATUS st = 0;
        if (!tt_probe_read_val(p + i, &ch, &st)) {
            if (err) *err = ERR_NOACCESS_K32;
            return false;
        }
        if (ch == 0) return true;
        if (i == max_chars) {
            if (err) *err = ERR_FILENAME_RANGE_K32;
            return false;
        }
        out.push_back(ch);
    }
    if (err) *err = ERR_INVALID_PARAM_K32;
    return false;
}

static std::u16string to_lower_ascii(const std::u16string &s)
{
    std::u16string r = s;
    for (char16_t &c : r) {
        if (c >= u'A' && c <= u'Z') c = (char16_t)(c + 32);
    }
    return r;
}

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

constexpr size_t kMaxConCmdExeEntries = 256;
constexpr size_t kMaxConEudcEntries   = 256;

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

/* 2. ConsoleSubst (i386 @12) */
static WINAPI BOOL tt_ConsoleSubst(DWORD dwUnknown1, DWORD dwUnknown2, DWORD dwUnknown3)
{
    (void)dwUnknown1;
    (void)dwUnknown2;
    (void)dwUnknown3;
    tt_set_last_error(ERR_CALL_NOT_IMPL_K32);
    return FALSE;
}

/* 3. GetConsoleCharType (i386 @12: HANDLE + COORD(4) + PDWORD) */
static WINAPI BOOL tt_GetConsoleCharType(HANDLE hConsoleOutput, COORD_K32 coordCheck, DWORD *pdwType)
{
    if (!is_console_output(hConsoleOutput)) return FALSE;
    if (!pdwType) {
        tt_set_last_error(ERR_INVALID_PARAM_K32);
        return FALSE;
    }
    if (!probe_write(pdwType, sizeof(DWORD))) {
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
    if (!probe_write(pbBlink, sizeof(BOOL)) || !probe_write(pbDbEnable, sizeof(BOOL))) {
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
    if (!probe_write(pdwResolution, sizeof(DWORD)) || !probe_write(pdwFont, sizeof(DWORD))) {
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
    if (!read_guest(lpConsoleHistoryInfo, &cur) || !probe_write(lpConsoleHistoryInfo, sizeof(cur))) {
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
    if (lpdwThreadId && !probe_write(lpdwThreadId, sizeof(DWORD))) {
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

    if (lpVideoStateLength && !probe_write(lpVideoStateLength, sizeof(DWORD))) {
        tt_set_last_error(ERR_NOACCESS_K32);
        return FALSE;
    }
    if (lpVideoState && !probe_write(lpVideoState, sizeof(void *))) {
        tt_set_last_error(ERR_NOACCESS_K32);
        return FALSE;
    }
    if (lpVDMBuffer && !probe_write(lpVDMBuffer, sizeof(void *))) {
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
    if (!probe_read(lpSB, total_bytes)) {
        tt_set_last_error(ERR_NOACCESS_K32);
        return FALSE;
    }
    std::vector<BYTE> glyph(total_bytes);
    memcpy(glyph.data(), lpSB, total_bytes);
    tt::ScopedLock lk(g_con_ext_state_lock);
    if (g_con_state.eudc_glyphs.size() >= kMaxConEudcEntries &&
        !g_con_state.eudc_glyphs.count(wCodePoint)) {
        g_con_state.eudc_glyphs.erase(g_con_state.eudc_glyphs.begin());
    }
    g_con_state.eudc_glyphs[wCodePoint] = std::move(glyph);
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
    if (g_con_state.exe_num_commands.size() >= kMaxConCmdExeEntries &&
        !g_con_state.exe_num_commands.count(key)) {
        g_con_state.exe_num_commands.erase(g_con_state.exe_num_commands.begin());
    }
    g_con_state.exe_num_commands[std::move(key)] = dwNumber;
    return TRUE;
}

/* 19. SetConsoleNumberOfCommandsW (i386 @8) */
static WINAPI BOOL tt_SetConsoleNumberOfCommandsW(DWORD dwNumber, const WCHAR *lpExeName)
{
    std::u16string exe;
    DWORD err = 0;
    if (!probe_copy_wstr(lpExeName, exe, 512, &err)) {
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
    if (!probe_copy_astr(lpExeName, exe_a, 512, &err)) {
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
    std::u16string exe_w((size_t)need, u'\0');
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

constexpr size_t kMaxVdmCurDirsBytes = 65536u;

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

static std::u16string format_session_path_u16(DWORD session_id, const std::u16string &in_path)
{
    if (starts_with_ci_ascii(in_path, "\\Sessions\\")) return in_path;
    std::u16string rest = in_path;
    if (rest.size() >= 4 && rest[0] == u'\\' && rest[1] == u'\\' &&
        (rest[2] == u'?' || rest[2] == u'.') && rest[3] == u'\\') {
        rest.erase(0, 4);
    }
    char hdr[64];
    snprintf(hdr, sizeof(hdr), "\\Sessions\\%u\\DosDevices", (unsigned)session_id);
    std::u16string out;
    out.reserve(strlen(hdr) + 1 + rest.size());
    for (const char *p = hdr; *p; p++) out.push_back((char16_t)(unsigned char)*p);
    if (rest.empty() || rest[0] != u'\\') out.push_back(u'\\');
    out += rest;
    return out;
}

/* 25. DosPathToSessionPathW (i386 @12) */
static WINAPI BOOL tt_DosPathToSessionPathW(DWORD SessionId, const WCHAR *InPath, WCHAR **OutPath)
{
    if (!InPath || !OutPath) {
        tt_set_last_error(ERR_INVALID_PARAM_K32);
        return FALSE;
    }
    if (!probe_write(OutPath, sizeof(WCHAR *))) {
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
    std::u16string res = format_session_path_u16(SessionId, in);
    size_t bytes = (res.size() + 1) * sizeof(WCHAR);
    WCHAR *buf = (WCHAR *)tt_local_alloc(bytes, true);
    if (!buf) {
        tt_set_last_error(ERR_NOT_ENOUGH_MEM_K32);
        return FALSE;
    }
    memcpy(buf, res.c_str(), bytes);
    write_guest(OutPath, buf);
    return TRUE;
}

/* 26. DosPathToSessionPathA (i386 @12) */
static WINAPI BOOL tt_DosPathToSessionPathA(DWORD SessionId, const char *InPath, char **OutPath)
{
    if (!InPath || !OutPath) {
        tt_set_last_error(ERR_INVALID_PARAM_K32);
        return FALSE;
    }
    if (!probe_write(OutPath, sizeof(char *))) {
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
    std::u16string in_w((size_t)need_w, u'\0');
    int got_w = tt_mb_to_utf16(acp, in_a.data(), (int)in_a.size(),
                               reinterpret_cast<WCHAR *>(&in_w[0]), need_w);
    if (got_w <= 0) {
        tt_set_last_error(ERR_NO_UNICODE_TRANS_K32);
        return FALSE;
    }
    in_w.resize((size_t)got_w);
    std::u16string res_w = format_session_path_u16(SessionId, in_w);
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
        static void *s_lf;
        typedef HANDLE (WINAPI *LocalFree_t)(HANDLE);
        if (auto pLF = builtin_fn<LocalFree_t>(&s_lf, "kernel32", "LocalFree")) pLF((HANDLE)buf);
        tt_set_last_error(ERR_NO_UNICODE_TRANS_K32);
        return FALSE;
    }
    write_guest(OutPath, buf);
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
    if (!probe_read(pVdmInfo, sizeof(DWORD)) || !probe_write(pVdmInfo, sizeof(DWORD))) {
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
        if (!probe_write(lpszBuffer, (size_t)cch)) {
            tt_set_last_error(ERR_NOACCESS_K32);
            return 0;
        }
    }
    std::string snap;
    {
        tt::ScopedLock lk(g_vdm_lock);
        snap = g_vdm_cur_dirs;
    }
    DWORD needed = (DWORD)snap.size();
    if (cch == 0 || cch < needed) {
        return needed;
    }
    if (needed > 0) memcpy(lpszBuffer, snap.data(), needed);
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
    if (cch > kMaxVdmCurDirsBytes) {
        tt_set_last_error(ERR_INVALID_PARAM_K32);
        return FALSE;
    }
    if (cch > 0) {
        if (!lpszBuffer) {
            tt_set_last_error(ERR_INVALID_PARAM_K32);
            return FALSE;
        }
        if (!probe_read(lpszBuffer, (size_t)cch)) {
            tt_set_last_error(ERR_NOACCESS_K32);
            return FALSE;
        }
    }
    std::string next;
    if (cch > 0) next.assign(lpszBuffer, (size_t)cch);
    else next.assign(1, '\0');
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
    if (lpData && !probe_write(lpData, sizeof(DWORD))) {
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
    if (!probe_write(lpNumberOfEventsWritten, sizeof(DWORD))) {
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
            !probe_read(lpBuffer, (size_t)nLength * kInputRecordSize)) {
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

constexpr size_t kMaxLsCallbacks      = 4096u;
constexpr size_t kMaxActCtxBlocks     = 4096u;
constexpr size_t kMaxWerStringEntries = 256u;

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
    tt::ScopedLock lk(g_ls_cb_lock);
    if (g_ls_callbacks.size() >= kMaxLsCallbacks) {
        tt_set_last_error(ERR_NOT_ENOUGH_MEM_K32);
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
    g_ls_callbacks[desc] = { target, tmpl };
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
    if ((pReason && !probe_write(pReason, sizeof(ULONG))) ||
        (SdbQueryAppCompatData && !probe_write(SdbQueryAppCompatData, sizeof(void *))) ||
        (SdbQueryAppCompatDataSize && !probe_write(SdbQueryAppCompatDataSize, sizeof(ULONG))) ||
        (SxsData && !probe_write(SxsData, sizeof(void *))) ||
        (SxsDataSize && !probe_write(SxsDataSize, sizeof(ULONG))) ||
        (FusionFlags && !probe_write(FusionFlags, sizeof(ULONG))) ||
        (SomeFlag1 && !probe_write(SomeFlag1, sizeof(ULONG))) ||
        (SomeFlag2 && !probe_write(SomeFlag2, sizeof(ULONG))) ||
        (SomeFlag3 && !probe_write(SomeFlag3, sizeof(ULONG)))) {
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
    if (!probe_write(Timeout, sizeof(int64_t))) {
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
    if (pcbAppCompatData && !probe_write(pcbAppCompatData, sizeof(ULONG))) {
        tt_set_last_error(ERR_NOACCESS_K32);
        return FALSE;
    }
    if (pcbSxsData && !probe_write(pcbSxsData, sizeof(ULONG))) {
        tt_set_last_error(ERR_NOACCESS_K32);
        return FALSE;
    }
    if (pAppCompatData && !probe_write(pAppCompatData, sizeof(void *))) {
        tt_set_last_error(ERR_NOACCESS_K32);
        return FALSE;
    }
    if (pSxsData && !probe_write(pSxsData, sizeof(void *))) {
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
    if (!probe_copy_astr(ModuleName, name, 4096, &err)) {
        return err == ERR_NOACCESS_K32 ? ST_ACCESS_VIOL_K32 : ST_INVALID_PARAM_K32;
    }
    if (ModuleVersion) {
        std::string ver;
        if (!probe_copy_astr(ModuleVersion, ver, 1024, &err)) {
            return err == ERR_NOACCESS_K32 ? ST_ACCESS_VIOL_K32 : ST_INVALID_PARAM_K32;
        }
    }
    if (DataBufferSize) {
        ULONG sz = 0;
        if (!read_guest(DataBufferSize, &sz) || !probe_write(DataBufferSize, sizeof(ULONG))) {
            return ST_ACCESS_VIOL_K32;
        }
        if (DataBuffer && sz > 0 && !probe_write(DataBuffer, sz)) {
            return ST_ACCESS_VIOL_K32;
        }
    }
    return ST_NOT_FOUND_K32;
}

/* 46. BaseSetLastNTError (i386 @4) */
static WINAPI DWORD tt_BaseSetLastNTError(NTSTATUS Status)
{
    static void *s_nt2dos;
    typedef ULONG (WINAPI *RtlNtStatusToDosError_t)(NTSTATUS);
    auto pConv = builtin_fn<RtlNtStatusToDosError_t>(&s_nt2dos, "ntdll", "RtlNtStatusToDosError");
    DWORD dos_err = pConv ? (DWORD)pConv(Status) : (Status == 0 ? 0u : 317u /* ERROR_MR_MID_NOT_FOUND */);
    tt_set_last_error(dos_err);
    return dos_err;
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
        if (!probe_read(us.Buffer, us.Length)) {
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
    if (!probe_write(UnicodeString, sizeof(UNICODE_STRING))) {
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
    write_guest(UnicodeString, out);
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
    if (!probe_write(ActivationBlock, sizeof(void *))) return ST_ACCESS_VIOL_K32;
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
        if (g_actctx_blocks.size() < kMaxActCtxBlocks) {
            g_actctx_blocks[blk] = h_cur;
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

    write_guest(ActivationBlock, (void *)blk);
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
        if (!probe_write(AppCompatData, sizeof(void *))) return ST_ACCESS_VIOL_K32;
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
    if ((SdbQueryAppCompatData && !probe_write(SdbQueryAppCompatData, sizeof(void *))) ||
        (SdbQueryAppCompatDataSize && !probe_write(SdbQueryAppCompatDataSize, sizeof(ULONG))) ||
        (SxsData && !probe_write(SxsData, sizeof(void *))) ||
        (SxsDataSize && !probe_write(SxsDataSize, sizeof(ULONG))) ||
        (FusionFlags && !probe_write(FusionFlags, sizeof(ULONG))) ||
        (SomeFlag1 && !probe_write(SomeFlag1, sizeof(ULONG))) ||
        (SomeFlag2 && !probe_write(SomeFlag2, sizeof(ULONG))) ||
        (SomeFlag3 && !probe_write(SomeFlag3, sizeof(ULONG))) ||
        (SomeFlag4 && !probe_write(SomeFlag4, sizeof(ULONG))) ||
        (SomeFlag5 && !probe_write(SomeFlag5, sizeof(ULONG)))) {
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
        if (probe_write(ActivationBlock, sizeof(ActCtxActivationBlock))) {
            ActCtxActivationBlock zero_blk = {};
            memcpy(ActivationBlock, &zero_blk, sizeof(zero_blk));
        }
        tt_heap_free(ActivationBlock);
    }
}

/* 55. BasepFreeAppCompatData (i386 @12) */
static WINAPI BOOL tt_BasepFreeAppCompatData(void *pAppCompatData, void *pSxsData, void *pContext)
{
    (void)pAppCompatData;
    (void)pSxsData;
    (void)pContext;
    return TRUE;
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
        if (!read_guest(pdwFlags, &fl) || !probe_write(pdwFlags, sizeof(DWORD))) {
            return ERR_NOACCESS_K32;
        }
    }
    if (pdwRunLevel && !probe_write(pdwRunLevel, sizeof(DWORD))) return ERR_NOACCESS_K32;
    if (pdwReason && !probe_write(pdwReason, sizeof(DWORD))) return ERR_NOACCESS_K32;

    if (pdwRunLevel) write_guest(pdwRunLevel, (DWORD)0);
    if (pdwReason) write_guest(pdwReason, (DWORD)0);
    return ERR_SUCCESS_K32;
}

/* 58. CheckElevationEnabled (i386 @4: returns Win32 error code, preserves LastError) */
static WINAPI DWORD tt_CheckElevationEnabled(BOOL *pResult)
{
    SaveLastError save_le;
    if (!pResult) return ERR_INVALID_PARAM_K32;
    if (!probe_write(pResult, sizeof(BOOL))) return ERR_NOACCESS_K32;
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
        if (probe_write(cb, sizeof(LsCallbackDesc))) {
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
    if (!probe_copy_wstr(lpszString, str, 4096, &err)) {
        return err == ERR_NOACCESS_K32 ? hr_from_win32_k32(ERR_NOACCESS_K32) : E_INVALIDARG;
    }

    tt::ScopedLock lk(g_wer_str_lock);
    if (g_wer_strings.size() >= kMaxWerStringEntries && !g_wer_strings.count(lpszString)) {
        g_wer_strings.erase(g_wer_strings.begin());
    }
    g_wer_strings[lpszString] = { hModule, std::move(str) };
    return S_OK;
}

/* 71. WerpStringLookup (i386 @8) */
static WINAPI HRESULT tt_WerpStringLookup(void *pAddress, void *pOutInfo)
{
    SaveLastError save_le;
    if (!pAddress || !pOutInfo) return E_INVALIDARG;
    if (!probe_write(pOutInfo, sizeof(void *))) {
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
    write_guest((HMODULE *)pOutInfo, found_mod);
    return S_OK;
}

} /* anonymous namespace */

TT_EXPORTS("kernel32", kernel32_console_vdm_ext,
    /* Console Internals (24) */
    TT_X(ConsoleMenuControl),
    TT_X(ConsoleSubst),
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

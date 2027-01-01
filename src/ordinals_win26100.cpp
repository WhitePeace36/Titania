/*
 * Win26100 Ordinal-Only Export Coverage — Batch 2 (17 remaining DLLs)
 *
 * Brings all 17 remaining Windows 11 24H2 (26100) ordinal-only DLLs to 100.0%
 * ordinal-only PE EAT coverage on both x86_64 and i386:
 *   iertutil, shell32, urlmon, combase, user32, propsys, dbghelp, gdi32,
 *   crypt32, gdi32full, ole32, oleaut32, sechost, ntdll, advapi32, rpcrt4, url.
 *
 * - Real shell32 Path*W / IL* / DllGetClassObject/GUIDFromStringA/Win32*Directory, drag-drop, clipboard,
 *   SHLocal*, NTSHChangeNotify*, AddCommasW/ShortSizeFormatW ordinals delegate to existing Titania
 *   implementations via TT_BUILTIN_FN; Int64ToString, ParseField, PathProcessCommand, SHCreateDefClassObject,
 *   OleStr conversions and RegisterShellHook are implemented here, #186 ILGetDisplayNameEx in shell32_pidl.cpp;
 *   #194 SHCreatePropSheetExtArrayEx and #660 FileIconInit are in shell32_ui.cpp.
 * - Wine-.spec-documented stdcall ordinals use exact i386 arity-matched WINAPI stubs.
 * - Undocumented Win26100 ordinals return E_NOTIMPL / STATUS_NOT_IMPLEMENTED /
 *   ERROR_CALL_NOT_IMPLEMENTED / 0 (+ SetLastError) per DLL convention.
 * - Architecture-specific ordinals (combase #205-224, ntdll #8 on x64;
 *   dbghelp #1111-1114 on x86) are guarded with #if TT_64 / #if !TT_64.
 */
#include "titania.h"
#include "com.h"
#include "shell32_ns.h"
#include "util/stdcall_takes.h"
#include "util/k32_alloc.h"
#include "util/code_ptr.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/peek_len.h"
#include "util/unwind_undo.h"
#include <limits.h>
#include <vector>

namespace {


static WINAPI DWORD ord_err_0(void) { return ERROR_CALL_NOT_IMPLEMENTED; }
static WINAPI HRESULT ord_hr_0(void) { return E_NOTIMPL; }
static WINAPI HRESULT ord_hr_1(uintptr_t a0) { return E_NOTIMPL; }
static WINAPI HRESULT ord_hr_2(uintptr_t a0, uintptr_t a1) { return E_NOTIMPL; }
static WINAPI HRESULT ord_hr_3(uintptr_t a0, uintptr_t a1, uintptr_t a2) { return E_NOTIMPL; }
static WINAPI HRESULT ord_hr_4(uintptr_t a0, uintptr_t a1, uintptr_t a2, uintptr_t a3) { return E_NOTIMPL; }
static WINAPI HRESULT ord_hr_5(uintptr_t a0, uintptr_t a1, uintptr_t a2, uintptr_t a3, uintptr_t a4) { return E_NOTIMPL; }
static WINAPI HRESULT ord_hr_6(uintptr_t a0, uintptr_t a1, uintptr_t a2, uintptr_t a3, uintptr_t a4, uintptr_t a5) { return E_NOTIMPL; }
static WINAPI HRESULT ord_hr_9(uintptr_t a0, uintptr_t a1, uintptr_t a2, uintptr_t a3, uintptr_t a4, uintptr_t a5, uintptr_t a6, uintptr_t a7, uintptr_t a8) { return E_NOTIMPL; }
#if TT_64
static WINAPI NTSTATUS ord_nt_0(void) { return (NTSTATUS)0xC0000002; }
#endif
static WINAPI DWORD ord_w32_0(void) { tt_set_last_error(ERROR_CALL_NOT_IMPLEMENTED); return 0; }

/* Thin shell32 ordinal forwarders to existing Titania implementations */
static WINAPI BOOL ord_s32_ILGetDisplayName(const void *a, WCHAR *b) { auto fn = TT_BUILTIN_FN("shell32", SHGetPathFromIDListW, BOOL, const void *, WCHAR *); return fn ? fn(a, b) : FALSE; }
static WINAPI void * ord_s32_ILGlobalClone(const void *a) { auto fn = TT_BUILTIN_FN("shell32", ILClone, void *, const void *); return fn ? fn(a) : nullptr; }
static WINAPI BOOL ord_s32_PathIsRootW(const WCHAR *a) { auto fn = TT_BUILTIN_FN("shlwapi", PathIsRootW, BOOL, const WCHAR *); return fn ? fn(a) : FALSE; }
static WINAPI WCHAR * ord_s32_PathBuildRootW(WCHAR *a, int b) { auto fn = TT_BUILTIN_FN("shlwapi", PathBuildRootW, WCHAR *, WCHAR *, int); return fn ? fn(a, b) : nullptr; }
static WINAPI WCHAR * ord_s32_PathFindExtensionW(const WCHAR *a) { auto fn = TT_BUILTIN_FN("shlwapi", PathFindExtensionW, WCHAR *, const WCHAR *); return fn ? fn(a) : nullptr; }
static WINAPI WCHAR * ord_s32_PathAddBackslashW(WCHAR *a) { auto fn = TT_BUILTIN_FN("shlwapi", PathAddBackslashW, WCHAR *, WCHAR *); return fn ? fn(a) : nullptr; }
static WINAPI void ord_s32_PathRemoveBlanksW(WCHAR *a) { if (auto fn = TT_BUILTIN_FN("shlwapi", PathRemoveBlanksW, void, WCHAR *)) fn(a); }
static WINAPI WCHAR * ord_s32_PathFindFileNameW(const WCHAR *a) { auto fn = TT_BUILTIN_FN("shlwapi", PathFindFileNameW, WCHAR *, const WCHAR *); return fn ? fn(a) : nullptr; }
static WINAPI BOOL ord_s32_PathRemoveFileSpecW(WCHAR *a) { auto fn = TT_BUILTIN_FN("shlwapi", PathRemoveFileSpecW, BOOL, WCHAR *); return fn ? fn(a) : FALSE; }
static WINAPI BOOL ord_s32_PathAppendW(WCHAR *a, const WCHAR *b) { auto fn = TT_BUILTIN_FN("shlwapi", PathAppendW, BOOL, WCHAR *, const WCHAR *); return fn ? fn(a, b) : FALSE; }
static WINAPI WCHAR * ord_s32_PathCombineW(WCHAR *a, const WCHAR *b, const WCHAR *c) { auto fn = TT_BUILTIN_FN("shlwapi", PathCombineW, WCHAR *, WCHAR *, const WCHAR *, const WCHAR *); return fn ? fn(a, b, c) : nullptr; }
static WINAPI void ord_s32_PathStripPathW(WCHAR *a) { if (auto fn = TT_BUILTIN_FN("shlwapi", PathStripPathW, void, WCHAR *)) fn(a); }
static WINAPI BOOL ord_s32_PathIsUNCW(const WCHAR *a) { auto fn = TT_BUILTIN_FN("shlwapi", PathIsUNCW, BOOL, const WCHAR *); return fn ? fn(a) : FALSE; }
static WINAPI BOOL ord_s32_PathIsRelativeW(const WCHAR *a) { auto fn = TT_BUILTIN_FN("shlwapi", PathIsRelativeW, BOOL, const WCHAR *); return fn ? fn(a) : FALSE; }
static WINAPI BOOL ord_s32_PathFileExistsW(const WCHAR *a) { auto fn = TT_BUILTIN_FN("shlwapi", PathFileExistsW, BOOL, const WCHAR *); return fn ? fn(a) : FALSE; }
static WINAPI BOOL ord_s32_PathMatchSpecW(const WCHAR *a, const WCHAR *b) { auto fn = TT_BUILTIN_FN("shlwapi", PathMatchSpecW, BOOL, const WCHAR *, const WCHAR *); return fn ? fn(a, b) : FALSE; }
static WINAPI void ord_s32_PathSetDlgItemPathW(HWND a, int b, const WCHAR *c) { if (auto fn = TT_BUILTIN_FN("shlwapi", PathSetDlgItemPathW, void, HWND, int, const WCHAR *)) fn(a, b, c); }
static WINAPI BOOL ord_s32_PathStripToRootW(WCHAR *a) { auto fn = TT_BUILTIN_FN("shlwapi", PathStripToRootW, BOOL, WCHAR *); return fn ? fn(a) : FALSE; }
static WINAPI WCHAR * ord_s32_PathGetArgsW(const WCHAR *a) { auto fn = TT_BUILTIN_FN("shlwapi", PathGetArgsW, WCHAR *, const WCHAR *); return fn ? fn(a) : nullptr; }
static WINAPI BOOL ord_s32_PathQuoteSpacesW(WCHAR *a) { auto fn = TT_BUILTIN_FN("shlwapi", PathQuoteSpacesW, BOOL, WCHAR *); return fn ? fn(a) : FALSE; }
static WINAPI BOOL ord_s32_PathUnquoteSpacesW(WCHAR *a) { auto fn = TT_BUILTIN_FN("shlwapi", PathUnquoteSpacesW, BOOL, WCHAR *); return fn ? fn(a) : FALSE; }
static WINAPI int ord_s32_PathGetDriveNumberW(const WCHAR *a) { auto fn = TT_BUILTIN_FN("shlwapi", PathGetDriveNumberW, int, const WCHAR *); return fn ? fn(a) : -1; }
static WINAPI BOOL ord_s32_Win32CreateDirectory(const WCHAR *a, void *b) { auto fn = TT_BUILTIN_FN("kernel32", CreateDirectoryW, BOOL, const WCHAR *, void *); return fn ? fn(a, b) : FALSE; }
static WINAPI BOOL ord_s32_Win32RemoveDirectory(const WCHAR *a) { auto fn = TT_BUILTIN_FN("kernel32", RemoveDirectoryW, BOOL, const WCHAR *); return fn ? fn(a) : FALSE; }
static WINAPI HRESULT ord_s32_DllGetClassObject(const GUID *a, const GUID *b, void **c) { auto fn = TT_BUILTIN_FN("shell32", DllGetClassObject, HRESULT, const GUID *, const GUID *, void **); return fn ? fn(a, b, c) : (HRESULT)0x80040111; }
static WINAPI BOOL ord_s32_PathFindOnPathW(WCHAR *a, const WCHAR **b) { auto fn = TT_BUILTIN_FN("shlwapi", PathFindOnPathW, BOOL, WCHAR *, const WCHAR **); return fn ? fn(a, b) : FALSE; }
static WINAPI void ord_s32_ILGlobalFree(void *a) { if (auto fn = TT_BUILTIN_FN("shell32", ILFree, void, void *)) fn(a); }
static WINAPI BOOL ord_s32_PathIsDirectoryW(const WCHAR *a) { auto fn = TT_BUILTIN_FN("shlwapi", PathIsDirectoryW, BOOL, const WCHAR *); return fn ? fn(a) : FALSE; }
static WINAPI BOOL ord_s32_SHGetSpecialFolderPathW(HWND a, WCHAR *b, int c, BOOL d) { auto fn = TT_BUILTIN_FN("shell32", SHGetSpecialFolderPathW, BOOL, HWND, WCHAR *, int, BOOL); return fn ? fn(a, b, c, d) : FALSE; }
static WINAPI int ord_s32_PathParseIconLocationW(WCHAR *a) { auto fn = TT_BUILTIN_FN("shlwapi", PathParseIconLocationW, int, WCHAR *); return fn ? fn(a) : 0; }
static WINAPI void ord_s32_PathRemoveExtensionW(WCHAR *a) { if (auto fn = TT_BUILTIN_FN("shlwapi", PathRemoveExtensionW, void, WCHAR *)) fn(a); }
static WINAPI void ord_s32_PathRemoveArgsW(WCHAR *a) { if (auto fn = TT_BUILTIN_FN("shlwapi", PathRemoveArgsW, void, WCHAR *)) fn(a); }
static WINAPI BOOL ord_s32_PathIsURLW(const WCHAR *a) { auto fn = TT_BUILTIN_FN("shlwapi", PathIsURLW, BOOL, const WCHAR *); return fn ? fn(a) : FALSE; }
static WINAPI BOOL ord_s32_PathIsSameRootW(const WCHAR *a, const WCHAR *b) { auto fn = TT_BUILTIN_FN("shlwapi", PathIsSameRootW, BOOL, const WCHAR *, const WCHAR *); return fn ? fn(a, b) : FALSE; }
static WINAPI BOOL ord_s32_GUIDFromStringA(const char *a, GUID *b) { auto fn = TT_BUILTIN_FN("shlwapi", GUIDFromStringA, BOOL, const char *, GUID *); return fn ? fn(a, b) : FALSE; }

/* shell32's ordinal-only COM/heap/notification helpers: Windows' bodies are these thin calls */
static WINAPI HRESULT ord_s32_SHRegisterDragDrop(HWND h, void *target) { auto fn = TT_BUILTIN_FN("ole32", RegisterDragDrop, HRESULT, HWND, void *); return fn ? fn(h, target) : E_FAIL; }
static WINAPI HRESULT ord_s32_SHRevokeDragDrop(HWND h) { auto fn = TT_BUILTIN_FN("ole32", RevokeDragDrop, HRESULT, HWND); return fn ? fn(h) : E_FAIL; }
static WINAPI HRESULT ord_s32_SHFlushClipboard(void) { auto fn = TT_BUILTIN_FN("ole32", OleFlushClipboard, HRESULT); return fn ? fn() : E_FAIL; }
static WINAPI void ord_s32_SHFreeUnusedLibraries(void) { if (auto fn = TT_BUILTIN_FN("ole32", CoFreeUnusedLibraries, void)) fn(); }
/* the shell's "OLE got loaded/unloaded" notification: COM is always resident here; Windows returns S_OK */
static WINAPI HRESULT ord_s32_SHLoadOLE(LPARAM lParam) { (void)lParam; return S_OK; }
/* #200: Win11 26100 shell32 #200 is SHCreateDesktop(IDeskTray *) (@4), not NT4 SHLocalAlloc(@8). */
static WINAPI HANDLE ord_s32_SHCreateDesktop(void *pdt) { (void)pdt; return nullptr; }
static WINAPI HANDLE ord_s32_SHLocalFree(HANDLE h) { return tt_LocalFree(h); }
static WINAPI HANDLE ord_s32_SHLocalReAlloc(HANDLE h, size_t cb, UINT flags) { return tt_LocalReAlloc(h, cb, flags); }
/* SHChangeNotifyRegister that always delivers through SHChangeNotification_Lock handles (SHCNRF_NewDelivery) */
static WINAPI ULONG ord_s32_NTSHChangeNotifyRegister(HWND h, int src, LONG ev, UINT msg, int n, const void *entries)
{
    auto fn = TT_BUILTIN_FN("shell32", SHChangeNotifyRegister, ULONG, HWND, int, LONG, UINT, int, const void *);
    return fn ? fn(h, src | 0x8000 /* SHCNRF_NewDelivery */, ev, msg, n, entries) : 0;
}
static WINAPI BOOL ord_s32_NTSHChangeNotifyDeregister(ULONG id) { auto fn = TT_BUILTIN_FN("shell32", SHChangeNotifyDeregister, BOOL, ULONG); return fn ? fn(id) : FALSE; }

/* Windows' debug check: the object, cbVtbl bytes of its vtable and the Release it points to must be readable. Where
 * Windows would fault reading Release out of a short or NULL vtable, this answers "bad" */
static WINAPI BOOL ord_s32_SHIsBadInterfacePtr(const void *pv, UINT cbVtbl)
{
    uintptr_t pa = (uintptr_t)pv;
    if (!pa || pa + sizeof(void *) - 1u < pa) return TRUE;
    const char *vtbl = nullptr;
    if (!tt_probe_peek_copy(&vtbl, pv, sizeof vtbl) || !vtbl) return TRUE;
    size_t need = cbVtbl > 3u * sizeof(void *) ? (size_t)cbVtbl : 3u * sizeof(void *);
    uintptr_t va = (uintptr_t)vtbl;
    if (va + need - 1u < va || !tt_mem_readable(vtbl, need)) return TRUE;
    const void *release = nullptr;
    if (!tt_probe_peek_copy(&release, vtbl + 2u * sizeof(void *), sizeof release)) return TRUE;
    return !release || !tt_mem_readable(release, 1);
}

/* NUMBERFMTW */
struct numfmt_w { UINT NumDigits, LeadingZero, Grouping; WCHAR *lpDecimalSep, *lpThousandSep; UINT NegativeOrder; };
static_assert(sizeof(numfmt_w) == (TT_64 ? 40 : 24));

/* the formatted text into the caller's buffer, when it can take it (Windows assumes it can and faults) */
static WCHAR *put_wtext(WCHAR *dst, const WCHAR *src)
{
    size_t n = 0;
    while (src[n]) n++;
    if (!dst || !tt_mem_writable(dst, (n + 1) * sizeof(WCHAR))) return nullptr;
    memcpy(dst, src, (n + 1) * sizeof(WCHAR));
    return dst;
}
/* the number with the user locale's thousands separator, no decimals (Windows' shell: first LOCALE_SGROUPING
 * group size, the separator doubling as decimal point; the plain digits when formatting fails) */
static WINAPI WCHAR *ord_s32_AddCommasW(DWORD value, WCHAR *out)
{
    WCHAR digits[16], text[40], sep[5] = { ',', 0 }, grouping[10] = { 0 };
    int n = 0;
    do { digits[n++] = (WCHAR)('0' + value % 10); value /= 10; } while (value);
    for (int i = 0; i < n; i++) text[i] = digits[n - 1 - i];
    text[n] = 0;
    auto loc = TT_BUILTIN_FN("kernel32", GetLocaleInfoW, int, DWORD, DWORD, WCHAR *, int);
    auto fmt = TT_BUILTIN_FN("kernel32", GetNumberFormatW, int, DWORD, DWORD, const WCHAR *, const numfmt_w *, WCHAR *, int);
    if (!loc || !loc(0x400 /* LOCALE_USER_DEFAULT */, 0x0F /* LOCALE_STHOUSAND */, sep, 5)) { sep[0] = ','; sep[1] = 0; }
    UINT group = 3;
    if (loc && loc(0x400, 0x10 /* LOCALE_SGROUPING */, grouping, 10) && grouping[0] >= '0' && grouping[0] <= '9')
        group = (UINT)(grouping[0] - '0');
    numfmt_w nf = { 0, 0, group, sep, sep, 0 };
    WCHAR result[40];
    const WCHAR *src = fmt && fmt(0x400, 0, text, &nf, result, 40) ? result : text;
    return put_wtext(out, src);
}
/* "532 bytes", "1.30 KB", ... : the shell's short size text is shlwapi's StrFormatByteSizeW's */
static WINAPI WCHAR *ord_s32_ShortSizeFormatW(DWORD value, WCHAR *out)
{
    WCHAR text[32];
    auto fn = TT_BUILTIN_FN("shlwapi", StrFormatByteSizeW, WCHAR *, LONGLONG, WCHAR *, UINT);
    if (!fn || !fn((LONGLONG)value, text, 32)) return nullptr;
    return put_wtext(out, text);
}

/* Not here (Windows' logoff/find-computer dialogs): they fail
 * with their real argument counts (i386 stdcall pops them; the generic 0-argument stubs left ESP off) and failure
 * values (0, not E_NOTIMPL, which reads as TRUE) */
static WINAPI void ord_s32_SHHandleDiskFull(HWND hwnd, int drive) { (void)hwnd; (void)drive; }   /* no Disk Cleanup offer */
static WINAPI int ord_s32_LogoffWindowsDialog(HWND hwnd) { (void)hwnd; tt_set_last_error(ERROR_CALL_NOT_IMPLEMENTED); return 0; }
static WINAPI BOOL ord_s32_SHFindComputer(const void *pidlRoot, const void *pidlSaved) { (void)pidlRoot; (void)pidlSaved; tt_set_last_error(ERROR_CALL_NOT_IMPLEMENTED); return FALSE; }
/* the drive type alone: shortcut: no DTF_* mount-point flag bits in the high bits, add them with a mount-point layer */
static WINAPI int ord_s32_RealDriveTypeFlags(int drive, BOOL okToHitNet)
{
    auto fn = TT_BUILTIN_FN("shell32", RealDriveType, int, int, BOOL);
    return fn ? fn(drive, okToHitNet) : 1 /* DRIVE_NO_ROOT_DIR */;
}
/* RealDriveType keeps no per-drive cache here, so there is nothing to invalidate */
static WINAPI int ord_s32_InvalidateDriveType(int drive) { (void)drive; return 0; }

/* a LOCALE_USER_DEFAULT number field as StrToLong reads it ("3;0" grouping is 3) */
static UINT locale_uint(DWORD type)
{
    auto loc = TT_BUILTIN_FN("kernel32", GetLocaleInfoW, int, DWORD, DWORD, WCHAR *, int);
    WCHAR s[20] = { 0 };
    UINT v = 0;
    if (loc && loc(0x400, type, s, 20))
        for (const WCHAR *c = s; c < s + 19 && *c >= '0' && *c <= '9'; c++) v = v * 10 + (UINT)(*c - '0');
    return v;
}
/* the shell's number text: plain decimal, or (useFormat) GetNumberFormatW with the NUMBERFMT fields the NUMFMT_* bits
 * in flags select from fmt and the rest from the user locale. Returns the characters written without the NUL; 0 when
 * the formatted text does not fit. Windows would fault on the bad buffers this answers 0 for */
static WINAPI int ord_s32_Int64ToString(LONGLONG v, WCHAR *out, UINT cch, BOOL useFormat, const numfmt_w *fmt, DWORD flags)
{
    size_t bytes = 0;
    if (!out || !cch || !tt::checked_mul((size_t)cch, sizeof(WCHAR), &bytes) || !tt_mem_writable(out, bytes)) return 0;
    WCHAR text[24], rev[20];
    int n = 0, d = 0;
    ULONGLONG u = v < 0 ? 0 - (ULONGLONG)v : (ULONGLONG)v;
    if (v < 0) text[n++] = '-';
    do { rev[d++] = (WCHAR)('0' + u % 10); u /= 10; } while (u);
    while (d) text[n++] = rev[--d];
    text[n] = 0;
    if (!useFormat) {
        UINT len = (UINT)n < cch - 1 ? (UINT)n : cch - 1;
        memcpy(out, text, len * sizeof(WCHAR));
        out[len] = 0;
        return (int)len;
    }
    if (!fmt) flags = 0;
    else if (flags && !tt_mem_readable(fmt, sizeof *fmt)) return 0;
    auto loc = TT_BUILTIN_FN("kernel32", GetLocaleInfoW, int, DWORD, DWORD, WCHAR *, int);
    auto nfmt = TT_BUILTIN_FN("kernel32", GetNumberFormatW, int, DWORD, DWORD, const WCHAR *, const numfmt_w *, WCHAR *, int);
    if (!nfmt) return 0;
    WCHAR dec[5] = { '.', 0 }, thou[5] = { ',', 0 };
    numfmt_w nf;
    nf.NumDigits = flags & 0x01 /* NUMFMT_IDIGITS */ ? fmt->NumDigits : locale_uint(0x11 /* LOCALE_IDIGITS */);
    nf.LeadingZero = flags & 0x02 /* NUMFMT_ILZERO */ ? fmt->LeadingZero : locale_uint(0x12 /* LOCALE_ILZERO */);
    nf.Grouping = flags & 0x04 /* NUMFMT_SGROUPING */ ? fmt->Grouping : locale_uint(0x10 /* LOCALE_SGROUPING */);
    if (flags & 0x08 /* NUMFMT_SDECIMAL */) nf.lpDecimalSep = fmt->lpDecimalSep;
    else { if (loc) loc(0x400, 0x0E /* LOCALE_SDECIMAL */, dec, 5); nf.lpDecimalSep = dec; }
    if (flags & 0x10 /* NUMFMT_STHOUSAND */) nf.lpThousandSep = fmt->lpThousandSep;
    else { if (loc) loc(0x400, 0x0F /* LOCALE_STHOUSAND */, thou, 5); nf.lpThousandSep = thou; }
    nf.NegativeOrder = flags & 0x20 /* NUMFMT_INEGNUMBER */ ? fmt->NegativeOrder : locale_uint(0x1010 /* LOCALE_INEGNUMBER */);
    dec[4] = thou[4] = 0;
    int r = nfmt(0x400, 0, text, &nf, out, (int)(cch > 0x7FFFFFFFu ? 0x7FFFFFFFu : cch));
    return r ? r - 1 : 0;
}
static WINAPI int ord_s32_LargeIntegerToString(const LONGLONG *v, WCHAR *out, UINT cch, BOOL useFormat, const numfmt_w *fmt, DWORD flags)
{
    LONGLONG q;
    if (!v || !tt_mem_readable(v, sizeof q)) return 0;
    memcpy(&q, v, sizeof q);
    return ord_s32_Int64ToString(q, out, cch, useFormat, fmt, flags);
}

/* #78/#79/#163: on NT the shell's OLE <-> TCHAR string copies are WCHAR to WCHAR (lstrcpyn): at most cchIn characters
 * (< 0: up to the NUL), truncated to cchOut with its NUL. The characters copied; 0 on bad buffers (Windows faults) */
static int s32_ole_copy(WCHAR *out, int cchOut, const WCHAR *in, int cchIn)
{
    if (!out || !in || cchOut <= 0) return 0;
    size_t max = (size_t)cchOut - 1;
    if (cchIn >= 0 && (size_t)cchIn < max) max = (size_t)cchIn;
    std::u16string snap;
    size_t n = 0;
    WCHAR chunk_buf[256];
    while (n < max) {
        size_t rem_bytes = 4096u - ((uintptr_t)(in + n) & 4095u);
        size_t take = max - n;
        if (take > 256u) take = 256u;
        size_t page_chars = rem_bytes / sizeof(WCHAR);
        if (page_chars == 0) page_chars = 1u;
        if (take > page_chars) take = page_chars;
        if (!tt_peek_copy(chunk_buf, in + n, take * sizeof(WCHAR))) return 0;
        size_t stop = take;
        for (size_t i = 0; i < take; i++) if (!chunk_buf[i]) { stop = i; break; }
        if (stop) {
            if (!tt::try_str_reserve(snap, snap.size() + stop)) return 0;
            snap.append((const char16_t *)chunk_buf, stop);
        }
        n += stop;
        if (stop < take) break;
    }
    if (!tt_mem_writable(out, (n + 1) * sizeof(WCHAR))) return 0;
    WCHAR nul = 0;
    if ((n && !tt_poke_copy(out, snap.data(), n * sizeof(WCHAR))) ||
        !tt_poke_copy(out + n, &nul, sizeof(nul))) return 0;
    return (int)n;
}
static WINAPI int ord_s32_OleStrToStrN(WCHAR *out, int cchOut, const WCHAR *in, int cchIn) { return s32_ole_copy(out, cchOut, in, cchIn); }
static WINAPI int ord_s32_StrToOleStrN(WCHAR *out, int cchOut, const WCHAR *in, int cchIn) { return s32_ole_copy(out, cchOut, in, cchIn); }
/* lstrcpy: no output size, the whole string */
static WINAPI int ord_s32_StrToOleStr(WCHAR *out, const WCHAR *in) { return s32_ole_copy(out, 0x7FFFFFFF, in, -1); }

/* #158: the extension after its dot, or the path's terminating NUL when it has none */
static WINAPI WCHAR *ord_s32_PathGetExtension(const WCHAR *path, DWORD unused1, DWORD unused2)
{
    (void)unused1; (void)unused2;
    if (!path || !tt_safe_cwcsnlen(path, 0x8000, nullptr)) return nullptr;
    WCHAR *ext = ord_s32_PathFindExtensionW(path);
    return ext && *ext ? ext + 1 : ext;
}

/* #95: the logical (desktop-relative) list of a file system one, the caller's to ILFree; NULL when there is none */
static WINAPI void *ord_s32_SHLogILFromFSIL(const void *pidlFS)
{
    void *out = nullptr;
    auto fn = TT_BUILTIN_FN("shell32", SHELL32_SHLogILFromFSIL, HRESULT, const void *, void **);
    return fn && fn(pidlFS, &out) >= 0 ? out : nullptr;
}

/* #181: RSH_DEREGISTER (0), RSH_REGISTER (1), RSH_REGISTER_PROGMAN (2), RSH_REGISTER_TASKMAN (3) */
static WINAPI BOOL ord_s32_RegisterShellHook(HWND hwnd, DWORD type)
{
    if (type > 3) return FALSE;
    if (!type) {
        auto dereg = TT_BUILTIN_FN("user32", DeregisterShellHookWindow, BOOL, HWND);
        return dereg ? dereg(hwnd) : FALSE;
    }
    auto reg = TT_BUILTIN_FN("user32", RegisterShellHookWindow, BOOL, HWND);
    if (!reg || !reg(hwnd)) return FALSE;   /* a bad window never becomes the progman/taskman window */
    if (type == 2) { if (auto fn = TT_BUILTIN_FN("user32", SetProgmanWindow, HWND, HWND)) fn(hwnd); }
    if (type == 3) { if (auto fn = TT_BUILTIN_FN("user32", SetTaskmanWindow, HWND, HWND)) fn(hwnd); }
    return TRUE;
}

/* #58: field n (1-based; 0 = the key before '=') of an INF-style "key=f1,f2" line into buf (iBufLen with its NUL):
 * '=' and ',' separate outside double quotes, "" inside quotes is a quote, the field loses its quotes and its leading
 * and trailing white space. FALSE when the line has no such field, for n < 0 and for iBufLen <= 0 */
static bool pf_sep(WCHAR c) { return c == '=' || c == ','; }
static bool pf_white(WCHAR c) { return c == ' ' || c == '\t' || c == '\n' || c == '\r'; }
static WINAPI BOOL ord_s32_ParseField(const WCHAR *data, int n, WCHAR *buf, int iBufLen)
{
    size_t len = 0;
    if (n < 0 || iBufLen <= 0 || !data || !buf || !tt_safe_cwcsnlen(data, 0x100000, &len)
        || !tt_mem_writable(buf, (size_t)iBufLen * sizeof(WCHAR)))
        return FALSE;
    const WCHAR *p = data;
    bool quote = false;
    while (*p && (quote || !pf_sep(*p))) { if (*p == '"') quote = !quote; p++; }   /* the key ends at an unquoted '=' */
    if (n == 0 && *p != '=') return FALSE;
    if (n > 0 && *p == '=') data = p + 1;
    quote = false;
    for (; n > 1; n--) {
        while (*data && (quote || !pf_sep(*data))) { if (*data == '"') quote = !quote; data++; }
        if (!*data) { buf[0] = 0; return FALSE; }
        data++;
    }
    while (pf_white(*data)) data++;
    quote = false;
    WCHAR *out = buf;
    int used = 1;
    for (; *data; data++) {
        if (*data == '"') {
            if (quote && data[1] == '"') {   /* "" inside quotes */
                if (used < iBufLen) { *out++ = '"'; used++; }
                data++;
            } else {
                quote = !quote;
            }
        } else if (!quote && pf_sep(*data)) {
            break;
        } else if (used < iBufLen) {
            *out++ = *data;
            used++;
        }
    }
    while (out > buf && pf_white(out[-1])) out--;
    *out = 0;
    return TRUE;
}

/* #70: an IClassFactory whose CreateInstance calls lpfnCI (no aggregation; riidInst, when given, and IUnknown are
 * the only interfaces it creates); *pcRefDll counts the factories alive and LockServer's locks */
} /* namespace */

/* named namespace: GCC must not devirtualise the factory's methods, the program calls them */
namespace tt_s32_defcf {
typedef HRESULT (WINAPI *create_instance_fn)(void *outer, const GUID *riid, void **ppv);
struct IDefClassFactory_s32 : tt::IUnknown {
    virtual HRESULT WINAPI CreateInstance(tt::IUnknown *outer, const GUID &riid, void **ppv) = 0;
    virtual HRESULT WINAPI LockServer(BOOL lock) = 0;
};
class DefClassFactory final : public tt::Com<DefClassFactory, IDefClassFactory_s32> {
    create_instance_fn create_;
    LONG *dll_refs_;
    GUID iid_;
    bool has_iid_;
    void count(LONG d) { if (dll_refs_) __atomic_add_fetch(dll_refs_, d, __ATOMIC_ACQ_REL); }
public:
    DefClassFactory(create_instance_fn fn, LONG *refs, const GUID *iid)
        : create_(fn), dll_refs_(refs), iid_(iid ? *iid : GUID{}), has_iid_(iid != nullptr) { count(1); }
    ~DefClassFactory() { count(-1); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IClassFactory }); }
    HRESULT WINAPI CreateInstance(tt::IUnknown *outer, const GUID &riid, void **ppv) override
    {
        const GUID *piid = tt_refiid_ptr(riid);
        if (!ppv || !tt_mem_writable(ppv, sizeof *ppv)) return E_POINTER;
        *ppv = nullptr;
        if (outer) return CLASS_E_NOAGGREGATION;
        if (!piid || !tt_mem_readable(piid, sizeof(GUID))) return E_INVALIDARG;
        if (has_iid_ && !(*piid == iid_) && !(*piid == IID_IUnknown)) return E_NOINTERFACE;
        if (!tt_code_callable((const void *)create_)) return E_INVALIDARG;
        tt::AppCall app;
        return create_(nullptr, piid, ppv);
    }
    HRESULT WINAPI LockServer(BOOL lock) override { count(lock ? 1 : -1); return S_OK; }
};
} /* namespace tt_s32_defcf */

namespace {
using tt_s32_defcf::DefClassFactory;
using tt_s32_defcf::IDefClassFactory_s32;
using tt_s32_defcf::create_instance_fn;

static WINAPI HRESULT ord_s32_SHCreateDefClassObject(const GUID *riid, void **ppv, create_instance_fn fn, LONG *pcRefDll,
                                                     const GUID *riidInst)
{
    if (!ppv || !tt_mem_writable(ppv, sizeof *ppv)) return E_POINTER;
    *ppv = nullptr;
    if (!riid || !tt_mem_readable(riid, sizeof(GUID)) || !fn || !tt_code_callable((const void *)fn)) return E_INVALIDARG;
    if (!(*riid == IID_IClassFactory)) return E_NOINTERFACE;
    if ((pcRefDll && !tt_mem_writable(pcRefDll, sizeof *pcRefDll)) || (riidInst && !tt_mem_readable(riidInst, sizeof(GUID))))
        return E_INVALIDARG;
    auto *cf = new (std::nothrow) DefClassFactory(fn, pcRefDll, riidInst);
    if (!cf) return E_OUTOFMEMORY;
    *ppv = static_cast<IDefClassFactory_s32 *>(cf);
    return S_OK;
}

/* #653 PathProcessCommand: where cand names an existing file, or directory without PPCF_NODIRECTORIES
 * (0x10), as typed or found along PATH with the program extensions: its path into out, qualified when relative or
 * with PPCF_FORCEQUALIFY (0x40) */
static bool ppc_full_path(const std::u16string &in, std::u16string &out)
{
    auto full = TT_BUILTIN_FN("kernel32", GetFullPathNameW, DWORD, const WCHAR *, DWORD, WCHAR *, WCHAR **);
    if (!full) return false;
    WCHAR sbuf[1024];
    DWORD m = full((const WCHAR *)in.c_str(), 1024, sbuf, nullptr);
    if (!m) return false;
    if (m < 1024) { out.assign((const char16_t *)sbuf, m); return true; }
    for (int tries = 0; tries < 4; tries++) {
        if (!tt::try_str_reset_resize(out, m)) return false;
        DWORD r = full((const WCHAR *)in.c_str(), m, (WCHAR *)&out[0], nullptr);
        if (!r) return false;
        if (r < m) { out.resize(r); return true; }
        m = r;
    }
    return false;
}
static bool ppc_search_path(const std::u16string &cand, const WCHAR *ext, std::u16string &out)
{
    auto search = TT_BUILTIN_FN("kernel32", SearchPathW, DWORD, const WCHAR *, const WCHAR *, const WCHAR *, DWORD, WCHAR *, WCHAR **);
    if (!search) return false;
    WCHAR sbuf[1024];
    DWORD m = search(nullptr, (const WCHAR *)cand.c_str(), ext, 1024, sbuf, nullptr);
    if (!m) return false;
    if (m < 1024) { out.assign((const char16_t *)sbuf, m); return true; }
    for (int tries = 0; tries < 4; tries++) {
        if (!tt::try_str_reset_resize(out, m)) return false;
        DWORD r = search(nullptr, (const WCHAR *)cand.c_str(), ext, m, (WCHAR *)&out[0], nullptr);
        if (!r) return false;
        if (r < m) { out.resize(r); return true; }
        m = r;
    }
    return false;
}
static bool ppc_find(const std::u16string &cand, DWORD flags, std::u16string &out)
{
    auto attrs = TT_BUILTIN_FN("kernel32", GetFileAttributesW, DWORD, const WCHAR *);
    auto resolve = TT_BUILTIN_FN("shell32", PathResolve, int, WCHAR *, const WCHAR **, UINT);
    if (!attrs) return false;
    out = cand;
    DWORD a = attrs((const WCHAR *)out.c_str());
    bool typed = a != 0xFFFFFFFFu;
    if (!typed) {
        bool resolved = false;
        if (resolve && cand.size() < 260) {
            WCHAR tmp[260];
            memcpy(tmp, cand.c_str(), (cand.size() + 1) * sizeof(WCHAR));
            if (resolve(tmp, nullptr, 0x3 /* PRF_TRYPROGRAMEXTENSIONS */)) {
                out.assign((const char16_t *)tmp);
                a = attrs((const WCHAR *)out.c_str());
                resolved = (a != 0xFFFFFFFFu);
            }
        }
        if (!resolved) {
            static const char16_t *const exts[] = { u"", u".pif", u".com", u".exe", u".bat", u".lnk", u".cmd" };
            size_t sl = cand.find_last_of(u"\\/");
            size_t dt = cand.rfind(u'.');
            bool has_ext = (dt != std::u16string::npos && (sl == std::u16string::npos || dt > sl));
            size_t limit = has_ext ? 1 : (sizeof(exts) / sizeof(exts[0]));
            bool qualified = (cand.size() >= 2 && cand[1] == u':') ||
                             (cand.size() >= 2 && (cand[0] == u'\\' || cand[0] == u'/') && (cand[1] == u'\\' || cand[1] == u'/'));
            for (size_t i = 0; i < limit && !resolved; i++) {
                if (qualified) {
                    std::u16string probe = cand + exts[i];
                    a = attrs((const WCHAR *)probe.c_str());
                    if (a != 0xFFFFFFFFu) { out = std::move(probe); resolved = true; }
                } else {
                    const WCHAR *ext = exts[i][0] ? (const WCHAR *)exts[i] : nullptr;
                    if (ppc_search_path(cand, ext, out)) {
                        a = attrs((const WCHAR *)out.c_str());
                        if (a != 0xFFFFFFFFu) resolved = true;
                    }
                }
            }
            if (!resolved) return false;
        }
    }
    if ((a & 0x10 /* FILE_ATTRIBUTE_DIRECTORY */) && (flags & 0x10)) return false;
    if ((flags & 0x40) || ord_s32_PathIsRelativeW((const WCHAR *)out.c_str())) {
        std::u16string q;
        if (!ppc_full_path(out, q)) return false;
        out = std::move(q);
    }
    return true;
}
/* the program of a command line, found and qualified: a quoted one as written, an unquoted one the shortest
 * (PPCF_LONGESTPOSSIBLE 0x80: longest) run of space-separated words that names one. PPCF_ADDQUOTES (1) quotes a
 * result with spaces, PPCF_ADDARGUMENTS (3) appends the rest of the line. Returns the characters the result takes
 * with its NUL (written when buf holds them), -1 when no program is found or buf is too small */
static WINAPI LONG ord_s32_PathProcessCommand(const WCHAR *src, WCHAR *buf, int cch, DWORD flags)
{
    std::u16string snap;
    if (!src || !tt_read_guest_wstr(src, snap, 0x8000)) return -1;
    const WCHAR *s = (const WCHAR *)snap.c_str();
    while (*s == ' ') s++;
    std::u16string prog, cand;
    const WCHAR *args = nullptr;
    bool found = false;
    if (*s == '"') {
        const WCHAR *end = s + 1;
        while (*end && *end != '"') end++;
        size_t n = (size_t)(end - s - 1);
        if (n) {
            cand.assign((const char16_t *)(s + 1), n);
            found = ppc_find(cand, flags, prog);
            args = *end ? end + 1 : end;
        }
    } else {
        for (const WCHAR *p = s;; p++) {
            if (*p && *p != ' ') continue;
            size_t n = (size_t)(p - s);
            while (n && s[n - 1] == ' ') n--;
            if (n) {
                std::u16string hit;
                cand.assign((const char16_t *)s, n);
                if (ppc_find(cand, flags, hit)) {
                    prog = std::move(hit);
                    found = true;
                    args = p;
                    if (!(flags & 0x80)) break;
                }
            }
            if (!*p) break;
        }
    }
    if (!found) return -1;
    while (*args == ' ') args++;
    size_t plen = prog.size(), alen = (flags & 0x02) ? tt_wcslen(args) : 0;
    bool quote = false;
    if (flags & 0x01)
        for (size_t i = 0; i < plen; i++) quote = quote || prog[i] == u' ';
    size_t need = plen + (quote ? 2 : 0) + (alen ? alen + 1 : 0) + 1;
    if (!buf) return (LONG)need;
    if (cch <= 0 || need > (size_t)cch || !tt_mem_writable(buf, need * sizeof(WCHAR))) return -1;
    WCHAR *o = buf;
    if (quote) *o++ = '"';
    memcpy(o, prog.c_str(), plen * sizeof(WCHAR));
    o += plen;
    if (quote) *o++ = '"';
    if (alen) { *o++ = ' '; memcpy(o, args, alen * sizeof(WCHAR)); o += alen; }
    *o = 0;
    return (LONG)need;
}

/* #76 DragQueryInfo: fills DRAGINFOW from an HDROP (DROPFILES), allocating a double-NUL Unicode file list via SHAlloc. */
struct point_w { LONG x, y; };
static_assert(sizeof(point_w) == 8);
struct draginfo_w {
    UINT uSize;
    point_w pt;
    BOOL fNC;
    WCHAR *lpFileList;
    DWORD grfKeyState;
};
static_assert(sizeof(draginfo_w) == (TT_64 ? 32 : 24));

static WINAPI BOOL ord_s32_DragQueryInfo(HANDLE hDrop, draginfo_w *pdi)
{
    if (!hDrop || !pdi || !tt_mem_writable(pdi, sizeof *pdi)) return FALSE;
    UINT uSize = 0;
    memcpy(&uSize, &pdi->uSize, sizeof uSize);
    if (uSize != sizeof(draginfo_w)) return FALSE;
    const BYTE *base = (const BYTE *)tt_GlobalLock(hDrop);
    SIZE_T sz = tt_GlobalSize(hDrop);
    if (!base || sz < 20) {
        if (base) tt_GlobalUnlock(hDrop);
        return FALSE;
    }
    DWORD pFiles = 0;
    LONG x = 0, y = 0;
    BOOL fNC = FALSE, fWide = FALSE;
    memcpy(&pFiles, base + 0, 4);
    memcpy(&x, base + 4, 4);
    memcpy(&y, base + 8, 4);
    memcpy(&fNC, base + 12, 4);
    memcpy(&fWide, base + 16, 4);
    if (pFiles < 20 || pFiles >= sz) {
        tt_GlobalUnlock(hDrop);
        return FALSE;
    }
    std::vector<WCHAR> wlist;
    if (fWide) {
        SIZE_T o = pFiles;
        while (o + 1 < sz) {
            WCHAR c = (WCHAR)(base[o] | (base[o + 1] << 8));
            if (!c) break; /* empty entry ends double-NUL list */
            while (o + 1 < sz) {
                c = (WCHAR)(base[o] | (base[o + 1] << 8));
                o += 2;
                wlist.push_back(c);
                if (!c) break;
            }
            if (wlist.back() != 0) wlist.push_back(0);
        }
    } else {
        auto mb2wc = TT_BUILTIN_FN("kernel32", MultiByteToWideChar, int, UINT, DWORD, const char *, int, WCHAR *, int);
        SIZE_T o = pFiles;
        while (o < sz && base[o]) {
            SIZE_T start = o;
            while (o < sz && base[o]) o++;
            if (o - start > (SIZE_T)INT_MAX) {
                tt_GlobalUnlock(hDrop);
                return FALSE;
            }
            int alen = (int)(o - start);
            if (o < sz) o++;
            int wlen = mb2wc ? mb2wc(0 /* CP_ACP */, 0, (const char *)(base + start), alen, nullptr, 0) : 0;
            if (wlen > 0) {
                size_t pos = wlist.size();
                wlist.resize(pos + (size_t)wlen);
                int wlen2 = mb2wc(0, 0, (const char *)(base + start), alen, wlist.data() + pos, wlen);
                if (wlen2 > 0 && wlen2 <= wlen) {
                    wlist.resize(pos + (size_t)wlen2);
                    wlist.push_back(0);
                } else {
                    wlist.resize(pos);
                }
            }
        }
    }
    tt_GlobalUnlock(hDrop);
    if (wlist.empty()) wlist.push_back(0);
    if (wlist.back() != 0) wlist.push_back(0);
    wlist.push_back(0); /* double-NUL terminator */
    size_t bytes = 0;
    if (!tt::checked_mul(wlist.size(), sizeof(WCHAR), &bytes)) return FALSE;
    auto sh_alloc = TT_BUILTIN_FN("shell32", SHAlloc, void *, size_t);
    WCHAR *out = sh_alloc ? (WCHAR *)sh_alloc(bytes) : nullptr;
    if (!out) return FALSE;
    memcpy(out, wlist.data(), bytes);
    draginfo_w res = { uSize, { x, y }, fNC, out, 0 };
    memcpy(pdi, &res, sizeof res);
    return TRUE;
}

/* #160 SHNetConnectionDialog: validates optional remote name and delegates to mpr!WNetConnectionDialog. */
static WINAPI DWORD ord_s32_SHNetConnectionDialog(HWND hwnd, const WCHAR *pszRemoteName, DWORD dwType)
{
    if (pszRemoteName && !tt_safe_cwcsnlen(pszRemoteName, 0x8000, nullptr)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return ERROR_INVALID_PARAMETER;
    }
    auto wnet = TT_BUILTIN_FN("mpr", WNetConnectionDialog, DWORD, HWND, DWORD);
    return wnet ? wnet(hwnd, dwType) : ERROR_CALL_NOT_IMPLEMENTED;
}

/* #177 DAD_SetDragImageFromListView: creates a drag image from the ListView's selected/focused item and activates DAD drag. */
static WINAPI BOOL ord_s32_DAD_SetDragImageFromListView(HWND hwndLV, point_w ptOffset)
{
    auto is_win = TT_BUILTIN_FN("user32", IsWindow, BOOL, HWND);
    auto send_w = TT_BUILTIN_FN("user32", SendMessageW, LRESULT, HWND, UINT, WPARAM, LPARAM);
    auto dad_set = TT_BUILTIN_FN("shell32", DAD_SetDragImage, BOOL, void *, point_w *);
    auto il_destroy = TT_BUILTIN_FN("comctl32", ImageList_Destroy, BOOL, void *);
    if (!hwndLV || !is_win || !is_win(hwndLV) || !send_w || !dad_set) return FALSE;
    int item = (int)send_w(hwndLV, 0x100C /* LVM_GETNEXTITEM */, (WPARAM)-1, 0x0002 /* LVNI_SELECTED */);
    if (item < 0) item = (int)send_w(hwndLV, 0x100C, (WPARAM)-1, 0x0001 /* LVNI_FOCUSED */);
    if (item < 0) return FALSE;
    point_w ptItem = { 0, 0 };
    void *himl = (void *)send_w(hwndLV, 0x1021 /* LVM_CREATEDRAGIMAGE */, (WPARAM)item, (LPARAM)&ptItem);
    if (!himl) return FALSE;
    point_w ptHot = { (LONG)((DWORD)ptOffset.x - (DWORD)ptItem.x), (LONG)((DWORD)ptOffset.y - (DWORD)ptItem.y) };
    BOOL ok = dad_set(himl, &ptHot);
    if (il_destroy) il_destroy(himl);
    return ok;
}

/* #187 ILGetPseudoNameW: resolves a MAX_PATH display/pseudo name for pidl1 (+ optional child pidl2). */
static WINAPI BOOL ord_s32_ILGetPseudoNameW(const void *pidl1, const void *pidl2, WCHAR *pszName, int fType)
{
    if (!pszName || !tt_mem_writable(pszName, 260 * sizeof(WCHAR))) return FALSE;
    pszName[0] = 0;
    if (!pidl1 && !pidl2) return FALSE;
    if ((pidl1 && !tt_shell::pidl_size(pidl1)) || (pidl2 && !tt_shell::pidl_size(pidl2))) return FALSE;
    void *combined = nullptr;
    const void *target = pidl1 ? pidl1 : pidl2;
    if (pidl1 && pidl2) {
        auto comb = TT_BUILTIN_FN("shell32", ILCombine, void *, const void *, const void *);
        if (!comb) return FALSE;
        combined = comb(pidl1, pidl2);
        if (!combined) return FALSE;
        target = combined;
    }
    static void *slot_186 = nullptr;
    auto disp = ::tt::builtin_fn<BOOL (WINAPI *)(void *, const void *, WCHAR *, int)>(slot_186, "shell32", "#186");
    BOOL ok = disp && disp(nullptr, target, pszName, (fType >= 0 && fType <= 2) ? fType : 0) && pszName[0] != 0;
    if (combined) {
        if (auto il_free = TT_BUILTIN_FN("shell32", ILFree, void, void *)) il_free(combined);
    }
    return ok;
}

/* #197 SHGlobalDefect: retired internal diagnostic hook (1-arg stdcall no-op on Win10/11). */
static WINAPI void ord_s32_SHGlobalDefect(DWORD dwHndIfRelevant) { (void)dwHndIfRelevant; }

/* #206: Win11 26100 shell32 #206 takes 1 arg (@4); NT4 Link_AddExtraDataSection(@8) was retired in shell32 v6.0. */
static WINAPI BOOL ord_s32_Link_AddExtraDataSection(ULONG_PTR a1)
{
    (void)a1;
    return FALSE;
}

/* #211 Printers_GetPidl: returns a PIDL for the Printers folder or a named printer child (caller frees with ILFree). */
static WINAPI void *ord_s32_Printers_GetPidl(const void *pidlParent, const WCHAR *pszName, ULONG_PTR, ULONG_PTR /* unknown */)
{
    std::u16string name_snap;
    if (pszName && !tt_peek_guest_wstr(pszName, name_snap)) return nullptr;
    if (pidlParent && !tt_shell::pidl_size(pidlParent)) return nullptr;
    void *base = nullptr;
    if (pidlParent) {
        auto cl = TT_BUILTIN_FN("shell32", ILClone, void *, const void *);
        base = cl ? cl(pidlParent) : nullptr;
    } else {
        auto special = TT_BUILTIN_FN("shell32", SHGetSpecialFolderLocation, HRESULT, HWND, int, void **);
        if (!special || special(nullptr, 0x04 /* CSIDL_PRINTERS */, &base) < 0) base = nullptr;
    }
    if (!base || !pszName || name_snap.empty()) return base;
    /* Build a child SHITEMID carrying the printer name (cb is a 16-bit SHITEMID wire field) and combine. */
    size_t nlen = name_snap.size();
    size_t item_bytes = 0;
    if (!tt::checked_add(nlen, (size_t)1, &item_bytes) ||
        !tt::checked_mul(item_bytes, sizeof(WCHAR), &item_bytes) ||
        !tt::checked_add(item_bytes, (size_t)4, &item_bytes) ||
        item_bytes > UINT16_MAX) {
        if (auto il_free = TT_BUILTIN_FN("shell32", ILFree, void, void *)) il_free(base);
        return nullptr;
    }
    std::vector<BYTE> child;
    if (!tt::try_vec_grow(child, item_bytes + 2)) {
        if (auto il_free = TT_BUILTIN_FN("shell32", ILFree, void, void *)) il_free(base);
        return nullptr;
    }
    child.assign(item_bytes + 2, 0);
    uint16_t cb = (uint16_t)item_bytes;
    memcpy(child.data(), &cb, 2);
    child[2] = 0x32; /* Unicode item marker */
    memcpy(child.data() + 4, name_snap.data(), nlen * sizeof(WCHAR));
    auto comb = TT_BUILTIN_FN("shell32", ILCombine, void *, const void *, const void *);
    void *full = comb ? comb(base, child.data()) : nullptr;
    if (auto il_free = TT_BUILTIN_FN("shell32", ILFree, void, void *)) il_free(base);
    return full;
}

/* #212 Printers_AddPrinterPropPages: validates PROPSHEETHEADERW and appends Printers shell prop-sheet extensions. */
struct psh_hdr_w {
    DWORD dwSize;
    DWORD dwFlags;
    HWND hwndParent;
    HANDLE hInstance;
    HANDLE hIcon;
    const WCHAR *pszCaption;
    UINT nPages;
    uintptr_t startPage;
    void **phpage;
    void *pfnCallback;
};
static_assert(sizeof(psh_hdr_w) == (TT_64 ? 72 : 40));

struct printer_psh_ctx {
    void *lpsh;
    psh_hdr_w hdr;
    UINT added;
};

static WINAPI BOOL printer_add_page_cb(HANDLE hpage, LPARAM lp)
{
    auto *ctx = (printer_psh_ctx *)lp;
    if (!ctx || !hpage) return FALSE;
    if ((ctx->hdr.dwFlags & 0x00000008u /* PSH_PROPSHEETPAGE */) || !ctx->hdr.phpage) return FALSE;
    if (ctx->hdr.nPages >= 100u /* MAXPROPPAGES */) return FALSE;
    void **slot = ctx->hdr.phpage + ctx->hdr.nPages;
    UINT next_pages = ctx->hdr.nPages + 1;
    if (!tt_mem_writable(slot, sizeof *slot) || !tt_poke(slot, (void *)hpage)) return FALSE;
    if (!tt_poke_copy((BYTE *)ctx->lpsh + offsetof(psh_hdr_w, nPages), &next_pages, sizeof(UINT))) {
        void *nul = nullptr;
        tt_poke(slot, nul);
        return FALSE;
    }
    ctx->hdr.nPages = next_pages;
    ctx->added++;
    return TRUE;
}

static WINAPI LONG ord_s32_Printers_AddPrinterPropPages(const void *pPrinter, void *lpsh)
{
    if (!lpsh || !tt_mem_readable(lpsh, 4)) return 0;
    DWORD dwSize = 0;
    memcpy(&dwSize, lpsh, sizeof dwSize);
    if (dwSize < sizeof(psh_hdr_w) || dwSize > 1024u || !tt_mem_writable(lpsh, dwSize)) return 0;
    psh_hdr_w hdr_snap = {};
    memcpy(&hdr_snap, lpsh, sizeof hdr_snap);
    if (pPrinter && !tt_peek_len((const WCHAR *)pPrinter, nullptr)) return 0;
    auto create_psxa = TT_BUILTIN_FN("shell32", SHCreatePropSheetExtArray, HANDLE, HANDLE, const WCHAR *, UINT);
    auto add_psxa = TT_BUILTIN_FN("shell32", SHAddFromPropSheetExtArray, UINT, HANDLE, void *, LPARAM);
    auto destroy_psxa = TT_BUILTIN_FN("shell32", SHDestroyPropSheetExtArray, void, HANDLE);
    if (!create_psxa || !add_psxa || !destroy_psxa) return 0;
    HANDLE h = create_psxa((HANDLE)(uintptr_t)0x80000000u /* HKEY_CLASSES_ROOT */, (const WCHAR *)u"Printers", 8);
    if (!h) return 0;
    struct PsxaGuard {
        void (WINAPI *destroy)(HANDLE);
        HANDLE h;
    };
    auto *pg = (PsxaGuard *)malloc(sizeof(PsxaGuard));
    if (!pg) { destroy_psxa(h); return 0; }
    *pg = { destroy_psxa, h };
    auto cleanup_psxa = [](void *p) {
        auto *g = (PsxaGuard *)p;
        auto fn = g->destroy;
        HANDLE hh = g->h;
        free(g);
        fn(hh);
    };
    tt::UnwindUndo undo(pg, cleanup_psxa);
    printer_psh_ctx ctx = { lpsh, hdr_snap, 0 };
    add_psxa(h, (void *)printer_add_page_cb, (LPARAM)&ctx);
    undo.end();
    cleanup_psxa(pg);
    return (LONG)ctx.added;
}

/* #643 SHChangeNotifyReceive: dispatches a received shell change notification through SHChangeNotify. */
static WINAPI void ord_s32_SHChangeNotifyReceive(LONG lEvent, UINT uFlags, const void *dwItem1, const void *dwItem2)
{
    if (auto fn = TT_BUILTIN_FN("shell32", SHChangeNotify, void, LONG, UINT, const void *, const void *))
        fn(lEvent, uFlags, dwItem1, dwItem2);
}

/* #646 SHChangeRegistrationReceive: locks and validates a shared change-registration block. */
static WINAPI BOOL ord_s32_SHChangeRegistrationReceive(HANDLE hChangeRegistration, DWORD dwProcId)
{
    if (!hChangeRegistration) return FALSE;
    auto lock_fn = TT_BUILTIN_FN("shlwapi", SHLockShared, void *, HANDLE, DWORD);
    auto unlock_fn = TT_BUILTIN_FN("shlwapi", SHUnlockShared, BOOL, void *);
    void *ptr = lock_fn ? lock_fn(hChangeRegistration, dwProcId) : nullptr;
    if (!ptr) return FALSE;
    if (unlock_fn) unlock_fn(ptr);
    return TRUE;
}

/* #648 SHWaitOp_Operate: locks and releases a shared shell wait-operation block. */
static WINAPI void ord_s32_SHWaitOp_Operate(HANDLE hWaitOp, DWORD dwProcId)
{
    if (!hWaitOp) return;
    auto lock_fn = TT_BUILTIN_FN("shlwapi", SHLockShared, void *, HANDLE, DWORD);
    auto unlock_fn = TT_BUILTIN_FN("shlwapi", SHUnlockShared, BOOL, void *);
    void *ptr = lock_fn ? lock_fn(hWaitOp, dwProcId) : nullptr;
    if (ptr && unlock_fn) unlock_fn(ptr);
}

} /* namespace */

#define ORD_X(n, fn) { "#" #n, (void *)(fn) }

/* iertutil.dll: +278 x64 / +278 x86 ordinal-only exports */
TT_EXPORTS("iertutil", ord26100_iertutil,
    ORD_X(16, ord_hr_0), ORD_X(17, ord_hr_0), ORD_X(18, ord_hr_0), ORD_X(19, ord_hr_0),
    ORD_X(20, ord_hr_0), ORD_X(21, ord_hr_0), ORD_X(24, ord_hr_0), ORD_X(25, ord_hr_0),
    ORD_X(26, ord_hr_0), ORD_X(28, ord_hr_0), ORD_X(29, ord_hr_0), ORD_X(30, ord_hr_0),
    ORD_X(32, ord_hr_0), ORD_X(33, ord_hr_0), ORD_X(34, ord_hr_0), ORD_X(35, ord_hr_0),
    ORD_X(36, ord_hr_0), ORD_X(37, ord_hr_0), ORD_X(38, ord_hr_0), ORD_X(39, ord_hr_0),
    ORD_X(40, ord_hr_0), ORD_X(41, ord_hr_0), ORD_X(42, ord_hr_0), ORD_X(43, ord_hr_0),
    ORD_X(44, ord_hr_0), ORD_X(45, ord_hr_0), ORD_X(46, ord_hr_0), ORD_X(48, ord_hr_0),
    ORD_X(49, ord_hr_0), ORD_X(50, ord_hr_0), ORD_X(51, ord_hr_0), ORD_X(52, ord_hr_0),
    ORD_X(53, ord_hr_0), ORD_X(54, ord_hr_0), ORD_X(55, ord_hr_0), ORD_X(56, ord_hr_0),
    ORD_X(57, ord_hr_0), ORD_X(58, ord_hr_0), ORD_X(59, ord_hr_0), ORD_X(60, ord_hr_0),
    ORD_X(61, ord_hr_0), ORD_X(62, ord_hr_0), ORD_X(63, ord_hr_0), ORD_X(64, ord_hr_0),
    ORD_X(65, ord_hr_0), ORD_X(66, ord_hr_0), ORD_X(67, ord_hr_0), ORD_X(68, ord_hr_0),
    ORD_X(69, ord_hr_0), ORD_X(70, ord_hr_0), ORD_X(71, ord_hr_0), ORD_X(72, ord_hr_0),
    ORD_X(73, ord_hr_0), ORD_X(74, ord_hr_0), ORD_X(75, ord_hr_0), ORD_X(76, ord_hr_0),
    ORD_X(77, ord_hr_0), ORD_X(78, ord_hr_0), ORD_X(79, ord_hr_0), ORD_X(80, ord_hr_0),
    ORD_X(81, ord_hr_0), ORD_X(82, ord_hr_0), ORD_X(83, ord_hr_0), ORD_X(84, ord_hr_0),
    ORD_X(85, ord_hr_0), ORD_X(86, ord_hr_0), ORD_X(87, ord_hr_0), ORD_X(88, ord_hr_0),
    ORD_X(89, ord_hr_0), ORD_X(90, ord_hr_0), ORD_X(91, ord_hr_0), ORD_X(92, ord_hr_0),
    ORD_X(93, ord_hr_0), ORD_X(94, ord_hr_0), ORD_X(95, ord_hr_0), ORD_X(96, ord_hr_0),
    ORD_X(97, ord_hr_0), ORD_X(98, ord_hr_0), ORD_X(99, ord_hr_0), ORD_X(100, ord_hr_0),
    ORD_X(101, ord_hr_0), ORD_X(102, ord_hr_0), ORD_X(110, ord_hr_0), ORD_X(111, ord_hr_0),
    ORD_X(112, ord_hr_0), ORD_X(122, ord_hr_0), ORD_X(123, ord_hr_0), ORD_X(124, ord_hr_0),
    ORD_X(125, ord_hr_0), ORD_X(126, ord_hr_0), ORD_X(127, ord_hr_0), ORD_X(128, ord_hr_0),
    ORD_X(129, ord_hr_0), ORD_X(130, ord_hr_0), ORD_X(134, ord_hr_0), ORD_X(135, ord_hr_0),
    ORD_X(137, ord_hr_0), ORD_X(138, ord_hr_0), ORD_X(139, ord_hr_0), ORD_X(140, ord_hr_0),
    ORD_X(141, ord_hr_0), ORD_X(142, ord_hr_0), ORD_X(143, ord_hr_0), ORD_X(144, ord_hr_0),
    ORD_X(146, ord_hr_0), ORD_X(147, ord_hr_0), ORD_X(148, ord_hr_0), ORD_X(149, ord_hr_0),
    ORD_X(150, ord_hr_0), ORD_X(151, ord_hr_0), ORD_X(152, ord_hr_0), ORD_X(153, ord_hr_0),
    ORD_X(154, ord_hr_0), ORD_X(155, ord_hr_0), ORD_X(156, ord_hr_0), ORD_X(157, ord_hr_0),
    ORD_X(158, ord_hr_0), ORD_X(159, ord_hr_0), ORD_X(160, ord_hr_0), ORD_X(161, ord_hr_0),
    ORD_X(162, ord_hr_0), ORD_X(163, ord_hr_0), ORD_X(164, ord_hr_0), ORD_X(165, ord_hr_0),
    ORD_X(166, ord_hr_0), ORD_X(167, ord_hr_0), ORD_X(168, ord_hr_0), ORD_X(169, ord_hr_0),
    ORD_X(170, ord_hr_0), ORD_X(171, ord_hr_0), ORD_X(172, ord_hr_0), ORD_X(173, ord_hr_0),
    ORD_X(174, ord_hr_0), ORD_X(175, ord_hr_0), ORD_X(176, ord_hr_0), ORD_X(177, ord_hr_0),
    ORD_X(178, ord_hr_0), ORD_X(200, ord_hr_0), ORD_X(201, ord_hr_0), ORD_X(202, ord_hr_0),
    ORD_X(203, ord_hr_0), ORD_X(204, ord_hr_0), ORD_X(205, ord_hr_0), ORD_X(206, ord_hr_0),
    ORD_X(207, ord_hr_0), ORD_X(208, ord_hr_0), ORD_X(209, ord_hr_0), ORD_X(210, ord_hr_0),
    ORD_X(211, ord_hr_0), ORD_X(230, ord_hr_0), ORD_X(231, ord_hr_0), ORD_X(232, ord_hr_0),
    ORD_X(280, ord_hr_0), ORD_X(281, ord_hr_0), ORD_X(282, ord_hr_0), ORD_X(300, ord_hr_0),
    ORD_X(301, ord_hr_0), ORD_X(302, ord_hr_0), ORD_X(303, ord_hr_0), ORD_X(304, ord_hr_0),
    ORD_X(305, ord_hr_0), ORD_X(311, ord_hr_0), ORD_X(312, ord_hr_0), ORD_X(314, ord_hr_0),
    ORD_X(325, ord_hr_0), ORD_X(397, ord_hr_0), ORD_X(398, ord_hr_0), ORD_X(466, ord_hr_0),
    ORD_X(563, ord_hr_0), ORD_X(564, ord_hr_0), ORD_X(594, ord_hr_0), ORD_X(595, ord_hr_0),
    ORD_X(596, ord_hr_0), ORD_X(597, ord_hr_0), ORD_X(600, ord_hr_0), ORD_X(601, ord_hr_0),
    ORD_X(602, ord_hr_0), ORD_X(603, ord_hr_0), ORD_X(604, ord_hr_0), ORD_X(605, ord_hr_0),
    ORD_X(606, ord_hr_0), ORD_X(607, ord_hr_0), ORD_X(608, ord_hr_0), ORD_X(609, ord_hr_0),
    ORD_X(650, ord_hr_0), ORD_X(651, ord_hr_0), ORD_X(652, ord_hr_0), ORD_X(653, ord_hr_0),
    ORD_X(654, ord_hr_0), ORD_X(655, ord_hr_0), ORD_X(656, ord_hr_0), ORD_X(657, ord_hr_0),
    ORD_X(658, ord_hr_0), ORD_X(659, ord_hr_0), ORD_X(660, ord_hr_0), ORD_X(661, ord_hr_0),
    ORD_X(662, ord_hr_0), ORD_X(663, ord_hr_0), ORD_X(664, ord_hr_0), ORD_X(665, ord_hr_0),
    ORD_X(666, ord_hr_0), ORD_X(667, ord_hr_0), ORD_X(668, ord_hr_0), ORD_X(669, ord_hr_0),
    ORD_X(670, ord_hr_0), ORD_X(671, ord_hr_0), ORD_X(672, ord_hr_0), ORD_X(673, ord_hr_0),
    ORD_X(674, ord_hr_0), ORD_X(675, ord_hr_0), ORD_X(676, ord_hr_0), ORD_X(677, ord_hr_0),
    ORD_X(678, ord_hr_0), ORD_X(679, ord_hr_0), ORD_X(680, ord_hr_0), ORD_X(681, ord_hr_0),
    ORD_X(682, ord_hr_0), ORD_X(683, ord_hr_0), ORD_X(684, ord_hr_0), ORD_X(685, ord_hr_0),
    ORD_X(686, ord_hr_0), ORD_X(687, ord_hr_0), ORD_X(688, ord_hr_0), ORD_X(689, ord_hr_0),
    ORD_X(690, ord_hr_0), ORD_X(691, ord_hr_0), ORD_X(692, ord_hr_0), ORD_X(693, ord_hr_0),
    ORD_X(700, ord_hr_0), ORD_X(701, ord_hr_0), ORD_X(702, ord_hr_0), ORD_X(703, ord_hr_0),
    ORD_X(705, ord_hr_0), ORD_X(706, ord_hr_0), ORD_X(707, ord_hr_0), ORD_X(708, ord_hr_0),
    ORD_X(763, ord_hr_0), ORD_X(764, ord_hr_0), ORD_X(765, ord_hr_0), ORD_X(771, ord_hr_0),
    ORD_X(772, ord_hr_0), ORD_X(774, ord_hr_0), ORD_X(775, ord_hr_0), ORD_X(776, ord_hr_0),
    ORD_X(779, ord_hr_0), ORD_X(780, ord_hr_0), ORD_X(781, ord_hr_0), ORD_X(782, ord_hr_0),
    ORD_X(783, ord_hr_0), ORD_X(790, ord_hr_0), ORD_X(791, ord_hr_0), ORD_X(792, ord_hr_0),
    ORD_X(793, ord_hr_0), ORD_X(794, ord_hr_0), ORD_X(795, ord_hr_0), ORD_X(796, ord_hr_0),
    ORD_X(797, ord_hr_0), ORD_X(798, ord_hr_0), ORD_X(799, ord_hr_0), ORD_X(810, ord_hr_0),
    ORD_X(811, ord_hr_0), ORD_X(820, ord_hr_0), ORD_X(830, ord_hr_0), ORD_X(850, ord_hr_0),
    ORD_X(851, ord_hr_0), ORD_X(852, ord_hr_0), ORD_X(854, ord_hr_0), ORD_X(855, ord_hr_0),
    ORD_X(870, ord_hr_0), ORD_X(901, ord_hr_0), ORD_X(902, ord_hr_0), ORD_X(903, ord_hr_0),
    ORD_X(910, ord_hr_0), ORD_X(911, ord_hr_0), ORD_X(913, ord_hr_0), ORD_X(914, ord_hr_0),
    ORD_X(915, ord_hr_0), ORD_X(916, ord_hr_0),
)

/* shell32.dll: +353 x64 / +353 x86 ordinal-only exports */
TT_EXPORTS("shell32", ord26100_shell32,
    ORD_X(5, ord_hr_4), ORD_X(7, ord_hr_0), ORD_X(8, ord_hr_0), ORD_X(12, TT_TAKES(ord_hr_0, 3)),
    ORD_X(15, ord_s32_ILGetDisplayName), ORD_X(20, ord_s32_ILGlobalClone), ORD_X(29, ord_s32_PathIsRootW), ORD_X(30, ord_s32_PathBuildRootW),
    ORD_X(31, ord_s32_PathFindExtensionW), ORD_X(32, ord_s32_PathAddBackslashW), ORD_X(33, ord_s32_PathRemoveBlanksW), ORD_X(34, ord_s32_PathFindFileNameW),
    ORD_X(35, ord_s32_PathRemoveFileSpecW), ORD_X(36, ord_s32_PathAppendW), ORD_X(37, ord_s32_PathCombineW), ORD_X(38, ord_s32_PathStripPathW),
    ORD_X(39, ord_s32_PathIsUNCW), ORD_X(40, ord_s32_PathIsRelativeW), ORD_X(44, TT_TAKES(ord_hr_0, 4)), ORD_X(45, ord_s32_PathFileExistsW),
    ORD_X(46, ord_s32_PathMatchSpecW), ORD_X(48, ord_s32_PathSetDlgItemPathW), ORD_X(50, ord_s32_PathStripToRootW), ORD_X(52, ord_s32_PathGetArgsW),
    ORD_X(54, ord_s32_LogoffWindowsDialog), ORD_X(55, ord_s32_PathQuoteSpacesW), ORD_X(56, ord_s32_PathUnquoteSpacesW), ORD_X(57, ord_s32_PathGetDriveNumberW),
    ORD_X(58, ord_s32_ParseField), ORD_X(60, TT_TAKES(ord_hr_0, 2)), ORD_X(61, ord_hr_6), ORD_X(65, ord_s32_InvalidateDriveType),
    ORD_X(69, ord_hr_0), ORD_X(70, ord_s32_SHCreateDefClassObject), ORD_X(76, ord_s32_DragQueryInfo), ORD_X(78, ord_s32_OleStrToStrN),
    ORD_X(79, ord_s32_StrToOleStrN), ORD_X(82, ord_hr_0), ORD_X(84, ord_s32_SHIsBadInterfacePtr), ORD_X(86, ord_s32_SHRegisterDragDrop),
    ORD_X(87, ord_s32_SHRevokeDragDrop), ORD_X(91, ord_s32_SHFindComputer), ORD_X(93, ord_s32_Win32CreateDirectory), ORD_X(94, ord_s32_Win32RemoveDirectory),
    ORD_X(95, ord_s32_SHLogILFromFSIL), ORD_X(97, ord_hr_3), ORD_X(99, ord_hr_2),
    ORD_X(101, ord_hr_0), ORD_X(104, ord_hr_1), ORD_X(105, ord_hr_2), ORD_X(106, ord_hr_2),
    ORD_X(107, ord_hr_3), ORD_X(108, ord_hr_2), ORD_X(109, ord_hr_1), ORD_X(110, ord_hr_6),
    ORD_X(111, ord_hr_1), ORD_X(112, ord_hr_2), ORD_X(113, ord_hr_5), ORD_X(114, ord_hr_5),
    ORD_X(115, ord_hr_6), ORD_X(116, ord_hr_6), ORD_X(117, ord_hr_2), ORD_X(118, ord_hr_1),
    ORD_X(120, ord_hr_0), ORD_X(121, ord_s32_SHFlushClipboard), ORD_X(122, ord_hr_5), ORD_X(123, ord_s32_SHFreeUnusedLibraries),
    ORD_X(124, ord_hr_3), ORD_X(126, ord_hr_3), ORD_X(127, ord_hr_4), ORD_X(128, ord_s32_DllGetClassObject),
    ORD_X(130, ord_hr_1), ORD_X(140, ord_hr_2), ORD_X(141, ord_hr_2), ORD_X(142, ord_hr_1),
    ORD_X(143, ord_hr_3), ORD_X(144, ord_hr_2), ORD_X(145, ord_s32_PathFindOnPathW), ORD_X(146, ord_hr_0),
    ORD_X(148, ord_hr_9), ORD_X(151, ord_s32_SHLoadOLE), ORD_X(156, ord_s32_ILGlobalFree), ORD_X(158, ord_s32_PathGetExtension),
    ORD_X(159, ord_s32_PathIsDirectoryW), ORD_X(160, ord_s32_SHNetConnectionDialog), ORD_X(161, ord_hr_2), ORD_X(163, ord_s32_StrToOleStr),
    ORD_X(166, ord_hr_6), ORD_X(172, ord_hr_5), ORD_X(175, ord_s32_SHGetSpecialFolderPathW), ORD_X(177, ord_s32_DAD_SetDragImageFromListView),
    ORD_X(181, ord_s32_RegisterShellHook), ORD_X(184, ord_hr_5), ORD_X(185, ord_s32_SHHandleDiskFull),
    ORD_X(187, ord_s32_ILGetPseudoNameW), ORD_X(188, ord_hr_1), ORD_X(197, ord_s32_SHGlobalDefect),
    ORD_X(198, ord_hr_0), ORD_X(200, ord_s32_SHCreateDesktop), ORD_X(201, ord_s32_SHLocalFree), ORD_X(202, ord_s32_SHLocalReAlloc),
    ORD_X(203, ord_s32_AddCommasW), ORD_X(204, ord_s32_ShortSizeFormatW), ORD_X(206, ord_s32_Link_AddExtraDataSection), ORD_X(209, ord_s32_Int64ToString),
    ORD_X(210, ord_s32_LargeIntegerToString), ORD_X(211, ord_s32_Printers_GetPidl), ORD_X(212, ord_s32_Printers_AddPrinterPropPages), ORD_X(215, ord_hr_3),
    ORD_X(216, ord_hr_0), ORD_X(217, ord_hr_0), ORD_X(218, ord_hr_0), ORD_X(219, ord_hr_0),
    ORD_X(220, ord_hr_0), ORD_X(221, ord_hr_0), ORD_X(222, ord_hr_0), ORD_X(223, ord_hr_0),
    ORD_X(224, ord_hr_0), ORD_X(225, ord_hr_0), ORD_X(227, ord_hr_0), ORD_X(230, ord_hr_0),
    ORD_X(233, ord_hr_0), ORD_X(234, ord_hr_0), ORD_X(235, ord_hr_0), ORD_X(236, ord_hr_0),
    ORD_X(237, ord_hr_0), ORD_X(241, ord_hr_0), ORD_X(242, ord_hr_0), ORD_X(243, ord_hr_2),
    ORD_X(246, ord_hr_0), ORD_X(247, ord_hr_0), ORD_X(248, ord_hr_0),
    ORD_X(249, ord_s32_PathParseIconLocationW), ORD_X(250, ord_s32_PathRemoveExtensionW), ORD_X(251, ord_s32_PathRemoveArgsW), ORD_X(252, ord_s32_PathIsURLW),
    ORD_X(253, ord_hr_0), ORD_X(254, TT_TAKES(ord_hr_0, 1)), ORD_X(257, TT_TAKES(ord_hr_0, 1)),
    ORD_X(260, ord_hr_0), ORD_X(261, TT_TAKES(ord_hr_0, 4)), ORD_X(262, TT_TAKES(ord_hr_0, 3)),
    ORD_X(264, ord_hr_0), ORD_X(265, ord_hr_0), ORD_X(266, ord_hr_0), ORD_X(270, ord_hr_0),
    ORD_X(271, TT_TAKES(ord_hr_0, 2)), ORD_X(525, ord_s32_RealDriveTypeFlags), ORD_X(640, ord_s32_NTSHChangeNotifyRegister), ORD_X(641, ord_s32_NTSHChangeNotifyDeregister),
    ORD_X(643, ord_s32_SHChangeNotifyReceive), ORD_X(646, ord_s32_SHChangeRegistrationReceive), ORD_X(648, ord_s32_SHWaitOp_Operate), ORD_X(650, ord_s32_PathIsSameRootW),
    ORD_X(653, ord_s32_PathProcessCommand), ORD_X(681, ord_hr_0), ORD_X(683, TT_TAKES(ord_hr_0, 6)),
    ORD_X(684, TT_TAKES(ord_hr_0, 6)), ORD_X(690, TT_TAKES(ord_hr_0, 3)), ORD_X(691, ord_hr_0), ORD_X(700, ord_hr_0),
    ORD_X(702, TT_TAKES(ord_hr_0, 4)), ORD_X(703, ord_s32_GUIDFromStringA), ORD_X(707, ord_hr_0), ORD_X(708, ord_hr_0),
    ORD_X(711, ord_hr_0), ORD_X(712, ord_hr_0), ORD_X(713, ord_hr_0),
    ORD_X(715, ord_hr_0), ORD_X(719, ord_hr_0), ORD_X(720, ord_hr_0), ORD_X(721, ord_hr_0),
    ORD_X(722, ord_hr_0), ORD_X(724, ord_hr_0), ORD_X(725, ord_hr_0),
    ORD_X(726, ord_hr_0), ORD_X(731, ord_hr_0), ORD_X(732, ord_hr_0), ORD_X(733, ord_hr_0),
    ORD_X(740, ord_hr_0), ORD_X(744, TT_TAKES(ord_hr_0, 4)), ORD_X(745, ord_hr_0), ORD_X(748, TT_TAKES(ord_hr_0, 2)),
    ORD_X(749, ord_hr_0), ORD_X(751, ord_hr_0), ORD_X(752, ord_hr_0), ORD_X(753, ord_hr_0),
    ORD_X(754, TT_TAKES(ord_hr_0, 2)), ORD_X(755, ord_hr_0), ORD_X(756, ord_hr_0), ORD_X(757, TT_TAKES(ord_hr_0, 5)),
    ORD_X(758, TT_TAKES(ord_hr_0, 2)), ORD_X(759, TT_TAKES(ord_hr_0, 2)), ORD_X(760, ord_hr_0), ORD_X(761, ord_hr_0),
    ORD_X(762, ord_hr_0), ORD_X(763, TT_TAKES(ord_hr_0, 4)), ORD_X(764, ord_hr_0), ORD_X(765, ord_hr_0),
    ORD_X(766, ord_hr_0), ORD_X(767, ord_hr_0), ORD_X(777, ord_hr_0), ORD_X(778, ord_hr_0),
    ORD_X(779, ord_hr_0), ORD_X(781, ord_hr_0), ORD_X(782, TT_TAKES(ord_hr_0, 8)), ORD_X(786, ord_hr_0),
    ORD_X(787, ord_hr_0), ORD_X(788, ord_hr_0), ORD_X(789, ord_hr_0), ORD_X(790, ord_hr_0),
    ORD_X(791, ord_hr_0), ORD_X(792, ord_hr_0), ORD_X(810, TT_TAKES(ord_hr_0, 7)), ORD_X(811, TT_TAKES(ord_hr_0, 2)),
    ORD_X(812, TT_TAKES(ord_hr_0, 2)), ORD_X(813, TT_TAKES(ord_hr_0, 2)), ORD_X(814, TT_TAKES(ord_hr_0, 11)), ORD_X(815, TT_TAKES(ord_hr_0, 5)),
    ORD_X(816, TT_TAKES(ord_hr_0, 4)), ORD_X(817, TT_TAKES(ord_hr_0, 6)), ORD_X(818, TT_TAKES(ord_hr_0, 7)), ORD_X(819, TT_TAKES(ord_hr_0, 3)),
    ORD_X(820, ord_hr_0), ORD_X(821, ord_hr_0), ORD_X(822, ord_hr_0), ORD_X(823, ord_hr_0),
    ORD_X(824, ord_hr_0), ORD_X(825, TT_TAKES(ord_hr_0, 5)), ORD_X(826, ord_hr_0), ORD_X(827, ord_hr_0),
    ORD_X(828, TT_TAKES(ord_hr_0, 5)), ORD_X(829, TT_TAKES(ord_hr_0, 4)), ORD_X(830, TT_TAKES(ord_hr_0, 4)), ORD_X(831, ord_hr_0),
    ORD_X(832, ord_hr_0), ORD_X(833, ord_hr_0), ORD_X(834, ord_hr_0), ORD_X(835, ord_hr_0),
    ORD_X(836, ord_hr_0), ORD_X(837, ord_hr_0), ORD_X(838, ord_hr_0), ORD_X(839, ord_hr_0),
    ORD_X(840, ord_hr_0), ORD_X(841, ord_hr_0), ORD_X(842, ord_hr_0), ORD_X(843, ord_hr_0),
    ORD_X(844, ord_hr_0), ORD_X(845, TT_TAKES(ord_hr_0, 8)), ORD_X(847, TT_TAKES(ord_hr_0, 6)), ORD_X(848, ord_hr_0),
    ORD_X(849, TT_TAKES(ord_hr_0, 2)), ORD_X(850, ord_hr_0), ORD_X(851, ord_hr_0), ORD_X(852, ord_hr_0),
    ORD_X(853, ord_hr_0), ORD_X(854, ord_hr_0), ORD_X(856, ord_hr_0), ORD_X(857, ord_hr_0),
    ORD_X(858, ord_hr_0), ORD_X(859, TT_TAKES(ord_hr_0, 1)), ORD_X(860, ord_hr_0), ORD_X(861, ord_hr_0),
    ORD_X(862, ord_hr_0), ORD_X(863, ord_hr_0), ORD_X(864, TT_TAKES(ord_hr_0, 3)), ORD_X(865, ord_hr_0),
    ORD_X(866, ord_hr_0), ORD_X(867, ord_hr_0), ORD_X(868, ord_hr_0), ORD_X(869, ord_hr_0),
    ORD_X(870, ord_hr_0), ORD_X(871, ord_hr_0), ORD_X(872, ord_hr_0), ORD_X(873, ord_hr_0),
    ORD_X(874, TT_TAKES(ord_hr_0, 3)), ORD_X(875, TT_TAKES(ord_hr_0, 2)), ORD_X(876, TT_TAKES(ord_hr_0, 2)), ORD_X(877, TT_TAKES(ord_hr_0, 4)),
    ORD_X(878, TT_TAKES(ord_hr_0, 7)), ORD_X(880, ord_hr_0), ORD_X(881, TT_TAKES(ord_hr_0, 5)), ORD_X(882, TT_TAKES(ord_hr_0, 7)),
    ORD_X(883, TT_TAKES(ord_hr_0, 4)), ORD_X(884, TT_TAKES(ord_hr_0, 5)), ORD_X(885, TT_TAKES(ord_hr_0, 1)), ORD_X(886, ord_hr_0),
    ORD_X(887, ord_hr_0), ORD_X(888, TT_TAKES(ord_hr_0, 1)), ORD_X(889, ord_hr_0), ORD_X(890, ord_hr_0),
    ORD_X(891, TT_TAKES(ord_hr_0, 1)), ORD_X(892, ord_hr_0), ORD_X(893, TT_TAKES(ord_hr_0, 6)), ORD_X(894, ord_hr_0),
    ORD_X(895, TT_TAKES(ord_hr_0, 3)), ORD_X(896, ord_hr_0), ORD_X(897, TT_TAKES(ord_hr_0, 2)), ORD_X(898, ord_hr_0),
    ORD_X(899, ord_hr_0), ORD_X(900, TT_TAKES(ord_hr_0, 4)), ORD_X(901, TT_TAKES(ord_hr_0, 2)), ORD_X(902, ord_hr_0),
    ORD_X(903, ord_hr_0), ORD_X(904, ord_hr_0), ORD_X(905, ord_hr_0), ORD_X(906, ord_hr_0),
    ORD_X(907, TT_TAKES(ord_hr_0, 5)), ORD_X(909, ord_hr_0), ORD_X(910, ord_hr_0), ORD_X(911, ord_hr_0),
    ORD_X(912, TT_TAKES(ord_hr_0, 5)), ORD_X(913, ord_hr_0), ORD_X(914, ord_hr_0), ORD_X(915, TT_TAKES(ord_hr_0, 4)),
    ORD_X(916, TT_TAKES(ord_hr_0, 1)), ORD_X(922, ord_hr_0), ORD_X(923, ord_hr_0), ORD_X(924, ord_hr_0),
    ORD_X(927, ord_hr_0), ORD_X(928, ord_hr_0), ORD_X(930, ord_hr_0), ORD_X(932, ord_hr_0),
    ORD_X(933, ord_hr_0), ORD_X(938, ord_hr_0), ORD_X(939, TT_TAKES(ord_hr_0, 3)), ORD_X(940, ord_hr_0),
    ORD_X(943, ord_hr_0), ORD_X(944, TT_TAKES(ord_hr_0, 3)), ORD_X(945, TT_TAKES(ord_hr_0, 2)), ORD_X(946, ord_hr_0),
    ORD_X(947, ord_hr_0), ORD_X(948, ord_hr_0), ORD_X(949, ord_hr_0), ORD_X(950, TT_TAKES(ord_hr_0, 1)),
    ORD_X(951, ord_hr_0), ORD_X(952, TT_TAKES(ord_hr_0, 1)), ORD_X(953, ord_hr_0), ORD_X(970, ord_hr_0),
    ORD_X(971, ord_hr_0), ORD_X(972, ord_hr_0), ORD_X(2000, TT_TAKES(ord_hr_0, 4)), ORD_X(2001, ord_hr_0),
    ORD_X(2002, ord_hr_0),
)

/* urlmon.dll: +185 x64 / +185 x86 ordinal-only exports (#108 and #111 are real, in urlmon.cpp) */
TT_EXPORTS("urlmon", ord26100_urlmon,
    ORD_X(100, ord_hr_0), ORD_X(101, ord_hr_0), ORD_X(102, ord_hr_0), ORD_X(103, ord_hr_0),
    ORD_X(104, ord_hr_0), ORD_X(105, ord_hr_0), ORD_X(106, ord_hr_0), ORD_X(107, ord_hr_0),
    ORD_X(112, ord_hr_0), ORD_X(113, ord_hr_0),
    ORD_X(114, ord_hr_0), ORD_X(115, ord_hr_0), ORD_X(116, ord_hr_0), ORD_X(304, ord_hr_0),
    ORD_X(305, ord_hr_0), ORD_X(306, ord_hr_0), ORD_X(307, ord_hr_0), ORD_X(308, ord_hr_0),
    ORD_X(309, ord_hr_0), ORD_X(310, ord_hr_0), ORD_X(311, ord_hr_0), ORD_X(312, ord_hr_0),
    ORD_X(313, ord_hr_0), ORD_X(314, ord_hr_0), ORD_X(315, ord_hr_0), ORD_X(316, ord_hr_0),
    ORD_X(318, ord_hr_0), ORD_X(319, ord_hr_0), ORD_X(320, ord_hr_0), ORD_X(321, ord_hr_0),
    ORD_X(323, ord_hr_0), ORD_X(324, ord_hr_0), ORD_X(395, ord_hr_0), ORD_X(403, ord_hr_0),
    ORD_X(404, ord_hr_0), ORD_X(406, ord_hr_0), ORD_X(408, ord_hr_0), ORD_X(409, ord_hr_0),
    ORD_X(410, ord_hr_2), ORD_X(411, ord_hr_0), ORD_X(412, ord_hr_0), ORD_X(413, ord_hr_0),
    ORD_X(414, ord_hr_2), ORD_X(415, ord_hr_0), ORD_X(416, ord_hr_0), ORD_X(417, ord_hr_0),
    ORD_X(421, ord_hr_0), ORD_X(422, ord_hr_0), ORD_X(434, ord_hr_0), ORD_X(435, ord_hr_0),
    ORD_X(436, ord_hr_0), ORD_X(437, ord_hr_0), ORD_X(438, ord_hr_0), ORD_X(439, ord_hr_0),
    ORD_X(441, ord_hr_0), ORD_X(442, ord_hr_0), ORD_X(443, ord_hr_0), ORD_X(444, ord_hr_3),
    ORD_X(446, ord_hr_1), ORD_X(447, ord_hr_0), ORD_X(448, ord_hr_0),
    ORD_X(449, ord_hr_0), ORD_X(450, ord_hr_0), ORD_X(451, ord_hr_0), ORD_X(452, ord_hr_0),
    ORD_X(453, ord_hr_0), ORD_X(454, ord_hr_0), ORD_X(455, ord_hr_0), ORD_X(456, ord_hr_0),
    ORD_X(457, ord_hr_0), ORD_X(458, ord_hr_0), ORD_X(460, ord_hr_0), ORD_X(461, ord_hr_0),
    ORD_X(462, ord_hr_0), ORD_X(463, ord_hr_0), ORD_X(470, ord_hr_0), ORD_X(471, ord_hr_0),
    ORD_X(473, ord_hr_0), ORD_X(474, ord_hr_0), ORD_X(475, ord_hr_0), ORD_X(476, ord_hr_0),
    ORD_X(477, ord_hr_0), ORD_X(478, ord_hr_0), ORD_X(479, ord_hr_0), ORD_X(480, ord_hr_0),
    ORD_X(481, ord_hr_0), ORD_X(482, ord_hr_0), ORD_X(483, ord_hr_0), ORD_X(484, ord_hr_0),
    ORD_X(485, ord_hr_0), ORD_X(486, ord_hr_0), ORD_X(487, ord_hr_0), ORD_X(488, ord_hr_0),
    ORD_X(489, ord_hr_0), ORD_X(490, ord_hr_0), ORD_X(491, ord_hr_0), ORD_X(492, ord_hr_0),
    ORD_X(493, ord_hr_0), ORD_X(494, ord_hr_0), ORD_X(495, ord_hr_0), ORD_X(496, ord_hr_0),
    ORD_X(497, ord_hr_0), ORD_X(498, ord_hr_0), ORD_X(499, ord_hr_0), ORD_X(500, ord_hr_0),
    ORD_X(501, ord_hr_0), ORD_X(502, ord_hr_0), ORD_X(503, ord_hr_0), ORD_X(504, ord_hr_0),
    ORD_X(505, ord_hr_0), ORD_X(506, ord_hr_0), ORD_X(507, ord_hr_0), ORD_X(508, ord_hr_0),
    ORD_X(509, ord_hr_0), ORD_X(510, ord_hr_0), ORD_X(511, ord_hr_0), ORD_X(512, ord_hr_0),
    ORD_X(513, ord_hr_0), ORD_X(514, ord_hr_0), ORD_X(515, ord_hr_0), ORD_X(516, ord_hr_0),
    ORD_X(517, ord_hr_0), ORD_X(518, ord_hr_0), ORD_X(519, ord_hr_0), ORD_X(520, ord_hr_0),
    ORD_X(521, ord_hr_0), ORD_X(522, ord_hr_0), ORD_X(523, ord_hr_0), ORD_X(524, ord_hr_0),
    ORD_X(525, ord_hr_0), ORD_X(526, ord_hr_0), ORD_X(527, ord_hr_0), ORD_X(528, ord_hr_0),
    ORD_X(529, ord_hr_0), ORD_X(530, ord_hr_0), ORD_X(531, ord_hr_0), ORD_X(532, ord_hr_0),
    ORD_X(533, ord_hr_0), ORD_X(534, ord_hr_0), ORD_X(535, ord_hr_0), ORD_X(536, ord_hr_0),
    ORD_X(537, ord_hr_0), ORD_X(538, ord_hr_0), ORD_X(539, ord_hr_0), ORD_X(540, ord_hr_0),
    ORD_X(543, ord_hr_0), ORD_X(544, ord_hr_0), ORD_X(545, ord_hr_0), ORD_X(546, ord_hr_0),
    ORD_X(547, ord_hr_0), ORD_X(548, ord_hr_0), ORD_X(553, ord_hr_0), ORD_X(555, ord_hr_0),
    ORD_X(557, ord_hr_0), ORD_X(558, ord_hr_0), ORD_X(559, ord_hr_0), ORD_X(560, ord_hr_0),
    ORD_X(561, ord_hr_0), ORD_X(562, ord_hr_0), ORD_X(563, ord_hr_0), ORD_X(564, ord_hr_0),
    ORD_X(565, ord_hr_0), ORD_X(566, ord_hr_0), ORD_X(567, ord_hr_0), ORD_X(568, ord_hr_0),
    ORD_X(569, ord_hr_0), ORD_X(570, ord_hr_0), ORD_X(571, ord_hr_0), ORD_X(572, ord_hr_0),
    ORD_X(573, ord_hr_0), ORD_X(574, ord_hr_0), ORD_X(575, ord_hr_0), ORD_X(576, ord_hr_0),
    ORD_X(577, ord_hr_0), ORD_X(578, ord_hr_0), ORD_X(579, ord_hr_0), ORD_X(580, ord_hr_0),
    ORD_X(601, ord_hr_0), ORD_X(602, ord_hr_0), ORD_X(603, ord_hr_0), ORD_X(604, ord_hr_0),
    ORD_X(605, ord_hr_0), ORD_X(606, ord_hr_0), ORD_X(607, ord_hr_0),
)

/* combase.dll: +139 x64 / +119 x86 ordinal-only exports (#110-#112: ole32_ext.cpp; #205-#224: x64-only below) */
TT_EXPORTS("combase", ord26100_combase,
    ORD_X(1, ord_hr_0), ORD_X(63, TT_TAKES(ord_hr_0, 2)), ORD_X(64, TT_TAKES(ord_hr_0, 1)), ORD_X(65, TT_TAKES(ord_hr_0, 4)),
    ORD_X(66, TT_TAKES(ord_hr_0, 1)), ORD_X(67, TT_TAKES(ord_hr_0, 1)), ORD_X(68, TT_TAKES(ord_hr_0, 1)), ORD_X(69, TT_TAKES(ord_hr_0, 2)),
    ORD_X(70, ord_hr_0), ORD_X(71, ord_hr_0), ORD_X(79, TT_TAKES(ord_hr_0, 3)), ORD_X(80, TT_TAKES(ord_hr_0, 3)),
    ORD_X(81, TT_TAKES(ord_hr_0, 1)), ORD_X(86, TT_TAKES(ord_hr_0, 1)), ORD_X(87, TT_TAKES(ord_hr_0, 6)), ORD_X(88, TT_TAKES(ord_hr_0, 1)),
    ORD_X(90, TT_TAKES(ord_hr_0, 1)), ORD_X(92, TT_TAKES(ord_hr_0, 1)), ORD_X(93, TT_TAKES(ord_hr_0, 3)), ORD_X(95, ord_hr_0),
    ORD_X(96, ord_hr_0), ORD_X(97, ord_hr_0), ORD_X(98, TT_TAKES(ord_hr_0, 1)), ORD_X(99, ord_hr_0),
    ORD_X(100, TT_TAKES(ord_hr_0, 1)), ORD_X(101, ord_hr_0), ORD_X(102, ord_hr_0), ORD_X(103, TT_TAKES(ord_hr_0, 1)),
    ORD_X(104, ord_hr_0),
    ORD_X(120, TT_TAKES(ord_hr_0, 3)), ORD_X(121, TT_TAKES(ord_hr_0, 1)), ORD_X(122, TT_TAKES(ord_hr_0, 1)), ORD_X(123, TT_TAKES(ord_hr_0, 1)),
    ORD_X(124, TT_TAKES(ord_hr_0, 1)), ORD_X(125, TT_TAKES(ord_hr_0, 1)), ORD_X(126, TT_TAKES(ord_hr_0, 1)), ORD_X(127, TT_TAKES(ord_hr_0, 1)),
    ORD_X(128, TT_TAKES(ord_hr_0, 1)), ORD_X(129, TT_TAKES(ord_hr_0, 1)), ORD_X(130, TT_TAKES(ord_hr_0, 1)), ORD_X(133, TT_TAKES(ord_hr_0, 1)),
    ORD_X(134, ord_hr_0), ORD_X(135, TT_TAKES(ord_hr_0, 3)), ORD_X(136, TT_TAKES(ord_hr_0, 1)), ORD_X(137, ord_hr_0),
    ORD_X(138, TT_TAKES(ord_hr_0, 1)), ORD_X(139, TT_TAKES(ord_hr_0, 1)), ORD_X(140, TT_TAKES(ord_hr_0, 2)), ORD_X(141, TT_TAKES(ord_hr_0, 1)),
    ORD_X(142, TT_TAKES(ord_hr_0, 1)), ORD_X(143, TT_TAKES(ord_hr_0, 3)), ORD_X(145, ord_hr_0), ORD_X(146, TT_TAKES(ord_hr_0, 1)),
    ORD_X(147, TT_TAKES(ord_hr_0, 4)), ORD_X(148, TT_TAKES(ord_hr_0, 5)), ORD_X(149, TT_TAKES(ord_hr_0, 3)), ORD_X(150, ord_hr_0),
    ORD_X(151, ord_hr_0), ORD_X(152, TT_TAKES(ord_hr_0, 3)), ORD_X(153, TT_TAKES(ord_hr_0, 5)), ORD_X(154, TT_TAKES(ord_hr_0, 7)),
    ORD_X(155, ord_hr_0), ORD_X(156, TT_TAKES(ord_hr_0, 2)), ORD_X(157, TT_TAKES(ord_hr_0, 1)), ORD_X(158, TT_TAKES(ord_hr_0, 1)),
    ORD_X(159, TT_TAKES(ord_hr_0, 5)), ORD_X(160, TT_TAKES(ord_hr_0, 1)), ORD_X(161, ord_hr_0), ORD_X(162, ord_hr_0),
    ORD_X(163, ord_hr_0), ORD_X(164, TT_TAKES(ord_hr_0, 2)), ORD_X(165, TT_TAKES(ord_hr_0, 2)), ORD_X(166, TT_TAKES(ord_hr_0, 2)),
    ORD_X(167, TT_TAKES(ord_hr_0, 3)), ORD_X(168, TT_TAKES(ord_hr_0, 2)), ORD_X(169, TT_TAKES(ord_hr_0, 5)), ORD_X(170, TT_TAKES(ord_hr_0, 3)),
    ORD_X(171, TT_TAKES(ord_hr_0, 1)), ORD_X(172, TT_TAKES(ord_hr_0, 2)), ORD_X(173, TT_TAKES(ord_hr_0, 2)), ORD_X(174, TT_TAKES(ord_hr_0, 2)),
    ORD_X(175, TT_TAKES(ord_hr_0, 2)), ORD_X(176, TT_TAKES(ord_hr_0, 1)), ORD_X(177, ord_hr_0), ORD_X(178, ord_hr_0),
    ORD_X(179, TT_TAKES(ord_hr_0, 1)), ORD_X(180, TT_TAKES(ord_hr_0, 1)), ORD_X(181, TT_TAKES(ord_hr_0, 1)), ORD_X(182, ord_hr_0),
    ORD_X(183, ord_hr_0), ORD_X(184, TT_TAKES(ord_hr_0, 2)), ORD_X(185, TT_TAKES(ord_hr_0, 3)), ORD_X(186, TT_TAKES(ord_hr_0, 3)),
    ORD_X(187, TT_TAKES(ord_hr_0, 3)), ORD_X(188, TT_TAKES(ord_hr_0, 2)), ORD_X(189, TT_TAKES(ord_hr_0, 3)), ORD_X(190, TT_TAKES(ord_hr_0, 3)),
    ORD_X(191, TT_TAKES(ord_hr_0, 3)), ORD_X(192, TT_TAKES(ord_hr_0, 2)), ORD_X(193, TT_TAKES(ord_hr_0, 3)), ORD_X(194, TT_TAKES(ord_hr_0, 3)),
    ORD_X(195, TT_TAKES(ord_hr_0, 3)), ORD_X(196, TT_TAKES(ord_hr_0, 2)), ORD_X(197, TT_TAKES(ord_hr_0, 3)), ORD_X(198, TT_TAKES(ord_hr_0, 3)),
    ORD_X(199, TT_TAKES(ord_hr_0, 3)), ORD_X(200, TT_TAKES(ord_hr_0, 2)), ORD_X(201, TT_TAKES(ord_hr_0, 3)), ORD_X(202, TT_TAKES(ord_hr_0, 3)),
    ORD_X(203, TT_TAKES(ord_hr_0, 3)), ORD_X(204, TT_TAKES(ord_hr_0, 2)),
    ORD_X(225, TT_TAKES(ord_hr_0, 1)), ORD_X(226, TT_TAKES(ord_hr_0, 3)),
    ORD_X(227, TT_TAKES(ord_hr_0, 6)), ORD_X(228, TT_TAKES(ord_hr_0, 1)), ORD_X(229, ord_hr_0), ORD_X(230, TT_TAKES(ord_hr_0, 1)),
    ORD_X(231, TT_TAKES(ord_hr_0, 2)), ORD_X(232, TT_TAKES(ord_hr_0, 4)),
)

#if TT_64
/* combase.dll x64-only ordinal-only exports (#205-#224 are named exports on Win11 26100 i386) */
TT_EXPORTS("combase", ord26100_combase_x64,
    ORD_X(205, ord_hr_0), ORD_X(206, ord_hr_0), ORD_X(207, ord_hr_0), ORD_X(208, ord_hr_0),
    ORD_X(209, ord_hr_0), ORD_X(210, ord_hr_0), ORD_X(211, ord_hr_0), ORD_X(212, ord_hr_0),
    ORD_X(213, ord_hr_0), ORD_X(214, ord_hr_0), ORD_X(215, ord_hr_0), ORD_X(216, ord_hr_0),
    ORD_X(217, ord_hr_0), ORD_X(218, ord_hr_0), ORD_X(219, ord_hr_0), ORD_X(220, ord_hr_0),
    ORD_X(221, ord_hr_0), ORD_X(222, ord_hr_0), ORD_X(223, ord_hr_0), ORD_X(224, ord_hr_0),
)
#endif

/* user32.dll: +162 x64 / +162 x86 ordinal-only exports */
TT_EXPORTS("user32", ord26100_user32,
    ORD_X(1502, TT_TAKES(ord_w32_0, 3)), ORD_X(1550, TT_TAKES(ord_w32_0, 3)), ORD_X(1551, TT_TAKES(ord_w32_0, 2)), ORD_X(1552, TT_TAKES(ord_w32_0, 2)),
    ORD_X(1554, TT_TAKES(ord_w32_0, 2)), ORD_X(2001, TT_TAKES(ord_w32_0, 1)), ORD_X(2002, TT_TAKES(ord_w32_0, 1)), ORD_X(2005, TT_TAKES(ord_w32_0, 1)),
    ORD_X(2010, TT_TAKES(ord_w32_0, 4)), ORD_X(2506, TT_TAKES(ord_w32_0, 3)), ORD_X(2507, TT_TAKES(ord_w32_0, 1)), ORD_X(2508, TT_TAKES(ord_w32_0, 2)),
    ORD_X(2509, TT_TAKES(ord_w32_0, 1)), ORD_X(2510, TT_TAKES(ord_w32_0, 3)), ORD_X(2511, TT_TAKES(ord_w32_0, 2)), ORD_X(2512, TT_TAKES(ord_w32_0, 3)),
    ORD_X(2513, TT_TAKES(ord_w32_0, 2)), ORD_X(2514, TT_TAKES(ord_w32_0, 2)), ORD_X(2515, TT_TAKES(ord_w32_0, 2)), ORD_X(2516, TT_TAKES(ord_w32_0, 3)),
    ORD_X(2517, TT_TAKES(ord_w32_0, 1)), ORD_X(2518, ord_w32_0), ORD_X(2519, TT_TAKES(ord_w32_0, 1)), ORD_X(2520, TT_TAKES(ord_w32_0, 0)),
    ORD_X(2522, TT_TAKES(ord_w32_0, 1)), ORD_X(2523, TT_TAKES(ord_w32_0, 2)), ORD_X(2524, TT_TAKES(ord_w32_0, 2)), ORD_X(2525, TT_TAKES(ord_w32_0, 3)),
    ORD_X(2526, TT_TAKES(ord_w32_0, 3)), ORD_X(2527, TT_TAKES(ord_w32_0, 3)), ORD_X(2529, TT_TAKES(ord_w32_0, 1)), ORD_X(2530, TT_TAKES(ord_w32_0, 2)),
    ORD_X(2531, TT_TAKES(ord_w32_0, 4)), ORD_X(2532, TT_TAKES(ord_w32_0, 2)), ORD_X(2533, TT_TAKES(ord_w32_0, 0)), ORD_X(2534, TT_TAKES(ord_w32_0, 3)),
    ORD_X(2535, ord_w32_0), ORD_X(2536, TT_TAKES(ord_w32_0, 2)), ORD_X(2537, TT_TAKES(ord_w32_0, 4)), ORD_X(2538, TT_TAKES(ord_w32_0, 1)),
    ORD_X(2539, TT_TAKES(ord_w32_0, 1)), ORD_X(2540, TT_TAKES(ord_w32_0, 1)), ORD_X(2541, TT_TAKES(ord_w32_0, 1)), ORD_X(2544, TT_TAKES(ord_w32_0, 1)),
    ORD_X(2545, TT_TAKES(ord_w32_0, 2)), ORD_X(2548, TT_TAKES(ord_w32_0, 1)), ORD_X(2549, TT_TAKES(ord_w32_0, 1)),
    ORD_X(2550, TT_TAKES(ord_w32_0, 5)), ORD_X(2552, TT_TAKES(ord_w32_0, 2)), ORD_X(2553, TT_TAKES(ord_w32_0, 8)), ORD_X(2554, TT_TAKES(ord_w32_0, 3)),
    ORD_X(2555, TT_TAKES(ord_w32_0, 4)), ORD_X(2556, TT_TAKES(ord_w32_0, 2)), ORD_X(2557, TT_TAKES(ord_w32_0, 3)), ORD_X(2558, TT_TAKES(ord_w32_0, 3)),
    ORD_X(2559, TT_TAKES(ord_w32_0, 4)), ORD_X(2560, TT_TAKES(ord_w32_0, 5)), ORD_X(2563, TT_TAKES(ord_w32_0, 0)),
    ORD_X(2564, TT_TAKES(ord_w32_0, 2)), ORD_X(2565, ord_w32_0), ORD_X(2566, TT_TAKES(ord_w32_0, 4)), ORD_X(2567, TT_TAKES(ord_w32_0, 2)),
    ORD_X(2568, TT_TAKES(ord_w32_0, 2)), ORD_X(2569, TT_TAKES(ord_w32_0, 1)), ORD_X(2570, TT_TAKES(ord_w32_0, 2)), ORD_X(2572, TT_TAKES(ord_w32_0, 1)),
    ORD_X(2573, TT_TAKES(ord_w32_0, 1)), ORD_X(2574, TT_TAKES(ord_w32_0, 1)), ORD_X(2575, TT_TAKES(ord_w32_0, 1)), ORD_X(2576, TT_TAKES(ord_w32_0, 3)),
    ORD_X(2578, TT_TAKES(ord_w32_0, 2)), ORD_X(2579, TT_TAKES(ord_w32_0, 4)), ORD_X(2581, TT_TAKES(ord_w32_0, 1)),
    ORD_X(2584, TT_TAKES(ord_w32_0, 2)), ORD_X(2585, TT_TAKES(ord_w32_0, 3)), ORD_X(2586, TT_TAKES(ord_w32_0, 2)), ORD_X(2587, TT_TAKES(ord_w32_0, 3)),
    ORD_X(2588, TT_TAKES(ord_w32_0, 3)), ORD_X(2589, TT_TAKES(ord_w32_0, 2)), ORD_X(2590, TT_TAKES(ord_w32_0, 2)), ORD_X(2591, TT_TAKES(ord_w32_0, 3)),
    ORD_X(2592, TT_TAKES(ord_w32_0, 3)), ORD_X(2593, TT_TAKES(ord_w32_0, 5)), ORD_X(2594, TT_TAKES(ord_w32_0, 5)), ORD_X(2595, TT_TAKES(ord_w32_0, 3)),
    ORD_X(2597, TT_TAKES(ord_w32_0, 2)), ORD_X(2598, ord_w32_0), ORD_X(2599, ord_w32_0), ORD_X(2600, TT_TAKES(ord_w32_0, 1)),
    ORD_X(2606, TT_TAKES(ord_w32_0, 1)), ORD_X(2608, TT_TAKES(ord_w32_0, 3)), ORD_X(2609, TT_TAKES(ord_w32_0, 3)), ORD_X(2610, TT_TAKES(ord_w32_0, 2)),
    ORD_X(2611, TT_TAKES(ord_w32_0, 3)), ORD_X(2612, TT_TAKES(ord_w32_0, 1)), ORD_X(2613, TT_TAKES(ord_w32_0, 0)), ORD_X(2614, TT_TAKES(ord_w32_0, 2)),
    ORD_X(2615, TT_TAKES(ord_w32_0, 2)), ORD_X(2616, TT_TAKES(ord_w32_0, 1)), ORD_X(2617, TT_TAKES(ord_w32_0, 1)), ORD_X(2618, TT_TAKES(ord_w32_0, 5)),
    ORD_X(2619, TT_TAKES(ord_w32_0, 5)), ORD_X(2620, TT_TAKES(ord_w32_0, 6)), ORD_X(2621, TT_TAKES(ord_w32_0, 1)), ORD_X(2622, TT_TAKES(ord_w32_0, 2)),
    ORD_X(2627, TT_TAKES(ord_w32_0, 2)), ORD_X(2633, TT_TAKES(ord_w32_0, 3)), ORD_X(2634, TT_TAKES(ord_w32_0, 1)), ORD_X(2635, TT_TAKES(ord_w32_0, 1)),
    ORD_X(2636, TT_TAKES(ord_w32_0, 2)), ORD_X(2637, TT_TAKES(ord_w32_0, 3)), ORD_X(2638, TT_TAKES(ord_w32_0, 3)), ORD_X(2639, TT_TAKES(ord_w32_0, 2)),
    ORD_X(2640, TT_TAKES(ord_w32_0, 4)), ORD_X(2641, TT_TAKES(ord_w32_0, 6)), ORD_X(2642, TT_TAKES(ord_w32_0, 2)), ORD_X(2643, TT_TAKES(ord_w32_0, 1)),
    ORD_X(2644, TT_TAKES(ord_w32_0, 1)), ORD_X(2645, TT_TAKES(ord_w32_0, 1)), ORD_X(2647, TT_TAKES(ord_w32_0, 5)), ORD_X(2648, TT_TAKES(ord_w32_0, 1)),
    ORD_X(2649, TT_TAKES(ord_w32_0, 1)), ORD_X(2650, TT_TAKES(ord_w32_0, 4)), ORD_X(2651, TT_TAKES(ord_w32_0, 2)), ORD_X(2652, TT_TAKES(ord_w32_0, 2)),
    ORD_X(2653, TT_TAKES(ord_w32_0, 2)), ORD_X(2656, TT_TAKES(ord_w32_0, 2)), ORD_X(2657, TT_TAKES(ord_w32_0, 1)), ORD_X(2658, TT_TAKES(ord_w32_0, 2)),
    ORD_X(2659, TT_TAKES(ord_w32_0, 1)), ORD_X(2661, TT_TAKES(ord_w32_0, 2)), ORD_X(2669, TT_TAKES(ord_w32_0, 2)), ORD_X(2670, TT_TAKES(ord_w32_0, 1)),
    ORD_X(2700, ord_w32_0), ORD_X(2703, TT_TAKES(ord_w32_0, 1)), ORD_X(2704, TT_TAKES(ord_w32_0, 2)),
    ORD_X(2706, TT_TAKES(ord_w32_0, 1)), ORD_X(2707, TT_TAKES(ord_w32_0, 1)), ORD_X(2708, TT_TAKES(ord_w32_0, 2)), ORD_X(2709, TT_TAKES(ord_w32_0, 2)),
    ORD_X(2710, TT_TAKES(ord_w32_0, 1)), ORD_X(2711, TT_TAKES(ord_w32_0, 0)), ORD_X(2712, TT_TAKES(ord_w32_0, 1)), ORD_X(2713, ord_w32_0),
    ORD_X(2714, ord_w32_0), ORD_X(2715, TT_TAKES(ord_w32_0, 2)), ORD_X(2716, TT_TAKES(ord_w32_0, 2)), ORD_X(2803, TT_TAKES(ord_w32_0, 2)),
    ORD_X(2805, TT_TAKES(ord_w32_0, 3)), ORD_X(2807, TT_TAKES(ord_w32_0, 2)), ORD_X(2808, TT_TAKES(ord_w32_0, 2)), ORD_X(2809, TT_TAKES(ord_w32_0, 1)),
    ORD_X(2810, ord_w32_0), ORD_X(2811, ord_w32_0), ORD_X(2812, TT_TAKES(ord_w32_0, 3)), ORD_X(2813, ord_w32_0),
    ORD_X(2814, TT_TAKES(ord_w32_0, 2)), ORD_X(2815, TT_TAKES(ord_w32_0, 2)),
)

/* propsys.dll: +44 x64 / +44 x86 ordinal-only exports */
TT_EXPORTS("propsys", ord26100_propsys,
    ORD_X(400, TT_TAKES(ord_hr_0, 3)), ORD_X(402, TT_TAKES(ord_hr_0, 3)), ORD_X(403, TT_TAKES(ord_hr_0, 3)), ORD_X(404, TT_TAKES(ord_hr_0, 3)),
    ORD_X(405, TT_TAKES(ord_hr_0, 2)), ORD_X(406, TT_TAKES(ord_hr_0, 4)), ORD_X(407, TT_TAKES(ord_hr_0, 5)), ORD_X(408, TT_TAKES(ord_hr_0, 4)),
    ORD_X(409, TT_TAKES(ord_hr_0, 4)), ORD_X(410, TT_TAKES(ord_hr_0, 4)), ORD_X(411, TT_TAKES(ord_hr_0, 2)), ORD_X(412, TT_TAKES(ord_hr_0, 3)),
    ORD_X(413, TT_TAKES(ord_hr_0, 4)), ORD_X(414, TT_TAKES(ord_hr_0, 5)), ORD_X(415, TT_TAKES(ord_hr_0, 2)), ORD_X(416, TT_TAKES(ord_hr_0, 2)),
    ORD_X(417, TT_TAKES(ord_hr_0, 8)), ORD_X(418, TT_TAKES(ord_hr_0, 2)), ORD_X(420, TT_TAKES(ord_hr_0, 4)), ORD_X(421, TT_TAKES(ord_hr_0, 4)),
    ORD_X(422, TT_TAKES(ord_hr_0, 4)), ORD_X(423, TT_TAKES(ord_hr_0, 3)), ORD_X(424, TT_TAKES(ord_hr_0, 6)), ORD_X(425, TT_TAKES(ord_hr_0, 6)),
    ORD_X(426, TT_TAKES(ord_hr_0, 4)), ORD_X(427, TT_TAKES(ord_hr_0, 3)), ORD_X(428, TT_TAKES(ord_hr_0, 3)), ORD_X(429, TT_TAKES(ord_hr_0, 5)),
    ORD_X(430, TT_TAKES(ord_hr_0, 2)), ORD_X(431, ord_hr_0), ORD_X(432, TT_TAKES(ord_hr_0, 3)), ORD_X(433, TT_TAKES(ord_hr_0, 4)),
    ORD_X(434, TT_TAKES(ord_hr_0, 1)), ORD_X(437, TT_TAKES(ord_hr_0, 2)), ORD_X(438, TT_TAKES(ord_hr_0, 4)), ORD_X(439, TT_TAKES(ord_hr_0, 2)),
    ORD_X(440, TT_TAKES(ord_hr_0, 8)), ORD_X(441, TT_TAKES(ord_hr_0, 5)), ORD_X(442, TT_TAKES(ord_hr_0, 6)), ORD_X(443, TT_TAKES(ord_hr_0, 3)),
    ORD_X(444, TT_TAKES(ord_hr_0, 4)), ORD_X(445, TT_TAKES(ord_hr_0, 5)), ORD_X(446, TT_TAKES(ord_hr_0, 2)), ORD_X(447, TT_TAKES(ord_hr_0, 2)),
)

/* dbghelp.dll: +20 x64 / +20 x86 ordinal-only exports */
TT_EXPORTS("dbghelp", ord26100_dbghelp,
    ORD_X(1101, TT_TAKES(ord_w32_0, 10)), ORD_X(1102, TT_TAKES(ord_w32_0, 10)), ORD_X(1103, TT_TAKES(ord_w32_0, 6)), ORD_X(1104, TT_TAKES(ord_w32_0, 7)),
    ORD_X(1105, TT_TAKES(ord_w32_0, 3)), ORD_X(1106, TT_TAKES(ord_w32_0, 3)), ORD_X(1107, TT_TAKES(ord_w32_0, 6)), ORD_X(1108, TT_TAKES(ord_w32_0, 7)),
    ORD_X(1109, TT_TAKES(ord_w32_0, 3)), ORD_X(1110, TT_TAKES(ord_w32_0, 3)),
    ORD_X(1111, TT_TAKES(ord_w32_0, 5)), ORD_X(1112, TT_TAKES(ord_w32_0, 7)), ORD_X(1113, TT_TAKES(ord_w32_0, 3)), ORD_X(1114, TT_TAKES(ord_w32_0, 3)),
    ORD_X(1115, TT_TAKES(ord_w32_0, 9)), ORD_X(1116, TT_TAKES(ord_w32_0, 9)),
    ORD_X(1117, TT_TAKES(ord_w32_0, 7)), ORD_X(1118, TT_TAKES(ord_w32_0, 7)), ORD_X(1119, TT_TAKES(ord_w32_0, 5)), ORD_X(1120, TT_TAKES(ord_w32_0, 7)),
)

/* gdi32.dll: +14 x64 / +14 x86 ordinal-only exports */
TT_EXPORTS("gdi32", ord26100_gdi32,
    ORD_X(1000, TT_TAKES(ord_w32_0, 5)), ORD_X(1001, TT_TAKES(ord_w32_0, 2)), ORD_X(1002, TT_TAKES(ord_w32_0, 2)), ORD_X(1003, TT_TAKES(ord_w32_0, 2)),
    ORD_X(1004, ord_w32_0), ORD_X(1005, ord_w32_0), ORD_X(1006, TT_TAKES(ord_w32_0, 2)), ORD_X(1007, TT_TAKES(ord_w32_0, 10)),
    ORD_X(1008, TT_TAKES(ord_w32_0, 5)), ORD_X(1009, TT_TAKES(ord_w32_0, 1)), ORD_X(1010, TT_TAKES(ord_w32_0, 1)), ORD_X(1013, TT_TAKES(ord_w32_0, 1)),
    ORD_X(1015, ord_w32_0), ORD_X(1016, ord_w32_0),
)

/* crypt32.dll: +12 x64 / +12 x86 ordinal-only exports */
TT_EXPORTS("crypt32", ord26100_crypt32,
    ORD_X(1001, TT_TAKES(ord_w32_0, 1)), ORD_X(1002, ord_w32_0), ORD_X(1003, TT_TAKES(ord_w32_0, 3)), ORD_X(1004, TT_TAKES(ord_w32_0, 9)),
    ORD_X(1005, TT_TAKES(ord_w32_0, 3)), ORD_X(1006, TT_TAKES(ord_w32_0, 5)), ORD_X(1007, TT_TAKES(ord_w32_0, 3)), ORD_X(1008, TT_TAKES(ord_w32_0, 9)),
    ORD_X(1009, TT_TAKES(ord_w32_0, 3)), ORD_X(1010, TT_TAKES(ord_w32_0, 5)), ORD_X(1011, TT_TAKES(ord_w32_0, 1)), ORD_X(2000, TT_TAKES(ord_w32_0, 4)),
)

/* gdi32full.dll: +10 x64 / +10 x86 ordinal-only exports */
TT_EXPORTS("gdi32full", ord26100_gdi32full,
    ORD_X(1000, TT_TAKES(ord_w32_0, 5)), ORD_X(1001, TT_TAKES(ord_w32_0, 2)), ORD_X(1002, TT_TAKES(ord_w32_0, 2)), ORD_X(1003, TT_TAKES(ord_w32_0, 2)),
    ORD_X(1005, ord_w32_0), ORD_X(1006, TT_TAKES(ord_w32_0, 2)), ORD_X(1007, TT_TAKES(ord_w32_0, 10)), ORD_X(1009, TT_TAKES(ord_w32_0, 1)),
    ORD_X(1010, TT_TAKES(ord_w32_0, 1)), ORD_X(1013, TT_TAKES(ord_w32_0, 1)),
)

/* ole32.dll: +8 x64 / +8 x86 ordinal-only exports */
TT_EXPORTS("ole32", ord26100_ole32,
    ORD_X(800, TT_TAKES(ord_hr_0, 1)), ORD_X(801, ord_hr_0), ORD_X(803, ord_hr_0), ORD_X(804, TT_TAKES(ord_hr_0, 1)),
    ORD_X(820, TT_TAKES(ord_hr_0, 2)), ORD_X(821, TT_TAKES(ord_hr_0, 1)), ORD_X(822, TT_TAKES(ord_hr_0, 3)), ORD_X(823, TT_TAKES(ord_hr_0, 5)),
)

/* oleaut32.dll: +4 x64 / +4 x86 ordinal-only exports */
TT_EXPORTS("oleaut32", ord26100_oleaut32,
    ORD_X(501, TT_TAKES(ord_hr_0, 4)), ORD_X(502, TT_TAKES(ord_hr_0, 2)), ORD_X(503, TT_TAKES(ord_hr_0, 6)), ORD_X(504, TT_TAKES(ord_hr_0, 6)),
)

/* sechost.dll: +3 x64 / +3 x86 ordinal-only exports */
TT_EXPORTS("sechost", ord26100_sechost,
    ORD_X(1000, TT_TAKES(ord_err_0, 4)), ORD_X(1001, TT_TAKES(ord_err_0, 3)), ORD_X(1002, TT_TAKES(ord_err_0, 5)),
)

/* ntdll.dll: 1 x64-only ordinal (#8) */
#if TT_64
TT_EXPORTS("ntdll", ord26100_ntdll,
    ORD_X(8, ord_nt_0),
)
#endif

/* advapi32.dll: +1 x64 / +1 x86 ordinal-only exports */
TT_EXPORTS("advapi32", ord26100_advapi32,
    ORD_X(1000, TT_TAKES(ord_err_0, 2)),
)

/* rpcrt4.dll: +1 x64 / +1 x86 ordinal-only exports */
TT_EXPORTS("rpcrt4", ord26100_rpcrt4,
    ORD_X(1000, ord_err_0),
)

/* url.dll: +1 x64 / +1 x86 ordinal-only exports */
TT_EXPORTS("url", ord26100_url,
    ORD_X(101, ord_hr_0),
)

#undef ORD_X

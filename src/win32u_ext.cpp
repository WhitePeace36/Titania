/*
 * win32u_ext.cpp: complete Windows/Wine win32u (win32k syscall) implementation covering all
 * 484 Wine-implemented NtGdi*, NtGdiDdDDI*, and NtUser* exports (Topic 458).
 *
 * Delegates cleanly to Titania's real GDI/User32/IMM32/D3DKMT subsystems with exact Windows/Wine
 * win32u parameter signatures & WINAPI (__stdcall) ABI on both x86_64 and i386, zero-syscall
 * guest pointer probing (tt_probe_*), UNICODE_STRING/OBJECT_ATTRIBUTES validation, overflow checks,
 * and lock-free dispatch outside any guest callbacks.
 */
#include "titania.h"
#ifndef TT_NOSP
#define TT_NOSP __attribute__((no_stack_protector))
#endif
#include "user.h"
#include "util/dib.h"
#include "util/endian.h"
#include "util/guest_array.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/guest_scratch.h"
#include "util/k32_alloc.h"
#include "util/sent_text.h"
#include "util/try_alloc.h"
#include "util/unwind_undo.h"
#include "util/win_id.h"
#include "util/sysv_lock.h"
#include <fcntl.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#include <limits>
#include <math.h>
#include <string>
#include <unordered_map>
#include <vector>

extern "C" WINAPI BOOL tt_NtUserCallMsgFilter(void *msg, int code);
extern "C" BOOL tt_user32_class_atom_name(ATOM atom, WCHAR *buf, size_t cap, size_t *len_out);
extern "C" BOOL tt_user32_set_process_dpi_ctx_nt(uint32_t c);
extern int tt_user_atom_lookup(UINT atom, WCHAR *buf, int n);
namespace tt_user32 { tt_class *find_class_of(const void *name, HINSTANCE inst, bool unicode, tt_class *copy); bool thread_sent_hooked_for(HWND hwnd); }

namespace {
using HGDIOBJ = HANDLE;
typedef LRESULT (WINAPI *WNDPROC)(HWND, UINT, WPARAM, LPARAM);

/* ---- ABI structs matching Windows/Wine win32u layouts on both x86_64 and i386 ---- */
struct W32_POINT { LONG x, y; };
struct W32_SIZE { LONG cx, cy; };
struct W32_RECT { LONG left, top, right, bottom; };
struct W32_BLEND { BYTE BlendOp, BlendFlags, SourceConstantAlpha, AlphaFormat; };
struct W32_LOGBRUSH { UINT lbStyle; DWORD lbColor; ULONG_PTR lbHatch; };
struct W32_XFORM { float eM11, eM12, eM21, eM22, eDx, eDy; };
struct W32_ABC { INT a; UINT b; INT c; };
struct W32_ABCFLOAT { float a, b, c; };
struct W32_PALETTEENTRY { BYTE peRed, peGreen, peBlue, peFlags; };
struct W32_LOGPALETTE { WORD palVersion; WORD palNumEntries; W32_PALETTEENTRY palPalEntry[1]; };
struct W32_MSG { HWND hwnd; UINT message; WPARAM wParam; LPARAM lParam; DWORD time; W32_POINT pt; };
struct W32_ICONINFO { BOOL fIcon; DWORD xHotspot; DWORD yHotspot; HANDLE hbmMask; HANDLE hbmColor; };
struct W32_ICONINFOEXW {
    DWORD cbSize; BOOL fIcon; DWORD xHotspot; DWORD yHotspot; HANDLE hbmMask; HANDLE hbmColor;
    WORD wResID; WCHAR szModName[260]; WCHAR szResName[260];
};
struct W32_BITMAP { LONG bmType, bmWidth, bmHeight, bmWidthBytes; WORD bmPlanes, bmBitsPixel; void *bmBits; };
struct W32_LOGFONTW {
    LONG lfHeight, lfWidth, lfEscapement, lfOrientation, lfWeight;
    BYTE lfItalic, lfUnderline, lfStrikeOut, lfCharSet, lfOutPrecision, lfClipPrecision, lfQuality, lfPitchAndFamily;
    WCHAR lfFaceName[32];
};
struct W32_ENUMLOGFONTEXW {
    W32_LOGFONTW elfLogFont;
    WCHAR elfFullName[64];
    WCHAR elfStyle[32];
    WCHAR elfScript[32];
};
struct W32_TEXTMETRICW {
    LONG tmHeight, tmAscent, tmDescent, tmInternalLeading, tmExternalLeading, tmAveCharWidth, tmMaxCharWidth,
         tmWeight, tmOverhang, tmDigitizedAspectX, tmDigitizedAspectY;
    WCHAR tmFirstChar, tmLastChar, tmDefaultChar, tmBreakChar;
    BYTE tmItalic, tmUnderlined, tmStruckOut, tmPitchAndFamily, tmCharSet;
};
struct W32_NEWTEXTMETRICW {
    W32_TEXTMETRICW tm;
    DWORD ntmFlags;
    UINT ntmSizeEM, ntmCellHeight, ntmAvgWidth;
};
struct W32_FONTSIGNATURE { DWORD fsUsb[4]; DWORD fsCsb[2]; };
struct W32_NEWTEXTMETRICEXW { W32_NEWTEXTMETRICW ntmTm; W32_FONTSIGNATURE ntmFontSig; };
struct W32_FONT_ENUM_ENTRY {
    DWORD type;
    W32_ENUMLOGFONTEXW lf;
    W32_NEWTEXTMETRICEXW tm;
};
struct W32_WNDCLASSEXW {
    UINT cbSize, style;
    WNDPROC lpfnWndProc;
    int cbClsExtra, cbWndExtra;
    HINSTANCE hInstance;
    HANDLE hIcon, hCursor, hbrBackground;
    const WCHAR *lpszMenuName;
    const WCHAR *lpszClassName;
    HANDLE hIconSm;
};
struct W32_WNDCLASSEXA {
    UINT cbSize, style;
    WNDPROC lpfnWndProc;
    int cbClsExtra, cbWndExtra;
    HINSTANCE hInstance;
    HANDLE hIcon, hCursor, hbrBackground;
    const char *lpszMenuName;
    const char *lpszClassName;
    HANDLE hIconSm;
};
struct W32_MENUINFO {
    DWORD cbSize, fMask, dwStyle;
    UINT cyMax;
    HANDLE hbrBack;
    DWORD dwContextHelpID;
    ULONG_PTR dwMenuData;
};
struct W32_MENUITEMINFOW {
    UINT cbSize, fMask, fType, fState, wID;
    HMENU hSubMenu;
    HANDLE hbmpChecked, hbmpUnchecked;
    ULONG_PTR dwItemData;
    WCHAR *dwTypeData;
    UINT cch;
    HANDLE hbmpItem;
};
struct W32_GUITHREADINFO {
    DWORD cbSize, flags;
    HWND hwndActive, hwndFocus, hwndCapture, hwndMenuOwner, hwndMoveSize, hwndCaret;
    W32_RECT rcCaret;
};
struct W32_LASTINPUTINFO { UINT cbSize; DWORD dwTime; };
struct W32_UPDATELAYEREDWINDOWINFO {
    DWORD cbSize;
    HDC hdcDst;
    const W32_POINT *pptDst;
    const W32_SIZE *psize;
    HDC hdcSrc;
    const W32_POINT *pptSrc;
    DWORD crKey;
    const W32_BLEND *pblend;
    DWORD dwFlags;
    const W32_RECT *prcDirty;
};
struct W32_NAME_LIST { ULONG size; ULONG count; WCHAR strings[1]; };
struct W32_PROP_LIST { alignas(8) uint64_t data; WORD atom; BOOLEAN string; };
static_assert(sizeof(W32_PROP_LIST) == 16, "W32_PROP_LIST size must match Windows/MSVC 8-byte alignment");
struct W32_GET_CLIPBOARD_PARAMS { void *data; size_t size; size_t data_size; UINT seqno; BOOL data_only; };
struct W32_SET_CLIPBOARD_PARAMS { void *data; size_t size; BOOL cache_only; UINT seqno; };
struct W32_CURSORICON_FRAME { UINT width, height; HANDLE color, alpha, mask; W32_POINT hotspot; };
struct W32_CURSORICON_DESC {
    UINT flags, num_steps, num_frames, delay;
    W32_CURSORICON_FRAME *frames;
    DWORD *frame_seq;
    DWORD *frame_rates;
    HANDLE rsrc;
};
struct W32_SEND_MSG_TIMEOUT_PARAMS { UINT flags; UINT timeout; ULONG_PTR result; };
struct W32_SEND_MSG_CB_PARAMS { void *callback; ULONG_PTR data; };
struct W32_ADJUST_RECT_PARAMS { DWORD style, ex_style; BOOL menu; UINT dpi; };
struct W32_GET_WIN_RECTS_PARAMS { W32_RECT *rect; UINT dpi; };
struct W32_GET_SCROLL_PARAMS { int bar; void *info; };
struct W32_MAP_WIN_PTS_PARAMS { HWND hwnd_to; W32_POINT *points; UINT count; UINT dpi; };
struct W32_FREE_ICON_PARAMS { alignas(8) uint64_t callback; uint64_t param; };
struct W32_PRIV_GET_PARAMS { UINT offset; UINT size; };
struct W32_PRIV_SET_PARAMS { UINT offset; UINT size; alignas(8) int64_t value; };
struct W32_DOCINFOW {
    INT cbSize;
    const WCHAR *lpszDocName;
    const WCHAR *lpszOutput;
    const WCHAR *lpszDatatype;
    DWORD fwType;
};
static_assert(sizeof(W32_DOCINFOW) == (sizeof(void *) == 8 ? 40 : 20), "W32_DOCINFOW layout must match Windows");
#pragma pack(push, 1)
struct W32_FONTDIR {
    WORD num_of_resources, res_id, dfVersion;
    DWORD dfSize;
    char dfCopyright[60];
    WORD dfType, dfPoints, dfVertRes, dfHorizRes, dfAscent, dfInternalLeading, dfExternalLeading;
    BYTE dfItalic, dfUnderline, dfStrikeOut;
    WORD dfWeight;
    BYTE dfCharSet;
    WORD dfPixWidth, dfPixHeight;
    BYTE dfPitchAndFamily;
    WORD dfAvgWidth, dfMaxWidth;
    BYTE dfFirstChar, dfLastChar, dfDefaultChar, dfBreakChar;
    WORD dfWidthBytes;
    DWORD dfDevice, dfFace, dfReserved;
    char szDeviceName;
    char szFaceName[0x85];
};
#pragma pack(pop)
static_assert(sizeof(W32_FONTDIR) == 251, "W32_FONTDIR size must match Wine/Windows");
static_assert(sizeof(W32_LOGFONTW) == 92, "W32_LOGFONTW size must match Windows");
static_assert(sizeof(W32_ENUMLOGFONTEXW) == 348, "W32_ENUMLOGFONTEXW size must match Windows");
static_assert(sizeof(W32_BLEND) == 4, "W32_BLEND size must be 4 bytes");

/* NTSTATUS codes */
constexpr NTSTATUS W32_ST_SUCCESS          = (NTSTATUS)0x00000000;
constexpr NTSTATUS W32_ST_UNSUCCESSFUL     = (NTSTATUS)0xC0000001;
constexpr NTSTATUS W32_ST_INVALID_HANDLE   = (NTSTATUS)0xC0000008;
constexpr NTSTATUS W32_ST_INVALID_PARAM    = (NTSTATUS)0xC000000D;
constexpr NTSTATUS W32_ST_NO_MEMORY        = (NTSTATUS)0xC0000017;
constexpr NTSTATUS W32_ST_BUFFER_TOO_SMALL = (NTSTATUS)0xC0000023;
constexpr NTSTATUS W32_ST_ACCESS_VIOLATION = (NTSTATUS)0xC0000005;

/* GDI/User32 constants */
constexpr UINT W32_OBJ_PEN = 1, W32_OBJ_BRUSH = 2, W32_OBJ_DC = 3, W32_OBJ_METADC = 4, W32_OBJ_PAL = 5,
               W32_OBJ_FONT = 6, W32_OBJ_BITMAP = 7, W32_OBJ_MEMDC = 10, W32_OBJ_EXTPEN = 11, W32_OBJ_ENHMETADC = 12,
               W32_OBJ_COLORSPACE = 14;
static inline bool w32_is_dc_type(DWORD ot)
{
    return ot == W32_OBJ_DC || ot == W32_OBJ_MEMDC || ot == W32_OBJ_METADC || ot == W32_OBJ_ENHMETADC;
}
constexpr UINT W32_NTGDI_OBJ_SURF = 0x050000, W32_NTGDI_OBJ_PAL = 0x080000, W32_NTGDI_OBJ_COLORSPACE = 0x090000,
               W32_NTGDI_OBJ_FONT = 0x0a0000, W32_NTGDI_OBJ_BRUSH = 0x100000,
               W32_NTGDI_OBJ_PEN = 0x300000, W32_NTGDI_OBJ_EXTPEN = 0x500000;

/* ---- Lazy atomic builtin resolution ---- */
#define W32_FN(ret, dll, name, ...) \
    static void *s_##name##_slot_ = nullptr; \
    auto fn = (ret (WINAPI *)(__VA_ARGS__))tt_cached_builtin(&s_##name##_slot_, "" dll, #name)
/* x86 takes the arguments off the stack, so there an export has as many as Windows' (tests/conformance/
 * windows-26100-i386-pops.tsv). Those behind Titania's own are not known: W32_X86_MORE takes them and ignores them.
 * Where Windows has fewer, x86 has W32_X64_ONLY's not. x64 is not recorded: it keeps the arguments it had. */
#if TT_64
#define W32_X86_MORE(...)
#define W32_X64_ONLY(...) , __VA_ARGS__
#else
#define W32_X86_MORE(...) , __VA_ARGS__
#define W32_X64_ONLY(...)
#endif
#define W32_FN2(ret, dll, name, ...) \
    static void *s_##name##_slot_ = nullptr; \
    auto p_##name = (ret (WINAPI *)(__VA_ARGS__))tt_cached_builtin(&s_##name##_slot_, "" dll, #name)

static inline bool w32_probe_r(const void *p, size_t n) { NTSTATUS st = 0; return !n || tt_probe_read_range(p, n, &st); }
static inline bool w32_probe_r_st(const void *p, size_t n, NTSTATUS *st) { return !n || tt_probe_read_range(p, n, st); }
static inline bool w32_probe_w(void *p, size_t n) { NTSTATUS st = 0; return !n || tt_probe_write_range(p, n, &st); }
static inline bool w32_probe_w_st(void *p, size_t n, NTSTATUS *st) { return !n || tt_probe_write_range(p, n, st); }
static inline bool w32_peek_copy_st(void *dst, const void *src, size_t n, NTSTATUS *st)
{
    if (!n) return true;
    uintptr_t a = (uintptr_t)src;
    uintptr_t max = tt_probe_user_max();
    if (!a || a > max || a + n - 1u < a || a + n - 1u > max) {
        if (st) *st = W32_ST_ACCESS_VIOLATION;
        return false;
    }
    tt_peek_fault_vm = 0;
    if (!tt_probe_peek_copy(dst, src, n)) {
        if (st) *st = tt_peek_fault_vm == 1 ? (NTSTATUS)0x80000001 /* STATUS_GUARD_PAGE_VIOLATION */ : W32_ST_ACCESS_VIOLATION;
        return false;
    }
    return true;
}
static inline bool w32_poke_copy(void *dst, const void *src, size_t n, NTSTATUS *st)
{
    if (!n) return true;
    uintptr_t a = (uintptr_t)dst;
    uintptr_t max = tt_probe_user_max();
    if (!a || a > max || a + n - 1u < a || a + n - 1u > max) {
        if (st) *st = W32_ST_ACCESS_VIOLATION;
        return false;
    }
    tt_peek_fault_vm = 0;
    if (!tt_probe_poke_copy(dst, src, n)) {
        if (st) *st = tt_peek_fault_vm == 1 ? (NTSTATUS)0x80000001 /* STATUS_GUARD_PAGE_VIOLATION */ : W32_ST_ACCESS_VIOLATION;
        return false;
    }
    return true;
}
template <typename T> static inline bool w32_read_val(const T *p, T *out) { NTSTATUS st = 0; return tt_probe_read_val(p, out, &st); }
template <typename T> static inline bool w32_read_val_st(const T *p, T *out, NTSTATUS *st) { return tt_probe_read_val(p, out, st); }
static inline bool w32_mul_ok(size_t a, size_t b, size_t *out)
{
    if (a && b > SIZE_MAX / a) return false;
    *out = a * b;
    return true;
}

/* Safely probe a guest UNICODE_STRING into std::u16string (or pass through integer atom if allow_atom). */
static bool w32_probe_us(const UNICODE_STRING *us, bool allow_atom, std::u16string &buf, const WCHAR **out,
    bool *is_atom = nullptr, NTSTATUS *st_out = nullptr)
{
    *out = nullptr;
    if (is_atom) *is_atom = false;
    if (st_out) *st_out = W32_ST_SUCCESS;
    if (!us) return true;
    UNICODE_STRING u{};
    NTSTATUS pst = 0;
    if (!w32_read_val_st(us, &u, &pst)) {
        if (st_out) *st_out = pst;
        tt_set_last_error(ERROR_NOACCESS);
        return false;
    }
    if (!u.Length && !u.Buffer) return true;
    if (allow_atom && !u.Length && (uintptr_t)u.Buffer <= 0xFFFFu) {
        *out = u.Buffer;
        if (is_atom) *is_atom = true;
        return true;
    }
    if (u.Length & 1u) {
        if (st_out) *st_out = W32_ST_INVALID_PARAM;
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return false;
    }
    if (u.Length && !w32_probe_r_st(u.Buffer, u.Length, &pst)) {
        if (st_out) *st_out = pst;
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return false;
    }
    size_t n = u.Length / sizeof(WCHAR);
    if (!tt::try_str_reset_resize(buf, n)) {
        if (st_out) *st_out = W32_ST_NO_MEMORY;
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return false;
    }
    if (n && !w32_peek_copy_st(&buf[0], u.Buffer, u.Length, &pst)) {
        buf.clear();
        if (st_out) *st_out = pst;
        tt_set_last_error(ERROR_NOACCESS);
        return false;
    }
    *out = (const WCHAR *)buf.c_str();
    return true;
}

/* Safely copy a NUL-terminated UTF-16 string into a guest UNICODE_STRING output buffer. */
static bool w32_write_us_n(UNICODE_STRING *dst, const WCHAR *src, size_t wlen, size_t *copied_out, bool set_len = true)
{
    if (copied_out) *copied_out = 0;
    if (!dst) return true;
    UNICODE_STRING u{};
    if (!w32_read_val(dst, &u) || !w32_probe_w(dst, sizeof(u))) {
        tt_set_last_error(ERROR_NOACCESS);
        return false;
    }
    size_t max_chars = u.MaximumLength / sizeof(WCHAR);
    if (u.MaximumLength && (!u.Buffer || !w32_probe_w(u.Buffer, u.MaximumLength))) {
        tt_set_last_error(ERROR_NOACCESS);
        return false;
    }
    size_t copy = max_chars ? (wlen < max_chars ? wlen : max_chars - 1) : 0;
    if (copy && u.Buffer && !tt_probe_poke_copy(u.Buffer, src, copy * sizeof(WCHAR))) {
        tt_set_last_error(ERROR_NOACCESS);
        return false;
    }
    if (max_chars && u.Buffer) {
        WCHAR nul = 0;
        if (!tt_probe_poke_copy(u.Buffer + copy, &nul, sizeof(nul))) {
            tt_set_last_error(ERROR_NOACCESS);
            return false;
        }
    }
    if (set_len) {
        u.Length = (USHORT)(copy * sizeof(WCHAR));
        if (!tt_probe_poke_copy(&dst->Length, &u.Length, sizeof(u.Length))) {
            tt_set_last_error(ERROR_NOACCESS);
            return false;
        }
    }
    if (copied_out) *copied_out = copy;
    return true;
}

static bool w32_write_us(UNICODE_STRING *dst, const WCHAR *src, size_t wlen)
{
    return w32_write_us_n(dst, src, wlen, nullptr);
}

/* Safely read a NUL-terminated guest WCHAR string (unbounded by default, user-range clamped). */
static bool w32_probe_wstr(const WCHAR *s, std::u16string &out, size_t max_chars = SIZE_MAX / sizeof(WCHAR))
{
    out.clear();
    if (!s) return true;
    DWORD err = 0;
    if (!tt_probe_copy_wstr_err(s, out, max_chars, &err, ERROR_INVALID_PARAMETER)) {
        tt_set_last_error(err);
        return false;
    }
    return true;
}

/* Safely probe a guest BITMAPINFO / BITMAPCOREHEADER buffer (minimum biSize >= 12, honoring max_info). */
static WINAPI TT_NOSP bool w32_probe_dib_info(const void *bmi, UINT max_info, bool writable)
{
    if (!bmi) { tt_set_last_error(ERROR_INVALID_PARAMETER); return false; }
    DWORD bi_size = 0;
    if (!w32_read_val((const DWORD *)bmi, &bi_size)) { tt_set_last_error(ERROR_NOACCESS); return false; }
    if (bi_size < 12u || bi_size > 4096u) { tt_set_last_error(ERROR_INVALID_PARAMETER); return false; }
    size_t need = bi_size;
    if (max_info > need) need = max_info;
    bool ok = writable ? w32_probe_w(const_cast<void *>(bmi), need) : w32_probe_r(bmi, need);
    if (!ok) { tt_set_last_error(ERROR_NOACCESS); return false; }
    return true;
}

/* Safely probe a guest DEVMODEW input structure (header + declared dmSize + dmDriverExtra). */
static bool w32_probe_devmode_r(const void *dm)
{
    if (!dm) return true;
    if (!w32_probe_r(dm, 72)) { tt_set_last_error(ERROR_NOACCESS); return false; }
    WORD dm_size = 0, dm_extra = 0;
    if (!w32_read_val((const WORD *)((const BYTE *)dm + 68), &dm_size) ||
        !w32_read_val((const WORD *)((const BYTE *)dm + 70), &dm_extra)) {
        tt_set_last_error(ERROR_NOACCESS);
        return false;
    }
    size_t total = (size_t)dm_size + (size_t)dm_extra;
    if (total > 72 && !w32_probe_r(dm, total)) {
        tt_set_last_error(ERROR_NOACCESS);
        return false;
    }
    return true;
}

/* Validate a snapped packed DIB fits strictly within `size` bytes (matching CreateDIBPatternBrushPt / dib_parse)
 * so CreateDIBPatternBrushPt(snap.p, coloruse) can never over-read host stack/heap past snap.p + size. */
static bool w32_validate_packed_dib(const BYTE *buf, size_t size, UINT coloruse, size_t *info_sz_out)
{
    if (coloruse > 2u || size < 12u) return false;
    DWORD bsz = 0;
    memcpy(&bsz, buf, sizeof(bsz));
    int64_t w = 0, h = 0;
    unsigned planes = 0, bpp = 0, comp = 0, clr = 0;
    bool core = (bsz == 12u);
    if (core) {
        WORD c[4] = {};
        memcpy(c, buf + 4, sizeof(c));
        w = c[0]; h = c[1]; planes = c[2]; bpp = c[3];
    } else if (bsz >= 40u && bsz <= 256u && bsz <= size) {
        int32_t bw = 0, bh = 0;
        WORD bp = 0, bb = 0;
        DWORD bc = 0, bu = 0;
        memcpy(&bw, buf + 4, sizeof(bw));
        memcpy(&bh, buf + 8, sizeof(bh));
        memcpy(&bp, buf + 12, sizeof(bp));
        memcpy(&bb, buf + 14, sizeof(bb));
        memcpy(&bc, buf + 16, sizeof(bc));
        memcpy(&bu, buf + 32, sizeof(bu));
        w = bw; h = bh; planes = bp; bpp = bb; comp = bc; clr = bu;
    } else {
        return false;
    }
    if (w <= 0 || h == 0 || !planes) return false;
    if (bpp == 1u || bpp == 4u || bpp == 8u || bpp == 24u) {
        if (comp != 0u) return false;
    } else if (bpp == 16u || bpp == 32u) {
        if (comp != 0u && comp != 3u && comp != 6u) return false;
    } else {
        return false;
    }
    if (coloruse == 2u && (bpp != 1u || comp != 0u)) return false;
    uint64_t ah = (uint64_t)(h < 0 ? -h : h);
    uint64_t bits_bytes = 0;
    if ((uint64_t)w * bpp > 0xFFFFFFFFull ||
        !tt_dib_size((uint64_t)w, ah, bpp, nullptr, &bits_bytes, INT32_MAX))
        return false;
    size_t table = core ? 12u : (size_t)bsz;
    if (!core) {
        if (comp == 6u && table < 56u) table = 56u;
        else if (comp == 3u && table < 52u) table = 52u;
    }
    size_t colors = 0;
    if (bpp == 1u || bpp == 4u || bpp == 8u) {
        size_t mx = 1u << bpp;
        colors = (!core && clr) ? (clr < mx ? clr : mx) : mx;
    }
    size_t entry = (coloruse == 1u) ? 2u : (coloruse == 2u ? 0u : (core ? 3u : 4u));
    size_t info_sz = table + colors * entry; /* table <= 256, colors * entry <= 1024 */
    if (info_sz > size || bits_bytes > (uint64_t)(size - info_sz)) return false;
    *info_sz_out = info_sz;
    return true;
}

/* ---- Internal state tables (client GDI objects, window FNID/private data, IMM contexts, cursor/icon cache, DPI/input) ---- */
static pthread_mutex_t w32_state_lock = PTHREAD_MUTEX_INITIALIZER;

struct w32_client_obj { ULONG type; };
static std::unordered_map<uintptr_t, w32_client_obj> w32_client_objs;
static uint32_t w32_client_seq = 1;

struct w32_imc_obj {
    UINT_PTR client_ptr;
    DWORD pid;
    DWORD thread_id;
    HANDLE real_himc;
    bool is_default;
};
static std::unordered_map<uintptr_t, w32_imc_obj> w32_imcs;
static size_t w32_imc_count = 0;
static uint32_t w32_imc_seq = 1;
static std::unordered_map<uintptr_t, HANDLE> w32_hwnd_imc;
static uint32_t w32_proc_dpi_ctx_raw = 0;

static std::unordered_map<uintptr_t, WORD> w32_hwnd_fnid;
static std::unordered_map<uintptr_t, void *> w32_hwnd_dlginfo;
static std::unordered_map<uintptr_t, void *> w32_hwnd_mdiinfo;
static std::unordered_map<uintptr_t, std::unordered_map<UINT, int64_t>> w32_hwnd_priv;
static size_t w32_hwnd_state_count = 0;
static inline void w32_sync_hwnd_count_locked()
{
    __atomic_store_n(&w32_hwnd_state_count,
        w32_hwnd_imc.size() + w32_hwnd_fnid.size() + w32_hwnd_dlginfo.size() + w32_hwnd_mdiinfo.size() + w32_hwnd_priv.size(),
        __ATOMIC_RELEASE);
}
static std::unordered_map<uintptr_t, ULONG_PTR> w32_icon_param;

struct w32_icon_cache_entry {
    HANDLE hicon;
    std::u16string module;
    std::u16string res_name;
    HANDLE rsrc;
    UINT width, height, num_steps, delay;
    HANDLE color, alpha, mask;
    W32_POINT hotspot;
};
static std::unordered_map<uintptr_t, w32_icon_cache_entry> w32_icon_meta;
static size_t w32_icon_state_count = 0;
static inline void w32_sync_icon_count_locked()
{
    __atomic_store_n(&w32_icon_state_count, w32_icon_meta.size() + w32_icon_param.size(), __ATOMIC_RELEASE);
}

struct w32_dib_brush_info {
    tt::TryBuf info_bytes;
    tt::TryBuf bits_bytes;
    UINT usage;
};
static std::unordered_map<uintptr_t, w32_dib_brush_info> w32_dib_brushes;
static size_t w32_dib_brush_count = 0;

struct w32_sys_pen_entry {
    HANDLE pen;
    DWORD color;
};
static w32_sys_pen_entry w32_sys_pens[31];

static DWORD w32_startup_flags = 0;
static BOOL w32_touchpad_capable = FALSE;
static thread_local BOOL w32_tl_mouse_in_pointer = FALSE;
static uint64_t w32_client_pfn_a[17];
static uint64_t w32_client_pfn_w[17];
static uint64_t w32_client_workers[11];
static HINSTANCE w32_client_user_mod = nullptr;

/* ============================================================================
 * SECTION 1: 97 NEW NtGdi* IMPLEMENTATIONS
 * ============================================================================ */

static WINAPI INT tt_NtGdiAbortDoc(HDC hdc)
{
    W32_FN(INT, "gdi32", AbortDoc, HDC);
    return fn ? fn(hdc) : -1;
}

static WINAPI BOOL tt_NtGdiAbortPath(HDC hdc)
{
    W32_FN(BOOL, "gdi32", AbortPath, HDC);
    return fn ? fn(hdc) : FALSE;
}

static WINAPI HANDLE tt_NtGdiAddFontMemResourceEx(void *ptr, DWORD size, void *dv, ULONG dv_size, DWORD *count)
{
    (void)dv_size;
    if (!ptr || !size || !w32_probe_r(ptr, size)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr; }
    if (!count || !w32_probe_w(count, sizeof(DWORD))) { tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr; }
    W32_FN(HANDLE, "gdi32", AddFontMemResourceEx, void *, DWORD, void *, DWORD *);
    return fn ? fn(ptr, size, dv, count) : nullptr;
}

static constexpr ULONG W32_MAX_FONT_PATH_CHARS = 65536u;

static WINAPI INT tt_NtGdiAddFontResourceW(const WCHAR *str, ULONG size, ULONG files, DWORD flags, DWORD tid, void *dv)
{
    (void)files; (void)tid;
    if (!str || !size || size > W32_MAX_FONT_PATH_CHARS) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
    tt::guest_array<WCHAR, 512> path((size_t)size + 1u);
    if (!path.p) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return 0; }
    if (!w32_probe_r(str, (size_t)size * sizeof(WCHAR)) || !path.read(str, size)) {
        tt_set_last_error(ERROR_NOACCESS);
        return 0;
    }
    size_t len = size;
    while (len && path.p[len - 1] == 0) len--;
    path.p[len] = 0;
    if (flags) {
        W32_FN(INT, "gdi32", AddFontResourceExW, const WCHAR *, DWORD, void *);
        return fn ? fn(path.p, flags, dv) : 0;
    }
    W32_FN(INT, "gdi32", AddFontResourceW, const WCHAR *);
    return fn ? fn(path.p) : 0;
}

static WINAPI BOOL tt_NtGdiAlphaBlend(HDC hdc_dst, int x_dst, int y_dst, int width_dst, int height_dst,
    HDC hdc_src, int x_src, int y_src, int width_src, int height_src, DWORD blend_function, HANDLE xform)
{
    (void)xform;
    W32_BLEND bf{};
    memcpy(&bf, &blend_function, sizeof(bf));
    W32_FN(BOOL, "gdi32", GdiAlphaBlend, HDC, int, int, int, int, HDC, int, int, int, int, W32_BLEND);
    return fn ? fn(hdc_dst, x_dst, y_dst, width_dst, height_dst, hdc_src, x_src, y_src, width_src, height_src, bf) : FALSE;
}

static WINAPI BOOL tt_NtGdiAngleArc(HDC hdc, INT x, INT y, DWORD radius, DWORD start_angle, DWORD sweep_angle)
{
    float fstart = 0.0f, fsweep = 0.0f;
    memcpy(&fstart, &start_angle, sizeof(fstart));
    memcpy(&fsweep, &sweep_angle, sizeof(fsweep));
    W32_FN(BOOL, "gdi32", AngleArc, HDC, INT, INT, DWORD, float, float);
    return fn ? fn(hdc, x, y, radius, fstart, fsweep) : FALSE;
}

static WINAPI BOOL tt_NtGdiArcInternal(UINT type, HDC hdc, INT left, INT top, INT right, INT bottom,
    INT xstart, INT ystart, INT xend, INT yend)
{
    switch (type) {
    case 0: { /* NtGdiArc */
        W32_FN(BOOL, "gdi32", Arc, HDC, INT, INT, INT, INT, INT, INT, INT, INT);
        return fn ? fn(hdc, left, top, right, bottom, xstart, ystart, xend, yend) : FALSE;
    }
    case 1: { /* NtGdiArcTo */
        W32_FN(BOOL, "gdi32", ArcTo, HDC, INT, INT, INT, INT, INT, INT, INT, INT);
        return fn ? fn(hdc, left, top, right, bottom, xstart, ystart, xend, yend) : FALSE;
    }
    case 2: { /* NtGdiChord */
        W32_FN(BOOL, "gdi32", Chord, HDC, INT, INT, INT, INT, INT, INT, INT, INT);
        return fn ? fn(hdc, left, top, right, bottom, xstart, ystart, xend, yend) : FALSE;
    }
    case 3: { /* NtGdiPie */
        W32_FN(BOOL, "gdi32", Pie, HDC, INT, INT, INT, INT, INT, INT, INT, INT);
        return fn ? fn(hdc, left, top, right, bottom, xstart, ystart, xend, yend) : FALSE;
    }
    default:
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
}

static WINAPI BOOL tt_NtGdiBeginPath(HDC hdc)
{
    W32_FN(BOOL, "gdi32", BeginPath, HDC);
    return fn ? fn(hdc) : FALSE;
}

static WINAPI BOOL tt_NtGdiBitBlt(HDC hdc_dst, INT x_dst, INT y_dst, INT width, INT height,
    HDC hdc_src, INT x_src, INT y_src, DWORD rop, DWORD bk_color, DWORD fl)
{
    (void)bk_color; (void)fl;
    W32_FN(BOOL, "gdi32", BitBlt, HDC, INT, INT, INT, INT, HDC, INT, INT, DWORD);
    return fn ? fn(hdc_dst, x_dst, y_dst, width, height, hdc_src, x_src, y_src, rop) : FALSE;
}

static WINAPI BOOL tt_NtGdiCancelDC(HDC hdc)
{
    W32_FN(BOOL, "gdi32", CancelDC, HDC);
    return fn ? fn(hdc) : FALSE;
}

static WINAPI BOOL tt_NtGdiCloseFigure(HDC hdc)
{
    W32_FN(BOOL, "gdi32", CloseFigure, HDC);
    return fn ? fn(hdc) : FALSE;
}

static WINAPI BOOL tt_NtGdiComputeXformCoefficients(HDC hdc)
{
    W32_FN(DWORD, "gdi32", GetObjectType, HGDIOBJ);
    if (!fn) return FALSE;
    return w32_is_dc_type(fn(hdc)) ? TRUE : FALSE;
}

static WINAPI HANDLE tt_NtGdiCreateClientObj(ULONG type)
{
    pthread_mutex_lock(&w32_state_lock);
    uint32_t idx = w32_client_seq++;
    if (w32_client_seq >= 0xFFFFu) w32_client_seq = 1;
    uintptr_t hval = (uintptr_t)((type & 0x007F0000u) | (idx & 0xFFFFu) | 0x80000000u);
    bool placed = false;
    for (unsigned attempt = 0; attempt < 256; attempt++) {
        if (w32_client_objs.find(hval) == w32_client_objs.end()) { placed = true; break; }
        uint32_t next_idx = ((uint32_t)hval + 1u) & 0xFFFFu;
        if (!next_idx) next_idx = 1;
        hval = (uintptr_t)((type & 0x007F0000u) | next_idx | 0x80000000u);
    }
    if (placed) {
        if (!tt::try_hash_insert_probe(w32_client_objs)) placed = false;
        else w32_client_objs[hval] = { type };
    }
    pthread_mutex_unlock(&w32_state_lock);
    return placed ? (HANDLE)hval : nullptr;
}

static WINAPI BOOL tt_NtGdiDeleteClientObj(HGDIOBJ obj)
{
    if (!obj) return FALSE;
    pthread_mutex_lock(&w32_state_lock);
    auto it = w32_client_objs.find((uintptr_t)obj);
    bool ok = (it != w32_client_objs.end());
    if (ok) w32_client_objs.erase(it);
    pthread_mutex_unlock(&w32_state_lock);
    return ok ? TRUE : FALSE;
}

static WINAPI HANDLE tt_NtGdiCreateDIBBrush(const void *data, UINT coloruse, UINT size, BOOL is_8x8, BOOL pen, const void *client)
{
    (void)is_8x8; (void)pen; (void)client;
    if (!data || size < 12) { tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr; }
    if (!w32_probe_r(data, size)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr; }
    if (!tt::can_alloc_hw(size)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return nullptr; }
    tt::guest_array<BYTE, 1024> snap(size);
    if (!snap.p) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return nullptr; }
    if (!tt_probe_peek_copy(snap.p, data, size)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr; }
    size_t info_sz = 0;
    if (!w32_validate_packed_dib(snap.p, size, coloruse, &info_sz)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return nullptr;
    }
    w32_dib_brush_info bi{};
    if (!bi.info_bytes.append(snap.p, info_sz) ||
        (info_sz < size && !bi.bits_bytes.append(snap.p + info_sz, size - info_sz))) {
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return nullptr;
    }
    bi.usage = coloruse;
    W32_FN(HANDLE, "gdi32", CreateDIBPatternBrushPt, const void *, UINT);
    HANDLE h = fn ? fn(snap.p, coloruse) : nullptr;
    if (h) {
        bool stored = false;
        pthread_mutex_lock(&w32_state_lock);
        if (w32_dib_brushes.find((uintptr_t)h) != w32_dib_brushes.end() || tt::try_hash_insert_probe(w32_dib_brushes)) {
            w32_dib_brushes[(uintptr_t)h] = std::move(bi);
            __atomic_store_n(&w32_dib_brush_count, w32_dib_brushes.size(), __ATOMIC_RELEASE);
            stored = true;
        }
        pthread_mutex_unlock(&w32_state_lock);
        if (!stored) {
            W32_FN2(BOOL, "gdi32", DeleteObject, HGDIOBJ);
            if (p_DeleteObject) p_DeleteObject(h);
            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return nullptr;
        }
    }
    return h;
}

static WINAPI HANDLE tt_NtGdiCreateDIBSection(HDC hdc, HANDLE section, DWORD offset, const void *bmi,
    UINT usage, UINT header_size, ULONG flags, ULONG_PTR color_space, void **bits)
{
    (void)flags; (void)color_space;
    if (!w32_probe_dib_info(bmi, header_size, false)) return nullptr;
    if (bits && !w32_probe_w(bits, sizeof(void *))) { tt_set_last_error(ERROR_NOACCESS); return nullptr; }
    W32_FN(HANDLE, "gdi32", CreateDIBSection, HDC, const void *, UINT, void **, HANDLE, DWORD);
    return fn ? fn(hdc, bmi, usage, bits, section, offset) : nullptr;
}

static WINAPI HANDLE tt_NtGdiCreateDIBitmapInternal(HDC hdc, INT width, INT height, DWORD init,
    const void *bits, const void *data, UINT coloruse, UINT max_info, UINT max_bits, ULONG flags, HANDLE xform)
{
    (void)flags; (void)xform;
    if (data && !w32_probe_dib_info(data, max_info, false)) return nullptr;
    if (bits && !w32_probe_r(bits, max_bits ? max_bits : 1)) { tt_set_last_error(ERROR_NOACCESS); return nullptr; }
    if (!data) {
        W32_FN(HANDLE, "gdi32", CreateCompatibleBitmap, HDC, INT, INT);
        return fn ? fn(hdc, width, height) : nullptr;
    }
    W32_FN(HANDLE, "gdi32", CreateDIBitmap, HDC, const void *, DWORD, const void *, const void *, UINT);
    return fn ? fn(hdc, data, init, bits, data, coloruse) : nullptr;
}

static WINAPI HANDLE tt_NtGdiCreateHatchBrushInternal(INT style, DWORD color, BOOL pen)
{
    (void)pen;
    W32_FN(HANDLE, "gdi32", CreateHatchBrush, INT, DWORD);
    return fn ? fn(style, color) : nullptr;
}

static WINAPI HDC tt_NtGdiCreateMetafileDC(HDC hdc)
{
    W32_FN(HDC, "gdi32", CreateEnhMetaFileW, HDC, const WCHAR *, const W32_RECT *, const WCHAR *);
    if (fn) {
        HDC emdc = fn(hdc, nullptr, nullptr, nullptr);
        if (emdc) return emdc;
    }
    W32_FN2(HDC, "gdi32", CreateCompatibleDC, HDC);
    return p_CreateCompatibleDC ? p_CreateCompatibleDC(hdc) : nullptr;
}

static WINAPI HANDLE tt_NtGdiCreatePaletteInternal(const W32_LOGPALETTE *palette, UINT count)
{
    if (!palette || !w32_probe_r(palette, sizeof(WORD) * 2)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr; }
    WORD pal_ver = 0, pal_num = 0;
    if (!w32_read_val(&palette->palVersion, &pal_ver) || !w32_read_val(&palette->palNumEntries, &pal_num)) {
        tt_set_last_error(ERROR_NOACCESS);
        return nullptr;
    }
    size_t nent = count > pal_num ? (size_t)count : (size_t)pal_num;
    size_t ent_bytes = 0;
    if (!w32_mul_ok(nent, sizeof(W32_PALETTEENTRY), &ent_bytes) ||
        ent_bytes > SIZE_MAX - sizeof(WORD) * 2 ||
        !w32_probe_r(palette, sizeof(WORD) * 2 + ent_bytes)) {
        tt_set_last_error(ERROR_NOACCESS);
        return nullptr;
    }
    size_t copy_bytes = sizeof(WORD) * 2 + (size_t)pal_num * sizeof(W32_PALETTEENTRY);
    tt::TryBuf snap;
    if (!snap.resize(copy_bytes)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return nullptr; }
    if (!w32_peek_copy_st(snap.data(), palette, copy_bytes, nullptr)) { tt_set_last_error(ERROR_NOACCESS); return nullptr; }
    auto *lp = (W32_LOGPALETTE *)snap.data();
    lp->palVersion = pal_ver;
    lp->palNumEntries = pal_num;
    W32_FN(HANDLE, "gdi32", CreatePalette, const W32_LOGPALETTE *);
    return fn ? fn(lp) : nullptr;
}

static WINAPI HANDLE tt_NtGdiCreatePatternBrushInternal(HANDLE hbitmap, BOOL pen, BOOL is_8x8)
{
    (void)pen; (void)is_8x8;
    W32_FN(HANDLE, "gdi32", CreatePatternBrush, HANDLE);
    return fn ? fn(hbitmap) : nullptr;
}

static WINAPI HANDLE tt_NtGdiCreatePen(INT style, INT width, DWORD color, HANDLE brush)
{
    (void)brush;
    W32_FN(HANDLE, "gdi32", CreatePen, INT, INT, DWORD);
    return fn ? fn(style, width, color) : nullptr;
}

static WINAPI LONG tt_NtGdiDoPalette(HGDIOBJ handle, WORD start, WORD count, void *entries, DWORD func, BOOL inbound)
{
    (void)inbound;
    size_t bytes = (size_t)count * sizeof(W32_PALETTEENTRY);
    switch (func) {
    case 0: { /* NtGdiAnimatePalette */
        if (count && (!entries || !w32_probe_r(entries, bytes))) return 0;
        W32_FN(BOOL, "gdi32", AnimatePalette, HANDLE, UINT, UINT, const void *);
        return fn && fn(handle, start, count, entries) ? 1 : 0;
    }
    case 1: { /* NtGdiSetPaletteEntries */
        if (count && (!entries || !w32_probe_r(entries, bytes))) return 0;
        W32_FN(UINT, "gdi32", SetPaletteEntries, HANDLE, UINT, UINT, const void *);
        return fn ? (LONG)fn(handle, start, count, entries) : 0;
    }
    case 2: { /* NtGdiGetPaletteEntries */
        if (entries && count && !w32_probe_w(entries, bytes)) return 0;
        W32_FN(UINT, "gdi32", GetPaletteEntries, HANDLE, UINT, UINT, void *);
        return fn ? (LONG)fn(handle, start, count, entries) : 0;
    }
    case 3: { /* NtGdiGetSystemPaletteEntries */
        if (entries && count && !w32_probe_w(entries, bytes)) return 0;
        W32_FN(UINT, "gdi32", GetSystemPaletteEntries, HDC, UINT, UINT, void *);
        return fn ? (LONG)fn((HDC)handle, start, count, entries) : 0;
    }
    case 4: { /* NtGdiGetDIBColorTable */
        if (count && (!entries || !w32_probe_w(entries, bytes))) return 0;
        W32_FN(UINT, "gdi32", GetDIBColorTable, HDC, UINT, UINT, void *);
        return fn ? (LONG)fn((HDC)handle, start, count, entries) : 0;
    }
    case 5: { /* NtGdiSetDIBColorTable */
        if (count && (!entries || !w32_probe_r(entries, bytes))) return 0;
        W32_FN(UINT, "gdi32", SetDIBColorTable, HDC, UINT, UINT, const void *);
        return fn ? (LONG)fn((HDC)handle, start, count, entries) : 0;
    }
    default:
        return 0;
    }
}

static WINAPI BOOL tt_NtGdiEllipse(HDC hdc, INT left, INT top, INT right, INT bottom)
{
    W32_FN(BOOL, "gdi32", Ellipse, HDC, INT, INT, INT, INT);
    return fn ? fn(hdc, left, top, right, bottom) : FALSE;
}

static WINAPI INT tt_NtGdiEndDoc(HDC hdc)
{
    W32_FN(INT, "gdi32", EndDoc, HDC);
    return fn ? fn(hdc) : -1;
}

static WINAPI INT tt_NtGdiEndPage(HDC hdc)
{
    W32_FN(INT, "gdi32", EndPage, HDC);
    return fn ? fn(hdc) : -1;
}

static WINAPI BOOL tt_NtGdiEndPath(HDC hdc)
{
    W32_FN(BOOL, "gdi32", EndPath, HDC);
    return fn ? fn(hdc) : FALSE;
}

struct w32_enum_fonts_ctx {
    W32_FONT_ENUM_ENTRY *buf;
    ULONG cap;
    ULONG count;
    bool fault;
};
static WINAPI INT w32_enum_fonts_cb(const void *lf, const void *tm, DWORD type, LPARAM lp)
{
    auto *ctx = (w32_enum_fonts_ctx *)lp;
    if (ctx->buf && ctx->count < ctx->cap) {
        W32_FONT_ENUM_ENTRY e{};
        e.type = type;
        if (lf) memcpy(&e.lf, lf, sizeof(W32_ENUMLOGFONTEXW));
        if (tm) memcpy(&e.tm, tm, sizeof(W32_NEWTEXTMETRICEXW));
        if (!tt_poke_copy(&ctx->buf[ctx->count], &e, sizeof(e))) {
            ctx->fault = true;
            return 0;
        }
    }
    ctx->count++;
    return 1;
}

static WINAPI TT_NOSP BOOL tt_NtGdiEnumFonts(HDC hdc, ULONG type, ULONG win32_compat, ULONG face_name_len,
    const WCHAR *face_name, ULONG charset, ULONG *count, void *buf)
{
    (void)type; (void)win32_compat;
    if (!count || !w32_probe_w(count, sizeof(ULONG))) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    ULONG in_bytes = 0;
    if (!tt_peek_copy(&in_bytes, count, sizeof in_bytes)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (buf && in_bytes && !w32_probe_w(buf, in_bytes)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    W32_FN2(DWORD, "gdi32", GetObjectType, HGDIOBJ);
    if (!p_GetObjectType || !w32_is_dc_type(p_GetObjectType(hdc))) {
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return FALSE;
    }
    W32_LOGFONTW lf{};
    lf.lfCharSet = (BYTE)charset;
    if (face_name_len) {
        if (!face_name || face_name_len > 32 || !w32_probe_r(face_name, (size_t)face_name_len * sizeof(WCHAR))) {
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            return FALSE;
        }
        size_t n = face_name_len < 32 ? face_name_len : 31;
        if (!tt_peek_copy(lf.lfFaceName, face_name, n * sizeof(WCHAR))) {
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            return FALSE;
        }
        lf.lfFaceName[n] = 0;
    }
    W32_FN(INT, "gdi32", EnumFontFamiliesExW, HDC, W32_LOGFONTW *, INT (WINAPI *)(const void *, const void *, DWORD, LPARAM), LPARAM, DWORD);
    if (!fn) return FALSE;
    w32_enum_fonts_ctx ctx{ (W32_FONT_ENUM_ENTRY *)buf, in_bytes / (ULONG)sizeof(W32_FONT_ENUM_ENTRY), 0, false };
    if (!fn(hdc, &lf, w32_enum_fonts_cb, (LPARAM)&ctx, 0)) {
        if (ctx.fault) tt_set_last_error(ERROR_NOACCESS);
        return FALSE;
    }
    if (ctx.fault) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    ULONG out_bytes = ctx.count * (ULONG)sizeof(W32_FONT_ENUM_ENTRY);
    if (!tt_poke_copy(count, &out_bytes, sizeof out_bytes)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    return buf ? (ctx.count <= ctx.cap ? TRUE : FALSE) : TRUE;
}

static WINAPI INT tt_NtGdiExcludeClipRect(HDC hdc, INT left, INT top, INT right, INT bottom)
{
    W32_FN(INT, "gdi32", ExcludeClipRect, HDC, INT, INT, INT, INT);
    return fn ? fn(hdc, left, top, right, bottom) : 0;
}

static WINAPI TT_NOSP HANDLE tt_NtGdiExtCreatePen(DWORD style, DWORD width, ULONG brush_style, ULONG color,
    ULONG_PTR client_hatch, ULONG_PTR hatch, DWORD style_count, const DWORD *style_bits,
    ULONG dib_size, BOOL old_style, HANDLE brush)
{
    (void)dib_size; (void)old_style; (void)brush;
    if (style_count > 16) { tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr; }
    if (style_count && (!style_bits || !w32_probe_r(style_bits, (size_t)style_count * sizeof(DWORD)))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return nullptr;
    }
    W32_LOGBRUSH lb{ brush_style, color, hatch ? hatch : client_hatch };
    W32_FN(HANDLE, "gdi32", ExtCreatePen, DWORD, DWORD, const W32_LOGBRUSH *, DWORD, const DWORD *);
    return fn ? fn(style, width, &lb, style_count, style_bits) : nullptr;
}

static WINAPI HANDLE tt_NtGdiExtCreateRegion(const W32_XFORM *xform, DWORD count, const void *data)
{
    if (xform && !w32_probe_r(xform, sizeof(*xform))) { tt_set_last_error(ERROR_NOACCESS); return nullptr; }
    if (!data || !count || !w32_probe_r(data, count)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr; }
    W32_FN(HANDLE, "gdi32", ExtCreateRegion, const W32_XFORM *, DWORD, const void *);
    return fn ? fn(xform, count, data) : nullptr;
}

static WINAPI INT tt_NtGdiExtEscape(HDC hdc, WCHAR *driver, INT driver_id, INT escape,
    INT input_size, const char *input, INT output_size, char *output)
{
    (void)driver; (void)driver_id;
    if (input_size > 0 && (!input || !w32_probe_r(input, (size_t)input_size))) return -1;
    if (output_size > 0 && (!output || !w32_probe_w(output, (size_t)output_size))) return -1;
    W32_FN(INT, "gdi32", ExtEscape, HDC, INT, INT, const char *, INT, char *);
    return fn ? fn(hdc, escape, input_size, input, output_size, output) : 0;
}

static WINAPI BOOL tt_NtGdiExtFloodFill(HDC hdc, INT x, INT y, DWORD color, UINT type)
{
    W32_FN(BOOL, "gdi32", ExtFloodFill, HDC, INT, INT, DWORD, UINT);
    return fn ? fn(hdc, x, y, color, type) : FALSE;
}

static WINAPI INT tt_NtGdiExtGetObjectW(HGDIOBJ handle, INT count, void *buffer)
{
    if (buffer && count > 0 && !w32_probe_w(buffer, (size_t)count)) {
        tt_set_last_error(ERROR_NOACCESS);
        return 0;
    }
    W32_FN(INT, "gdi32", GetObjectW, HGDIOBJ, INT, void *);
    return fn ? fn(handle, count, buffer) : 0;
}

static WINAPI INT tt_NtGdiExtSelectClipRgn(HDC hdc, HANDLE region, INT mode)
{
    W32_FN(INT, "gdi32", ExtSelectClipRgn, HDC, HANDLE, INT);
    return fn ? fn(hdc, region, mode) : 0;
}

static WINAPI BOOL tt_NtGdiExtTextOutW(HDC hdc, INT x, INT y, UINT flags, const W32_RECT *rect,
    const WCHAR *str, UINT count, const INT *dx, DWORD cp)
{
    (void)cp;
    if (rect && !w32_probe_r(rect, sizeof(*rect))) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    size_t sbytes = 0;
    if (count && (!str || !w32_mul_ok(count, sizeof(WCHAR), &sbytes) || !w32_probe_r(str, sbytes))) {
        tt_set_last_error(ERROR_NOACCESS);
        return FALSE;
    }
    size_t dbytes = 0;
    size_t dx_stride = (flags & 0x2000u /* ETO_PDY */) ? (2u * sizeof(INT)) : sizeof(INT);
    if (dx && count && (!w32_mul_ok(count, dx_stride, &dbytes) || !w32_probe_r(dx, dbytes))) {
        tt_set_last_error(ERROR_NOACCESS);
        return FALSE;
    }
    W32_FN(BOOL, "gdi32", ExtTextOutW, HDC, INT, INT, UINT, const W32_RECT *, const WCHAR *, UINT, const INT *);
    return fn ? fn(hdc, x, y, flags, rect, str, count, dx) : FALSE;
}

static WINAPI BOOL tt_NtGdiFillPath(HDC hdc)
{
    W32_FN(BOOL, "gdi32", FillPath, HDC);
    return fn ? fn(hdc) : FALSE;
}

static WINAPI BOOL tt_NtGdiFillRgn(HDC hdc, HANDLE hrgn, HANDLE hbrush)
{
    W32_FN(BOOL, "gdi32", FillRgn, HDC, HANDLE, HANDLE);
    return fn ? fn(hdc, hrgn, hbrush) : FALSE;
}

static WINAPI BOOL tt_NtGdiFlattenPath(HDC hdc)
{
    W32_FN(BOOL, "gdi32", FlattenPath, HDC);
    return fn ? fn(hdc) : FALSE;
}

static WINAPI BOOL tt_NtGdiFrameRgn(HDC hdc, HANDLE hrgn, HANDLE brush, INT width, INT height)
{
    W32_FN(BOOL, "gdi32", FrameRgn, HDC, HANDLE, HANDLE, INT, INT);
    return fn ? fn(hdc, hrgn, brush, width, height) : FALSE;
}

static WINAPI BOOL tt_NtGdiGetDCDword(HDC hdc, UINT method, DWORD *result)
{
    if (!result || !w32_probe_w(result, sizeof(DWORD))) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    W32_FN(DWORD, "gdi32", GetObjectType, HGDIOBJ);
    DWORD ot = fn ? fn(hdc) : 0;
    if (!w32_is_dc_type(ot)) return FALSE;
    DWORD val = 0;
    switch (method) {
    case 0: { W32_FN(INT, "gdi32", GetArcDirection, HDC); val = fn ? (DWORD)fn(hdc) : 1; break; }
    case 1: { W32_FN(DWORD, "gdi32", GetBkColor, HDC); val = fn ? fn(hdc) : 0xFFFFFFu; break; }
    case 2: { W32_FN(INT, "gdi32", GetBkMode, HDC); val = fn ? (DWORD)fn(hdc) : 2; break; }
    case 3: { W32_FN(DWORD, "gdi32", GetDCBrushColor, HDC); val = fn ? fn(hdc) : 0xFFFFFFu; break; }
    case 4: { W32_FN(DWORD, "gdi32", GetDCPenColor, HDC); val = fn ? fn(hdc) : 0u; break; }
    case 5: { W32_FN(INT, "gdi32", GetGraphicsMode, HDC); val = fn ? (DWORD)fn(hdc) : 1; break; }
    case 6: { W32_FN(DWORD, "gdi32", GetLayout, HDC); val = fn ? fn(hdc) : 0u; break; }
    case 7: { W32_FN(INT, "gdi32", GetPolyFillMode, HDC); val = fn ? (DWORD)fn(hdc) : 1; break; }
    case 8: { W32_FN(INT, "gdi32", GetROP2, HDC); val = fn ? (DWORD)fn(hdc) : 13; break; }
    case 9: { W32_FN(DWORD, "gdi32", GetTextColor, HDC); val = fn ? fn(hdc) : 0u; break; }
    case 10: val = (ot == W32_OBJ_MEMDC) ? 1u : 0u; break;
    case 11: val = 0u; break; /* NtGdiHasOpenGL */
    default: return FALSE;
    }
    if (!tt_poke_copy(result, &val, sizeof val)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    return TRUE;
}

static WINAPI BOOL tt_NtGdiGetAndSetDCDword(HDC hdc, UINT method, DWORD value, DWORD *result)
{
    if (result && !w32_probe_w(result, sizeof(DWORD))) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    W32_FN(DWORD, "gdi32", GetObjectType, HGDIOBJ);
    DWORD ot = fn ? fn(hdc) : 0;
    if (!w32_is_dc_type(ot)) return FALSE;
    DWORD prev = 0;
    switch (method) {
    case 8:   { W32_FN(INT, "gdi32", SetMapMode, HDC, INT); if (!fn) return FALSE; prev = (DWORD)fn(hdc, (INT)value); break; }
    case 100: { W32_FN(DWORD, "gdi32", SetBkColor, HDC, DWORD); if (!fn) return FALSE; prev = fn(hdc, value); break; }
    case 101: { W32_FN(INT, "gdi32", SetBkMode, HDC, INT); if (!fn) return FALSE; prev = (DWORD)fn(hdc, (INT)value); break; }
    case 102: { W32_FN(DWORD, "gdi32", SetTextColor, HDC, DWORD); if (!fn) return FALSE; prev = fn(hdc, value); break; }
    case 103: { W32_FN(DWORD, "gdi32", SetDCBrushColor, HDC, DWORD); if (!fn) return FALSE; prev = fn(hdc, value); break; }
    case 104: { W32_FN(DWORD, "gdi32", SetDCPenColor, HDC, DWORD); if (!fn) return FALSE; prev = fn(hdc, value); break; }
    case 105: { W32_FN(INT, "gdi32", SetGraphicsMode, HDC, INT); if (!fn) return FALSE; prev = (DWORD)fn(hdc, (INT)value); break; }
    case 106: { W32_FN(INT, "gdi32", SetROP2, HDC, INT); if (!fn) return FALSE; prev = (DWORD)fn(hdc, (INT)value); break; }
    case 107: { W32_FN(UINT, "gdi32", SetTextAlign, HDC, UINT); if (!fn) return FALSE; prev = fn(hdc, value); break; }
    default:  return FALSE;
    }
    if (result && !tt_poke_copy(result, &prev, sizeof prev)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    return TRUE;
}

static WINAPI BOOL tt_NtGdiGetCharABCWidthsW(HDC hdc, UINT first, UINT last, WCHAR *chars, ULONG flags, void *buffer)
{
    if (!buffer) return FALSE;
    bool by_idx = (flags & 0x02u /* NTGDI_GETCHARABCWIDTHS_INDICES */) != 0;
    UINT count = 0;
    if (chars || by_idx) {
        count = last;
    } else if (last >= first) {
        uint64_t diff = (uint64_t)last - (uint64_t)first + 1u;
        if (diff > 0xFFFFFFFFu) return FALSE;
        count = (UINT)diff;
    }
    if (!count) return FALSE;
    size_t elem = (flags & 0x01u) ? sizeof(W32_ABC) : sizeof(W32_ABCFLOAT);
    size_t bytes = 0;
    if (!w32_mul_ok(count, elem, &bytes) || !w32_probe_w(buffer, bytes)) {
        tt_set_last_error(ERROR_NOACCESS);
        return FALSE;
    }
    if (chars) {
        size_t cb = 0;
        if (!w32_mul_ok(count, sizeof(WCHAR), &cb) || !w32_probe_r(chars, cb)) {
            tt_set_last_error(ERROR_NOACCESS);
            return FALSE;
        }
    }
    if (flags & 0x02u /* NTGDI_GETCHARABCWIDTHS_INDICES */) {
        W32_FN(BOOL, "gdi32", GetCharABCWidthsI, HDC, UINT, UINT, WORD *, void *);
        return fn ? fn(hdc, first, count, (WORD *)chars, buffer) : FALSE;
    }
    if (flags & 0x01u /* NTGDI_GETCHARABCWIDTHS_INT */) {
        W32_FN(BOOL, "gdi32", GetCharABCWidthsW, HDC, UINT, UINT, W32_ABC *);
        if (!fn) return FALSE;
        if (!chars) return fn(hdc, first, last, (W32_ABC *)buffer);
        auto *out = (W32_ABC *)buffer;
        for (UINT i = 0; i < count; i++) {
            WCHAR ch = 0;
            W32_ABC tmp = {};
            if (!tt_peek_copy(&ch, &chars[i], sizeof ch)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
            if (!fn(hdc, ch, ch, &tmp)) return FALSE;
            if (!tt_poke_copy(&out[i], &tmp, sizeof tmp)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
        }
        return TRUE;
    }
    W32_FN(BOOL, "gdi32", GetCharABCWidthsFloatW, HDC, UINT, UINT, W32_ABCFLOAT *);
    if (!fn) return FALSE;
    if (!chars) return fn(hdc, first, last, (W32_ABCFLOAT *)buffer);
    auto *out = (W32_ABCFLOAT *)buffer;
    for (UINT i = 0; i < count; i++) {
        WCHAR ch = 0;
        W32_ABCFLOAT tmp = {};
        if (!tt_peek_copy(&ch, &chars[i], sizeof ch)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
        if (!fn(hdc, ch, ch, &tmp)) return FALSE;
        if (!tt_poke_copy(&out[i], &tmp, sizeof tmp)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    }
    return TRUE;
}

static WINAPI BOOL tt_NtGdiGetCharWidthW(HDC hdc, UINT first_char, UINT last_char, WCHAR *chars, ULONG flags, void *buffer)
{
    if (!buffer) return FALSE;
    bool by_idx = (flags & 0x08u /* NTGDI_GETCHARWIDTH_INDICES */) != 0;
    UINT count = 0;
    if (chars || by_idx) {
        count = last_char;
    } else if (last_char >= first_char) {
        uint64_t diff = (uint64_t)last_char - (uint64_t)first_char + 1u;
        if (diff > 0xFFFFFFFFu) return FALSE;
        count = (UINT)diff;
    }
    if (!count) return FALSE;
    size_t bytes = 0;
    if (!w32_mul_ok(count, sizeof(INT), &bytes) || !w32_probe_w(buffer, bytes)) {
        tt_set_last_error(ERROR_NOACCESS);
        return FALSE;
    }
    if (chars) {
        size_t cb = 0;
        if (!w32_mul_ok(count, sizeof(WCHAR), &cb) || !w32_probe_r(chars, cb)) {
            tt_set_last_error(ERROR_NOACCESS);
            return FALSE;
        }
    }
    if (flags & 0x08u /* NTGDI_GETCHARWIDTH_INDICES */) {
        W32_FN(BOOL, "gdi32", GetCharWidthI, HDC, UINT, UINT, WORD *, INT *);
        return fn ? fn(hdc, first_char, count, (WORD *)chars, (INT *)buffer) : FALSE;
    }
    if (flags & 0x02u /* NTGDI_GETCHARWIDTH_INT */) {
        W32_FN(BOOL, "gdi32", GetCharWidth32W, HDC, UINT, UINT, INT *);
        if (!fn) return FALSE;
        if (!chars) return fn(hdc, first_char, last_char, (INT *)buffer);
        auto *out = (INT *)buffer;
        for (UINT i = 0; i < count; i++) {
            WCHAR ch = 0;
            INT tmp = 0;
            if (!tt_peek_copy(&ch, &chars[i], sizeof ch)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
            if (!fn(hdc, ch, ch, &tmp)) return FALSE;
            if (!tt_poke_copy(&out[i], &tmp, sizeof tmp)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
        }
        return TRUE;
    }
    W32_FN(BOOL, "gdi32", GetCharWidthFloatW, HDC, UINT, UINT, float *);
    if (!fn) return FALSE;
    if (!chars) return fn(hdc, first_char, last_char, (float *)buffer);
    auto *out = (float *)buffer;
    for (UINT i = 0; i < count; i++) {
        WCHAR ch = 0;
        float tmp = 0.0f;
        if (!tt_peek_copy(&ch, &chars[i], sizeof ch)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
        if (!fn(hdc, ch, ch, &tmp)) return FALSE;
        if (!tt_poke_copy(&out[i], &tmp, sizeof tmp)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    }
    return TRUE;
}

static WINAPI HANDLE tt_NtGdiGetDCObject(HDC hdc, UINT type)
{
    UINT obj_type = type;
    switch (type) {
    case W32_NTGDI_OBJ_PEN:    obj_type = W32_OBJ_PEN; break;
    case W32_NTGDI_OBJ_EXTPEN: obj_type = W32_OBJ_PEN; break;
    case W32_NTGDI_OBJ_BRUSH:  obj_type = W32_OBJ_BRUSH; break;
    case W32_NTGDI_OBJ_PAL:    obj_type = W32_OBJ_PAL; break;
    case W32_NTGDI_OBJ_FONT:   obj_type = W32_OBJ_FONT; break;
    case W32_NTGDI_OBJ_SURF:       obj_type = W32_OBJ_BITMAP; break;
    case W32_NTGDI_OBJ_COLORSPACE: obj_type = W32_OBJ_COLORSPACE; break;
    default: break;
    }
    W32_FN(HANDLE, "gdi32", GetCurrentObject, HDC, UINT);
    return fn ? fn(hdc, obj_type) : nullptr;
}

static WINAPI BOOL tt_NtGdiGetDCPoint(HDC hdc, UINT method, W32_POINT *result)
{
    if (!result || !w32_probe_w(result, sizeof(*result))) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    switch (method) {
    case 0: { W32_FN(BOOL, "gdi32", GetBrushOrgEx, HDC, W32_POINT *); return fn ? fn(hdc, result) : FALSE; }
    case 1: { W32_FN(BOOL, "gdi32", GetCurrentPositionEx, HDC, W32_POINT *); return fn ? fn(hdc, result) : FALSE; }
    case 2: { W32_FN(BOOL, "gdi32", GetDCOrgEx, HDC, W32_POINT *); return fn ? fn(hdc, result) : FALSE; }
    default: return FALSE;
    }
}

static WINAPI INT tt_NtGdiGetDIBitsInternal(HDC hdc, HANDLE hbitmap, UINT startscan, UINT lines,
    void *bits, void *info, UINT coloruse, UINT max_bits, UINT max_info)
{
    if (!w32_probe_dib_info(info, max_info, true)) return 0;
    if (bits && !w32_probe_w(bits, max_bits ? max_bits : 1)) { tt_set_last_error(ERROR_NOACCESS); return 0; }
    W32_FN(INT, "gdi32", GetDIBits, HDC, HANDLE, UINT, UINT, void *, void *, UINT);
    return fn ? fn(hdc, hbitmap, startscan, lines, bits, info, coloruse) : 0;
}

static WINAPI TT_NOSP BOOL tt_NtGdiGetFontFileData(DWORD instance_id, DWORD file_index, uint64_t *offset, void *buff, SIZE_T buff_size)
{
    uint64_t off = 0;
    if (!offset || !w32_read_val(offset, &off)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (buff_size > 0xFFFFFFFFu) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    /* gdi32!GetFontFileData checks the file range before probing buff (ERROR_INVALID_PARAMETER vs ERROR_NOACCESS). */
    W32_FN(BOOL, "gdi32", GetFontFileData, DWORD, DWORD, uint64_t, void *, SIZE_T);
    return fn ? fn(instance_id, file_index, off, buff, buff_size) : FALSE;
}

static WINAPI DWORD tt_NtGdiGetGlyphOutline(HDC hdc, UINT ch, UINT format, void *metrics,
    DWORD size, void *buffer, const void *mat2, BOOL ignore_rotation)
{
    (void)ignore_rotation;
    if (metrics && !w32_probe_w(metrics, 20)) return (DWORD)-1;
    if (mat2 && !w32_probe_r(mat2, 16)) return (DWORD)-1;
    if (buffer && size && !w32_probe_w(buffer, size)) return (DWORD)-1;
    W32_FN(DWORD, "gdi32", GetGlyphOutlineW, HDC, UINT, UINT, void *, DWORD, void *, const void *);
    return fn ? fn(hdc, ch, format, metrics, size, buffer, mat2) : (DWORD)-1;
}

static WINAPI UINT tt_NtGdiGetOutlineTextMetricsInternalW(HDC hdc, UINT cbData, void *otm, ULONG opts)
{
    (void)opts;
    if (otm && cbData && !w32_probe_w(otm, cbData)) { tt_set_last_error(ERROR_NOACCESS); return 0; }
    W32_FN(UINT, "gdi32", GetOutlineTextMetricsW, HDC, UINT, void *);
    return fn ? fn(hdc, cbData, otm) : 0;
}

static WINAPI BOOL tt_NtGdiGetTextExtentExW(HDC hdc, const WCHAR *str, INT count, INT max_ext,
    INT *nfit, INT *dxs, W32_SIZE *size, UINT flags)
{
    if (count < 0) return FALSE;
    size_t sb = 0;
    if (count && (!str || !w32_mul_ok((size_t)count, sizeof(WCHAR), &sb) || !w32_probe_r(str, sb))) return FALSE;
    if (nfit && !w32_probe_w(nfit, sizeof(INT))) return FALSE;
    size_t db = 0;
    if (dxs && count && (!w32_mul_ok((size_t)count, sizeof(INT), &db) || !w32_probe_w(dxs, db))) return FALSE;
    if (!size || !w32_probe_w(size, sizeof(*size))) return FALSE;
    if (flags & 1u /* glyph indices */) {
        W32_FN(BOOL, "gdi32", GetTextExtentExPointI, HDC, const WORD *, INT, INT, INT *, INT *, W32_SIZE *);
        return fn ? fn(hdc, (const WORD *)str, count, max_ext, nfit, dxs, size) : FALSE;
    }
    W32_FN(BOOL, "gdi32", GetTextExtentExPointW, HDC, const WCHAR *, INT, INT, INT *, INT *, W32_SIZE *);
    return fn ? fn(hdc, str, count, max_ext, nfit, dxs, size) : FALSE;
}

static WINAPI INT tt_NtGdiGetTextFaceW(HDC hdc, INT count, WCHAR *name, BOOL alias_name)
{
    (void)alias_name;
    if (name && count > 0) {
        size_t bytes = 0;
        if (!w32_mul_ok((size_t)count, sizeof(WCHAR), &bytes) || !w32_probe_w(name, bytes)) {
            tt_set_last_error(ERROR_NOACCESS);
            return 0;
        }
    }
    W32_FN(INT, "gdi32", GetTextFaceW, HDC, INT, WCHAR *);
    return fn ? fn(hdc, count, name) : 0;
}

static WINAPI BOOL tt_NtGdiGetTextMetricsW(HDC hdc, W32_TEXTMETRICW *metrics, ULONG flags)
{
    (void)flags;
    if (!metrics || !w32_probe_w(metrics, sizeof(*metrics))) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    W32_FN(BOOL, "gdi32", GetTextMetricsW, HDC, W32_TEXTMETRICW *);
    return fn ? fn(hdc, metrics) : FALSE;
}

static WINAPI BOOL tt_NtGdiGradientFill(HDC hdc, void *vert_array, ULONG nvert, void *grad_array, ULONG ngrad, ULONG mode)
{
    size_t vb = 0, gb = 0;
    if (nvert && (!vert_array || !w32_mul_ok(nvert, 16, &vb) || !w32_probe_r(vert_array, vb))) return FALSE;
    size_t gelem = (mode == 2 /* GRADIENT_FILL_TRIANGLE */) ? 12u : 8u;
    if (ngrad && (!grad_array || !w32_mul_ok(ngrad, gelem, &gb) || !w32_probe_r(grad_array, gb))) return FALSE;
    W32_FN(BOOL, "gdi32", GdiGradientFill, HDC, void *, ULONG, void *, ULONG, ULONG);
    return fn ? fn(hdc, vert_array, nvert, grad_array, ngrad, mode) : FALSE;
}

static WINAPI HANDLE tt_NtGdiHfontCreate(const void *logfont, ULONG size, ULONG type, ULONG flags, void *data)
{
    (void)type; (void)flags; (void)data;
    if (!logfont) return nullptr;
    if (size != sizeof(W32_LOGFONTW) && size != sizeof(W32_ENUMLOGFONTEXW) && size != 420u /* ENUMLOGFONTEXDVW */) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return nullptr;
    }
    if (!w32_probe_r(logfont, size)) { tt_set_last_error(ERROR_NOACCESS); return nullptr; }
    W32_FN(HANDLE, "gdi32", CreateFontIndirectW, const W32_LOGFONTW *);
    return fn ? fn((const W32_LOGFONTW *)logfont) : nullptr;
}

static WINAPI BOOL tt_NtGdiIcmBrushInfo(HDC hdc, HANDLE handle, void *info, void *bits,
    ULONG *bits_size, UINT *usage, BOOL *unk, UINT mode)
{
    (void)hdc;
    if (!handle || !info || !bits_size || !w32_probe_w(bits_size, sizeof(ULONG))) return FALSE;
    if (usage && !w32_probe_w(usage, sizeof(UINT))) return FALSE;
    if (unk && !w32_probe_w(unk, sizeof(BOOL))) return FALSE;
    W32_FN(DWORD, "gdi32", GetObjectType, HGDIOBJ);
    if (!fn || fn(handle) != W32_OBJ_BRUSH) return FALSE;
    if (mode != 0 /* IcmQueryBrush */) return FALSE;
    w32_dib_brush_info entry{};
    bool found = false, oom = false;
    pthread_mutex_lock(&w32_state_lock);
    auto it = w32_dib_brushes.find((uintptr_t)handle);
    if (it != w32_dib_brushes.end()) {
        found = true;
        entry.usage = it->second.usage;
        if (!entry.info_bytes.append(it->second.info_bytes.data(), it->second.info_bytes.size()) ||
            !entry.bits_bytes.append(it->second.bits_bytes.data(), it->second.bits_bytes.size()))
            oom = true;
    }
    pthread_mutex_unlock(&w32_state_lock);
    if (oom) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    if (!found || !entry.info_bytes.size()) return FALSE;
    if (!w32_probe_w(info, entry.info_bytes.size()) ||
        !tt_poke_copy(info, entry.info_bytes.data(), entry.info_bytes.size())) {
        tt_set_last_error(ERROR_NOACCESS);
        return FALSE;
    }
    if (usage && !tt_poke_copy(usage, &entry.usage, sizeof entry.usage)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    BOOL f_unk = FALSE;
    if (unk && !tt_poke_copy(unk, &f_unk, sizeof f_unk)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    ULONG req_bits = (ULONG)entry.bits_bytes.size();
    if (!bits) {
        if (!tt_poke_copy(bits_size, &req_bits, sizeof req_bits)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
        return TRUE;
    }
    ULONG cur_bits = 0;
    if (!tt_peek_copy(&cur_bits, bits_size, sizeof cur_bits)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    if (cur_bits < req_bits) {
        if (!tt_poke_copy(bits_size, &req_bits, sizeof req_bits)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
        return FALSE;
    }
    if (req_bits && (!w32_probe_w(bits, req_bits) || !tt_poke_copy(bits, entry.bits_bytes.data(), req_bits))) {
        tt_set_last_error(ERROR_NOACCESS);
        return FALSE;
    }
    if (!tt_poke_copy(bits_size, &req_bits, sizeof req_bits)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    return TRUE;
}

static WINAPI INT tt_NtGdiIntersectClipRect(HDC hdc, INT left, INT top, INT right, INT bottom)
{
    W32_FN(INT, "gdi32", IntersectClipRect, HDC, INT, INT, INT, INT);
    return fn ? fn(hdc, left, top, right, bottom) : 0;
}

static WINAPI BOOL tt_NtGdiInvertRgn(HDC hdc, HANDLE hrgn)
{
    W32_FN(BOOL, "gdi32", InvertRgn, HDC, HANDLE);
    return fn ? fn(hdc, hrgn) : FALSE;
}

static bool w32_read_sfnt_names(const WCHAR *nt_path, size_t wlen, std::string &fam, std::string &full, std::string &style)
{
    const WCHAR *p = nt_path;
    size_t n = wlen;
    while (n > 0 && p[n - 1] == 0) n--;
    if (n >= 4 && p[0] == '\\' && (p[1] == '?' || p[1] == '\\') && p[2] == '?' && p[3] == '\\') { p += 4; n -= 4; }
    std::u16string wp;
    if (!tt::try_str_reserve(wp, n)) return false;
    if (n) wp.assign((const char16_t *)p, n);
    tt::U8 u8((const WCHAR *)wp.c_str());
    if (!u8.c_str()) return false;
    char *up = tt_win_to_unix(u8.c_str());
    int fd = -1;
    if (up) {
        do { fd = open(up, O_RDONLY | O_CLOEXEC | O_NONBLOCK); } while (fd < 0 && errno == EINTR);
    }
    free(up);
    if (fd < 0) return false;
    struct stat st{};
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size < 12) {
        close(fd);
        return false;
    }
    uint64_t fsize = (uint64_t)st.st_size;
    FILE *fp = fdopen(fd, "rb");
    if (!fp) { close(fd); return false; }
    uint8_t hdr[12];
    if (fread(hdr, 1, 12, fp) != 12) { fclose(fp); return false; }
    uint32_t sfnt = tt_rd32_be(hdr);
    uint64_t font_off = 0;
    if (sfnt == 0x74746366u /* 'ttcf' */) {
        uint32_t nf = tt_rd32_be(hdr + 8);
        uint8_t offb[4];
        if (!nf || fread(offb, 1, 4, fp) != 4) { fclose(fp); return false; }
        font_off = tt_rd32_be(offb);
        if (font_off > fsize || fsize - font_off < 12 || fseeko(fp, (off_t)font_off, SEEK_SET) != 0 || fread(hdr, 1, 12, fp) != 12) {
            fclose(fp);
            return false;
        }
        sfnt = tt_rd32_be(hdr);
    }
    if (sfnt != 0x00010000u && sfnt != 0x4F54544Fu /* 'OTTO' */ && sfnt != 0x74727565u /* 'true' */) {
        fclose(fp);
        return false;
    }
    uint16_t ntables = tt_rd16_be(hdr + 4);
    uint32_t name_off = 0, name_len = 0;
    for (uint16_t i = 0; i < ntables; i++) {
        uint8_t rec[16];
        if (fread(rec, 1, 16, fp) != 16) break;
        if (tt_rd32_be(rec) == 0x6E616D65u /* 'name' */) {
            name_off = tt_rd32_be(rec + 8);
            name_len = tt_rd32_be(rec + 12);
            break;
        }
    }
    uint8_t nhdr[6];
    if (name_len < 6 || (uint64_t)name_off > fsize || name_len > fsize - name_off ||
        (uint64_t)name_off > (uint64_t)std::numeric_limits<off_t>::max() ||
        fseeko(fp, (off_t)name_off, SEEK_SET) != 0 || fread(nhdr, 1, 6, fp) != 6) {
        fclose(fp);
        return false;
    }
    uint16_t count = tt_rd16_be(nhdr + 2);
    uint16_t str_off = tt_rd16_be(nhdr + 4);
    size_t max_recs = (size_t)((name_len - 6u) / 12u);
    if (count > max_recs) count = (uint16_t)max_recs;
    size_t rec_bytes = (size_t)count * 12u;
    uint8_t *recs = rec_bytes ? (uint8_t *)malloc(rec_bytes) : nullptr;
    if (rec_bytes && (!recs || fread(recs, 1, rec_bytes, fp) != rec_bytes)) {
        free(recs);
        fclose(fp);
        return false;
    }
    int best_prio[3] = { 0, 0, 0 };   /* 0=fam(id1), 1=full(id4), 2=style(id2) */
    std::string *dsts[3] = { &fam, &full, &style };
    uint8_t *sbuf = nullptr;
    size_t scap = 0;
    for (uint16_t i = 0; i < count; i++) {
        const uint8_t *r = recs + (size_t)i * 12u;
        uint16_t plat = tt_rd16_be(r);
        uint16_t lang = tt_rd16_be(r + 4);
        uint16_t nid = tt_rd16_be(r + 6);
        uint16_t slen = tt_rd16_be(r + 8);
        uint16_t soff = tt_rd16_be(r + 10);
        int slot = (nid == 1) ? 0 : (nid == 4) ? 1 : (nid == 2) ? 2 : -1;
        if (slot < 0 || !slen) continue;
        int prio = (plat == 3) ? ((lang == 0x0409) ? 4 : 3) : (plat == 1) ? ((lang == 0) ? 2 : 1) : 0;
        if (prio <= best_prio[slot]) continue;
        uint64_t abs_off = (uint64_t)str_off + (uint64_t)soff;
        if (abs_off > name_len || slen > name_len - abs_off) continue;
        uint64_t file_off = (uint64_t)name_off + abs_off;
        if (file_off > (uint64_t)std::numeric_limits<off_t>::max()) continue;
        if (slen > scap) {
            uint8_t *nb = (uint8_t *)realloc(sbuf, slen);
            if (!nb) continue;
            sbuf = nb;
            scap = slen;
        }
        if (fseeko(fp, (off_t)file_off, SEEK_SET) != 0 || fread(sbuf, 1, slen, fp) != slen) continue;
        std::string val;
        if (plat == 3) {
            for (size_t k = 0; k + 1 < slen; k += 2) {
                uint16_t ch = tt_rd16_be(sbuf + k);
                if (ch) val.push_back(ch < 0x80 ? (char)ch : '?');
            }
        } else {
            for (size_t k = 0; k < slen; k++) {
                uint8_t ch = sbuf[k];
                if (ch) val.push_back(ch < 0x80 ? (char)ch : '?');
            }
        }
        if (!val.empty()) {
            best_prio[slot] = prio;
            *dsts[slot] = std::move(val);
        }
    }
    free(sbuf);
    free(recs);
    fclose(fp);
    return !fam.empty();
}

static WINAPI ULONG tt_NtGdiMakeFontDir(DWORD embed, BYTE *buffer, UINT size, const WCHAR *path, UINT len)
{
    if (!buffer || size < sizeof(W32_FONTDIR) || !w32_probe_w(buffer, size)) return 0;
    if (!path || len <= sizeof(WCHAR) || (len & 1u) ||
        len > W32_MAX_FONT_PATH_CHARS * sizeof(WCHAR) || !w32_probe_r(path, len)) return 0;
    size_t wlen = len / sizeof(WCHAR);
    std::u16string path_copy;
    if (!tt::try_str_reset_resize(path_copy, wlen)) return 0;
    if (!tt_probe_peek_copy(path_copy.data(), path, len)) return 0;
    if (path_copy.back() != 0) return 0;
    const WCHAR *lpath = (const WCHAR *)path_copy.data();
    W32_FN(INT, "gdi32", AddFontResourceExW, const WCHAR *, DWORD, void *);
    W32_FN2(BOOL, "gdi32", RemoveFontResourceExW, const WCHAR *, DWORD, void *);
    if (!fn || !fn(lpath, 0x10 /* FR_PRIVATE */, nullptr)) return 0;
    W32_FONTDIR fd{};
    fd.num_of_resources = 1;
    fd.dfVersion = 0x200;
    fd.dfSize = (DWORD)offsetof(W32_FONTDIR, szFaceName[31]);
    memcpy(fd.dfCopyright, "Microsoft Corp.", 16);
    fd.dfType = (WORD)(0x4003u | (embed ? 0x80u : 0u));
    fd.dfPoints = 100;
    fd.dfVertRes = 72;
    fd.dfHorizRes = 72;
    fd.dfWeight = 400;
    fd.dfFace = (DWORD)offsetof(W32_FONTDIR, szFaceName);
    std::string fam, full, style;
    if (!w32_read_sfnt_names(lpath, wlen, fam, full, style)) {
        const WCHAR *base = lpath;
        const WCHAR *end = lpath + wlen;
        for (size_t i = 0; i + 1 < wlen; i++) if (lpath[i] == '\\' || lpath[i] == '/') base = lpath + i + 1;
        for (size_t fi = 0; base + fi < end && base[fi] && base[fi] != '.' && fam.size() < sizeof(fd.szFaceName); fi++)
            fam.push_back((char)(base[fi] < 0x80 ? base[fi] : '?'));
    }
    if (full.empty()) full = fam;
    if (style.empty()) style = "Regular";
    size_t pos = 0;
    auto put_str = [&](const std::string &s) {
        size_t avail = pos < sizeof(fd.szFaceName) ? sizeof(fd.szFaceName) - pos : 0;
        if (!avail) return;
        size_t n = std::min(s.size(), avail - 1);
        if (n) memcpy(fd.szFaceName + pos, s.data(), n);
        fd.szFaceName[pos + n] = 0;
        pos += n + 1;
    };
    put_str(fam);
    put_str(full);
    put_str(style);
    bool poked = tt_probe_poke_copy(buffer, &fd, sizeof(fd));
    if (p_RemoveFontResourceExW) p_RemoveFontResourceExW(lpath, 0x10, nullptr);
    return poked ? (ULONG)(offsetof(W32_FONTDIR, szFaceName) + pos) : 0;
}

static WINAPI BOOL tt_NtGdiMaskBlt(HDC hdc, INT x_dst, INT y_dst, INT width_dst, INT height_dst,
    HDC hdc_src, INT x_src, INT y_src, HANDLE mask, INT x_mask, INT y_mask, DWORD rop, DWORD bk_color)
{
    (void)bk_color;
    W32_FN(BOOL, "gdi32", MaskBlt, HDC, INT, INT, INT, INT, HDC, INT, INT, HANDLE, INT, INT, DWORD);
    return fn ? fn(hdc, x_dst, y_dst, width_dst, height_dst, hdc_src, x_src, y_src, mask, x_mask, y_mask, rop) : FALSE;
}

static WINAPI BOOL tt_NtGdiModifyWorldTransform(HDC hdc, const W32_XFORM *xform, DWORD mode)
{
    if (xform && !w32_probe_r(xform, sizeof(*xform))) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    if (mode == 4 /* MWT_SET */) {
        if (!xform) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
        W32_FN(BOOL, "gdi32", SetWorldTransform, HDC, const W32_XFORM *);
        return fn ? fn(hdc, xform) : FALSE;
    }
    W32_FN(BOOL, "gdi32", ModifyWorldTransform, HDC, const W32_XFORM *, DWORD);
    return fn ? fn(hdc, xform, mode) : FALSE;
}

static WINAPI BOOL tt_NtGdiMoveTo(HDC hdc, INT x, INT y, W32_POINT *pt)
{
    if (pt && !w32_probe_w(pt, sizeof(*pt))) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    W32_FN(BOOL, "gdi32", MoveToEx, HDC, INT, INT, W32_POINT *);
    return fn ? fn(hdc, x, y, pt) : FALSE;
}

static WINAPI INT tt_NtGdiOffsetClipRgn(HDC hdc, INT x, INT y)
{
    W32_FN(INT, "gdi32", OffsetClipRgn, HDC, INT, INT);
    return fn ? fn(hdc, x, y) : 0;
}

static WINAPI HDC tt_NtGdiOpenDCW(UNICODE_STRING *device, const void *devmode, UNICODE_STRING *output,
    ULONG type, BOOL is_display, HANDLE hspool, void *driver_info, void *pdev W32_X86_MORE(ULONG))
{
    (void)type; (void)hspool; (void)driver_info; (void)pdev;
    std::u16string dev_buf, out_buf;
    const WCHAR *dev_w = nullptr, *out_w = nullptr;
    if (!w32_probe_us(device, false, dev_buf, &dev_w)) return nullptr;
    if (!w32_probe_us(output, false, out_buf, &out_w)) return nullptr;
    if (!w32_probe_devmode_r(devmode)) return nullptr;
    static const WCHAR disp_name[] = { 'D','I','S','P','L','A','Y',0 };
    const WCHAR *drv = (is_display && (!dev_w || !*dev_w)) ? disp_name : dev_w;
    W32_FN(HDC, "gdi32", CreateDCW, const WCHAR *, const WCHAR *, const WCHAR *, const void *);
    return fn ? fn(drv, dev_w, out_w, devmode) : nullptr;
}

static WINAPI BOOL tt_NtGdiPlgBlt(HDC hdc, const W32_POINT *point, HDC hdc_src, INT x_src, INT y_src,
    INT width, INT height, HANDLE mask, INT x_mask, INT y_mask, DWORD bk_color)
{
    (void)bk_color;
    if (!point || !w32_probe_r(point, 3 * sizeof(W32_POINT))) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    W32_FN(BOOL, "gdi32", PlgBlt, HDC, const W32_POINT *, HDC, INT, INT, INT, INT, HANDLE, INT, INT);
    return fn ? fn(hdc, point, hdc_src, x_src, y_src, width, height, mask, x_mask, y_mask) : FALSE;
}

static WINAPI BOOL tt_NtGdiPolyDraw(HDC hdc, const W32_POINT *points, const BYTE *types, DWORD count)
{
    size_t pb = 0;
    if (count && (!points || !types || !w32_mul_ok(count, sizeof(W32_POINT), &pb) ||
                  !w32_probe_r(points, pb) || !w32_probe_r(types, count))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    W32_FN(BOOL, "gdi32", PolyDraw, HDC, const W32_POINT *, const BYTE *, INT);
    return fn ? fn(hdc, points, types, (INT)count) : FALSE;
}

static WINAPI ULONG tt_NtGdiPolyPolyDraw(HDC hdc, const W32_POINT *points, const ULONG *counts, DWORD count, UINT function)
{
    if (!points || !counts || !count || function < 1 || function > 6) return 0;
    size_t cb = 0;
    if (!w32_mul_ok(count, sizeof(ULONG), &cb) || !w32_probe_r(counts, cb)) return 0;
    if (function == 3 || function == 4 || function == 5) {
        ULONG c0 = 0;
        if (!w32_read_val(counts, &c0)) return 0;
        size_t pb = 0;
        if (!w32_mul_ok(c0, sizeof(W32_POINT), &pb) || !w32_probe_r(points, pb)) {
            tt_set_last_error(ERROR_NOACCESS);
            return 0;
        }
        switch (function) {
        case 3: { /* NtGdiPolyBezier */
            W32_FN(BOOL, "gdi32", PolyBezier, HDC, const W32_POINT *, DWORD);
            return fn ? (ULONG)fn(hdc, points, c0) : 0;
        }
        case 4: { /* NtGdiPolyBezierTo */
            W32_FN(BOOL, "gdi32", PolyBezierTo, HDC, const W32_POINT *, DWORD);
            return fn ? (ULONG)fn(hdc, points, c0) : 0;
        }
        default: { /* 5: NtGdiPolylineTo */
            W32_FN(BOOL, "gdi32", PolylineTo, HDC, const W32_POINT *, DWORD);
            return fn ? (ULONG)fn(hdc, points, c0) : 0;
        }
        }
    }
    bool signed_counts = (function == 1 || function == 6);
    if (signed_counts && (INT)count < 0) return 0;
    /* Snapshot guest counts[] once so a racing thread cannot grow vertex counts after probing points[] */
    tt::guest_array<ULONG, 64> snap(count);
    if (!snap.p) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return 0; }
    if (!snap.read(counts, count)) { tt_set_last_error(ERROR_NOACCESS); return 0; }
    size_t total_pts = 0;
    for (DWORD i = 0; i < count; i++) {
        ULONG c = snap.p[i];
        if (signed_counts && (INT)c < 0) return 0;
        if (c > SIZE_MAX - total_pts) return 0;
        total_pts += c;
    }
    size_t pb = 0;
    if (!w32_mul_ok(total_pts, sizeof(W32_POINT), &pb) || !w32_probe_r(points, pb)) {
        tt_set_last_error(ERROR_NOACCESS);
        return 0;
    }
    switch (function) {
    case 1: { /* NtGdiPolyPolygon */
        W32_FN(BOOL, "gdi32", PolyPolygon, HDC, const W32_POINT *, const INT *, INT);
        return fn ? (ULONG)fn(hdc, points, (const INT *)snap.p, (INT)count) : 0;
    }
    case 2: { /* NtGdiPolyPolyline */
        W32_FN(BOOL, "gdi32", PolyPolyline, HDC, const W32_POINT *, const DWORD *, DWORD);
        return fn ? (ULONG)fn(hdc, points, snap.p, count) : 0;
    }
    default: { /* 6: NtGdiPolyPolygonRgn */
        W32_FN(HANDLE, "gdi32", CreatePolyPolygonRgn, const W32_POINT *, const INT *, INT, INT);
        return fn ? (ULONG)(uintptr_t)fn(points, (const INT *)snap.p, (INT)count, (INT)(uintptr_t)hdc) : 0;
    }
    }
}

static WINAPI BOOL tt_NtGdiRectangle(HDC hdc, INT left, INT top, INT right, INT bottom)
{
    W32_FN(BOOL, "gdi32", Rectangle, HDC, INT, INT, INT, INT);
    return fn ? fn(hdc, left, top, right, bottom) : FALSE;
}

static WINAPI BOOL tt_NtGdiRemoveFontResourceW(const WCHAR *str, ULONG size, ULONG files, DWORD flags, DWORD tid, void *dv)
{
    (void)files; (void)tid;
    if (!str || !size || size > W32_MAX_FONT_PATH_CHARS) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    tt::guest_array<WCHAR, 512> path((size_t)size + 1u);
    if (!path.p) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    if (!w32_probe_r(str, (size_t)size * sizeof(WCHAR)) || !path.read(str, size)) {
        tt_set_last_error(ERROR_NOACCESS);
        return FALSE;
    }
    size_t len = size;
    while (len && path.p[len - 1] == 0) len--;
    path.p[len] = 0;
    if (flags) {
        W32_FN(BOOL, "gdi32", RemoveFontResourceExW, const WCHAR *, DWORD, void *);
        return fn ? fn(path.p, flags, dv) : FALSE;
    }
    W32_FN(BOOL, "gdi32", RemoveFontResourceW, const WCHAR *);
    return fn ? fn(path.p) : FALSE;
}

static WINAPI BOOL tt_NtGdiResetDC(HDC hdc, const void *devmode, BOOL *banding, void *driver_info, void *dev)
{
    (void)driver_info; (void)dev;
    if (!w32_probe_devmode_r(devmode)) return FALSE;
    if (banding && !w32_probe_w(banding, sizeof(BOOL))) return FALSE;
    W32_FN(HDC, "gdi32", ResetDCW, HDC, const void *);
    if (!fn || !fn(hdc, devmode)) return FALSE;
    if (banding) {
        BOOL f = FALSE;
        if (!tt_poke_copy(banding, &f, sizeof f)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    }
    return TRUE;
}

static WINAPI BOOL tt_NtGdiRestoreDC(HDC hdc, INT level)
{
    W32_FN(BOOL, "gdi32", RestoreDC, HDC, INT);
    return fn ? fn(hdc, level) : FALSE;
}

static WINAPI BOOL tt_NtGdiRoundRect(HDC hdc, INT left, INT top, INT right, INT bottom, INT ell_width, INT ell_height)
{
    W32_FN(BOOL, "gdi32", RoundRect, HDC, INT, INT, INT, INT, INT, INT);
    return fn ? fn(hdc, left, top, right, bottom, ell_width, ell_height) : FALSE;
}

static WINAPI INT tt_NtGdiSaveDC(HDC hdc)
{
    W32_FN(INT, "gdi32", SaveDC, HDC);
    return fn ? fn(hdc) : 0;
}

static WINAPI BOOL tt_NtGdiScaleViewportExtEx(HDC hdc, INT x_num, INT x_denom, INT y_num, INT y_denom, W32_SIZE *size)
{
    if (size && !w32_probe_w(size, sizeof(*size))) return FALSE;
    W32_FN(BOOL, "gdi32", ScaleViewportExtEx, HDC, INT, INT, INT, INT, W32_SIZE *);
    return fn ? fn(hdc, x_num, x_denom, y_num, y_denom, size) : FALSE;
}

static WINAPI BOOL tt_NtGdiScaleWindowExtEx(HDC hdc, INT x_num, INT x_denom, INT y_num, INT y_denom, W32_SIZE *size)
{
    if (size && !w32_probe_w(size, sizeof(*size))) return FALSE;
    W32_FN(BOOL, "gdi32", ScaleWindowExtEx, HDC, INT, INT, INT, INT, W32_SIZE *);
    return fn ? fn(hdc, x_num, x_denom, y_num, y_denom, size) : FALSE;
}

static WINAPI TT_NOSP HGDIOBJ w32_select_typed(HDC hdc, HGDIOBJ handle, DWORD want1, DWORD want2)
{
    if (!handle) return nullptr;
    W32_FN(DWORD, "gdi32", GetObjectType, HGDIOBJ);
    if (!fn) return nullptr;
    DWORD t = fn(handle);
    if (t != want1 && (!want2 || t != want2)) return nullptr;
    W32_FN2(HGDIOBJ, "gdi32", SelectObject, HDC, HGDIOBJ);
    return p_SelectObject ? p_SelectObject(hdc, handle) : nullptr;
}
static WINAPI HGDIOBJ tt_NtGdiSelectBitmap(HDC hdc, HGDIOBJ handle) { return w32_select_typed(hdc, handle, W32_OBJ_BITMAP, 0); }
static WINAPI HGDIOBJ tt_NtGdiSelectBrush(HDC hdc, HGDIOBJ handle)  { return w32_select_typed(hdc, handle, W32_OBJ_BRUSH, 0); }
static WINAPI HGDIOBJ tt_NtGdiSelectFont(HDC hdc, HGDIOBJ handle)   { return w32_select_typed(hdc, handle, W32_OBJ_FONT, 0); }
static WINAPI HGDIOBJ tt_NtGdiSelectPen(HDC hdc, HGDIOBJ handle)    { return w32_select_typed(hdc, handle, W32_OBJ_PEN, W32_OBJ_EXTPEN); }

static WINAPI BOOL tt_NtGdiSelectClipPath(HDC hdc, INT mode)
{
    W32_FN(BOOL, "gdi32", SelectClipPath, HDC, INT);
    return fn ? fn(hdc, mode) : FALSE;
}

static WINAPI BOOL tt_NtGdiSetBrushOrg(HDC hdc, INT x, INT y, W32_POINT *prev_org)
{
    if (prev_org && !w32_probe_w(prev_org, sizeof(*prev_org))) return FALSE;
    W32_FN(BOOL, "gdi32", SetBrushOrgEx, HDC, INT, INT, W32_POINT *);
    return fn ? fn(hdc, x, y, prev_org) : FALSE;
}

static WINAPI INT tt_NtGdiSetDIBitsToDeviceInternal(HDC hdc, INT x_dst, INT y_dst, DWORD cx, DWORD cy,
    INT x_src, INT y_src, UINT startscan, UINT lines, const void *bits, const void *bmi,
    UINT coloruse, UINT max_bits, UINT max_info, BOOL xform_coords, HANDLE xform)
{
    (void)xform_coords; (void)xform;
    if (!w32_probe_dib_info(bmi, max_info, false)) return 0;
    if (bits && !w32_probe_r(bits, max_bits ? max_bits : 1)) { tt_set_last_error(ERROR_NOACCESS); return 0; }
    W32_FN(INT, "gdi32", SetDIBitsToDevice, HDC, INT, INT, DWORD, DWORD, INT, INT, UINT, UINT, const void *, const void *, UINT);
    return fn ? fn(hdc, x_dst, y_dst, cx, cy, x_src, y_src, startscan, lines, bits, bmi, coloruse) : 0;
}

static WINAPI DWORD tt_NtGdiSetLayout(HDC hdc, LONG wox, DWORD layout)
{
    (void)wox;
    W32_FN(DWORD, "gdi32", SetLayout, HDC, DWORD);
    return fn ? fn(hdc, layout) : (DWORD)-1;
}

static WINAPI INT tt_NtGdiSetMetaRgn(HDC hdc)
{
    W32_FN(INT, "gdi32", SetMetaRgn, HDC);
    return fn ? fn(hdc) : 0;
}

static WINAPI BOOL tt_NtGdiSetMiterLimit(HDC hdc, DWORD limit, float *prev_limit)
{
    if (prev_limit && !w32_probe_w(prev_limit, sizeof(float))) return FALSE;
    float flim = 0.0f;
    memcpy(&flim, &limit, sizeof(flim));
    W32_FN(BOOL, "gdi32", SetMiterLimit, HDC, float, float *);
    return fn ? fn(hdc, flim, prev_limit) : FALSE;
}

static WINAPI DWORD tt_NtGdiSetPixel(HDC hdc, INT x, INT y, DWORD color)
{
    W32_FN(DWORD, "gdi32", SetPixel, HDC, INT, INT, DWORD);
    return fn ? fn(hdc, x, y, color) : (DWORD)-1;
}

static WINAPI BOOL tt_NtGdiSetPixelFormat(HDC hdc, INT format)
{
    W32_FN(BOOL, "gdi32", SetPixelFormat, HDC, INT, const void *);
    return fn ? fn(hdc, format, nullptr) : FALSE;
}

static WINAPI BOOL tt_NtGdiSetTextJustification(HDC hdc, INT extra, INT breaks)
{
    W32_FN(BOOL, "gdi32", SetTextJustification, HDC, INT, INT);
    return fn ? fn(hdc, extra, breaks) : FALSE;
}

static WINAPI INT tt_NtGdiStartDoc(HDC hdc, const void *doc, BOOL *banding, INT job)
{
    (void)job;
    if (doc && !w32_probe_r(doc, sizeof(W32_DOCINFOW))) { tt_set_last_error(ERROR_NOACCESS); return -1; }
    if (banding && !w32_probe_w(banding, sizeof(BOOL))) { tt_set_last_error(ERROR_NOACCESS); return -1; }
    W32_FN(INT, "gdi32", StartDocW, HDC, const void *);
    INT r = fn ? fn(hdc, doc) : -1;
    if (r > 0 && banding) {
        BOOL f = FALSE;
        if (!tt_poke_copy(banding, &f, sizeof f)) { tt_set_last_error(ERROR_NOACCESS); return -1; }
    }
    return r;
}

static WINAPI INT tt_NtGdiStartPage(HDC hdc)
{
    W32_FN(INT, "gdi32", StartPage, HDC);
    return fn ? fn(hdc) : -1;
}

static WINAPI BOOL tt_NtGdiStretchBlt(HDC hdc, INT x_dst, INT y_dst, INT width_dst, INT height_dst,
    HDC hdc_src, INT x_src, INT y_src, INT width_src, INT height_src, DWORD rop, DWORD bk_color)
{
    (void)bk_color;
    W32_FN(BOOL, "gdi32", StretchBlt, HDC, INT, INT, INT, INT, HDC, INT, INT, INT, INT, DWORD);
    return fn ? fn(hdc, x_dst, y_dst, width_dst, height_dst, hdc_src, x_src, y_src, width_src, height_src, rop) : FALSE;
}

static WINAPI INT tt_NtGdiStretchDIBitsInternal(HDC hdc, INT x_dst, INT y_dst, INT width_dst, INT height_dst,
    INT x_src, INT y_src, INT width_src, INT height_src, const void *bits, const void *bmi,
    UINT coloruse, DWORD rop, UINT max_info, UINT max_bits, HANDLE xform)
{
    (void)xform;
    if (!w32_probe_dib_info(bmi, max_info, false)) return 0;
    if (bits && !w32_probe_r(bits, max_bits ? max_bits : 1)) { tt_set_last_error(ERROR_NOACCESS); return 0; }
    W32_FN(INT, "gdi32", StretchDIBits, HDC, INT, INT, INT, INT, INT, INT, INT, INT, const void *, const void *, UINT, DWORD);
    return fn ? fn(hdc, x_dst, y_dst, width_dst, height_dst, x_src, y_src, width_src, height_src, bits, bmi, coloruse, rop) : 0;
}

static WINAPI BOOL tt_NtGdiStrokeAndFillPath(HDC hdc)
{
    W32_FN(BOOL, "gdi32", StrokeAndFillPath, HDC);
    return fn ? fn(hdc) : FALSE;
}

static WINAPI BOOL tt_NtGdiStrokePath(HDC hdc)
{
    W32_FN(BOOL, "gdi32", StrokePath, HDC);
    return fn ? fn(hdc) : FALSE;
}

static WINAPI BOOL tt_NtGdiTransformPoints(HDC hdc, const W32_POINT *points_in, W32_POINT *points_out, INT count, UINT mode)
{
    if (count < 0) return FALSE;
    if (!count) return TRUE;
    size_t bytes = 0;
    if (!points_in || !points_out || !w32_mul_ok((size_t)count, sizeof(W32_POINT), &bytes) ||
        !w32_probe_r(points_in, bytes) || !w32_probe_w(points_out, bytes)) {
        tt_set_last_error(ERROR_NOACCESS);
        return FALSE;
    }
    if (points_out != points_in) {
        tt::guest_array<W32_POINT, 256> tmp((size_t)count);
        if (!tmp.p) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
        if (!tmp.read(points_in, (size_t)count) || !tmp.write(points_out, (size_t)count)) {
            tt_set_last_error(ERROR_NOACCESS);
            return FALSE;
        }
    }
    if (mode == 0 || mode == 2 /* NtGdiLPtoDP / NtGdiLPtoDPRaw */) {
        W32_FN(BOOL, "gdi32", LPtoDP, HDC, W32_POINT *, INT);
        return fn ? fn(hdc, points_out, count) : FALSE;
    }
    if (mode == 1 /* NtGdiDPtoLP */) {
        W32_FN(BOOL, "gdi32", DPtoLP, HDC, W32_POINT *, INT);
        return fn ? fn(hdc, points_out, count) : FALSE;
    }
    return FALSE;
}

static WINAPI BOOL tt_NtGdiTransparentBlt(HDC hdc, int x_dst, int y_dst, int width_dst, int height_dst,
    HDC hdc_src, int x_src, int y_src, int width_src, int height_src, UINT color)
{
    W32_FN(BOOL, "gdi32", GdiTransparentBlt, HDC, int, int, int, int, HDC, int, int, int, int, UINT);
    return fn ? fn(hdc, x_dst, y_dst, width_dst, height_dst, hdc_src, x_src, y_src, width_src, height_src, color) : FALSE;
}

static WINAPI BOOL tt_NtGdiWidenPath(HDC hdc)
{
    W32_FN(BOOL, "gdi32", WidenPath, HDC);
    return fn ? fn(hdc) : FALSE;
}

/* ============================================================================
 * SECTION 2: 91 NEW NtUser* IMPLEMENTATIONS
 * ============================================================================ */

static WINAPI ULONG tt_NtUserAlterWindowStyle(HWND hwnd, UINT mask, UINT style)
{
    tt_window *w = tt_window_get(hwnd);
    if (!w) return 0;
    /* Win11 xxxAlterWindowStyle updates allowed scroll/control style bits directly without messages */
    constexpr UINT kAlterMask = 0x0030023Fu;
    UINT eff = mask & kAlterMask;
    w->style = (w->style & ~eff) | (style & eff);
    return 1;
}

static uintptr_t w32_alloc_imc_handle_locked(void)
{
    for (uint32_t tries = 0; tries < 0x10000u; tries++) {
        uint32_t seq = w32_imc_seq++ & 0xFFFFu;
        if (!seq) continue;
        uintptr_t hval = (uintptr_t)(0x51000000u | seq);
        if (w32_imcs.find(hval) == w32_imcs.end()) return hval;
    }
    return 0;
}

static void w32_ensure_default_imc_locked(DWORD pid, DWORD tid)
{
    for (const auto &kv : w32_imcs) {
        if (kv.second.is_default && kv.second.thread_id == tid) return;
    }
    uintptr_t hval = w32_alloc_imc_handle_locked();
    if (hval && tt::try_hash_insert_probe(w32_imcs)) {
        w32_imcs[hval] = { 0, pid, tid, nullptr, true };
        __atomic_store_n(&w32_imc_count, w32_imcs.size(), __ATOMIC_RELEASE);
    }
}

static WINAPI HANDLE tt_NtUserCreateInputContext(UINT_PTR client_ptr)
{
    if (!client_ptr) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return nullptr;
    }
    W32_FN(DWORD, "kernel32", GetCurrentProcessId, void);
    W32_FN2(DWORD, "kernel32", GetCurrentThreadId, void);
    DWORD pid = fn ? fn() : 0;
    DWORD tid = p_GetCurrentThreadId ? p_GetCurrentThreadId() : 0;
    pthread_mutex_lock(&w32_state_lock);
    w32_ensure_default_imc_locked(pid, tid);
    uintptr_t hval = w32_alloc_imc_handle_locked();
    if (hval) {
        if (!tt::try_hash_insert_probe(w32_imcs)) {
            hval = 0;
        } else {
            w32_imcs[hval] = { client_ptr, pid, tid, nullptr, false };
            __atomic_store_n(&w32_imc_count, w32_imcs.size(), __ATOMIC_RELEASE);
        }
    }
    pthread_mutex_unlock(&w32_state_lock);
    if (!hval) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return nullptr; }
    return (HANDLE)hval;
}

static WINAPI BOOL tt_NtUserDestroyInputContext(HANDLE handle)
{
    if (!handle) {
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return FALSE;
    }
    HANDLE real_h = nullptr;
    pthread_mutex_lock(&w32_state_lock);
    auto it = w32_imcs.find((uintptr_t)handle);
    if (it == w32_imcs.end()) {
        pthread_mutex_unlock(&w32_state_lock);
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return FALSE;
    }
    real_h = it->second.real_himc;
    w32_imcs.erase(it);
    __atomic_store_n(&w32_imc_count, w32_imcs.size(), __ATOMIC_RELEASE);
    for (auto hit = w32_hwnd_imc.begin(); hit != w32_hwnd_imc.end(); ) {
        if (hit->second == handle) hit = w32_hwnd_imc.erase(hit);
        else ++hit;
    }
    w32_sync_hwnd_count_locked();
    pthread_mutex_unlock(&w32_state_lock);
    if (real_h) {
        W32_FN(BOOL, "imm32", ImmDestroyContext, HANDLE);
        if (fn) fn(real_h);
    }
    return TRUE;
}

extern "C" {
void tt_win32u_thread_exit(DWORD tid)
{
    if (!tid || __atomic_load_n(&w32_imc_count, __ATOMIC_ACQUIRE) == 0) return;
    tid = tt_win_id(tid);   /* (kept as GetCurrentThreadId gives it) */
    std::vector<HANDLE> dead_handles;
    std::vector<HANDLE> real_himcs;
    for (;;) {
        HANDLE one_real = nullptr;
        bool more = false;
        pthread_mutex_lock(&w32_state_lock);
        if (!w32_imcs.empty()) {
            size_t n_dead = 0, n_real = 0;
            for (const auto &kv : w32_imcs) {
                if (kv.second.thread_id == tid) {
                    n_dead++;
                    if (kv.second.real_himc) n_real++;
                }
            }
            if (n_dead && tt::try_vec_grow(dead_handles, n_dead) && tt::try_vec_grow(real_himcs, n_real)) {
                for (auto it = w32_imcs.begin(); it != w32_imcs.end(); ) {
                    if (it->second.thread_id == tid) {
                        dead_handles.push_back((HANDLE)it->first);
                        if (it->second.real_himc) real_himcs.push_back(it->second.real_himc);
                        it = w32_imcs.erase(it);
                    } else {
                        ++it;
                    }
                }
                __atomic_store_n(&w32_imc_count, w32_imcs.size(), __ATOMIC_RELEASE);
                if (!w32_hwnd_imc.empty()) {
                    for (auto hit = w32_hwnd_imc.begin(); hit != w32_hwnd_imc.end(); ) {
                        bool drop = false;
                        for (HANDLE dh : dead_handles) {
                            if (hit->second == dh) { drop = true; break; }
                        }
                        if (drop) hit = w32_hwnd_imc.erase(hit);
                        else ++hit;
                    }
                    w32_sync_hwnd_count_locked();
                }
            } else if (n_dead) {
                for (auto it = w32_imcs.begin(); it != w32_imcs.end(); ++it) {
                    if (it->second.thread_id == tid) {
                        HANDLE dh = (HANDLE)it->first;
                        one_real = it->second.real_himc;
                        w32_imcs.erase(it);
                        __atomic_store_n(&w32_imc_count, w32_imcs.size(), __ATOMIC_RELEASE);
                        for (auto hit = w32_hwnd_imc.begin(); hit != w32_hwnd_imc.end(); ) {
                            if (hit->second == dh) hit = w32_hwnd_imc.erase(hit);
                            else ++hit;
                        }
                        w32_sync_hwnd_count_locked();
                        more = (n_dead > 1);
                        break;
                    }
                }
            }
        }
        pthread_mutex_unlock(&w32_state_lock);
        if (one_real) {
            W32_FN(BOOL, "imm32", ImmDestroyContext, HANDLE);
            if (fn) fn(one_real);
        }
        if (!more) break;
    }
    if (!real_himcs.empty()) {
        W32_FN(BOOL, "imm32", ImmDestroyContext, HANDLE);
        if (fn) {
            for (HANDLE rh : real_himcs) fn(rh);
        }
    }
}
}

static WINAPI BOOL tt_NtUserUpdateInputContext(HANDLE handle, UINT attr, UINT_PTR value)
{
    if (!handle) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    pthread_mutex_lock(&w32_state_lock);
    auto it = w32_imcs.find((uintptr_t)handle);
    if (it == w32_imcs.end()) {
        pthread_mutex_unlock(&w32_state_lock);
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return FALSE;
    }
    BOOL ok = FALSE;
    DWORD err = 0;
    if (attr == 0 /* NtUserInputContextClientPtr */) {
        if (it->second.client_ptr) { err = 1247u /* ERROR_ALREADY_INITIALIZED */; }
        else { it->second.client_ptr = value; ok = TRUE; }
    } else if (attr == 1 /* NtUserInputContextInUse */) {
        ok = TRUE;
    }
    pthread_mutex_unlock(&w32_state_lock);
    if (err) tt_set_last_error(err);
    return ok;
}

static WINAPI UINT_PTR tt_NtUserQueryInputContext(HANDLE handle, UINT attr)
{
    if (!handle) { tt_set_last_error(ERROR_INVALID_HANDLE); return 0; }
    pthread_mutex_lock(&w32_state_lock);
    auto it = w32_imcs.find((uintptr_t)handle);
    if (it == w32_imcs.end()) {
        pthread_mutex_unlock(&w32_state_lock);
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return 0;
    }
    UINT_PTR ret = 0;
    bool bad_attr = false;
    switch (attr) {
    case 0: ret = (UINT_PTR)it->second.pid; break;
    case 1: ret = (UINT_PTR)it->second.thread_id; break;
    case 2: ret = 0; break;
    case 3: ret = (UINT_PTR)handle; break;
    default: bad_attr = true; break;
    }
    pthread_mutex_unlock(&w32_state_lock);
    if (bad_attr) tt_set_last_error(ERROR_INVALID_PARAMETER);
    return ret;
}

static bool w32_valid_icon(HANDLE h)
{
    if (!h) return false;
    pthread_mutex_lock(&w32_state_lock);
    bool cached = (w32_icon_meta.find((uintptr_t)h) != w32_icon_meta.end());
    pthread_mutex_unlock(&w32_state_lock);
    if (cached) return true;
    W32_ICONINFO ii{};
    W32_FN(BOOL, "user32", GetIconInfo, HANDLE, W32_ICONINFO *);
    if (!fn || !fn(h, &ii)) return false;
    W32_FN2(BOOL, "gdi32", DeleteObject, HGDIOBJ);
    if (p_DeleteObject) {
        if (ii.hbmMask) p_DeleteObject(ii.hbmMask);
        if (ii.hbmColor) p_DeleteObject(ii.hbmColor);
    }
    return true;
}

static WINAPI UINT tt_NtUserAssociateInputContext(HWND hwnd, HANDLE ctx, ULONG flags)
{
    W32_FN(BOOL, "user32", IsWindow, HWND);
    if (!fn || !fn(hwnd)) return 2 /* AICR_FAILED */;
    HANDLE real_ctx = ctx;
    if (ctx) {
        bool need_create = false;
        pthread_mutex_lock(&w32_state_lock);
        auto it = w32_imcs.find((uintptr_t)ctx);
        if (it != w32_imcs.end()) {
            if (it->second.real_himc) real_ctx = it->second.real_himc;
            else need_create = true;
        }
        pthread_mutex_unlock(&w32_state_lock);
        if (need_create) {
            W32_FN2(HANDLE, "imm32", ImmCreateContext, void);
            HANDLE created = p_ImmCreateContext ? p_ImmCreateContext() : nullptr;
            if (created) {
                bool destroy_extra = false;
                bool destroyed_concurrently = false;
                pthread_mutex_lock(&w32_state_lock);
                auto it2 = w32_imcs.find((uintptr_t)ctx);
                if (it2 == w32_imcs.end()) {
                    destroy_extra = true;
                    destroyed_concurrently = true;
                } else if (!it2->second.real_himc) {
                    it2->second.real_himc = created;
                    real_ctx = created;
                } else {
                    real_ctx = it2->second.real_himc;
                    destroy_extra = true;
                }
                pthread_mutex_unlock(&w32_state_lock);
                if (destroy_extra) {
                    W32_FN2(BOOL, "imm32", ImmDestroyContext, HANDLE);
                    if (p_ImmDestroyContext) p_ImmDestroyContext(created);
                }
                if (destroyed_concurrently) return 2 /* AICR_FAILED */;
            }
        }
    }
    UINT r = tt_imm_associate_context_ex(hwnd, real_ctx, flags, false);
    if (r == 2 /* AICR_FAILED */) return 2;
    pthread_mutex_lock(&w32_state_lock);
    if (flags & 0x0010u /* IACE_DEFAULT */) {
        w32_hwnd_imc.erase((uintptr_t)hwnd);
    } else {
        auto it = w32_hwnd_imc.find((uintptr_t)hwnd);
        if (it != w32_hwnd_imc.end()) it->second = ctx;
        else if (tt::try_hash_insert_probe(w32_hwnd_imc)) w32_hwnd_imc.emplace((uintptr_t)hwnd, ctx);
        else { pthread_mutex_unlock(&w32_state_lock); return 2 /* AICR_FAILED */; }
    }
    w32_sync_hwnd_count_locked();
    pthread_mutex_unlock(&w32_state_lock);
    return r;
}

static WINAPI NTSTATUS tt_NtUserBuildHimcList(UINT thread_id, UINT count, HANDLE *buffer, UINT *size)
{
    if (!size) return W32_ST_UNSUCCESSFUL;
    NTSTATUS pst = 0;
    if (!w32_probe_w_st(size, sizeof(UINT), &pst)) return pst;
    if (count && !buffer) return W32_ST_UNSUCCESSFUL;
    size_t bytes = 0;
    if (count && (!w32_mul_ok(count, sizeof(HANDLE), &bytes) || !w32_probe_w_st(buffer, bytes, &pst)))
        return pst ? pst : W32_ST_ACCESS_VIOLATION;
    W32_FN(DWORD, "kernel32", GetCurrentThreadId, void);
    W32_FN2(DWORD, "kernel32", GetCurrentProcessId, void);
    DWORD cur_tid = fn ? fn() : 0;
    DWORD cur_pid = p_GetCurrentProcessId ? p_GetCurrentProcessId() : 0;
    bool all_threads = (thread_id == (UINT)-1);
    if (!all_threads) {
        if (!thread_id) thread_id = cur_tid;
        else if (thread_id != cur_tid) {
            if (thread_id == cur_pid) return W32_ST_INVALID_PARAM;
            W32_FN2(HANDLE, "kernel32", OpenThread, DWORD, BOOL, DWORD);
            W32_FN2(DWORD, "kernel32", GetProcessIdOfThread, HANDLE);
            W32_FN2(BOOL, "kernel32", CloseHandle, HANDLE);
            HANDLE ht = p_OpenThread ? p_OpenThread(0x0400u /* THREAD_QUERY_LIMITED_INFORMATION */, FALSE, thread_id) : nullptr;
            if (!ht) return W32_ST_INVALID_PARAM;
            DWORD tpid = p_GetProcessIdOfThread ? p_GetProcessIdOfThread(ht) : cur_pid;
            if (p_CloseHandle) p_CloseHandle(ht);
            if (tpid != cur_pid) return W32_ST_INVALID_PARAM;
        }
    }
    std::vector<HANDLE> found;
    pthread_mutex_lock(&w32_state_lock);
    w32_ensure_default_imc_locked(cur_pid, all_threads ? cur_tid : thread_id);
    bool oom = false;
    for (const auto &kv : w32_imcs) {
        if (all_threads ? (kv.second.pid == cur_pid) : (kv.second.thread_id == thread_id)) {
            if (!tt::try_vec_grow(found, found.size() + 1u)) { oom = true; break; }
            found.push_back((HANDLE)kv.first);
        }
    }
    pthread_mutex_unlock(&w32_state_lock);
    if (oom) return W32_ST_NO_MEMORY;
    UINT n = (UINT)found.size();
    UINT copy = n < count ? n : count;
    if (copy && !w32_poke_copy(buffer, found.data(), (size_t)copy * sizeof(HANDLE), &pst))
        return pst;
    if (!w32_poke_copy(size, &n, sizeof(n), &pst))
        return pst;
    return n > count ? W32_ST_BUFFER_TOO_SMALL : W32_ST_SUCCESS;
}

static WINAPI BOOL w32_collect_name_cb(WCHAR *name, LPARAM lp)
{
    auto *vec = (std::vector<std::u16string> *)lp;
    if (name) {
        size_t len = 0;
        while (name[len]) len++;
        vec->emplace_back((const char16_t *)name, len);
    }
    return TRUE;
}

static WINAPI NTSTATUS tt_NtUserBuildNameList(HANDLE winsta, ULONG size, W32_NAME_LIST *buffer, ULONG *ret_size)
{
    constexpr ULONG hdr = (ULONG)offsetof(W32_NAME_LIST, strings[1]);
    if (!ret_size) return W32_ST_INVALID_PARAM;
    NTSTATUS pst = 0;
    if (!w32_probe_w_st(ret_size, sizeof(ULONG), &pst)) return pst;
    if (size > 0 && (!buffer || !w32_probe_w_st(buffer, size, &pst))) return pst ? pst : W32_ST_ACCESS_VIOLATION;
    std::vector<std::u16string> names;
    if (!winsta) {
        W32_FN(BOOL, "user32", EnumWindowStationsW, BOOL (WINAPI *)(WCHAR *, LPARAM), LPARAM);
        if (fn) fn(w32_collect_name_cb, (LPARAM)&names);
    } else {
        W32_FN(BOOL, "user32", EnumDesktopsW, HANDLE, BOOL (WINAPI *)(WCHAR *, LPARAM), LPARAM);
        DWORD err = tt_get_last_error();
        tt_set_last_error(0);
        if (!fn || (!fn(winsta, w32_collect_name_cb, (LPARAM)&names) && tt_get_last_error())) {   /* FALSE without an error: no desktops */
            tt_set_last_error(err);
            return W32_ST_INVALID_HANDLE;
        }
        tt_set_last_error(err);
    }
    size_t total_chars = 0;
    for (const auto &s : names) total_chars += s.size() + 1;
    size_t total_bytes_sz = 0;
    if (!w32_mul_ok(total_chars, sizeof(WCHAR), &total_bytes_sz) || total_bytes_sz > (size_t)UINT32_MAX - hdr)
        return W32_ST_BUFFER_TOO_SMALL;
    ULONG need = hdr + (ULONG)total_bytes_sz;
    if (!w32_poke_copy(ret_size, &need, sizeof(need), &pst)) return pst;
    if (!buffer || size < need) {
        if (buffer && size >= hdr) {
            W32_NAME_LIST partial{ hdr, (ULONG)names.size(), { 0 } };
            if (!w32_poke_copy(buffer, &partial, hdr, &pst)) return pst;
        }
        return W32_ST_BUFFER_TOO_SMALL;
    }
    tt::TryBuf staged;
    if (!staged.resize(need)) return W32_ST_NO_MEMORY;
    auto *dst = (W32_NAME_LIST *)staged.data();
    dst->size = need;
    dst->count = (ULONG)names.size();
    WCHAR *p = dst->strings;
    for (const auto &s : names) {
        if (!s.empty()) memcpy(p, s.data(), s.size() * sizeof(WCHAR));
        p[s.size()] = 0;
        p += s.size() + 1;
    }
    *p = 0;
    if (!w32_poke_copy(buffer, staged.data(), need, &pst)) return pst;
    return W32_ST_SUCCESS;
}

struct w32_prop_collect {
    std::vector<W32_PROP_LIST> items;
    bool oom = false;
};
static WINAPI BOOL w32_collect_prop_cb(HWND hwnd, WCHAR *str, HANDLE data, ULONG_PTR lp)
{
    (void)hwnd;
    auto *c = (w32_prop_collect *)lp;
    W32_PROP_LIST e{};
    e.data = (uint64_t)(uintptr_t)data;
    if ((uintptr_t)str <= 0xFFFFu) {
        e.atom = (WORD)(uintptr_t)str;
        e.string = FALSE;
    } else {
        W32_FN(WORD, "kernel32", GlobalFindAtomW, const WCHAR *);
        e.atom = fn ? fn(str) : 0;
        e.string = TRUE;
    }
    if (!tt::try_vec_grow(c->items, c->items.size() + 1u)) {
        c->oom = true;
        return FALSE;
    }
    c->items.push_back(e);
    return TRUE;
}

static WINAPI NTSTATUS tt_NtUserBuildPropList(HWND hwnd, ULONG count, W32_PROP_LIST *buffer, ULONG *ret_count)
{
    if (!ret_count) return W32_ST_INVALID_PARAM;
    NTSTATUS pst = 0;
    if (!w32_probe_w_st(ret_count, sizeof(ULONG), &pst)) return pst;
    size_t bytes = 0;
    if (count && (!buffer || !w32_mul_ok(count, sizeof(W32_PROP_LIST), &bytes) || !w32_probe_w_st(buffer, bytes, &pst)))
        return pst ? pst : W32_ST_ACCESS_VIOLATION;
    W32_FN(BOOL, "user32", IsWindow, HWND);
    if (!fn || !fn(hwnd)) return W32_ST_INVALID_HANDLE;
    w32_prop_collect col;
    W32_FN2(INT, "user32", EnumPropsExW, HWND, BOOL (WINAPI *)(HWND, WCHAR *, HANDLE, ULONG_PTR), LPARAM);
    if (p_EnumPropsExW) p_EnumPropsExW(hwnd, w32_collect_prop_cb, (LPARAM)&col);
    if (col.oom) return W32_ST_NO_MEMORY;
    ULONG total = (ULONG)col.items.size();
    if (!w32_poke_copy(ret_count, &total, sizeof(total), &pst)) return pst;
    ULONG copy = total < count ? total : count;
    if (copy && !w32_poke_copy(buffer, col.items.data(), (size_t)copy * sizeof(W32_PROP_LIST), &pst))
        return pst;
    return total > count ? W32_ST_BUFFER_TOO_SMALL : W32_ST_SUCCESS;
}

static WINAPI LRESULT tt_NtUserCallNextHookEx(HANDLE hhook, INT code, WPARAM wparam, LPARAM lparam)
{
    W32_FN(LRESULT, "user32", CallNextHookEx, HANDLE, INT, WPARAM, LPARAM);
    return fn ? fn(hhook, code, wparam, lparam) : 0;
}

static WINAPI TT_NOSP ULONG_PTR tt_NtUserCallNoParam(ULONG code)
{
    switch (code) {
    case 0: { /* GetDesktopWindow */
        W32_FN(HWND, "user32", GetDesktopWindow, void);
        return fn ? (ULONG_PTR)fn() : 0;
    }
    case 1: { /* GetDialogBaseUnits */
        W32_FN(LONG, "user32", GetDialogBaseUnits, void);
        return fn ? (ULONG_PTR)(DWORD)fn() : 0;
    }
    case 2: { /* GetLastInputTime */
        W32_FN(BOOL, "user32", GetLastInputInfo, W32_LASTINPUTINFO *);
        W32_LASTINPUTINFO lii{ sizeof(lii), 0 };
        return (fn && fn(&lii)) ? (ULONG_PTR)lii.dwTime : 0;
    }
    case 3: { /* GetProgmanWindow */
        W32_FN(HWND, "user32", GetProgmanWindow, void);
        return fn ? (ULONG_PTR)fn() : 0;
    }
    case 4: { /* GetShellWindow */
        W32_FN(HWND, "user32", GetShellWindow, void);
        return fn ? (ULONG_PTR)fn() : 0;
    }
    case 5: { /* GetTaskmanWindow */
        W32_FN(HWND, "user32", GetTaskmanWindow, void);
        return fn ? (ULONG_PTR)fn() : 0;
    }
    case 6: /* DisplayModeChanged */
    case 7: /* ExitingThread */
    case 8: /* ThreadDetach */
        return 0;
    default:
        return 0;
    }
}

static WINAPI ULONG_PTR tt_NtUserCallOneParam(ULONG_PTR arg, ULONG code)
{
    switch (code) {
    case 0: { /* CreateCursorIcon */
        W32_ICONINFO ii{};
        ii.fIcon = arg ? TRUE : FALSE;
        W32_FN(HANDLE, "gdi32", CreateBitmap, INT, INT, UINT, UINT, const void *);
        W32_FN2(HANDLE, "user32", CreateIconIndirect, const W32_ICONINFO *);
        W32_FN2(BOOL, "gdi32", DeleteObject, HGDIOBJ);
        if (!fn || !p_CreateIconIndirect) return 0;
        BYTE z[4] = { 0 };
        ii.hbmMask = fn(1, 1, 1, 1, z);
        ii.hbmColor = fn(1, 1, 1, 32, z);
        HANDLE h = p_CreateIconIndirect(&ii);
        if (p_DeleteObject) { if (ii.hbmMask) p_DeleteObject(ii.hbmMask); if (ii.hbmColor) p_DeleteObject(ii.hbmColor); }
        return (ULONG_PTR)h;
    }
    case 1: /* EnableDC */
        return 0;
    case 2: /* EnableThunkLock */
        return 0;
    case 3: { /* GetIconParam */
        pthread_mutex_lock(&w32_state_lock);
        auto it = w32_icon_param.find((uintptr_t)arg);
        ULONG_PTR v = (it != w32_icon_param.end()) ? it->second : 0;
        pthread_mutex_unlock(&w32_state_lock);
        return v;
    }
    case 4: { /* GetMenuItemCount */
        W32_FN(INT, "user32", GetMenuItemCount, HMENU);
        return fn ? (ULONG_PTR)(LONG_PTR)fn((HMENU)arg) : (ULONG_PTR)(LONG_PTR)-1;
    }
    case 5: { /* GetPrimaryMonitorRect */
        auto *r = (W32_RECT *)arg;
        if (!r || !w32_probe_w(r, sizeof(*r))) return 0;
        W32_FN(INT, "user32", GetSystemMetrics, INT);
        r->left = 0; r->top = 0;
        r->right = fn ? fn(0 /* SM_CXSCREEN */) : 1920;
        r->bottom = fn ? fn(1 /* SM_CYSCREEN */) : 1080;
        return 1;
    }
    case 6: { /* GetSysColor */
        W32_FN(DWORD, "user32", GetSysColor, INT);
        return fn ? (ULONG_PTR)fn((INT)arg) : 0;
    }
    case 7: { /* GetSysColorBrush */
        W32_FN(HANDLE, "user32", GetSysColorBrush, INT);
        return fn ? (ULONG_PTR)fn((INT)arg) : 0;
    }
    case 8: { /* GetSysColorPen */
        INT idx = (INT)arg;
        if (idx < 0 || idx >= 31) return 0;
        W32_FN(DWORD, "user32", GetSysColor, INT);
        W32_FN2(HANDLE, "gdi32", CreatePen, INT, INT, DWORD);
        if (!fn || !p_CreatePen) return 0;
        DWORD col = fn(idx);
        pthread_mutex_lock(&w32_state_lock);
        if (w32_sys_pens[idx].pen && w32_sys_pens[idx].color == col) {
            HANDLE cached = w32_sys_pens[idx].pen;
            pthread_mutex_unlock(&w32_state_lock);
            return (ULONG_PTR)cached;
        }
        pthread_mutex_unlock(&w32_state_lock);
        HANDLE np = p_CreatePen(0, 1, col);
        if (!np) return 0;
        HANDLE to_del = nullptr;
        pthread_mutex_lock(&w32_state_lock);
        if (w32_sys_pens[idx].pen && w32_sys_pens[idx].color == col) {
            to_del = np;
            np = w32_sys_pens[idx].pen;
        } else {
            w32_sys_pens[idx].pen = np;
            w32_sys_pens[idx].color = col;
        }
        pthread_mutex_unlock(&w32_state_lock);
        if (to_del) {
            W32_FN2(BOOL, "gdi32", DeleteObject, HGDIOBJ);
            if (p_DeleteObject) p_DeleteObject(to_del);
        }
        return (ULONG_PTR)np;
    }
    case 9: { /* GetSystemMetrics */
        W32_FN(INT, "user32", GetSystemMetrics, INT);
        return fn ? (ULONG_PTR)(LONG_PTR)fn((INT)arg) : 0;
    }
    case 10: { /* GetVirtualScreenRect */
        auto *r = (W32_RECT *)arg;
        if (!r || !w32_probe_w(r, sizeof(*r))) return 0;
        W32_FN(INT, "user32", GetSystemMetrics, INT);
        r->left = fn ? fn(76 /* SM_XVIRTUALSCREEN */) : 0;
        r->top = fn ? fn(77 /* SM_YVIRTUALSCREEN */) : 0;
        r->right = r->left + (fn ? fn(78 /* SM_CXVIRTUALSCREEN */) : 1920);
        r->bottom = r->top + (fn ? fn(79 /* SM_CYVIRTUALSCREEN */) : 1080);
        return 1;
    }
    case 11: /* SetKeyboardAutoRepeat */
        return 1;
    case 12: { /* SetThreadDpiAwarenessContext */
        W32_FN(HANDLE, "user32", SetThreadDpiAwarenessContext, HANDLE);
        return fn ? (ULONG_PTR)fn((HANDLE)arg) : 0;
    }
    case 13: { /* D3DKMTOpenAdapterFromGdiDisplayName */
        W32_FN(NTSTATUS, "gdi32", D3DKMTOpenAdapterFromGdiDisplayName, void *);
        return fn ? (ULONG_PTR)(ULONG)fn((void *)arg) : (ULONG_PTR)(ULONG)W32_ST_UNSUCCESSFUL;
    }
    case 14: { /* GetAsyncKeyboardState */
        auto *state = (BYTE *)arg;
        if (!state || !w32_probe_w(state, 256)) return 0;
        W32_FN(SHORT, "user32", GetAsyncKeyState, INT);
        if (!fn) return 0;
        for (int vk = 0; vk < 256; vk++) {
            SHORT s = fn(vk);
            state[vk] = (BYTE)((s < 0 ? 0x80 : 0) | (s & 1));
        }
        return 1;
    }
    default:
        return 0;
    }
}

static WINAPI ULONG_PTR tt_NtUserCallTwoParam(ULONG_PTR arg1, ULONG_PTR arg2, ULONG code)
{
    switch (code) {
    case 0: /* GetDialogProc */
        return arg1;
    case 1: { /* GetMenuInfo */
        if (!arg2 || !w32_probe_w((void *)arg2, sizeof(W32_MENUINFO))) return 0;
        W32_FN(BOOL, "user32", GetMenuInfo, HMENU, void *);
        return fn ? (ULONG_PTR)fn((HMENU)arg1, (void *)arg2) : 0;
    }
    case 2: { /* GetMonitorInfo */
        DWORD cb = 0;
        if (!arg2 || !w32_read_val((const DWORD *)arg2, &cb)) { tt_set_last_error(ERROR_NOACCESS); return 0; }
        if (cb != 40u && cb != 104u) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
        if (!w32_probe_w((void *)arg2, cb)) { tt_set_last_error(ERROR_NOACCESS); return 0; }
        W32_FN(BOOL, "user32", GetMonitorInfoW, HANDLE, void *);
        return fn ? (ULONG_PTR)fn((HANDLE)arg1, (void *)arg2) : 0;
    }
    case 3: { /* GetSystemMetricsForDpi */
        W32_FN(INT, "user32", GetSystemMetricsForDpi, INT, UINT);
        return fn ? (ULONG_PTR)(LONG_PTR)fn((INT)arg1, (UINT)arg2) : 0;
    }
    case 4: { /* MonitorFromRect */
        if (!arg1 || !w32_probe_r((const void *)arg1, sizeof(W32_RECT))) return 0;
        W32_FN(HANDLE, "user32", MonitorFromRect, const W32_RECT *, DWORD);
        return fn ? (ULONG_PTR)fn((const W32_RECT *)arg1, (DWORD)arg2) : 0;
    }
    case 5: { /* SetIconParam */
        W32_FREE_ICON_PARAMS fp{};
        if (!arg2 || !w32_read_val((const W32_FREE_ICON_PARAMS *)arg2, &fp)) return 0;
        if (!w32_valid_icon((HANDLE)arg1)) return 0;
        pthread_mutex_lock(&w32_state_lock);
        auto it = w32_icon_param.find((uintptr_t)arg1);
        ULONG_PTR prev = (it != w32_icon_param.end()) ? it->second : 0;
        if (it != w32_icon_param.end()) it->second = (ULONG_PTR)fp.param;
        else if (tt::try_hash_insert_probe(w32_icon_param)) w32_icon_param.emplace((uintptr_t)arg1, (ULONG_PTR)fp.param);
        w32_sync_icon_count_locked();
        pthread_mutex_unlock(&w32_state_lock);
        return prev;
    }
    case 6: { /* SetIMECompositionRect */
        W32_FN(BOOL, "user32", IsWindow, HWND);
        if (!fn || !fn((HWND)arg1)) return 0;
        if (!arg2 || !w32_probe_r((const void *)arg2, sizeof(W32_RECT))) return 0;
        return 1;
    }
    case 7: { /* AdjustWindowRect */
        W32_ADJUST_RECT_PARAMS ap{};
        if (!arg1 || !arg2 || !w32_probe_w((void *)arg1, sizeof(W32_RECT)) ||
            !w32_read_val((const W32_ADJUST_RECT_PARAMS *)arg2, &ap)) return 0;
        W32_FN(BOOL, "user32", AdjustWindowRectExForDpi, W32_RECT *, DWORD, BOOL, DWORD, UINT);
        return fn ? (ULONG_PTR)fn((W32_RECT *)arg1, ap.style, ap.menu, ap.ex_style, ap.dpi ? ap.dpi : 96) : 0;
    }
    case 8: /* GetVirtualScreenRect */
        return tt_NtUserCallOneParam(arg1, 10);
    case 9: /* AllocWinProc */
        return arg1;
    default:
        return 0;
    }
}

static WINAPI ULONG_PTR tt_NtUserCallHwnd(HWND hwnd, DWORD code)
{
    switch (code) {
    case 0: { /* ActivateOtherWindow */
        W32_FN(HWND, "user32", SetActiveWindow, HWND);
        return fn ? (ULONG_PTR)fn(hwnd) : 0;
    }
    case 1: { /* GetDialogInfo */
        pthread_mutex_lock(&w32_state_lock);
        auto it = w32_hwnd_dlginfo.find((uintptr_t)hwnd);
        void *p = (it != w32_hwnd_dlginfo.end()) ? it->second : nullptr;
        pthread_mutex_unlock(&w32_state_lock);
        return (ULONG_PTR)p;
    }
    case 2: { /* GetDpiForWindow */
        W32_FN(UINT, "user32", GetDpiForWindow, HWND);
        return fn ? (ULONG_PTR)fn(hwnd) : 0;
    }
    case 3: { /* GetLastActivePopup */
        W32_FN(HWND, "user32", GetLastActivePopup, HWND);
        return fn ? (ULONG_PTR)fn(hwnd) : 0;
    }
    case 4: { /* GetMDIClientInfo */
        pthread_mutex_lock(&w32_state_lock);
        auto it = w32_hwnd_mdiinfo.find((uintptr_t)hwnd);
        void *p = (it != w32_hwnd_mdiinfo.end()) ? it->second : nullptr;
        pthread_mutex_unlock(&w32_state_lock);
        return (ULONG_PTR)p;
    }
    case 5: { /* GetParent */
        W32_FN(HWND, "user32", GetParent, HWND);
        return fn ? (ULONG_PTR)fn(hwnd) : 0;
    }
    case 6: { /* GetWindowDpiAwarenessContext */
        W32_FN(HANDLE, "user32", GetWindowDpiAwarenessContext, HWND);
        return fn ? (ULONG_PTR)fn(hwnd) : 0;
    }
    case 7: { /* GetWindowInputContext */
        pthread_mutex_lock(&w32_state_lock);
        auto it = w32_hwnd_imc.find((uintptr_t)hwnd);
        HANDLE h = (it != w32_hwnd_imc.end()) ? it->second : nullptr;
        pthread_mutex_unlock(&w32_state_lock);
        if (h) return (ULONG_PTR)h;
        W32_FN(HANDLE, "imm32", ImmGetContext, HWND);
        return fn ? (ULONG_PTR)fn(hwnd) : 0;
    }
    case 8: { /* GetWindowSysSubMenu */
        W32_FN(HMENU, "user32", GetSystemMenu, HWND, BOOL);
        return fn ? (ULONG_PTR)fn(hwnd, FALSE) : 0;
    }
    case 9: { /* GetWindowTextLength */
        W32_FN(INT, "user32", GetWindowTextLengthW, HWND);
        return fn ? (ULONG_PTR)(LONG_PTR)fn(hwnd) : 0;
    }
    case 10: { /* IsWindow */
        W32_FN(BOOL, "user32", IsWindow, HWND);
        return fn ? (ULONG_PTR)fn(hwnd) : 0;
    }
    case 11: { /* IsWindowEnabled */
        W32_FN(BOOL, "user32", IsWindowEnabled, HWND);
        return fn ? (ULONG_PTR)fn(hwnd) : 0;
    }
    case 12: { /* IsWindowUnicode */
        W32_FN(BOOL, "user32", IsWindowUnicode, HWND);
        return fn ? (ULONG_PTR)fn(hwnd) : 0;
    }
    case 13: { /* IsWindowVisible */
        W32_FN(BOOL, "user32", IsWindowVisible, HWND);
        return fn ? (ULONG_PTR)fn(hwnd) : 0;
    }
    case 14: { /* SetForegroundWindowInternal */
        W32_FN(BOOL, "user32", SetForegroundWindow, HWND);
        return fn ? (ULONG_PTR)fn(hwnd) : 0;
    }
    case 15: { /* GetFullWindowHandle */
        W32_FN(BOOL, "user32", IsWindow, HWND);
        return (fn && fn(hwnd)) ? (ULONG_PTR)hwnd : 0;
    }
    case 16: { /* IsCurrentProcessWindow */
        W32_FN(DWORD, "user32", GetWindowThreadProcessId, HWND, DWORD *);
        W32_FN2(DWORD, "kernel32", GetCurrentProcessId, void);
        DWORD pid = 0;
        return (fn && fn(hwnd, &pid) && p_GetCurrentProcessId && pid == p_GetCurrentProcessId()) ? (ULONG_PTR)hwnd : 0;
    }
    case 17: { /* IsCurrentThreadWindow */
        W32_FN(DWORD, "user32", GetWindowThreadProcessId, HWND, DWORD *);
        W32_FN2(DWORD, "kernel32", GetCurrentThreadId, void);
        return (fn && p_GetCurrentThreadId && fn(hwnd, nullptr) == p_GetCurrentThreadId()) ? (ULONG_PTR)hwnd : 0;
    }
    default:
        return 0;
    }
}

static WINAPI ULONG_PTR tt_NtUserCallHwndParam(HWND hwnd, ULONG_PTR param, DWORD code)
{
    switch (code) {
    case 0: { /* ClientToScreen */
        if (!param || !w32_probe_w((void *)param, sizeof(W32_POINT))) return 0;
        W32_FN(BOOL, "user32", ClientToScreen, HWND, W32_POINT *);
        return fn ? (ULONG_PTR)fn(hwnd, (W32_POINT *)param) : 0;
    }
    case 1: { /* GetChildRect */
        if (!param || !w32_probe_w((void *)param, sizeof(W32_RECT))) return 0;
        W32_FN(BOOL, "user32", GetWindowRect, HWND, W32_RECT *);
        W32_FN2(HWND, "user32", GetParent, HWND);
        W32_FN2(INT, "user32", MapWindowPoints, HWND, HWND, W32_POINT *, UINT);
        if (!fn || !fn(hwnd, (W32_RECT *)param)) return 0;
        HWND par = p_GetParent ? p_GetParent(hwnd) : nullptr;
        if (par && p_MapWindowPoints) p_MapWindowPoints(nullptr, par, (W32_POINT *)param, 2);
        return 1;
    }
    case 2: { W32_FN(DWORD, "user32", GetClassLongA, HWND, INT); return fn ? (ULONG_PTR)fn(hwnd, (INT)param) : 0; }
    case 3: { W32_FN(DWORD, "user32", GetClassLongW, HWND, INT); return fn ? (ULONG_PTR)fn(hwnd, (INT)param) : 0; }
    case 4: { W32_FN(ULONG_PTR, "user32", GetClassLongPtrA, HWND, INT); return fn ? fn(hwnd, (INT)param) : 0; }
    case 5: { W32_FN(ULONG_PTR, "user32", GetClassLongPtrW, HWND, INT); return fn ? fn(hwnd, (INT)param) : 0; }
    case 6: { W32_FN(WORD, "user32", GetClassWord, HWND, INT); return fn ? (ULONG_PTR)fn(hwnd, (INT)param) : 0; }
    case 7: { /* GetScrollInfo */
        W32_GET_SCROLL_PARAMS sp{};
        if (!param || !w32_read_val((const W32_GET_SCROLL_PARAMS *)param, &sp) ||
            !sp.info || !w32_probe_w(sp.info, 28)) return 0;
        W32_FN(BOOL, "user32", GetScrollInfo, HWND, INT, void *);
        return fn ? (ULONG_PTR)fn(hwnd, sp.bar, sp.info) : 0;
    }
    case 8: { /* GetWindowInfo */
        if (!param || !w32_probe_w((void *)param, 60)) return 0;
        W32_FN(BOOL, "user32", GetWindowInfo, HWND, void *);
        return fn ? (ULONG_PTR)fn(hwnd, (void *)param) : 0;
    }
    case 9:  { W32_FN(LONG, "user32", GetWindowLongA, HWND, INT); return fn ? (ULONG_PTR)(LONG_PTR)fn(hwnd, (INT)param) : 0; }
    case 10: { W32_FN(LONG, "user32", GetWindowLongW, HWND, INT); return fn ? (ULONG_PTR)(LONG_PTR)fn(hwnd, (INT)param) : 0; }
    case 11: { W32_FN(LONG_PTR, "user32", GetWindowLongPtrA, HWND, INT); return fn ? (ULONG_PTR)fn(hwnd, (INT)param) : 0; }
    case 12: { W32_FN(LONG_PTR, "user32", GetWindowLongPtrW, HWND, INT); return fn ? (ULONG_PTR)fn(hwnd, (INT)param) : 0; }
    case 13: { /* GetWindowRect */
        W32_GET_WIN_RECTS_PARAMS rp{};
        if (!param || !w32_read_val((const W32_GET_WIN_RECTS_PARAMS *)param, &rp) ||
            !rp.rect || !w32_probe_w(rp.rect, sizeof(W32_RECT))) return 0;
        W32_FN(BOOL, "user32", GetWindowRect, HWND, W32_RECT *);
        return fn ? (ULONG_PTR)fn(hwnd, rp.rect) : 0;
    }
    case 14:   /* GetClientRect */
    case 15: { /* GetPresentRect */
        W32_GET_WIN_RECTS_PARAMS rp{};
        if (!param || !w32_read_val((const W32_GET_WIN_RECTS_PARAMS *)param, &rp) ||
            !rp.rect || !w32_probe_w(rp.rect, sizeof(W32_RECT))) return 0;
        W32_FN(BOOL, "user32", GetClientRect, HWND, W32_RECT *);
        return fn ? (ULONG_PTR)fn(hwnd, rp.rect) : 0;
    }
    case 16: { W32_FN(HWND, "user32", GetWindow, HWND, UINT); return fn ? (ULONG_PTR)fn(hwnd, (UINT)param) : 0; }
    case 17: { /* GetWindowThread */
        auto *pid = (DWORD *)param;
        if (pid && !w32_probe_w(pid, sizeof(DWORD))) return 0;
        W32_FN(DWORD, "user32", GetWindowThreadProcessId, HWND, DWORD *);
        return fn ? (ULONG_PTR)fn(hwnd, pid) : 0;
    }
    case 18: { W32_FN(WORD, "user32", GetWindowWord, HWND, INT); return fn ? (ULONG_PTR)fn(hwnd, (INT)param) : 0; }
    case 19: { W32_FN(BOOL, "user32", IsChild, HWND, HWND); return fn ? (ULONG_PTR)fn(hwnd, (HWND)param) : 0; }
    case 20: { /* MapWindowPoints */
        W32_MAP_WIN_PTS_PARAMS mp{};
        if (!param || !w32_read_val((const W32_MAP_WIN_PTS_PARAMS *)param, &mp)) return 0;
        size_t pb = 0;
        if (mp.count && (!mp.points || !w32_mul_ok(mp.count, sizeof(W32_POINT), &pb) || !w32_probe_w(mp.points, pb))) return 0;
        W32_FN(INT, "user32", MapWindowPoints, HWND, HWND, W32_POINT *, UINT);
        return fn ? (ULONG_PTR)(LONG_PTR)fn(hwnd, mp.hwnd_to, mp.points, mp.count) : 0;
    }
    case 21: { /* MirrorRgn */
        W32_FN(BOOL, "gdi32", MirrorRgn, HWND, HANDLE);
        return fn ? (ULONG_PTR)fn(hwnd, (HANDLE)param) : 0;
    }
    case 22: { W32_FN(HANDLE, "user32", MonitorFromWindow, HWND, DWORD); return fn ? (ULONG_PTR)fn(hwnd, (DWORD)param) : 0; }
    case 23: { /* ScreenToClient */
        if (!param || !w32_probe_w((void *)param, sizeof(W32_POINT))) return 0;
        W32_FN(BOOL, "user32", ScreenToClient, HWND, W32_POINT *);
        return fn ? (ULONG_PTR)fn(hwnd, (W32_POINT *)param) : 0;
    }
    case 24: { /* SetDialogInfo */
        W32_FN(BOOL, "user32", IsWindow, HWND);
        if (!fn || !fn(hwnd)) return 0;
        pthread_mutex_lock(&w32_state_lock);
        auto it = w32_hwnd_dlginfo.find((uintptr_t)hwnd);
        if (it != w32_hwnd_dlginfo.end()) it->second = (void *)param;
        else if (tt::try_hash_insert_probe(w32_hwnd_dlginfo)) w32_hwnd_dlginfo.emplace((uintptr_t)hwnd, (void *)param);
        w32_sync_hwnd_count_locked();
        pthread_mutex_unlock(&w32_state_lock);
        return 0;
    }
    case 25: { /* SetMDIClientInfo */
        W32_FN(BOOL, "user32", IsWindow, HWND);
        if (!fn || !fn(hwnd)) return 0;
        pthread_mutex_lock(&w32_state_lock);
        auto it = w32_hwnd_mdiinfo.find((uintptr_t)hwnd);
        if (it != w32_hwnd_mdiinfo.end()) it->second = (void *)param;
        else if (tt::try_hash_insert_probe(w32_hwnd_mdiinfo)) w32_hwnd_mdiinfo.emplace((uintptr_t)hwnd, (void *)param);
        w32_sync_hwnd_count_locked();
        pthread_mutex_unlock(&w32_state_lock);
        return 0;
    }
    case 28: { /* GetWinMonitorDpi */
        W32_FN(UINT, "user32", GetDpiForWindow, HWND);
        return fn ? (ULONG_PTR)fn(hwnd) : 96;
    }
    case 30: { /* GetPrivateData */
        W32_PRIV_GET_PARAMS gp{};
        if (!param || !w32_read_val((const W32_PRIV_GET_PARAMS *)param, &gp)) return 0;
        pthread_mutex_lock(&w32_state_lock);
        int64_t v = 0;
        auto it = w32_hwnd_priv.find((uintptr_t)hwnd);
        if (it != w32_hwnd_priv.end()) {
            auto it2 = it->second.find(gp.offset);
            if (it2 != it->second.end()) v = it2->second;
        }
        pthread_mutex_unlock(&w32_state_lock);
        return (ULONG_PTR)v;
    }
    case 31: { /* SetPrivateData */
        W32_PRIV_SET_PARAMS sp{};
        if (!param || !w32_read_val((const W32_PRIV_SET_PARAMS *)param, &sp)) return 0;
        W32_FN(BOOL, "user32", IsWindow, HWND);
        if (!fn || !fn(hwnd)) return 0;
        pthread_mutex_lock(&w32_state_lock);
        int64_t prev = 0;
        auto oit = w32_hwnd_priv.find((uintptr_t)hwnd);
        if (oit == w32_hwnd_priv.end()) {
            size_t extra = 0;
            std::unordered_map<UINT, int64_t> tmp;
            if (tt::hash_insert_probe_bytes(tmp, &extra) &&
                tt::try_hash_insert_probe(w32_hwnd_priv, extra)) {
                oit = w32_hwnd_priv.emplace((uintptr_t)hwnd, std::unordered_map<UINT, int64_t>{}).first;
                oit->second.emplace(sp.offset, sp.value);
                w32_sync_hwnd_count_locked();
            }
        } else {
            auto iit = oit->second.find(sp.offset);
            if (iit != oit->second.end()) {
                prev = iit->second;
                iit->second = sp.value;
                w32_sync_hwnd_count_locked();
            } else if (tt::try_hash_insert_probe(oit->second)) {
                oit->second.emplace(sp.offset, sp.value);
                w32_sync_hwnd_count_locked();
            }
        }
        pthread_mutex_unlock(&w32_state_lock);
        return (ULONG_PTR)prev;
    }
    default:
        return 0;
    }
}

static WINAPI LONG tt_NtUserChangeDisplaySettings(UNICODE_STRING *devname, void *devmode W32_X64_ONLY(HWND hwnd), DWORD flags, void *lparam)
{
#if !TT_64
    HWND hwnd = nullptr;   /* reserved, always NULL: taken for the one that Windows' four are without */
#endif
    std::u16string d;
    const WCHAR *dw = nullptr;
    if (!w32_probe_us(devname, false, d, &dw)) return -2 /* DISP_CHANGE_BADMODE */;
    if (!w32_probe_devmode_r(devmode)) return -2;
    W32_FN(LONG, "user32", ChangeDisplaySettingsExW, const WCHAR *, void *, HWND, DWORD, void *);
    return fn ? fn(dw, devmode, hwnd, flags, lparam) : -1;
}

static WINAPI HWND tt_NtUserChildWindowFromPointEx(HWND parent, LONG x, LONG y, UINT flags)
{
    W32_POINT pt{ x, y };
    W32_FN(HWND, "user32", ChildWindowFromPointEx, HWND, W32_POINT, UINT);
    return fn ? fn(parent, pt, flags) : nullptr;
}

static WINAPI HANDLE tt_NtUserCreateDesktopEx(void *attr, UNICODE_STRING *device, void *devmode,
    DWORD flags, DWORD access, ULONG heap_size)
{
    (void)heap_size;
    tt_oa oa{};
    NTSTATUS st = W32_ST_SUCCESS;
    if (attr && !tt_probe_oa(attr, oa, &st)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr; }
    std::u16string dev;
    const WCHAR *dev_w = nullptr;
    if (!w32_probe_us(device, false, dev, &dev_w)) return nullptr;
    if (!w32_probe_devmode_r(devmode)) return nullptr;
    W32_FN(HANDLE, "user32", CreateDesktopW, const WCHAR *, const WCHAR *, void *, DWORD, DWORD, void *);
    return fn ? fn(oa.has_name ? (const WCHAR *)oa.name.c_str() : nullptr, dev_w, devmode, flags, access, nullptr) : nullptr;
}

static WINAPI HWND tt_NtUserCreateWindowEx(DWORD ex_style, UNICODE_STRING *class_name, UNICODE_STRING *version,
    UNICODE_STRING *window_name, DWORD style, INT x, INT y, INT cx, INT cy, HWND parent, HMENU menu,
    HINSTANCE instance, void *params, DWORD flags, HINSTANCE client_instance, const WCHAR *cls, BOOL ansi)
{
    (void)version; (void)flags; (void)client_instance; (void)cls;
    std::u16string cbuf, wbuf;
    const WCHAR *cw = nullptr, *ww = nullptr;
    bool c_atom = false;
    if (!w32_probe_us(class_name, true, cbuf, &cw, &c_atom)) return nullptr;
    if (!w32_probe_us(window_name, false, wbuf, &ww)) return nullptr;
    if (ansi) {
        tt::A8 ca(c_atom ? nullptr : cw), wa(ww);
        if ((!c_atom && cw && !ca.c_str()) || (ww && !wa.c_str())) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return nullptr; }
        const char *ca_p = c_atom ? (const char *)cw : ca.c_str();
        W32_FN(HWND, "user32", CreateWindowExA, DWORD, const char *, const char *, DWORD, INT, INT, INT, INT, HWND, HMENU, HINSTANCE, void *);
        return fn ? fn(ex_style, ca_p, wa.c_str(), style, x, y, cx, cy, parent, menu, instance, params) : nullptr;
    }
    W32_FN(HWND, "user32", CreateWindowExW, DWORD, const WCHAR *, const WCHAR *, DWORD, INT, INT, INT, INT, HWND, HMENU, HINSTANCE, void *);
    return fn ? fn(ex_style, cw, ww, style, x, y, cx, cy, parent, menu, instance, params) : nullptr;
}

static WINAPI HANDLE tt_NtUserCreateWindowStation(void *attr, DWORD mask, ULONG arg3, ULONG arg4, ULONG arg5, ULONG arg6, ULONG arg7
    W32_X86_MORE(ULONG))
{
    (void)arg3; (void)arg4; (void)arg5; (void)arg6; (void)arg7;
    tt_oa oa{};
    NTSTATUS st = W32_ST_SUCCESS;
    if (attr && !tt_probe_oa(attr, oa, &st)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr; }
    W32_FN(HANDLE, "user32", CreateWindowStationW, const WCHAR *, DWORD, DWORD, void *);
    return fn ? fn(oa.has_name ? (const WCHAR *)oa.name.c_str() : nullptr, 0, mask, nullptr) : nullptr;
}

static WINAPI HANDLE tt_NtUserDeferWindowPosAndBand(HANDLE hdwp, HWND hwnd, HWND after, INT x, INT y,
    INT cx, INT cy, UINT flags, UINT unk1, UINT unk2)
{
    (void)unk1; (void)unk2;
    W32_FN(HANDLE, "user32", DeferWindowPos, HANDLE, HWND, HWND, INT, INT, INT, INT, UINT);
    return fn ? fn(hdwp, hwnd, after, x, y, cx, cy, flags) : nullptr;
}

static WINAPI BOOL tt_NtUserDestroyCursor(HANDLE cursor, ULONG arg)
{
    (void)arg;
    pthread_mutex_lock(&w32_state_lock);
    w32_icon_meta.erase((uintptr_t)cursor);
    w32_icon_param.erase((uintptr_t)cursor);
    w32_sync_icon_count_locked();
    pthread_mutex_unlock(&w32_state_lock);
    W32_FN(BOOL, "user32", DestroyCursor, HANDLE);
    return fn ? fn(cursor) : FALSE;
}

static WINAPI LRESULT tt_NtUserDispatchMessage(const W32_MSG *msg)
{
    if (!msg || !w32_probe_r(msg, sizeof(*msg))) { tt_set_last_error(ERROR_NOACCESS); return 0; }
    W32_FN(LRESULT, "user32", DispatchMessageW, const W32_MSG *);
    return fn ? fn(msg) : 0;
}

static WINAPI TT_NOSP NTSTATUS tt_NtUserDisplayConfigGetDeviceInfo(void *packet)
{
    if (!packet) return W32_ST_INVALID_PARAM;
    NTSTATUS pst = 0;
    if (!w32_probe_w_st(packet, 20, &pst)) return pst;
    UINT hdr_size = 0;
    if (!w32_read_val_st((const UINT *)((const BYTE *)packet + 4), &hdr_size, &pst)) return pst;
    if (hdr_size < 20u) return W32_ST_INVALID_PARAM;
    if (!w32_probe_w_st(packet, hdr_size, &pst)) return pst;
    W32_FN(LONG, "user32", DisplayConfigGetDeviceInfo, void *);
    if (!fn) return W32_ST_UNSUCCESSFUL;
    LONG err = fn(packet);
    if (err == 0) return W32_ST_SUCCESS;
    if (err == ERROR_INSUFFICIENT_BUFFER) return W32_ST_BUFFER_TOO_SMALL;
    if (err == 31 /* ERROR_GEN_FAILURE */) return W32_ST_UNSUCCESSFUL;
    if (err == 50 /* ERROR_NOT_SUPPORTED */) return (NTSTATUS)0xC00000BBu;
    return W32_ST_INVALID_PARAM;
}

static WINAPI BOOL tt_NtUserDragDetect(HWND hwnd, int x, int y)
{
    W32_POINT pt{ x, y };
    W32_FN(BOOL, "user32", DragDetect, HWND, W32_POINT);
    return fn ? fn(hwnd, pt) : FALSE;
}

static WINAPI BOOL tt_NtUserDrawIconEx(HDC hdc, INT x0, INT y0, HANDLE icon, INT width, INT height,
    UINT istep, HANDLE hbr, UINT flags W32_X86_MORE(ULONG, ULONG))
{
    W32_FN(BOOL, "user32", DrawIconEx, HDC, INT, INT, HANDLE, INT, INT, UINT, HANDLE, UINT);
    return fn ? fn(hdc, x0, y0, icon, width, height, istep, hbr, flags) : FALSE;
}

static WINAPI BOOL tt_NtUserEnableMouseInPointerForThread(void)
{
    w32_tl_mouse_in_pointer = TRUE;
    W32_FN(BOOL, "user32", EnableMouseInPointer, BOOL);
    if (fn) fn(TRUE);
    return TRUE;
}

static WINAPI BOOL tt_NtUserEndDeferWindowPosEx(HANDLE hdwp, BOOL async)
{
    (void)async;
    W32_FN(BOOL, "user32", EndDeferWindowPos, HANDLE);
    return fn ? fn(hdwp) : FALSE;
}

static WINAPI NTSTATUS tt_NtUserEnumDisplayDevices(UNICODE_STRING *device, DWORD index, void *info, DWORD flags)
{
    std::u16string d;
    const WCHAR *dw = nullptr;
    NTSTATUS pst = 0;
    if (!w32_probe_us(device, false, d, &dw, nullptr, &pst)) return pst ? pst : W32_ST_INVALID_PARAM;
    DWORD cb = 0;
    if (!info) return W32_ST_UNSUCCESSFUL;
    if (!w32_read_val_st((const DWORD *)info, &cb, &pst)) return pst;
    if (cb < 328u) return W32_ST_UNSUCCESSFUL;
    size_t pbytes = cb >= 840u ? 840u : 328u;
    if (!w32_probe_w_st(info, pbytes, &pst)) return pst;
    W32_FN(BOOL, "user32", EnumDisplayDevicesW, const WCHAR *, DWORD, void *, DWORD);
    return (fn && fn(dw, index, info, flags)) ? W32_ST_SUCCESS : W32_ST_UNSUCCESSFUL;
}

static WINAPI BOOL tt_NtUserEnumDisplaySettings(UNICODE_STRING *device, DWORD mode, void *dev_mode, DWORD flags)
{
    std::u16string d;
    const WCHAR *dw = nullptr;
    if (!w32_probe_us(device, false, d, &dw)) return FALSE;
    if (!dev_mode || !w32_probe_w(dev_mode, 220)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    W32_FN(BOOL, "user32", EnumDisplaySettingsExW, const WCHAR *, DWORD, void *, DWORD);
    return fn ? fn(dw, mode, dev_mode, flags) : FALSE;
}

static WINAPI HANDLE tt_NtUserFindExistingCursorIcon(UNICODE_STRING *module, UNICODE_STRING *res_name, void *desc)
{
    std::u16string mbuf, rbuf;
    const WCHAR *mw = nullptr, *rw = nullptr;
    if (!w32_probe_us(module, false, mbuf, &mw)) return nullptr;
    if (!w32_probe_us(res_name, true, rbuf, &rw)) return nullptr;
    HANDLE found = nullptr;
    pthread_mutex_lock(&w32_state_lock);
    for (const auto &kv : w32_icon_meta) {
        if (kv.second.module == mbuf && kv.second.rsrc == desc) {
            found = kv.second.hicon;
            break;
        }
    }
    pthread_mutex_unlock(&w32_state_lock);
    return found;
}

static WINAPI ULONG tt_NtUserGetAtomName(WORD atom, UNICODE_STRING *name)
{
    static const char16_t *const pinned_user_atoms[] = {
        u"USER32", u"ObjectLink", u"OwnerLink", u"Native", u"Binary",
        u"FileName", u"FileNameW", u"NetworkName", u"DataObject",
        u"Embedded Object", u"Embed Source", u"Custom Link Source", u"Link Source",
        u"Object Descriptor", u"Link Source Descriptor", u"OleDraw", u"PBrush",
        u"MSDraw", u"Ole Private Data", u"Screen Picture",
        u"OleClipboardPersistOnFlush", u"MoreOlePrivateData",
        u"AdditionalFGBoostProp",
        u"Button", u"Edit", u"Static", u"ListBox", u"ScrollBar", u"ComboBox",
        u"MDIClient", u"ComboLBox", u"DDEMLEvent", u"DDEMLMom", u"DMGClass", u"DDEMLAnsiClient",
        u"DDEMLUnicodeClient", u"DDEMLAnsiServer", u"DDEMLUnicodeServer", u"IME",
    };
    static_assert(sizeof(pinned_user_atoms) / sizeof(*pinned_user_atoms) == 0xC027u - 0xC000u, "0xC001..0xC027");
    UNICODE_STRING u{};
    if (!name || !w32_read_val(name, &u)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
    if (u.MaximumLength < sizeof(WCHAR)) { tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return 0; }
    if (!atom) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
    if (atom == 0xC000u) { tt_set_last_error(ERROR_INVALID_HANDLE); return 0; }
    WCHAR tmp[256];
    size_t n = 0;
    bool found = false;
    if (atom < 0xC000u) {
        char dec[16];
        int dn = snprintf(dec, sizeof(dec), "#%u", (unsigned)atom);
        for (int i = 0; i < dn; i++) tmp[i] = (WCHAR)(unsigned char)dec[i];
        tmp[dn] = 0;
        n = (size_t)dn;
        found = true;
    } else if (atom >= 0xC001u && atom <= 0xC027u) {
        const char16_t *p = pinned_user_atoms[atom - 0xC001u];
        while (p[n] && n < 255) { tmp[n] = (WCHAR)p[n]; n++; }
        tmp[n] = 0;
        found = true;
    } else if (atom >= 0xE000u && tt_user32_class_atom_name(atom, tmp, 256, &n) && n > 0) {
        found = true;
    } else {
        int ua = tt_user_atom_lookup(atom, tmp, 256);
        if (ua > 0) {
            n = (size_t)ua;
            found = true;
        }
    }
    if (!found) { tt_set_last_error(ERROR_INVALID_HANDLE); return 0; }
    size_t max_chars = u.MaximumLength / sizeof(WCHAR);
    if (!u.Buffer || !w32_probe_w(u.Buffer, u.MaximumLength)) {
        tt_set_last_error(ERROR_NOACCESS);
        return 0;
    }
    size_t copied = (n < max_chars) ? n : (max_chars - 1);
    if (copied) memcpy(u.Buffer, tmp, copied * sizeof(WCHAR));
    u.Buffer[copied] = 0;
    return (ULONG)copied;
}

static WINAPI WORD tt_NtUserGetClassInfoEx(HINSTANCE instance, UNICODE_STRING *name, W32_WNDCLASSEXW *wc,
    void **menu_name, BOOL ansi)
{
    W32_WNDCLASSEXW local_wc{};
    if (!wc || !w32_read_val(wc, &local_wc) || !w32_probe_w(wc, sizeof(*wc))) { tt_set_last_error(ERROR_NOACCESS); return 0; }
    if (menu_name && !w32_probe_w(menu_name, sizeof(*menu_name))) { tt_set_last_error(ERROR_NOACCESS); return 0; }
    std::u16string nbuf;
    const WCHAR *nw = nullptr;
    bool is_atom = false;
    if (!w32_probe_us(name, true, nbuf, &nw, &is_atom)) return 0;
    const WCHAR *orig_cls = local_wc.lpszClassName;
    if (menu_name) {
        void *nil = nullptr;
        if (!tt_poke_copy(menu_name, &nil, sizeof nil)) { tt_set_last_error(ERROR_NOACCESS); return 0; }
    }
    tt_class c;
    if (ansi) {
        tt::A8 na(is_atom ? nullptr : nw);
        if (!is_atom && nw && !na.c_str()) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return 0; }
        const char *na_p = is_atom ? (const char *)nw : na.c_str();
        W32_FN(BOOL, "user32", GetClassInfoExA, HINSTANCE, const char *, W32_WNDCLASSEXA *);
        if (!fn || !fn(instance, na_p, (W32_WNDCLASSEXA *)&local_wc)) return 0;
        local_wc.lpszClassName = orig_cls;
        if (!tt_poke_copy(wc, &local_wc, sizeof(local_wc)) ||
            (menu_name && !tt_poke(menu_name, (void *)local_wc.lpszMenuName))) {
            tt_set_last_error(ERROR_NOACCESS);
            return 0;
        }
        return tt_user32::find_class_of(na_p, instance, false, &c) ? c.atom : (is_atom ? (WORD)(uintptr_t)nw : 0);
    }
    W32_FN(BOOL, "user32", GetClassInfoExW, HINSTANCE, const WCHAR *, W32_WNDCLASSEXW *);
    if (!fn || !fn(instance, nw, &local_wc)) return 0;
    local_wc.lpszClassName = orig_cls;
    if (!tt_poke_copy(wc, &local_wc, sizeof(local_wc)) ||
        (menu_name && !tt_poke(menu_name, (void *)local_wc.lpszMenuName))) {
        tt_set_last_error(ERROR_NOACCESS);
        return 0;
    }
    return tt_user32::find_class_of(nw, instance, true, &c) ? c.atom : (is_atom ? (WORD)(uintptr_t)nw : 0);
}

static WINAPI INT tt_NtUserGetClassName(HWND hwnd, BOOL real, UNICODE_STRING *name)
{
    UNICODE_STRING u{};
    if (!name || !w32_read_val(name, &u)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
    if (u.MaximumLength <= sizeof(WCHAR)) { tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return 0; }
    WCHAR tmp[257];
    INT n = 0;
    if (real) {
        W32_FN(UINT, "user32", RealGetWindowClassW, HWND, WCHAR *, UINT);
        n = fn ? (INT)fn(hwnd, tmp, 257) : 0;
    } else {
        W32_FN(INT, "user32", GetClassNameW, HWND, WCHAR *, INT);
        n = fn ? fn(hwnd, tmp, 257) : 0;
    }
    if (n <= 0) return 0;
    size_t copied = 0;
    if (!w32_write_us_n(name, tmp, (size_t)n, &copied, false)) return 0;
    return (INT)copied;
}

static WINAPI HANDLE tt_NtUserGetClipboardData(UINT format, W32_GET_CLIPBOARD_PARAMS *params)
{
    W32_GET_CLIPBOARD_PARAMS snap{};
    if (params) {
        if (!w32_probe_w(params, sizeof(*params)) || !tt_peek_copy(&snap, params, sizeof(snap))) {
            tt_set_last_error(ERROR_NOACCESS);
            return nullptr;
        }
    }
    W32_FN(HANDLE, "user32", GetClipboardData, UINT);
    HANDLE h = fn ? fn(format) : nullptr;
    if (params) {
        W32_FN2(DWORD, "user32", GetClipboardSequenceNumber, void);
        snap.seqno = p_GetClipboardSequenceNumber ? p_GetClipboardSequenceNumber() : 0;
        snap.data_size = 0;
        if (h) {
            SIZE_T sz = tt_GlobalSize(h);
            snap.data_size = sz;
            if (sz && snap.data && snap.size >= sz && w32_probe_w(snap.data, sz)) {
                void *src = tt_GlobalLock(h);
                if (src) {
                    (void)tt_poke_copy(snap.data, src, sz);
                    tt_GlobalUnlock(h);
                }
            }
        }
        (void)tt_poke_copy(&params->data_size, &snap.data_size, sizeof(snap.data_size));
        (void)tt_poke_copy(&params->seqno, &snap.seqno, sizeof(snap.seqno));
    }
    return h;
}

static WINAPI HANDLE tt_NtUserGetCursorFrameInfo(HANDLE hCursor, DWORD istep, DWORD *rate_jiffies, DWORD *num_steps)
{
    if (rate_jiffies && !w32_probe_w(rate_jiffies, sizeof(DWORD))) return nullptr;
    if (num_steps && !w32_probe_w(num_steps, sizeof(DWORD))) return nullptr;
    W32_FN(HANDLE, "user32", GetCursorFrameInfo, HANDLE, LPCWSTR, DWORD, DWORD *, DWORD *);
    return fn ? fn(hCursor, nullptr, istep, rate_jiffies, num_steps) : nullptr;
}

static WINAPI BOOL tt_NtUserGetCursorPos(W32_POINT *pt W32_X86_MORE(ULONG))
{
    if (!pt || !w32_probe_w(pt, sizeof(*pt))) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    W32_FN(BOOL, "user32", GetCursorPos, W32_POINT *);
    return fn ? fn(pt) : FALSE;
}

static WINAPI BOOL tt_NtUserGetIconInfo(HANDLE icon, W32_ICONINFO *info, UNICODE_STRING *module,
    UNICODE_STRING *res_name, DWORD *bpp, LONG unk)
{
    (void)unk;
    if (!info || !w32_probe_w(info, sizeof(*info))) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    if (bpp && !w32_probe_w(bpp, sizeof(DWORD))) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    W32_ICONINFOEXW ex{};
    ex.cbSize = sizeof(ex);
    W32_FN(BOOL, "user32", GetIconInfoExW, HANDLE, W32_ICONINFOEXW *);
    W32_ICONINFO local_info{};
    BOOL ok = FALSE;
    auto free_icon_bmps = [&]() {
        W32_FN2(BOOL, "gdi32", DeleteObject, HGDIOBJ);
        if (p_DeleteObject) {
            if (local_info.hbmMask) p_DeleteObject(local_info.hbmMask);
            if (local_info.hbmColor) p_DeleteObject(local_info.hbmColor);
        }
    };
    if (fn && fn(icon, &ex)) {
        local_info.fIcon = ex.fIcon;
        local_info.xHotspot = ex.xHotspot;
        local_info.yHotspot = ex.yHotspot;
        local_info.hbmMask = ex.hbmMask;
        local_info.hbmColor = ex.hbmColor;
        if (!tt_poke_copy(info, &local_info, sizeof(local_info))) {
            free_icon_bmps();
            tt_set_last_error(ERROR_NOACCESS);
            return FALSE;
        }
        ok = TRUE;
        if (module && w32_probe_w(module, sizeof(UNICODE_STRING))) {
            size_t ml = 0; while (ml < 260 && ex.szModName[ml]) ml++;
            if (ml) w32_write_us(module, ex.szModName, ml);
            else module->Length = 0;
        }
        if (res_name && w32_probe_w(res_name, sizeof(UNICODE_STRING))) {
            size_t rl = 0; while (rl < 260 && ex.szResName[rl]) rl++;
            if (rl) w32_write_us(res_name, ex.szResName, rl);
            else {
                res_name->Length = 0;
                res_name->Buffer = ex.wResID ? (WCHAR *)(uintptr_t)ex.wResID : nullptr;
            }
        }
    } else {
        W32_FN2(BOOL, "user32", GetIconInfo, HANDLE, W32_ICONINFO *);
        if (p_GetIconInfo && p_GetIconInfo(icon, &local_info)) {
            if (!tt_poke_copy(info, &local_info, sizeof(local_info))) {
                free_icon_bmps();
                tt_set_last_error(ERROR_NOACCESS);
                return FALSE;
            }
            ok = TRUE;
        }
    }
    if (ok && bpp) {
        W32_BITMAP bm{};
        W32_FN2(INT, "gdi32", GetObjectW, HGDIOBJ, INT, void *);
        HANDLE hb = local_info.hbmColor ? local_info.hbmColor : local_info.hbmMask;
        DWORD bits = (hb && p_GetObjectW && p_GetObjectW(hb, (INT)sizeof(bm), &bm) >= (INT)sizeof(bm))
                     ? bm.bmBitsPixel : 32u;
        (void)tt_poke_copy(bpp, &bits, sizeof(bits));
    }
    return ok;
}

static WINAPI TT_NOSP BOOL tt_NtUserGetIconSize(HANDLE handle, UINT step, LONG *width, LONG *height)
{
    (void)step;
    if (!width || !height || !w32_probe_w(width, sizeof(LONG)) || !w32_probe_w(height, sizeof(LONG))) {
        tt_set_last_error(ERROR_NOACCESS);
        return FALSE;
    }
    W32_ICONINFO ii{};
    W32_FN(BOOL, "user32", GetIconInfo, HANDLE, W32_ICONINFO *);
    if (!fn || !fn(handle, &ii)) return FALSE;
    W32_BITMAP bm{};
    W32_FN2(INT, "gdi32", GetObjectW, HGDIOBJ, INT, void *);
    W32_FN2(BOOL, "gdi32", DeleteObject, HGDIOBJ);
    BOOL ok = FALSE;
    LONG out_w = 0, out_h = 0;
    if (ii.hbmColor && p_GetObjectW && p_GetObjectW(ii.hbmColor, (INT)sizeof(bm), &bm) >= (INT)sizeof(bm)) {
        out_w = bm.bmWidth;
        out_h = bm.bmHeight * 2;
        ok = TRUE;
    } else if (ii.hbmMask && p_GetObjectW && p_GetObjectW(ii.hbmMask, (INT)sizeof(bm), &bm) >= (INT)sizeof(bm)) {
        out_w = bm.bmWidth;
        out_h = bm.bmHeight;
        ok = TRUE;
    }
    if (p_DeleteObject) {
        if (ii.hbmColor) p_DeleteObject(ii.hbmColor);
        if (ii.hbmMask) p_DeleteObject(ii.hbmMask);
    }
    if (ok && (!tt_poke_copy(width, &out_w, sizeof out_w) || !tt_poke_copy(height, &out_h, sizeof out_h))) {
        tt_set_last_error(ERROR_NOACCESS);
        return FALSE;
    }
    return ok;
}

static WINAPI BOOL tt_NtUserGetKeyboardLayoutName(WCHAR *name)
{
    if (!name || !w32_probe_w(name, 9 * sizeof(WCHAR))) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    W32_FN(BOOL, "user32", GetKeyboardLayoutNameW, WCHAR *);
    return fn ? fn(name) : FALSE;
}

static WINAPI BOOL tt_NtUserGetMessage(W32_MSG *msg, HWND hwnd, UINT first, UINT last)
{
    if (!msg || !w32_probe_w(msg, sizeof(*msg))) { tt_set_last_error(ERROR_NOACCESS); return -1; }
    W32_FN(BOOL, "user32", GetMessageW, W32_MSG *, HWND, UINT, UINT);
    return fn ? fn(msg, hwnd, first, last) : -1;
}

static WINAPI BOOL tt_NtUserGetPointerInfoList(UINT32 id, DWORD type, UINT_PTR unk0, UINT_PTR unk1,
    SIZE_T size, UINT32 *entry_count, UINT32 *pointer_count, void *pointer_info)
{
    (void)unk0; (void)unk1;
    if (!entry_count || !pointer_count) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (!w32_probe_w(entry_count, sizeof(UINT32)) || !w32_probe_w(pointer_count, sizeof(UINT32))) {
        tt_set_last_error(ERROR_NOACCESS);
        return FALSE;
    }
    SIZE_T need_size = 0;
    switch (type) {
    case 1: /* PT_POINTER */  need_size = sizeof(void *) == 8 ? 96u : 88u; break;
    case 2: /* PT_TOUCH */
    case 5: /* PT_TOUCHPAD */ need_size = sizeof(void *) == 8 ? 144u : 136u; break;
    case 3: /* PT_PEN */      need_size = sizeof(void *) == 8 ? 120u : 112u; break;
    default:
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    UINT32 ec = 0, pc = 0;
    if (!tt_peek_copy(&ec, entry_count, sizeof ec) || !tt_peek_copy(&pc, pointer_count, sizeof pc)) {
        tt_set_last_error(ERROR_NOACCESS);
        return FALSE;
    }
    if (size != need_size || !pointer_info || !ec || !pc) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    size_t tot = 0, prod = 0;
    if (!w32_mul_ok(ec, pc, &prod) || !w32_mul_ok(prod, size, &tot) ||
        tot < need_size || !w32_probe_w(pointer_info, tot)) {
        tt_set_last_error(ERROR_NOACCESS);
        return FALSE;
    }
    BYTE out_buf[144] = {};
    bool got = false;
    if (type == 1 /* PT_POINTER */) {
        W32_FN(BOOL, "user32", GetPointerInfo, UINT32, void *);
        got = fn && fn(id, out_buf);
    } else if (type == 2 /* PT_TOUCH */ || type == 5 /* PT_TOUCHPAD */) {
        W32_FN(BOOL, "user32", GetPointerTouchInfo, UINT32, void *);
        if (fn && fn(id, out_buf)) {
            got = true;
        } else {
            W32_FN2(BOOL, "user32", GetPointerInfo, UINT32, void *);
            got = p_GetPointerInfo && p_GetPointerInfo(id, out_buf);
        }
    } else if (type == 3 /* PT_PEN */) {
        W32_FN(BOOL, "user32", GetPointerPenInfo, UINT32, void *);
        if (fn && fn(id, out_buf)) {
            got = true;
        } else {
            W32_FN2(BOOL, "user32", GetPointerInfo, UINT32, void *);
            got = p_GetPointerInfo && p_GetPointerInfo(id, out_buf);
        }
    }
    if (got) {
        UINT32 one = 1;
        if (!tt_poke_copy(pointer_info, out_buf, need_size) ||
            !tt_poke_copy(entry_count, &one, sizeof one) ||
            !tt_poke_copy(pointer_count, &one, sizeof one)) {
            tt_set_last_error(ERROR_NOACCESS);
            return FALSE;
        }
        return TRUE;
    }
    tt_set_last_error(ERROR_INVALID_PARAMETER);
    return FALSE;
}

static WINAPI BOOL tt_NtUserGetProcessDefaultLayout(ULONG *layout)
{
    if (!layout || !w32_probe_w(layout, sizeof(ULONG))) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    W32_FN(BOOL, "user32", GetProcessDefaultLayout, DWORD *);
    return fn ? fn(layout) : FALSE;
}

static WINAPI ULONG tt_NtUserGetProcessDpiAwarenessContext(HANDLE process)
{
    W32_FN(HANDLE, "user32", GetDpiAwarenessContextForProcess, HANDLE);
    if (!fn) return 0;
    ULONG v = (ULONG)(uintptr_t)fn(process);
    if (v && (process == (HANDLE)(intptr_t)-1 || !process)) {
        uint32_t raw = __atomic_load_n(&w32_proc_dpi_ctx_raw, __ATOMIC_ACQUIRE);
        if (raw) return raw;
    }
    return v;
}

static WINAPI HANDLE tt_NtUserGetProp(HWND hwnd, const WCHAR *str)
{
    if (!str || (uintptr_t)str > 0xFFFFu) return nullptr;
    W32_FN(HANDLE, "user32", GetPropW, HWND, const WCHAR *);
    if (!fn) return nullptr;
    if ((uintptr_t)str >= 0xC000u) {
        DWORD saved = tt_get_last_error();
        W32_FN2(UINT, "kernel32", GlobalGetAtomNameW, WORD, WCHAR *, int);
        WCHAR buf[256];
        UINT n = p_GlobalGetAtomNameW ? p_GlobalGetAtomNameW((WORD)(uintptr_t)str, buf, 256) : 0;
        tt_set_last_error(saved);
        if (n > 0) {
            if (HANDLE r = fn(hwnd, buf)) return r;
        }
    }
    return fn(hwnd, str);
}

static WINAPI TT_NOSP ULONG_PTR tt_NtUserGetThreadState(DWORD cls)
{
    W32_FN2(DWORD, "kernel32", GetCurrentThreadId, void);
    DWORD tid = p_GetCurrentThreadId ? p_GetCurrentThreadId() : 0;
    if (cls <= 2u) {
        DWORD saved = tt_get_last_error();
        W32_FN(BOOL, "user32", GetGUIThreadInfo, DWORD, W32_GUITHREADINFO *);
        tt::GuestScratch<W32_GUITHREADINFO> gti;
        if (fn && gti) {
            gti->cbSize = sizeof(W32_GUITHREADINFO);
            if (fn(tid, gti.ptr)) {
                tt_set_last_error(saved);
                if (cls == 0) return (ULONG_PTR)gti->hwndFocus;
                if (cls == 1) return (ULONG_PTR)gti->hwndActive;
                return (ULONG_PTR)gti->hwndCapture;
            }
        }
        tt_set_last_error(saved);
        if (cls == 0) { W32_FN2(HWND, "user32", GetFocus, void); return p_GetFocus ? (ULONG_PTR)p_GetFocus() : 0; }
        if (cls == 1) { W32_FN2(HWND, "user32", GetActiveWindow, void); return p_GetActiveWindow ? (ULONG_PTR)p_GetActiveWindow() : 0; }
        { W32_FN2(HWND, "user32", GetCapture, void); return p_GetCapture ? (ULONG_PTR)p_GetCapture() : 0; }
    }
    switch (cls) {
    case 3: { /* UserThreadStateDefaultImeWindow */
        W32_FN2(HWND, "imm32", ImmGetDefaultIMEWnd, HWND);
        return p_ImmGetDefaultIMEWnd ? (ULONG_PTR)p_ImmGetDefaultIMEWnd(nullptr) : 0;
    }
    case 4: { /* UserThreadStateDefaultInputContext */
        W32_FN2(HANDLE, "imm32", ImmGetContext, HWND);
        return p_ImmGetContext ? (ULONG_PTR)p_ImmGetContext(nullptr) : 0;
    }
    case 5: { /* UserThreadStateInputState */
        W32_FN2(DWORD, "user32", GetQueueStatus, UINT);
        return p_GetQueueStatus ? (ULONG_PTR)p_GetQueueStatus(0x04FFu /* QS_ALLINPUT */) : 0;
    }
    case 6: { /* UserThreadStateCursor */
        W32_FN2(HANDLE, "user32", GetCursor, void);
        return p_GetCursor ? (ULONG_PTR)p_GetCursor() : 0;
    }
    case 7: { /* UserThreadStateExtraInfo */
        W32_FN2(LPARAM, "user32", GetMessageExtraInfo, void);
        return p_GetMessageExtraInfo ? (ULONG_PTR)p_GetMessageExtraInfo() : 0;
    }
    case 8: { /* UserThreadStateInSendMessage */
        W32_FN2(BOOL, "user32", InSendMessage, void);
        return p_InSendMessage ? (ULONG_PTR)p_InSendMessage() : 0;
    }
    case 9: { /* UserThreadStateMessageTime */
        W32_FN2(LONG, "user32", GetMessageTime, void);
        return p_GetMessageTime ? (ULONG_PTR)(DWORD)p_GetMessageTime() : 0;
    }
    case 10: { /* UserThreadStateIsForeground */
        W32_FN2(HWND, "user32", GetForegroundWindow, void);
        W32_FN2(DWORD, "user32", GetWindowThreadProcessId, HWND, DWORD *);
        HWND fg = p_GetForegroundWindow ? p_GetForegroundWindow() : nullptr;
        return (fg && p_GetWindowThreadProcessId && p_GetWindowThreadProcessId(fg, nullptr) == tid) ? 1 : 0;
    }
    default:
        return 0;
    }
}

static WINAPI int tt_NtUserGetWindowRgnEx(HWND hwnd, HANDLE hrgn, UINT unk)
{
    (void)unk;
    W32_FN(int, "user32", GetWindowRgn, HWND, HANDLE);
    return fn ? fn(hwnd, hrgn) : 0;
}

static WINAPI NTSTATUS tt_NtUserInitializeClientPfnArrays(const uint64_t *client_procsA,
    const uint64_t *client_procsW, const uint64_t *client_workers, HINSTANCE user_module)
{
    uint64_t a[17], w[17], wk[11];
    static_assert(sizeof(a) == sizeof(w32_client_pfn_a) && sizeof(w) == sizeof(w32_client_pfn_w) &&
                  sizeof(wk) == sizeof(w32_client_workers), "client PFN array size mismatch");
    NTSTATUS pst = 0;
    if (client_procsA && !w32_peek_copy_st(a, client_procsA, sizeof(a), &pst))
        return pst;
    if (client_procsW && !w32_peek_copy_st(w, client_procsW, sizeof(w), &pst))
        return pst;
    if (client_workers && !w32_peek_copy_st(wk, client_workers, sizeof(wk), &pst))
        return pst;
    pthread_mutex_lock(&w32_state_lock);
    if (client_procsA) memcpy(w32_client_pfn_a, a, sizeof(w32_client_pfn_a));
    if (client_procsW) memcpy(w32_client_pfn_w, w, sizeof(w32_client_pfn_w));
    if (client_workers) memcpy(w32_client_workers, wk, sizeof(w32_client_workers));
    w32_client_user_mod = user_module;
    pthread_mutex_unlock(&w32_state_lock);
    return W32_ST_SUCCESS;
}

static WINAPI BOOL tt_NtUserIsChildWindowDpiMessageEnabled(HWND hwnd)
{
    W32_FN(BOOL, "user32", IsWindow, HWND);
    if (!fn || !fn(hwnd)) { tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return FALSE; }
    W32_FN2(HANDLE, "user32", GetWindowDpiAwarenessContext, HWND);
    if (!p_GetWindowDpiAwarenessContext) return FALSE;
    ULONG ctx = (ULONG)(uintptr_t)p_GetWindowDpiAwarenessContext(hwnd);
    /* Enabled for Per-Monitor Aware v2 (awareness == 2 && version >= 2) */
    return ((ctx & 0xFu) == 2u && ((ctx >> 4) & 0xFu) >= 2u) ? TRUE : FALSE;
}

static WINAPI UINT tt_NtUserMapVirtualKeyEx(UINT code, UINT type, HANDLE layout W32_X86_MORE(ULONG))
{
    W32_FN(UINT, "user32", MapVirtualKeyExW, UINT, UINT, HANDLE);
    return fn ? fn(code, type, layout) : 0;
}

static WINAPI INT tt_NtUserMenuItemFromPoint(HWND hwnd, HMENU handle, int x, int y)
{
    W32_POINT pt{ x, y };
    W32_FN(INT, "user32", MenuItemFromPoint, HWND, HMENU, W32_POINT);
    return fn ? fn(hwnd, handle, pt) : -1;
}

struct W32_MEASUREITEMSTRUCT { UINT CtlType, CtlID, itemID, itemWidth, itemHeight; ULONG_PTR itemData; };
struct W32_DELETEITEMSTRUCT { UINT CtlType, CtlID, itemID; HWND hwndItem; ULONG_PTR itemData; };
struct W32_COMPAREITEMSTRUCT { UINT CtlType, CtlID; HWND hwndItem; UINT itemID1; ULONG_PTR itemData1; UINT itemID2; ULONG_PTR itemData2; DWORD dwLocaleId; };
struct W32_WINDOWPOS { HWND hwnd, hwndInsertAfter; int x, y, cx, cy; UINT flags; };
struct W32_COPYDATASTRUCT { ULONG_PTR dwData; DWORD cbData; void *lpData; };
struct W32_MDINEXTMENU { HMENU hmenuIn, hmenuNext; HWND hwndNext; };
struct W32_MDICREATESTRUCT { const void *szClass, *szTitle; HANDLE hOwner; int x, y, cx, cy; DWORD style; LPARAM lParam; };
struct W32_COMBOBOXINFO { DWORD cbSize; W32_RECT rcItem, rcButton; DWORD stateButton; HWND hwndCombo, hwndItem, hwndList; };

static LRESULT w32_send_msg_call(HWND hwnd, UINT msg, WPARAM wparam, LPARAM lparam, BOOL ansi)
{
    auto send_fn = [&](HWND h, UINT m, WPARAM wp, LPARAM lp) -> LRESULT {
        if (ansi) {
            W32_FN(LRESULT, "user32", SendMessageA, HWND, UINT, WPARAM, LPARAM);
            return fn ? fn(h, m, wp, lp) : 0;
        }
        W32_FN(LRESULT, "user32", SendMessageW, HWND, UINT, WPARAM, LPARAM);
        return fn ? fn(h, m, wp, lp) : 0;
    };

    if (msg == 0x002Bu /* WM_DRAWITEM */) return 0;
    /* When WH_CALLWNDPROC/WH_CALLWNDPROCRET hooks target hwnd's thread, user32_hooks.cpp
     * marshals and isolates lParam across hooks and wndproc; unhooked threads still marshal here. */
    if (tt_user32::thread_sent_hooked_for(hwnd))
        return send_fn(hwnd, msg, wparam, lparam);

    alignas(16) uint8_t sbuf[2560];
    tt::GuestScratchBuf hbuf;
    auto stack_guest_ok = [](const void *p, size_t sz) -> bool {
        if (!sz) return true;
        uintptr_t umax = tt_probe_user_max();
        uintptr_t a = (uintptr_t)p;
        bool on_host = ::tt_syscall_on_stack(a);
#ifdef __x86_64__
        on_host = on_host || tt::tt_ntb_on_stack_fn(a);
#endif
        return !on_host && a <= umax && umax - a >= sz - 1u;
    };
    auto alloc_tmp = [&](size_t sz) -> uint8_t * {
        if (sz <= sizeof(sbuf) && stack_guest_ok(sbuf, sz)) { memset(sbuf, 0, sz); return sbuf; }
        return hbuf.alloc(sz) ? hbuf.get() : nullptr;
    };

    auto send_struct = [&](size_t sz, bool copy_in, bool copy_out) -> LRESULT {
        if (!lparam) return send_fn(hwnd, msg, wparam, lparam);
        if (copy_in && !w32_probe_r((const void *)lparam, sz)) return 0;
        if (copy_out && !w32_probe_w((void *)lparam, sz)) return 0;
        uint8_t *buf = alloc_tmp(sz);
        if (!buf) return 0;
        if (copy_in && !w32_peek_copy_st(buf, (const void *)lparam, sz, nullptr)) return 0;
        LRESULT r = send_fn(hwnd, msg, wparam, (LPARAM)buf);
        if (copy_out) (void)tt_poke_copy((void *)lparam, buf, sz);
        return r;
    };

    switch (msg) {
    case 0x0083u: /* WM_NCCALCSIZE */
        return send_struct(wparam ? (3u * sizeof(W32_RECT) + sizeof(void *)) : sizeof(W32_RECT), true, true);
    case 0x0216u: /* WM_MOVING */
    case 0x0214u: /* WM_SIZING */
    case 0x00B3u: /* EM_SETRECT */
    case 0x00B4u: /* EM_SETRECTNP */
    case 0x0198u: /* LB_GETITEMRECT */
        return send_struct(sizeof(W32_RECT), true, true);
    case 0x00B2u: /* EM_GETRECT */
    case 0x0152u: /* CB_GETDROPPEDCONTROLRECT */
        return send_struct(sizeof(W32_RECT), false, true);
    case 0x0024u: /* WM_GETMINMAXINFO */
        return send_struct(40u, true, true);
    case 0x002Cu: /* WM_MEASUREITEM */
        return send_struct(sizeof(W32_MEASUREITEMSTRUCT), true, true);
    case 0x002Du: /* WM_DELETEITEM */
        return send_struct(sizeof(W32_DELETEITEMSTRUCT), true, false);
    case 0x0039u: /* WM_COMPAREITEM */
        return send_struct(sizeof(W32_COMPAREITEMSTRUCT), true, false);
    case 0x0046u: /* WM_WINDOWPOSCHANGING */
        return send_struct(sizeof(W32_WINDOWPOS), true, true);
    case 0x0047u: /* WM_WINDOWPOSCHANGED */
        return send_struct(sizeof(W32_WINDOWPOS), true, false);
    case 0x004Au: { /* WM_COPYDATA */
        W32_COPYDATASTRUCT cds{};
        if (!lparam || !w32_read_val((const W32_COPYDATASTRUCT *)lparam, &cds)) return 0;
        if (cds.lpData) {
            if (cds.cbData) {
                if (!w32_probe_r(cds.lpData, cds.cbData)) return 0;
                uint8_t *p = alloc_tmp(cds.cbData);
                if (!p || !w32_peek_copy_st(p, cds.lpData, cds.cbData, nullptr)) return 0;
                cds.lpData = p;
            } else {
                uint8_t *d = alloc_tmp(1);
                if (!d) return 0;
                cds.lpData = d;
            }
        }
        W32_COPYDATASTRUCT *cds_p = &cds;
        tt::GuestScratchBuf cds_sc;
        if (!stack_guest_ok(cds_p, sizeof(cds))) {
            if (!cds_sc.alloc(sizeof(cds))) return 0;
            cds_p = (W32_COPYDATASTRUCT *)cds_sc.get();
            *cds_p = cds;
        }
        return send_fn(hwnd, msg, wparam, (LPARAM)cds_p);
    }
    case 0x007Cu: /* WM_STYLECHANGING */
        return send_struct(8u, true, true);
    case 0x007Du: /* WM_STYLECHANGED */
        return send_struct(8u, true, false);
    case 0x0087u: /* WM_GETDLGCODE */
        return send_struct(sizeof(W32_MSG), true, false);
    case 0x00E9u: /* SBM_SETSCROLLINFO */
    case 0x00EAu: /* SBM_GETSCROLLINFO */
        return send_struct(28u, true, true);
    case 0x00EBu: /* SBM_GETSCROLLBARINFO */
        return send_struct(60u, true, true);
    case 0x0229u: /* WM_MDIGETACTIVE */
        return send_struct(sizeof(BOOL), false, true);
    case 0x00B0u: /* EM_GETSEL */
    case 0x00E3u: /* SBM_GETRANGE */
    case 0x0140u: { /* CB_GETEDITSEL */
        DWORD *pair = (DWORD *)alloc_tmp(2u * sizeof(DWORD));
        if (!pair) return 0;
        if (wparam) (void)w32_read_val((const DWORD *)wparam, &pair[0]);
        if (lparam) (void)w32_read_val((const DWORD *)lparam, &pair[1]);
        LRESULT r = send_fn(hwnd, msg, (WPARAM)&pair[0], lparam ? (LPARAM)&pair[1] : 0);
        if (wparam) (void)tt_poke_copy((void *)wparam, &pair[0], sizeof(DWORD));
        if (lparam) (void)tt_poke_copy((void *)lparam, &pair[1], sizeof(DWORD));
        return r;
    }
    case 0x0213u: /* WM_NEXTMENU */
        return send_struct(sizeof(W32_MDINEXTMENU), true, true);
    case 0x0220u: /* WM_MDICREATE */
        return send_struct(sizeof(W32_MDICREATESTRUCT), true, false);
    case 0x0164u: { /* CB_GETCOMBOBOXINFO */
        if (!lparam || !w32_probe_r((const void *)lparam, sizeof(W32_COMBOBOXINFO)) ||
            !w32_probe_w((void *)lparam, sizeof(W32_COMBOBOXINFO))) return 0;
        W32_COMBOBOXINFO *cbi = (W32_COMBOBOXINFO *)alloc_tmp(sizeof(W32_COMBOBOXINFO));
        if (!cbi || !w32_peek_copy_st(cbi, (const void *)lparam, sizeof(*cbi), nullptr)) return 0;
        if constexpr (sizeof(void *) == 4) cbi->cbSize = (DWORD)sizeof(*cbi);
        LRESULT r = send_fn(hwnd, msg, wparam, (LPARAM)cbi);
        if constexpr (sizeof(void *) == 4) cbi->cbSize = (DWORD)sizeof(*cbi);
        (void)tt_poke_copy((void *)lparam, cbi, sizeof(*cbi));
        return r;
    }
    case 0x00CBu: /* EM_SETTABSTOPS */
    case 0x0192u: { /* LB_SETTABSTOPS */
        if (!wparam || !lparam || wparam > 16384u) return send_fn(hwnd, msg, wparam, lparam);
        size_t sz = (size_t)wparam * sizeof(UINT32);
        if (!w32_probe_r((const void *)lparam, sz)) return 0;
        uint8_t *buf = alloc_tmp(sz);
        if (!buf || !w32_peek_copy_st(buf, (const void *)lparam, sz, nullptr)) return 0;
        return send_fn(hwnd, msg, wparam, (LPARAM)buf);
    }
    case 0x0191u: { /* LB_GETSELITEMS */
        if (!wparam || !lparam || wparam > 16384u) return send_fn(hwnd, msg, wparam, lparam);
        size_t sz = (size_t)wparam * sizeof(UINT32);
        if (!w32_probe_w((void *)lparam, sz)) return 0;
        uint8_t *buf = alloc_tmp(sz);
        if (!buf) return 0;
        LRESULT r = send_fn(hwnd, msg, wparam, (LPARAM)buf);
        if (r > 0) {
            size_t cnt = (size_t)r < (size_t)wparam ? (size_t)r : (size_t)wparam;
            (void)tt_poke_copy((void *)lparam, buf, cnt * sizeof(UINT32));
        }
        return r;
    }
    case 0x000Du: /* WM_GETTEXT */
    case 0x030Cu: { /* WM_ASKCBFORMATNAME */
        if (!wparam || !lparam || wparam > 65536u) return send_fn(hwnd, msg, wparam, lparam);
        size_t csz = ansi ? 1u : 2u;
        size_t bytes = (size_t)wparam * csz;
        if (!w32_probe_w((void *)lparam, bytes)) return 0;
        uint8_t *buf = alloc_tmp(bytes);
        if (!buf) return 0;
        LRESULT r = send_fn(hwnd, msg, wparam, (LPARAM)buf);
        if (msg == 0x000Du && r <= 0) {
            WCHAR z = 0;
            (void)tt_poke_copy((void *)lparam, &z, csz);
        } else {
            size_t n = 0;
            if (ansi) {
                while (n < (size_t)wparam && buf[n] != 0) n++;
            } else {
                const WCHAR *wb = (const WCHAR *)buf;
                while (n < (size_t)wparam && wb[n] != 0) n++;
            }
            size_t copy_chars = n < (size_t)wparam ? n + 1u : (size_t)wparam;
            (void)tt_poke_copy((void *)lparam, buf, copy_chars * csz);
        }
        return r;
    }
    case 0x00C4u: { /* EM_GETLINE */
        WORD cap = 0;
        if (!lparam || !w32_read_val((const WORD *)lparam, &cap) || !cap) return 0;
        size_t csz = ansi ? 1u : 2u;
        size_t bytes = (size_t)cap * csz;
        if (bytes < sizeof(WORD)) bytes = sizeof(WORD);
        if (!w32_probe_w((void *)lparam, bytes)) return 0;
        uint8_t *buf = alloc_tmp(bytes);
        if (!buf) return 0;
        memcpy(buf, &cap, sizeof(WORD));
        LRESULT r = send_fn(hwnd, msg, wparam, (LPARAM)buf);
        size_t n = 0;
        if (ansi) {
            while (n < (size_t)cap && buf[n] != 0) n++;
        } else {
            const WCHAR *wb = (const WCHAR *)buf;
            while (n < (size_t)cap && wb[n] != 0) n++;
        }
        size_t copy_chars = n < (size_t)cap ? n + 1u : (size_t)cap;
        (void)tt_poke_copy((void *)lparam, buf, copy_chars * csz);
        return r;
    }
    case 0x0148u: /* CB_GETLBTEXT */
    case 0x0189u: { /* LB_GETTEXT */
        if (!lparam) return send_fn(hwnd, msg, wparam, lparam);
        W32_FN(LONG, "user32", GetWindowLongW, HWND, int);
        DWORD st = fn ? (DWORD)fn(hwnd, -16 /* GWL_STYLE */) : 0;
        bool ownerdraw_bin = (st & 0x30u) && !(st & (msg == 0x0148u ? 0x200u /* CBS_HASSTRINGS */ : 0x40u /* LBS_HASSTRINGS */));
        if (ownerdraw_bin) {
            ULONG_PTR *item = (ULONG_PTR *)alloc_tmp(sizeof(ULONG_PTR));
            if (!item) return 0;
            LRESULT r = send_fn(hwnd, msg, wparam, (LPARAM)item);
            if (r >= 0) (void)tt_poke_copy((void *)lparam, item, sizeof(*item));
            return r;
        }
        /* the item is asked for its text whatever it said about its length */
        tt::ItemText t([&](UINT m, WPARAM w, LPARAM l) { LRESULT a = send_fn(hwnd, m, w, l); return m == msg ? a : std::max<LRESULT>(a, 0); },
                       msg, wparam, !ansi);
        if (!t.data) return 0;
        LRESULT r = t.r;
        if (r < 0) return r;
        size_t csz = ansi ? 1u : 2u;
        size_t copy_chars = (ansi ? strlen((const char *)t.data) : tt_wcslen((const WCHAR *)t.data)) + 1u;
        (void)tt_poke_copy((void *)lparam, t.data, copy_chars * csz);
        if (r > (LRESULT)copy_chars) r = (LRESULT)copy_chars;
        return r;
    }
    default:
        return send_fn(hwnd, msg, wparam, lparam);
    }
}

static WINAPI LRESULT tt_NtUserMessageCall(HWND hwnd, UINT msg, WPARAM wparam, LPARAM lparam,
    void *result_info, DWORD type, BOOL ansi)
{
    switch (type) {
    case 0x029a: /* NtUserScrollBarWndProc */
    case 0x029c: /* NtUserPopupMenuWndProc */
    case 0x029d: /* NtUserDesktopWindowProc */
    case 0x029e: { /* NtUserDefWindowProc */
        if (ansi) {
            W32_FN(LRESULT, "user32", DefWindowProcA, HWND, UINT, WPARAM, LPARAM);
            return fn ? fn(hwnd, msg, wparam, lparam) : 0;
        }
        W32_FN(LRESULT, "user32", DefWindowProcW, HWND, UINT, WPARAM, LPARAM);
        return fn ? fn(hwnd, msg, wparam, lparam) : 0;
    }
    case 0x02ab: { /* NtUserCallWindowProc */
        auto proc = (WNDPROC)result_info;
        if (!proc) return 0;
        if (ansi) {
            W32_FN(LRESULT, "user32", CallWindowProcA, WNDPROC, HWND, UINT, WPARAM, LPARAM);
            return fn ? fn(proc, hwnd, msg, wparam, lparam) : 0;
        }
        W32_FN(LRESULT, "user32", CallWindowProcW, WNDPROC, HWND, UINT, WPARAM, LPARAM);
        return fn ? fn(proc, hwnd, msg, wparam, lparam) : 0;
    }
    case 0x02b1: /* NtUserSendMessage */
        return w32_send_msg_call(hwnd, msg, wparam, lparam, ansi);
    case 0x02b3: { /* NtUserSendMessageTimeout */
        W32_SEND_MSG_TIMEOUT_PARAMS tp{};
        if (!result_info || !w32_read_val((const W32_SEND_MSG_TIMEOUT_PARAMS *)result_info, &tp) ||
            !w32_probe_w(result_info, sizeof(tp))) return 0;
        LRESULT ok = 0;
        tt::GuestScratch<ULONG_PTR> msg_res;
        if (!msg_res) return 0;
        tt::UnwindUndo msg_res_undo(msg_res.heap ? msg_res.ptr : nullptr, [](void *p) { if (p) tt_heap_free(p); });
        *msg_res.ptr = 0;
        if (ansi) {
            W32_FN(LRESULT, "user32", SendMessageTimeoutA, HWND, UINT, WPARAM, LPARAM, UINT, UINT, ULONG_PTR *);
            ok = fn ? fn(hwnd, msg, wparam, lparam, tp.flags, tp.timeout, msg_res.ptr) : 0;
        } else {
            W32_FN(LRESULT, "user32", SendMessageTimeoutW, HWND, UINT, WPARAM, LPARAM, UINT, UINT, ULONG_PTR *);
            ok = fn ? fn(hwnd, msg, wparam, lparam, tp.flags, tp.timeout, msg_res.ptr) : 0;
        }
        ULONG_PTR rval = *msg_res.ptr;
        ULONG_PTR ok_v = (ULONG_PTR)ok;
        (void)w32_poke_copy(&((W32_SEND_MSG_TIMEOUT_PARAMS *)result_info)->result, &ok_v, sizeof(ok_v), nullptr);
        return ok ? (LRESULT)rval : 0;
    }
    case 0x02b7: { /* NtUserSendNotifyMessage */
        if (ansi) {
            W32_FN(BOOL, "user32", SendNotifyMessageA, HWND, UINT, WPARAM, LPARAM);
            return fn ? fn(hwnd, msg, wparam, lparam) : 0;
        }
        W32_FN(BOOL, "user32", SendNotifyMessageW, HWND, UINT, WPARAM, LPARAM);
        return fn ? fn(hwnd, msg, wparam, lparam) : 0;
    }
    case 0x02b8: { /* NtUserSendMessageCallback */
        W32_SEND_MSG_CB_PARAMS cp{};
        if (!result_info || !w32_read_val((const W32_SEND_MSG_CB_PARAMS *)result_info, &cp)) return 0;
        if (ansi) {
            W32_FN(BOOL, "user32", SendMessageCallbackA, HWND, UINT, WPARAM, LPARAM, void *, ULONG_PTR);
            return fn ? fn(hwnd, msg, wparam, lparam, cp.callback, cp.data) : 0;
        }
        W32_FN(BOOL, "user32", SendMessageCallbackW, HWND, UINT, WPARAM, LPARAM, void *, ULONG_PTR);
        return fn ? fn(hwnd, msg, wparam, lparam, cp.callback, cp.data) : 0;
    }
    default:
        return 0;
    }
}

extern "C" { void tt_user32_modify_startup_flags(DWORD mask, DWORD flags); }
static WINAPI BOOL tt_NtUserModifyUserStartupInfoFlags(DWORD mask, DWORD flags)
{
    pthread_mutex_lock(&w32_state_lock);
    w32_startup_flags = (w32_startup_flags & ~mask) | (flags & mask);
    pthread_mutex_unlock(&w32_state_lock);
    tt_user32_modify_startup_flags(mask, flags);
    if (uint8_t *peb = tt_current_peb()) {
        void *pp_raw = nullptr;
        if (tt_peek_ptr(peb + PEB_ProcessParameters, &pp_raw) && pp_raw) {
            RTL_USER_PROCESS_PARAMETERS *pp = (RTL_USER_PROCESS_PARAMETERS *)pp_raw;
            uint32_t cur = 0;
            if (tt_peek_u32(&pp->WindowFlags, &cur))
                (void)tt_poke<true>(&pp->WindowFlags, (DWORD)((cur & ~mask) | (flags & mask)));
        }
    }
    return TRUE;
}

static WINAPI void tt_NtUserNotifyIMEStatus(HWND hwnd, UINT status W32_X86_MORE(ULONG))
{
    W32_FN(BOOL, "user32", IsWindow, HWND);
    if (!fn || !fn(hwnd)) return;
    W32_FN2(BOOL, "user32", PostMessageW, HWND, UINT, WPARAM, LPARAM);
    if (p_PostMessageW) p_PostMessageW(hwnd, 0x0282 /* WM_IME_NOTIFY */, status, 0);
}

static WINAPI BOOL tt_NtUserOpenClipboard(HWND hwnd, ULONG unk)
{
    (void)unk;
    W32_FN(BOOL, "user32", OpenClipboard, HWND);
    return fn ? fn(hwnd) : FALSE;
}

static WINAPI HANDLE tt_NtUserOpenDesktop(void *attr, DWORD flags, DWORD access)
{
    tt_oa oa{};
    NTSTATUS st = W32_ST_SUCCESS;
    if (!attr || !tt_probe_oa(attr, oa, &st) || !oa.has_name) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return nullptr;
    }
    W32_FN(HANDLE, "user32", OpenDesktopW, const WCHAR *, DWORD, BOOL, DWORD);
    return fn ? fn((const WCHAR *)oa.name.c_str(), flags, FALSE, access) : nullptr;
}

static WINAPI HANDLE tt_NtUserOpenWindowStation(void *attr, DWORD access)
{
    tt_oa oa{};
    NTSTATUS st = W32_ST_SUCCESS;
    if (!attr || !tt_probe_oa(attr, oa, &st) || !oa.has_name) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return nullptr;
    }
    W32_FN(HANDLE, "user32", OpenWindowStationW, const WCHAR *, BOOL, DWORD);
    return fn ? fn((const WCHAR *)oa.name.c_str(), FALSE, access) : nullptr;
}

static WINAPI BOOL tt_NtUserPeekMessage(W32_MSG *msg_out, HWND hwnd, UINT first, UINT last, UINT flags W32_X86_MORE(ULONG))
{
    if (!msg_out || !w32_probe_w(msg_out, sizeof(*msg_out))) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    W32_FN(BOOL, "user32", PeekMessageW, W32_MSG *, HWND, UINT, UINT, UINT);
    return fn ? fn(msg_out, hwnd, first, last, flags) : FALSE;
}

static WINAPI BOOL tt_NtUserPostMessage(HWND hwnd, UINT msg, WPARAM wparam, LPARAM lparam)
{
    W32_FN(BOOL, "user32", PostMessageW, HWND, UINT, WPARAM, LPARAM);
    return fn ? fn(hwnd, msg, wparam, lparam) : FALSE;
}

static WINAPI BOOL tt_NtUserPostQuitMessage(INT exit_code)
{
    W32_FN(void, "user32", PostQuitMessage, INT);
    if (!fn) return FALSE;
    fn(exit_code);
    return TRUE;
}

static WINAPI TT_NOSP LONG tt_NtUserQueryDisplayConfig(UINT32 flags, UINT32 *paths_count, void *paths,
    UINT32 *modes_count, void *modes W32_X64_ONLY(UINT32 *topology_id))
{
#if !TT_64
    UINT32 *topology_id = nullptr;
#endif
    if (!paths_count || !modes_count || !w32_probe_w(paths_count, sizeof(UINT32)) ||
        !w32_probe_w(modes_count, sizeof(UINT32)))
        return ERROR_INVALID_PARAMETER;
    if (topology_id && !w32_probe_w(topology_id, sizeof(UINT32))) return ERROR_INVALID_PARAMETER;
    UINT32 pc = 0, mc = 0;
    if (!tt_peek_u32(paths_count, &pc) || !tt_peek_u32(modes_count, &mc))
        return ERROR_NOACCESS;
    size_t pb = 0, mb = 0;
    if (paths && pc && (!w32_mul_ok(pc, 72u, &pb) || !w32_probe_w(paths, pb)))
        return ERROR_NOACCESS;
    if (modes && mc && (!w32_mul_ok(mc, 64u, &mb) || !w32_probe_w(modes, mb)))
        return ERROR_NOACCESS;
    W32_FN(LONG, "user32", QueryDisplayConfig, UINT32, UINT32 *, void *, UINT32 *, void *, UINT32 *);
    return fn ? fn(flags, paths_count, paths, modes_count, modes, topology_id) : ERROR_NOT_SUPPORTED;
}

static WINAPI HWND tt_NtUserRealChildWindowFromPoint(HWND parent, LONG x, LONG y)
{
    W32_POINT pt{ x, y };
    W32_FN(HWND, "user32", RealChildWindowFromPoint, HWND, W32_POINT);
    return fn ? fn(parent, pt) : nullptr;
}

static WINAPI WORD tt_NtUserRegisterClassExWOW(const W32_WNDCLASSEXW *wc, UNICODE_STRING *name,
    UNICODE_STRING *version, void *menu_name, DWORD fnid, DWORD flags, DWORD *wow)
{
    (void)version; (void)fnid; (void)wow;
    if (!wc || !w32_probe_r(wc, sizeof(*wc))) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
    std::u16string nbuf, mbuf;
    const WCHAR *nw = nullptr;
    if (name && !w32_probe_us(name, true, nbuf, &nw)) return 0;
    W32_WNDCLASSEXW copy = *wc;
    copy.cbSize = sizeof(copy);
    if (nw) {
        copy.lpszClassName = nw;
    } else if ((uintptr_t)copy.lpszClassName > 0xFFFFu) {
        if (!w32_probe_wstr(copy.lpszClassName, nbuf)) return 0;
        copy.lpszClassName = (const WCHAR *)nbuf.c_str();
    }
    if (menu_name) {
        if ((uintptr_t)menu_name <= 0xFFFFu) {
            copy.lpszMenuName = (const WCHAR *)menu_name;
        } else {
            if (!w32_probe_wstr((const WCHAR *)menu_name, mbuf)) return 0;
            copy.lpszMenuName = (const WCHAR *)mbuf.c_str();
        }
    } else if ((uintptr_t)copy.lpszMenuName > 0xFFFFu) {
        if (!w32_probe_wstr(copy.lpszMenuName, mbuf)) return 0;
        copy.lpszMenuName = (const WCHAR *)mbuf.c_str();
    }
    bool ansi = (flags & 1u /* CSF_ANSIPROC */) != 0;
    if (ansi) {
        W32_WNDCLASSEXA wca{};
        wca.cbSize = sizeof(wca);
        wca.style = copy.style;
        wca.lpfnWndProc = copy.lpfnWndProc;
        wca.cbClsExtra = copy.cbClsExtra;
        wca.cbWndExtra = copy.cbWndExtra;
        wca.hInstance = copy.hInstance;
        wca.hIcon = copy.hIcon;
        wca.hCursor = copy.hCursor;
        wca.hbrBackground = copy.hbrBackground;
        wca.hIconSm = copy.hIconSm;
        const bool cls_str = (uintptr_t)copy.lpszClassName > 0xFFFFu;
        const bool menu_str = (uintptr_t)copy.lpszMenuName > 0xFFFFu;
        tt::A8 ca(cls_str ? copy.lpszClassName : nullptr);
        tt::A8 ma(menu_str ? copy.lpszMenuName : nullptr);
        if ((cls_str && !ca.c_str()) || (menu_str && !ma.c_str())) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return 0; }
        wca.lpszClassName = cls_str ? ca.c_str() : (const char *)copy.lpszClassName;
        wca.lpszMenuName = menu_str ? ma.c_str() : (const char *)copy.lpszMenuName;
        W32_FN(WORD, "user32", RegisterClassExA, const W32_WNDCLASSEXA *);
        return fn ? fn(&wca) : 0;
    }
    W32_FN(WORD, "user32", RegisterClassExW, const W32_WNDCLASSEXW *);
    return fn ? fn(&copy) : 0;
}

static WINAPI BOOL tt_NtUserRegisterTouchPadCapable(BOOL capable)
{
    pthread_mutex_lock(&w32_state_lock);
    w32_touchpad_capable = capable ? TRUE : FALSE;
    pthread_mutex_unlock(&w32_state_lock);
    return TRUE;
}

static WINAPI WORD tt_NtUserRegisterWindowMessage(UNICODE_STRING *name)
{
    if (!name) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
    std::u16string nbuf;
    const WCHAR *nw = nullptr;
    if (!w32_probe_us(name, false, nbuf, &nw) || !nw || !*nw) return 0;
    W32_FN(UINT, "user32", RegisterWindowMessageW, const WCHAR *);
    return fn ? (WORD)fn(nw) : 0;
}

static WINAPI HANDLE tt_NtUserRemoveProp(HWND hwnd, const WCHAR *str)
{
    if (!str || (uintptr_t)str > 0xFFFFu) return nullptr;
    W32_FN(HANDLE, "user32", RemovePropW, HWND, const WCHAR *);
    if (!fn) return nullptr;
    if ((uintptr_t)str >= 0xC000u) {
        DWORD saved = tt_get_last_error();
        W32_FN2(UINT, "kernel32", GlobalGetAtomNameW, WORD, WCHAR *, int);
        WCHAR buf[256];
        UINT n = p_GlobalGetAtomNameW ? p_GlobalGetAtomNameW((WORD)(uintptr_t)str, buf, 256) : 0;
        tt_set_last_error(saved);
        if (n > 0) {
            if (HANDLE r = fn(hwnd, buf)) return r;
        }
    }
    return fn(hwnd, str);
}

static WINAPI INT tt_NtUserScheduleDispatchNotification(HWND hwnd)
{
    W32_FN(BOOL, "user32", IsWindow, HWND);
    return (fn && fn(hwnd)) ? 2 : 0;
}

static WINAPI HANDLE tt_NtUserSelectPalette(HDC hdc, HANDLE palette, WORD force_background)
{
    W32_FN(HANDLE, "gdi32", SelectPalette, HDC, HANDLE, BOOL);
    return fn ? fn(hdc, palette, force_background ? TRUE : FALSE) : nullptr;
}

static WINAPI DWORD tt_NtUserSetClassLong(HWND hwnd, INT offset, LONG newval, BOOL ansi)
{
    if (ansi) {
        W32_FN(DWORD, "user32", SetClassLongA, HWND, INT, LONG);
        return fn ? fn(hwnd, offset, newval) : 0;
    }
    W32_FN(DWORD, "user32", SetClassLongW, HWND, INT, LONG);
    return fn ? fn(hwnd, offset, newval) : 0;
}

static WINAPI ULONG_PTR tt_NtUserSetClassLongPtr(HWND hwnd, INT offset, LONG_PTR newval, BOOL ansi)
{
    if (ansi) {
        W32_FN(ULONG_PTR, "user32", SetClassLongPtrA, HWND, INT, LONG_PTR);
        return fn ? fn(hwnd, offset, newval) : 0;
    }
    W32_FN(ULONG_PTR, "user32", SetClassLongPtrW, HWND, INT, LONG_PTR);
    return fn ? fn(hwnd, offset, newval) : 0;
}

static WINAPI TT_NOSP NTSTATUS tt_NtUserSetClipboardData(UINT format, HANDLE handle, W32_SET_CLIPBOARD_PARAMS *params)
{
    W32_SET_CLIPBOARD_PARAMS snap{};
    NTSTATUS pst = 0;
    if (params) {
        if (!w32_probe_w_st(params, sizeof(*params), &pst)) return pst;
        if (!w32_peek_copy_st(&snap, params, sizeof(snap), &pst)) return pst;
    }
    HANDLE h = handle;
    bool allocated = false;
    if (!h && params && snap.data && snap.size) {
        if (!w32_probe_r_st(snap.data, snap.size, &pst)) return pst;
        h = tt_GlobalAlloc(0x0002 /* GMEM_MOVEABLE */, snap.size);
        if (!h) return W32_ST_NO_MEMORY;
        void *dst = tt_GlobalLock(h);
        if (!dst) {
            tt_GlobalFree(h);
            return W32_ST_NO_MEMORY;
        }
        bool ok = w32_peek_copy_st(dst, snap.data, snap.size, &pst);
        tt_GlobalUnlock(h);
        if (!ok) {
            tt_GlobalFree(h);
            return pst;
        }
        allocated = true;
    }
    W32_FN2(HANDLE, "user32", SetClipboardData, UINT, HANDLE);
    if (!p_SetClipboardData) {
        if (allocated && h) tt_GlobalFree(h);
        return W32_ST_UNSUCCESSFUL;
    }
    tt_set_last_error(0);
    HANDLE r = p_SetClipboardData(format, h);
    DWORD err = tt_get_last_error();
    if (!r && (h || err != 0)) {
        if (allocated && h) tt_GlobalFree(h);
        return W32_ST_UNSUCCESSFUL;
    }
    if (params) {
        W32_FN2(DWORD, "user32", GetClipboardSequenceNumber, void);
        UINT seqno = p_GetClipboardSequenceNumber ? p_GetClipboardSequenceNumber() : 0;
        (void)w32_poke_copy(&params->seqno, &seqno, sizeof(seqno), nullptr);
    }
    return W32_ST_SUCCESS;
}

static WINAPI BOOL tt_NtUserSetCursorIconData(HANDLE cursor, UNICODE_STRING *module, UNICODE_STRING *res_name,
    W32_CURSORICON_DESC *desc)
{
    W32_CURSORICON_DESC d{};
    if (!cursor || !desc || !w32_probe_r(desc, sizeof(*desc)) || !tt_peek_copy(&d, desc, sizeof(d))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    std::u16string mbuf, rbuf;
    const WCHAR *mw = nullptr, *rw = nullptr;
    if (module && !w32_probe_us(module, false, mbuf, &mw)) return FALSE;
    if (res_name && !w32_probe_us(res_name, true, rbuf, &rw)) return FALSE;
    W32_CURSORICON_FRAME f0{};
    if (d.frames) {
        if (!w32_read_val(d.frames, &f0)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    }
    w32_icon_cache_entry e{};
    e.hicon = cursor;
    e.module = std::move(mbuf);
    e.res_name = std::move(rbuf);
    e.rsrc = d.rsrc;
    e.width = f0.width;
    e.height = f0.height;
    e.num_steps = d.num_steps;
    e.delay = d.delay;
    e.color = f0.color;
    e.alpha = f0.alpha;
    e.mask = f0.mask;
    e.hotspot = f0.hotspot;
    pthread_mutex_lock(&w32_state_lock);
    auto it_im = w32_icon_meta.find((uintptr_t)cursor);
    if (it_im != w32_icon_meta.end()) {
        it_im->second = std::move(e);
    } else {
        if (!tt::try_hash_insert_probe(w32_icon_meta)) {
            pthread_mutex_unlock(&w32_state_lock);
            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return FALSE;
        }
        w32_icon_meta.emplace((uintptr_t)cursor, std::move(e));
    }
    w32_sync_icon_count_locked();
    pthread_mutex_unlock(&w32_state_lock);
    return TRUE;
}

static WINAPI BOOL tt_NtUserSetProcessDpiAwarenessContext(ULONG awareness, ULONG unknown)
{
    (void)unknown;
    int32_t s = (int32_t)awareness;
    if (s < 0 && s >= -5) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    BOOL ok = tt_user32_set_process_dpi_ctx_nt(awareness);
    if (ok) __atomic_store_n(&w32_proc_dpi_ctx_raw, awareness, __ATOMIC_RELEASE);
    return ok;
}

static WINAPI BOOL tt_NtUserSetProp(HWND hwnd, const WCHAR *str, HANDLE handle)
{
    if (!str || (uintptr_t)str > 0xFFFFu) return FALSE;
    W32_FN(BOOL, "user32", SetPropW, HWND, const WCHAR *, HANDLE);
    if (!fn) return FALSE;
    if ((uintptr_t)str >= 0xC000u) {
        DWORD saved = tt_get_last_error();
        W32_FN2(UINT, "kernel32", GlobalGetAtomNameW, WORD, WCHAR *, int);
        WCHAR buf[256];
        UINT n = p_GlobalGetAtomNameW ? p_GlobalGetAtomNameW((WORD)(uintptr_t)str, buf, 256) : 0;
        tt_set_last_error(saved);
        if (n > 0) return fn(hwnd, buf, handle);
    }
    return fn(hwnd, str, handle);
}

static WINAPI BOOL tt_NtUserSetSysColors(INT count, const INT *colors, const DWORD *values W32_X86_MORE(ULONG))
{
    if (count < 0) return FALSE;
    if (!count) return TRUE;
    size_t cb = 0;
    if (!colors || !values || !w32_mul_ok((size_t)count, sizeof(INT), &cb) ||
        !w32_probe_r(colors, cb) || !w32_probe_r(values, cb)) {
        tt_set_last_error(ERROR_NOACCESS);
        return FALSE;
    }
    W32_FN(BOOL, "user32", SetSysColors, INT, const INT *, const DWORD *);
    return fn ? fn(count, colors, values) : FALSE;
}

static WINAPI UINT_PTR tt_NtUserSetSystemTimer(HWND hwnd, UINT_PTR id, UINT timeout)
{
    W32_FN(UINT_PTR, "user32", SetSystemTimer, HWND, UINT_PTR, UINT, void *);
    return fn ? fn(hwnd, id, timeout, nullptr) : 0;
}

static WINAPI HANDLE tt_NtUserSetWinEventHook(DWORD event_min, DWORD event_max, HINSTANCE inst,
    UNICODE_STRING *module, void *proc, DWORD pid, DWORD tid, DWORD flags)
{
    (void)module;
    W32_FN(HANDLE, "user32", SetWinEventHook, DWORD, DWORD, HINSTANCE, void *, DWORD, DWORD, DWORD);
    return fn ? fn(event_min, event_max, inst, proc, pid, tid, flags) : nullptr;
}

static WINAPI BOOL tt_NtUserSetWindowFNID(HWND hwnd, WORD fnid)
{
    W32_FN(BOOL, "user32", IsWindow, HWND);
    if (!fn || !fn(hwnd)) return FALSE;
    pthread_mutex_lock(&w32_state_lock);
    auto it_fn = w32_hwnd_fnid.find((uintptr_t)hwnd);
    if (it_fn != w32_hwnd_fnid.end()) {
        it_fn->second = fnid;
    } else {
        if (!tt::try_hash_insert_probe(w32_hwnd_fnid)) {
            pthread_mutex_unlock(&w32_state_lock);
            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return FALSE;
        }
        w32_hwnd_fnid.emplace((uintptr_t)hwnd, fnid);
    }
    w32_sync_hwnd_count_locked();
    pthread_mutex_unlock(&w32_state_lock);
    return TRUE;
}

static WINAPI LONG tt_NtUserSetWindowLong(HWND hwnd, INT offset, LONG newval, BOOL ansi)
{
    if (ansi) {
        W32_FN(LONG, "user32", SetWindowLongA, HWND, INT, LONG);
        return fn ? fn(hwnd, offset, newval) : 0;
    }
    W32_FN(LONG, "user32", SetWindowLongW, HWND, INT, LONG);
    return fn ? fn(hwnd, offset, newval) : 0;
}

static WINAPI LONG_PTR tt_NtUserSetWindowLongPtr(HWND hwnd, INT offset, LONG_PTR newval, BOOL ansi)
{
    if (ansi) {
        W32_FN(LONG_PTR, "user32", SetWindowLongPtrA, HWND, INT, LONG_PTR);
        return fn ? fn(hwnd, offset, newval) : 0;
    }
    W32_FN(LONG_PTR, "user32", SetWindowLongPtrW, HWND, INT, LONG_PTR);
    return fn ? fn(hwnd, offset, newval) : 0;
}

static WINAPI HANDLE tt_NtUserSetWindowsHookEx(HINSTANCE inst, UNICODE_STRING *module, DWORD tid,
    INT id, void *proc, BOOL ansi)
{
    (void)module;
    if (ansi) {
        W32_FN(HANDLE, "user32", SetWindowsHookExA, INT, void *, HINSTANCE, DWORD);
        return fn ? fn(id, proc, inst, tid) : nullptr;
    }
    W32_FN(HANDLE, "user32", SetWindowsHookExW, INT, void *, HINSTANCE, DWORD);
    return fn ? fn(id, proc, inst, tid) : nullptr;
}

static WINAPI BOOL tt_NtUserSystemParametersInfo(UINT action, UINT val, void *ptr, UINT winini)
{
    W32_FN(BOOL, "user32", SystemParametersInfoW, UINT, UINT, void *, UINT);
    return fn ? fn(action, val, ptr, winini) : FALSE;
}

static WINAPI BOOL tt_NtUserSystemParametersInfoForDpi(UINT action, UINT val, void *ptr, UINT winini, UINT dpi)
{
    W32_FN(BOOL, "user32", SystemParametersInfoForDpi, UINT, UINT, void *, UINT, UINT);
    return fn ? fn(action, val, ptr, winini, dpi) : FALSE;
}

static WINAPI BOOL tt_NtUserThunkedMenuInfo(HMENU menu, const W32_MENUINFO *info)
{
    if (!info || !w32_probe_r(info, sizeof(*info))) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    W32_FN(BOOL, "user32", SetMenuInfo, HMENU, const W32_MENUINFO *);
    return fn ? fn(menu, info) : FALSE;
}

static WINAPI UINT tt_NtUserThunkedMenuItemInfo(HMENU menu, UINT pos, UINT flags, UINT method,
    W32_MENUITEMINFOW *info, UNICODE_STRING *str)
{
    std::u16string sbuf;
    const WCHAR *sw = nullptr;
    if (str && !w32_probe_us(str, false, sbuf, &sw)) return 0;
    constexpr UINT mii_nt4 = (UINT)offsetof(W32_MENUITEMINFOW, hbmpItem);
    constexpr UINT mii_full = (UINT)sizeof(W32_MENUITEMINFOW);
    switch (method) {
    case 0: { /* NtUserSetMenuItemInfo */
        UINT cb = 0;
        if (!info || !w32_read_val(&info->cbSize, &cb)) { tt_set_last_error(ERROR_NOACCESS); return 0; }
        if (cb != mii_nt4 && cb != mii_full) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
        W32_MENUITEMINFOW copy{};
        if (!w32_probe_r(info, cb) || !tt_peek_copy(&copy, info, cb)) { tt_set_last_error(ERROR_NOACCESS); return 0; }
        copy.cbSize = cb;
        if (sw) { copy.dwTypeData = (WCHAR *)sw; copy.cch = (UINT)sbuf.size(); }
        W32_FN(BOOL, "user32", SetMenuItemInfoW, HMENU, UINT, BOOL, const W32_MENUITEMINFOW *);
        return (fn && fn(menu, pos, flags ? TRUE : FALSE, &copy)) ? 1 : 0;
    }
    case 1: { /* NtUserInsertMenuItem */
        UINT cb = 0;
        if (!info || !w32_read_val(&info->cbSize, &cb)) { tt_set_last_error(ERROR_NOACCESS); return 0; }
        if (cb != mii_nt4 && cb != mii_full) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
        W32_MENUITEMINFOW copy{};
        if (!w32_probe_r(info, cb) || !tt_peek_copy(&copy, info, cb)) { tt_set_last_error(ERROR_NOACCESS); return 0; }
        copy.cbSize = cb;
        if (sw) { copy.dwTypeData = (WCHAR *)sw; copy.cch = (UINT)sbuf.size(); }
        W32_FN(BOOL, "user32", InsertMenuItemW, HMENU, UINT, BOOL, const W32_MENUITEMINFOW *);
        return (fn && fn(menu, pos, flags ? TRUE : FALSE, &copy)) ? 1 : 0;
    }
    case 2: { /* NtUserCheckMenuRadioItem */
        W32_MENUITEMINFOW copy{};
        if (!info || !w32_probe_r(info, mii_nt4) || !tt_peek_copy(&copy, info, mii_nt4)) return 0;
        W32_FN(BOOL, "user32", CheckMenuRadioItem, HMENU, UINT, UINT, UINT, UINT);
        return (fn && fn(menu, pos, copy.cch, copy.fMask, flags)) ? 1 : 0;
    }
    case 3: { /* NtUserGetMenuDefaultItem */
        W32_FN(UINT, "user32", GetMenuDefaultItem, HMENU, UINT, UINT);
        return fn ? fn(menu, pos, flags) : (UINT)-1;
    }
    case 4: { /* NtUserGetMenuItemID */
        W32_FN(UINT, "user32", GetMenuItemID, HMENU, INT);
        return fn ? fn(menu, (INT)pos) : (UINT)-1;
    }
    case 5: { /* NtUserGetMenuItemInfoA */
        UINT cb = 0;
        if (!info || !w32_read_val(&info->cbSize, &cb)) { tt_set_last_error(ERROR_NOACCESS); return 0; }
        if (cb != mii_nt4 && cb != mii_full) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
        if (!w32_probe_w(info, cb)) { tt_set_last_error(ERROR_NOACCESS); return 0; }
        W32_FN(BOOL, "user32", GetMenuItemInfoA, HMENU, UINT, BOOL, void *);
        return (fn && fn(menu, pos, flags ? TRUE : FALSE, info)) ? 1 : 0;
    }
    case 6: { /* NtUserGetMenuItemInfoW */
        UINT cb = 0;
        if (!info || !w32_read_val(&info->cbSize, &cb)) { tt_set_last_error(ERROR_NOACCESS); return 0; }
        if (cb != mii_nt4 && cb != mii_full) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
        if (!w32_probe_w(info, cb)) { tt_set_last_error(ERROR_NOACCESS); return 0; }
        W32_FN(BOOL, "user32", GetMenuItemInfoW, HMENU, UINT, BOOL, void *);
        return (fn && fn(menu, pos, flags ? TRUE : FALSE, info)) ? 1 : 0;
    }
    case 7: { /* NtUserGetMenuState */
        W32_FN(UINT, "user32", GetMenuState, HMENU, UINT, UINT);
        return fn ? fn(menu, pos, flags) : (UINT)-1;
    }
    case 8: { /* NtUserGetSubMenu — Wine/Windows NtUserThunkedMenuItemInfo ABI returns 32-bit UINT */
        W32_FN(HMENU, "user32", GetSubMenu, HMENU, INT);
        return fn ? (UINT)(uintptr_t)fn(menu, (INT)pos) : 0;
    }
    default:
        return 0;
    }
}

static WINAPI BOOL tt_NtUserTranslateMessage(const W32_MSG *msg, UINT flags)
{
    (void)flags;
    if (!msg || !w32_probe_r(msg, sizeof(*msg))) return FALSE;
    W32_FN(BOOL, "user32", TranslateMessage, const W32_MSG *);
    return fn ? fn(msg) : FALSE;
}

static WINAPI BOOL tt_NtUserUnregisterClass(UNICODE_STRING *name, HINSTANCE instance, void **menu_name)
{
    if (menu_name && !w32_probe_w(menu_name, sizeof(*menu_name))) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    std::u16string nbuf;
    const WCHAR *nw = nullptr;
    if (!w32_probe_us(name, true, nbuf, &nw)) return FALSE;
    if (menu_name) {
        void *nil = nullptr;
        if (!tt_poke_copy(menu_name, &nil, sizeof nil)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    }
    W32_FN(BOOL, "user32", UnregisterClassW, const WCHAR *, HINSTANCE);
    return fn ? fn(nw, instance) : FALSE;
}

static WINAPI TT_NOSP BOOL tt_NtUserUpdateLayeredWindow(HWND hwnd, HDC hdc_dst, const W32_POINT *pts_dst, const W32_SIZE *size,
    HDC hdc_src, const W32_POINT *pts_src, DWORD key, const W32_BLEND *blend, DWORD flags, const W32_RECT *dirty)
{
    if (pts_dst && !w32_probe_r(pts_dst, sizeof(*pts_dst))) return FALSE;
    if (size && !w32_probe_r(size, sizeof(*size))) return FALSE;
    if (pts_src && !w32_probe_r(pts_src, sizeof(*pts_src))) return FALSE;
    if (blend && !w32_probe_r(blend, sizeof(*blend))) return FALSE;
    if (dirty && !w32_probe_r(dirty, sizeof(*dirty))) return FALSE;
    if (dirty) {
        W32_UPDATELAYEREDWINDOWINFO info{ sizeof(info), hdc_dst, pts_dst, size, hdc_src, pts_src, key, blend, flags, dirty };
        W32_FN(BOOL, "user32", UpdateLayeredWindowIndirect, HWND, const W32_UPDATELAYEREDWINDOWINFO *);
        if (fn) return fn(hwnd, &info);
    }
    W32_FN(BOOL, "user32", UpdateLayeredWindow, HWND, HDC, const W32_POINT *, const W32_SIZE *, HDC, const W32_POINT *, DWORD, const W32_BLEND *, DWORD);
    return fn ? fn(hwnd, hdc_dst, pts_dst, size, hdc_src, pts_src, key, blend, flags) : FALSE;
}

static WINAPI WORD tt_NtUserVkKeyScanEx(WCHAR chr, HANDLE layout W32_X86_MORE(ULONG))
{
    W32_FN(SHORT, "user32", VkKeyScanExW, WCHAR, HANDLE);
    return fn ? (WORD)fn(chr, layout) : (WORD)-1;
}

static WINAPI DWORD tt_NtUserWaitForInputIdle(HANDLE process, DWORD timeout, BOOL wow)
{
    (void)wow;
    W32_FN(DWORD, "user32", WaitForInputIdle, HANDLE, DWORD);
    return fn ? fn(process, timeout) : (DWORD)-1;
}

static WINAPI HWND tt_NtUserWindowFromPoint(LONG x, LONG y)
{
    W32_POINT pt{ x, y };
    W32_FN(HWND, "user32", WindowFromPoint, W32_POINT);
    return fn ? fn(pt) : nullptr;
}

/* ============================================================================
 * SECTION 3: 7 ADAPTERS (formerly in syscall.cpp, with full pointer probing)
 * ============================================================================ */

static WINAPI HANDLE tt_NtGdiCreateSolidBrush(DWORD color, HANDLE hbr)
{
    (void)hbr;
    W32_FN(HANDLE, "gdi32", CreateSolidBrush, DWORD);
    return fn ? fn(color) : nullptr;
}

/* Windows 10 win32u!NtUserSetMenu takes 3 args (HWND, HMENU, BOOL redraw) */
static WINAPI BOOL tt_NtUserSetMenu(HWND hwnd, HMENU hmenu, BOOL redraw)
{
    (void)redraw;
    W32_FN(BOOL, "user32", SetMenu, HWND, HMENU);
    return fn ? fn(hwnd, hmenu) : FALSE;
}

static WINAPI BOOL tt_w32_NtUserCallMsgFilter(void *msg, int code)
{
    return tt_NtUserCallMsgFilter(msg, code);
}

static WINAPI BOOL tt_NtUserDrawCaptionTemp(HWND hwnd, HDC hdc, const void *rect, HANDLE font, HANDLE icon,
    const UNICODE_STRING *str, UINT flags)
{
    if (rect && !w32_probe_r(rect, sizeof(W32_RECT))) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    std::u16string sbuf;
    const WCHAR *sw = nullptr;
    if (!w32_probe_us(str, false, sbuf, &sw)) return FALSE;
    W32_FN(BOOL, "user32", DrawCaptionTempW, HWND, HDC, const void *, HANDLE, HANDLE, const WCHAR *, UINT);
    return fn ? fn(hwnd, hdc, rect, font, icon, sw, flags) : FALSE;
}

static WINAPI HWND tt_NtUserFindWindowEx(HWND parent, HWND after, UNICODE_STRING *cls, UNICODE_STRING *title, ULONG type)
{
    (void)type;
    std::u16string cbuf, tbuf;
    const WCHAR *cw = nullptr, *tw = nullptr;
    if (!w32_probe_us(cls, true, cbuf, &cw)) return nullptr;
    if (!w32_probe_us(title, false, tbuf, &tw)) return nullptr;
    W32_FN(HWND, "user32", FindWindowExW, HWND, HWND, const WCHAR *, const WCHAR *);
    return fn ? fn(parent, after, cw, tw) : nullptr;
}

static WINAPI TT_NOSP ULONG_PTR tt_NtUserQueryWindow(HWND hwnd, ULONG cls)
{
    W32_FN(DWORD, "user32", GetWindowThreadProcessId, HWND, DWORD *);
    DWORD pid = 0;
    DWORD tid = fn ? fn(hwnd, &pid) : 0;
    if (!tid) return 0;
    switch (cls) {
    case 0: /* WindowProcess */
    case 1: /* WindowProcess2 */
        return (ULONG_PTR)pid;
    case 2: /* WindowThread */
        return (ULONG_PTR)tid;
    case 3: { W32_FN2(HWND, "user32", GetActiveWindow, void); return p_GetActiveWindow ? (ULONG_PTR)p_GetActiveWindow() : 0; }
    case 4: { W32_FN2(HWND, "user32", GetFocus, void); return p_GetFocus ? (ULONG_PTR)p_GetFocus() : 0; }
    case 5: return 0; /* WindowIsHung */
    case 7: {
        W32_FN2(HWND, "user32", GetForegroundWindow, void);
        HWND fg = p_GetForegroundWindow ? p_GetForegroundWindow() : nullptr;
        return (fg && fn(fg, nullptr) == tid) ? 1 : 0;
    }
    case 8: { W32_FN2(HWND, "imm32", ImmGetDefaultIMEWnd, HWND); return p_ImmGetDefaultIMEWnd ? (ULONG_PTR)p_ImmGetDefaultIMEWnd(hwnd) : 0; }
    case 9: { W32_FN2(HANDLE, "imm32", ImmGetContext, HWND); return p_ImmGetContext ? (ULONG_PTR)p_ImmGetContext(hwnd) : 0; }
    default:
        return 0;
    }
}

struct w32_hwnd_collect {
    std::vector<HWND> data;
    DWORD filter_tid;
    BOOL (WINAPI *enum_child)(HWND, BOOL (WINAPI *)(HWND, LPARAM), LPARAM);
    DWORD (WINAPI *get_tid)(HWND, DWORD *);
};
static WINAPI BOOL w32_hwnd_collect_cb(HWND h, LPARAM lp)
{
    auto *b = (w32_hwnd_collect *)lp;
    if (b->filter_tid && (!b->get_tid || b->get_tid(h, nullptr) != b->filter_tid)) return TRUE;
    b->data.push_back(h);
    return TRUE;
}
static WINAPI BOOL w32_hwnd_collect_tree_cb(HWND h, LPARAM lp)
{
    auto *b = (w32_hwnd_collect *)lp;
    if (!b->filter_tid || (b->get_tid && b->get_tid(h, nullptr) == b->filter_tid))
        b->data.push_back(h);
    if (b->enum_child) b->enum_child(h, w32_hwnd_collect_cb, lp);
    return TRUE;
}

static WINAPI NTSTATUS tt_NtUserBuildHwndList(HANDLE desktop, HWND parent, BOOLEAN children,
    BOOLEAN hide_immersive, ULONG tid, ULONG max_count, HWND *list, ULONG *needed)
{
    if (!needed || (max_count && !list)) return W32_ST_INVALID_PARAM;
    NTSTATUS pst = 0;
    if (!w32_probe_w_st(needed, sizeof(ULONG), &pst)) return pst;
    size_t lbytes = 0;
    if (max_count && (!w32_mul_ok(max_count, sizeof(HWND), &lbytes) || !w32_probe_w_st(list, lbytes, &pst)))
        return pst ? pst : W32_ST_ACCESS_VIOLATION;

    if (desktop) {
        WCHAR type[32] = {};
        DWORD uoi_need = 0;
        W32_FN2(BOOL, "user32", GetUserObjectInformationW, HANDLE, int, void *, DWORD, DWORD *);
        if (!p_GetUserObjectInformationW ||
            !p_GetUserObjectInformationW(desktop, 3 /* UOI_TYPE */, type, sizeof(type), &uoi_need) ||
            uoi_need != sizeof(u"Desktop") || memcmp(type, u"Desktop", sizeof(u"Desktop")) != 0)
            return W32_ST_INVALID_HANDLE;
    }

    W32_FN2(HWND, "user32", GetDesktopWindow, void);
    W32_FN2(HWND, "user32", FindWindowExW, HWND, HWND, const WCHAR *, const WCHAR *);
    W32_FN2(HWND, "user32", GetAncestor, HWND, UINT);
    HWND desktop_hwnd = p_GetDesktopWindow ? p_GetDesktopWindow() : nullptr;
    HWND msg_root = nullptr;
    if (p_FindWindowExW && p_GetAncestor) {
        if (HWND first_msg = p_FindWindowExW((HWND)(intptr_t)-3 /* HWND_MESSAGE */, nullptr, nullptr, nullptr))
            msg_root = p_GetAncestor(first_msg, 1 /* GA_PARENT */);
    }
    if (!msg_root) msg_root = (HWND)(uintptr_t)0x10000u; /* HWND_FROM_INDEX(MESSAGE_INDEX) */

    if (parent) {
        W32_FN2(BOOL, "user32", IsWindow, HWND);
        if (parent != desktop_hwnd && parent != msg_root && (!p_IsWindow || !p_IsWindow(parent)))
            return W32_ST_INVALID_HANDLE;
    }

    if (tid) {
        W32_FN2(DWORD, "kernel32", GetCurrentThreadId, void);
        if (!p_GetCurrentThreadId || tid != p_GetCurrentThreadId()) {
            W32_FN2(HANDLE, "kernel32", OpenThread, DWORD, BOOL, DWORD);
            W32_FN2(BOOL, "kernel32", CloseHandle, HANDLE);
            HANDLE ht = p_OpenThread ? p_OpenThread(0x0400u /* THREAD_QUERY_LIMITED_INFORMATION */, FALSE, tid) : nullptr;
            if (!ht) return W32_ST_INVALID_HANDLE;
            if (p_CloseHandle) p_CloseHandle(ht);
        }
    }

    W32_FN2(BOOL, "user32", EnumChildWindows, HWND, BOOL (WINAPI *)(HWND, LPARAM), LPARAM);
    W32_FN2(DWORD, "user32", GetWindowThreadProcessId, HWND, DWORD *);
    w32_hwnd_collect b{ {}, tid, p_EnumChildWindows, p_GetWindowThreadProcessId };

    auto collect_msg_children = [&]() {
        if (!p_FindWindowExW) return;
        HWND cur = nullptr;
        for (size_t guard = 0; guard < 65536u; guard++) {
            cur = p_FindWindowExW((HWND)(intptr_t)-3 /* HWND_MESSAGE */, cur, nullptr, nullptr);
            if (!cur) break;
            if (!tid || (p_GetWindowThreadProcessId && p_GetWindowThreadProcessId(cur, nullptr) == tid))
                b.data.push_back(cur);
        }
    };

    if (desktop) {
        if (!children) {
            W32_FN2(BOOL, "user32", EnumDesktopWindows, HANDLE, BOOL (WINAPI *)(HWND, LPARAM), LPARAM);
            if (p_EnumDesktopWindows) p_EnumDesktopWindows(desktop, w32_hwnd_collect_cb, (LPARAM)&b);
            if (!hide_immersive) {
                if (msg_root && (!tid || (p_GetWindowThreadProcessId && p_GetWindowThreadProcessId(msg_root, nullptr) == tid)))
                    b.data.push_back(msg_root);
                collect_msg_children();
            }
        }
    } else if (!parent) {
        if (tid) {
            b.filter_tid = 0;   /* EnumThreadWindows already filters by tid */
            W32_FN2(BOOL, "user32", EnumThreadWindows, DWORD, BOOL (WINAPI *)(HWND, LPARAM), LPARAM);
            if (p_EnumThreadWindows) p_EnumThreadWindows(tid, w32_hwnd_collect_cb, (LPARAM)&b);
            /* Win11 NtUserBuildHwndList(0,0,FALSE,FALSE,tid) enumerates top-level desktop windows, not HWND_MESSAGE */
            std::vector<HWND> filtered;
            filtered.reserve(b.data.size());
            for (HWND h : b.data) {
                tt_window *w = tt_window_get(h);
                if (w && w->message_only) continue;
                filtered.push_back(h);
            }
            b.data = std::move(filtered);
        } else {
            W32_FN2(BOOL, "user32", EnumWindows, BOOL (WINAPI *)(HWND, LPARAM), LPARAM);
            if (p_EnumWindows) p_EnumWindows(w32_hwnd_collect_cb, (LPARAM)&b);
        }
    } else if (children) {
        if (parent == desktop_hwnd) {
            W32_FN2(BOOL, "user32", EnumWindows, BOOL (WINAPI *)(HWND, LPARAM), LPARAM);
            if (p_EnumWindows) p_EnumWindows(w32_hwnd_collect_tree_cb, (LPARAM)&b);
        } else if (msg_root && parent == msg_root) {
            collect_msg_children();
        } else if (p_EnumChildWindows) {
            p_EnumChildWindows(parent, w32_hwnd_collect_cb, (LPARAM)&b);
        }
    } else {
        /* children == FALSE with non-NULL parent: enumerate parent and its following siblings in Z-order */
        if (parent == desktop_hwnd) {
            if (!tid || (p_GetWindowThreadProcessId && p_GetWindowThreadProcessId(desktop_hwnd, nullptr) == tid))
                b.data.push_back(desktop_hwnd);
            if (msg_root && (!tid || (p_GetWindowThreadProcessId && p_GetWindowThreadProcessId(msg_root, nullptr) == tid)))
                b.data.push_back(msg_root);
        } else if (msg_root && parent == msg_root) {
            if (!tid || (p_GetWindowThreadProcessId && p_GetWindowThreadProcessId(msg_root, nullptr) == tid))
                b.data.push_back(msg_root);
        } else {
            W32_FN2(HWND, "user32", GetWindow, HWND, UINT);
            HWND cur = parent;
            for (size_t guard = 0; cur && guard < 65536u; guard++) {
                if (!tid || (p_GetWindowThreadProcessId && p_GetWindowThreadProcessId(cur, nullptr) == tid))
                    b.data.push_back(cur);
                cur = p_GetWindow ? p_GetWindow(cur, 2u /* GW_HWNDNEXT */) : nullptr;
            }
        }
    }

    /* Windows always terminates NtUserBuildHwndList with HWND_BOTTOM (1) and includes it in *needed. */
    b.data.push_back((HWND)(uintptr_t)1);
    ULONG count = (ULONG)b.data.size();
    if (!w32_poke_copy(needed, &count, sizeof(count), &pst)) return pst;
    if (count > max_count) return W32_ST_BUFFER_TOO_SMALL;
    if (count && !w32_poke_copy(list, b.data.data(), (size_t)count * sizeof(HWND), &pst)) return pst;
    return W32_ST_SUCCESS;
}

/* ============================================================================
 * SECTION 4: 289 DIRECT-SIGNATURE WIN32U FORWARDERS (exact WINAPI arity & ret)
 * ============================================================================ */
static WINAPI ULONG_PTR tt_NtGdiCombineRgn(ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4) { W32_FN(ULONG_PTR, "gdi32", CombineRgn, ULONG_PTR, ULONG_PTR, ULONG_PTR, ULONG_PTR); return fn ? fn(a1, a2, a3, a4) : 0; }
static WINAPI ULONG_PTR tt_NtGdiCreateBitmap(ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4, ULONG_PTR a5) { W32_FN(ULONG_PTR, "gdi32", CreateBitmap, ULONG_PTR, ULONG_PTR, ULONG_PTR, ULONG_PTR, ULONG_PTR); return fn ? fn(a1, a2, a3, a4, a5) : 0; }
static WINAPI ULONG_PTR tt_NtGdiCreateCompatibleBitmap(ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3) { W32_FN(ULONG_PTR, "gdi32", CreateCompatibleBitmap, ULONG_PTR, ULONG_PTR, ULONG_PTR); return fn ? fn(a1, a2, a3) : 0; }
static WINAPI ULONG_PTR tt_NtGdiCreateCompatibleDC(ULONG_PTR a1) { W32_FN(ULONG_PTR, "gdi32", CreateCompatibleDC, ULONG_PTR); return fn ? fn(a1) : 0; }
static WINAPI ULONG_PTR tt_NtGdiCreateEllipticRgn(ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4) { W32_FN(ULONG_PTR, "gdi32", CreateEllipticRgn, ULONG_PTR, ULONG_PTR, ULONG_PTR, ULONG_PTR); return fn ? fn(a1, a2, a3, a4) : 0; }
static WINAPI ULONG_PTR tt_NtGdiCreateHalftonePalette(ULONG_PTR a1) { W32_FN(ULONG_PTR, "gdi32", CreateHalftonePalette, ULONG_PTR); return fn ? fn(a1) : 0; }
static WINAPI ULONG_PTR tt_NtGdiCreateRectRgn(ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4) { W32_FN(ULONG_PTR, "gdi32", CreateRectRgn, ULONG_PTR, ULONG_PTR, ULONG_PTR, ULONG_PTR); return fn ? fn(a1, a2, a3, a4) : 0; }
static WINAPI ULONG_PTR tt_NtGdiCreateRoundRectRgn(ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4, ULONG_PTR a5, ULONG_PTR a6) { W32_FN(ULONG_PTR, "gdi32", CreateRoundRectRgn, ULONG_PTR, ULONG_PTR, ULONG_PTR, ULONG_PTR, ULONG_PTR, ULONG_PTR); return fn ? fn(a1, a2, a3, a4, a5, a6) : 0; }
static WINAPI NTSTATUS tt_NtGdiDdDDIAcquireKeyedMutex(ULONG_PTR a1) { W32_FN(NTSTATUS, "gdi32", D3DKMTAcquireKeyedMutex, ULONG_PTR); return fn ? fn(a1) : W32_ST_UNSUCCESSFUL; }
static WINAPI NTSTATUS tt_NtGdiDdDDIAcquireKeyedMutex2(ULONG_PTR a1) { W32_FN(NTSTATUS, "gdi32", D3DKMTAcquireKeyedMutex2, ULONG_PTR); return fn ? fn(a1) : W32_ST_UNSUCCESSFUL; }
static WINAPI NTSTATUS tt_NtGdiDdDDICheckOcclusion(ULONG_PTR a1) { W32_FN(NTSTATUS, "gdi32", D3DKMTCheckOcclusion, ULONG_PTR); return fn ? fn(a1) : W32_ST_UNSUCCESSFUL; }
static WINAPI NTSTATUS tt_NtGdiDdDDICheckVidPnExclusiveOwnership(ULONG_PTR a1) { W32_FN(NTSTATUS, "gdi32", D3DKMTCheckVidPnExclusiveOwnership, ULONG_PTR); return fn ? fn(a1) : W32_ST_UNSUCCESSFUL; }
static WINAPI NTSTATUS tt_NtGdiDdDDICloseAdapter(ULONG_PTR a1) { W32_FN(NTSTATUS, "gdi32", D3DKMTCloseAdapter, ULONG_PTR); return fn ? fn(a1) : W32_ST_UNSUCCESSFUL; }
static WINAPI NTSTATUS tt_NtGdiDdDDICreateAllocation(ULONG_PTR a1) { W32_FN(NTSTATUS, "gdi32", D3DKMTCreateAllocation, ULONG_PTR); return fn ? fn(a1) : W32_ST_UNSUCCESSFUL; }
static WINAPI NTSTATUS tt_NtGdiDdDDICreateAllocation2(ULONG_PTR a1) { W32_FN(NTSTATUS, "gdi32", D3DKMTCreateAllocation2, ULONG_PTR); return fn ? fn(a1) : W32_ST_UNSUCCESSFUL; }
static WINAPI NTSTATUS tt_NtGdiDdDDICreateDCFromMemory(ULONG_PTR a1) { W32_FN(NTSTATUS, "gdi32", D3DKMTCreateDCFromMemory, ULONG_PTR); return fn ? fn(a1) : W32_ST_UNSUCCESSFUL; }
static WINAPI NTSTATUS tt_NtGdiDdDDICreateDevice(ULONG_PTR a1) { W32_FN(NTSTATUS, "gdi32", D3DKMTCreateDevice, ULONG_PTR); return fn ? fn(a1) : W32_ST_UNSUCCESSFUL; }
static WINAPI NTSTATUS tt_NtGdiDdDDICreateKeyedMutex(ULONG_PTR a1) { W32_FN(NTSTATUS, "gdi32", D3DKMTCreateKeyedMutex, ULONG_PTR); return fn ? fn(a1) : W32_ST_UNSUCCESSFUL; }
static WINAPI NTSTATUS tt_NtGdiDdDDICreateKeyedMutex2(ULONG_PTR a1) { W32_FN(NTSTATUS, "gdi32", D3DKMTCreateKeyedMutex2, ULONG_PTR); return fn ? fn(a1) : W32_ST_UNSUCCESSFUL; }
static WINAPI NTSTATUS tt_NtGdiDdDDICreateSynchronizationObject(ULONG_PTR a1) { W32_FN(NTSTATUS, "gdi32", D3DKMTCreateSynchronizationObject, ULONG_PTR); return fn ? fn(a1) : W32_ST_UNSUCCESSFUL; }
static WINAPI NTSTATUS tt_NtGdiDdDDICreateSynchronizationObject2(ULONG_PTR a1) { W32_FN(NTSTATUS, "gdi32", D3DKMTCreateSynchronizationObject2, ULONG_PTR); return fn ? fn(a1) : W32_ST_UNSUCCESSFUL; }
static WINAPI NTSTATUS tt_NtGdiDdDDIDestroyAllocation(ULONG_PTR a1) { W32_FN(NTSTATUS, "gdi32", D3DKMTDestroyAllocation, ULONG_PTR); return fn ? fn(a1) : W32_ST_UNSUCCESSFUL; }
static WINAPI NTSTATUS tt_NtGdiDdDDIDestroyAllocation2(ULONG_PTR a1) { W32_FN(NTSTATUS, "gdi32", D3DKMTDestroyAllocation2, ULONG_PTR); return fn ? fn(a1) : W32_ST_UNSUCCESSFUL; }
static WINAPI NTSTATUS tt_NtGdiDdDDIDestroyDCFromMemory(ULONG_PTR a1) { W32_FN(NTSTATUS, "gdi32", D3DKMTDestroyDCFromMemory, ULONG_PTR); return fn ? fn(a1) : W32_ST_UNSUCCESSFUL; }
static WINAPI NTSTATUS tt_NtGdiDdDDIDestroyDevice(ULONG_PTR a1) { W32_FN(NTSTATUS, "gdi32", D3DKMTDestroyDevice, ULONG_PTR); return fn ? fn(a1) : W32_ST_UNSUCCESSFUL; }
static WINAPI NTSTATUS tt_NtGdiDdDDIDestroyKeyedMutex(ULONG_PTR a1) { W32_FN(NTSTATUS, "gdi32", D3DKMTDestroyKeyedMutex, ULONG_PTR); return fn ? fn(a1) : W32_ST_UNSUCCESSFUL; }
static WINAPI NTSTATUS tt_NtGdiDdDDIDestroySynchronizationObject(ULONG_PTR a1) { W32_FN(NTSTATUS, "gdi32", D3DKMTDestroySynchronizationObject, ULONG_PTR); return fn ? fn(a1) : W32_ST_UNSUCCESSFUL; }
static WINAPI NTSTATUS tt_NtGdiDdDDIEnumAdapters(ULONG_PTR a1) { W32_FN(NTSTATUS, "gdi32", D3DKMTEnumAdapters, ULONG_PTR); return fn ? fn(a1) : W32_ST_UNSUCCESSFUL; }
static WINAPI NTSTATUS tt_NtGdiDdDDIEnumAdapters2(ULONG_PTR a1) { W32_FN(NTSTATUS, "gdi32", D3DKMTEnumAdapters2, ULONG_PTR); return fn ? fn(a1) : W32_ST_UNSUCCESSFUL; }
static WINAPI NTSTATUS tt_NtGdiDdDDIEscape(ULONG_PTR a1) { W32_FN(NTSTATUS, "gdi32", D3DKMTEscape, ULONG_PTR); return fn ? fn(a1) : W32_ST_UNSUCCESSFUL; }
static WINAPI NTSTATUS tt_NtGdiDdDDIOpenAdapterFromDeviceName(ULONG_PTR a1) { W32_FN(NTSTATUS, "gdi32", D3DKMTOpenAdapterFromDeviceName, ULONG_PTR); return fn ? fn(a1) : W32_ST_UNSUCCESSFUL; }
static WINAPI NTSTATUS tt_NtGdiDdDDIOpenAdapterFromHdc(ULONG_PTR a1) { W32_FN(NTSTATUS, "gdi32", D3DKMTOpenAdapterFromHdc, ULONG_PTR); return fn ? fn(a1) : W32_ST_UNSUCCESSFUL; }
static WINAPI NTSTATUS tt_NtGdiDdDDIOpenAdapterFromLuid(ULONG_PTR a1) { W32_FN(NTSTATUS, "gdi32", D3DKMTOpenAdapterFromLuid, ULONG_PTR); return fn ? fn(a1) : W32_ST_UNSUCCESSFUL; }
static WINAPI NTSTATUS tt_NtGdiDdDDIOpenKeyedMutex(ULONG_PTR a1) { W32_FN(NTSTATUS, "gdi32", D3DKMTOpenKeyedMutex, ULONG_PTR); return fn ? fn(a1) : W32_ST_UNSUCCESSFUL; }
static WINAPI NTSTATUS tt_NtGdiDdDDIOpenKeyedMutex2(ULONG_PTR a1) { W32_FN(NTSTATUS, "gdi32", D3DKMTOpenKeyedMutex2, ULONG_PTR); return fn ? fn(a1) : W32_ST_UNSUCCESSFUL; }
static WINAPI NTSTATUS tt_NtGdiDdDDIOpenKeyedMutexFromNtHandle(ULONG_PTR a1) { W32_FN(NTSTATUS, "gdi32", D3DKMTOpenKeyedMutexFromNtHandle, ULONG_PTR); return fn ? fn(a1) : W32_ST_UNSUCCESSFUL; }
static WINAPI NTSTATUS tt_NtGdiDdDDIOpenNtHandleFromName(ULONG_PTR a1) { W32_FN(NTSTATUS, "gdi32", D3DKMTOpenNtHandleFromName, ULONG_PTR); return fn ? fn(a1) : W32_ST_UNSUCCESSFUL; }
static WINAPI NTSTATUS tt_NtGdiDdDDIOpenResource(ULONG_PTR a1) { W32_FN(NTSTATUS, "gdi32", D3DKMTOpenResource, ULONG_PTR); return fn ? fn(a1) : W32_ST_UNSUCCESSFUL; }
static WINAPI NTSTATUS tt_NtGdiDdDDIOpenResource2(ULONG_PTR a1) { W32_FN(NTSTATUS, "gdi32", D3DKMTOpenResource2, ULONG_PTR); return fn ? fn(a1) : W32_ST_UNSUCCESSFUL; }
static WINAPI NTSTATUS tt_NtGdiDdDDIOpenResourceFromNtHandle(ULONG_PTR a1) { W32_FN(NTSTATUS, "gdi32", D3DKMTOpenResourceFromNtHandle, ULONG_PTR); return fn ? fn(a1) : W32_ST_UNSUCCESSFUL; }
static WINAPI NTSTATUS tt_NtGdiDdDDIOpenSyncObjectFromNtHandle(ULONG_PTR a1) { W32_FN(NTSTATUS, "gdi32", D3DKMTOpenSyncObjectFromNtHandle, ULONG_PTR); return fn ? fn(a1) : W32_ST_UNSUCCESSFUL; }
static WINAPI NTSTATUS tt_NtGdiDdDDIOpenSyncObjectFromNtHandle2(ULONG_PTR a1) { W32_FN(NTSTATUS, "gdi32", D3DKMTOpenSyncObjectFromNtHandle2, ULONG_PTR); return fn ? fn(a1) : W32_ST_UNSUCCESSFUL; }
static WINAPI NTSTATUS tt_NtGdiDdDDIOpenSyncObjectNtHandleFromName(ULONG_PTR a1) { W32_FN(NTSTATUS, "gdi32", D3DKMTOpenSyncObjectNtHandleFromName, ULONG_PTR); return fn ? fn(a1) : W32_ST_UNSUCCESSFUL; }
static WINAPI NTSTATUS tt_NtGdiDdDDIOpenSynchronizationObject(ULONG_PTR a1) { W32_FN(NTSTATUS, "gdi32", D3DKMTOpenSynchronizationObject, ULONG_PTR); return fn ? fn(a1) : W32_ST_UNSUCCESSFUL; }
static WINAPI NTSTATUS tt_NtGdiDdDDIQueryAdapterInfo(ULONG_PTR a1) { W32_FN(NTSTATUS, "gdi32", D3DKMTQueryAdapterInfo, ULONG_PTR); return fn ? fn(a1) : W32_ST_UNSUCCESSFUL; }
static WINAPI NTSTATUS tt_NtGdiDdDDIQueryResourceInfo(ULONG_PTR a1) { W32_FN(NTSTATUS, "gdi32", D3DKMTQueryResourceInfo, ULONG_PTR); return fn ? fn(a1) : W32_ST_UNSUCCESSFUL; }
static WINAPI NTSTATUS tt_NtGdiDdDDIQueryResourceInfoFromNtHandle(ULONG_PTR a1) { W32_FN(NTSTATUS, "gdi32", D3DKMTQueryResourceInfoFromNtHandle, ULONG_PTR); return fn ? fn(a1) : W32_ST_UNSUCCESSFUL; }
static WINAPI NTSTATUS tt_NtGdiDdDDIQueryStatistics(ULONG_PTR a1) { W32_FN(NTSTATUS, "gdi32", D3DKMTQueryStatistics, ULONG_PTR); return fn ? fn(a1) : W32_ST_UNSUCCESSFUL; }
static WINAPI NTSTATUS tt_NtGdiDdDDIQueryVideoMemoryInfo(ULONG_PTR a1) { W32_FN(NTSTATUS, "gdi32", D3DKMTQueryVideoMemoryInfo, ULONG_PTR); return fn ? fn(a1) : W32_ST_UNSUCCESSFUL; }
static WINAPI NTSTATUS tt_NtGdiDdDDIReleaseKeyedMutex(ULONG_PTR a1) { W32_FN(NTSTATUS, "gdi32", D3DKMTReleaseKeyedMutex, ULONG_PTR); return fn ? fn(a1) : W32_ST_UNSUCCESSFUL; }
static WINAPI NTSTATUS tt_NtGdiDdDDIReleaseKeyedMutex2(ULONG_PTR a1) { W32_FN(NTSTATUS, "gdi32", D3DKMTReleaseKeyedMutex2, ULONG_PTR); return fn ? fn(a1) : W32_ST_UNSUCCESSFUL; }
static WINAPI NTSTATUS tt_NtGdiDdDDISetQueuedLimit(ULONG_PTR a1) { W32_FN(NTSTATUS, "gdi32", D3DKMTSetQueuedLimit, ULONG_PTR); return fn ? fn(a1) : W32_ST_UNSUCCESSFUL; }
static WINAPI NTSTATUS tt_NtGdiDdDDISetVidPnSourceOwner(ULONG_PTR a1) { W32_FN(NTSTATUS, "gdi32", D3DKMTSetVidPnSourceOwner, ULONG_PTR); return fn ? fn(a1) : W32_ST_UNSUCCESSFUL; }
static WINAPI NTSTATUS tt_NtGdiDdDDIShareObjects(ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4, ULONG_PTR a5) { W32_FN(NTSTATUS, "gdi32", D3DKMTShareObjects, ULONG_PTR, ULONG_PTR, ULONG_PTR, ULONG_PTR, ULONG_PTR); return fn ? fn(a1, a2, a3, a4, a5) : W32_ST_UNSUCCESSFUL; }
static WINAPI NTSTATUS tt_NtGdiDdDDISignalSynchronizationObjectFromCpu(ULONG_PTR a1) { W32_FN(NTSTATUS, "gdi32", D3DKMTSignalSynchronizationObjectFromCpu, ULONG_PTR); return fn ? fn(a1) : W32_ST_UNSUCCESSFUL; }
static WINAPI NTSTATUS tt_NtGdiDdDDIWaitForSynchronizationObjectFromCpu(ULONG_PTR a1) { W32_FN(NTSTATUS, "gdi32", D3DKMTWaitForSynchronizationObjectFromCpu, ULONG_PTR); return fn ? fn(a1) : W32_ST_UNSUCCESSFUL; }
static WINAPI ULONG_PTR tt_NtGdiDeleteObjectApp(ULONG_PTR a1)
{
    HGDIOBJ obj = (HGDIOBJ)a1;
    if (!obj) return 0;
    W32_FN(DWORD, "gdi32", GetObjectType, HGDIOBJ);
    DWORD ot = fn ? fn(obj) : 0;
    if (w32_is_dc_type(ot)) {
        W32_FN2(BOOL, "gdi32", DeleteDC, HDC);
        return p_DeleteDC ? (ULONG_PTR)p_DeleteDC((HDC)obj) : 0;
    }
    W32_FN2(BOOL, "gdi32", DeleteObject, HGDIOBJ);
    BOOL ok = p_DeleteObject ? p_DeleteObject(obj) : FALSE;
    if (ok && ot == W32_OBJ_BRUSH) {
        pthread_mutex_lock(&w32_state_lock);
        w32_dib_brushes.erase((uintptr_t)obj);
        __atomic_store_n(&w32_dib_brush_count, w32_dib_brushes.size(), __ATOMIC_RELEASE);
        pthread_mutex_unlock(&w32_state_lock);
    }
    return (ULONG_PTR)ok;
}
static WINAPI ULONG_PTR tt_NtGdiDescribePixelFormat(ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4) { W32_FN(ULONG_PTR, "gdi32", DescribePixelFormat, ULONG_PTR, ULONG_PTR, ULONG_PTR, ULONG_PTR); return fn ? fn(a1, a2, a3, a4) : 0; }
static WINAPI ULONG_PTR tt_NtGdiDrawStream(ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3) { W32_FN(ULONG_PTR, "gdi32", GdiDrawStream, ULONG_PTR, ULONG_PTR, ULONG_PTR); return fn ? fn(a1, a2, a3) : 0; }
static WINAPI ULONG_PTR tt_NtGdiEqualRgn(ULONG_PTR a1, ULONG_PTR a2) { W32_FN(ULONG_PTR, "gdi32", EqualRgn, ULONG_PTR, ULONG_PTR); return fn ? fn(a1, a2) : 0; }
static WINAPI ULONG_PTR tt_NtGdiFlush(void) { W32_FN(ULONG_PTR, "gdi32", GdiFlush, void); return fn ? fn() : 0; }
static WINAPI ULONG_PTR tt_NtGdiFontIsLinked(ULONG_PTR a1) { W32_FN(ULONG_PTR, "gdi32", FontIsLinked, ULONG_PTR); return fn ? fn(a1) : 0; }
static WINAPI ULONG_PTR tt_NtGdiGetAppClipBox(ULONG_PTR a1, ULONG_PTR a2) { W32_FN(ULONG_PTR, "gdi32", GetClipBox, ULONG_PTR, ULONG_PTR); return fn ? fn(a1, a2) : 0; }
static WINAPI ULONG_PTR tt_NtGdiGetBitmapBits(ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3) { W32_FN(ULONG_PTR, "gdi32", GetBitmapBits, ULONG_PTR, ULONG_PTR, ULONG_PTR); return fn ? fn(a1, a2, a3) : 0; }
static WINAPI ULONG_PTR tt_NtGdiGetBitmapDimension(ULONG_PTR a1, ULONG_PTR a2) { W32_FN(ULONG_PTR, "gdi32", GetBitmapDimensionEx, ULONG_PTR, ULONG_PTR); return fn ? fn(a1, a2) : 0; }
static WINAPI ULONG_PTR tt_NtGdiGetBoundsRect(ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3) { W32_FN(ULONG_PTR, "gdi32", GetBoundsRect, ULONG_PTR, ULONG_PTR, ULONG_PTR); return fn ? fn(a1, a2, a3) : 0; }
static WINAPI ULONG_PTR tt_NtGdiGetCharWidthInfo(ULONG_PTR a1, ULONG_PTR a2) { W32_FN(ULONG_PTR, "gdi32", GetCharWidthInfo, ULONG_PTR, ULONG_PTR); return fn ? fn(a1, a2) : 0; }
static WINAPI ULONG_PTR tt_NtGdiGetColorAdjustment(ULONG_PTR a1, ULONG_PTR a2) { W32_FN(ULONG_PTR, "gdi32", GetColorAdjustment, ULONG_PTR, ULONG_PTR); return fn ? fn(a1, a2) : 0; }
static WINAPI ULONG_PTR tt_NtGdiGetDeviceCaps(ULONG_PTR a1, ULONG_PTR a2) { W32_FN(ULONG_PTR, "gdi32", GetDeviceCaps, ULONG_PTR, ULONG_PTR); return fn ? fn(a1, a2) : 0; }
static WINAPI ULONG_PTR tt_NtGdiGetDeviceGammaRamp(ULONG_PTR a1, ULONG_PTR a2) { W32_FN(ULONG_PTR, "gdi32", GetDeviceGammaRamp, ULONG_PTR, ULONG_PTR); return fn ? fn(a1, a2) : 0; }
static WINAPI ULONG_PTR tt_NtGdiGetFontData(ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4, ULONG_PTR a5) { W32_FN(ULONG_PTR, "gdi32", GetFontData, ULONG_PTR, ULONG_PTR, ULONG_PTR, ULONG_PTR, ULONG_PTR); return fn ? fn(a1, a2, a3, a4, a5) : 0; }
static WINAPI BOOL tt_NtGdiGetFontFileInfo(DWORD instance_id, DWORD file_index, void *info, SIZE_T size, SIZE_T *needed)
{
    if (needed && !w32_probe_w(needed, sizeof(SIZE_T))) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    if (info && size && !w32_probe_w(info, size)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    W32_FN(BOOL, "gdi32", GetFontFileInfo, DWORD, DWORD, void *, SIZE_T, SIZE_T *);
    return fn ? fn(instance_id, file_index, info, size, needed) : FALSE;
}
static WINAPI ULONG_PTR tt_NtGdiGetFontUnicodeRanges(ULONG_PTR a1, ULONG_PTR a2) { W32_FN(ULONG_PTR, "gdi32", GetFontUnicodeRanges, ULONG_PTR, ULONG_PTR); return fn ? fn(a1, a2) : 0; }
static WINAPI ULONG_PTR tt_NtGdiGetGlyphIndicesW(ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4, ULONG_PTR a5) { W32_FN(ULONG_PTR, "gdi32", GetGlyphIndicesW, ULONG_PTR, ULONG_PTR, ULONG_PTR, ULONG_PTR, ULONG_PTR); return fn ? fn(a1, a2, a3, a4, a5) : 0; }
static WINAPI ULONG_PTR tt_NtGdiGetKerningPairs(ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3) { W32_FN(ULONG_PTR, "gdi32", GetKerningPairsW, ULONG_PTR, ULONG_PTR, ULONG_PTR); return fn ? fn(a1, a2, a3) : 0; }
static WINAPI ULONG_PTR tt_NtGdiGetMiterLimit(ULONG_PTR a1, ULONG_PTR a2) { W32_FN(ULONG_PTR, "gdi32", GetMiterLimit, ULONG_PTR, ULONG_PTR); return fn ? fn(a1, a2) : 0; }
static WINAPI ULONG_PTR tt_NtGdiGetNearestColor(ULONG_PTR a1, ULONG_PTR a2) { W32_FN(ULONG_PTR, "gdi32", GetNearestColor, ULONG_PTR, ULONG_PTR); return fn ? fn(a1, a2) : 0; }
static WINAPI ULONG_PTR tt_NtGdiGetNearestPaletteIndex(ULONG_PTR a1, ULONG_PTR a2) { W32_FN(ULONG_PTR, "gdi32", GetNearestPaletteIndex, ULONG_PTR, ULONG_PTR); return fn ? fn(a1, a2) : 0; }
static WINAPI ULONG_PTR tt_NtGdiGetPath(ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4) { W32_FN(ULONG_PTR, "gdi32", GetPath, ULONG_PTR, ULONG_PTR, ULONG_PTR, ULONG_PTR); return fn ? fn(a1, a2, a3, a4) : 0; }
static WINAPI ULONG_PTR tt_NtGdiGetPixel(ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3) { W32_FN(ULONG_PTR, "gdi32", GetPixel, ULONG_PTR, ULONG_PTR, ULONG_PTR); return fn ? fn(a1, a2, a3) : 0; }
static WINAPI ULONG_PTR tt_NtGdiGetRandomRgn(ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3) { W32_FN(ULONG_PTR, "gdi32", GetRandomRgn, ULONG_PTR, ULONG_PTR, ULONG_PTR); return fn ? fn(a1, a2, a3) : 0; }
static WINAPI ULONG_PTR tt_NtGdiGetRasterizerCaps(ULONG_PTR a1, ULONG_PTR a2) { W32_FN(ULONG_PTR, "gdi32", GetRasterizerCaps, ULONG_PTR, ULONG_PTR); return fn ? fn(a1, a2) : 0; }
static WINAPI TT_NOSP BOOL tt_NtGdiGetRealizationInfo(HDC hdc, void *info)
{
    DWORD sz = 0;
    if (!info || !w32_read_val((const DWORD *)info, &sz) || (sz != 16u && sz != 24u) || !w32_probe_w(info, sz))
        return FALSE;
    W32_FN(BOOL, "gdi32", GetFontRealizationInfo, HDC, void *);
    return fn ? fn(hdc, info) : FALSE;
}
static WINAPI ULONG_PTR tt_NtGdiGetRegionData(ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3) { W32_FN(ULONG_PTR, "gdi32", GetRegionData, ULONG_PTR, ULONG_PTR, ULONG_PTR); return fn ? fn(a1, a2, a3) : 0; }
static WINAPI ULONG_PTR tt_NtGdiGetRgnBox(ULONG_PTR a1, ULONG_PTR a2) { W32_FN(ULONG_PTR, "gdi32", GetRgnBox, ULONG_PTR, ULONG_PTR); return fn ? fn(a1, a2) : 0; }
static WINAPI ULONG_PTR tt_NtGdiGetSpoolMessage(ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4) { W32_FN(ULONG_PTR, "gdi32", GdiGetSpoolMessage, ULONG_PTR, ULONG_PTR, ULONG_PTR, ULONG_PTR); return fn ? fn(a1, a2, a3, a4) : 0; }
static WINAPI ULONG_PTR tt_NtGdiGetSystemPaletteUse(ULONG_PTR a1) { W32_FN(ULONG_PTR, "gdi32", GetSystemPaletteUse, ULONG_PTR); return fn ? fn(a1) : 0; }
static WINAPI ULONG_PTR tt_NtGdiGetTextCharsetInfo(ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3) { W32_FN(ULONG_PTR, "gdi32", GetTextCharsetInfo, ULONG_PTR, ULONG_PTR, ULONG_PTR); return fn ? fn(a1, a2, a3) : 0; }
static WINAPI ULONG_PTR tt_NtGdiGetTransform(ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3) { W32_FN(ULONG_PTR, "gdi32", GetTransform, ULONG_PTR, ULONG_PTR, ULONG_PTR); return fn ? fn(a1, a2, a3) : 0; }
static WINAPI ULONG_PTR tt_NtGdiInitSpool(void) { W32_FN(ULONG_PTR, "gdi32", GdiInitSpool, void); return fn ? fn() : 0; }
static WINAPI ULONG_PTR tt_NtGdiLineTo(ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3) { W32_FN(ULONG_PTR, "gdi32", LineTo, ULONG_PTR, ULONG_PTR, ULONG_PTR); return fn ? fn(a1, a2, a3) : 0; }
static WINAPI ULONG_PTR tt_NtGdiOffsetRgn(ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3) { W32_FN(ULONG_PTR, "gdi32", OffsetRgn, ULONG_PTR, ULONG_PTR, ULONG_PTR); return fn ? fn(a1, a2, a3) : 0; }
static WINAPI ULONG_PTR tt_NtGdiPatBlt(ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4, ULONG_PTR a5, ULONG_PTR a6) { W32_FN(ULONG_PTR, "gdi32", PatBlt, ULONG_PTR, ULONG_PTR, ULONG_PTR, ULONG_PTR, ULONG_PTR, ULONG_PTR); return fn ? fn(a1, a2, a3, a4, a5, a6) : 0; }
static WINAPI ULONG_PTR tt_NtGdiPathToRegion(ULONG_PTR a1) { W32_FN(ULONG_PTR, "gdi32", PathToRegion, ULONG_PTR); return fn ? fn(a1) : 0; }
static WINAPI ULONG_PTR tt_NtGdiPtInRegion(ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3) { W32_FN(ULONG_PTR, "gdi32", PtInRegion, ULONG_PTR, ULONG_PTR, ULONG_PTR); return fn ? fn(a1, a2, a3) : 0; }
static WINAPI ULONG_PTR tt_NtGdiPtVisible(ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3) { W32_FN(ULONG_PTR, "gdi32", PtVisible, ULONG_PTR, ULONG_PTR, ULONG_PTR); return fn ? fn(a1, a2, a3) : 0; }
static WINAPI ULONG_PTR tt_NtGdiRectInRegion(ULONG_PTR a1, ULONG_PTR a2) { W32_FN(ULONG_PTR, "gdi32", RectInRegion, ULONG_PTR, ULONG_PTR); return fn ? fn(a1, a2) : 0; }
static WINAPI ULONG_PTR tt_NtGdiRectVisible(ULONG_PTR a1, ULONG_PTR a2) { W32_FN(ULONG_PTR, "gdi32", RectVisible, ULONG_PTR, ULONG_PTR); return fn ? fn(a1, a2) : 0; }
static WINAPI ULONG_PTR tt_NtGdiRemoveFontMemResourceEx(ULONG_PTR a1) { W32_FN(ULONG_PTR, "gdi32", RemoveFontMemResourceEx, ULONG_PTR); return fn ? fn(a1) : 0; }
static WINAPI ULONG_PTR tt_NtGdiResizePalette(ULONG_PTR a1, ULONG_PTR a2) { W32_FN(ULONG_PTR, "gdi32", ResizePalette, ULONG_PTR, ULONG_PTR); return fn ? fn(a1, a2) : 0; }
static WINAPI ULONG_PTR tt_NtGdiSetBitmapBits(ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3) { W32_FN(ULONG_PTR, "gdi32", SetBitmapBits, ULONG_PTR, ULONG_PTR, ULONG_PTR); return fn ? fn(a1, a2, a3) : 0; }
static WINAPI ULONG_PTR tt_NtGdiSetBitmapDimension(ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4) { W32_FN(ULONG_PTR, "gdi32", SetBitmapDimensionEx, ULONG_PTR, ULONG_PTR, ULONG_PTR, ULONG_PTR); return fn ? fn(a1, a2, a3, a4) : 0; }
static WINAPI ULONG_PTR tt_NtGdiSetBoundsRect(ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3) { W32_FN(ULONG_PTR, "gdi32", SetBoundsRect, ULONG_PTR, ULONG_PTR, ULONG_PTR); return fn ? fn(a1, a2, a3) : 0; }
static WINAPI ULONG_PTR tt_NtGdiSetColorAdjustment(ULONG_PTR a1, ULONG_PTR a2) { W32_FN(ULONG_PTR, "gdi32", SetColorAdjustment, ULONG_PTR, ULONG_PTR); return fn ? fn(a1, a2) : 0; }
static WINAPI ULONG_PTR tt_NtGdiSetDeviceGammaRamp(ULONG_PTR a1, ULONG_PTR a2) { W32_FN(ULONG_PTR, "gdi32", SetDeviceGammaRamp, ULONG_PTR, ULONG_PTR); return fn ? fn(a1, a2) : 0; }
static WINAPI ULONG_PTR tt_NtGdiSetMagicColors(ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3) { W32_FN(ULONG_PTR, "gdi32", SetMagicColors, ULONG_PTR, ULONG_PTR, ULONG_PTR); return fn ? fn(a1, a2, a3) : 0; }
static WINAPI ULONG_PTR tt_NtGdiSetRectRgn(ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4, ULONG_PTR a5) { W32_FN(ULONG_PTR, "gdi32", SetRectRgn, ULONG_PTR, ULONG_PTR, ULONG_PTR, ULONG_PTR, ULONG_PTR); return fn ? fn(a1, a2, a3, a4, a5) : 0; }
static WINAPI ULONG_PTR tt_NtGdiSetSystemPaletteUse(ULONG_PTR a1, ULONG_PTR a2) { W32_FN(ULONG_PTR, "gdi32", SetSystemPaletteUse, ULONG_PTR, ULONG_PTR); return fn ? fn(a1, a2) : 0; }
static WINAPI ULONG_PTR tt_NtGdiSetVirtualResolution(ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4, ULONG_PTR a5) { W32_FN(ULONG_PTR, "gdi32", SetVirtualResolution, ULONG_PTR, ULONG_PTR, ULONG_PTR, ULONG_PTR, ULONG_PTR); return fn ? fn(a1, a2, a3, a4, a5) : 0; }
static WINAPI ULONG_PTR tt_NtGdiSwapBuffers(ULONG_PTR a1) { W32_FN(ULONG_PTR, "gdi32", GdiSwapBuffers, ULONG_PTR); return fn ? fn(a1) : 0; }
static WINAPI ULONG_PTR tt_NtGdiUnrealizeObject(ULONG_PTR a1) { W32_FN(ULONG_PTR, "gdi32", UnrealizeObject, ULONG_PTR); return fn ? fn(a1) : 0; }
static WINAPI ULONG_PTR tt_NtGdiUpdateColors(ULONG_PTR a1) { W32_FN(ULONG_PTR, "gdi32", UpdateColors, ULONG_PTR); return fn ? fn(a1) : 0; }
static WINAPI ULONG_PTR tt_NtUserActivateKeyboardLayout(ULONG_PTR a1, ULONG_PTR a2) { W32_FN(ULONG_PTR, "user32", ActivateKeyboardLayout, ULONG_PTR, ULONG_PTR); return fn ? fn(a1, a2) : 0; }
static WINAPI ULONG_PTR tt_NtUserAddClipboardFormatListener(ULONG_PTR a1) { W32_FN(ULONG_PTR, "user32", AddClipboardFormatListener, ULONG_PTR); return fn ? fn(a1) : 0; }
static WINAPI ULONG_PTR tt_NtUserArrangeIconicWindows(ULONG_PTR a1) { W32_FN(ULONG_PTR, "user32", ArrangeIconicWindows, ULONG_PTR); return fn ? fn(a1) : 0; }
static WINAPI ULONG_PTR tt_NtUserAttachThreadInput(ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3) { W32_FN(ULONG_PTR, "user32", AttachThreadInput, ULONG_PTR, ULONG_PTR, ULONG_PTR); return fn ? fn(a1, a2, a3) : 0; }
static WINAPI ULONG_PTR tt_NtUserBeginDeferWindowPos(ULONG_PTR a1) { W32_FN(ULONG_PTR, "user32", BeginDeferWindowPos, ULONG_PTR); return fn ? fn(a1) : 0; }
static WINAPI ULONG_PTR tt_NtUserBeginPaint(ULONG_PTR a1, ULONG_PTR a2) { W32_FN(ULONG_PTR, "user32", BeginPaint, ULONG_PTR, ULONG_PTR); return fn ? fn(a1, a2) : 0; }
static WINAPI ULONG_PTR tt_NtUserChangeClipboardChain(ULONG_PTR a1, ULONG_PTR a2) { W32_FN(ULONG_PTR, "user32", ChangeClipboardChain, ULONG_PTR, ULONG_PTR); return fn ? fn(a1, a2) : 0; }
static WINAPI ULONG_PTR tt_NtUserCheckMenuItem(ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3) { W32_FN(ULONG_PTR, "user32", CheckMenuItem, ULONG_PTR, ULONG_PTR, ULONG_PTR); return fn ? fn(a1, a2, a3) : 0; }
static WINAPI ULONG_PTR tt_NtUserClipCursor(ULONG_PTR a1) { W32_FN(ULONG_PTR, "user32", ClipCursor, ULONG_PTR); return fn ? fn(a1) : 0; }
static WINAPI ULONG_PTR tt_NtUserCloseClipboard(void) { W32_FN(ULONG_PTR, "user32", CloseClipboard, void); return fn ? fn() : 0; }
static WINAPI ULONG_PTR tt_NtUserCloseDesktop(ULONG_PTR a1) { W32_FN(ULONG_PTR, "user32", CloseDesktop, ULONG_PTR); return fn ? fn(a1) : 0; }
static WINAPI ULONG_PTR tt_NtUserCloseWindowStation(ULONG_PTR a1) { W32_FN(ULONG_PTR, "user32", CloseWindowStation, ULONG_PTR); return fn ? fn(a1) : 0; }
static WINAPI ULONG_PTR tt_NtUserCopyAcceleratorTable(ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3) { W32_FN(ULONG_PTR, "user32", CopyAcceleratorTableW, ULONG_PTR, ULONG_PTR, ULONG_PTR); return fn ? fn(a1, a2, a3) : 0; }
static WINAPI ULONG_PTR tt_NtUserCountClipboardFormats(void) { W32_FN(ULONG_PTR, "user32", CountClipboardFormats, void); return fn ? fn() : 0; }
static WINAPI ULONG_PTR tt_NtUserCreateAcceleratorTable(ULONG_PTR a1, ULONG_PTR a2) { W32_FN(ULONG_PTR, "user32", CreateAcceleratorTableW, ULONG_PTR, ULONG_PTR); return fn ? fn(a1, a2) : 0; }
static WINAPI ULONG_PTR tt_NtUserCreateCaret(ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4) { W32_FN(ULONG_PTR, "user32", CreateCaret, ULONG_PTR, ULONG_PTR, ULONG_PTR, ULONG_PTR); return fn ? fn(a1, a2, a3, a4) : 0; }
static WINAPI ULONG_PTR tt_NtUserCreateMenu(void) { W32_FN(ULONG_PTR, "user32", CreateMenu, void); return fn ? fn() : 0; }
static WINAPI ULONG_PTR tt_NtUserCreatePopupMenu(void) { W32_FN(ULONG_PTR, "user32", CreatePopupMenu, void); return fn ? fn() : 0; }
static WINAPI ULONG_PTR tt_NtUserDeleteMenu(ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3) { W32_FN(ULONG_PTR, "user32", DeleteMenu, ULONG_PTR, ULONG_PTR, ULONG_PTR); return fn ? fn(a1, a2, a3) : 0; }
static WINAPI ULONG_PTR tt_NtUserDestroyAcceleratorTable(ULONG_PTR a1) { W32_FN(ULONG_PTR, "user32", DestroyAcceleratorTable, ULONG_PTR); return fn ? fn(a1) : 0; }
static WINAPI ULONG_PTR tt_NtUserDestroyCaret(void) { W32_FN(ULONG_PTR, "user32", DestroyCaret, void); return fn ? fn() : 0; }
static WINAPI ULONG_PTR tt_NtUserDestroyMenu(ULONG_PTR a1) { W32_FN(ULONG_PTR, "user32", DestroyMenu, ULONG_PTR); return fn ? fn(a1) : 0; }
static WINAPI ULONG_PTR tt_NtUserDestroyWindow(ULONG_PTR a1)
{
    W32_FN(BOOL, "user32", DestroyWindow, HWND);
    BOOL ok = fn ? fn((HWND)a1) : FALSE;
    if (ok) {
        uintptr_t key = (uintptr_t)a1;
        pthread_mutex_lock(&w32_state_lock);
        w32_hwnd_fnid.erase(key);
        w32_hwnd_dlginfo.erase(key);
        w32_hwnd_mdiinfo.erase(key);
        w32_hwnd_priv.erase(key);
        w32_hwnd_imc.erase(key);
        w32_sync_hwnd_count_locked();
        pthread_mutex_unlock(&w32_state_lock);
    }
    return (ULONG_PTR)ok;
}
static WINAPI ULONG_PTR tt_NtUserDisableThreadIme(ULONG_PTR a1) { W32_FN(ULONG_PTR, "imm32", ImmDisableIme, ULONG_PTR); return fn ? fn(a1) : 0; }
static WINAPI ULONG_PTR tt_NtUserDragObject(ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4, ULONG_PTR a5) { W32_FN(ULONG_PTR, "user32", DragObject, ULONG_PTR, ULONG_PTR, ULONG_PTR, ULONG_PTR, ULONG_PTR); return fn ? fn(a1, a2, a3, a4, a5) : 0; }
static WINAPI ULONG_PTR tt_NtUserDrawMenuBar(ULONG_PTR a1) { W32_FN(ULONG_PTR, "user32", DrawMenuBar, ULONG_PTR); return fn ? fn(a1) : 0; }
static WINAPI ULONG_PTR tt_NtUserDrawMenuBarTemp(ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4, ULONG_PTR a5) { W32_FN(ULONG_PTR, "user32", DrawMenuBarTemp, ULONG_PTR, ULONG_PTR, ULONG_PTR, ULONG_PTR, ULONG_PTR); return fn ? fn(a1, a2, a3, a4, a5) : 0; }
static WINAPI ULONG_PTR tt_NtUserEmptyClipboard(void) { W32_FN(ULONG_PTR, "user32", EmptyClipboard, void); return fn ? fn() : 0; }
static WINAPI ULONG_PTR tt_NtUserEnableMenuItem(ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3) { W32_FN(ULONG_PTR, "user32", EnableMenuItem, ULONG_PTR, ULONG_PTR, ULONG_PTR); return fn ? fn(a1, a2, a3) : 0; }
static WINAPI ULONG_PTR tt_NtUserEnableMouseInPointer(ULONG_PTR a1) { W32_FN(ULONG_PTR, "user32", EnableMouseInPointer, ULONG_PTR); return fn ? fn(a1) : 0; }
static WINAPI ULONG_PTR tt_NtUserEnableScrollBar(ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3) { W32_FN(ULONG_PTR, "user32", EnableScrollBar, ULONG_PTR, ULONG_PTR, ULONG_PTR); return fn ? fn(a1, a2, a3) : 0; }
static WINAPI ULONG_PTR tt_NtUserEnableWindow(ULONG_PTR a1, ULONG_PTR a2) { W32_FN(ULONG_PTR, "user32", EnableWindow, ULONG_PTR, ULONG_PTR); return fn ? fn(a1, a2) : 0; }
static WINAPI ULONG_PTR tt_NtUserEndMenu(void) { W32_FN(ULONG_PTR, "user32", EndMenu, void); return fn ? fn() : 0; }
static WINAPI ULONG_PTR tt_NtUserEndPaint(ULONG_PTR a1, ULONG_PTR a2) { W32_FN(ULONG_PTR, "user32", EndPaint, ULONG_PTR, ULONG_PTR); return fn ? fn(a1, a2) : 0; }
static WINAPI ULONG_PTR tt_NtUserEnumClipboardFormats(ULONG_PTR a1) { W32_FN(ULONG_PTR, "user32", EnumClipboardFormats, ULONG_PTR); return fn ? fn(a1) : 0; }
static WINAPI ULONG_PTR tt_NtUserEnumDisplayMonitors(ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4) { W32_FN(ULONG_PTR, "user32", EnumDisplayMonitors, ULONG_PTR, ULONG_PTR, ULONG_PTR, ULONG_PTR); return fn ? fn(a1, a2, a3, a4) : 0; }
static WINAPI ULONG_PTR tt_NtUserExcludeUpdateRgn(ULONG_PTR a1, ULONG_PTR a2) { W32_FN(ULONG_PTR, "user32", ExcludeUpdateRgn, ULONG_PTR, ULONG_PTR); return fn ? fn(a1, a2) : 0; }
static WINAPI ULONG_PTR tt_NtUserFlashWindowEx(ULONG_PTR a1) { W32_FN(ULONG_PTR, "user32", FlashWindowEx, ULONG_PTR); return fn ? fn(a1) : 0; }
static WINAPI ULONG_PTR tt_NtUserGetAncestor(ULONG_PTR a1, ULONG_PTR a2) { W32_FN(ULONG_PTR, "user32", GetAncestor, ULONG_PTR, ULONG_PTR); return fn ? fn(a1, a2) : 0; }
static WINAPI SHORT tt_NtUserGetAsyncKeyState(ULONG_PTR a1) { W32_FN(SHORT, "user32", GetAsyncKeyState, ULONG_PTR); return fn ? fn(a1) : 0; }
static WINAPI ULONG_PTR tt_NtUserGetCaretBlinkTime(void) { W32_FN(ULONG_PTR, "user32", GetCaretBlinkTime, void); return fn ? fn() : 0; }
static WINAPI ULONG_PTR tt_NtUserGetCaretPos(ULONG_PTR a1) { W32_FN(ULONG_PTR, "user32", GetCaretPos, ULONG_PTR); return fn ? fn(a1) : 0; }
static WINAPI ULONG_PTR tt_NtUserGetClipCursor(ULONG_PTR a1) { W32_FN(ULONG_PTR, "user32", GetClipCursor, ULONG_PTR); return fn ? fn(a1) : 0; }
static WINAPI ULONG_PTR tt_NtUserGetClipboardFormatName(ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3) { W32_FN(ULONG_PTR, "user32", GetClipboardFormatNameW, ULONG_PTR, ULONG_PTR, ULONG_PTR); return fn ? fn(a1, a2, a3) : 0; }
static WINAPI ULONG_PTR tt_NtUserGetClipboardOwner(void) { W32_FN(ULONG_PTR, "user32", GetClipboardOwner, void); return fn ? fn() : 0; }
static WINAPI ULONG_PTR tt_NtUserGetClipboardSequenceNumber(void) { W32_FN(ULONG_PTR, "user32", GetClipboardSequenceNumber, void); return fn ? fn() : 0; }
static WINAPI ULONG_PTR tt_NtUserGetClipboardViewer(void) { W32_FN(ULONG_PTR, "user32", GetClipboardViewer, void); return fn ? fn() : 0; }
static WINAPI ULONG_PTR tt_NtUserGetCurrentInputMessageSource(ULONG_PTR a1) { W32_FN(ULONG_PTR, "user32", GetCurrentInputMessageSource, ULONG_PTR); return fn ? fn(a1) : 0; }
static WINAPI ULONG_PTR tt_NtUserGetCursor(void) { W32_FN(ULONG_PTR, "user32", GetCursor, void); return fn ? fn() : 0; }
static WINAPI ULONG_PTR tt_NtUserGetCursorInfo(ULONG_PTR a1) { W32_FN(ULONG_PTR, "user32", GetCursorInfo, ULONG_PTR); return fn ? fn(a1) : 0; }
static WINAPI ULONG_PTR tt_NtUserGetDC(ULONG_PTR a1) { W32_FN(ULONG_PTR, "user32", GetDC, ULONG_PTR); return fn ? fn(a1) : 0; }
static WINAPI ULONG_PTR tt_NtUserGetDCEx(ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3) { W32_FN(ULONG_PTR, "user32", GetDCEx, ULONG_PTR, ULONG_PTR, ULONG_PTR); return fn ? fn(a1, a2, a3) : 0; }
#if TT_64
static WINAPI ULONG_PTR tt_NtUserGetDisplayConfigBufferSizes(ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3) { W32_FN(ULONG_PTR, "user32", GetDisplayConfigBufferSizes, ULONG_PTR, ULONG_PTR, ULONG_PTR); return fn ? fn(a1, a2, a3) : 0; }
#else
/* two arguments: the number of modes has no place in them */
static WINAPI LONG tt_NtUserGetDisplayConfigBufferSizes(UINT flags, UINT *paths)
{
    tt::GuestScratch<UINT> modes;
    if (!modes) return ERROR_NOT_ENOUGH_MEMORY;
    *modes.ptr = 0;
    W32_FN(LONG, "user32", GetDisplayConfigBufferSizes, UINT, UINT *, UINT *);
    return fn ? fn(flags, paths, modes.ptr) : 0;
}
#endif
static WINAPI ULONG_PTR tt_NtUserGetDoubleClickTime(void) { W32_FN(ULONG_PTR, "user32", GetDoubleClickTime, void); return fn ? fn() : 0; }
static WINAPI ULONG_PTR tt_NtUserGetDpiForMonitor(ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4) { W32_FN(ULONG_PTR, "user32", GetDpiForMonitorInternal, ULONG_PTR, ULONG_PTR, ULONG_PTR, ULONG_PTR); return fn ? fn(a1, a2, a3, a4) : 0; }
static WINAPI ULONG_PTR tt_NtUserGetForegroundWindow(void) { W32_FN(ULONG_PTR, "user32", GetForegroundWindow, void); return fn ? fn() : 0; }
static WINAPI ULONG_PTR tt_NtUserGetGUIThreadInfo(ULONG_PTR a1, ULONG_PTR a2) { W32_FN(ULONG_PTR, "user32", GetGUIThreadInfo, ULONG_PTR, ULONG_PTR); return fn ? fn(a1, a2) : 0; }
static WINAPI ULONG_PTR tt_NtUserGetInternalWindowPos(ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3) { W32_FN(ULONG_PTR, "user32", GetInternalWindowPos, ULONG_PTR, ULONG_PTR, ULONG_PTR); return fn ? fn(a1, a2, a3) : 0; }
static WINAPI ULONG_PTR tt_NtUserGetKeyNameText(ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3) { W32_FN(ULONG_PTR, "user32", GetKeyNameTextW, ULONG_PTR, ULONG_PTR, ULONG_PTR); return fn ? fn(a1, a2, a3) : 0; }
static WINAPI SHORT tt_NtUserGetKeyState(ULONG_PTR a1) { W32_FN(SHORT, "user32", GetKeyState, ULONG_PTR); return fn ? fn(a1) : 0; }
static WINAPI ULONG_PTR tt_NtUserGetKeyboardLayout(ULONG_PTR a1) { W32_FN(ULONG_PTR, "user32", GetKeyboardLayout, ULONG_PTR); return fn ? fn(a1) : 0; }
static WINAPI ULONG_PTR tt_NtUserGetKeyboardLayoutList(ULONG_PTR a1, ULONG_PTR a2) { W32_FN(ULONG_PTR, "user32", GetKeyboardLayoutList, ULONG_PTR, ULONG_PTR); return fn ? fn(a1, a2) : 0; }
static WINAPI ULONG_PTR tt_NtUserGetKeyboardState(ULONG_PTR a1) { W32_FN(ULONG_PTR, "user32", GetKeyboardState, ULONG_PTR); return fn ? fn(a1) : 0; }
static WINAPI ULONG_PTR tt_NtUserGetLayeredWindowAttributes(ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4) { W32_FN(ULONG_PTR, "user32", GetLayeredWindowAttributes, ULONG_PTR, ULONG_PTR, ULONG_PTR, ULONG_PTR); return fn ? fn(a1, a2, a3, a4) : 0; }
static WINAPI ULONG_PTR tt_NtUserGetMenuBarInfo(ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4) { W32_FN(ULONG_PTR, "user32", GetMenuBarInfo, ULONG_PTR, ULONG_PTR, ULONG_PTR, ULONG_PTR); return fn ? fn(a1, a2, a3, a4) : 0; }
static WINAPI ULONG_PTR tt_NtUserGetMenuItemRect(ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4) { W32_FN(ULONG_PTR, "user32", GetMenuItemRect, ULONG_PTR, ULONG_PTR, ULONG_PTR, ULONG_PTR); return fn ? fn(a1, a2, a3, a4) : 0; }
static WINAPI ULONG_PTR tt_NtUserGetMessagePos(void) { W32_FN(ULONG_PTR, "user32", GetMessagePos, void); return fn ? fn() : 0; }
static WINAPI ULONG_PTR tt_NtUserGetMouseMovePointsEx(ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4, ULONG_PTR a5) { W32_FN(ULONG_PTR, "user32", GetMouseMovePointsEx, ULONG_PTR, ULONG_PTR, ULONG_PTR, ULONG_PTR, ULONG_PTR); return fn ? fn(a1, a2, a3, a4, a5) : 0; }
static WINAPI ULONG_PTR tt_NtUserGetObjectInformation(ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4, ULONG_PTR a5) { W32_FN(ULONG_PTR, "user32", GetUserObjectInformationW, ULONG_PTR, ULONG_PTR, ULONG_PTR, ULONG_PTR, ULONG_PTR); return fn ? fn(a1, a2, a3, a4, a5) : 0; }
static WINAPI ULONG_PTR tt_NtUserGetOpenClipboardWindow(void) { W32_FN(ULONG_PTR, "user32", GetOpenClipboardWindow, void); return fn ? fn() : 0; }
static WINAPI BOOL tt_NtUserGetPointerDeviceRects(HANDLE device, W32_RECT *device_rect, W32_RECT *display_rect)
{
    if (!device_rect || !display_rect || !w32_probe_w(device_rect, sizeof(*device_rect)) ||
        !w32_probe_w(display_rect, sizeof(*display_rect))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    W32_FN(BOOL, "user32", GetPointerDeviceRects, HANDLE, W32_RECT *, W32_RECT *);
    return fn ? fn(device, device_rect, display_rect) : FALSE;
}
static WINAPI ULONG_PTR tt_NtUserGetPointerType(ULONG_PTR a1, ULONG_PTR a2) { W32_FN(ULONG_PTR, "user32", GetPointerType, ULONG_PTR, ULONG_PTR); return fn ? fn(a1, a2) : 0; }
static WINAPI ULONG_PTR tt_NtUserGetPriorityClipboardFormat(ULONG_PTR a1, ULONG_PTR a2) { W32_FN(ULONG_PTR, "user32", GetPriorityClipboardFormat, ULONG_PTR, ULONG_PTR); return fn ? fn(a1, a2) : 0; }
static WINAPI ULONG_PTR tt_NtUserGetProcessWindowStation(void) { W32_FN(ULONG_PTR, "user32", GetProcessWindowStation, void); return fn ? fn() : 0; }
static WINAPI ULONG_PTR tt_NtUserGetQueueStatus(ULONG_PTR a1) { W32_FN(ULONG_PTR, "user32", GetQueueStatus, ULONG_PTR); return fn ? fn(a1) : 0; }
static WINAPI ULONG_PTR tt_NtUserGetRawInputBuffer(ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3) { W32_FN(ULONG_PTR, "user32", GetRawInputBuffer, ULONG_PTR, ULONG_PTR, ULONG_PTR); return fn ? fn(a1, a2, a3) : 0; }
static WINAPI ULONG_PTR tt_NtUserGetRawInputData(ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4, ULONG_PTR a5) { W32_FN(ULONG_PTR, "user32", GetRawInputData, ULONG_PTR, ULONG_PTR, ULONG_PTR, ULONG_PTR, ULONG_PTR); return fn ? fn(a1, a2, a3, a4, a5) : 0; }
static WINAPI ULONG_PTR tt_NtUserGetRawInputDeviceInfo(ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4) { W32_FN(ULONG_PTR, "user32", GetRawInputDeviceInfoW, ULONG_PTR, ULONG_PTR, ULONG_PTR, ULONG_PTR); return fn ? fn(a1, a2, a3, a4) : 0; }
static WINAPI ULONG_PTR tt_NtUserGetRawInputDeviceList(ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3) { W32_FN(ULONG_PTR, "user32", GetRawInputDeviceList, ULONG_PTR, ULONG_PTR, ULONG_PTR); return fn ? fn(a1, a2, a3) : 0; }
static WINAPI ULONG_PTR tt_NtUserGetRegisteredRawInputDevices(ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3) { W32_FN(ULONG_PTR, "user32", GetRegisteredRawInputDevices, ULONG_PTR, ULONG_PTR, ULONG_PTR); return fn ? fn(a1, a2, a3) : 0; }
static WINAPI ULONG_PTR tt_NtUserGetScrollBarInfo(ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3) { W32_FN(ULONG_PTR, "user32", GetScrollBarInfo, ULONG_PTR, ULONG_PTR, ULONG_PTR); return fn ? fn(a1, a2, a3) : 0; }
static WINAPI ULONG_PTR tt_NtUserGetSystemDpiForProcess(ULONG_PTR a1) { W32_FN(ULONG_PTR, "user32", GetSystemDpiForProcess, ULONG_PTR); return fn ? fn(a1) : 0; }
static WINAPI ULONG_PTR tt_NtUserGetSystemMenu(ULONG_PTR a1, ULONG_PTR a2) { W32_FN(ULONG_PTR, "user32", GetSystemMenu, ULONG_PTR, ULONG_PTR); return fn ? fn(a1, a2) : 0; }
static WINAPI ULONG_PTR tt_NtUserGetThreadDesktop(ULONG_PTR a1) { W32_FN(ULONG_PTR, "user32", GetThreadDesktop, ULONG_PTR); return fn ? fn(a1) : 0; }
static WINAPI ULONG_PTR tt_NtUserGetTitleBarInfo(ULONG_PTR a1, ULONG_PTR a2) { W32_FN(ULONG_PTR, "user32", GetTitleBarInfo, ULONG_PTR, ULONG_PTR); return fn ? fn(a1, a2) : 0; }
static WINAPI ULONG_PTR tt_NtUserGetUpdateRect(ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3) { W32_FN(ULONG_PTR, "user32", GetUpdateRect, ULONG_PTR, ULONG_PTR, ULONG_PTR); return fn ? fn(a1, a2, a3) : 0; }
static WINAPI ULONG_PTR tt_NtUserGetUpdateRgn(ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3) { W32_FN(ULONG_PTR, "user32", GetUpdateRgn, ULONG_PTR, ULONG_PTR, ULONG_PTR); return fn ? fn(a1, a2, a3) : 0; }
static WINAPI ULONG_PTR tt_NtUserGetUpdatedClipboardFormats(ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3) { W32_FN(ULONG_PTR, "user32", GetUpdatedClipboardFormats, ULONG_PTR, ULONG_PTR, ULONG_PTR); return fn ? fn(a1, a2, a3) : 0; }
static WINAPI ULONG_PTR tt_NtUserGetWindowContextHelpId(ULONG_PTR a1) { W32_FN(ULONG_PTR, "user32", GetWindowContextHelpId, ULONG_PTR); return fn ? fn(a1) : 0; }
static WINAPI ULONG_PTR tt_NtUserGetWindowDC(ULONG_PTR a1) { W32_FN(ULONG_PTR, "user32", GetWindowDC, ULONG_PTR); return fn ? fn(a1) : 0; }
static WINAPI ULONG_PTR tt_NtUserGetWindowDisplayAffinity(ULONG_PTR a1, ULONG_PTR a2) { W32_FN(ULONG_PTR, "user32", GetWindowDisplayAffinity, ULONG_PTR, ULONG_PTR); return fn ? fn(a1, a2) : 0; }
static WINAPI ULONG_PTR tt_NtUserSetWindowDisplayAffinity(ULONG_PTR a1, ULONG_PTR a2) { W32_FN(ULONG_PTR, "user32", SetWindowDisplayAffinity, ULONG_PTR, ULONG_PTR); return fn ? fn(a1, a2) : 0; }
static WINAPI ULONG_PTR tt_NtUserGetWindowPlacement(ULONG_PTR a1, ULONG_PTR a2) { W32_FN(ULONG_PTR, "user32", GetWindowPlacement, ULONG_PTR, ULONG_PTR); return fn ? fn(a1, a2) : 0; }
static WINAPI ULONG_PTR tt_NtUserHideCaret(ULONG_PTR a1) { W32_FN(ULONG_PTR, "user32", HideCaret, ULONG_PTR); return fn ? fn(a1) : 0; }
static WINAPI ULONG_PTR tt_NtUserHiliteMenuItem(ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4) { W32_FN(ULONG_PTR, "user32", HiliteMenuItem, ULONG_PTR, ULONG_PTR, ULONG_PTR, ULONG_PTR); return fn ? fn(a1, a2, a3, a4) : 0; }
static WINAPI ULONG_PTR tt_NtUserInitializeTouchInjection(ULONG_PTR a1, ULONG_PTR a2) { W32_FN(ULONG_PTR, "user32", InitializeTouchInjection, ULONG_PTR, ULONG_PTR); return fn ? fn(a1, a2) : 0; }
static WINAPI ULONG_PTR tt_NtUserInternalGetWindowIcon(ULONG_PTR a1, ULONG_PTR a2) { W32_FN(ULONG_PTR, "user32", InternalGetWindowIcon, ULONG_PTR, ULONG_PTR); return fn ? fn(a1, a2) : 0; }
static WINAPI ULONG_PTR tt_NtUserInternalGetWindowText(ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3) { W32_FN(ULONG_PTR, "user32", InternalGetWindowText, ULONG_PTR, ULONG_PTR, ULONG_PTR); return fn ? fn(a1, a2, a3) : 0; }
static WINAPI ULONG_PTR tt_NtUserInvalidateRect(ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3) { W32_FN(ULONG_PTR, "user32", InvalidateRect, ULONG_PTR, ULONG_PTR, ULONG_PTR); return fn ? fn(a1, a2, a3) : 0; }
static WINAPI ULONG_PTR tt_NtUserInvalidateRgn(ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3) { W32_FN(ULONG_PTR, "user32", InvalidateRgn, ULONG_PTR, ULONG_PTR, ULONG_PTR); return fn ? fn(a1, a2, a3) : 0; }
static WINAPI ULONG_PTR tt_NtUserIsClipboardFormatAvailable(ULONG_PTR a1) { W32_FN(ULONG_PTR, "user32", IsClipboardFormatAvailable, ULONG_PTR); return fn ? fn(a1) : 0; }
static WINAPI ULONG_PTR tt_NtUserIsMouseInPointerEnabled(void) { W32_FN(ULONG_PTR, "user32", IsMouseInPointerEnabled, void); return fn ? fn() : 0; }
static WINAPI ULONG_PTR tt_NtUserKillSystemTimer(ULONG_PTR a1, ULONG_PTR a2) { W32_FN(ULONG_PTR, "user32", KillSystemTimer, ULONG_PTR, ULONG_PTR); return fn ? fn(a1, a2) : 0; }
static WINAPI ULONG_PTR tt_NtUserKillTimer(ULONG_PTR a1, ULONG_PTR a2) { W32_FN(ULONG_PTR, "user32", KillTimer, ULONG_PTR, ULONG_PTR); return fn ? fn(a1, a2) : 0; }
static WINAPI ULONG_PTR tt_NtUserLockWindowUpdate(ULONG_PTR a1) { W32_FN(ULONG_PTR, "user32", LockWindowUpdate, ULONG_PTR); return fn ? fn(a1) : 0; }
static WINAPI ULONG_PTR tt_NtUserLogicalToPerMonitorDPIPhysicalPoint(ULONG_PTR a1, ULONG_PTR a2) { W32_FN(ULONG_PTR, "user32", LogicalToPhysicalPointForPerMonitorDPI, ULONG_PTR, ULONG_PTR); return fn ? fn(a1, a2) : 0; }
static WINAPI ULONG_PTR tt_NtUserMessageBeep(ULONG_PTR a1) { W32_FN(ULONG_PTR, "user32", MessageBeep, ULONG_PTR); return fn ? fn(a1) : 0; }
static WINAPI ULONG_PTR tt_NtUserMoveWindow(ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4, ULONG_PTR a5, ULONG_PTR a6) { W32_FN(ULONG_PTR, "user32", MoveWindow, ULONG_PTR, ULONG_PTR, ULONG_PTR, ULONG_PTR, ULONG_PTR, ULONG_PTR); return fn ? fn(a1, a2, a3, a4, a5, a6) : 0; }
static WINAPI ULONG_PTR tt_NtUserMsgWaitForMultipleObjectsEx(ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4, ULONG_PTR a5) { W32_FN(ULONG_PTR, "user32", MsgWaitForMultipleObjectsEx, ULONG_PTR, ULONG_PTR, ULONG_PTR, ULONG_PTR, ULONG_PTR); return fn ? fn(a1, a2, a3, a4, a5) : 0; }
static WINAPI void tt_NtUserNotifyWinEvent(ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4) { W32_FN(void, "user32", NotifyWinEvent, ULONG_PTR, ULONG_PTR, ULONG_PTR, ULONG_PTR); if (fn) fn(a1, a2, a3, a4); }
static WINAPI ULONG_PTR tt_NtUserOpenInputDesktop(ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3) { W32_FN(ULONG_PTR, "user32", OpenInputDesktop, ULONG_PTR, ULONG_PTR, ULONG_PTR); return fn ? fn(a1, a2, a3) : 0; }
static WINAPI ULONG_PTR tt_NtUserPerMonitorDPIPhysicalToLogicalPoint(ULONG_PTR a1, ULONG_PTR a2) { W32_FN(ULONG_PTR, "user32", PhysicalToLogicalPointForPerMonitorDPI, ULONG_PTR, ULONG_PTR); return fn ? fn(a1, a2) : 0; }
static WINAPI ULONG_PTR tt_NtUserPostThreadMessage(ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4) { W32_FN(ULONG_PTR, "user32", PostThreadMessageW, ULONG_PTR, ULONG_PTR, ULONG_PTR, ULONG_PTR); return fn ? fn(a1, a2, a3, a4) : 0; }
static WINAPI ULONG_PTR tt_NtUserPrintWindow(ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3) { W32_FN(ULONG_PTR, "user32", PrintWindow, ULONG_PTR, ULONG_PTR, ULONG_PTR); return fn ? fn(a1, a2, a3) : 0; }
static WINAPI ULONG_PTR tt_NtUserRealizePalette(ULONG_PTR a1) { W32_FN(ULONG_PTR, "user32", UserRealizePalette, ULONG_PTR); return fn ? fn(a1) : 0; }
static WINAPI ULONG_PTR tt_NtUserRedrawWindow(ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4) { W32_FN(ULONG_PTR, "user32", RedrawWindow, ULONG_PTR, ULONG_PTR, ULONG_PTR, ULONG_PTR); return fn ? fn(a1, a2, a3, a4) : 0; }
static WINAPI ULONG_PTR tt_NtUserRegisterHotKey(ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4) { W32_FN(ULONG_PTR, "user32", RegisterHotKey, ULONG_PTR, ULONG_PTR, ULONG_PTR, ULONG_PTR); return fn ? fn(a1, a2, a3, a4) : 0; }
static WINAPI ULONG_PTR tt_NtUserRegisterRawInputDevices(ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3) { W32_FN(ULONG_PTR, "user32", RegisterRawInputDevices, ULONG_PTR, ULONG_PTR, ULONG_PTR); return fn ? fn(a1, a2, a3) : 0; }
static WINAPI ULONG_PTR tt_NtUserReleaseCapture(void) { W32_FN(ULONG_PTR, "user32", ReleaseCapture, void); return fn ? fn() : 0; }
#if TT_64
static WINAPI ULONG_PTR tt_NtUserReleaseDC(ULONG_PTR a1, ULONG_PTR a2) { W32_FN(ULONG_PTR, "user32", ReleaseDC, ULONG_PTR, ULONG_PTR); return fn ? fn(a1, a2) : 0; }
#else
/* one argument, and only the DC says what is to be released */
static WINAPI INT tt_NtUserReleaseDC(HDC dc)
{
    W32_FN(INT, "user32", ReleaseDC, HWND, HDC);
    return fn ? fn(nullptr, dc) : 0;
}
#endif
static WINAPI ULONG_PTR tt_NtUserRemoveClipboardFormatListener(ULONG_PTR a1) { W32_FN(ULONG_PTR, "user32", RemoveClipboardFormatListener, ULONG_PTR); return fn ? fn(a1) : 0; }
static WINAPI ULONG_PTR tt_NtUserRemoveMenu(ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3) { W32_FN(ULONG_PTR, "user32", RemoveMenu, ULONG_PTR, ULONG_PTR, ULONG_PTR); return fn ? fn(a1, a2, a3) : 0; }
static WINAPI ULONG_PTR tt_NtUserReplyMessage(ULONG_PTR a1) { W32_FN(ULONG_PTR, "user32", ReplyMessage, ULONG_PTR); return fn ? fn(a1) : 0; }
static WINAPI ULONG_PTR tt_NtUserScrollDC(ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4, ULONG_PTR a5, ULONG_PTR a6, ULONG_PTR a7) { W32_FN(ULONG_PTR, "user32", ScrollDC, ULONG_PTR, ULONG_PTR, ULONG_PTR, ULONG_PTR, ULONG_PTR, ULONG_PTR, ULONG_PTR); return fn ? fn(a1, a2, a3, a4, a5, a6, a7) : 0; }
static WINAPI ULONG_PTR tt_NtUserScrollWindowEx(ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4, ULONG_PTR a5, ULONG_PTR a6, ULONG_PTR a7, ULONG_PTR a8) { W32_FN(ULONG_PTR, "user32", ScrollWindowEx, ULONG_PTR, ULONG_PTR, ULONG_PTR, ULONG_PTR, ULONG_PTR, ULONG_PTR, ULONG_PTR, ULONG_PTR); return fn ? fn(a1, a2, a3, a4, a5, a6, a7, a8) : 0; }
static WINAPI ULONG_PTR tt_NtUserSendInput(ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3) { W32_FN(ULONG_PTR, "user32", SendInput, ULONG_PTR, ULONG_PTR, ULONG_PTR); return fn ? fn(a1, a2, a3) : 0; }
static WINAPI ULONG_PTR tt_NtUserSetActiveWindow(ULONG_PTR a1) { W32_FN(ULONG_PTR, "user32", SetActiveWindow, ULONG_PTR); return fn ? fn(a1) : 0; }
static WINAPI ULONG_PTR tt_NtUserSetAdditionalForegroundBoostProcesses(ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3) { W32_FN(ULONG_PTR, "user32", SetAdditionalForegroundBoostProcesses, ULONG_PTR, ULONG_PTR, ULONG_PTR); return fn ? fn(a1, a2, a3) : 0; }
static WINAPI ULONG_PTR tt_NtUserSetCapture(ULONG_PTR a1) { W32_FN(ULONG_PTR, "user32", SetCapture, ULONG_PTR); return fn ? fn(a1) : 0; }
static WINAPI ULONG_PTR tt_NtUserSetCaretBlinkTime(ULONG_PTR a1) { W32_FN(ULONG_PTR, "user32", SetCaretBlinkTime, ULONG_PTR); return fn ? fn(a1) : 0; }
static WINAPI ULONG_PTR tt_NtUserSetCaretPos(ULONG_PTR a1, ULONG_PTR a2) { W32_FN(ULONG_PTR, "user32", SetCaretPos, ULONG_PTR, ULONG_PTR); return fn ? fn(a1, a2) : 0; }
static WINAPI WORD tt_NtUserSetClassWord(ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3) { W32_FN(WORD, "user32", SetClassWord, ULONG_PTR, ULONG_PTR, ULONG_PTR); return fn ? fn(a1, a2, a3) : 0; }
static WINAPI ULONG_PTR tt_NtUserSetClipboardViewer(ULONG_PTR a1) { W32_FN(ULONG_PTR, "user32", SetClipboardViewer, ULONG_PTR); return fn ? fn(a1) : 0; }
static WINAPI ULONG_PTR tt_NtUserSetCursor(ULONG_PTR a1) { W32_FN(ULONG_PTR, "user32", SetCursor, ULONG_PTR); return fn ? fn(a1) : 0; }
static WINAPI ULONG_PTR tt_NtUserSetCursorPos(ULONG_PTR a1, ULONG_PTR a2) { W32_FN(ULONG_PTR, "user32", SetCursorPos, ULONG_PTR, ULONG_PTR); return fn ? fn(a1, a2) : 0; }
static WINAPI ULONG_PTR tt_NtUserSetFocus(ULONG_PTR a1) { W32_FN(ULONG_PTR, "user32", SetFocus, ULONG_PTR); return fn ? fn(a1) : 0; }
static WINAPI ULONG_PTR tt_NtUserSetForegroundWindow(ULONG_PTR a1) { W32_FN(ULONG_PTR, "user32", SetForegroundWindow, ULONG_PTR); return fn ? fn(a1) : 0; }
static WINAPI void tt_NtUserSetInternalWindowPos(ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4) { W32_FN(void, "user32", SetInternalWindowPos, ULONG_PTR, ULONG_PTR, ULONG_PTR, ULONG_PTR); if (fn) fn(a1, a2, a3, a4); }
static WINAPI ULONG_PTR tt_NtUserSetKeyboardState(ULONG_PTR a1) { W32_FN(ULONG_PTR, "user32", SetKeyboardState, ULONG_PTR); return fn ? fn(a1) : 0; }
static WINAPI ULONG_PTR tt_NtUserSetLayeredWindowAttributes(ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4) { W32_FN(ULONG_PTR, "user32", SetLayeredWindowAttributes, ULONG_PTR, ULONG_PTR, ULONG_PTR, ULONG_PTR); return fn ? fn(a1, a2, a3, a4) : 0; }
static WINAPI ULONG_PTR tt_NtUserSetMenuContextHelpId(ULONG_PTR a1, ULONG_PTR a2) { W32_FN(ULONG_PTR, "user32", SetMenuContextHelpId, ULONG_PTR, ULONG_PTR); return fn ? fn(a1, a2) : 0; }
static WINAPI ULONG_PTR tt_NtUserSetMenuDefaultItem(ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3) { W32_FN(ULONG_PTR, "user32", SetMenuDefaultItem, ULONG_PTR, ULONG_PTR, ULONG_PTR); return fn ? fn(a1, a2, a3) : 0; }
static WINAPI ULONG_PTR tt_NtUserSetMessageExtraInfo(ULONG_PTR a1) { W32_FN(ULONG_PTR, "user32", SetMessageExtraInfo, ULONG_PTR); return fn ? fn(a1) : 0; }
static WINAPI ULONG_PTR tt_NtUserSetObjectInformation(ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4) { W32_FN(ULONG_PTR, "user32", SetUserObjectInformationW, ULONG_PTR, ULONG_PTR, ULONG_PTR, ULONG_PTR); return fn ? fn(a1, a2, a3, a4) : 0; }
static WINAPI ULONG_PTR tt_NtUserSetParent(ULONG_PTR a1, ULONG_PTR a2) { W32_FN(ULONG_PTR, "user32", SetParent, ULONG_PTR, ULONG_PTR); return fn ? fn(a1, a2) : 0; }
static WINAPI ULONG_PTR tt_NtUserSetProcessDefaultLayout(ULONG_PTR a1) { W32_FN(ULONG_PTR, "user32", SetProcessDefaultLayout, ULONG_PTR); return fn ? fn(a1) : 0; }
static WINAPI ULONG_PTR tt_NtUserSetProcessWindowStation(ULONG_PTR a1) { W32_FN(ULONG_PTR, "user32", SetProcessWindowStation, ULONG_PTR); return fn ? fn(a1) : 0; }
static WINAPI ULONG_PTR tt_NtUserSetProgmanWindow(ULONG_PTR a1) { W32_FN(ULONG_PTR, "user32", SetProgmanWindow, ULONG_PTR); return fn ? fn(a1) : 0; }
static WINAPI ULONG_PTR tt_NtUserSetScrollInfo(ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4) { W32_FN(ULONG_PTR, "user32", SetScrollInfo, ULONG_PTR, ULONG_PTR, ULONG_PTR, ULONG_PTR); return fn ? fn(a1, a2, a3, a4) : 0; }
static WINAPI ULONG_PTR tt_NtUserSetShellWindowEx(ULONG_PTR a1, ULONG_PTR a2) { W32_FN(ULONG_PTR, "user32", SetShellWindowEx, ULONG_PTR, ULONG_PTR); return fn ? fn(a1, a2) : 0; }
static WINAPI ULONG_PTR tt_NtUserSetSystemMenu(ULONG_PTR a1, ULONG_PTR a2) { W32_FN(ULONG_PTR, "user32", SetSystemMenu, ULONG_PTR, ULONG_PTR); return fn ? fn(a1, a2) : 0; }
static WINAPI ULONG_PTR tt_NtUserSetTaskmanWindow(ULONG_PTR a1) { W32_FN(ULONG_PTR, "user32", SetTaskmanWindow, ULONG_PTR); return fn ? fn(a1) : 0; }
static WINAPI ULONG_PTR tt_NtUserSetThreadDesktop(ULONG_PTR a1) { W32_FN(ULONG_PTR, "user32", SetThreadDesktop, ULONG_PTR); return fn ? fn(a1) : 0; }
static WINAPI ULONG_PTR tt_NtUserSetTimer(ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4, ULONG_PTR a5) { W32_FN(ULONG_PTR, "user32", SetCoalescableTimer, ULONG_PTR, ULONG_PTR, ULONG_PTR, ULONG_PTR, ULONG_PTR); return fn ? fn(a1, a2, a3, a4, a5) : 0; }
static WINAPI ULONG_PTR tt_NtUserSetWindowContextHelpId(ULONG_PTR a1, ULONG_PTR a2) { W32_FN(ULONG_PTR, "user32", SetWindowContextHelpId, ULONG_PTR, ULONG_PTR); return fn ? fn(a1, a2) : 0; }
static WINAPI ULONG_PTR tt_NtUserSetWindowPlacement(ULONG_PTR a1, ULONG_PTR a2) { W32_FN(ULONG_PTR, "user32", SetWindowPlacement, ULONG_PTR, ULONG_PTR); return fn ? fn(a1, a2) : 0; }
static WINAPI ULONG_PTR tt_NtUserSetWindowPos(ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4, ULONG_PTR a5, ULONG_PTR a6, ULONG_PTR a7) { W32_FN(ULONG_PTR, "user32", SetWindowPos, ULONG_PTR, ULONG_PTR, ULONG_PTR, ULONG_PTR, ULONG_PTR, ULONG_PTR, ULONG_PTR); return fn ? fn(a1, a2, a3, a4, a5, a6, a7) : 0; }
static WINAPI ULONG_PTR tt_NtUserSetWindowRgn(ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3) { W32_FN(ULONG_PTR, "user32", SetWindowRgn, ULONG_PTR, ULONG_PTR, ULONG_PTR); return fn ? fn(a1, a2, a3) : 0; }
static WINAPI WORD tt_NtUserSetWindowWord(ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3) { W32_FN(WORD, "user32", SetWindowWord, ULONG_PTR, ULONG_PTR, ULONG_PTR); return fn ? fn(a1, a2, a3) : 0; }
static WINAPI ULONG_PTR tt_NtUserShowCaret(ULONG_PTR a1) { W32_FN(ULONG_PTR, "user32", ShowCaret, ULONG_PTR); return fn ? fn(a1) : 0; }
static WINAPI ULONG_PTR tt_NtUserShowCursor(ULONG_PTR a1) { W32_FN(ULONG_PTR, "user32", ShowCursor, ULONG_PTR); return fn ? fn(a1) : 0; }
static WINAPI ULONG_PTR tt_NtUserShowOwnedPopups(ULONG_PTR a1, ULONG_PTR a2) { W32_FN(ULONG_PTR, "user32", ShowOwnedPopups, ULONG_PTR, ULONG_PTR); return fn ? fn(a1, a2) : 0; }
static WINAPI ULONG_PTR tt_NtUserShowScrollBar(ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3) { W32_FN(ULONG_PTR, "user32", ShowScrollBar, ULONG_PTR, ULONG_PTR, ULONG_PTR); return fn ? fn(a1, a2, a3) : 0; }
static WINAPI ULONG_PTR tt_NtUserShowWindow(ULONG_PTR a1, ULONG_PTR a2) { W32_FN(ULONG_PTR, "user32", ShowWindow, ULONG_PTR, ULONG_PTR); return fn ? fn(a1, a2) : 0; }
static WINAPI ULONG_PTR tt_NtUserShowWindowAsync(ULONG_PTR a1, ULONG_PTR a2) { W32_FN(ULONG_PTR, "user32", ShowWindowAsync, ULONG_PTR, ULONG_PTR); return fn ? fn(a1, a2) : 0; }
static WINAPI ULONG_PTR tt_NtUserSwitchDesktop(ULONG_PTR a1 W32_X86_MORE(ULONG, ULONG)) { W32_FN(ULONG_PTR, "user32", SwitchDesktop, ULONG_PTR); return fn ? fn(a1) : 0; }
static WINAPI ULONG_PTR tt_NtUserToUnicodeEx(ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4, ULONG_PTR a5, ULONG_PTR a6, ULONG_PTR a7) { W32_FN(ULONG_PTR, "user32", ToUnicodeEx, ULONG_PTR, ULONG_PTR, ULONG_PTR, ULONG_PTR, ULONG_PTR, ULONG_PTR, ULONG_PTR); return fn ? fn(a1, a2, a3, a4, a5, a6, a7) : 0; }
static WINAPI ULONG_PTR tt_NtUserTrackMouseEvent(ULONG_PTR a1) { W32_FN(ULONG_PTR, "user32", TrackMouseEvent, ULONG_PTR); return fn ? fn(a1) : 0; }
static WINAPI ULONG_PTR tt_NtUserTrackPopupMenuEx(ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4, ULONG_PTR a5, ULONG_PTR a6) { W32_FN(ULONG_PTR, "user32", TrackPopupMenuEx, ULONG_PTR, ULONG_PTR, ULONG_PTR, ULONG_PTR, ULONG_PTR, ULONG_PTR); return fn ? fn(a1, a2, a3, a4, a5, a6) : 0; }
static WINAPI ULONG_PTR tt_NtUserTranslateAccelerator(ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3) { W32_FN(ULONG_PTR, "user32", TranslateAcceleratorW, ULONG_PTR, ULONG_PTR, ULONG_PTR); return fn ? fn(a1, a2, a3) : 0; }
static WINAPI ULONG_PTR tt_NtUserUnhookWinEvent(ULONG_PTR a1) { W32_FN(ULONG_PTR, "user32", UnhookWinEvent, ULONG_PTR); return fn ? fn(a1) : 0; }
static WINAPI ULONG_PTR tt_NtUserUnhookWindowsHook(ULONG_PTR a1, ULONG_PTR a2) { W32_FN(ULONG_PTR, "user32", UnhookWindowsHook, ULONG_PTR, ULONG_PTR); return fn ? fn(a1, a2) : 0; }
static WINAPI ULONG_PTR tt_NtUserUnhookWindowsHookEx(ULONG_PTR a1) { W32_FN(ULONG_PTR, "user32", UnhookWindowsHookEx, ULONG_PTR); return fn ? fn(a1) : 0; }
static WINAPI ULONG_PTR tt_NtUserUnregisterHotKey(ULONG_PTR a1, ULONG_PTR a2) { W32_FN(ULONG_PTR, "user32", UnregisterHotKey, ULONG_PTR, ULONG_PTR); return fn ? fn(a1, a2) : 0; }
static WINAPI ULONG_PTR tt_NtUserValidateRect(ULONG_PTR a1, ULONG_PTR a2) { W32_FN(ULONG_PTR, "user32", ValidateRect, ULONG_PTR, ULONG_PTR); return fn ? fn(a1, a2) : 0; }
static WINAPI ULONG_PTR tt_NtUserValidateRgn(ULONG_PTR a1, ULONG_PTR a2) { W32_FN(ULONG_PTR, "user32", ValidateRgn, ULONG_PTR, ULONG_PTR); return fn ? fn(a1, a2) : 0; }
static WINAPI ULONG_PTR tt_NtUserWaitMessage(void) { W32_FN(ULONG_PTR, "user32", WaitMessage, void); return fn ? fn() : 0; }
static WINAPI ULONG_PTR tt_NtUserWindowFromDC(ULONG_PTR a1) { W32_FN(ULONG_PTR, "user32", WindowFromDC, ULONG_PTR); return fn ? fn(a1) : 0; }

} // namespace

/* ---- Windows 10/11/26100 win32u completion (27 exports) ---- */
namespace {
pthread_mutex_t g_w32_ext26_lock = PTHREAD_MUTEX_INITIALIZER;
void **g_abi_client_worker = nullptr;
WCHAR *g_abi_tooltip_strings = nullptr;
#ifdef __x86_64__
uint32_t g_w32_dispatch_table_values[256] = {};
#else
extern "C" void *tt_low_data_alloc(size_t size, size_t align);
#endif
std::unordered_map<const void *, DWORD> g_w32_job_ui_limits;
std::unordered_map<const void *, DWORD> g_w32_job_ui_exceptions;
std::unordered_map<DWORD, HWND> g_w32_shell_special_hwnds;
static size_t w32_shell_hwnd_count = 0;
DWORD g_w32_process_caps = 0;
BOOL g_w32_force_max_touchpad = FALSE;

template <typename T>
static T *w32_lazy_guest_zero(T **slot, size_t bytes)
{
    T *cur = __atomic_load_n(slot, __ATOMIC_ACQUIRE);
    if (__builtin_expect(cur != nullptr, 1)) return cur;
    T *buf = static_cast<T *>(tt_heap_alloc(bytes, true));
    if (!buf) return nullptr;
    T *expected = nullptr;
    if (!__atomic_compare_exchange_n(slot, &expected, buf, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
        tt_heap_free(buf);
        return expected;
    }
    return buf;
}
} // namespace

static WINAPI HWND tt_ABI_Get_ForegroundWindow(void)
{
    W32_FN(HWND, "user32", GetForegroundWindow);
    return fn ? fn() : nullptr;
}
static WINAPI void *tt_ABI_Get_apfnClientWorkerNtDll(void)
{
    return w32_lazy_guest_zero(&g_abi_client_worker, 16u * sizeof(void *));
}
static WINAPI DWORD tt_ABI_Get_cbwndExtraInternal(void) { return 0; }
static WINAPI uint64_t tt_ABI_Get_currentMonitorTopologyId(void)
{
    W32_FN(UINT, "user32", GetCurrentMonitorTopologyId, void);   /* the id user32 bumps on a monitor change */
    return fn ? fn() : 1ull;
}
static WINAPI const void *tt_ABI_Get_tooltipStrings(void)
{
    return w32_lazy_guest_zero(&g_abi_tooltip_strings, 2u * sizeof(WCHAR));
}

static WINAPI NTSTATUS tt_NtDCompositionCreateBufferCollection(HANDLE *pHandle W32_X86_MORE(ULONG, ULONG, ULONG, ULONG))
{
    NTSTATUS pst = 0;
    if (!pHandle) return (NTSTATUS)0xC000000Du /* STATUS_INVALID_PARAMETER */;
    if (!tt_probe_write_range(pHandle, sizeof(HANDLE), &pst)) return pst;
    HANDLE zero = nullptr;
    if (!tt_poke_copy(pHandle, &zero, sizeof(zero))) return (NTSTATUS)0xC0000005u /* STATUS_ACCESS_VIOLATION */;
    tt_object *o = tt_object_new(TT_OBJ_CUSTOM);
    if (!o) return (NTSTATUS)0xC0000017u /* STATUS_NO_MEMORY */;
    o->u.custom.kind = 0x44434243u /* 'DCBC' */;
    tt::Ref hold(tt_object_try_ref(o) ? o : nullptr);
    HANDLE h = tt_handle_alloc(o);
    if (!h) { tt_object_release(o); return (NTSTATUS)0xC0000017u; }
    if (!tt_poke_copy(pHandle, &h, sizeof(h))) {
        tt_handle_close_if(h, hold.get());
        return (NTSTATUS)0xC0000005u /* STATUS_ACCESS_VIOLATION */;
    }
    return 0 /* STATUS_SUCCESS */;
}

static WINAPI NTSTATUS tt_NtDCompositionSendDwmLpcMessage(void *msg, ULONG size)
{
    NTSTATUS pst = 0;
    if (!msg || size == 0) return (NTSTATUS)0xC000000Du;
    if (!tt_probe_read_range(msg, size, &pst)) return pst;
    return (NTSTATUS)0xC00000BBu /* STATUS_NOT_SUPPORTED */;
}

/* the foreground permission is the compositor's activation token (user32 AllowSetForegroundWindow) */
static WINAPI BOOL tt_NtUserCanCurrentThreadChangeForeground(void) { return tt_wl_may_activate() ? TRUE : FALSE; }

static WINAPI BOOL tt_NtUserConvertToInterceptWindow(HWND hwnd W32_X64_ONLY(BOOL fConvert))
{
#if !TT_64
    BOOL fConvert = TRUE;
#endif
    W32_FN(BOOL, "user32", ConvertToInterceptWindow, HWND, BOOL);
    return fn ? fn(hwnd, fConvert) : FALSE;
}

static WINAPI HANDLE tt_NtUserCreateWindowStationEx(void *attr, DWORD mask, HANDLE kbd_file, ULONG kbd_off,
                                                     void *kbd_names, ULONG kbd_len, DWORD flags W32_X86_MORE(ULONG, ULONG))
{
    (void)kbd_file; (void)kbd_off; (void)kbd_names; (void)kbd_len; (void)flags;
    return tt_NtUserCreateWindowStation(attr, mask, 0, 0, 0, 0, 0 W32_X86_MORE(0));
}

static WINAPI BOOL tt_NtUserEnterMoveSizeLoop(HWND hwnd, W32_POINT pt, UINT hitTest)
{
    W32_FN(BOOL, "user32", EnterMoveSizeLoop, HWND, W32_POINT, UINT);
    return fn ? fn(hwnd, pt, hitTest) : FALSE;
}

static WINAPI BOOL tt_NtUserForceMaxTouchpadSensitivityForCurrentProcess(BOOL fForce)
{
    tt::ScopedLock lk(g_w32_ext26_lock);
    g_w32_force_max_touchpad = fForce ? TRUE : FALSE;
    return TRUE;
}

/* the thread keyboard input goes to: the foreground window's; 0 while no window is in the foreground */
static WINAPI DWORD tt_NtUserGetKeyboardInputThreadId(void)
{
    W32_FN2(HWND, "user32", GetForegroundWindow, void);
    W32_FN2(DWORD, "user32", GetWindowThreadProcessId, HWND, DWORD *);
    HWND fg = p_GetForegroundWindow ? p_GetForegroundWindow() : nullptr;
    return fg && p_GetWindowThreadProcessId ? p_GetWindowThreadProcessId(fg, nullptr) : 0;
}

static WINAPI BOOL tt_NtUserGetLatestInputMessageData(void *data W32_X64_ONLY(ULONG size))
{
#if !TT_64
    ULONG size = 4;   /* no size on x86: the least x64 takes */
#endif
    NTSTATUS pst = 0;
    if (!data || size < 4u || !tt_probe_write_range(data, size, &pst)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (!tt_poke_zero(data, size)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    return TRUE;
}

#if TT_64
static WINAPI BOOL tt_NtUserGetPointerIdForPromotion(HWND hwnd, uint32_t *pPointerId)
{
    NTSTATUS pst = 0;
    if (!hwnd || !tt_window_get(hwnd)) {
        tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE);
        return FALSE;
    }
    if (!pPointerId || !tt_probe_write_range(pPointerId, sizeof(uint32_t), &pst)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    uint32_t zero = 0;
    if (!tt_poke_copy(pPointerId, &zero, sizeof zero)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    tt_set_last_error(1168u /* ERROR_NOT_FOUND */);
    return FALSE;
}
#else
static WINAPI DWORD tt_NtUserGetPointerIdForPromotion(void) { tt_set_last_error(1168u /* ERROR_NOT_FOUND */); return 0; }
#endif

static const void *w32_job_key(HANDLE hJob, tt::Ref &pin)
{
    if (!hJob || hJob == (HANDLE)(LONG_PTR)-1) return nullptr;
    pin = tt::handle(hJob, TT_OBJ_CUSTOM);
    if (pin && pin->u.custom.kind == 'J' && pin->u.custom.data) return pin->u.custom.data;
    pin = tt::Ref();
    return nullptr;
}

extern "C" {
void tt_win32u_window_destroyed(HWND h)
{
    if (!h) return;
    uintptr_t k = (uintptr_t)h;
    if (__atomic_load_n(&w32_hwnd_state_count, __ATOMIC_ACQUIRE) != 0) {
        tt::SysvScopedLock lk(w32_state_lock);
        w32_hwnd_imc.erase(k);
        w32_hwnd_fnid.erase(k);
        w32_hwnd_dlginfo.erase(k);
        w32_hwnd_mdiinfo.erase(k);
        w32_hwnd_priv.erase(k);
        w32_sync_hwnd_count_locked();
    }
    if (__atomic_load_n(&w32_shell_hwnd_count, __ATOMIC_ACQUIRE) != 0) {
        tt::SysvScopedLock lk(g_w32_ext26_lock);
        for (auto it = g_w32_shell_special_hwnds.begin(); it != g_w32_shell_special_hwnds.end(); ) {
            if (it->second == h) it = g_w32_shell_special_hwnds.erase(it);
            else ++it;
        }
        __atomic_store_n(&w32_shell_hwnd_count, g_w32_shell_special_hwnds.size(), __ATOMIC_RELEASE);
    }
}
void tt_win32u_gdi_obj_erase(HGDIOBJ h)
{
    if (!h || __atomic_load_n(&w32_dib_brush_count, __ATOMIC_ACQUIRE) == 0) return;
    tt::SysvScopedLock lk(w32_state_lock);
    w32_dib_brushes.erase((uintptr_t)h);
    __atomic_store_n(&w32_dib_brush_count, w32_dib_brushes.size(), __ATOMIC_RELEASE);
}
void tt_win32u_icon_destroyed(HICON h)
{
    if (!h || __atomic_load_n(&w32_icon_state_count, __ATOMIC_ACQUIRE) == 0) return;
    tt::SysvScopedLock lk(w32_state_lock);
    w32_icon_meta.erase((uintptr_t)h);
    w32_icon_param.erase((uintptr_t)h);
    w32_sync_icon_count_locked();
}
void tt_win32u_job_destroyed(const void *job_data)
{
    if (!job_data) return;
    tt::SysvScopedLock lk(g_w32_ext26_lock);
    g_w32_job_ui_limits.erase(job_data);
    g_w32_job_ui_exceptions.erase(job_data);
}
}

static WINAPI BOOL tt_NtUserGrantJobUIRestrictionException(HANDLE hJob, DWORD flags W32_X86_MORE(ULONG))
{
    tt::Ref pin;
    const void *key = w32_job_key(hJob, pin);
    if (!key) {
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return FALSE;
    }
    tt::SysvScopedLock lk(g_w32_ext26_lock);
    auto it = g_w32_job_ui_exceptions.find(key);
    if (it != g_w32_job_ui_exceptions.end()) {
        it->second |= flags;
    } else {
        if (!tt::try_hash_insert_probe(g_w32_job_ui_exceptions)) {
            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return FALSE;
        }
        g_w32_job_ui_exceptions.emplace(key, flags);
    }
    return TRUE;
}

/* Wayland gives a client no way to inject touchpad gestures: a valid request fails with ERROR_NOT_SUPPORTED (bug: it
 * reported success and dropped the action) */
static WINAPI BOOL tt_NtUserInjectTouchpadAction(const void *action, ULONG count)
{
    NTSTATUS pst = 0;
    if (!action || !count || !tt_probe_read_range(action, sizeof(DWORD), &pst)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    tt_set_last_error(ERROR_NOT_SUPPORTED);
    return FALSE;
}

static WINAPI BOOL tt_NtUserIsInterceptWindow(HWND hwnd, BOOL *pfIntercept)
{
    W32_FN(BOOL, "user32", IsInterceptWindow, HWND, BOOL *);
    return fn ? fn(hwnd, pfIntercept) : FALSE;
}

#if TT_64
static WINAPI BOOL tt_NtUserPromotePrimaryPointerToDrag(uint32_t pointerId)
#else
static WINAPI BOOL tt_NtUserPromotePrimaryPointerToDrag(void)
#endif
{
#if TT_64
    if (!pointerId) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
#endif
    tt_set_last_error(1168u /* ERROR_NOT_FOUND */);
    return FALSE;
}

static WINAPI BOOL tt_NtUserRegisterCoreMessagingEndPoint(void *endpoint, HANDLE *pHandle)
{
    NTSTATUS pst = 0;
    if (!pHandle || !tt_probe_write_range(pHandle, sizeof(HANDLE), &pst)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    *pHandle = nullptr;
    if (!endpoint || !tt_probe_read_range(endpoint, sizeof(void *), &pst)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    tt_set_last_error(ERROR_NOT_SUPPORTED);
    return FALSE;
}

static WINAPI BOOL tt_NtUserRegisterTouchpadCapableWindow(HWND hwnd, BOOL fCapable)
{
    W32_FN(BOOL, "user32", RegisterTouchpadCapableWindow, HWND, BOOL);
    return fn ? fn(hwnd, fCapable) : FALSE;
}

static WINAPI BOOL tt_NtUserSetAdditionalPowerThrottlingProcess(DWORD pid, DWORD flags W32_X86_MORE(ULONG))
{
    (void)flags;
    if (!pid) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    return TRUE;
}

static WINAPI BOOL tt_NtUserSetJobUILimits(HANDLE hJob, DWORD limits)
{
    tt::Ref pin;
    const void *key = w32_job_key(hJob, pin);
    if (!key) {
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return FALSE;
    }
    tt::SysvScopedLock lk(g_w32_ext26_lock);
    if (!g_w32_job_ui_limits.count(key) && !tt::try_hash_insert_probe(g_w32_job_ui_limits)) {
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return FALSE;
    }
    g_w32_job_ui_limits[key] = limits;
    return TRUE;
}

static WINAPI BOOL tt_NtUserSetMaxTouchpadSensitivity(BOOL forceMaxSensitivity)
{
    W32_FN(BOOL, "user32", SetMaxTouchpadSensitivity, BOOL);
    return fn ? fn(forceMaxSensitivity) : FALSE;
}

static WINAPI BOOL tt_NtUserSetProcessWin32Capabilities(DWORD caps W32_X86_MORE(ULONG))
{
    tt::ScopedLock lk(g_w32_ext26_lock);
    g_w32_process_caps = caps;
    return TRUE;
}

static WINAPI BOOL tt_NtUserSetShellSpecialWindow(HWND hwnd, DWORD kind)
{
    if (hwnd && !tt_window_get(hwnd)) {
        tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE);
        return FALSE;
    }
    tt::SysvScopedLock lk(g_w32_ext26_lock);
    if (hwnd) {
        if (!g_w32_shell_special_hwnds.count(kind) && !tt::try_hash_insert_probe(g_w32_shell_special_hwnds)) {
            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return FALSE;
        }
        g_w32_shell_special_hwnds[kind] = hwnd;
    } else {
        g_w32_shell_special_hwnds.erase(kind);
    }
    __atomic_store_n(&w32_shell_hwnd_count, g_w32_shell_special_hwnds.size(), __ATOMIC_RELEASE);
    return TRUE;
}

TT_EXPORTS("win32u", win32u_ext,
    TT_X(NtGdiAbortDoc),
    TT_X(NtGdiAbortPath),
    TT_X(NtGdiAddFontMemResourceEx),
    TT_X(NtGdiAddFontResourceW),
    TT_X(NtGdiAlphaBlend),
    TT_X(NtGdiAngleArc),
    TT_X(NtGdiArcInternal),
    TT_X(NtGdiBeginPath),
    TT_X(NtGdiBitBlt),
    TT_X(NtGdiCancelDC),
    TT_X(NtGdiCloseFigure),
    TT_X(NtGdiCombineRgn),
    TT_X(NtGdiComputeXformCoefficients),
    TT_X(NtGdiCreateBitmap),
    TT_X(NtGdiCreateClientObj),
    TT_X(NtGdiCreateCompatibleBitmap),
    TT_X(NtGdiCreateCompatibleDC),
    TT_X(NtGdiCreateDIBBrush),
    TT_X(NtGdiCreateDIBSection),
    TT_X(NtGdiCreateDIBitmapInternal),
    TT_X(NtGdiCreateEllipticRgn),
    TT_X(NtGdiCreateHalftonePalette),
    TT_X(NtGdiCreateHatchBrushInternal),
    TT_X(NtGdiCreateMetafileDC),
    TT_X(NtGdiCreatePaletteInternal),
    TT_X(NtGdiCreatePatternBrushInternal),
    TT_X(NtGdiCreatePen),
    TT_X(NtGdiCreateRectRgn),
    TT_X(NtGdiCreateRoundRectRgn),
    TT_X(NtGdiCreateSolidBrush),
    TT_X(NtGdiDdDDIAcquireKeyedMutex),
    TT_X(NtGdiDdDDIAcquireKeyedMutex2),
    TT_X(NtGdiDdDDICheckOcclusion),
    TT_X(NtGdiDdDDICheckVidPnExclusiveOwnership),
    TT_X(NtGdiDdDDICloseAdapter),
    TT_X(NtGdiDdDDICreateAllocation),
    TT_X(NtGdiDdDDICreateAllocation2),
    TT_X(NtGdiDdDDICreateDCFromMemory),
    TT_X(NtGdiDdDDICreateDevice),
    TT_X(NtGdiDdDDICreateKeyedMutex),
    TT_X(NtGdiDdDDICreateKeyedMutex2),
    TT_X(NtGdiDdDDICreateSynchronizationObject),
    TT_X(NtGdiDdDDICreateSynchronizationObject2),
    TT_X(NtGdiDdDDIDestroyAllocation),
    TT_X(NtGdiDdDDIDestroyAllocation2),
    TT_X(NtGdiDdDDIDestroyDCFromMemory),
    TT_X(NtGdiDdDDIDestroyDevice),
    TT_X(NtGdiDdDDIDestroyKeyedMutex),
    TT_X(NtGdiDdDDIDestroySynchronizationObject),
    TT_X(NtGdiDdDDIEnumAdapters),
    TT_X(NtGdiDdDDIEnumAdapters2),
    TT_X(NtGdiDdDDIEscape),
    TT_X(NtGdiDdDDIOpenAdapterFromDeviceName),
    TT_X(NtGdiDdDDIOpenAdapterFromHdc),
    TT_X(NtGdiDdDDIOpenAdapterFromLuid),
    TT_X(NtGdiDdDDIOpenKeyedMutex),
    TT_X(NtGdiDdDDIOpenKeyedMutex2),
    TT_X(NtGdiDdDDIOpenKeyedMutexFromNtHandle),
    TT_X(NtGdiDdDDIOpenNtHandleFromName),
    TT_X(NtGdiDdDDIOpenResource),
    TT_X(NtGdiDdDDIOpenResource2),
    TT_X(NtGdiDdDDIOpenResourceFromNtHandle),
    TT_X(NtGdiDdDDIOpenSyncObjectFromNtHandle),
    TT_X(NtGdiDdDDIOpenSyncObjectFromNtHandle2),
    TT_X(NtGdiDdDDIOpenSyncObjectNtHandleFromName),
    TT_X(NtGdiDdDDIOpenSynchronizationObject),
    TT_X(NtGdiDdDDIQueryAdapterInfo),
    TT_X(NtGdiDdDDIQueryResourceInfo),
    TT_X(NtGdiDdDDIQueryResourceInfoFromNtHandle),
    TT_X(NtGdiDdDDIQueryStatistics),
    TT_X(NtGdiDdDDIQueryVideoMemoryInfo),
    TT_X(NtGdiDdDDIReleaseKeyedMutex),
    TT_X(NtGdiDdDDIReleaseKeyedMutex2),
    TT_X(NtGdiDdDDISetQueuedLimit),
    TT_X(NtGdiDdDDISetVidPnSourceOwner),
    TT_X(NtGdiDdDDIShareObjects),
    TT_X(NtGdiDdDDISignalSynchronizationObjectFromCpu),
    TT_X(NtGdiDdDDIWaitForSynchronizationObjectFromCpu),
    TT_X(NtGdiDeleteClientObj),
    TT_X(NtGdiDeleteObjectApp),
    TT_X(NtGdiDescribePixelFormat),
    TT_X(NtGdiDoPalette),
    TT_X(NtGdiDrawStream),
    TT_X(NtGdiEllipse),
    TT_X(NtGdiEndDoc),
    TT_X(NtGdiEndPage),
    TT_X(NtGdiEndPath),
    TT_X(NtGdiEnumFonts),
    TT_X(NtGdiEqualRgn),
    TT_X(NtGdiExcludeClipRect),
    TT_X(NtGdiExtCreatePen),
    TT_X(NtGdiExtCreateRegion),
    TT_X(NtGdiExtEscape),
    TT_X(NtGdiExtFloodFill),
    TT_X(NtGdiExtGetObjectW),
    TT_X(NtGdiExtSelectClipRgn),
    TT_X(NtGdiExtTextOutW),
    TT_X(NtGdiFillPath),
    TT_X(NtGdiFillRgn),
    TT_X(NtGdiFlattenPath),
    TT_X(NtGdiFlush),
    TT_X(NtGdiFontIsLinked),
    TT_X(NtGdiFrameRgn),
    TT_X(NtGdiGetAndSetDCDword),
    TT_X(NtGdiGetAppClipBox),
    TT_X(NtGdiGetBitmapBits),
    TT_X(NtGdiGetBitmapDimension),
    TT_X(NtGdiGetBoundsRect),
    TT_X(NtGdiGetCharABCWidthsW),
    TT_X(NtGdiGetCharWidthInfo),
    TT_X(NtGdiGetCharWidthW),
    TT_X(NtGdiGetColorAdjustment),
    TT_X(NtGdiGetDCDword),
    TT_X(NtGdiGetDCObject),
    TT_X(NtGdiGetDCPoint),
    TT_X(NtGdiGetDIBitsInternal),
    TT_X(NtGdiGetDeviceCaps),
    TT_X(NtGdiGetDeviceGammaRamp),
    TT_X(NtGdiGetFontData),
    TT_X(NtGdiGetFontFileData),
    TT_X(NtGdiGetFontFileInfo),
    TT_X(NtGdiGetFontUnicodeRanges),
    TT_X(NtGdiGetGlyphIndicesW),
    TT_X(NtGdiGetGlyphOutline),
    TT_X(NtGdiGetKerningPairs),
    TT_X(NtGdiGetMiterLimit),
    TT_X(NtGdiGetNearestColor),
    TT_X(NtGdiGetNearestPaletteIndex),
    TT_X(NtGdiGetOutlineTextMetricsInternalW),
    TT_X(NtGdiGetPath),
    TT_X(NtGdiGetPixel),
    TT_X(NtGdiGetRandomRgn),
    TT_X(NtGdiGetRasterizerCaps),
    TT_X(NtGdiGetRealizationInfo),
    TT_X(NtGdiGetRegionData),
    TT_X(NtGdiGetRgnBox),
    TT_X(NtGdiGetSpoolMessage),
    TT_X(NtGdiGetSystemPaletteUse),
    TT_X(NtGdiGetTextCharsetInfo),
    TT_X(NtGdiGetTextExtentExW),
    TT_X(NtGdiGetTextFaceW),
    TT_X(NtGdiGetTextMetricsW),
    TT_X(NtGdiGetTransform),
    TT_X(NtGdiGradientFill),
    TT_X(NtGdiHfontCreate),
    TT_X(NtGdiIcmBrushInfo),
    TT_X(NtGdiInitSpool),
    TT_X(NtGdiIntersectClipRect),
    TT_X(NtGdiInvertRgn),
    TT_X(NtGdiLineTo),
    TT_X(NtGdiMakeFontDir),
    TT_X(NtGdiMaskBlt),
    TT_X(NtGdiModifyWorldTransform),
    TT_X(NtGdiMoveTo),
    TT_X(NtGdiOffsetClipRgn),
    TT_X(NtGdiOffsetRgn),
    TT_X(NtGdiOpenDCW),
    TT_X(NtGdiPatBlt),
    TT_X(NtGdiPathToRegion),
    TT_X(NtGdiPlgBlt),
    TT_X(NtGdiPolyDraw),
    TT_X(NtGdiPolyPolyDraw),
    TT_X(NtGdiPtInRegion),
    TT_X(NtGdiPtVisible),
    TT_X(NtGdiRectInRegion),
    TT_X(NtGdiRectVisible),
    TT_X(NtGdiRectangle),
    TT_X(NtGdiRemoveFontMemResourceEx),
    TT_X(NtGdiRemoveFontResourceW),
    TT_X(NtGdiResetDC),
    TT_X(NtGdiResizePalette),
    TT_X(NtGdiRestoreDC),
    TT_X(NtGdiRoundRect),
    TT_X(NtGdiSaveDC),
    TT_X(NtGdiScaleViewportExtEx),
    TT_X(NtGdiScaleWindowExtEx),
    TT_X(NtGdiSelectBitmap),
    TT_X(NtGdiSelectBrush),
    TT_X(NtGdiSelectClipPath),
    TT_X(NtGdiSelectFont),
    TT_X(NtGdiSelectPen),
    TT_X(NtGdiSetBitmapBits),
    TT_X(NtGdiSetBitmapDimension),
    TT_X(NtGdiSetBoundsRect),
    TT_X(NtGdiSetBrushOrg),
    TT_X(NtGdiSetColorAdjustment),
    TT_X(NtGdiSetDIBitsToDeviceInternal),
    TT_X(NtGdiSetDeviceGammaRamp),
    TT_X(NtGdiSetLayout),
    TT_X(NtGdiSetMagicColors),
    TT_X(NtGdiSetMetaRgn),
    TT_X(NtGdiSetMiterLimit),
    TT_X(NtGdiSetPixel),
    TT_X(NtGdiSetPixelFormat),
    TT_X(NtGdiSetRectRgn),
    TT_X(NtGdiSetSystemPaletteUse),
    TT_X(NtGdiSetTextJustification),
    TT_X(NtGdiSetVirtualResolution),
    TT_X(NtGdiStartDoc),
    TT_X(NtGdiStartPage),
    TT_X(NtGdiStretchBlt),
    TT_X(NtGdiStretchDIBitsInternal),
    TT_X(NtGdiStrokeAndFillPath),
    TT_X(NtGdiStrokePath),
    TT_X(NtGdiSwapBuffers),
    TT_X(NtGdiTransformPoints),
    TT_X(NtGdiTransparentBlt),
    TT_X(NtGdiUnrealizeObject),
    TT_X(NtGdiUpdateColors),
    TT_X(NtGdiWidenPath),
    TT_X(NtUserActivateKeyboardLayout),
    TT_X(NtUserAddClipboardFormatListener),
    TT_X(NtUserAlterWindowStyle),
    TT_X(NtUserArrangeIconicWindows),
    TT_X(NtUserAssociateInputContext),
    TT_X(NtUserAttachThreadInput),
    TT_X(NtUserBeginDeferWindowPos),
    TT_X(NtUserBeginPaint),
    TT_X(NtUserBuildHimcList),
    TT_X(NtUserBuildHwndList),
    TT_X(NtUserBuildNameList),
    TT_X(NtUserBuildPropList),
    TT_X(NtUserCallHwnd),
    TT_X(NtUserCallHwndParam),
    { "NtUserCallMsgFilter", (void *)tt_w32_NtUserCallMsgFilter },
    TT_X(NtUserCallNextHookEx),
    TT_X(NtUserCallNoParam),
    TT_X(NtUserCallOneParam),
    TT_X(NtUserCallTwoParam),
    TT_X(NtUserChangeClipboardChain),
    TT_X(NtUserChangeDisplaySettings),
    TT_X(NtUserCheckMenuItem),
    TT_X(NtUserChildWindowFromPointEx),
    TT_X(NtUserClipCursor),
    TT_X(NtUserCloseClipboard),
    TT_X(NtUserCloseDesktop),
    TT_X(NtUserCloseWindowStation),
    TT_X(NtUserCopyAcceleratorTable),
    TT_X(NtUserCountClipboardFormats),
    TT_X(NtUserCreateAcceleratorTable),
    TT_X(NtUserCreateCaret),
    TT_X(NtUserCreateDesktopEx),
    TT_X(NtUserCreateInputContext),
    TT_X(NtUserCreateMenu),
    TT_X(NtUserCreatePopupMenu),
    TT_X(NtUserCreateWindowEx),
    TT_X(NtUserCreateWindowStation),
    TT_X(NtUserDeferWindowPosAndBand),
    TT_X(NtUserDeleteMenu),
    TT_X(NtUserDestroyAcceleratorTable),
    TT_X(NtUserDestroyCaret),
    TT_X(NtUserDestroyCursor),
    TT_X(NtUserDestroyInputContext),
    TT_X(NtUserDestroyMenu),
    TT_X(NtUserDestroyWindow),
    TT_X(NtUserDisableThreadIme),
    TT_X(NtUserDispatchMessage),
    TT_X(NtUserDisplayConfigGetDeviceInfo),
    TT_X(NtUserDragDetect),
    TT_X(NtUserDragObject),
    TT_X(NtUserDrawCaptionTemp),
    TT_X(NtUserDrawIconEx),
    TT_X(NtUserDrawMenuBar),
    TT_X(NtUserDrawMenuBarTemp),
    TT_X(NtUserEmptyClipboard),
    TT_X(NtUserEnableMenuItem),
    TT_X(NtUserEnableMouseInPointer),
    TT_X(NtUserEnableMouseInPointerForThread),
    TT_X(NtUserEnableScrollBar),
    TT_X(NtUserEnableWindow),
    TT_X(NtUserEndDeferWindowPosEx),
    TT_X(NtUserEndMenu),
    TT_X(NtUserEndPaint),
    TT_X(NtUserEnumClipboardFormats),
    TT_X(NtUserEnumDisplayDevices),
    TT_X(NtUserEnumDisplayMonitors),
    TT_X(NtUserEnumDisplaySettings),
    TT_X(NtUserExcludeUpdateRgn),
    TT_X(NtUserFindExistingCursorIcon),
    TT_X(NtUserFindWindowEx),
    TT_X(NtUserFlashWindowEx),
    TT_X(NtUserGetAncestor),
    TT_X(NtUserGetAsyncKeyState),
    TT_X(NtUserGetAtomName),
    TT_X(NtUserGetCaretBlinkTime),
    TT_X(NtUserGetCaretPos),
    TT_X(NtUserGetClassInfoEx),
    TT_X(NtUserGetClassName),
    TT_X(NtUserGetClipCursor),
    TT_X(NtUserGetClipboardData),
    TT_X(NtUserGetClipboardFormatName),
    TT_X(NtUserGetClipboardOwner),
    TT_X(NtUserGetClipboardSequenceNumber),
    TT_X(NtUserGetClipboardViewer),
    TT_X(NtUserGetCurrentInputMessageSource),
    TT_X(NtUserGetCursor),
    TT_X(NtUserGetCursorFrameInfo),
    TT_X(NtUserGetCursorInfo),
    TT_X(NtUserGetCursorPos),
    TT_X(NtUserGetDC),
    TT_X(NtUserGetDCEx),
    TT_X(NtUserGetDisplayConfigBufferSizes),
    TT_X(NtUserGetDoubleClickTime),
    TT_X(NtUserGetDpiForMonitor),
    TT_X(NtUserGetForegroundWindow),
    TT_X(NtUserGetGUIThreadInfo),
    TT_X(NtUserGetIconInfo),
    TT_X(NtUserGetIconSize),
    TT_X(NtUserGetInternalWindowPos),
    TT_X(NtUserGetKeyNameText),
    TT_X(NtUserGetKeyState),
    TT_X(NtUserGetKeyboardLayout),
    TT_X(NtUserGetKeyboardLayoutList),
    TT_X(NtUserGetKeyboardLayoutName),
    TT_X(NtUserGetKeyboardState),
    TT_X(NtUserGetLayeredWindowAttributes),
    TT_X(NtUserGetMenuBarInfo),
    TT_X(NtUserGetMenuItemRect),
    TT_X(NtUserGetMessage),
    TT_X(NtUserGetMessagePos),
    TT_X(NtUserGetMouseMovePointsEx),
    TT_X(NtUserGetObjectInformation),
    TT_X(NtUserGetOpenClipboardWindow),
    TT_X(NtUserGetPointerDeviceRects),
    TT_X(NtUserGetPointerInfoList),
    TT_X(NtUserGetPointerType),
    TT_X(NtUserGetPriorityClipboardFormat),
    TT_X(NtUserGetProcessDefaultLayout),
    TT_X(NtUserGetProcessDpiAwarenessContext),
    TT_X(NtUserGetProcessWindowStation),
    TT_X(NtUserGetProp),
    TT_X(NtUserGetQueueStatus),
    TT_X(NtUserGetRawInputBuffer),
    TT_X(NtUserGetRawInputData),
    TT_X(NtUserGetRawInputDeviceInfo),
    TT_X(NtUserGetRawInputDeviceList),
    TT_X(NtUserGetRegisteredRawInputDevices),
    TT_X(NtUserGetScrollBarInfo),
    TT_X(NtUserGetSystemDpiForProcess),
    TT_X(NtUserGetSystemMenu),
    TT_X(NtUserGetThreadDesktop),
    TT_X(NtUserGetThreadState),
    TT_X(NtUserGetTitleBarInfo),
    TT_X(NtUserGetUpdateRect),
    TT_X(NtUserGetUpdateRgn),
    TT_X(NtUserGetUpdatedClipboardFormats),
    TT_X(NtUserGetWindowContextHelpId),
    TT_X(NtUserGetWindowDC),
    TT_X(NtUserGetWindowDisplayAffinity),
    TT_X(NtUserSetWindowDisplayAffinity),
    TT_X(NtUserGetWindowPlacement),
    TT_X(NtUserGetWindowRgnEx),
    TT_X(NtUserHideCaret),
    TT_X(NtUserHiliteMenuItem),
    TT_X(NtUserInitializeClientPfnArrays),
    TT_X(NtUserInitializeTouchInjection),
    TT_X(NtUserInternalGetWindowIcon),
    TT_X(NtUserInternalGetWindowText),
    TT_X(NtUserInvalidateRect),
    TT_X(NtUserInvalidateRgn),
    TT_X(NtUserIsChildWindowDpiMessageEnabled),
    TT_X(NtUserIsClipboardFormatAvailable),
    TT_X(NtUserIsMouseInPointerEnabled),
    TT_X(NtUserKillSystemTimer),
    TT_X(NtUserKillTimer),
    TT_X(NtUserLockWindowUpdate),
    TT_X(NtUserLogicalToPerMonitorDPIPhysicalPoint),
    TT_X(NtUserMapVirtualKeyEx),
    TT_X(NtUserMenuItemFromPoint),
    TT_X(NtUserMessageBeep),
    TT_X(NtUserMessageCall),
    TT_X(NtUserModifyUserStartupInfoFlags),
    TT_X(NtUserMoveWindow),
    TT_X(NtUserMsgWaitForMultipleObjectsEx),
    TT_X(NtUserNotifyIMEStatus),
    TT_X(NtUserNotifyWinEvent),
    TT_X(NtUserOpenClipboard),
    TT_X(NtUserOpenDesktop),
    TT_X(NtUserOpenInputDesktop),
    TT_X(NtUserOpenWindowStation),
    TT_X(NtUserPeekMessage),
    TT_X(NtUserPerMonitorDPIPhysicalToLogicalPoint),
    TT_X(NtUserPostMessage),
    TT_X(NtUserPostQuitMessage),
    TT_X(NtUserPostThreadMessage),
    TT_X(NtUserPrintWindow),
    TT_X(NtUserQueryDisplayConfig),
    TT_X(NtUserQueryInputContext),
    TT_X(NtUserQueryWindow),
    TT_X(NtUserRealChildWindowFromPoint),
    TT_X(NtUserRealizePalette),
    TT_X(NtUserRedrawWindow),
    TT_X(NtUserRegisterClassExWOW),
    TT_X(NtUserRegisterHotKey),
    TT_X(NtUserRegisterRawInputDevices),
    TT_X(NtUserRegisterTouchPadCapable),
    TT_X(NtUserRegisterWindowMessage),
    TT_X(NtUserReleaseCapture),
    TT_X(NtUserReleaseDC),
    TT_X(NtUserRemoveClipboardFormatListener),
    TT_X(NtUserRemoveMenu),
    TT_X(NtUserRemoveProp),
    TT_X(NtUserReplyMessage),
    TT_X(NtUserScheduleDispatchNotification),
    TT_X(NtUserScrollDC),
    TT_X(NtUserScrollWindowEx),
    TT_X(NtUserSelectPalette),
    TT_X(NtUserSendInput),
    TT_X(NtUserSetActiveWindow),
    TT_X(NtUserSetAdditionalForegroundBoostProcesses),
    TT_X(NtUserSetCapture),
    TT_X(NtUserSetCaretBlinkTime),
    TT_X(NtUserSetCaretPos),
    TT_X(NtUserSetClassLong),
    TT_X(NtUserSetClassLongPtr),
    TT_X(NtUserSetClassWord),
    TT_X(NtUserSetClipboardData),
    TT_X(NtUserSetClipboardViewer),
    TT_X(NtUserSetCursor),
    TT_X(NtUserSetCursorIconData),
    TT_X(NtUserSetCursorPos),
    TT_X(NtUserSetFocus),
    TT_X(NtUserSetForegroundWindow),
    TT_X(NtUserSetInternalWindowPos),
    TT_X(NtUserSetKeyboardState),
    TT_X(NtUserSetLayeredWindowAttributes),
    TT_X(NtUserSetMenu),
    TT_X(NtUserSetMenuContextHelpId),
    TT_X(NtUserSetMenuDefaultItem),
    TT_X(NtUserSetMessageExtraInfo),
    TT_X(NtUserSetObjectInformation),
    TT_X(NtUserSetParent),
    TT_X(NtUserSetProcessDefaultLayout),
    TT_X(NtUserSetProcessDpiAwarenessContext),
    TT_X(NtUserSetProcessWindowStation),
    TT_X(NtUserSetProgmanWindow),
    TT_X(NtUserSetProp),
    TT_X(NtUserSetScrollInfo),
    TT_X(NtUserSetShellWindowEx),
    TT_X(NtUserSetSysColors),
    TT_X(NtUserSetSystemMenu),
    TT_X(NtUserSetSystemTimer),
    TT_X(NtUserSetTaskmanWindow),
    TT_X(NtUserSetThreadDesktop),
    TT_X(NtUserSetTimer),
    TT_X(NtUserSetWinEventHook),
    TT_X(NtUserSetWindowContextHelpId),
    TT_X(NtUserSetWindowFNID),
    TT_X(NtUserSetWindowLong),
    TT_X(NtUserSetWindowLongPtr),
    TT_X(NtUserSetWindowPlacement),
    TT_X(NtUserSetWindowPos),
    TT_X(NtUserSetWindowRgn),
    TT_X(NtUserSetWindowWord),
    TT_X(NtUserSetWindowsHookEx),
    TT_X(NtUserShowCaret),
    TT_X(NtUserShowCursor),
    TT_X(NtUserShowOwnedPopups),
    TT_X(NtUserShowScrollBar),
    TT_X(NtUserShowWindow),
    TT_X(NtUserShowWindowAsync),
    TT_X(NtUserSwitchDesktop),
    TT_X(NtUserSystemParametersInfo),
    TT_X(NtUserSystemParametersInfoForDpi),
    TT_X(NtUserThunkedMenuInfo),
    TT_X(NtUserThunkedMenuItemInfo),
    TT_X(NtUserToUnicodeEx),
    TT_X(NtUserTrackMouseEvent),
    TT_X(NtUserTrackPopupMenuEx),
    TT_X(NtUserTranslateAccelerator),
    TT_X(NtUserTranslateMessage),
    TT_X(NtUserUnhookWinEvent),
    TT_X(NtUserUnhookWindowsHook),
    TT_X(NtUserUnhookWindowsHookEx),
    TT_X(NtUserUnregisterClass),
    TT_X(NtUserUnregisterHotKey),
    TT_X(NtUserUpdateInputContext),
    TT_X(NtUserUpdateLayeredWindow),
    TT_X(NtUserValidateRect),
    TT_X(NtUserValidateRgn),
    TT_X(NtUserVkKeyScanEx),
    TT_X(NtUserWaitForInputIdle),
    TT_X(NtUserWaitMessage),
    TT_X(NtUserWindowFromDC),
    TT_X(NtUserWindowFromPoint),
    TT_X(ABI_Get_ForegroundWindow),
    TT_X(ABI_Get_apfnClientWorkerNtDll),
    TT_X(ABI_Get_cbwndExtraInternal),
    TT_X(ABI_Get_currentMonitorTopologyId),
    TT_X(ABI_Get_tooltipStrings),
    TT_X(NtDCompositionCreateBufferCollection),
    TT_X(NtDCompositionSendDwmLpcMessage),
    TT_X(NtUserCanCurrentThreadChangeForeground),
    TT_X(NtUserConvertToInterceptWindow),
    TT_X(NtUserCreateWindowStationEx),
    TT_X(NtUserEnterMoveSizeLoop),
    TT_X(NtUserForceMaxTouchpadSensitivityForCurrentProcess),
    TT_X(NtUserGetKeyboardInputThreadId),
    TT_X(NtUserGetLatestInputMessageData),
    TT_X(NtUserGetPointerIdForPromotion),
    TT_X(NtUserGrantJobUIRestrictionException),
    TT_X(NtUserInjectTouchpadAction),
    TT_X(NtUserIsInterceptWindow),
    TT_X(NtUserPromotePrimaryPointerToDrag),
    TT_X(NtUserRegisterCoreMessagingEndPoint),
    TT_X(NtUserRegisterTouchpadCapableWindow),
    TT_X(NtUserSetAdditionalPowerThrottlingProcess),
    TT_X(NtUserSetJobUILimits),
    TT_X(NtUserSetMaxTouchpadSensitivity),
    TT_X(NtUserSetProcessWin32Capabilities),
    TT_X(NtUserSetShellSpecialWindow)
#ifdef __x86_64__
    , { "gDispatchTableValues", (void *)g_w32_dispatch_table_values }
#endif
)

#ifndef __x86_64__
static tt_export win32u_ext_data_exp[1];
static tt_export_table win32u_ext_data_tab = { "win32u", win32u_ext_data_exp, 1, NULL };
__attribute__((constructor)) static void win32u_ext_data_init(void)
{
    auto *d = static_cast<uint32_t *>(tt_low_data_alloc(256 * sizeof(uint32_t), alignof(uint32_t)));
    if (!d) return;
    memset(d, 0, 256 * sizeof(uint32_t));
    win32u_ext_data_exp[0] = { "gDispatchTableValues", (void *)d };
    tt_register_exports(&win32u_ext_data_tab);
}
#endif

const tt_export *tt_win32u_ext_table(size_t *count)
{
    if (count) *count = tt_tab_win32u_ext.count;
    return tt_tab_win32u_ext.exports;
}

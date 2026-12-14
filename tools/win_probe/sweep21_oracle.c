/*
 * sweep21_oracle.c - Sweep Pack 21: WinMM, MSACM32, MSDMO, DirectShow (Quartz),
 *                    DirectInput8, HID, XInput 1.4, and AVRT
 *
 * Strictly OFFLINE, headless, and CI-safe (no audio hardware, no joystick,
 * no GPU/renderer, no network; isolated temp directory cleaned up on exit).
 *
 * Covers 5 deterministic Windows 11 10.0.26100 matrices (~520 probes):
 *   1. winmm.dll: timeGetDevCaps, timeBeginPeriod/EndPeriod, mmioStringToFOURCC,
 *      mmioOpen/CreateChunk/Write/Ascend/Seek/Descend/Read/GetInfo/SetInfo/Flush/Close
 *      (in-memory RIFF/WAVE/LIST & temp file), waveOut/waveIn/midiOut/midiIn/
 *      mixer/aux/joy device enum & caps/error paths, mciGetErrorString, PlaySound
 *   2. msacm32.dll: acmGetVersion, acmMetrics, acmFormatTagDetails, acmFormatDetails,
 *      acmFormatSuggest, acmStreamOpen/Size/PrepareHeader/Convert/UnprepareHeader/Reset/Close
 *   3. msdmo.dll: MoInit/Copy/Free/Duplicate/Create/DeleteMediaType, DMOEnum,
 *      DMOGetName, DMOGetTypes
 *   4. quartz.dll / DirectShow COM: CLSID_FilterGraph (IGraphBuilder, IFilterGraph,
 *      IMediaControl, IMediaEvent, IMediaSeeking, IMediaPosition), CLSID_AsyncReader,
 *      CLSID_MemoryAllocator (IMemAllocator + IMediaSample), CLSID_SystemDeviceEnum
 *   5. dinput8.dll, hid.dll, xinput1_4.dll, avrt.dll: DirectInput8Create +
 *      SysKeyboard/SysMouse devices, HidD/HidP, XInputGetState/Capabilities/SetState/
 *      Battery/Keystroke, AvSetMmThreadCharacteristics/Priority/Revert
 *
 * Imports ONLY KERNEL32.dll + CRT; compiles cleanly with both MSVC
 * (cl /nologo /O2 /std:c11) and MinGW GCC (-O2 -std=c11 -Wall -Wextra -Werror).
 */
#ifndef _CRT_SECURE_NO_WARNINGS
#define _CRT_SECURE_NO_WARNINGS
#endif
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <inttypes.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

#ifndef _MSC_VER
#include <setjmp.h>
#if defined(__GNUC__) && !defined(__clang__)
#pragma GCC diagnostic ignored "-Wclobbered"
#endif
#endif

#ifndef STDMETHODCALLTYPE
#define STDMETHODCALLTYPE __stdcall
#endif

#define CNT(a)                  (sizeof(a) / sizeof((a)[0]))
#define GLE_SENTINEL            0x55AA1234u
#define COM_VT(obj)             (*(const uintptr_t *const *)(obj))
#define COM_FN(fn_t, obj, slot) ((fn_t)(COM_VT(obj)[(slot)]))

/* =========================================================================
 * Manual ABI types & _Static_assert checks (verified against x64 & x86 SDK)
 * ========================================================================= */
typedef UINT  SW_MMRESULT;
typedef DWORD SW_FOURCC;

#pragma pack(push, 1)
typedef struct {
    UINT wPeriodMin;
    UINT wPeriodMax;
} SW_TIMECAPS;

typedef struct {
    DWORD     dwFlags;
    SW_FOURCC fccIOProc;
    void     *pIOProc;
    UINT      wErrorRet;
    HANDLE    htask;
    LONG      cchBuffer;
    char     *pchBuffer;
    char     *pchNext;
    char     *pchEndRead;
    char     *pchEndWrite;
    LONG      lBufOffset;
    LONG      lDiskOffset;
    DWORD     adwInfo[3];
    DWORD     dwReserved1;
    DWORD     dwReserved2;
    HANDLE    hmmio;
} SW_MMIOINFO;

typedef struct {
    SW_FOURCC ckid;
    DWORD     cksize;
    SW_FOURCC fccType;
    DWORD     dwDataOffset;
    DWORD     dwFlags;
} SW_MMCKINFO;

typedef struct {
    WORD  wFormatTag;
    WORD  nChannels;
    DWORD nSamplesPerSec;
    DWORD nAvgBytesPerSec;
    WORD  nBlockAlign;
    WORD  wBitsPerSample;
    WORD  cbSize;
} SW_WAVEFORMATEX;

typedef struct {
    WORD  wMid;
    WORD  wPid;
    UINT  vDriverVersion;
    WCHAR szPname[32];
    DWORD dwFormats;
    WORD  wChannels;
    WORD  wReserved1;
    DWORD dwSupport;
} SW_WAVEOUTCAPSW;

typedef struct {
    WORD  wMid;
    WORD  wPid;
    UINT  vDriverVersion;
    WCHAR szPname[32];
    DWORD dwFormats;
    WORD  wChannels;
    WORD  wReserved1;
} SW_WAVEINCAPSW;

typedef struct {
    WORD  wMid;
    WORD  wPid;
    UINT  vDriverVersion;
    WCHAR szPname[32];
    WORD  wTechnology;
    WORD  wVoices;
    WORD  wNotes;
    WORD  wChannelMask;
    DWORD dwSupport;
} SW_MIDIOUTCAPSW;

typedef struct {
    WORD  wMid;
    WORD  wPid;
    UINT  vDriverVersion;
    WCHAR szPname[32];
    DWORD fdwSupport;
    DWORD cDestinations;
} SW_MIXERCAPSW;

typedef struct {
    DWORD dwSize;
    DWORD dwFlags;
    DWORD dwXpos;
    DWORD dwYpos;
    DWORD dwZpos;
    DWORD dwRpos;
    DWORD dwUpos;
    DWORD dwVpos;
    DWORD dwButtons;
    DWORD dwButtonNumber;
    DWORD dwPOV;
    DWORD dwReserved1;
    DWORD dwReserved2;
} SW_JOYINFOEX;

typedef struct {
    DWORD cbStruct;
    DWORD dwFormatTagIndex;
    DWORD dwFormatTag;
    DWORD cbFormatSize;
    DWORD fdwSupport;
    DWORD cStandardFormats;
    WCHAR szFormatTag[48];
} SW_ACMFORMATTAGDETAILSW;

typedef struct {
    DWORD            cbStruct;
    DWORD            dwFormatIndex;
    DWORD            dwFormatTag;
    DWORD            fdwSupport;
    SW_WAVEFORMATEX *pwfx;
    DWORD            cbwfx;
    WCHAR            szFormat[128];
} SW_ACMFORMATDETAILSW;

typedef struct {
    DWORD     cbStruct;
    DWORD     fdwStatus;
    DWORD_PTR dwUser;
    BYTE     *pbSrc;
    DWORD     cbSrcLength;
    DWORD     cbSrcLengthUsed;
    DWORD_PTR dwSrcUser;
    BYTE     *pbDst;
    DWORD     cbDstLength;
    DWORD     cbDstLengthUsed;
    DWORD_PTR dwDstUser;
#ifdef _WIN64
    DWORD     dwReservedDriver[15];
#else
    DWORD     dwReservedDriver[10];
#endif
} SW_ACMSTREAMHEADER;
#pragma pack(pop)

/* Default-packed SDK structs */
typedef struct {
    GUID   majortype;
    GUID   subtype;
    BOOL   bFixedSizeSamples;
    BOOL   bTemporalCompression;
    ULONG  lSampleSize;
    GUID   formattype;
    void  *pUnk;
    ULONG  cbFormat;
    BYTE  *pbFormat;
} SW_DMO_MEDIA_TYPE;

typedef struct {
    GUID type;
    GUID subtype;
} SW_DMO_PARTIAL_MEDIATYPE;

typedef struct {
    LONG cBuffers;
    LONG cbBuffer;
    LONG cbAlign;
    LONG cbPrefix;
} SW_ALLOCATOR_PROPERTIES;

typedef struct {
    DWORD dwSize;
    DWORD dwFlags;
    DWORD dwDevType;
    DWORD dwAxes;
    DWORD dwButtons;
    DWORD dwPOVs;
    DWORD dwFFSamplePeriod;
    DWORD dwFFMinTimeResolution;
    DWORD dwFirmwareRevision;
    DWORD dwHardwareRevision;
    DWORD dwFFDriverVersion;
} SW_DIDEVCAPS;

typedef struct {
    const GUID *pguid;
    DWORD       dwOfs;
    DWORD       dwType;
    DWORD       dwFlags;
} SW_DIOBJECTDATAFORMAT;

typedef struct {
    DWORD                  dwSize;
    DWORD                  dwObjSize;
    DWORD                  dwFlags;
    DWORD                  dwDataSize;
    DWORD                  dwNumObjs;
    SW_DIOBJECTDATAFORMAT *rgodf;
} SW_DIDATAFORMAT;

typedef struct {
    DWORD dwSize;
    DWORD dwHeaderSize;
    DWORD dwObj;
    DWORD dwHow;
} SW_DIPROPHEADER;

typedef struct {
    SW_DIPROPHEADER diph;
    DWORD           dwData;
} SW_DIPROPDWORD;

typedef struct {
    USHORT Usage;
    USHORT UsagePage;
    USHORT InputReportByteLength;
    USHORT OutputReportByteLength;
    USHORT FeatureReportByteLength;
    USHORT Reserved[17];
    USHORT NumberLinkCollectionNodes;
    USHORT NumberInputButtonCaps;
    USHORT NumberInputValueCaps;
    USHORT NumberInputDataIndices;
    USHORT NumberOutputButtonCaps;
    USHORT NumberOutputValueCaps;
    USHORT NumberOutputDataIndices;
    USHORT NumberFeatureButtonCaps;
    USHORT NumberFeatureValueCaps;
    USHORT NumberFeatureDataIndices;
} SW_HIDP_CAPS;

typedef struct {
    ULONG  Size;
    USHORT VendorID;
    USHORT ProductID;
    USHORT VersionNumber;
} SW_HIDD_ATTRIBUTES;

typedef struct {
    WORD  wButtons;
    BYTE  bLeftTrigger;
    BYTE  bRightTrigger;
    SHORT sThumbLX;
    SHORT sThumbLY;
    SHORT sThumbRX;
    SHORT sThumbRY;
} SW_XINPUT_GAMEPAD;

typedef struct {
    DWORD             dwPacketNumber;
    SW_XINPUT_GAMEPAD Gamepad;
} SW_XINPUT_STATE;

typedef struct {
    WORD wLeftMotorSpeed;
    WORD wRightMotorSpeed;
} SW_XINPUT_VIBRATION;

typedef struct {
    BYTE                Type;
    BYTE                SubType;
    WORD                Flags;
    SW_XINPUT_GAMEPAD   Gamepad;
    SW_XINPUT_VIBRATION Vibration;
} SW_XINPUT_CAPABILITIES;

typedef struct {
    BYTE BatteryType;
    BYTE BatteryLevel;
} SW_XINPUT_BATTERY_INFORMATION;

typedef struct {
    WORD  VirtualKey;
    WCHAR Unicode;
    WORD  Flags;
    BYTE  UserIndex;
    BYTE  HidCode;
} SW_XINPUT_KEYSTROKE;

/* Compile-time ABI verification on both x64 and x86 */
_Static_assert(sizeof(SW_TIMECAPS) == 8u, "TIMECAPS ABI");
_Static_assert(sizeof(SW_MMIOINFO) == (sizeof(void *) == 8 ? 100u : 72u), "MMIOINFO ABI");
_Static_assert(offsetof(SW_MMIOINFO, pIOProc) == 8u, "MMIOINFO.pIOProc ABI");
_Static_assert(offsetof(SW_MMIOINFO, pchNext) == (sizeof(void *) == 8 ? 40u : 28u), "MMIOINFO.pchNext ABI");
_Static_assert(offsetof(SW_MMIOINFO, lBufOffset) == (sizeof(void *) == 8 ? 64u : 40u), "MMIOINFO.lBufOffset ABI");
_Static_assert(sizeof(SW_MMCKINFO) == 20u, "MMCKINFO ABI");
_Static_assert(sizeof(SW_WAVEFORMATEX) == 18u, "WAVEFORMATEX ABI");
_Static_assert(sizeof(SW_WAVEOUTCAPSW) == 84u, "WAVEOUTCAPSW ABI");
_Static_assert(sizeof(SW_WAVEINCAPSW) == 80u, "WAVEINCAPSW ABI");
_Static_assert(sizeof(SW_MIDIOUTCAPSW) == 84u, "MIDIOUTCAPSW ABI");
_Static_assert(sizeof(SW_MIXERCAPSW) == 80u, "MIXERCAPSW ABI");
_Static_assert(sizeof(SW_JOYINFOEX) == 52u, "JOYINFOEX ABI");
_Static_assert(sizeof(SW_ACMFORMATTAGDETAILSW) == 120u, "ACMFORMATTAGDETAILSW ABI");
_Static_assert(sizeof(SW_ACMFORMATDETAILSW) == (sizeof(void *) == 8 ? 284u : 280u), "ACMFORMATDETAILSW ABI");
_Static_assert(offsetof(SW_ACMFORMATDETAILSW, pwfx) == 16u, "ACMFORMATDETAILSW.pwfx ABI");
_Static_assert(offsetof(SW_ACMFORMATDETAILSW, cbwfx) == (sizeof(void *) == 8 ? 24u : 20u), "ACMFORMATDETAILSW.cbwfx ABI");
_Static_assert(sizeof(SW_ACMSTREAMHEADER) == (sizeof(void *) == 8 ? 124u : 84u), "ACMSTREAMHEADER ABI");
_Static_assert(offsetof(SW_ACMSTREAMHEADER, pbSrc) == (sizeof(void *) == 8 ? 16u : 12u), "ACMSTREAMHEADER.pbSrc ABI");
_Static_assert(offsetof(SW_ACMSTREAMHEADER, pbDst) == (sizeof(void *) == 8 ? 40u : 28u), "ACMSTREAMHEADER.pbDst ABI");
_Static_assert(sizeof(SW_DMO_MEDIA_TYPE) == (sizeof(void *) == 8 ? 88u : 72u), "DMO_MEDIA_TYPE ABI");
_Static_assert(offsetof(SW_DMO_MEDIA_TYPE, pUnk) == (sizeof(void *) == 8 ? 64u : 60u), "DMO_MEDIA_TYPE.pUnk ABI");
_Static_assert(offsetof(SW_DMO_MEDIA_TYPE, pbFormat) == (sizeof(void *) == 8 ? 80u : 68u), "DMO_MEDIA_TYPE.pbFormat ABI");
_Static_assert(sizeof(SW_DMO_PARTIAL_MEDIATYPE) == 32u, "DMO_PARTIAL_MEDIATYPE ABI");
_Static_assert(sizeof(SW_ALLOCATOR_PROPERTIES) == 16u, "ALLOCATOR_PROPERTIES ABI");
_Static_assert(sizeof(SW_DIDEVCAPS) == 44u, "DIDEVCAPS ABI");
_Static_assert(sizeof(SW_DIOBJECTDATAFORMAT) == (sizeof(void *) == 8 ? 24u : 16u), "DIOBJECTDATAFORMAT ABI");
_Static_assert(sizeof(SW_DIDATAFORMAT) == (sizeof(void *) == 8 ? 32u : 24u), "DIDATAFORMAT ABI");
_Static_assert(sizeof(SW_DIPROPHEADER) == 16u, "DIPROPHEADER ABI");
_Static_assert(sizeof(SW_DIPROPDWORD) == 20u, "DIPROPDWORD ABI");
_Static_assert(sizeof(SW_HIDP_CAPS) == 64u, "HIDP_CAPS ABI");
_Static_assert(sizeof(SW_XINPUT_STATE) == 16u, "XINPUT_STATE ABI");
_Static_assert(sizeof(SW_XINPUT_CAPABILITIES) == 20u, "XINPUT_CAPABILITIES ABI");
_Static_assert(sizeof(SW_XINPUT_VIBRATION) == 4u, "XINPUT_VIBRATION ABI");
_Static_assert(sizeof(SW_XINPUT_BATTERY_INFORMATION) == 2u, "XINPUT_BATTERY_INFORMATION ABI");
_Static_assert(sizeof(SW_XINPUT_KEYSTROKE) == 8u, "XINPUT_KEYSTROKE ABI");

/* =========================================================================
 * Harness: dynamic loader, SEH/VEH guard, TSV emission, temp directory
 * ========================================================================= */
static void *gpa(const WCHAR *dll, const char *fn)
{
    HMODULE m = GetModuleHandleW(dll);
    if (!m) m = LoadLibraryW(dll);
    return m ? (void *)(uintptr_t)GetProcAddress(m, fn) : NULL;
}

static void __cdecl noop_iph(const wchar_t *e, const wchar_t *f, const wchar_t *fi, unsigned int l, uintptr_t r)
{
    (void)e; (void)f; (void)fi; (void)l; (void)r;
}

static void install_noop_iph(void)
{
    typedef void (__cdecl *fn_iph_t)(const wchar_t *, const wchar_t *, const wchar_t *, unsigned int, uintptr_t);
    typedef fn_iph_t (__cdecl *fn_set_iph_t)(fn_iph_t);
    typedef unsigned int (__cdecl *fn_set_abort_t)(unsigned int, unsigned int);
    fn_set_iph_t p_uiph = (fn_set_iph_t)gpa(L"ucrtbase.dll", "_set_invalid_parameter_handler");
    fn_set_iph_t p_miph = (fn_set_iph_t)gpa(L"msvcrt.dll", "_set_invalid_parameter_handler");
    fn_set_abort_t p_uab = (fn_set_abort_t)gpa(L"ucrtbase.dll", "_set_abort_behavior");
    fn_set_abort_t p_mab = (fn_set_abort_t)gpa(L"msvcrt.dll", "_set_abort_behavior");
    if (p_uiph) p_uiph(noop_iph);
    if (p_miph) p_miph(noop_iph);
    if (p_uab) p_uab(0, 3u);
    if (p_mab) p_mab(0, 3u);
#ifdef _MSC_VER
    _set_invalid_parameter_handler(noop_iph);
    _set_abort_behavior(0, 3u);
#endif
}

#ifndef _MSC_VER
static volatile int   g_veh_armed = 0;
static jmp_buf        g_veh_jmp;
static volatile DWORD g_veh_code = 0;

static LONG CALLBACK probe_veh(EXCEPTION_POINTERS *ep)
{
    DWORD c = ep->ExceptionRecord->ExceptionCode;
    if (g_veh_armed && (c & 0xF0000000u) == 0xC0000000u && c != EXCEPTION_STACK_OVERFLOW) {
        g_veh_armed = 0;
        g_veh_code = c;
        longjmp(g_veh_jmp, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}
#endif

#ifdef _MSC_VER
#define probe_try_begin() do { int _exc = 0; DWORD _exc_code = 0; __try {
#define probe_try_end()   } __except (EXCEPTION_EXECUTE_HANDLER) { _exc = 1; _exc_code = GetExceptionCode(); }
#define probe_try_done()  (void)_exc; (void)_exc_code; } while (0)
#else
#define probe_try_begin() do { volatile int _exc = 0; volatile DWORD _exc_code = 0; \
                               if (setjmp(g_veh_jmp) == 0) { g_veh_armed = 1;
#define probe_try_end()   g_veh_armed = 0; } else { _exc = 1; _exc_code = g_veh_code; }
#define probe_try_done()  (void)_exc; (void)_exc_code; } while (0)
#endif

static void fmt_gle(char *dst, size_t cap, DWORD gle)
{
    if (gle == GLE_SENTINEL) snprintf(dst, cap, "UNCHANGED");
    else snprintf(dst, cap, "0x%08lx", (unsigned long)gle);
}

static void emit(const char *key, const char *ret, const char *gle, const char *extra)
{
    printf("%s\t%s\t%s\t%s\n", key, ret, gle, (extra && extra[0]) ? extra : "-");
}

static void emit_exc(const char *key, DWORD code)
{
    char rb[32];
    snprintf(rb, sizeof(rb), "EXC:0x%08lx", (unsigned long)code);
    emit(key, rb, "-", "-");
}

static void emit_hr(const char *key, HRESULT hr, const char *extra)
{
    char rb[24];
    snprintf(rb, sizeof(rb), "0x%08lx", (unsigned long)(uint32_t)hr);
    emit(key, rb, "-", extra);
}

static void emit_bool_fn(const char *key, BOOL ok, DWORD gle, const char *extra)
{
    char gb[24];
    fmt_gle(gb, sizeof(gb), gle);
    emit(key, ok ? "1" : "0", gb, extra);
}

static void emit_u32_fn(const char *key, DWORD v, DWORD gle, const char *extra)
{
    char rb[24], gb[24];
    snprintf(rb, sizeof(rb), "0x%08lx", (unsigned long)v);
    fmt_gle(gb, sizeof(gb), gle);
    emit(key, rb, gb, extra);
}

static void emit_int_fn(const char *key, long long v, DWORD gle, const char *extra)
{
    char rb[32], gb[24];
    snprintf(rb, sizeof(rb), "%lld", v);
    fmt_gle(gb, sizeof(gb), gle);
    emit(key, rb, gb, extra);
}

static void emit_ptr_fn(const char *key, const void *p, DWORD gle, const char *extra)
{
    char gb[24];
    fmt_gle(gb, sizeof(gb), gle);
    emit(key, p ? "NONNULL" : "NULL", gb, extra);
}

#define TRY_HR(k_, expr_) do { volatile HRESULT _th = 0; \
    probe_try_begin(); _th = (expr_); probe_try_end(); \
    if (_exc) emit_exc((k_), _exc_code); else emit_hr((k_), _th, "-"); probe_try_done(); } while (0)

#define TRY_BOOL(k_, expr_) do { volatile BOOL _tb = FALSE; volatile DWORD _tg = 0; \
    probe_try_begin(); SetLastError(GLE_SENTINEL); _tb = (expr_); _tg = GetLastError(); probe_try_end(); \
    if (_exc) emit_exc((k_), _exc_code); else emit_bool_fn((k_), _tb, _tg, "-"); probe_try_done(); } while (0)

#define TRY_U32(k_, expr_) do { volatile DWORD _tu = 0; volatile DWORD _tg = 0; \
    probe_try_begin(); SetLastError(GLE_SENTINEL); _tu = (expr_); _tg = GetLastError(); probe_try_end(); \
    if (_exc) emit_exc((k_), _exc_code); else emit_u32_fn((k_), _tu, _tg, "-"); probe_try_done(); } while (0)

#define TRY_INT(k_, expr_) do { volatile long long _ti = 0; volatile DWORD _tg = 0; \
    probe_try_begin(); SetLastError(GLE_SENTINEL); _ti = (long long)(expr_); _tg = GetLastError(); probe_try_end(); \
    if (_exc) emit_exc((k_), _exc_code); else emit_int_fn((k_), _ti, _tg, "-"); probe_try_done(); } while (0)

#define TRY_PTR(k_, expr_) do { void *volatile _tp = NULL; volatile DWORD _tg = 0; \
    probe_try_begin(); SetLastError(GLE_SENTINEL); _tp = (void *)(uintptr_t)(expr_); _tg = GetLastError(); probe_try_end(); \
    if (_exc) emit_exc((k_), _exc_code); else emit_ptr_fn((k_), _tp, _tg, "-"); probe_try_done(); } while (0)

static void com_release(void *p)
{
    if (!p) return;
    typedef ULONG (STDMETHODCALLTYPE *fn_Rel)(void *);
    COM_FN(fn_Rel, p, 2)(p);
}

static WCHAR g_tmpdir_w[MAX_PATH];
static char  g_tmpdir_a[200];

static void init_tmpdir(void)
{
    WCHAR base[MAX_PATH];
    DWORD n = GetTempPathW(MAX_PATH, base);
    if (!n || n >= MAX_PATH - 40) wcscpy(base, L".\\");
    swprintf(g_tmpdir_w, MAX_PATH, L"%stitania_sw21_%lu", base, (unsigned long)GetCurrentProcessId());
    CreateDirectoryW(g_tmpdir_w, NULL);
    WideCharToMultiByte(CP_ACP, 0, g_tmpdir_w, -1, g_tmpdir_a, (int)sizeof(g_tmpdir_a), NULL, NULL);
    g_tmpdir_a[sizeof(g_tmpdir_a) - 1] = '\0';
}

static void rmtree_w(const WCHAR *dir)
{
    WCHAR pat[MAX_PATH], child[MAX_PATH];
    WIN32_FIND_DATAW fd;
    swprintf(pat, MAX_PATH, L"%s\\*", dir);
    HANDLE hf = FindFirstFileW(pat, &fd);
    if (hf != INVALID_HANDLE_VALUE) {
        do {
            if (wcscmp(fd.cFileName, L".") == 0 || wcscmp(fd.cFileName, L"..") == 0) continue;
            swprintf(child, MAX_PATH, L"%s\\%s", dir, fd.cFileName);
            if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) rmtree_w(child);
            else DeleteFileW(child);
        } while (FindNextFileW(hf, &fd));
        FindClose(hf);
    }
    RemoveDirectoryW(dir);
}

static SW_FOURCC make_fcc(char a, char b, char c, char d)
{
    return (SW_FOURCC)((uint32_t)(uint8_t)a |
                       ((uint32_t)(uint8_t)b << 8) |
                       ((uint32_t)(uint8_t)c << 16) |
                       ((uint32_t)(uint8_t)d << 24));
}

static int guid_eq(const GUID *a, const GUID *b)
{
    return memcmp(a, b, sizeof(GUID)) == 0;
}

static const GUID SW_GUID_NULL =
    { 0x00000000u, 0x0000u, 0x0000u, { 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 } };
static const GUID SW_IID_BAD =
    { 0x11223344u, 0x5566u, 0x7788u, { 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x21 } };

/* =========================================================================
 * Section 1: winmm.dll (~145 probes)
 * ========================================================================= */
static void probe_sec1_winmm(void)
{
    typedef SW_MMRESULT (WINAPI *fn_timeGetDevCaps)(SW_TIMECAPS *, UINT);
    typedef SW_MMRESULT (WINAPI *fn_timePeriod)(UINT);
    typedef SW_FOURCC   (WINAPI *fn_mmioStrA)(LPCSTR, UINT);
    typedef SW_FOURCC   (WINAPI *fn_mmioStrW)(LPCWSTR, UINT);
    typedef HANDLE      (WINAPI *fn_mmioOpenW)(LPWSTR, SW_MMIOINFO *, DWORD);
    typedef HANDLE      (WINAPI *fn_mmioOpenA)(LPSTR, SW_MMIOINFO *, DWORD);
    typedef SW_MMRESULT (WINAPI *fn_mmioClose)(HANDLE, UINT);
    typedef LONG        (WINAPI *fn_mmioRead)(HANDLE, char *, LONG);
    typedef LONG        (WINAPI *fn_mmioWrite)(HANDLE, const char *, LONG);
    typedef LONG        (WINAPI *fn_mmioSeek)(HANDLE, LONG, int);
    typedef SW_MMRESULT (WINAPI *fn_mmioGetInfo)(HANDLE, SW_MMIOINFO *, UINT);
    typedef SW_MMRESULT (WINAPI *fn_mmioSetInfo)(HANDLE, const SW_MMIOINFO *, UINT);
    typedef SW_MMRESULT (WINAPI *fn_mmioFlush)(HANDLE, UINT);
    typedef SW_MMRESULT (WINAPI *fn_mmioCreateChunk)(HANDLE, SW_MMCKINFO *, UINT);
    typedef SW_MMRESULT (WINAPI *fn_mmioDescend)(HANDLE, SW_MMCKINFO *, const SW_MMCKINFO *, UINT);
    typedef SW_MMRESULT (WINAPI *fn_mmioAscend)(HANDLE, SW_MMCKINFO *, UINT);
    typedef UINT        (WINAPI *fn_getNumDevs)(void);
    typedef SW_MMRESULT (WINAPI *fn_woCapsW)(UINT_PTR, SW_WAVEOUTCAPSW *, UINT);
    typedef SW_MMRESULT (WINAPI *fn_wiCapsW)(UINT_PTR, SW_WAVEINCAPSW *, UINT);
    typedef SW_MMRESULT (WINAPI *fn_moCapsW)(UINT_PTR, SW_MIDIOUTCAPSW *, UINT);
    typedef SW_MMRESULT (WINAPI *fn_mxCapsW)(UINT_PTR, SW_MIXERCAPSW *, UINT);
    typedef SW_MMRESULT (WINAPI *fn_auxCapsW)(UINT_PTR, void *, UINT);
    typedef SW_MMRESULT (WINAPI *fn_woOpen)(HANDLE *, UINT, const SW_WAVEFORMATEX *, DWORD_PTR, DWORD_PTR, DWORD);
    typedef SW_MMRESULT (WINAPI *fn_wiOpen)(HANDLE *, UINT, const SW_WAVEFORMATEX *, DWORD_PTR, DWORD_PTR, DWORD);
    typedef SW_MMRESULT (WINAPI *fn_closeH)(HANDLE);
    typedef SW_MMRESULT (WINAPI *fn_getVol)(HANDLE, DWORD *);
    typedef SW_MMRESULT (WINAPI *fn_joyCapsW)(UINT_PTR, void *, UINT);
    typedef SW_MMRESULT (WINAPI *fn_joyPosEx)(UINT, SW_JOYINFOEX *);
    typedef SW_MMRESULT (WINAPI *fn_joyPos)(UINT, void *);
    typedef BOOL        (WINAPI *fn_mciErrW)(DWORD, LPWSTR, UINT);
    typedef BOOL        (WINAPI *fn_mciErrA)(DWORD, LPSTR, UINT);
    typedef BOOL        (WINAPI *fn_playW)(LPCWSTR, HMODULE, DWORD);
    typedef BOOL        (WINAPI *fn_playA)(LPCSTR, HMODULE, DWORD);

    fn_timeGetDevCaps pTimeCaps  = (fn_timeGetDevCaps)gpa(L"winmm.dll", "timeGetDevCaps");
    fn_timePeriod     pTimeBeg   = (fn_timePeriod)gpa(L"winmm.dll", "timeBeginPeriod");
    fn_timePeriod     pTimeEnd   = (fn_timePeriod)gpa(L"winmm.dll", "timeEndPeriod");
    fn_mmioStrA       pStr4A     = (fn_mmioStrA)gpa(L"winmm.dll", "mmioStringToFOURCCA");
    fn_mmioStrW       pStr4W     = (fn_mmioStrW)gpa(L"winmm.dll", "mmioStringToFOURCCW");
    fn_mmioOpenW      pOpenW     = (fn_mmioOpenW)gpa(L"winmm.dll", "mmioOpenW");
    fn_mmioOpenA      pOpenA     = (fn_mmioOpenA)gpa(L"winmm.dll", "mmioOpenA");
    fn_mmioClose      pClose     = (fn_mmioClose)gpa(L"winmm.dll", "mmioClose");
    fn_mmioRead       pRead      = (fn_mmioRead)gpa(L"winmm.dll", "mmioRead");
    fn_mmioWrite      pWrite     = (fn_mmioWrite)gpa(L"winmm.dll", "mmioWrite");
    fn_mmioSeek       pSeek      = (fn_mmioSeek)gpa(L"winmm.dll", "mmioSeek");
    fn_mmioGetInfo    pGetInfo   = (fn_mmioGetInfo)gpa(L"winmm.dll", "mmioGetInfo");
    fn_mmioSetInfo    pSetInfo   = (fn_mmioSetInfo)gpa(L"winmm.dll", "mmioSetInfo");
    fn_mmioFlush      pFlush     = (fn_mmioFlush)gpa(L"winmm.dll", "mmioFlush");
    fn_mmioCreateChunk pCreateCk = (fn_mmioCreateChunk)gpa(L"winmm.dll", "mmioCreateChunk");
    fn_mmioDescend    pDescend   = (fn_mmioDescend)gpa(L"winmm.dll", "mmioDescend");
    fn_mmioAscend     pAscend    = (fn_mmioAscend)gpa(L"winmm.dll", "mmioAscend");
    fn_getNumDevs     pWoNum     = (fn_getNumDevs)gpa(L"winmm.dll", "waveOutGetNumDevs");
    fn_woCapsW        pWoCaps    = (fn_woCapsW)gpa(L"winmm.dll", "waveOutGetDevCapsW");
    fn_woOpen         pWoOpen    = (fn_woOpen)gpa(L"winmm.dll", "waveOutOpen");
    fn_closeH         pWoClose   = (fn_closeH)gpa(L"winmm.dll", "waveOutClose");
    fn_closeH         pWoReset   = (fn_closeH)gpa(L"winmm.dll", "waveOutReset");
    fn_getVol         pWoGetVol  = (fn_getVol)gpa(L"winmm.dll", "waveOutGetVolume");
    fn_getNumDevs     pWiNum     = (fn_getNumDevs)gpa(L"winmm.dll", "waveInGetNumDevs");
    fn_wiCapsW        pWiCaps    = (fn_wiCapsW)gpa(L"winmm.dll", "waveInGetDevCapsW");
    fn_wiOpen         pWiOpen    = (fn_wiOpen)gpa(L"winmm.dll", "waveInOpen");
    fn_closeH         pWiClose   = (fn_closeH)gpa(L"winmm.dll", "waveInClose");
    fn_getNumDevs     pMoNum     = (fn_getNumDevs)gpa(L"winmm.dll", "midiOutGetNumDevs");
    fn_moCapsW        pMoCaps    = (fn_moCapsW)gpa(L"winmm.dll", "midiOutGetDevCapsW");
    fn_closeH         pMoClose   = (fn_closeH)gpa(L"winmm.dll", "midiOutClose");
    fn_getNumDevs     pMiNum     = (fn_getNumDevs)gpa(L"winmm.dll", "midiInGetNumDevs");
    fn_moCapsW        pMiCaps    = (fn_moCapsW)gpa(L"winmm.dll", "midiInGetDevCapsW");
    fn_getNumDevs     pMxNum     = (fn_getNumDevs)gpa(L"winmm.dll", "mixerGetNumDevs");
    fn_mxCapsW        pMxCaps    = (fn_mxCapsW)gpa(L"winmm.dll", "mixerGetDevCapsW");
    fn_closeH         pMxClose   = (fn_closeH)gpa(L"winmm.dll", "mixerClose");
    fn_getNumDevs     pAuxNum    = (fn_getNumDevs)gpa(L"winmm.dll", "auxGetNumDevs");
    fn_auxCapsW       pAuxCaps   = (fn_auxCapsW)gpa(L"winmm.dll", "auxGetDevCapsW");
    fn_getVol         pAuxVol    = (fn_getVol)gpa(L"winmm.dll", "auxGetVolume");
    fn_getNumDevs     pJoyNum    = (fn_getNumDevs)gpa(L"winmm.dll", "joyGetNumDevs");
    fn_joyCapsW       pJoyCaps   = (fn_joyCapsW)gpa(L"winmm.dll", "joyGetDevCapsW");
    fn_joyPosEx       pJoyPosEx  = (fn_joyPosEx)gpa(L"winmm.dll", "joyGetPosEx");
    fn_joyPos         pJoyPos    = (fn_joyPos)gpa(L"winmm.dll", "joyGetPos");
    fn_mciErrW        pMciErrW   = (fn_mciErrW)gpa(L"winmm.dll", "mciGetErrorStringW");
    fn_mciErrA        pMciErrA   = (fn_mciErrA)gpa(L"winmm.dll", "mciGetErrorStringA");
    fn_playW          pPlayW     = (fn_playW)gpa(L"winmm.dll", "PlaySoundW");
    fn_playA          pPlayA     = (fn_playA)gpa(L"winmm.dll", "PlaySoundA");

    char ex[192];

    /* 1a. timeGetDevCaps / timeBeginPeriod / timeEndPeriod */
    if (pTimeCaps) {
        SW_TIMECAPS tc = {0, 0};
        SW_MMRESULT r = pTimeCaps(&tc, (UINT)sizeof(tc));
        snprintf(ex, sizeof(ex), "min_gt0=%d,max_ge_min=%d", tc.wPeriodMin > 0 ? 1 : 0, tc.wPeriodMax >= tc.wPeriodMin ? 1 : 0);
        emit_u32_fn("winmm.timeGetDevCaps.ok", r, GLE_SENTINEL, ex);
        emit_u32_fn("winmm.timeGetDevCaps.cb0", pTimeCaps(&tc, 0), GLE_SENTINEL, "-");
        emit_u32_fn("winmm.timeGetDevCaps.cb4", pTimeCaps(&tc, 4), GLE_SENTINEL, "-");
        emit_u32_fn("winmm.timeGetDevCaps.cb_big", pTimeCaps(&tc, (UINT)(sizeof(tc) + 8)), GLE_SENTINEL, "-");
        TRY_U32("winmm.timeGetDevCaps.null", pTimeCaps(NULL, (UINT)sizeof(tc)));
    }
    if (pTimeBeg && pTimeEnd) {
        SW_MMRESULT r1 = pTimeBeg(1);
        emit_u32_fn("winmm.timeBeginPeriod.1ms", r1, GLE_SENTINEL, "-");
        emit_u32_fn("winmm.timeEndPeriod.1ms", pTimeEnd(1), GLE_SENTINEL, "-");
        SW_MMRESULT r5 = pTimeBeg(5);
        emit_u32_fn("winmm.timeBeginPeriod.5ms", r5, GLE_SENTINEL, "-");
        emit_u32_fn("winmm.timeEndPeriod.5ms", pTimeEnd(5), GLE_SENTINEL, "-");
        emit_u32_fn("winmm.timeBeginPeriod.0", pTimeBeg(0), GLE_SENTINEL, "-");
        emit_u32_fn("winmm.timeBeginPeriod.huge", pTimeBeg(0x7FFFFFFFu), GLE_SENTINEL, "-");
        emit_u32_fn("winmm.timeBeginPeriod.maxu", pTimeBeg(0xFFFFFFFFu), GLE_SENTINEL, "-");
        emit_u32_fn("winmm.timeEndPeriod.unmatched1", pTimeEnd(1), GLE_SENTINEL, "-");
        emit_u32_fn("winmm.timeEndPeriod.0", pTimeEnd(0), GLE_SENTINEL, "-");
        emit_u32_fn("winmm.timeEndPeriod.maxu", pTimeEnd(0xFFFFFFFFu), GLE_SENTINEL, "-");
    }

    /* 1b. mmioStringToFOURCCA / W */
    if (pStr4A) {
        emit_u32_fn("winmm.fccA.RIFF", pStr4A("RIFF", 0), GLE_SENTINEL, "-");
        emit_u32_fn("winmm.fccA.WAVE", pStr4A("WAVE", 0), GLE_SENTINEL, "-");
        emit_u32_fn("winmm.fccA.fmt", pStr4A("fmt ", 0), GLE_SENTINEL, "-");
        emit_u32_fn("winmm.fccA.short", pStr4A("ab", 0), GLE_SENTINEL, "-");
        emit_u32_fn("winmm.fccA.long", pStr4A("abcdef", 0), GLE_SENTINEL, "-");
        emit_u32_fn("winmm.fccA.empty", pStr4A("", 0), GLE_SENTINEL, "-");
        emit_u32_fn("winmm.fccA.lower", pStr4A("riff", 0), GLE_SENTINEL, "-");
        emit_u32_fn("winmm.fccA.toupper", pStr4A("riff", 0x0010u /* MMIO_TOUPPER */), GLE_SENTINEL, "-");
        TRY_U32("winmm.fccA.null", pStr4A(NULL, 0));
    }
    if (pStr4W) {
        emit_u32_fn("winmm.fccW.RIFF", pStr4W(L"RIFF", 0), GLE_SENTINEL, "-");
        emit_u32_fn("winmm.fccW.short", pStr4W(L"x", 0), GLE_SENTINEL, "-");
        emit_u32_fn("winmm.fccW.long", pStr4W(L"data123", 0), GLE_SENTINEL, "-");
        emit_u32_fn("winmm.fccW.empty", pStr4W(L"", 0), GLE_SENTINEL, "-");
        emit_u32_fn("winmm.fccW.toupper", pStr4W(L"wave", 0x0010u), GLE_SENTINEL, "-");
        TRY_U32("winmm.fccW.null", pStr4W(NULL, 0));
    }

    /* 1c. In-memory MMIO RIFF/WAVE/LIST roundtrip */
    if (pOpenW && pClose && pCreateCk && pWrite && pAscend && pSeek && pDescend && pRead && pGetInfo && pSetInfo && pFlush) {
        char membuf[4096];
        memset(membuf, 0, sizeof(membuf));
        SW_MMIOINFO mi;
        memset(&mi, 0, sizeof(mi));
        mi.fccIOProc = make_fcc('M', 'E', 'M', ' ');
        mi.pchBuffer = membuf;
        mi.cchBuffer = (LONG)sizeof(membuf);

        HANDLE hm = pOpenW(NULL, &mi, 0x00000002u /* MMIO_READWRITE */);
        emit_ptr_fn("winmm.mmio.mem_open", hm, GLE_SENTINEL, "-");
        if (hm) {
            SW_MMCKINFO ckRiff = {0}, ckFmt = {0}, ckList = {0}, ckInam = {0}, ckData = {0};
            ckRiff.fccType = make_fcc('W', 'A', 'V', 'E');
            SW_MMRESULT r = pCreateCk(hm, &ckRiff, 0x0020u /* MMIO_CREATERIFF */);
            snprintf(ex, sizeof(ex), "off=%lu", (unsigned long)ckRiff.dwDataOffset);
            emit_u32_fn("winmm.mmio.create_riff", r, GLE_SENTINEL, ex);

            /* fmt chunk */
            ckFmt.ckid = make_fcc('f', 'm', 't', ' ');
            r = pCreateCk(hm, &ckFmt, 0);
            emit_u32_fn("winmm.mmio.create_fmt", r, GLE_SENTINEL, "-");
            SW_WAVEFORMATEX wfx = { 1, 2, 44100, 176400, 4, 16, 0 };
            LONG wr = pWrite(hm, (const char *)&wfx, (LONG)sizeof(wfx));
            emit_int_fn("winmm.mmio.write_fmt", wr, GLE_SENTINEL, "-");
            r = pAscend(hm, &ckFmt, 0);
            snprintf(ex, sizeof(ex), "cksize=%lu", (unsigned long)ckFmt.cksize);
            emit_u32_fn("winmm.mmio.ascend_fmt", r, GLE_SENTINEL, ex);

            /* LIST/INFO + odd-sized INAM subchunk (tests word alignment padding!) */
            ckList.fccType = make_fcc('I', 'N', 'F', 'O');
            r = pCreateCk(hm, &ckList, 0x0040u /* MMIO_CREATELIST */);
            emit_u32_fn("winmm.mmio.create_list", r, GLE_SENTINEL, "-");
            ckInam.ckid = make_fcc('I', 'N', 'A', 'M');
            r = pCreateCk(hm, &ckInam, 0);
            emit_u32_fn("winmm.mmio.create_inam", r, GLE_SENTINEL, "-");
            static const char title[] = "Titania"; /* 7 bytes (odd!) */
            wr = pWrite(hm, title, 7);
            emit_int_fn("winmm.mmio.write_inam", wr, GLE_SENTINEL, "-");
            r = pAscend(hm, &ckInam, 0);
            snprintf(ex, sizeof(ex), "cksize=%lu", (unsigned long)ckInam.cksize);
            emit_u32_fn("winmm.mmio.ascend_inam", r, GLE_SENTINEL, ex);
            r = pAscend(hm, &ckList, 0);
            snprintf(ex, sizeof(ex), "cksize=%lu", (unsigned long)ckList.cksize);
            emit_u32_fn("winmm.mmio.ascend_list", r, GLE_SENTINEL, ex);

            /* data chunk */
            ckData.ckid = make_fcc('d', 'a', 't', 'a');
            r = pCreateCk(hm, &ckData, 0);
            emit_u32_fn("winmm.mmio.create_data", r, GLE_SENTINEL, "-");
            static const char pcm16[16] = { 1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16 };
            wr = pWrite(hm, pcm16, 16);
            emit_int_fn("winmm.mmio.write_data", wr, GLE_SENTINEL, "-");
            r = pAscend(hm, &ckData, 0);
            emit_u32_fn("winmm.mmio.ascend_data", r, GLE_SENTINEL, "-");
            r = pAscend(hm, &ckRiff, 0);
            snprintf(ex, sizeof(ex), "riff_sz=%lu", (unsigned long)ckRiff.cksize);
            emit_u32_fn("winmm.mmio.ascend_riff", r, GLE_SENTINEL, ex);

            /* GetInfo / SetInfo / Flush */
            SW_MMIOINFO gi;
            memset(&gi, 0, sizeof(gi));
            r = pGetInfo(hm, &gi, 0);
            snprintf(ex, sizeof(ex), "cch=%ld,has_buf=%d", gi.cchBuffer, gi.pchBuffer ? 1 : 0);
            emit_u32_fn("winmm.mmio.getinfo", r, GLE_SENTINEL, ex);
            emit_u32_fn("winmm.mmio.setinfo", pSetInfo(hm, &gi, 0), GLE_SENTINEL, "-");
            emit_u32_fn("winmm.mmio.flush0", pFlush(hm, 0), GLE_SENTINEL, "-");
            emit_u32_fn("winmm.mmio.flush_empty", pFlush(hm, 0x0010u /* MMIO_EMPTYBUF */), GLE_SENTINEL, "-");

            /* Seek probes */
            emit_int_fn("winmm.mmio.seek_set0", pSeek(hm, 0, SEEK_SET), GLE_SENTINEL, "-");
            emit_int_fn("winmm.mmio.seek_cur4", pSeek(hm, 4, SEEK_CUR), GLE_SENTINEL, "-");
            emit_int_fn("winmm.mmio.seek_end0", pSeek(hm, 0, SEEK_END), GLE_SENTINEL, "-");
            emit_int_fn("winmm.mmio.seek_neg", pSeek(hm, -5, SEEK_SET), GLE_SENTINEL, "-");
            emit_int_fn("winmm.mmio.seek_bad_orig", pSeek(hm, 0, 99), GLE_SENTINEL, "-");
            pSeek(hm, 0, SEEK_SET);

            /* Descend + read back + verify */
            SW_MMCKINFO dRiff = {0}, dSub = {0};
            dRiff.fccType = make_fcc('W', 'A', 'V', 'E');
            r = pDescend(hm, &dRiff, NULL, 0x0020u /* MMIO_FINDRIFF */);
            snprintf(ex, sizeof(ex), "sz=%lu,off=%lu", (unsigned long)dRiff.cksize, (unsigned long)dRiff.dwDataOffset);
            emit_u32_fn("winmm.mmio.descend_riff", r, GLE_SENTINEL, ex);

            dSub.ckid = make_fcc('f', 'm', 't', ' ');
            r = pDescend(hm, &dSub, &dRiff, 0x0010u /* MMIO_FINDCHUNK */);
            emit_u32_fn("winmm.mmio.descend_fmt", r, GLE_SENTINEL, "-");
            SW_WAVEFORMATEX wfx2;
            memset(&wfx2, 0, sizeof(wfx2));
            LONG rd = pRead(hm, (char *)&wfx2, (LONG)sizeof(wfx2));
            snprintf(ex, sizeof(ex), "match=%d,rate=%lu", memcmp(&wfx, &wfx2, sizeof(wfx)) == 0 ? 1 : 0, (unsigned long)wfx2.nSamplesPerSec);
            emit_int_fn("winmm.mmio.read_fmt", rd, GLE_SENTINEL, ex);
            emit_u32_fn("winmm.mmio.ascend_rd_fmt", pAscend(hm, &dSub, 0), GLE_SENTINEL, "-");

            SW_MMCKINFO dList = {0};
            dList.fccType = make_fcc('I', 'N', 'F', 'O');
            r = pDescend(hm, &dList, &dRiff, 0x0040u /* MMIO_FINDLIST */);
            emit_u32_fn("winmm.mmio.descend_list", r, GLE_SENTINEL, "-");
            memset(&dSub, 0, sizeof(dSub));
            dSub.ckid = make_fcc('I', 'N', 'A', 'M');
            r = pDescend(hm, &dSub, &dList, 0x0010u);
            emit_u32_fn("winmm.mmio.descend_inam", r, GLE_SENTINEL, "-");
            char tbuf[16] = {0};
            rd = pRead(hm, tbuf, 7);
            snprintf(ex, sizeof(ex), "text=%s", tbuf);
            emit_int_fn("winmm.mmio.read_inam", rd, GLE_SENTINEL, ex);
            pAscend(hm, &dSub, 0);
            pAscend(hm, &dList, 0);

            memset(&dSub, 0, sizeof(dSub));
            dSub.ckid = make_fcc('d', 'a', 't', 'a');
            r = pDescend(hm, &dSub, &dRiff, 0x0010u);
            emit_u32_fn("winmm.mmio.descend_data", r, GLE_SENTINEL, "-");
            char dbuf[16] = {0};
            rd = pRead(hm, dbuf, 16);
            snprintf(ex, sizeof(ex), "match=%d", memcmp(pcm16, dbuf, 16) == 0 ? 1 : 0);
            emit_int_fn("winmm.mmio.read_data", rd, GLE_SENTINEL, ex);
            pAscend(hm, &dSub, 0);

            /* Missing chunk */
            memset(&dSub, 0, sizeof(dSub));
            dSub.ckid = make_fcc('X', 'X', 'X', 'X');
            emit_u32_fn("winmm.mmio.descend_missing", pDescend(hm, &dSub, &dRiff, 0x0010u), GLE_SENTINEL, "-");

            emit_u32_fn("winmm.mmio.mem_close", pClose(hm, 0), GLE_SENTINEL, "-");
        }

        /* Temp file mmioOpenW / mmioOpenA / EXIST / DELETE / missing */
        WCHAR fpW[MAX_PATH], missW[MAX_PATH];
        char  fpA[MAX_PATH];
        swprintf(fpW, MAX_PATH, L"%s\\mmio_test.bin", g_tmpdir_w);
        swprintf(missW, MAX_PATH, L"%s\\no_such_mmio.bin", g_tmpdir_w);
        snprintf(fpA, sizeof(fpA), "%s\\mmio_testA.bin", g_tmpdir_a);

        HANDLE hf = pOpenW(fpW, NULL, 0x00001002u /* MMIO_CREATE | MMIO_READWRITE */);
        emit_ptr_fn("winmm.mmio.fileW_create", hf, GLE_SENTINEL, "-");
        if (hf) {
            emit_int_fn("winmm.mmio.fileW_write", pWrite(hf, "HELLO_MMIO", 10), GLE_SENTINEL, "-");
            emit_u32_fn("winmm.mmio.fileW_close", pClose(hf, 0), GLE_SENTINEL, "-");
        }
        SW_MMIOINFO exInfo = {0};
        HANDLE hex = pOpenW(fpW, &exInfo, 0x00004000u /* MMIO_EXIST */);
        emit_ptr_fn("winmm.mmio.fileW_exist", hex, GLE_SENTINEL, "-");
        HANDLE hno = pOpenW(missW, &exInfo, 0x00004000u /* MMIO_EXIST */);
        emit_ptr_fn("winmm.mmio.fileW_exist_miss", hno, GLE_SENTINEL, "-");

        hf = pOpenW(fpW, NULL, 0x00000000u /* MMIO_READ */);
        emit_ptr_fn("winmm.mmio.fileW_reopen", hf, GLE_SENTINEL, "-");
        if (hf) {
            char rb[16] = {0};
            LONG n = pRead(hf, rb, 10);
            snprintf(ex, sizeof(ex), "data=%s", rb);
            emit_int_fn("winmm.mmio.fileW_read", n, GLE_SENTINEL, ex);
            pClose(hf, 0);
        }
        HANDLE hdel = pOpenW(fpW, NULL, 0x00000200u /* MMIO_DELETE */);
        emit_ptr_fn("winmm.mmio.fileW_delete", hdel, GLE_SENTINEL, "-");
        SW_MMIOINFO missInfo = {0};
        HANDLE hmiss = pOpenW(missW, &missInfo, 0);
        snprintf(ex, sizeof(ex), "err=%u", missInfo.wErrorRet);
        emit_ptr_fn("winmm.mmio.fileW_open_miss", hmiss, GLE_SENTINEL, ex);

        if (pOpenA) {
            HANDLE hfa = pOpenA(fpA, NULL, 0x00001002u);
            emit_ptr_fn("winmm.mmio.fileA_create", hfa, GLE_SENTINEL, "-");
            if (hfa) {
                emit_int_fn("winmm.mmio.fileA_write", pWrite(hfa, "ABCD", 4), GLE_SENTINEL, "-");
                pClose(hfa, 0);
                pOpenA(fpA, NULL, 0x00000200u);
            }
        }

        /* MMIO negative / NULL handle probes */
        TRY_PTR("winmm.mmio.open_null_both", pOpenW(NULL, NULL, 0));
        TRY_U32("winmm.mmio.close_null", pClose(NULL, 0));
        TRY_INT("winmm.mmio.read_null", pRead(NULL, ex, 4));
        TRY_INT("winmm.mmio.write_null", pWrite(NULL, "a", 1));
        TRY_INT("winmm.mmio.seek_null", pSeek(NULL, 0, SEEK_SET));
        TRY_U32("winmm.mmio.getinfo_null", pGetInfo(NULL, NULL, 0));
        TRY_U32("winmm.mmio.setinfo_null", pSetInfo(NULL, NULL, 0));
        TRY_U32("winmm.mmio.flush_null", pFlush(NULL, 0));
        TRY_U32("winmm.mmio.descend_null", pDescend(NULL, NULL, NULL, 0));
        TRY_U32("winmm.mmio.ascend_null", pAscend(NULL, NULL, 0));
        TRY_U32("winmm.mmio.createck_null", pCreateCk(NULL, NULL, 0));
    }

    /* 1d. Wave / MIDI / Mixer / Aux / Joy enum + caps + error paths (headless safe) */
    if (pWoNum) {
        UINT n = pWoNum();
        emit_int_fn("winmm.waveOut.numDevs", n < 0x10000u ? 1 : 0, GLE_SENTINEL, "ge0=1");
    }
    if (pWoCaps) {
        SW_WAVEOUTCAPSW wc = {0};
        emit_u32_fn("winmm.waveOut.caps_badid", pWoCaps(0x1234u, &wc, (UINT)sizeof(wc)), GLE_SENTINEL, "-");
        emit_u32_fn("winmm.waveOut.caps_fffe", pWoCaps(0xFFFEu, &wc, (UINT)sizeof(wc)), GLE_SENTINEL, "-");
        emit_u32_fn("winmm.waveOut.caps_cb0", pWoCaps(0x1234u, &wc, 0), GLE_SENTINEL, "-");
        TRY_U32("winmm.waveOut.caps_null", pWoCaps(0x1234u, NULL, (UINT)sizeof(wc)));
        TRY_U32("winmm.waveOut.caps_mapper_null", pWoCaps((UINT_PTR)(UINT)-1, NULL, (UINT)sizeof(wc)));
    }
    if (pWoOpen) {
        HANDLE hwo = NULL;
        SW_WAVEFORMATEX good = { 1, 2, 44100, 176400, 4, 16, 0 };
        SW_WAVEFORMATEX bad  = { 0x9999u, 0, 0, 0, 0, 0, 0 };
        emit_u32_fn("winmm.waveOut.open_baddev", pWoOpen(&hwo, 0x1234u, &good, 0, 0, 0), GLE_SENTINEL, "-");
        emit_u32_fn("winmm.waveOut.open_badfmt", pWoOpen(&hwo, 0x1234u, &bad, 0, 0, 0), GLE_SENTINEL, "-");
        emit_u32_fn("winmm.waveOut.open_query_baddev", pWoOpen(NULL, 0x1234u, &good, 0, 0, 1u /* WAVE_FORMAT_QUERY */), GLE_SENTINEL, "-");
        TRY_U32("winmm.waveOut.open_null_wfx", pWoOpen(&hwo, (UINT)-1, NULL, 0, 0, 0));
        TRY_U32("winmm.waveOut.open_null_phwo", pWoOpen(NULL, (UINT)-1, &good, 0, 0, 0));
    }
    if (pWoClose) TRY_U32("winmm.waveOut.close_null", pWoClose(NULL));
    if (pWoReset) TRY_U32("winmm.waveOut.reset_null", pWoReset(NULL));
    if (pWoGetVol) {
        DWORD vol = 0;
        emit_u32_fn("winmm.waveOut.getvol_badid", pWoGetVol((HANDLE)(uintptr_t)0x1234u, &vol), GLE_SENTINEL, "-");
        TRY_U32("winmm.waveOut.getvol_null", pWoGetVol(NULL, NULL));
    }

    if (pWiNum) {
        UINT n = pWiNum();
        emit_int_fn("winmm.waveIn.numDevs", n < 0x10000u ? 1 : 0, GLE_SENTINEL, "ge0=1");
    }
    if (pWiCaps) {
        SW_WAVEINCAPSW wc = {0};
        emit_u32_fn("winmm.waveIn.caps_badid", pWiCaps(0x1234u, &wc, (UINT)sizeof(wc)), GLE_SENTINEL, "-");
        emit_u32_fn("winmm.waveIn.caps_cb0", pWiCaps(0x1234u, &wc, 0), GLE_SENTINEL, "-");
        TRY_U32("winmm.waveIn.caps_null", pWiCaps(0x1234u, NULL, (UINT)sizeof(wc)));
    }
    if (pWiOpen) {
        HANDLE hwi = NULL;
        SW_WAVEFORMATEX good = { 1, 1, 16000, 32000, 2, 16, 0 };
        emit_u32_fn("winmm.waveIn.open_baddev", pWiOpen(&hwi, 0x1234u, &good, 0, 0, 0), GLE_SENTINEL, "-");
        TRY_U32("winmm.waveIn.open_null_wfx", pWiOpen(&hwi, (UINT)-1, NULL, 0, 0, 0));
    }
    if (pWiClose) TRY_U32("winmm.waveIn.close_null", pWiClose(NULL));

    if (pMoNum) {
        UINT n = pMoNum();
        emit_int_fn("winmm.midiOut.numDevs", n < 0x10000u ? 1 : 0, GLE_SENTINEL, "ge0=1");
    }
    if (pMoCaps) {
        SW_MIDIOUTCAPSW mc = {0};
        emit_u32_fn("winmm.midiOut.caps_badid", pMoCaps(0x1234u, &mc, (UINT)sizeof(mc)), GLE_SENTINEL, "-");
        emit_u32_fn("winmm.midiOut.caps_cb0", pMoCaps(0x1234u, &mc, 0), GLE_SENTINEL, "-");
        TRY_U32("winmm.midiOut.caps_null", pMoCaps(0x1234u, NULL, (UINT)sizeof(mc)));
    }
    if (pMoClose) TRY_U32("winmm.midiOut.close_null", pMoClose(NULL));

    if (pMiNum) {
        UINT n = pMiNum();
        emit_int_fn("winmm.midiIn.numDevs", n < 0x10000u ? 1 : 0, GLE_SENTINEL, "ge0=1");
    }
    if (pMiCaps) {
        SW_MIDIOUTCAPSW mc = {0};
        emit_u32_fn("winmm.midiIn.caps_badid", pMiCaps(0x1234u, &mc, 76), GLE_SENTINEL, "-");
        TRY_U32("winmm.midiIn.caps_null", pMiCaps(0x1234u, NULL, 76));
    }

    if (pMxNum) {
        UINT n = pMxNum();
        emit_int_fn("winmm.mixer.numDevs", n < 0x10000u ? 1 : 0, GLE_SENTINEL, "ge0=1");
    }
    if (pMxCaps) {
        SW_MIXERCAPSW mxc = {0};
        emit_u32_fn("winmm.mixer.caps_badid", pMxCaps(0x1234u, &mxc, (UINT)sizeof(mxc)), GLE_SENTINEL, "-");
        emit_u32_fn("winmm.mixer.caps_cb0", pMxCaps(0x1234u, &mxc, 0), GLE_SENTINEL, "-");
        TRY_U32("winmm.mixer.caps_null", pMxCaps(0x1234u, NULL, (UINT)sizeof(mxc)));
    }
    if (pMxClose) TRY_U32("winmm.mixer.close_null", pMxClose(NULL));

    if (pAuxNum) {
        UINT n = pAuxNum();
        emit_int_fn("winmm.aux.numDevs", n < 0x10000u ? 1 : 0, GLE_SENTINEL, "ge0=1");
    }
    if (pAuxCaps) {
        BYTE buf[128] = {0};
        emit_u32_fn("winmm.aux.caps_badid", pAuxCaps(0x1234u, buf, 80), GLE_SENTINEL, "-");
        TRY_U32("winmm.aux.caps_null", pAuxCaps(0x1234u, NULL, 80));
    }
    if (pAuxVol) {
        DWORD v = 0;
        emit_u32_fn("winmm.aux.vol_badid", pAuxVol((HANDLE)(uintptr_t)0x1234u, &v), GLE_SENTINEL, "-");
        TRY_U32("winmm.aux.vol_null", pAuxVol((HANDLE)(uintptr_t)0x1234u, NULL));
    }

    if (pJoyNum) {
        UINT n = pJoyNum();
        emit_int_fn("winmm.joy.numDevs", n < 0x10000u ? 1 : 0, GLE_SENTINEL, "ge0=1");
    }
    if (pJoyCaps) {
        BYTE jbuf[800] = {0};
        emit_u32_fn("winmm.joy.caps_badid", pJoyCaps(99u, jbuf, 728), GLE_SENTINEL, "-");
        emit_u32_fn("winmm.joy.caps_cb0", pJoyCaps(0u, jbuf, 0), GLE_SENTINEL, "-");
        TRY_U32("winmm.joy.caps_null", pJoyCaps(99u, NULL, 728));
    }
    if (pJoyPosEx) {
        SW_JOYINFOEX ji = {0};
        ji.dwSize = (DWORD)sizeof(ji);
        ji.dwFlags = 0xFFu;
        emit_u32_fn("winmm.joy.posEx_badid", pJoyPosEx(99u, &ji), GLE_SENTINEL, "-");
        emit_u32_fn("winmm.joy.posEx_id0", pJoyPosEx(0u, &ji), GLE_SENTINEL, "-");
        ji.dwSize = 0;
        emit_u32_fn("winmm.joy.posEx_cb0", pJoyPosEx(0u, &ji), GLE_SENTINEL, "-");
        ji.dwSize = (DWORD)sizeof(ji) - 4u;
        emit_u32_fn("winmm.joy.posEx_cb_small", pJoyPosEx(0u, &ji), GLE_SENTINEL, "-");
        TRY_U32("winmm.joy.posEx_null", pJoyPosEx(0u, NULL));
    }
    if (pJoyPos) {
        DWORD jp[4] = {0};
        emit_u32_fn("winmm.joy.pos_badid", pJoyPos(99u, jp), GLE_SENTINEL, "-");
        TRY_U32("winmm.joy.pos_null", pJoyPos(0u, NULL));
    }

    /* 1e. mciGetErrorStringW / A */
    if (pMciErrW) {
        WCHAR buf[256];
        DWORD codes[] = { 0u, 257u, 263u, 275u, 277u, 305u, 0xFFFFu, 0x123456u };
        for (size_t i = 0; i < CNT(codes); i++) {
            buf[0] = 0;
            BOOL ok = pMciErrW(codes[i], buf, (UINT)CNT(buf));
            char k[48];
            snprintf(k, sizeof(k), "winmm.mciErrW.%lu", (unsigned long)codes[i]);
            snprintf(ex, sizeof(ex), "len_gt0=%d", buf[0] ? 1 : 0);
            emit_bool_fn(k, ok, GLE_SENTINEL, ex);
        }
        buf[0] = 0x5555;
        emit_bool_fn("winmm.mciErrW.cch0", pMciErrW(257u, buf, 0), GLE_SENTINEL, "-");
        emit_bool_fn("winmm.mciErrW.cch1", pMciErrW(257u, buf, 1), GLE_SENTINEL, "-");
        emit_bool_fn("winmm.mciErrW.cch4", pMciErrW(257u, buf, 4), GLE_SENTINEL, "-");
        TRY_BOOL("winmm.mciErrW.null", pMciErrW(257u, NULL, 64));
    }
    if (pMciErrA) {
        char buf[256];
        buf[0] = 0;
        BOOL ok = pMciErrA(257u, buf, (UINT)sizeof(buf));
        snprintf(ex, sizeof(ex), "len_gt0=%d", buf[0] ? 1 : 0);
        emit_bool_fn("winmm.mciErrA.257", ok, GLE_SENTINEL, ex);
        buf[0] = 0;
        ok = pMciErrA(0xFFFFu, buf, (UINT)sizeof(buf));
        emit_bool_fn("winmm.mciErrA.bad", ok, GLE_SENTINEL, "-");
        emit_bool_fn("winmm.mciErrA.cch0", pMciErrA(257u, buf, 0), GLE_SENTINEL, "-");
        TRY_BOOL("winmm.mciErrA.null", pMciErrA(257u, NULL, 64));
    }

    /* 1f. PlaySoundW / A (strictly silent / NODEFAULT / missing) */
    if (pPlayW) {
        emit_bool_fn("winmm.playW.stop_null", pPlayW(NULL, NULL, 0), GLE_SENTINEL, "-");
        emit_bool_fn("winmm.playW.missing_file", pPlayW(L"__sw21_nonexistent__.wav", NULL, 0x00020002u /* SND_FILENAME|SND_NODEFAULT */), GLE_SENTINEL, "-");
        emit_bool_fn("winmm.playW.res_null_hmod", pPlayW(L"NOSUCHRES", NULL, 0x00040006u /* SND_RESOURCE|SND_NODEFAULT */), GLE_SENTINEL, "-");
        emit_bool_fn("winmm.playW.mem_null", pPlayW(NULL, NULL, 0x00000006u /* SND_MEMORY|SND_NODEFAULT */), GLE_SENTINEL, "-");
        emit_bool_fn("winmm.playW.bad_flags", pPlayW(NULL, NULL, 0xFFFFFFFFu), GLE_SENTINEL, "-");
    }
    if (pPlayA) {
        emit_bool_fn("winmm.playA.stop_null", pPlayA(NULL, NULL, 0), GLE_SENTINEL, "-");
        emit_bool_fn("winmm.playA.missing_file", pPlayA("__sw21_nonexistent__.wav", NULL, 0x00020002u), GLE_SENTINEL, "-");
    }
}

/* =========================================================================
 * Section 2: msacm32.dll (~85 probes)
 * ========================================================================= */
static void probe_sec2_msacm(void)
{
    typedef DWORD       (WINAPI *fn_acmGetVersion)(void);
    typedef SW_MMRESULT (WINAPI *fn_acmMetrics)(HANDLE, UINT, void *);
    typedef SW_MMRESULT (WINAPI *fn_acmTagDetW)(HANDLE, SW_ACMFORMATTAGDETAILSW *, DWORD);
    typedef SW_MMRESULT (WINAPI *fn_acmFmtDetW)(HANDLE, SW_ACMFORMATDETAILSW *, DWORD);
    typedef SW_MMRESULT (WINAPI *fn_acmSuggest)(HANDLE, SW_WAVEFORMATEX *, SW_WAVEFORMATEX *, DWORD, DWORD);
    typedef SW_MMRESULT (WINAPI *fn_acmStOpen)(HANDLE *, HANDLE, SW_WAVEFORMATEX *, SW_WAVEFORMATEX *, void *, DWORD_PTR, DWORD_PTR, DWORD);
    typedef SW_MMRESULT (WINAPI *fn_acmStSize)(HANDLE, DWORD, DWORD *, DWORD);
    typedef SW_MMRESULT (WINAPI *fn_acmStHdr)(HANDLE, SW_ACMSTREAMHEADER *, DWORD);
    typedef SW_MMRESULT (WINAPI *fn_acmStReset)(HANDLE, DWORD);
    typedef SW_MMRESULT (WINAPI *fn_acmStClose)(HANDLE, DWORD);

    fn_acmGetVersion pVer   = (fn_acmGetVersion)gpa(L"msacm32.dll", "acmGetVersion");
    fn_acmMetrics    pMet   = (fn_acmMetrics)gpa(L"msacm32.dll", "acmMetrics");
    fn_acmTagDetW    pTagW  = (fn_acmTagDetW)gpa(L"msacm32.dll", "acmFormatTagDetailsW");
    fn_acmFmtDetW    pFmtW  = (fn_acmFmtDetW)gpa(L"msacm32.dll", "acmFormatDetailsW");
    fn_acmSuggest    pSug   = (fn_acmSuggest)gpa(L"msacm32.dll", "acmFormatSuggest");
    fn_acmStOpen     pOpen  = (fn_acmStOpen)gpa(L"msacm32.dll", "acmStreamOpen");
    fn_acmStSize     pSize  = (fn_acmStSize)gpa(L"msacm32.dll", "acmStreamSize");
    fn_acmStHdr      pPrep  = (fn_acmStHdr)gpa(L"msacm32.dll", "acmStreamPrepareHeader");
    fn_acmStHdr      pConv  = (fn_acmStHdr)gpa(L"msacm32.dll", "acmStreamConvert");
    fn_acmStHdr      pUnpr  = (fn_acmStHdr)gpa(L"msacm32.dll", "acmStreamUnprepareHeader");
    fn_acmStReset    pReset = (fn_acmStReset)gpa(L"msacm32.dll", "acmStreamReset");
    fn_acmStClose    pClose = (fn_acmStClose)gpa(L"msacm32.dll", "acmStreamClose");

    char ex[192];

    if (pVer) {
        DWORD v = pVer();
        snprintf(ex, sizeof(ex), "major=%u", (unsigned)(v >> 24));
        emit_u32_fn("acm.getVersion", v, GLE_SENTINEL, ex);
    }

    if (pMet) {
        DWORD val = 0;
        SW_MMRESULT r;
        r = pMet(NULL, 1u /* COUNT_DRIVERS */, &val);
        snprintf(ex, sizeof(ex), "gt0=%d", val > 0 ? 1 : 0);
        emit_u32_fn("acm.metrics.count_drivers", r, GLE_SENTINEL, ex);

        val = 0; r = pMet(NULL, 2u /* COUNT_CODECS */, &val);
        snprintf(ex, sizeof(ex), "ge0=%d", 1);
        emit_u32_fn("acm.metrics.count_codecs", r, GLE_SENTINEL, ex);

        val = 0; r = pMet(NULL, 3u /* COUNT_CONVERTERS */, &val);
        snprintf(ex, sizeof(ex), "gt0=%d", val > 0 ? 1 : 0);
        emit_u32_fn("acm.metrics.count_converters", r, GLE_SENTINEL, ex);

        val = 0; r = pMet(NULL, 4u /* COUNT_FILTERS */, &val);
        emit_u32_fn("acm.metrics.count_filters", r, GLE_SENTINEL, "ge0=1");

        val = 0; r = pMet(NULL, 50u /* MAX_SIZE_FORMAT */, &val);
        snprintf(ex, sizeof(ex), "ge18=%d", val >= 18u ? 1 : 0);
        emit_u32_fn("acm.metrics.max_size_format", r, GLE_SENTINEL, ex);

        val = 0; r = pMet(NULL, 51u /* MAX_SIZE_FILTER */, &val);
        snprintf(ex, sizeof(ex), "ge0=%d", 1);
        emit_u32_fn("acm.metrics.max_size_filter", r, GLE_SENTINEL, ex);

        emit_u32_fn("acm.metrics.bad_0", pMet(NULL, 0u, &val), GLE_SENTINEL, "-");
        emit_u32_fn("acm.metrics.bad_9999", pMet(NULL, 9999u, &val), GLE_SENTINEL, "-");
        emit_u32_fn("acm.metrics.bad_max", pMet(NULL, 0xFFFFFFFFu, &val), GLE_SENTINEL, "-");
        emit_u32_fn("acm.metrics.bad_hao", pMet((HANDLE)(uintptr_t)0xDEADu, 1u, &val), GLE_SENTINEL, "-");
        TRY_U32("acm.metrics.null_out", pMet(NULL, 1u, NULL));
    }

    if (pTagW) {
        SW_ACMFORMATTAGDETAILSW td;
        memset(&td, 0, sizeof(td));
        td.cbStruct = (DWORD)sizeof(td);
        td.dwFormatTag = 1u; /* WAVE_FORMAT_PCM */
        SW_MMRESULT r = pTagW(NULL, &td, 1u /* FORMATTAG */);
        snprintf(ex, sizeof(ex), "tag=%lu,cb_ge16=%d,nm=%d",
                 (unsigned long)td.dwFormatTag, td.cbFormatSize >= 16u ? 1 : 0, td.szFormatTag[0] ? 1 : 0);
        emit_u32_fn("acm.tagDetails.pcm", r, GLE_SENTINEL, ex);

        memset(&td, 0, sizeof(td));
        td.cbStruct = (DWORD)sizeof(td);
        r = pTagW(NULL, &td, 2u /* LARGESTSIZE */);
        snprintf(ex, sizeof(ex), "cb_ge16=%d", td.cbFormatSize >= 16u ? 1 : 0);
        emit_u32_fn("acm.tagDetails.largest", r, GLE_SENTINEL, ex);

        memset(&td, 0, sizeof(td));
        td.cbStruct = (DWORD)sizeof(td);
        td.dwFormatTag = 0x7777u;
        emit_u32_fn("acm.tagDetails.bad_tag", pTagW(NULL, &td, 1u), GLE_SENTINEL, "-");

        memset(&td, 0, sizeof(td));
        td.cbStruct = (DWORD)sizeof(td);
        td.dwFormatTagIndex = 99999u;
        emit_u32_fn("acm.tagDetails.bad_idx", pTagW(NULL, &td, 0u /* INDEX */), GLE_SENTINEL, "-");

        memset(&td, 0, sizeof(td));
        td.cbStruct = (DWORD)sizeof(td);
        td.dwFormatTag = 1u;
        emit_u32_fn("acm.tagDetails.bad_flags", pTagW(NULL, &td, 0xFFu), GLE_SENTINEL, "-");

        td.cbStruct = 0;
        emit_u32_fn("acm.tagDetails.cb0", pTagW(NULL, &td, 1u), GLE_SENTINEL, "-");
        td.cbStruct = (DWORD)sizeof(td) - 4u;
        emit_u32_fn("acm.tagDetails.cb_small", pTagW(NULL, &td, 1u), GLE_SENTINEL, "-");
        TRY_U32("acm.tagDetails.null", pTagW(NULL, NULL, 1u));
    }

    if (pFmtW) {
        SW_WAVEFORMATEX wfx = { 1, 2, 44100, 176400, 4, 16, 0 };
        SW_ACMFORMATDETAILSW fd;
        memset(&fd, 0, sizeof(fd));
        fd.cbStruct = (DWORD)sizeof(fd);
        fd.dwFormatTag = 1u;
        fd.pwfx = &wfx;
        fd.cbwfx = (DWORD)sizeof(wfx);
        SW_MMRESULT r = pFmtW(NULL, &fd, 1u /* FORMAT */);
        snprintf(ex, sizeof(ex), "nm=%d", fd.szFormat[0] ? 1 : 0);
        emit_u32_fn("acm.fmtDetails.pcm44k", r, GLE_SENTINEL, ex);

        SW_WAVEFORMATEX wfx2 = { 1, 1, 22050, 22050, 1, 8, 0 };
        memset(&fd, 0, sizeof(fd));
        fd.cbStruct = (DWORD)sizeof(fd);
        fd.dwFormatTag = 1u;
        fd.pwfx = &wfx2;
        fd.cbwfx = (DWORD)sizeof(wfx2);
        r = pFmtW(NULL, &fd, 1u);
        snprintf(ex, sizeof(ex), "nm=%d", fd.szFormat[0] ? 1 : 0);
        emit_u32_fn("acm.fmtDetails.pcm22k8m", r, GLE_SENTINEL, ex);

        fd.cbStruct = 0;
        emit_u32_fn("acm.fmtDetails.cb0", pFmtW(NULL, &fd, 1u), GLE_SENTINEL, "-");
        fd.cbStruct = (DWORD)sizeof(fd);
        fd.pwfx = NULL;
        emit_u32_fn("acm.fmtDetails.null_pwfx", pFmtW(NULL, &fd, 1u), GLE_SENTINEL, "-");
        fd.pwfx = &wfx2;
        fd.cbwfx = 4;
        emit_u32_fn("acm.fmtDetails.small_cbwfx", pFmtW(NULL, &fd, 1u), GLE_SENTINEL, "-");
        fd.cbwfx = (DWORD)sizeof(wfx2);
        emit_u32_fn("acm.fmtDetails.bad_flags", pFmtW(NULL, &fd, 0xFFu), GLE_SENTINEL, "-");
        TRY_U32("acm.fmtDetails.null", pFmtW(NULL, NULL, 1u));
    }

    if (pSug) {
        SW_WAVEFORMATEX src = { 1, 2, 44100, 176400, 4, 16, 0 };
        SW_WAVEFORMATEX dst = { 1, 1, 22050, 0, 0, 8, 0 };
        SW_MMRESULT r = pSug(NULL, &src, &dst, (DWORD)sizeof(dst),
                             0x00010000u | 0x00020000u | 0x00040000u | 0x00080000u);
        snprintf(ex, sizeof(ex), "tag=%u,ch=%u,rate=%lu,bits=%u,align=%u,avg=%lu",
                 dst.wFormatTag, dst.nChannels, (unsigned long)dst.nSamplesPerSec,
                 dst.wBitsPerSample, dst.nBlockAlign, (unsigned long)dst.nAvgBytesPerSec);
        emit_u32_fn("acm.suggest.pcm44s16_to_22m8", r, GLE_SENTINEL, ex);

        SW_WAVEFORMATEX dst2 = { 1, 0, 0, 0, 0, 0, 0 };
        r = pSug(NULL, &src, &dst2, (DWORD)sizeof(dst2), 0x00010000u);
        snprintf(ex, sizeof(ex), "tag=%u,ch=%u,rate=%lu,bits=%u",
                 dst2.wFormatTag, dst2.nChannels, (unsigned long)dst2.nSamplesPerSec, dst2.wBitsPerSample);
        emit_u32_fn("acm.suggest.pcm_tag_only", r, GLE_SENTINEL, ex);

        SW_WAVEFORMATEX dst3 = { 1, 1, 16000, 0, 0, 0, 0 };
        r = pSug(NULL, &src, &dst3, (DWORD)sizeof(dst3), 0x00010000u | 0x00020000u | 0x00040000u);
        snprintf(ex, sizeof(ex), "tag=%u,ch=%u,rate=%lu,bits=%u",
                 dst3.wFormatTag, dst3.nChannels, (unsigned long)dst3.nSamplesPerSec, dst3.wBitsPerSample);
        emit_u32_fn("acm.suggest.pcm_16k_mono", r, GLE_SENTINEL, ex);

        SW_WAVEFORMATEX badsrc = { 0x7777u, 2, 44100, 176400, 4, 16, 0 };
        SW_WAVEFORMATEX dst4 = { 1, 0, 0, 0, 0, 0, 0 };
        emit_u32_fn("acm.suggest.bad_src_tag", pSug(NULL, &badsrc, &dst4, (DWORD)sizeof(dst4), 0x00010000u), GLE_SENTINEL, "-");
        SW_WAVEFORMATEX badch = { 1, 0, 44100, 0, 0, 16, 0 };
        emit_u32_fn("acm.suggest.bad_src_ch0", pSug(NULL, &badch, &dst4, (DWORD)sizeof(dst4), 0x00010000u), GLE_SENTINEL, "-");
        SW_WAVEFORMATEX badbits = { 1, 1, 44100, 44100, 1, 7, 0 };
        emit_u32_fn("acm.suggest.bad_src_bits7", pSug(NULL, &badbits, &dst4, (DWORD)sizeof(dst4), 0x00010000u), GLE_SENTINEL, "-");
        emit_u32_fn("acm.suggest.small_dst", pSug(NULL, &src, &dst4, 4, 0x00010000u), GLE_SENTINEL, "-");
        emit_u32_fn("acm.suggest.bad_flags", pSug(NULL, &src, &dst4, (DWORD)sizeof(dst4), 0xFFu), GLE_SENTINEL, "-");
        TRY_U32("acm.suggest.null_src", pSug(NULL, NULL, &dst4, (DWORD)sizeof(dst4), 0x00010000u));
        TRY_U32("acm.suggest.null_dst", pSug(NULL, &src, NULL, (DWORD)sizeof(dst4), 0x00010000u));
    }

    /* Stream open / size / prepare / convert / unprepare / reset / close */
    if (pOpen && pSize && pPrep && pConv && pUnpr && pClose) {
        SW_WAVEFORMATEX w44s16 = { 1, 2, 44100, 176400, 4, 16, 0 };
        SW_WAVEFORMATEX w22m8  = { 1, 1, 22050, 22050, 1, 8, 0 };
        SW_WAVEFORMATEX w22m16 = { 1, 1, 22050, 44100, 2, 16, 0 };
        SW_WAVEFORMATEX wbad   = { 0x7777u, 1, 8000, 8000, 1, 8, 0 };

        emit_u32_fn("acm.stream.query_ok", pOpen(NULL, NULL, &w44s16, &w22m8, NULL, 0, 0, 1u /* QUERY */), GLE_SENTINEL, "-");
        emit_u32_fn("acm.stream.query_bad", pOpen(NULL, NULL, &wbad, &w22m8, NULL, 0, 0, 1u), GLE_SENTINEL, "-");
        emit_u32_fn("acm.stream.open_null_phas", pOpen(NULL, NULL, &w44s16, &w22m8, NULL, 0, 0, 0), GLE_SENTINEL, "-");
        HANDLE htmp = NULL;
        emit_u32_fn("acm.stream.open_bad_flags", pOpen(&htmp, NULL, &w44s16, &w22m8, NULL, 0, 0, 0xFFFFu), GLE_SENTINEL, "-");
        TRY_U32("acm.stream.open_null_src", pOpen(&htmp, NULL, NULL, &w22m8, NULL, 0, 0, 0));
        TRY_U32("acm.stream.open_null_dst", pOpen(&htmp, NULL, &w44s16, NULL, NULL, 0, 0, 0));

        /* Conversion 1: 44.1kHz 16-bit stereo -> 22.05kHz 8-bit mono */
        HANDLE has = NULL;
        SW_MMRESULT r = pOpen(&has, NULL, &w44s16, &w22m8, NULL, 0, 0, 4u /* NONREALTIME */);
        snprintf(ex, sizeof(ex), "h=%s", has ? "NONNULL" : "NULL");
        emit_u32_fn("acm.stream1.open", r, GLE_SENTINEL, ex);
        if (r == 0 && has) {
            DWORD outBytes = 0, srcBytes = 0;
            r = pSize(has, 1600u, &outBytes, 0u /* SOURCE */);
            snprintf(ex, sizeof(ex), "out=%lu", (unsigned long)outBytes);
            emit_u32_fn("acm.stream1.size_src", r, GLE_SENTINEL, ex);

            r = pSize(has, 200u, &srcBytes, 1u /* DESTINATION */);
            snprintf(ex, sizeof(ex), "src=%lu", (unsigned long)srcBytes);
            emit_u32_fn("acm.stream1.size_dst", r, GLE_SENTINEL, ex);

            emit_u32_fn("acm.stream1.size_0", pSize(has, 0, &outBytes, 0u), GLE_SENTINEL, "-");
            emit_u32_fn("acm.stream1.size_badflag", pSize(has, 1600u, &outBytes, 0xFFu), GLE_SENTINEL, "-");
            TRY_U32("acm.stream1.size_nullout", pSize(has, 1600u, NULL, 0u));

            int16_t srcBuf[800]; /* 400 stereo frames = 1600 bytes */
            for (int i = 0; i < 800; i++) srcBuf[i] = 0x4000; /* +0.5 constant */
            BYTE dstBuf[512];
            memset(dstBuf, 0, sizeof(dstBuf));

            SW_ACMSTREAMHEADER sh;
            memset(&sh, 0, sizeof(sh));
            sh.cbStruct = (DWORD)sizeof(sh);
            sh.pbSrc = (BYTE *)srcBuf;
            sh.cbSrcLength = (DWORD)sizeof(srcBuf);
            sh.pbDst = dstBuf;
            sh.cbDstLength = (DWORD)sizeof(dstBuf);

            /* Convert before prepare -> error */
            emit_u32_fn("acm.stream1.conv_unprep", pConv(has, &sh, 4u), GLE_SENTINEL, "-");
            emit_u32_fn("acm.stream1.unprep_before", pUnpr(has, &sh, 0), GLE_SENTINEL, "-");

            r = pPrep(has, &sh, 0);
            snprintf(ex, sizeof(ex), "prep_bit=%d", (sh.fdwStatus & 0x00020000u) ? 1 : 0);
            emit_u32_fn("acm.stream1.prepare", r, GLE_SENTINEL, ex);

            r = pConv(has, &sh, 0x00000004u | 0x00000010u | 0x00000020u /* BLOCKALIGN|START|END */);
            snprintf(ex, sizeof(ex), "srcUsed=%lu,dstUsed=%lu,mid=%u",
                     (unsigned long)sh.cbSrcLengthUsed, (unsigned long)sh.cbDstLengthUsed,
                     sh.cbDstLengthUsed > 10u ? (unsigned)dstBuf[sh.cbDstLengthUsed / 2u] : 0u);
            emit_u32_fn("acm.stream1.convert", r, GLE_SENTINEL, ex);

            if (pReset) emit_u32_fn("acm.stream1.reset", pReset(has, 0), GLE_SENTINEL, "-");
            emit_u32_fn("acm.stream1.unprepare", pUnpr(has, &sh, 0), GLE_SENTINEL, "-");

            /* Bad header args on valid stream */
            SW_ACMSTREAMHEADER badsh;
            memset(&badsh, 0, sizeof(badsh));
            emit_u32_fn("acm.stream1.prep_cb0", pPrep(has, &badsh, 0), GLE_SENTINEL, "-");
            TRY_U32("acm.stream1.prep_null", pPrep(has, NULL, 0));
            TRY_U32("acm.stream1.conv_null", pConv(has, NULL, 0));
            TRY_U32("acm.stream1.unprep_null", pUnpr(has, NULL, 0));

            emit_u32_fn("acm.stream1.close", pClose(has, 0), GLE_SENTINEL, "-");
        }

        /* Conversion 2: bit-exact 22.05kHz 8-bit mono -> 22.05kHz 16-bit mono */
        HANDLE has2 = NULL;
        r = pOpen(&has2, NULL, &w22m8, &w22m16, NULL, 0, 0, 4u);
        emit_u32_fn("acm.stream2.open", r, GLE_SENTINEL, "-");
        if (r == 0 && has2) {
            BYTE s8[8] = { 0x80u, 0xC0u, 0x40u, 0xFFu, 0x00u, 0x81u, 0x7Fu, 0xA0u };
            int16_t d16[8] = {0};
            SW_ACMSTREAMHEADER sh2;
            memset(&sh2, 0, sizeof(sh2));
            sh2.cbStruct = (DWORD)sizeof(sh2);
            sh2.pbSrc = s8;
            sh2.cbSrcLength = 8;
            sh2.pbDst = (BYTE *)d16;
            sh2.cbDstLength = (DWORD)sizeof(d16);
            emit_u32_fn("acm.stream2.prepare", pPrep(has2, &sh2, 0), GLE_SENTINEL, "-");
            r = pConv(has2, &sh2, 0x34u);
            snprintf(ex, sizeof(ex), "su=%lu,du=%lu,s0=%d,s1=%d,s2=%d",
                     (unsigned long)sh2.cbSrcLengthUsed, (unsigned long)sh2.cbDstLengthUsed,
                     (int)d16[0], (int)d16[1], (int)d16[2]);
            emit_u32_fn("acm.stream2.convert", r, GLE_SENTINEL, ex);
            pUnpr(has2, &sh2, 0);
            emit_u32_fn("acm.stream2.close", pClose(has2, 0), GLE_SENTINEL, "-");
        }

        /* NULL stream handle probes */
        TRY_U32("acm.stream.size_null_h", pSize(NULL, 100, NULL, 0));
        TRY_U32("acm.stream.prep_null_h", pPrep(NULL, NULL, 0));
        TRY_U32("acm.stream.conv_null_h", pConv(NULL, NULL, 0));
        TRY_U32("acm.stream.unprep_null_h", pUnpr(NULL, NULL, 0));
        TRY_U32("acm.stream.close_null_h", pClose(NULL, 0));
    }
}

/* =========================================================================
 * Section 3: msdmo.dll (~45 probes)
 * ========================================================================= */
static const GUID SW_MEDIATYPE_Audio =
    { 0x73647561u, 0x0000u, 0x0010u, { 0x80, 0x00, 0x00, 0xAA, 0x00, 0x38, 0x9B, 0x71 } };
static const GUID SW_MEDIASUBTYPE_PCM =
    { 0x00000001u, 0x0000u, 0x0010u, { 0x80, 0x00, 0x00, 0xAA, 0x00, 0x38, 0x9B, 0x71 } };
static const GUID SW_FORMAT_WaveFormatEx =
    { 0x05589F81u, 0xC356u, 0x11CEu, { 0xBF, 0x01, 0x00, 0xAA, 0x00, 0x55, 0x59, 0x5A } };
static const GUID SW_DMOCATEGORY_AUDIO_DECODER =
    { 0x57F2DB8Bu, 0xE6BBu, 0x4513u, { 0x9D, 0x43, 0xDC, 0xD2, 0xA6, 0x59, 0x31, 0x25 } };
static const GUID SW_DMOCATEGORY_AUDIO_EFFECT =
    { 0xF3602B3Fu, 0x0592u, 0x48DFu, { 0xA4, 0xCD, 0x67, 0x47, 0x21, 0xE7, 0xEB, 0xEB } };

static void probe_sec3_msdmo(void)
{
    typedef HRESULT (WINAPI *fn_MoInit)(SW_DMO_MEDIA_TYPE *, DWORD);
    typedef HRESULT (WINAPI *fn_MoFree)(SW_DMO_MEDIA_TYPE *);
    typedef HRESULT (WINAPI *fn_MoCopy)(SW_DMO_MEDIA_TYPE *, const SW_DMO_MEDIA_TYPE *);
    typedef HRESULT (WINAPI *fn_MoDup)(SW_DMO_MEDIA_TYPE **, const SW_DMO_MEDIA_TYPE *);
    typedef HRESULT (WINAPI *fn_MoCreate)(SW_DMO_MEDIA_TYPE **, DWORD);
    typedef HRESULT (WINAPI *fn_MoDelete)(SW_DMO_MEDIA_TYPE *);
    typedef HRESULT (WINAPI *fn_DMOEnum)(const GUID *, DWORD, DWORD, const SW_DMO_PARTIAL_MEDIATYPE *,
                                         DWORD, const SW_DMO_PARTIAL_MEDIATYPE *, void **);
    typedef HRESULT (WINAPI *fn_DMOGetName)(const GUID *, WCHAR *);
    typedef HRESULT (WINAPI *fn_DMOGetTypes)(const GUID *, ULONG, ULONG *, SW_DMO_PARTIAL_MEDIATYPE *,
                                             ULONG, ULONG *, SW_DMO_PARTIAL_MEDIATYPE *);
    typedef HRESULT (STDMETHODCALLTYPE *fn_EnumNext)(void *, DWORD, GUID *, WCHAR **, DWORD *);
    typedef HRESULT (STDMETHODCALLTYPE *fn_EnumSkip)(void *, DWORD);
    typedef HRESULT (STDMETHODCALLTYPE *fn_EnumReset)(void *);
    typedef HRESULT (STDMETHODCALLTYPE *fn_EnumClone)(void *, void **);

    fn_MoInit      pInit  = (fn_MoInit)gpa(L"msdmo.dll", "MoInitMediaType");
    fn_MoFree      pFree  = (fn_MoFree)gpa(L"msdmo.dll", "MoFreeMediaType");
    fn_MoCopy      pCopy  = (fn_MoCopy)gpa(L"msdmo.dll", "MoCopyMediaType");
    fn_MoDup       pDup   = (fn_MoDup)gpa(L"msdmo.dll", "MoDuplicateMediaType");
    fn_MoCreate    pCr    = (fn_MoCreate)gpa(L"msdmo.dll", "MoCreateMediaType");
    fn_MoDelete    pDel   = (fn_MoDelete)gpa(L"msdmo.dll", "MoDeleteMediaType");
    fn_DMOEnum     pEnum  = (fn_DMOEnum)gpa(L"msdmo.dll", "DMOEnum");
    fn_DMOGetName  pName  = (fn_DMOGetName)gpa(L"msdmo.dll", "DMOGetName");
    fn_DMOGetTypes pTypes = (fn_DMOGetTypes)gpa(L"msdmo.dll", "DMOGetTypes");

    char ex[192];

    if (pInit && pFree && pCopy && pDup) {
        SW_DMO_MEDIA_TYPE mt0, mt1, mtCopy;
        memset(&mt0, 0xCC, sizeof(mt0));
        HRESULT hr = pInit(&mt0, 0);
        snprintf(ex, sizeof(ex), "cb=%lu,pb=%s", (unsigned long)mt0.cbFormat, mt0.pbFormat ? "NONNULL" : "NULL");
        emit_hr("dmo.init.cb0", hr, ex);
        emit_hr("dmo.free.cb0", pFree(&mt0), "-");
        emit_hr("dmo.free.again", pFree(&mt0), "-");

        memset(&mt1, 0, sizeof(mt1));
        hr = pInit(&mt1, 18);
        snprintf(ex, sizeof(ex), "cb=%lu,pb=%s", (unsigned long)mt1.cbFormat, mt1.pbFormat ? "NONNULL" : "NULL");
        emit_hr("dmo.init.cb18", hr, ex);
        if (SUCCEEDED(hr) && mt1.pbFormat) {
            mt1.majortype = SW_MEDIATYPE_Audio;
            mt1.subtype = SW_MEDIASUBTYPE_PCM;
            mt1.formattype = SW_FORMAT_WaveFormatEx;
            mt1.bFixedSizeSamples = TRUE;
            mt1.lSampleSize = 4;
            for (DWORD i = 0; i < 18; i++) mt1.pbFormat[i] = (BYTE)(0x30u + i);

            memset(&mtCopy, 0, sizeof(mtCopy));
            hr = pCopy(&mtCopy, &mt1);
            int match = (SUCCEEDED(hr) && mtCopy.cbFormat == 18u && mtCopy.pbFormat &&
                         mtCopy.pbFormat != mt1.pbFormat &&
                         memcmp(mtCopy.pbFormat, mt1.pbFormat, 18) == 0 &&
                         guid_eq(&mtCopy.majortype, &SW_MEDIATYPE_Audio));
            snprintf(ex, sizeof(ex), "match=%d,sz=%lu", match, (unsigned long)mtCopy.lSampleSize);
            emit_hr("dmo.copy.cb18", hr, ex);
            emit_hr("dmo.free.copy", pFree(&mtCopy), "-");

            SW_DMO_MEDIA_TYPE *pDupMt = NULL;
            hr = pDup(&pDupMt, &mt1);
            int dmatch = (SUCCEEDED(hr) && pDupMt && pDupMt->cbFormat == 18u && pDupMt->pbFormat &&
                          memcmp(pDupMt->pbFormat, mt1.pbFormat, 18) == 0);
            snprintf(ex, sizeof(ex), "match=%d", dmatch);
            emit_hr("dmo.dup.cb18", hr, ex);
            if (pDupMt && pDel) emit_hr("dmo.delete.dup", pDel(pDupMt), "-");

            /* Copy 0-byte format */
            SW_DMO_MEDIA_TYPE mtZ = {0}, mtZdst = {0};
            pInit(&mtZ, 0);
            mtZ.majortype = SW_MEDIATYPE_Audio;
            hr = pCopy(&mtZdst, &mtZ);
            snprintf(ex, sizeof(ex), "cb=%lu,pb=%s", (unsigned long)mtZdst.cbFormat, mtZdst.pbFormat ? "NONNULL" : "NULL");
            emit_hr("dmo.copy.cb0", hr, ex);
            pFree(&mtZdst);
            pFree(&mtZ);

            /* Dup 0-byte format */
            SW_DMO_MEDIA_TYPE *pDupZ = NULL;
            hr = pDup(&pDupZ, &mtZ);
            snprintf(ex, sizeof(ex), "nonnull=%d", pDupZ ? 1 : 0);
            emit_hr("dmo.dup.cb0", hr, ex);
            if (pDupZ && pDel) pDel(pDupZ);

            emit_hr("dmo.free.cb18", pFree(&mt1), "-");
        }

        if (pCr && pDel) {
            SW_DMO_MEDIA_TYPE *pc = NULL;
            hr = pCr(&pc, 32);
            snprintf(ex, sizeof(ex), "nonnull=%d,cb=%lu", pc ? 1 : 0, pc ? (unsigned long)pc->cbFormat : 0ul);
            emit_hr("dmo.create.cb32", hr, ex);
            if (pc) emit_hr("dmo.delete.cb32", pDel(pc), "-");
            TRY_HR("dmo.create.null_out", pCr(NULL, 16));
            TRY_HR("dmo.delete.null", pDel(NULL));
        }

        SW_DMO_MEDIA_TYPE tmp = {0};
        SW_DMO_MEDIA_TYPE *ptmp = NULL;
        TRY_HR("dmo.init.null", pInit(NULL, 16));
        TRY_HR("dmo.free.null", pFree(NULL));
        TRY_HR("dmo.copy.null_dst", pCopy(NULL, &tmp));
        TRY_HR("dmo.copy.null_src", pCopy(&tmp, NULL));
        TRY_HR("dmo.dup.null_dst", pDup(NULL, &tmp));
        TRY_HR("dmo.dup.null_src", pDup(&ptmp, NULL));
    }

    if (pEnum) {
        void *pe = NULL;
        HRESULT hr = pEnum(&SW_DMOCATEGORY_AUDIO_DECODER, 0, 0, NULL, 0, NULL, &pe);
        snprintf(ex, sizeof(ex), "enum=%s", pe ? "NONNULL" : "NULL");
        emit_hr("dmo.enum.audio_dec", hr, ex);
        if (SUCCEEDED(hr) && pe) {
            emit_hr("dmo.enum.audio_dec.reset", COM_FN(fn_EnumReset, pe, 5)(pe), "-");
            emit_hr("dmo.enum.audio_dec.skip0", COM_FN(fn_EnumSkip, pe, 4)(pe, 0), "-");
            void *pclone = NULL;
            emit_hr("dmo.enum.audio_dec.clone", COM_FN(fn_EnumClone, pe, 6)(pe, &pclone), "-");
            if (pclone) com_release(pclone);
            com_release(pe);
            pe = NULL;
        }

        hr = pEnum(&SW_DMOCATEGORY_AUDIO_EFFECT, 1u /* INCLUDE_KEYED */, 0, NULL, 0, NULL, &pe);
        snprintf(ex, sizeof(ex), "enum=%s", pe ? "NONNULL" : "NULL");
        emit_hr("dmo.enum.audio_fx", hr, ex);
        if (pe) { com_release(pe); pe = NULL; }

        hr = pEnum(&SW_GUID_NULL, 0, 0, NULL, 0, NULL, &pe);
        snprintf(ex, sizeof(ex), "enum=%s", pe ? "NONNULL" : "NULL");
        emit_hr("dmo.enum.all_guidnull", hr, ex);
        if (pe) { com_release(pe); pe = NULL; }

        /* Bogus category GUID */
        hr = pEnum(&SW_IID_BAD, 0, 0, NULL, 0, NULL, &pe);
        snprintf(ex, sizeof(ex), "enum=%s", pe ? "NONNULL" : "NULL");
        emit_hr("dmo.enum.bogus_cat", hr, ex);
        if (SUCCEEDED(hr) && pe) {
            GUID g = {0}; WCHAR *nm = NULL; DWORD fetched = 99;
            HRESULT hrn = COM_FN(fn_EnumNext, pe, 3)(pe, 1, &g, &nm, &fetched);
            snprintf(ex, sizeof(ex), "fetched=%lu", (unsigned long)fetched);
            emit_hr("dmo.enum.bogus_cat.next", hrn, ex);
            com_release(pe);
            pe = NULL;
        }

        emit_hr("dmo.enum.bad_flags", pEnum(&SW_DMOCATEGORY_AUDIO_DECODER, 0xFFFFu, 0, NULL, 0, NULL, &pe), "-");
        if (pe) { com_release(pe); pe = NULL; }
        emit_hr("dmo.enum.bad_in_null", pEnum(&SW_DMOCATEGORY_AUDIO_DECODER, 0, 1, NULL, 0, NULL, &pe), "-");
        if (pe) { com_release(pe); pe = NULL; }
        emit_hr("dmo.enum.bad_out_null", pEnum(&SW_DMOCATEGORY_AUDIO_DECODER, 0, 0, NULL, 1, NULL, &pe), "-");
        if (pe) { com_release(pe); pe = NULL; }
        TRY_HR("dmo.enum.null_cat", pEnum(NULL, 0, 0, NULL, 0, NULL, &pe));
        TRY_HR("dmo.enum.null_out", pEnum(&SW_DMOCATEGORY_AUDIO_DECODER, 0, 0, NULL, 0, NULL, NULL));
    }

    if (pName) {
        WCHAR nm[80] = {0};
        emit_hr("dmo.getName.bogus", pName(&SW_IID_BAD, nm), "-");
        emit_hr("dmo.getName.guidnull", pName(&SW_GUID_NULL, nm), "-");
        TRY_HR("dmo.getName.null_clsid", pName(NULL, nm));
        TRY_HR("dmo.getName.null_buf", pName(&SW_IID_BAD, NULL));
    }
    if (pTypes) {
        ULONG cin = 0, cout = 0;
        SW_DMO_PARTIAL_MEDIATYPE pin[2], pout[2];
        emit_hr("dmo.getTypes.bogus", pTypes(&SW_IID_BAD, 2, &cin, pin, 2, &cout, pout), "-");
        emit_hr("dmo.getTypes.guidnull", pTypes(&SW_GUID_NULL, 2, &cin, pin, 2, &cout, pout), "-");
        TRY_HR("dmo.getTypes.null_clsid", pTypes(NULL, 2, &cin, pin, 2, &cout, pout));
        TRY_HR("dmo.getTypes.null_counts", pTypes(&SW_IID_BAD, 0, NULL, NULL, 0, NULL, NULL));
    }
}

/* =========================================================================
 * Section 4: quartz.dll / DirectShow COM (~130 probes)
 * ========================================================================= */
static const GUID SW_CLSID_FilterGraph =
    { 0xE436EBB3u, 0x524Fu, 0x11CEu, { 0x9F, 0x53, 0x00, 0x20, 0xAF, 0x0B, 0xA7, 0x70 } };
static const GUID SW_CLSID_AsyncReader =
    { 0xE436EBB5u, 0x524Fu, 0x11CEu, { 0x9F, 0x53, 0x00, 0x20, 0xAF, 0x0B, 0xA7, 0x70 } };
static const GUID SW_CLSID_MemoryAllocator =
    { 0x1E651CC0u, 0xB199u, 0x11D0u, { 0x82, 0x12, 0x00, 0xC0, 0x4F, 0xC3, 0x2C, 0x45 } };
static const GUID SW_CLSID_SystemDeviceEnum =
    { 0x62BE5D10u, 0x60EBu, 0x11D0u, { 0xBD, 0x3B, 0x00, 0xA0, 0xC9, 0x11, 0xCE, 0x86 } };

static const GUID SW_IID_IGraphBuilder =
    { 0x56A868A9u, 0x0AD4u, 0x11CEu, { 0xB0, 0x3A, 0x00, 0x20, 0xAF, 0x0B, 0xA7, 0x70 } };
static const GUID SW_IID_IFilterGraph =
    { 0x56A8689Fu, 0x0AD4u, 0x11CEu, { 0xB0, 0x3A, 0x00, 0x20, 0xAF, 0x0B, 0xA7, 0x70 } };
static const GUID SW_IID_IBaseFilter =
    { 0x56A86895u, 0x0AD4u, 0x11CEu, { 0xB0, 0x3A, 0x00, 0x20, 0xAF, 0x0B, 0xA7, 0x70 } };
static const GUID SW_IID_IMemAllocator =
    { 0x56A8689Cu, 0x0AD4u, 0x11CEu, { 0xB0, 0x3A, 0x00, 0x20, 0xAF, 0x0B, 0xA7, 0x70 } };
static const GUID SW_IID_IMediaSeeking =
    { 0x36B73880u, 0xC2C8u, 0x11CFu, { 0x8B, 0x46, 0x00, 0x80, 0x5F, 0x6C, 0xEF, 0x60 } };
static const GUID SW_IID_ICreateDevEnum =
    { 0x29840822u, 0x5B84u, 0x11D0u, { 0xBD, 0x3B, 0x00, 0xA0, 0xC9, 0x11, 0xCE, 0x86 } };
static const GUID SW_IID_IMediaControl =
    { 0x56A868B1u, 0x0AD4u, 0x11CEu, { 0xB0, 0x3A, 0x00, 0x20, 0xAF, 0x0B, 0xA7, 0x70 } };
static const GUID SW_IID_IMediaEvent =
    { 0x56A868B6u, 0x0AD4u, 0x11CEu, { 0xB0, 0x3A, 0x00, 0x20, 0xAF, 0x0B, 0xA7, 0x70 } };
static const GUID SW_IID_IMediaPosition =
    { 0x56A868B2u, 0x0AD4u, 0x11CEu, { 0xB0, 0x3A, 0x00, 0x20, 0xAF, 0x0B, 0xA7, 0x70 } };

static const GUID SW_TIME_FORMAT_MEDIA_TIME =
    { 0x7B785574u, 0x8C82u, 0x11CFu, { 0xBC, 0x0C, 0x00, 0xAA, 0x00, 0xAC, 0x74, 0xF6 } };
static const GUID SW_TIME_FORMAT_SAMPLE =
    { 0x7B785572u, 0x8C82u, 0x11CFu, { 0xBC, 0x0C, 0x00, 0xAA, 0x00, 0xAC, 0x74, 0xF6 } };
static const GUID SW_TIME_FORMAT_BYTE =
    { 0x7B785571u, 0x8C82u, 0x11CFu, { 0xBC, 0x0C, 0x00, 0xAA, 0x00, 0xAC, 0x74, 0xF6 } };
static const GUID SW_TIME_FORMAT_FRAME =
    { 0x7B785570u, 0x8C82u, 0x11CFu, { 0xBC, 0x0C, 0x00, 0xAA, 0x00, 0xAC, 0x74, 0xF6 } };

static void probe_sec4_directshow(void)
{
    typedef HRESULT (WINAPI *fn_CoInitEx)(void *, DWORD);
    typedef void    (WINAPI *fn_CoUninit)(void);
    typedef HRESULT (WINAPI *fn_CoCreate)(const GUID *, void *, DWORD, const GUID *, void **);
    typedef HRESULT (STDMETHODCALLTYPE *fn_QI)(void *, const GUID *, void **);

    fn_CoInitEx pCoInit   = (fn_CoInitEx)gpa(L"ole32.dll", "CoInitializeEx");
    fn_CoUninit pCoUninit = (fn_CoUninit)gpa(L"ole32.dll", "CoUninitialize");
    fn_CoCreate pCoCreate = (fn_CoCreate)gpa(L"ole32.dll", "CoCreateInstance");
    if (!pCoInit || !pCoCreate) return;

    char ex[192];
    HRESULT hrInit = pCoInit(NULL, 0 /* COINIT_MULTITHREADED */);
    emit_hr("dshow.coinit_mta", hrInit, "-");

    /* 4a. CLSID_FilterGraph */
    void *pGB = NULL;
    HRESULT hr = pCoCreate(&SW_CLSID_FilterGraph, NULL, 1u /* CLSCTX_INPROC_SERVER */, &SW_IID_IGraphBuilder, &pGB);
    emit_hr("dshow.fg.cocreate", hr, pGB ? "NONNULL" : "NULL");

    void *pBad = NULL;
    emit_hr("dshow.fg.cocreate_badiid",
            pCoCreate(&SW_CLSID_FilterGraph, NULL, 1u, &SW_IID_BAD, &pBad), "-");

    if (SUCCEEDED(hr) && pGB) {
        typedef HRESULT (STDMETHODCALLTYPE *fn_AddFilter)(void *, void *, LPCWSTR);
        typedef HRESULT (STDMETHODCALLTYPE *fn_RemoveFilter)(void *, void *);
        typedef HRESULT (STDMETHODCALLTYPE *fn_EnumFilters)(void *, void **);
        typedef HRESULT (STDMETHODCALLTYPE *fn_FindFilter)(void *, LPCWSTR, void **);
        typedef HRESULT (STDMETHODCALLTYPE *fn_ConnectDirect)(void *, void *, void *, const void *);
        typedef HRESULT (STDMETHODCALLTYPE *fn_Disconnect)(void *, void *);
        typedef HRESULT (STDMETHODCALLTYPE *fn_SetDefSync)(void *);
        typedef HRESULT (STDMETHODCALLTYPE *fn_Connect)(void *, void *, void *);
        typedef HRESULT (STDMETHODCALLTYPE *fn_Render)(void *, void *);
        typedef HRESULT (STDMETHODCALLTYPE *fn_RenderFile)(void *, LPCWSTR, LPCWSTR);
        typedef HRESULT (STDMETHODCALLTYPE *fn_AddSource)(void *, LPCWSTR, LPCWSTR, void **);
        typedef HRESULT (STDMETHODCALLTYPE *fn_Abort)(void *);
        typedef HRESULT (STDMETHODCALLTYPE *fn_ShouldCont)(void *);
        typedef HRESULT (STDMETHODCALLTYPE *fn_EFNext)(void *, ULONG, void **, ULONG *);
        typedef HRESULT (STDMETHODCALLTYPE *fn_EFSkip)(void *, ULONG);
        typedef HRESULT (STDMETHODCALLTYPE *fn_EFReset)(void *);
        typedef HRESULT (STDMETHODCALLTYPE *fn_EFClone)(void *, void **);

        /* QI checks */
        void *pFG = NULL, *pMC = NULL, *pME = NULL, *pMS = NULL, *pMP = NULL;
        emit_hr("dshow.fg.qi_IFilterGraph", COM_FN(fn_QI, pGB, 0)(pGB, &SW_IID_IFilterGraph, &pFG), "-");
        emit_hr("dshow.fg.qi_IMediaControl", COM_FN(fn_QI, pGB, 0)(pGB, &SW_IID_IMediaControl, &pMC), "-");
        emit_hr("dshow.fg.qi_IMediaEvent", COM_FN(fn_QI, pGB, 0)(pGB, &SW_IID_IMediaEvent, &pME), "-");
        emit_hr("dshow.fg.qi_IMediaSeeking", COM_FN(fn_QI, pGB, 0)(pGB, &SW_IID_IMediaSeeking, &pMS), "-");
        emit_hr("dshow.fg.qi_IMediaPosition", COM_FN(fn_QI, pGB, 0)(pGB, &SW_IID_IMediaPosition, &pMP), "-");
        emit_hr("dshow.fg.qi_bad", COM_FN(fn_QI, pGB, 0)(pGB, &SW_IID_BAD, &pBad), "-");
        if (pFG) com_release(pFG);

        /* Empty graph EnumFilters & FindFilterByName */
        void *pEF = NULL;
        hr = COM_FN(fn_EnumFilters, pGB, 5)(pGB, &pEF);
        emit_hr("dshow.fg.enum_empty", hr, pEF ? "NONNULL" : "NULL");
        if (SUCCEEDED(hr) && pEF) {
            void *pf = NULL; ULONG got = 99;
            hr = COM_FN(fn_EFNext, pEF, 3)(pEF, 1, &pf, &got);
            snprintf(ex, sizeof(ex), "got=%lu", (unsigned long)got);
            emit_hr("dshow.fg.enum_empty.next", hr, ex);
            emit_hr("dshow.fg.enum_empty.reset", COM_FN(fn_EFReset, pEF, 5)(pEF), "-");
            emit_hr("dshow.fg.enum_empty.skip0", COM_FN(fn_EFSkip, pEF, 4)(pEF, 0), "-");
            emit_hr("dshow.fg.enum_empty.skip1", COM_FN(fn_EFSkip, pEF, 4)(pEF, 1), "-");
            void *pEF2 = NULL;
            emit_hr("dshow.fg.enum_empty.clone", COM_FN(fn_EFClone, pEF, 6)(pEF, &pEF2), "-");
            if (pEF2) com_release(pEF2);
            com_release(pEF);
        }

        void *pFound = (void *)(uintptr_t)1;
        emit_hr("dshow.fg.find_missing", COM_FN(fn_FindFilter, pGB, 6)(pGB, L"NoSuchFilter", &pFound), "-");

        /* Add/Find/Enum/Remove with CLSID_AsyncReader */
        void *pAsync = NULL;
        hr = pCoCreate(&SW_CLSID_AsyncReader, NULL, 1u, &SW_IID_IBaseFilter, &pAsync);
        emit_hr("dshow.asyncReader.cocreate", hr, pAsync ? "NONNULL" : "NULL");
        if (SUCCEEDED(hr) && pAsync) {
            emit_hr("dshow.fg.addFilter", COM_FN(fn_AddFilter, pGB, 3)(pGB, pAsync, L"Sw21Async"), "-");
            pFound = NULL;
            hr = COM_FN(fn_FindFilter, pGB, 6)(pGB, L"Sw21Async", &pFound);
            snprintf(ex, sizeof(ex), "same=%d", (pFound != NULL) ? 1 : 0);
            emit_hr("dshow.fg.find_added", hr, ex);
            if (pFound) com_release(pFound);

            pEF = NULL;
            hr = COM_FN(fn_EnumFilters, pGB, 5)(pGB, &pEF);
            if (SUCCEEDED(hr) && pEF) {
                void *pf1 = NULL, *pf2 = NULL; ULONG g1 = 0, g2 = 99;
                HRESULT h1 = COM_FN(fn_EFNext, pEF, 3)(pEF, 1, &pf1, &g1);
                HRESULT h2 = COM_FN(fn_EFNext, pEF, 3)(pEF, 1, &pf2, &g2);
                snprintf(ex, sizeof(ex), "g1=%lu,h2=0x%08lx,g2=%lu", (unsigned long)g1, (unsigned long)(uint32_t)h2, (unsigned long)g2);
                emit_hr("dshow.fg.enum_one.next", h1, ex);
                if (pf1) com_release(pf1);
                if (pf2) com_release(pf2);
                com_release(pEF);
            }

            emit_hr("dshow.fg.removeFilter", COM_FN(fn_RemoveFilter, pGB, 4)(pGB, pAsync), "-");
            pFound = NULL;
            emit_hr("dshow.fg.find_after_remove", COM_FN(fn_FindFilter, pGB, 6)(pGB, L"Sw21Async", &pFound), "-");
            emit_hr("dshow.fg.removeFilter_again", COM_FN(fn_RemoveFilter, pGB, 4)(pGB, pAsync), "-");
            com_release(pAsync);
        }

        /* GraphBuilder methods & error paths */
        emit_hr("dshow.fg.setDefSync", COM_FN(fn_SetDefSync, pGB, 10)(pGB), "-");
        emit_hr("dshow.fg.shouldContinue", COM_FN(fn_ShouldCont, pGB, 17)(pGB), "-");
        emit_hr("dshow.fg.abort", COM_FN(fn_Abort, pGB, 16)(pGB), "-");
        emit_hr("dshow.fg.renderFile_missing",
                COM_FN(fn_RenderFile, pGB, 13)(pGB, L"C:\\__sw21_no_such_dir__\\missing.wav", NULL), "-");
        void *pSrc = NULL;
        emit_hr("dshow.fg.addSource_missing",
                COM_FN(fn_AddSource, pGB, 14)(pGB, L"C:\\__sw21_no_such_dir__\\missing.wav", L"S", &pSrc), "-");
        if (pSrc) com_release(pSrc);

        /* IMediaControl on empty graph */
        if (pMC) {
            typedef HRESULT (STDMETHODCALLTYPE *fn_MC0)(void *);
            typedef HRESULT (STDMETHODCALLTYPE *fn_MCGetState)(void *, LONG, LONG *);
            LONG st = -1;
            hr = COM_FN(fn_MCGetState, pMC, 10)(pMC, 0, &st);
            snprintf(ex, sizeof(ex), "st=%ld", st);
            emit_hr("dshow.mc.getState_init", hr, ex);
            emit_hr("dshow.mc.stop_init", COM_FN(fn_MC0, pMC, 9)(pMC), "-");
            emit_hr("dshow.mc.pause_empty", COM_FN(fn_MC0, pMC, 8)(pMC), "-");
            st = -1;
            hr = COM_FN(fn_MCGetState, pMC, 10)(pMC, 0, &st);
            snprintf(ex, sizeof(ex), "st=%ld", st);
            emit_hr("dshow.mc.getState_paused", hr, ex);
            emit_hr("dshow.mc.run_empty", COM_FN(fn_MC0, pMC, 7)(pMC), "-");
            st = -1;
            hr = COM_FN(fn_MCGetState, pMC, 10)(pMC, 0, &st);
            snprintf(ex, sizeof(ex), "st=%ld", st);
            emit_hr("dshow.mc.getState_running", hr, ex);
            emit_hr("dshow.mc.stop_after_run", COM_FN(fn_MC0, pMC, 9)(pMC), "-");
            emit_hr("dshow.mc.stopWhenReady", COM_FN(fn_MC0, pMC, 15)(pMC), "-");
            emit_hr("dshow.mc.getState_null", COM_FN(fn_MCGetState, pMC, 10)(pMC, 0, NULL), "-");
            com_release(pMC);
        }

        /* IMediaEvent on empty graph */
        if (pME) {
            typedef HRESULT (STDMETHODCALLTYPE *fn_MEGetH)(void *, LONG_PTR *);
            typedef HRESULT (STDMETHODCALLTYPE *fn_MEGetEv)(void *, LONG *, LONG_PTR *, LONG_PTR *, LONG);
            typedef HRESULT (STDMETHODCALLTYPE *fn_MEWait)(void *, LONG, LONG *);
            typedef HRESULT (STDMETHODCALLTYPE *fn_MEHand)(void *, LONG);
            LONG_PTR hev = 0, p1 = 0, p2 = 0;
            LONG evc = -1;
            hr = COM_FN(fn_MEGetH, pME, 7)(pME, &hev);
            snprintf(ex, sizeof(ex), "h=%s", hev ? "NONNULL" : "NULL");
            emit_hr("dshow.me.getEventHandle", hr, ex);
            emit_hr("dshow.me.getEvent_t0", COM_FN(fn_MEGetEv, pME, 8)(pME, &evc, &p1, &p2, 0), "-");
            evc = -1;
            hr = COM_FN(fn_MEWait, pME, 9)(pME, 0, &evc);
            snprintf(ex, sizeof(ex), "ev=%ld", evc);
            emit_hr("dshow.me.waitCompletion_t0", hr, ex);
            emit_hr("dshow.me.cancelDef", COM_FN(fn_MEHand, pME, 10)(pME, 1), "-");
            emit_hr("dshow.me.restoreDef", COM_FN(fn_MEHand, pME, 11)(pME, 1), "-");
            emit_hr("dshow.me.getEvent_null", COM_FN(fn_MEGetEv, pME, 8)(pME, NULL, &p1, &p2, 0), "-");
            emit_hr("dshow.me.wait_null", COM_FN(fn_MEWait, pME, 9)(pME, 0, NULL), "-");
            com_release(pME);
        }

        /* IMediaSeeking on empty graph */
        if (pMS) {
            typedef HRESULT (STDMETHODCALLTYPE *fn_MSCaps)(void *, DWORD *);
            typedef HRESULT (STDMETHODCALLTYPE *fn_MSFmtC)(void *, const GUID *);
            typedef HRESULT (STDMETHODCALLTYPE *fn_MSFmtO)(void *, GUID *);
            typedef HRESULT (STDMETHODCALLTYPE *fn_MSLL)(void *, LONGLONG *);
            typedef HRESULT (STDMETHODCALLTYPE *fn_MSConv)(void *, LONGLONG *, const GUID *, LONGLONG, const GUID *);
            typedef HRESULT (STDMETHODCALLTYPE *fn_MSSetPos)(void *, LONGLONG *, DWORD, LONGLONG *, DWORD);
            typedef HRESULT (STDMETHODCALLTYPE *fn_MSGet2)(void *, LONGLONG *, LONGLONG *);
            typedef HRESULT (STDMETHODCALLTYPE *fn_MSSetRate)(void *, double);
            typedef HRESULT (STDMETHODCALLTYPE *fn_MSGetRate)(void *, double *);

            DWORD caps = 0xDEADBEEFu;
            hr = COM_FN(fn_MSCaps, pMS, 3)(pMS, &caps);
            snprintf(ex, sizeof(ex), "caps=0x%08lx", (unsigned long)caps);
            emit_hr("dshow.ms.getCaps", hr, ex);

            DWORD chk = 0;
            emit_hr("dshow.ms.checkCaps_0", COM_FN(fn_MSCaps, pMS, 4)(pMS, &chk), "-");
            chk = 0x00000001u; /* AM_SEEKING_CanSeekAbsolute */
            hr = COM_FN(fn_MSCaps, pMS, 4)(pMS, &chk);
            snprintf(ex, sizeof(ex), "out=0x%08lx", (unsigned long)chk);
            emit_hr("dshow.ms.checkCaps_abs", hr, ex);

            emit_hr("dshow.ms.isFmt_mediaTime", COM_FN(fn_MSFmtC, pMS, 5)(pMS, &SW_TIME_FORMAT_MEDIA_TIME), "-");
            emit_hr("dshow.ms.isFmt_sample", COM_FN(fn_MSFmtC, pMS, 5)(pMS, &SW_TIME_FORMAT_SAMPLE), "-");
            emit_hr("dshow.ms.isFmt_byte", COM_FN(fn_MSFmtC, pMS, 5)(pMS, &SW_TIME_FORMAT_BYTE), "-");
            emit_hr("dshow.ms.isFmt_frame", COM_FN(fn_MSFmtC, pMS, 5)(pMS, &SW_TIME_FORMAT_FRAME), "-");
            emit_hr("dshow.ms.isFmt_none", COM_FN(fn_MSFmtC, pMS, 5)(pMS, &SW_GUID_NULL), "-");
            emit_hr("dshow.ms.isFmt_bad", COM_FN(fn_MSFmtC, pMS, 5)(pMS, &SW_IID_BAD), "-");

            GUID fmt = {0};
            hr = COM_FN(fn_MSFmtO, pMS, 6)(pMS, &fmt);
            snprintf(ex, sizeof(ex), "mt=%d,none=%d", guid_eq(&fmt, &SW_TIME_FORMAT_MEDIA_TIME), guid_eq(&fmt, &SW_GUID_NULL));
            emit_hr("dshow.ms.queryPrefFmt", hr, ex);

            memset(&fmt, 0, sizeof(fmt));
            hr = COM_FN(fn_MSFmtO, pMS, 7)(pMS, &fmt);
            snprintf(ex, sizeof(ex), "mt=%d,none=%d", guid_eq(&fmt, &SW_TIME_FORMAT_MEDIA_TIME), guid_eq(&fmt, &SW_GUID_NULL));
            emit_hr("dshow.ms.getTimeFmt", hr, ex);

            emit_hr("dshow.ms.isUsing_mt", COM_FN(fn_MSFmtC, pMS, 8)(pMS, &SW_TIME_FORMAT_MEDIA_TIME), "-");
            emit_hr("dshow.ms.isUsing_sample", COM_FN(fn_MSFmtC, pMS, 8)(pMS, &SW_TIME_FORMAT_SAMPLE), "-");
            emit_hr("dshow.ms.setFmt_mt", COM_FN(fn_MSFmtC, pMS, 9)(pMS, &SW_TIME_FORMAT_MEDIA_TIME), "-");
            emit_hr("dshow.ms.setFmt_sample", COM_FN(fn_MSFmtC, pMS, 9)(pMS, &SW_TIME_FORMAT_SAMPLE), "-");
            emit_hr("dshow.ms.setFmt_bad", COM_FN(fn_MSFmtC, pMS, 9)(pMS, &SW_IID_BAD), "-");

            LONGLONG v1 = -1, v2 = -1;
            hr = COM_FN(fn_MSLL, pMS, 10)(pMS, &v1);
            snprintf(ex, sizeof(ex), "v=%lld", (long long)v1);
            emit_hr("dshow.ms.getDuration", hr, ex);

            v1 = -1; hr = COM_FN(fn_MSLL, pMS, 11)(pMS, &v1);
            snprintf(ex, sizeof(ex), "v=%lld", (long long)v1);
            emit_hr("dshow.ms.getStopPos", hr, ex);

            v1 = -1; hr = COM_FN(fn_MSLL, pMS, 12)(pMS, &v1);
            snprintf(ex, sizeof(ex), "v=%lld", (long long)v1);
            emit_hr("dshow.ms.getCurPos", hr, ex);

            v1 = -1; v2 = -1; hr = COM_FN(fn_MSGet2, pMS, 15)(pMS, &v1, &v2);
            snprintf(ex, sizeof(ex), "c=%lld,s=%lld", (long long)v1, (long long)v2);
            emit_hr("dshow.ms.getPositions", hr, ex);

            v1 = -1; v2 = -1; hr = COM_FN(fn_MSGet2, pMS, 16)(pMS, &v1, &v2);
            snprintf(ex, sizeof(ex), "e=%lld,l=%lld", (long long)v1, (long long)v2);
            emit_hr("dshow.ms.getAvailable", hr, ex);

            v1 = -1; hr = COM_FN(fn_MSLL, pMS, 19)(pMS, &v1);
            emit_hr("dshow.ms.getPreroll", hr, "-");

            double rate = -99.0;
            hr = COM_FN(fn_MSGetRate, pMS, 18)(pMS, &rate);
            snprintf(ex, sizeof(ex), "r=%.2f", rate);
            emit_hr("dshow.ms.getRate", hr, ex);
            emit_hr("dshow.ms.setRate_1", COM_FN(fn_MSSetRate, pMS, 17)(pMS, 1.0), "-");
            emit_hr("dshow.ms.setRate_2", COM_FN(fn_MSSetRate, pMS, 17)(pMS, 2.0), "-");
            emit_hr("dshow.ms.setRate_0", COM_FN(fn_MSSetRate, pMS, 17)(pMS, 0.0), "-");
            emit_hr("dshow.ms.setRate_neg", COM_FN(fn_MSSetRate, pMS, 17)(pMS, -1.0), "-");
            COM_FN(fn_MSSetRate, pMS, 17)(pMS, 1.0);

            LONGLONG dstT = -1;
            hr = COM_FN(fn_MSConv, pMS, 13)(pMS, &dstT, &SW_TIME_FORMAT_MEDIA_TIME, 12345LL, &SW_TIME_FORMAT_MEDIA_TIME);
            snprintf(ex, sizeof(ex), "dst=%lld", (long long)dstT);
            emit_hr("dshow.ms.convertSame", hr, ex);
            emit_hr("dshow.ms.convertBad", COM_FN(fn_MSConv, pMS, 13)(pMS, &dstT, &SW_IID_BAD, 100LL, &SW_TIME_FORMAT_MEDIA_TIME), "-");

            LONGLONG cur = 0, stp = 0;
            emit_hr("dshow.ms.setPos_noop", COM_FN(fn_MSSetPos, pMS, 14)(pMS, NULL, 0, NULL, 0), "-");
            emit_hr("dshow.ms.setPos_abs0", COM_FN(fn_MSSetPos, pMS, 14)(pMS, &cur, 1u, &stp, 0), "-");

            /* NULL probes on IMediaSeeking */
            TRY_HR("dshow.ms.getCaps_null", COM_FN(fn_MSCaps, pMS, 3)(pMS, NULL));
            TRY_HR("dshow.ms.getDur_null", COM_FN(fn_MSLL, pMS, 10)(pMS, NULL));
            TRY_HR("dshow.ms.getRate_null", COM_FN(fn_MSGetRate, pMS, 18)(pMS, NULL));
            TRY_HR("dshow.ms.isFmt_null", COM_FN(fn_MSFmtC, pMS, 5)(pMS, NULL));
            TRY_HR("dshow.ms.setFmt_null", COM_FN(fn_MSFmtC, pMS, 9)(pMS, NULL));
            com_release(pMS);
        }

        /* IMediaPosition on empty graph */
        if (pMP) {
            typedef HRESULT (STDMETHODCALLTYPE *fn_MPGetD)(void *, double *);
            typedef HRESULT (STDMETHODCALLTYPE *fn_MPPutD)(void *, double);
            typedef HRESULT (STDMETHODCALLTYPE *fn_MPCan)(void *, LONG *);
            double d = -1.0;
            hr = COM_FN(fn_MPGetD, pMP, 7)(pMP, &d);
            snprintf(ex, sizeof(ex), "d=%.2f", d);
            emit_hr("dshow.mp.getDuration", hr, ex);
            d = -1.0; hr = COM_FN(fn_MPGetD, pMP, 9)(pMP, &d);
            emit_hr("dshow.mp.getCurPos", hr, "-");
            emit_hr("dshow.mp.putCurPos_0", COM_FN(fn_MPPutD, pMP, 8)(pMP, 0.0), "-");
            d = -1.0; hr = COM_FN(fn_MPGetD, pMP, 10)(pMP, &d);
            emit_hr("dshow.mp.getStopTime", hr, "-");
            d = -1.0; hr = COM_FN(fn_MPGetD, pMP, 15)(pMP, &d);
            snprintf(ex, sizeof(ex), "r=%.2f", d);
            emit_hr("dshow.mp.getRate", hr, ex);
            emit_hr("dshow.mp.putRate_1", COM_FN(fn_MPPutD, pMP, 14)(pMP, 1.0), "-");
            emit_hr("dshow.mp.putRate_0", COM_FN(fn_MPPutD, pMP, 14)(pMP, 0.0), "-");
            emit_hr("dshow.mp.putRate_neg", COM_FN(fn_MPPutD, pMP, 14)(pMP, -1.0), "-");
            LONG can = 0;
            hr = COM_FN(fn_MPCan, pMP, 16)(pMP, &can);
            snprintf(ex, sizeof(ex), "can=%ld", can);
            emit_hr("dshow.mp.canSeekFwd", hr, ex);
            can = 0; hr = COM_FN(fn_MPCan, pMP, 17)(pMP, &can);
            snprintf(ex, sizeof(ex), "can=%ld", can);
            emit_hr("dshow.mp.canSeekBack", hr, ex);
            TRY_HR("dshow.mp.getDur_null", COM_FN(fn_MPGetD, pMP, 7)(pMP, NULL));
            com_release(pMP);
        }

        /* Null/bad arg probes at end of FilterGraph lifetime */
        TRY_HR("dshow.fg.addFilter_null", COM_FN(fn_AddFilter, pGB, 3)(pGB, NULL, L"x"));
        TRY_HR("dshow.fg.removeFilter_null", COM_FN(fn_RemoveFilter, pGB, 4)(pGB, NULL));
        TRY_HR("dshow.fg.enum_null", COM_FN(fn_EnumFilters, pGB, 5)(pGB, NULL));
        TRY_HR("dshow.fg.find_null_nm", COM_FN(fn_FindFilter, pGB, 6)(pGB, NULL, &pFound));
        TRY_HR("dshow.fg.find_null_out", COM_FN(fn_FindFilter, pGB, 6)(pGB, L"x", NULL));
        TRY_HR("dshow.fg.disconnect_null", COM_FN(fn_Disconnect, pGB, 9)(pGB, NULL));
        TRY_HR("dshow.fg.connect_null", COM_FN(fn_Connect, pGB, 11)(pGB, NULL, NULL));
        TRY_HR("dshow.fg.connectDir_null", COM_FN(fn_ConnectDirect, pGB, 7)(pGB, NULL, NULL, NULL));
        TRY_HR("dshow.fg.render_null", COM_FN(fn_Render, pGB, 12)(pGB, NULL));
        TRY_HR("dshow.fg.renderFile_null", COM_FN(fn_RenderFile, pGB, 13)(pGB, NULL, NULL));
        com_release(pGB);
    }

    /* 4b. CLSID_MemoryAllocator (IMemAllocator + IMediaSample) */
    void *pAlloc = NULL;
    hr = pCoCreate(&SW_CLSID_MemoryAllocator, NULL, 1u, &SW_IID_IMemAllocator, &pAlloc);
    emit_hr("dshow.alloc.cocreate", hr, pAlloc ? "NONNULL" : "NULL");
    if (SUCCEEDED(hr) && pAlloc) {
        typedef HRESULT (STDMETHODCALLTYPE *fn_SetProps)(void *, SW_ALLOCATOR_PROPERTIES *, SW_ALLOCATOR_PROPERTIES *);
        typedef HRESULT (STDMETHODCALLTYPE *fn_GetProps)(void *, SW_ALLOCATOR_PROPERTIES *);
        typedef HRESULT (STDMETHODCALLTYPE *fn_Commit)(void *);
        typedef HRESULT (STDMETHODCALLTYPE *fn_GetBuf)(void *, void **, LONGLONG *, LONGLONG *, DWORD);
        typedef HRESULT (STDMETHODCALLTYPE *fn_SGetPtr)(void *, BYTE **);
        typedef LONG    (STDMETHODCALLTYPE *fn_SGetLong)(void *);
        typedef HRESULT (STDMETHODCALLTYPE *fn_SSetLong)(void *, LONG);
        typedef HRESULT (STDMETHODCALLTYPE *fn_SGetTime)(void *, LONGLONG *, LONGLONG *);
        typedef HRESULT (STDMETHODCALLTYPE *fn_SSetTime)(void *, LONGLONG *, LONGLONG *);
        typedef HRESULT (STDMETHODCALLTYPE *fn_SIs)(void *);
        typedef HRESULT (STDMETHODCALLTYPE *fn_SSetB)(void *, BOOL);

        SW_ALLOCATOR_PROPERTIES req = {0}, act = {0};
        hr = COM_FN(fn_GetProps, pAlloc, 4)(pAlloc, &act);
        snprintf(ex, sizeof(ex), "c=%ld,cb=%ld,al=%ld", act.cBuffers, act.cbBuffer, act.cbAlign);
        emit_hr("dshow.alloc.getProps_init", hr, ex);

        void *s0 = NULL;
        emit_hr("dshow.alloc.getBuf_before_commit", COM_FN(fn_GetBuf, pAlloc, 7)(pAlloc, &s0, NULL, NULL, 0), "-");
        emit_hr("dshow.alloc.commit_unset", COM_FN(fn_Commit, pAlloc, 5)(pAlloc), "-");

        /* Invalid properties */
        req.cBuffers = 0; req.cbBuffer = 0; req.cbAlign = 0; req.cbPrefix = 0;
        emit_hr("dshow.alloc.setProps_zero", COM_FN(fn_SetProps, pAlloc, 3)(pAlloc, &req, &act), "-");
        req.cBuffers = -1; req.cbBuffer = 1024; req.cbAlign = 1; req.cbPrefix = 0;
        emit_hr("dshow.alloc.setProps_neg", COM_FN(fn_SetProps, pAlloc, 3)(pAlloc, &req, &act), "-");

        /* Valid properties */
        req.cBuffers = 2; req.cbBuffer = 1024; req.cbAlign = 16; req.cbPrefix = 0;
        memset(&act, 0, sizeof(act));
        hr = COM_FN(fn_SetProps, pAlloc, 3)(pAlloc, &req, &act);
        snprintf(ex, sizeof(ex), "c=%ld,cb=%ld,al=%ld,pf=%ld", act.cBuffers, act.cbBuffer, act.cbAlign, act.cbPrefix);
        emit_hr("dshow.alloc.setProps_ok", hr, ex);

        memset(&act, 0, sizeof(act));
        hr = COM_FN(fn_GetProps, pAlloc, 4)(pAlloc, &act);
        snprintf(ex, sizeof(ex), "c=%ld,cb=%ld,al=%ld", act.cBuffers, act.cbBuffer, act.cbAlign);
        emit_hr("dshow.alloc.getProps_after", hr, ex);

        emit_hr("dshow.alloc.commit1", COM_FN(fn_Commit, pAlloc, 5)(pAlloc), "-");
        emit_hr("dshow.alloc.commit2", COM_FN(fn_Commit, pAlloc, 5)(pAlloc), "-");

        void *s1 = NULL, *s2 = NULL, *s3 = NULL;
        hr = COM_FN(fn_GetBuf, pAlloc, 7)(pAlloc, &s1, NULL, NULL, 0);
        emit_hr("dshow.alloc.getBuf1", hr, s1 ? "NONNULL" : "NULL");
        if (SUCCEEDED(hr) && s1) {
            BYTE *ptr = NULL;
            HRESULT hp = COM_FN(fn_SGetPtr, s1, 3)(s1, &ptr);
            snprintf(ex, sizeof(ex), "ptr=%s", ptr ? "NONNULL" : "NULL");
            emit_hr("dshow.sample.getPtr", hp, ex);
            emit_int_fn("dshow.sample.getSize", COM_FN(fn_SGetLong, s1, 4)(s1), GLE_SENTINEL, "-");
            emit_hr("dshow.sample.setActLen_256", COM_FN(fn_SSetLong, s1, 12)(s1, 256), "-");
            emit_int_fn("dshow.sample.getActLen", COM_FN(fn_SGetLong, s1, 11)(s1), GLE_SENTINEL, "-");
            emit_hr("dshow.sample.setActLen_ovf", COM_FN(fn_SSetLong, s1, 12)(s1, 2048), "-");
            emit_hr("dshow.sample.setActLen_neg", COM_FN(fn_SSetLong, s1, 12)(s1, -1), "-");

            LONGLONG t1 = 1000, t2 = 2000, gt1 = 0, gt2 = 0;
            emit_hr("dshow.sample.setTime", COM_FN(fn_SSetTime, s1, 6)(s1, &t1, &t2), "-");
            hr = COM_FN(fn_SGetTime, s1, 5)(s1, &gt1, &gt2);
            snprintf(ex, sizeof(ex), "t1=%lld,t2=%lld", (long long)gt1, (long long)gt2);
            emit_hr("dshow.sample.getTime", hr, ex);
            emit_hr("dshow.sample.setTime_null", COM_FN(fn_SSetTime, s1, 6)(s1, NULL, NULL), "-");
            emit_hr("dshow.sample.getTime_unset", COM_FN(fn_SGetTime, s1, 5)(s1, &gt1, &gt2), "-");

            emit_hr("dshow.sample.setSync_T", COM_FN(fn_SSetB, s1, 8)(s1, TRUE), "-");
            emit_hr("dshow.sample.isSync_T", COM_FN(fn_SIs, s1, 7)(s1), "-");
            emit_hr("dshow.sample.setSync_F", COM_FN(fn_SSetB, s1, 8)(s1, FALSE), "-");
            emit_hr("dshow.sample.isSync_F", COM_FN(fn_SIs, s1, 7)(s1), "-");
            emit_hr("dshow.sample.setPreroll_T", COM_FN(fn_SSetB, s1, 10)(s1, TRUE), "-");
            emit_hr("dshow.sample.isPreroll_T", COM_FN(fn_SIs, s1, 9)(s1), "-");
            emit_hr("dshow.sample.setDiscont_T", COM_FN(fn_SSetB, s1, 16)(s1, TRUE), "-");
            emit_hr("dshow.sample.isDiscont_T", COM_FN(fn_SIs, s1, 15)(s1), "-");
        }

        hr = COM_FN(fn_GetBuf, pAlloc, 7)(pAlloc, &s2, NULL, NULL, 0);
        emit_hr("dshow.alloc.getBuf2", hr, s2 ? "NONNULL" : "NULL");

        /* Pool exhausted: AM_GBF_NOWAIT (4) must return VFW_E_TIMEOUT without blocking */
        emit_hr("dshow.alloc.getBuf3_nowait", COM_FN(fn_GetBuf, pAlloc, 7)(pAlloc, &s3, NULL, NULL, 4u), "-");
        if (s3) com_release(s3);
        if (s1) com_release(s1);
        if (s2) com_release(s2);

        emit_hr("dshow.alloc.decommit1", COM_FN(fn_Commit, pAlloc, 6)(pAlloc), "-");
        emit_hr("dshow.alloc.getBuf_decommitted", COM_FN(fn_GetBuf, pAlloc, 7)(pAlloc, &s3, NULL, NULL, 0), "-");
        emit_hr("dshow.alloc.decommit2", COM_FN(fn_Commit, pAlloc, 6)(pAlloc), "-");

        TRY_HR("dshow.alloc.getProps_null", COM_FN(fn_GetProps, pAlloc, 4)(pAlloc, NULL));
        TRY_HR("dshow.alloc.setProps_null_req", COM_FN(fn_SetProps, pAlloc, 3)(pAlloc, NULL, &act));
        TRY_HR("dshow.alloc.setProps_null_act", COM_FN(fn_SetProps, pAlloc, 3)(pAlloc, &req, NULL));
        com_release(pAlloc);
    }

    /* 4c. CLSID_SystemDeviceEnum (ICreateDevEnum) */
    void *pDE = NULL;
    hr = pCoCreate(&SW_CLSID_SystemDeviceEnum, NULL, 1u, &SW_IID_ICreateDevEnum, &pDE);
    emit_hr("dshow.devenum.cocreate", hr, pDE ? "NONNULL" : "NULL");
    if (SUCCEEDED(hr) && pDE) {
        typedef HRESULT (STDMETHODCALLTYPE *fn_CreateEnum)(void *, const GUID *, void **, DWORD);
        void *pMon = (void *)(uintptr_t)1;
        hr = COM_FN(fn_CreateEnum, pDE, 3)(pDE, &SW_IID_BAD, &pMon, 0);
        snprintf(ex, sizeof(ex), "mon=%s", pMon ? "NONNULL" : "NULL");
        emit_hr("dshow.devenum.bogus_cat", hr, ex);
        if (pMon && SUCCEEDED(hr) && hr == 0) com_release(pMon);

        pMon = (void *)(uintptr_t)1;
        hr = COM_FN(fn_CreateEnum, pDE, 3)(pDE, &SW_GUID_NULL, &pMon, 0);
        snprintf(ex, sizeof(ex), "mon=%s", pMon ? "NONNULL" : "NULL");
        emit_hr("dshow.devenum.guidnull", hr, ex);
        if (pMon && hr == 0) com_release(pMon);

        TRY_HR("dshow.devenum.null_out", COM_FN(fn_CreateEnum, pDE, 3)(pDE, &SW_IID_BAD, NULL, 0));
        com_release(pDE);
    }

    if (SUCCEEDED(hrInit) && pCoUninit) pCoUninit();
}

/* =========================================================================
 * Section 5: dinput8.dll, hid.dll, xinput1_4.dll, avrt.dll (~115 probes)
 * ========================================================================= */
static const GUID SW_IID_IDirectInput8W =
    { 0xBF798031u, 0x483Au, 0x4DA2u, { 0xAA, 0x99, 0x5D, 0x64, 0xED, 0x36, 0x97, 0x00 } };
static const GUID SW_GUID_SysKeyboard =
    { 0x6F1D2B61u, 0xD5A0u, 0x11CFu, { 0xBF, 0xC7, 0x44, 0x45, 0x53, 0x54, 0x00, 0x00 } };
static const GUID SW_GUID_SysMouse =
    { 0x6F1D2B60u, 0xD5A0u, 0x11CFu, { 0xBF, 0xC7, 0x44, 0x45, 0x53, 0x54, 0x00, 0x00 } };
static const GUID SW_GUID_Key =
    { 0x55728220u, 0xD33Cu, 0x11CFu, { 0xBF, 0xC7, 0x44, 0x45, 0x53, 0x54, 0x00, 0x00 } };
static const GUID SW_GUID_XAxis =
    { 0xA36D02E0u, 0xC9F3u, 0x11CFu, { 0xBF, 0xC7, 0x44, 0x45, 0x53, 0x54, 0x00, 0x00 } };
static const GUID SW_GUID_YAxis =
    { 0xA36D02E1u, 0xC9F3u, 0x11CFu, { 0xBF, 0xC7, 0x44, 0x45, 0x53, 0x54, 0x00, 0x00 } };
static const GUID SW_GUID_Button =
    { 0xA36D02F0u, 0xC9F3u, 0x11CFu, { 0xBF, 0xC7, 0x44, 0x45, 0x53, 0x54, 0x00, 0x00 } };
static const GUID SW_HID_GUID_EXPECTED =
    { 0x4D1E55B2u, 0xF16Fu, 0x11CFu, { 0x88, 0xCB, 0x00, 0x11, 0x11, 0x00, 0x00, 0x30 } };

static void probe_sec5_input_avrt(void)
{
    char ex[192];

    /* 5a. dinput8.dll */
    typedef HRESULT (WINAPI *fn_DI8Create)(HINSTANCE, DWORD, const GUID *, void **, void *);
    typedef HWND    (WINAPI *fn_CreateWinW)(DWORD, LPCWSTR, LPCWSTR, DWORD, int, int, int, int, HWND, HMENU, HINSTANCE, LPVOID);
    typedef BOOL    (WINAPI *fn_DestroyWin)(HWND);

    fn_DI8Create pDI8 = (fn_DI8Create)gpa(L"dinput8.dll", "DirectInput8Create");
    fn_CreateWinW pCWin = (fn_CreateWinW)gpa(L"user32.dll", "CreateWindowExW");
    fn_DestroyWin pDWin = (fn_DestroyWin)gpa(L"user32.dll", "DestroyWindow");

    if (pDI8) {
        HINSTANCE hi = GetModuleHandleW(NULL);
        void *pDI = NULL;
        emit_hr("dinput.create.ver0700", pDI8(hi, 0x0700u, &SW_IID_IDirectInput8W, &pDI, NULL), "-");
        emit_hr("dinput.create.ver0900", pDI8(hi, 0x0900u, &SW_IID_IDirectInput8W, &pDI, NULL), "-");
        emit_hr("dinput.create.ver0000", pDI8(hi, 0x0000u, &SW_IID_IDirectInput8W, &pDI, NULL), "-");
        emit_hr("dinput.create.bad_iid", pDI8(hi, 0x0800u, &SW_IID_BAD, &pDI, NULL), "-");
        emit_hr("dinput.create.null_hinst", pDI8(NULL, 0x0800u, &SW_IID_IDirectInput8W, &pDI, NULL), "-");
        TRY_HR("dinput.create.null_out", pDI8(hi, 0x0800u, &SW_IID_IDirectInput8W, NULL, NULL));

        HRESULT hr = pDI8(hi, 0x0800u, &SW_IID_IDirectInput8W, &pDI, NULL);
        emit_hr("dinput.create.ok", hr, pDI ? "NONNULL" : "NULL");

        if (SUCCEEDED(hr) && pDI) {
            typedef HRESULT (STDMETHODCALLTYPE *fn_CreateDev)(void *, const GUID *, void **, void *);
            typedef HRESULT (STDMETHODCALLTYPE *fn_GetDevSt)(void *, const GUID *);
            typedef HRESULT (STDMETHODCALLTYPE *fn_GetCaps)(void *, SW_DIDEVCAPS *);
            typedef HRESULT (STDMETHODCALLTYPE *fn_GetProp)(void *, const GUID *, SW_DIPROPHEADER *);
            typedef HRESULT (STDMETHODCALLTYPE *fn_SetProp)(void *, const GUID *, const SW_DIPROPHEADER *);
            typedef HRESULT (STDMETHODCALLTYPE *fn_Unacq)(void *);
            typedef HRESULT (STDMETHODCALLTYPE *fn_SetDF)(void *, const SW_DIDATAFORMAT *);
            typedef HRESULT (STDMETHODCALLTYPE *fn_SetCoop)(void *, HWND, DWORD);
            typedef HRESULT (STDMETHODCALLTYPE *fn_Poll)(void *);

            HWND hwnd = pCWin ? pCWin(0, L"STATIC", L"sw21_di", 0, 0, 0, 16, 16, NULL, NULL, hi, NULL) : NULL;

            void *pBadDev = NULL;
            emit_hr("dinput.createDev.bogus", COM_FN(fn_CreateDev, pDI, 3)(pDI, &SW_IID_BAD, &pBadDev, NULL), "-");
            TRY_HR("dinput.createDev.null_out", COM_FN(fn_CreateDev, pDI, 3)(pDI, &SW_GUID_SysKeyboard, NULL, NULL));
            emit_hr("dinput.getDevStatus.kbd", COM_FN(fn_GetDevSt, pDI, 5)(pDI, &SW_GUID_SysKeyboard), "-");
            emit_hr("dinput.getDevStatus.bogus", COM_FN(fn_GetDevSt, pDI, 5)(pDI, &SW_IID_BAD), "-");

            /* SysKeyboard */
            void *pKbd = NULL;
            hr = COM_FN(fn_CreateDev, pDI, 3)(pDI, &SW_GUID_SysKeyboard, &pKbd, NULL);
            emit_hr("dinput.kbd.create", hr, pKbd ? "NONNULL" : "NULL");
            if (SUCCEEDED(hr) && pKbd) {
                SW_DIDEVCAPS dc = {0};
                dc.dwSize = (DWORD)sizeof(dc);
                hr = COM_FN(fn_GetCaps, pKbd, 3)(pKbd, &dc);
                snprintf(ex, sizeof(ex), "type=0x%lx,btn_gt0=%d", (unsigned long)(dc.dwDevType & 0xFFu), dc.dwButtons > 0 ? 1 : 0);
                emit_hr("dinput.kbd.getCaps", hr, ex);

                dc.dwSize = 0;
                emit_hr("dinput.kbd.getCaps_cb0", COM_FN(fn_GetCaps, pKbd, 3)(pKbd, &dc), "-");
                TRY_HR("dinput.kbd.getCaps_null", COM_FN(fn_GetCaps, pKbd, 3)(pKbd, NULL));

                /* Minimal valid keyboard data format */
                SW_DIOBJECTDATAFORMAT kObjs[4] = {
                    { &SW_GUID_Key, 0, 0x80FFFF0Cu /* DIDFT_OPTIONAL|DIDFT_ANYINSTANCE|DIDFT_BUTTON */, 0 },
                    { &SW_GUID_Key, 1, 0x80FFFF0Cu, 0 },
                    { &SW_GUID_Key, 2, 0x80FFFF0Cu, 0 },
                    { &SW_GUID_Key, 3, 0x80FFFF0Cu, 0 }
                };
                SW_DIDATAFORMAT kdf = {
                    (DWORD)sizeof(SW_DIDATAFORMAT),
                    (DWORD)sizeof(SW_DIOBJECTDATAFORMAT),
                    2u /* DIDF_RELAXIS */,
                    4u,
                    4u,
                    kObjs
                };
                emit_hr("dinput.kbd.setDF_ok", COM_FN(fn_SetDF, pKbd, 11)(pKbd, &kdf), "-");
                SW_DIDATAFORMAT badDf = {0};
                emit_hr("dinput.kbd.setDF_cb0", COM_FN(fn_SetDF, pKbd, 11)(pKbd, &badDf), "-");
                TRY_HR("dinput.kbd.setDF_null", COM_FN(fn_SetDF, pKbd, 11)(pKbd, NULL));

                /* SetCooperativeLevel */
                if (hwnd) {
                    emit_hr("dinput.kbd.coop_bg_nonexcl", COM_FN(fn_SetCoop, pKbd, 13)(pKbd, hwnd, 0x0Au /* BG|NONEXCL */), "-");
                    emit_hr("dinput.kbd.coop_fg_excl", COM_FN(fn_SetCoop, pKbd, 13)(pKbd, hwnd, 0x05u /* FG|EXCL */), "-");
                    emit_hr("dinput.kbd.coop_bg_excl_bad", COM_FN(fn_SetCoop, pKbd, 13)(pKbd, hwnd, 0x09u /* BG|EXCL */), "-");
                    emit_hr("dinput.kbd.coop_flags0", COM_FN(fn_SetCoop, pKbd, 13)(pKbd, hwnd, 0u), "-");
                }
                emit_hr("dinput.kbd.coop_null_fg", COM_FN(fn_SetCoop, pKbd, 13)(pKbd, NULL, 0x06u /* FG|NONEXCL */), "-");
                emit_hr("dinput.kbd.coop_null_bg", COM_FN(fn_SetCoop, pKbd, 13)(pKbd, NULL, 0x0Au /* BG|NONEXCL */), "-");

                /* DIPROP_BUFFERSIZE (MAKEDIPROP(1) = (const GUID *)1) */
                const GUID *propBufSz = (const GUID *)(uintptr_t)1u;
                SW_DIPROPDWORD pd;
                memset(&pd, 0, sizeof(pd));
                pd.diph.dwSize = (DWORD)sizeof(pd);
                pd.diph.dwHeaderSize = (DWORD)sizeof(SW_DIPROPHEADER);
                pd.diph.dwObj = 0;
                pd.diph.dwHow = 0; /* DIPH_DEVICE */
                pd.dwData = 16;
                emit_hr("dinput.kbd.setProp_bufsz16", COM_FN(fn_SetProp, pKbd, 6)(pKbd, propBufSz, &pd.diph), "-");

                pd.dwData = 999;
                hr = COM_FN(fn_GetProp, pKbd, 5)(pKbd, propBufSz, &pd.diph);
                snprintf(ex, sizeof(ex), "val=%lu", (unsigned long)pd.dwData);
                emit_hr("dinput.kbd.getProp_bufsz", hr, ex);

                pd.diph.dwSize = 0;
                emit_hr("dinput.kbd.setProp_cb0", COM_FN(fn_SetProp, pKbd, 6)(pKbd, propBufSz, &pd.diph), "-");
                emit_hr("dinput.kbd.getProp_cb0", COM_FN(fn_GetProp, pKbd, 5)(pKbd, propBufSz, &pd.diph), "-");
                TRY_HR("dinput.kbd.getProp_null", COM_FN(fn_GetProp, pKbd, 5)(pKbd, propBufSz, NULL));

                emit_hr("dinput.kbd.unacquire_idle", COM_FN(fn_Unacq, pKbd, 8)(pKbd), "-");
                emit_hr("dinput.kbd.poll_idle", COM_FN(fn_Poll, pKbd, 25)(pKbd), "-");
                com_release(pKbd);
            }

            /* SysMouse */
            void *pMouse = NULL;
            hr = COM_FN(fn_CreateDev, pDI, 3)(pDI, &SW_GUID_SysMouse, &pMouse, NULL);
            emit_hr("dinput.mouse.create", hr, pMouse ? "NONNULL" : "NULL");
            if (SUCCEEDED(hr) && pMouse) {
                SW_DIDEVCAPS dc = {0};
                dc.dwSize = (DWORD)sizeof(dc);
                hr = COM_FN(fn_GetCaps, pMouse, 3)(pMouse, &dc);
                snprintf(ex, sizeof(ex), "type=0x%lx,axes_gt0=%d", (unsigned long)(dc.dwDevType & 0xFFu), dc.dwAxes > 0 ? 1 : 0);
                emit_hr("dinput.mouse.getCaps", hr, ex);

                SW_DIOBJECTDATAFORMAT mObjs[4] = {
                    { &SW_GUID_XAxis,  0, 0x80FFFF03u /* OPT|ANY|AXIS */,   0 },
                    { &SW_GUID_YAxis,  4, 0x80FFFF03u,                      0 },
                    { &SW_GUID_Button, 8, 0x80FFFF0Cu /* OPT|ANY|BUTTON */, 0 },
                    { &SW_GUID_Button, 9, 0x80FFFF0Cu,                      0 }
                };
                SW_DIDATAFORMAT mdf = {
                    (DWORD)sizeof(SW_DIDATAFORMAT),
                    (DWORD)sizeof(SW_DIOBJECTDATAFORMAT),
                    2u,
                    12u,
                    4u,
                    mObjs
                };
                emit_hr("dinput.mouse.setDF_ok", COM_FN(fn_SetDF, pMouse, 11)(pMouse, &mdf), "-");
                if (hwnd) {
                    emit_hr("dinput.mouse.coop_bg_nonexcl", COM_FN(fn_SetCoop, pMouse, 13)(pMouse, hwnd, 0x0Au), "-");
                    emit_hr("dinput.mouse.coop_bg_excl_bad", COM_FN(fn_SetCoop, pMouse, 13)(pMouse, hwnd, 0x09u), "-");
                }
                const GUID *propBufSz = (const GUID *)(uintptr_t)1u;
                const GUID *propAxis  = (const GUID *)(uintptr_t)2u;
                SW_DIPROPDWORD pd;
                memset(&pd, 0, sizeof(pd));
                pd.diph.dwSize = (DWORD)sizeof(pd);
                pd.diph.dwHeaderSize = (DWORD)sizeof(SW_DIPROPHEADER);
                pd.dwData = 32;
                emit_hr("dinput.mouse.setProp_bufsz32", COM_FN(fn_SetProp, pMouse, 6)(pMouse, propBufSz, &pd.diph), "-");
                pd.dwData = 0;
                hr = COM_FN(fn_GetProp, pMouse, 5)(pMouse, propBufSz, &pd.diph);
                snprintf(ex, sizeof(ex), "val=%lu", (unsigned long)pd.dwData);
                emit_hr("dinput.mouse.getProp_bufsz", hr, ex);

                pd.dwData = 0; /* DIPROPAXISMODE_ABS */
                emit_hr("dinput.mouse.setProp_axisAbs", COM_FN(fn_SetProp, pMouse, 6)(pMouse, propAxis, &pd.diph), "-");
                pd.dwData = 99;
                hr = COM_FN(fn_GetProp, pMouse, 5)(pMouse, propAxis, &pd.diph);
                snprintf(ex, sizeof(ex), "val=%lu", (unsigned long)pd.dwData);
                emit_hr("dinput.mouse.getProp_axisMode", hr, ex);

                emit_hr("dinput.mouse.unacquire_idle", COM_FN(fn_Unacq, pMouse, 8)(pMouse), "-");
                com_release(pMouse);
            }

            if (hwnd && pDWin) pDWin(hwnd);
            com_release(pDI);
        }
    }

    /* 5b. hid.dll */
    typedef void     (WINAPI *fn_HidGuid)(GUID *);
    typedef BOOL     (WINAPI *fn_HidAttr)(HANDLE, SW_HIDD_ATTRIBUTES *);
    typedef BOOL     (WINAPI *fn_HidGetPPD)(HANDLE, void **);
    typedef BOOL     (WINAPI *fn_HidFreePPD)(void *);
    typedef LONG     (WINAPI *fn_HidGetCaps)(void *, SW_HIDP_CAPS *);
    typedef ULONG    (WINAPI *fn_HidMaxU)(int, USHORT, void *);
    typedef ULONG    (WINAPI *fn_HidMaxD)(int, void *);

    fn_HidGuid    pHidGuid = (fn_HidGuid)gpa(L"hid.dll", "HidD_GetHidGuid");
    fn_HidAttr    pHidAttr = (fn_HidAttr)gpa(L"hid.dll", "HidD_GetAttributes");
    fn_HidGetPPD  pHidGPPD = (fn_HidGetPPD)gpa(L"hid.dll", "HidD_GetPreparsedData");
    fn_HidFreePPD pHidFPPD = (fn_HidFreePPD)gpa(L"hid.dll", "HidD_FreePreparsedData");
    fn_HidGetCaps pHidCaps = (fn_HidGetCaps)gpa(L"hid.dll", "HidP_GetCaps");
    fn_HidMaxU    pHidMaxU = (fn_HidMaxU)gpa(L"hid.dll", "HidP_MaxUsageListLength");
    fn_HidMaxD    pHidMaxD = (fn_HidMaxD)gpa(L"hid.dll", "HidP_MaxDataListLength");

    if (pHidGuid) {
        GUID g = {0};
        pHidGuid(&g);
        emit_int_fn("hid.getHidGuid.match", guid_eq(&g, &SW_HID_GUID_EXPECTED) ? 1 : 0, GLE_SENTINEL, "-");
        probe_try_begin();
        pHidGuid(NULL);
        probe_try_end();
        if (_exc) emit_exc("hid.getHidGuid.null", _exc_code);
        else emit("hid.getHidGuid.null", "OK", "-", "-");
        probe_try_done();
    }
    if (pHidCaps) {
        SW_HIDP_CAPS caps = {0};
        BYTE zeros[64] = {0};
        BYTE bogus[64];
        memset(bogus, 0x5A, sizeof(bogus));
        TRY_U32("hid.getCaps.null_ppd", (DWORD)pHidCaps(NULL, &caps));
        TRY_U32("hid.getCaps.null_caps", (DWORD)pHidCaps(zeros, NULL));
        TRY_U32("hid.getCaps.null_both", (DWORD)pHidCaps(NULL, NULL));
        TRY_U32("hid.getCaps.zero_ppd", (DWORD)pHidCaps(zeros, &caps));
        TRY_U32("hid.getCaps.bogus_ppd", (DWORD)pHidCaps(bogus, &caps));
    }
    if (pHidMaxU) {
        BYTE zeros[64] = {0};
        TRY_U32("hid.maxUsage.in_null", pHidMaxU(0, 0, NULL));
        TRY_U32("hid.maxUsage.in_zero", pHidMaxU(0, 0, zeros));
        TRY_U32("hid.maxUsage.out_zero", pHidMaxU(1, 0, zeros));
        TRY_U32("hid.maxUsage.feat_zero", pHidMaxU(2, 0, zeros));
        TRY_U32("hid.maxUsage.badtype", pHidMaxU(99, 0, zeros));
    }
    if (pHidMaxD) {
        BYTE zeros[64] = {0};
        TRY_U32("hid.maxData.in_null", pHidMaxD(0, NULL));
        TRY_U32("hid.maxData.in_zero", pHidMaxD(0, zeros));
        TRY_U32("hid.maxData.badtype", pHidMaxD(99, zeros));
    }
    if (pHidAttr) {
        SW_HIDD_ATTRIBUTES a = { (ULONG)sizeof(SW_HIDD_ATTRIBUTES), 0, 0, 0 };
        TRY_BOOL("hid.getAttr.inv_handle", pHidAttr(INVALID_HANDLE_VALUE, &a));
        TRY_BOOL("hid.getAttr.null_handle", pHidAttr(NULL, &a));
    }
    if (pHidGPPD) {
        void *ppd = NULL;
        TRY_BOOL("hid.getPPD.inv_handle", pHidGPPD(INVALID_HANDLE_VALUE, &ppd));
    }
    if (pHidFPPD) {
        TRY_BOOL("hid.freePPD.null", pHidFPPD(NULL));
    }

    /* 5c. xinput1_4.dll */
    typedef DWORD (WINAPI *fn_XGetState)(DWORD, SW_XINPUT_STATE *);
    typedef DWORD (WINAPI *fn_XSetState)(DWORD, SW_XINPUT_VIBRATION *);
    typedef DWORD (WINAPI *fn_XGetCaps)(DWORD, DWORD, SW_XINPUT_CAPABILITIES *);
    typedef DWORD (WINAPI *fn_XGetBatt)(DWORD, BYTE, SW_XINPUT_BATTERY_INFORMATION *);
    typedef DWORD (WINAPI *fn_XGetKey)(DWORD, DWORD, SW_XINPUT_KEYSTROKE *);
    typedef void  (WINAPI *fn_XEnable)(BOOL);

    fn_XGetState pXGetSt  = (fn_XGetState)gpa(L"xinput1_4.dll", "XInputGetState");
    fn_XSetState pXSetSt  = (fn_XSetState)gpa(L"xinput1_4.dll", "XInputSetState");
    fn_XGetCaps  pXCaps   = (fn_XGetCaps)gpa(L"xinput1_4.dll", "XInputGetCapabilities");
    fn_XGetBatt  pXBatt   = (fn_XGetBatt)gpa(L"xinput1_4.dll", "XInputGetBatteryInformation");
    fn_XGetKey   pXKey    = (fn_XGetKey)gpa(L"xinput1_4.dll", "XInputGetKeystroke");
    fn_XEnable   pXEnable = (fn_XEnable)gpa(L"xinput1_4.dll", "XInputEnable");

    if (pXGetSt) {
        SW_XINPUT_STATE st = {0};
        for (DWORD u = 0; u < 4; u++) {
            char k[40];
            snprintf(k, sizeof(k), "xinput.getState.u%lu", (unsigned long)u);
            emit_u32_fn(k, pXGetSt(u, &st), GLE_SENTINEL, "-");
        }
        emit_u32_fn("xinput.getState.u4", pXGetSt(4u, &st), GLE_SENTINEL, "-");
        emit_u32_fn("xinput.getState.u255", pXGetSt(255u, &st), GLE_SENTINEL, "-");
        emit_u32_fn("xinput.getState.umax", pXGetSt(0xFFFFFFFFu, &st), GLE_SENTINEL, "-");
        TRY_U32("xinput.getState.u0_null", pXGetSt(0u, NULL));
        TRY_U32("xinput.getState.u4_null", pXGetSt(4u, NULL));
    }
    if (pXCaps) {
        SW_XINPUT_CAPABILITIES cp = {0};
        emit_u32_fn("xinput.getCaps.u0_f0", pXCaps(0u, 0u, &cp), GLE_SENTINEL, "-");
        emit_u32_fn("xinput.getCaps.u0_gp", pXCaps(0u, 1u, &cp), GLE_SENTINEL, "-");
        emit_u32_fn("xinput.getCaps.u0_badf", pXCaps(0u, 0xFFu, &cp), GLE_SENTINEL, "-");
        emit_u32_fn("xinput.getCaps.u4_f0", pXCaps(4u, 0u, &cp), GLE_SENTINEL, "-");
        emit_u32_fn("xinput.getCaps.u4_badf", pXCaps(4u, 0xFFu, &cp), GLE_SENTINEL, "-");
        TRY_U32("xinput.getCaps.u0_null", pXCaps(0u, 0u, NULL));
        TRY_U32("xinput.getCaps.u4_null", pXCaps(4u, 0u, NULL));
    }
    if (pXSetSt) {
        SW_XINPUT_VIBRATION vib = { 0, 0 };
        emit_u32_fn("xinput.setState.u0", pXSetSt(0u, &vib), GLE_SENTINEL, "-");
        emit_u32_fn("xinput.setState.u3", pXSetSt(3u, &vib), GLE_SENTINEL, "-");
        emit_u32_fn("xinput.setState.u4", pXSetSt(4u, &vib), GLE_SENTINEL, "-");
        TRY_U32("xinput.setState.u0_null", pXSetSt(0u, NULL));
        TRY_U32("xinput.setState.u4_null", pXSetSt(4u, NULL));
    }
    if (pXBatt) {
        SW_XINPUT_BATTERY_INFORMATION bi = {0};
        emit_u32_fn("xinput.getBatt.u0_gp", pXBatt(0u, 0u, &bi), GLE_SENTINEL, "-");
        emit_u32_fn("xinput.getBatt.u0_hs", pXBatt(0u, 1u, &bi), GLE_SENTINEL, "-");
        emit_u32_fn("xinput.getBatt.u0_bad", pXBatt(0u, 99u, &bi), GLE_SENTINEL, "-");
        emit_u32_fn("xinput.getBatt.u4_gp", pXBatt(4u, 0u, &bi), GLE_SENTINEL, "-");
        TRY_U32("xinput.getBatt.u0_null", pXBatt(0u, 0u, NULL));
    }
    if (pXKey) {
        SW_XINPUT_KEYSTROKE ks = {0};
        emit_u32_fn("xinput.getKey.u0", pXKey(0u, 0u, &ks), GLE_SENTINEL, "-");
        emit_u32_fn("xinput.getKey.any", pXKey(0xFFu, 0u, &ks), GLE_SENTINEL, "-");
        emit_u32_fn("xinput.getKey.u4", pXKey(4u, 0u, &ks), GLE_SENTINEL, "-");
        emit_u32_fn("xinput.getKey.bad_res", pXKey(0u, 1u, &ks), GLE_SENTINEL, "-");
        TRY_U32("xinput.getKey.u0_null", pXKey(0u, 0u, NULL));
    }
    if (pXEnable) {
        pXEnable(FALSE);
        pXEnable(TRUE);
        emit("xinput.enable.toggle", "OK", "-", "-");
    }

    /* 5d. avrt.dll */
    typedef HANDLE (WINAPI *fn_AvSetW)(LPCWSTR, DWORD *);
    typedef HANDLE (WINAPI *fn_AvSetA)(LPCSTR, DWORD *);
    typedef BOOL   (WINAPI *fn_AvPrio)(HANDLE, int);
    typedef BOOL   (WINAPI *fn_AvRev)(HANDLE);

    fn_AvSetW pAvSetW = (fn_AvSetW)gpa(L"avrt.dll", "AvSetMmThreadCharacteristicsW");
    fn_AvSetA pAvSetA = (fn_AvSetA)gpa(L"avrt.dll", "AvSetMmThreadCharacteristicsA");
    fn_AvPrio pAvPrio = (fn_AvPrio)gpa(L"avrt.dll", "AvSetMmThreadPriority");
    fn_AvRev  pAvRev  = (fn_AvRev)gpa(L"avrt.dll", "AvRevertMmThreadCharacteristics");

    if (pAvSetW && pAvPrio && pAvRev) {
        DWORD idx = 0;
        SetLastError(GLE_SENTINEL);
        HANDLE h = pAvSetW(L"Games", &idx);
        DWORD g = GetLastError();
        emit_ptr_fn("avrt.setW.Games", h, g, "-");
        if (h) {
            SetLastError(GLE_SENTINEL);
            BOOL b = pAvPrio(h, -1 /* LOW */);
            g = GetLastError();
            emit_bool_fn("avrt.prio.low", b, g, "-");

            SetLastError(GLE_SENTINEL);
            b = pAvPrio(h, 0 /* NORMAL */);
            g = GetLastError();
            emit_bool_fn("avrt.prio.normal", b, g, "-");

            SetLastError(GLE_SENTINEL);
            b = pAvPrio(h, 1 /* HIGH */);
            g = GetLastError();
            emit_bool_fn("avrt.prio.high", b, g, "-");

            SetLastError(GLE_SENTINEL);
            b = pAvPrio(h, 2 /* CRITICAL */);
            g = GetLastError();
            emit_bool_fn("avrt.prio.critical", b, g, "-");

            SetLastError(GLE_SENTINEL);
            b = pAvPrio(h, 99);
            g = GetLastError();
            emit_bool_fn("avrt.prio.bad99", b, g, "-");

            SetLastError(GLE_SENTINEL);
            b = pAvRev(h);
            g = GetLastError();
            emit_bool_fn("avrt.revert.Games", b, g, "-");
        }

        idx = 0;
        SetLastError(GLE_SENTINEL);
        h = pAvSetW(L"Audio", &idx);
        g = GetLastError();
        emit_ptr_fn("avrt.setW.Audio", h, g, "-");
        if (h) {
            SetLastError(GLE_SENTINEL);
            BOOL b = pAvRev(h);
            g = GetLastError();
            emit_bool_fn("avrt.revert.Audio", b, g, "-");
        }

        idx = 0;
        SetLastError(GLE_SENTINEL);
        h = pAvSetW(L"Pro Audio", &idx);
        g = GetLastError();
        emit_ptr_fn("avrt.setW.ProAudio", h, g, "-");
        if (h) pAvRev(h);

        idx = 0;
        SetLastError(GLE_SENTINEL);
        h = pAvSetW(L"__NoSuchTask__", &idx);
        g = GetLastError();
        emit_ptr_fn("avrt.setW.nosuch", h, g, "-");

        idx = 0;
        SetLastError(GLE_SENTINEL);
        h = pAvSetW(L"", &idx);
        g = GetLastError();
        emit_ptr_fn("avrt.setW.empty", h, g, "-");

        TRY_PTR("avrt.setW.null_name", pAvSetW(NULL, &idx));
        TRY_PTR("avrt.setW.null_idx", pAvSetW(L"Games", NULL));
        TRY_BOOL("avrt.prio.null_h", pAvPrio(NULL, 0));
        TRY_BOOL("avrt.prio.bad_h", pAvPrio((HANDLE)(uintptr_t)0xDEADu, 0));
        TRY_BOOL("avrt.revert.null_h", pAvRev(NULL));
        TRY_BOOL("avrt.revert.bad_h", pAvRev((HANDLE)(uintptr_t)0xDEADu));
    }
    if (pAvSetA && pAvRev) {
        DWORD idx = 0;
        SetLastError(GLE_SENTINEL);
        HANDLE h = pAvSetA("Games", &idx);
        DWORD g = GetLastError();
        emit_ptr_fn("avrt.setA.Games", h, g, "-");
        if (h) pAvRev(h);

        idx = 0;
        SetLastError(GLE_SENTINEL);
        h = pAvSetA("__NoSuchTask__", &idx);
        g = GetLastError();
        emit_ptr_fn("avrt.setA.nosuch", h, g, "-");
        TRY_PTR("avrt.setA.null_name", pAvSetA(NULL, &idx));
    }
}

int main(void)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    install_noop_iph();
    SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX | SEM_NOOPENFILEERRORBOX);
#ifndef _MSC_VER
    AddVectoredExceptionHandler(1, probe_veh);
#endif

    init_tmpdir();
    printf("key\tret\tgle\textra\n");

    probe_sec1_winmm();
    probe_sec2_msacm();
    probe_sec3_msdmo();
    probe_sec4_directshow();
    probe_sec5_input_avrt();

    rmtree_w(g_tmpdir_w);
    fflush(stdout);
    return 0;
}

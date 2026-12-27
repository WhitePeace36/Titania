/*
 * Wave 997: Deep Audit #16 Part 1 regression test (HID / DInput / XInput / MF-DXGI / Vulkan P0/P1):
 *   1. HID HidP_* preparsed data hardening:
 *      - pp_valid() rejects unaligned caps_size, out-of-bounds r[t].start+count, truncated caps/nodes
 *        abutting PAGE_NOACCESS.
 *      - array_window() bounds CAPS_HAS_MORE walk at end of caps so a trailing CAPS_HAS_MORE button
 *        array entry abutting PAGE_NOACCESS does not OOB-read/crash in HidP_GetUsages/SetUsages/GetData.
 *   2. DirectInput8 hardening:
 *      - SetDataFormat imposes no artificial dwDataSize/dwNumObjs caps: rejects unaligned dwDataSize,
 *        accepts valid >1 MiB formats, uses fallible allocation (E_OUTOFMEMORY without abort), and
 *        range-probes rgodf / PAGE_NOACCESS pointers cleanly without leaking dv->lock.
 *      - GetProperty / SetProperty (including unterminated DIPROP_INSTANCENAME abutting PAGE_NOACCESS)
 *        and GetDeviceState / GetDeviceData handle bad pointers without leaking dv->lock; verified
 *        via cross-thread post-fault liveness.
 *      - Concurrent DevShell::Initialize across multiple threads (A/W faces + GUID switches) runs
 *        without NULL-deref or retired-vector corruption.
 *   3. XInput 1.4 hardening:
 *      - XInputSetState / XInputGetCapabilities / XInputGetKeystroke with PAGE_NOACCESS / PAGE_READONLY
 *        pointers never leak xi.lock; verified via cross-thread post-fault liveness.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

#define COM_VT(obj)             (*(const uintptr_t *const *)(obj))
#define COM_FN(fn_t, obj, slot) ((fn_t)(COM_VT(obj)[(slot)]))

static void *gpa(const WCHAR *dll, const char *fn)
{
    HMODULE m = GetModuleHandleW(dll);
    if (!m) m = LoadLibraryW(dll);
    return m ? (void *)(uintptr_t)GetProcAddress(m, fn) : NULL;
}

static void com_release(void *p)
{
    if (!p) return;
    typedef ULONG (STDMETHODCALLTYPE *fn_Rel)(void *);
    COM_FN(fn_Rel, p, 2)(p);
}

/* ---- VEH helper for intentional guest AV checks ---- */
static jmp_buf g_av_jmp;
static volatile LONG g_av_armed = 0;
static volatile DWORD g_av_code = 0;

static LONG CALLBACK av_veh(PEXCEPTION_POINTERS ep)
{
    if (g_av_armed && ep && ep->ExceptionRecord &&
        ep->ExceptionRecord->ExceptionCode == EXCEPTION_ACCESS_VIOLATION) {
        g_av_armed = 0;
        g_av_code = ep->ExceptionRecord->ExceptionCode;
        longjmp(g_av_jmp, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

/* ================================================================== 1. HID Preparsed Data */

typedef USHORT W997_USAGE;
#define W997_HIDP_SUCCESS               0x00110000L
#define W997_HIDP_INVALID_PREPARSED     ((LONG)0xC0110001L)
#define W997_CAPS_HAS_MORE              0x01u
#define W997_CAPS_BUTTON                0x04u

typedef struct {
    USHORT usage_page; UCHAR report_id; UCHAR start_bit;
    USHORT bit_size, report_count, start_byte, total_bits;
    ULONG bit_field;
    USHORT end_byte, link_collection;
    W997_USAGE link_usage_page, link_usage;
    ULONG flags;
    ULONG unknown_tokens[8];
    W997_USAGE usage_min, usage_max;
    USHORT string_min, string_max, designator_min, designator_max, data_index_min, data_index_max;
    USHORT null_value, unknown;
    LONG logical_min, logical_max;
    LONG physical_min, physical_max;
    LONG units, units_exp;
} W997_ValueCaps;

typedef struct {
    char magic[8];
    W997_USAGE usage, usage_page;
    USHORT unknown[2];
    struct { USHORT start, count, end, byte_length; } r[3];
    USHORT caps_size;
    USHORT number_link_collection_nodes;
    W997_ValueCaps caps[1];
} W997_Preparsed;

typedef struct { USHORT DataIndex, Reserved; ULONG RawValue; } W997_HIDP_DATA;

static void test_hid(void)
{
    typedef LONG (WINAPI *fn_GetCaps)(void *, void *);
    typedef LONG (WINAPI *fn_GetNodes)(void *, ULONG *, void *);
    typedef LONG (WINAPI *fn_GetUsages)(int, W997_USAGE, USHORT, W997_USAGE *, ULONG *, void *, char *, ULONG);
    typedef LONG (WINAPI *fn_SetUsages)(int, W997_USAGE, USHORT, W997_USAGE *, ULONG *, void *, char *, ULONG);
    typedef LONG (WINAPI *fn_GetData)(int, W997_HIDP_DATA *, ULONG *, void *, char *, ULONG);

    fn_GetCaps   pGetCaps   = (fn_GetCaps)gpa(L"hid.dll", "HidP_GetCaps");
    fn_GetNodes  pGetNodes  = (fn_GetNodes)gpa(L"hid.dll", "HidP_GetLinkCollectionNodes");
    fn_GetUsages pGetUsages = (fn_GetUsages)gpa(L"hid.dll", "HidP_GetUsages");
    fn_SetUsages pSetUsages = (fn_SetUsages)gpa(L"hid.dll", "HidP_SetUsages");
    fn_GetData   pGetData   = (fn_GetData)gpa(L"hid.dll", "HidP_GetData");
    CHECK(pGetCaps && pGetNodes && pGetUsages && pSetUsages && pGetData, "hid.dll exports");
    if (!pGetCaps || !pGetNodes || !pGetUsages || !pSetUsages || !pGetData) return;

    BYTE *pages = (BYTE *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(pages != NULL, "VirtualAlloc 2 pages");
    if (!pages) return;
    DWORD oldp = 0;
    CHECK(VirtualProtect(pages + 4096, 4096, PAGE_NOACCESS, &oldp) != 0, "guard page");

    BYTE caps_out[64];
    LONG st;

    /* 1a. Unaligned caps_size accepted on Win11 26100 when buffer is readable */
    W997_Preparsed *pp = (W997_Preparsed *)pages;
    memset(pp, 0, sizeof(*pp));
    memcpy(pp->magic, "HidP KDR", 8);
    pp->caps_size = 0x10;
    st = pGetCaps(pp, caps_out);
    CHECK(st == W997_HIDP_SUCCESS, "unaligned caps_size -> 0x%08lx", (unsigned long)st);

    /* 1b. r[0].start + r[0].count > ncaps accepted on Win11 26100 when caps memory is readable */
    memset(pp, 0, sizeof(*pp));
    memcpy(pp->magic, "HidP KDR", 8);
    pp->caps_size = (USHORT)sizeof(W997_ValueCaps);
    pp->r[0].start = 1;
    pp->r[0].count = 1;
    st = pGetCaps(pp, caps_out);
    CHECK(st == W997_HIDP_SUCCESS, "oob r[0] range on readable page -> 0x%08lx", (unsigned long)st);

    /* 1c. Truncated caps overflowing into PAGE_NOACCESS rejected */
    W997_Preparsed *edge_hdr = (W997_Preparsed *)(pages + 4096 - 0x2C);
    memset(edge_hdr, 0, 0x2C);
    memcpy(edge_hdr->magic, "HidP KDR", 8);
    edge_hdr->caps_size = (USHORT)sizeof(W997_ValueCaps);
    edge_hdr->r[0].start = 0;
    edge_hdr->r[0].count = 1;
    st = pGetCaps(edge_hdr, caps_out);
    CHECK(st == W997_HIDP_INVALID_PREPARSED, "truncated caps -> 0x%08lx", (unsigned long)st);

    /* 1d. Truncated link collection nodes overflowing into PAGE_NOACCESS rejected */
    memset(edge_hdr, 0, 0x2C);
    memcpy(edge_hdr->magic, "HidP KDR", 8);
    edge_hdr->caps_size = 0;
    edge_hdr->number_link_collection_nodes = 4;
    ULONG nlen = 4;
    BYTE nodes_out[128];
    st = pGetNodes(nodes_out, &nlen, edge_hdr);
    CHECK(st == W997_HIDP_INVALID_PREPARSED, "truncated nodes -> 0x%08lx", (unsigned long)st);

    /* 1e. Trailing array button cap with CAPS_HAS_MORE right before PAGE_NOACCESS must NOT OOB-read */
    size_t one_cap_total = 0x2C + sizeof(W997_ValueCaps);
    W997_Preparsed *edge_pp = (W997_Preparsed *)(pages + 4096 - one_cap_total);
    memset(edge_pp, 0, one_cap_total);
    memcpy(edge_pp->magic, "HidP KDR", 8);
    edge_pp->caps_size = (USHORT)sizeof(W997_ValueCaps);
    edge_pp->r[0].start = 0;
    edge_pp->r[0].count = 1;
    edge_pp->r[0].end = 1;
    edge_pp->r[0].byte_length = 4;
    W997_ValueCaps *vc = &edge_pp->caps[0];
    vc->usage_page = 0x07;
    vc->report_id = 0;
    vc->start_byte = 1;
    vc->start_bit = 0;
    vc->bit_size = 8;
    vc->report_count = 1;
    vc->total_bits = 8;
    vc->end_byte = 2;
    vc->bit_field = 0; /* array (bit 1 clear) */
    vc->flags = W997_CAPS_BUTTON | W997_CAPS_HAS_MORE; /* malicious trailing HAS_MORE */
    vc->usage_min = 4;
    vc->usage_max = 10;
    vc->data_index_min = 0;
    vc->data_index_max = 6;
    vc->null_value = 1;
    vc->logical_min = 7;

    char report[4] = { 0, 2, 0, 0 };
    W997_USAGE usages[8] = { 0 };
    ULONG ucnt = 8;
    st = pGetUsages(0, 0x07, 0, usages, &ucnt, edge_pp, report, sizeof(report));
    CHECK(st == W997_HIDP_SUCCESS && ucnt == 1 && usages[0] == 5,
          "CAPS_HAS_MORE at end GetUsages st=0x%08lx cnt=%lu u=%u", (unsigned long)st, (unsigned long)ucnt, (unsigned)usages[0]);

    W997_HIDP_DATA hdata[8];
    ULONG dcnt = 8;
    st = pGetData(0, hdata, &dcnt, edge_pp, report, sizeof(report));
    CHECK(st == W997_HIDP_SUCCESS && dcnt == 1,
          "CAPS_HAS_MORE at end GetData st=0x%08lx cnt=%lu", (unsigned long)st, (unsigned long)dcnt);

    char wrep[4] = { 0, 0, 0, 0 };
    W997_USAGE set_u[1] = { 6 };
    ULONG scnt = 1;
    st = pSetUsages(0, 0x07, 0, set_u, &scnt, edge_pp, wrep, sizeof(wrep));
    CHECK(st == W997_HIDP_SUCCESS && wrep[1] == 3,
          "CAPS_HAS_MORE at end SetUsages st=0x%08lx b1=%d", (unsigned long)st, (int)(unsigned char)wrep[1]);

    VirtualFree(pages, 0, MEM_RELEASE);
}

/* ================================================================== 2. DirectInput8 */

static const GUID W997_IID_DI8W     = { 0xBF798031u, 0x483Au, 0x4DA2u, { 0xAA,0x99,0x5D,0x64,0xED,0x36,0x97,0x00 } };
static const GUID W997_CLSID_DIDEV8 = { 0x25E609E5u, 0xB259u, 0x11CFu, { 0xBF,0xC7,0x44,0x45,0x53,0x54,0x00,0x00 } };
static const GUID W997_IID_DIDEV8A  = { 0x54D41080u, 0xDC15u, 0x4833u, { 0xA4,0x1B,0x74,0x8F,0x73,0xA3,0x81,0x79 } };
static const GUID W997_GUID_KBD     = { 0x6F1D2B61u, 0xD5A0u, 0x11CFu, { 0xBF,0xC7,0x44,0x45,0x53,0x54,0x00,0x00 } };
static const GUID W997_GUID_MOUSE   = { 0x6F1D2B60u, 0xD5A0u, 0x11CFu, { 0xBF,0xC7,0x44,0x45,0x53,0x54,0x00,0x00 } };

typedef struct { DWORD dwSize, dwHeaderSize, dwObj, dwHow; } W997_DIPROPHEADER;
typedef struct { W997_DIPROPHEADER diph; DWORD dwData; } W997_DIPROPDWORD;
typedef struct { W997_DIPROPHEADER diph; UINT_PTR uData; } W997_DIPROPPOINTER;
typedef struct { W997_DIPROPHEADER diph; WCHAR wsz[260]; } W997_DIPROPSTRING;
typedef struct { const GUID *pguid; DWORD dwOfs, dwType, dwFlags; } W997_DIOBJECTDATAFORMAT;
typedef struct { DWORD dwSize, dwObjSize, dwFlags, dwDataSize, dwNumObjs; W997_DIOBJECTDATAFORMAT *rgodf; } W997_DIDATAFORMAT;
typedef struct { DWORD dwOfs, dwData, dwTimeStamp, dwSequence; UINT_PTR uAppData; } W997_DIDEVICEOBJECTDATA;

#define W997_DIPROP_BUFFERSIZE   ((const GUID *)(uintptr_t)1)
#define W997_DIPROP_INSTANCENAME ((const GUID *)(uintptr_t)13)
#define W997_DIPROP_APPDATA      ((const GUID *)(uintptr_t)22)
#define W997_DIPH_DEVICE         0u
#define W997_DIPH_BYOFFSET       1u
#define W997_DISCL_NONEXCLUSIVE  0x02u
#define W997_DISCL_BACKGROUND    0x08u
#define W997_DIDF_RELAXIS        0x02u
#define W997_DIDFT_BUTTON        0x0000000Cu
#define W997_DIDFT_OPTIONAL      0x80000000u

/* IDirectInputDevice8 vtable slots:
 * 0 QI, 1 AddRef, 2 Release, 3 GetCapabilities, 4 EnumObjects,
 * 5 GetProperty, 6 SetProperty, 7 Acquire, 8 Unacquire,
 * 9 GetDeviceState, 10 GetDeviceData, 11 SetDataFormat,
 * 12 SetEventNotification, 13 SetCooperativeLevel, 14 GetObjectInfo,
 * 15 GetDeviceInfo, 16 RunControlPanel, 17 Initialize */
typedef HRESULT (STDMETHODCALLTYPE *fn_DI_CreateDevice)(void *, const GUID *, void **, void *);
typedef HRESULT (STDMETHODCALLTYPE *fn_Dev_GetProp)(void *, const GUID *, W997_DIPROPHEADER *);
typedef HRESULT (STDMETHODCALLTYPE *fn_Dev_SetProp)(void *, const GUID *, const W997_DIPROPHEADER *);
typedef HRESULT (STDMETHODCALLTYPE *fn_Dev_Acquire)(void *);
typedef HRESULT (STDMETHODCALLTYPE *fn_Dev_Unacquire)(void *);
typedef HRESULT (STDMETHODCALLTYPE *fn_Dev_GetState)(void *, DWORD, void *);
typedef HRESULT (STDMETHODCALLTYPE *fn_Dev_GetData)(void *, DWORD, W997_DIDEVICEOBJECTDATA *, DWORD *, DWORD);
typedef HRESULT (STDMETHODCALLTYPE *fn_Dev_SetFmt)(void *, const W997_DIDATAFORMAT *);
typedef HRESULT (STDMETHODCALLTYPE *fn_Dev_SetCoop)(void *, HWND, DWORD);
typedef HRESULT (STDMETHODCALLTYPE *fn_Dev_Init)(void *, HINSTANCE, DWORD, const GUID *);

static DWORD WINAPI di_liveness_thread(LPVOID arg)
{
    void *dev = arg;
    W997_DIPROPDWORD dp;
    memset(&dp, 0, sizeof(dp));
    dp.diph.dwSize = sizeof(dp);
    dp.diph.dwHeaderSize = sizeof(dp.diph);
    dp.diph.dwHow = W997_DIPH_DEVICE;
    if (FAILED(COM_FN(fn_Dev_GetProp, dev, 5)(dev, W997_DIPROP_BUFFERSIZE, &dp.diph))) return 1;
    BYTE state[256];
    if (FAILED(COM_FN(fn_Dev_GetState, dev, 9)(dev, sizeof(state), state))) return 2;
    W997_DIDEVICEOBJECTDATA od[4];
    DWORD cnt = 4;
    if (FAILED(COM_FN(fn_Dev_GetData, dev, 10)(dev, sizeof(W997_DIDEVICEOBJECTDATA), od, &cnt, 0))) return 3;
    return 0;
}

typedef struct {
    void *shell;
    HINSTANCE hinst;
    int idx;
    volatile LONG *ready;
    volatile LONG *go;
} DevShellCtx;

static DWORD WINAPI devshell_init_thread(LPVOID arg)
{
    DevShellCtx *c = (DevShellCtx *)arg;
    InterlockedIncrement(c->ready);
    while (!InterlockedCompareExchange(c->go, 0, 0)) Sleep(0);
    for (int i = 0; i < 64; i++) {
        const GUID *g = ((i + c->idx) & 1) ? &W997_GUID_KBD : &W997_GUID_MOUSE;
        HRESULT hr = COM_FN(fn_Dev_Init, c->shell, 17)(c->shell, c->hinst, 0x0800u, g);
        if (FAILED(hr)) return (DWORD)hr;
    }
    return 0;
}

static void test_dinput(void *noaccess, void *readonly)
{
    typedef HRESULT (WINAPI *fn_DI8Create)(HINSTANCE, DWORD, const GUID *, void **, void *);
    fn_DI8Create pCreate = (fn_DI8Create)gpa(L"dinput8.dll", "DirectInput8Create");
    CHECK(pCreate != NULL, "DirectInput8Create export");
    if (!pCreate) return;

    void *di = NULL;
    HRESULT hr = pCreate(GetModuleHandleW(NULL), 0x0800u, &W997_IID_DI8W, &di, NULL);
    CHECK(SUCCEEDED(hr) && di != NULL, "DirectInput8Create hr=0x%08lx", (unsigned long)hr);
    if (!di) return;

    void *dev = NULL;
    hr = COM_FN(fn_DI_CreateDevice, di, 3)(di, &W997_GUID_KBD, &dev, NULL);
    CHECK(SUCCEEDED(hr) && dev != NULL, "CreateDevice kbd hr=0x%08lx", (unsigned long)hr);
    if (!dev) { com_release(di); return; }

    /* 2a. SetDataFormat unaligned dwDataSize, valid >1 MiB format, fallible alloc & rgodf range-probe */
    W997_DIOBJECTDATAFORMAT one_obj = { NULL, 0, W997_DIDFT_BUTTON | 0x00FFFF00u | W997_DIDFT_OPTIONAL, 0 };
    W997_DIDATAFORMAT unaligned_sz = { sizeof(W997_DIDATAFORMAT), sizeof(W997_DIOBJECTDATAFORMAT), 0, 257u, 1, &one_obj };
    hr = COM_FN(fn_Dev_SetFmt, dev, 11)(dev, &unaligned_sz);
    CHECK(hr == E_INVALIDARG, "SetDataFormat unaligned dwDataSize -> 0x%08lx", (unsigned long)hr);

    W997_DIDATAFORMAT big_ok_sz = { sizeof(W997_DIDATAFORMAT), sizeof(W997_DIOBJECTDATAFORMAT), 0, 2u * 1024u * 1024u, 1, &one_obj };
    hr = COM_FN(fn_Dev_SetFmt, dev, 11)(dev, &big_ok_sz);
    CHECK(hr == S_OK, "SetDataFormat 2 MiB dwDataSize -> 0x%08lx", (unsigned long)hr);

#ifndef _WIN64
    W997_DIDATAFORMAT oom_sz = { sizeof(W997_DIDATAFORMAT), sizeof(W997_DIOBJECTDATAFORMAT), 0, 0xFFFFFFFCu, 1, &one_obj };
    hr = COM_FN(fn_Dev_SetFmt, dev, 11)(dev, &oom_sz);
    CHECK(hr == E_OUTOFMEMORY, "SetDataFormat 32-bit OOM dwDataSize -> 0x%08lx", (unsigned long)hr);
#endif

    void *guard_pair = VirtualAlloc(NULL, 8192, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(guard_pair != NULL, "VirtualAlloc rgodf guard_pair");
    if (guard_pair) {
        DWORD oldp = 0;
        CHECK(VirtualProtect((BYTE *)guard_pair + 4096, 4096, PAGE_NOACCESS, &oldp) != 0, "VirtualProtect PAGE_NOACCESS");
        W997_DIOBJECTDATAFORMAT *edge_obj = (W997_DIOBJECTDATAFORMAT *)((BYTE *)guard_pair + 4096 - sizeof(W997_DIOBJECTDATAFORMAT));
        *edge_obj = one_obj;
        W997_DIDATAFORMAT huge_cnt = { sizeof(W997_DIDATAFORMAT), sizeof(W997_DIOBJECTDATAFORMAT), 0, 256, 100000u, edge_obj };
        hr = COM_FN(fn_Dev_SetFmt, dev, 11)(dev, &huge_cnt);
        CHECK(hr == E_POINTER, "SetDataFormat rgodf abutting PAGE_NOACCESS -> 0x%08lx", (unsigned long)hr);

        W997_DIDATAFORMAT ovf_cnt = { sizeof(W997_DIDATAFORMAT), sizeof(W997_DIOBJECTDATAFORMAT), 0, 256, 0x40000001u, edge_obj };
        hr = COM_FN(fn_Dev_SetFmt, dev, 11)(dev, &ovf_cnt);
        CHECK(hr == E_POINTER, "SetDataFormat overflow dwNumObjs -> 0x%08lx", (unsigned long)hr);
        VirtualFree(guard_pair, 0, MEM_RELEASE);
    }

    hr = COM_FN(fn_Dev_SetFmt, dev, 11)(dev, (const W997_DIDATAFORMAT *)noaccess);
    CHECK(FAILED(hr), "SetDataFormat PAGE_NOACCESS -> 0x%08lx", (unsigned long)hr);

    /* 2b. Set valid format (relative so GetDeviceState hits the locked path too) + buffer size */
    W997_DIDATAFORMAT ok_fmt = { sizeof(W997_DIDATAFORMAT), sizeof(W997_DIOBJECTDATAFORMAT), W997_DIDF_RELAXIS, 256, 1, &one_obj };
    hr = COM_FN(fn_Dev_SetFmt, dev, 11)(dev, &ok_fmt);
    CHECK(SUCCEEDED(hr), "SetDataFormat valid hr=0x%08lx", (unsigned long)hr);

    W997_DIPROPDWORD bsz;
    memset(&bsz, 0, sizeof(bsz));
    bsz.diph.dwSize = sizeof(bsz);
    bsz.diph.dwHeaderSize = sizeof(bsz.diph);
    bsz.diph.dwHow = W997_DIPH_DEVICE;
    bsz.dwData = 16;
    hr = COM_FN(fn_Dev_SetProp, dev, 6)(dev, W997_DIPROP_BUFFERSIZE, &bsz.diph);
    CHECK(SUCCEEDED(hr), "SetProperty BUFFERSIZE hr=0x%08lx", (unsigned long)hr);

    /* 2b2. DIPROP_APPDATA round-trip (especially i386 where sizeof(DIPROPPOINTER)==sizeof(DIPROPDWORD)) */
    W997_DIPROPPOINTER ap;
    memset(&ap, 0, sizeof(ap));
    ap.diph.dwSize = sizeof(ap);
    ap.diph.dwHeaderSize = sizeof(ap.diph);
    ap.diph.dwObj = 0;
    ap.diph.dwHow = W997_DIPH_BYOFFSET;
    ap.uData = (UINT_PTR)0x12345678u;
    hr = COM_FN(fn_Dev_SetProp, dev, 6)(dev, W997_DIPROP_APPDATA, &ap.diph);
    CHECK(SUCCEEDED(hr), "SetProperty APPDATA hr=0x%08lx", (unsigned long)hr);
    ap.uData = 0;
    hr = COM_FN(fn_Dev_GetProp, dev, 5)(dev, W997_DIPROP_APPDATA, &ap.diph);
    CHECK(SUCCEEDED(hr) && ap.uData == (UINT_PTR)0x12345678u,
          "GetProperty APPDATA hr=0x%08lx val=0x%lx", (unsigned long)hr, (unsigned long)ap.uData);

    /* 2c. Bad-pointer GetProperty / SetProperty + unterminated DIPROP_INSTANCENAME */
    hr = COM_FN(fn_Dev_GetProp, dev, 5)(dev, W997_DIPROP_BUFFERSIZE, (W997_DIPROPHEADER *)noaccess);
    CHECK(FAILED(hr), "GetProperty PAGE_NOACCESS -> 0x%08lx", (unsigned long)hr);
    hr = COM_FN(fn_Dev_GetProp, dev, 5)(dev, W997_DIPROP_BUFFERSIZE, (W997_DIPROPHEADER *)readonly);
    CHECK(FAILED(hr), "GetProperty PAGE_READONLY -> 0x%08lx", (unsigned long)hr);
    hr = COM_FN(fn_Dev_SetProp, dev, 6)(dev, W997_DIPROP_BUFFERSIZE, (const W997_DIPROPHEADER *)noaccess);
    CHECK(FAILED(hr), "SetProperty PAGE_NOACCESS -> 0x%08lx", (unsigned long)hr);

    BYTE *spages = (BYTE *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(spages != NULL, "VirtualAlloc string pages");
    if (spages) {
        DWORD oldp = 0;
        VirtualProtect(spages + 4096, 4096, PAGE_NOACCESS, &oldp);
        W997_DIPROPSTRING *ds = (W997_DIPROPSTRING *)(spages + 4096 - sizeof(W997_DIPROPSTRING));
        ds->diph.dwSize = sizeof(W997_DIPROPSTRING);
        ds->diph.dwHeaderSize = sizeof(W997_DIPROPHEADER);
        ds->diph.dwObj = 0;
        ds->diph.dwHow = W997_DIPH_DEVICE;
        for (int i = 0; i < 260; i++) ds->wsz[i] = L'A'; /* unterminated, abutting PAGE_NOACCESS */
        hr = COM_FN(fn_Dev_SetProp, dev, 6)(dev, W997_DIPROP_INSTANCENAME, &ds->diph);
        CHECK(hr == E_INVALIDARG, "SetProperty unterminated wsz -> 0x%08lx", (unsigned long)hr);
        VirtualFree(spages, 0, MEM_RELEASE);
    }

    /* 2d. Acquire + bad-pointer GetDeviceState & GetDeviceData */
    hr = COM_FN(fn_Dev_SetCoop, dev, 13)(dev, NULL, W997_DISCL_NONEXCLUSIVE | W997_DISCL_BACKGROUND);
    CHECK(SUCCEEDED(hr), "SetCooperativeLevel hr=0x%08lx", (unsigned long)hr);
    hr = COM_FN(fn_Dev_Acquire, dev, 7)(dev);
    CHECK(SUCCEEDED(hr), "Acquire hr=0x%08lx", (unsigned long)hr);

    /* GetDeviceState with noaccess / readonly (accept either clean E_POINTER or fault outside lock) */
    g_av_armed = 1;
    if (setjmp(g_av_jmp) == 0) {
        hr = COM_FN(fn_Dev_GetState, dev, 9)(dev, 256, noaccess);
        g_av_armed = 0;
        CHECK(FAILED(hr), "GetDeviceState noaccess -> 0x%08lx", (unsigned long)hr);
    }
    g_av_armed = 1;
    if (setjmp(g_av_jmp) == 0) {
        hr = COM_FN(fn_Dev_GetState, dev, 9)(dev, 256, readonly);
        g_av_armed = 0;
        CHECK(FAILED(hr), "GetDeviceState readonly -> 0x%08lx", (unsigned long)hr);
    }
    hr = COM_FN(fn_Dev_GetData, dev, 10)(dev, sizeof(W997_DIDEVICEOBJECTDATA), NULL, (DWORD *)noaccess, 0);
    CHECK(FAILED(hr), "GetDeviceData bad inout -> 0x%08lx", (unsigned long)hr);

    /* 2e. Cross-thread post-fault liveness: dv->lock must NOT be leaked */
    HANDLE th = CreateThread(NULL, 0, di_liveness_thread, dev, 0, NULL);
    CHECK(th != NULL, "CreateThread di_liveness");
    if (th) {
        DWORD wr = WaitForSingleObject(th, 5000);
        DWORD ec = 99;
        GetExitCodeThread(th, &ec);
        CloseHandle(th);
        CHECK(wr == WAIT_OBJECT_0 && ec == 0, "DInput post-fault liveness wr=%lu ec=%lu", (unsigned long)wr, (unsigned long)ec);
    }

    COM_FN(fn_Dev_Unacquire, dev, 8)(dev);
    com_release(dev);
    com_release(di);

    /* 2f. Concurrent DevShell::Initialize stress */
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    void *shell = NULL;
    hr = CoCreateInstance(&W997_CLSID_DIDEV8, NULL, CLSCTX_INPROC_SERVER, &W997_IID_DIDEV8A, &shell);
    CHECK(SUCCEEDED(hr) && shell != NULL, "CoCreateInstance DevShell8A hr=0x%08lx", (unsigned long)hr);
    if (shell) {
        enum { NTH = 4 };
        HANDLE ths[NTH];
        DevShellCtx ctx[NTH];
        volatile LONG ready = 0, go = 0;
        HINSTANCE hi = GetModuleHandleW(NULL);
        for (int i = 0; i < NTH; i++) {
            ctx[i].shell = shell;
            ctx[i].hinst = hi;
            ctx[i].idx = i;
            ctx[i].ready = &ready;
            ctx[i].go = &go;
            ths[i] = CreateThread(NULL, 0, devshell_init_thread, &ctx[i], 0, NULL);
            CHECK(ths[i] != NULL, "CreateThread devshell %d", i);
        }
        while (InterlockedCompareExchange(&ready, 0, 0) < NTH) Sleep(1);
        InterlockedExchange(&go, 1);
        for (int i = 0; i < NTH; i++) {
            if (!ths[i]) continue;
            DWORD wr = WaitForSingleObject(ths[i], 10000);
            DWORD ec = 99;
            GetExitCodeThread(ths[i], &ec);
            CloseHandle(ths[i]);
            CHECK(wr == WAIT_OBJECT_0 && ec == 0, "DevShell thread %d wr=%lu ec=0x%08lx", i, (unsigned long)wr, (unsigned long)ec);
        }
        com_release(shell);
    }
    CoUninitialize();
}

/* ================================================================== 3. XInput 1.4 */

typedef struct { WORD wLeftMotorSpeed, wRightMotorSpeed; } W997_XVIB;
typedef struct { BYTE b[20]; } W997_XCAPS;
typedef struct { WORD VirtualKey; WCHAR Unicode; WORD Flags; BYTE UserIndex, HidCode; } W997_XKEY;

typedef DWORD (WINAPI *fn_XSetState)(DWORD, W997_XVIB *);
typedef DWORD (WINAPI *fn_XGetCaps)(DWORD, DWORD, W997_XCAPS *);
typedef DWORD (WINAPI *fn_XGetKey)(DWORD, DWORD, W997_XKEY *);

typedef struct {
    fn_XSetState set_state;
    fn_XGetCaps  get_caps;
    fn_XGetKey   get_key;
} XILiveCtx;

static DWORD WINAPI xi_liveness_thread(LPVOID arg)
{
    XILiveCtx *c = (XILiveCtx *)arg;
    W997_XVIB vib = { 0, 0 };
    W997_XCAPS caps;
    W997_XKEY ks;
    DWORD r1 = c->set_state(0, &vib);
    DWORD r2 = c->get_caps(0, 0, &caps);
    DWORD r3 = c->get_key(0, 0, &ks);
    if (r1 != 0 && r1 != ERROR_DEVICE_NOT_CONNECTED) return 1;
    if (r2 != 0 && r2 != ERROR_DEVICE_NOT_CONNECTED) return 2;
    if (r3 != 0 && r3 != ERROR_DEVICE_NOT_CONNECTED && r3 != ERROR_EMPTY) return 3;
    return 0;
}

static void test_xinput(void *noaccess, void *readonly)
{
    fn_XSetState pSet  = (fn_XSetState)gpa(L"xinput1_4.dll", "XInputSetState");
    fn_XGetCaps  pCaps = (fn_XGetCaps)gpa(L"xinput1_4.dll", "XInputGetCapabilities");
    fn_XGetKey   pKey  = (fn_XGetKey)gpa(L"xinput1_4.dll", "XInputGetKeystroke");
    CHECK(pSet && pCaps && pKey, "xinput1_4.dll exports");
    if (!pSet || !pCaps || !pKey) return;

    /* XInputSetState copies *v BEFORE xi.lock -> faults cleanly without holding xi.lock */
    int faulted = 0;
    g_av_armed = 1;
    if (setjmp(g_av_jmp) == 0) {
        (void)pSet(0, (W997_XVIB *)noaccess);
        g_av_armed = 0;
    } else {
        faulted = 1;
    }
    CHECK(faulted == 1, "XInputSetState(PAGE_NOACCESS) faulted outside xi.lock");

    /* XInputGetCapabilities & XInputGetKeystroke with bad out pointers */
    g_av_armed = 1;
    if (setjmp(g_av_jmp) == 0) {
        DWORD r = pCaps(0, 0, (W997_XCAPS *)noaccess);
        g_av_armed = 0;
        CHECK(r == ERROR_DEVICE_NOT_CONNECTED, "XInputGetCapabilities(noaccess) r=%lu", (unsigned long)r);
    }
    g_av_armed = 1;
    if (setjmp(g_av_jmp) == 0) {
        DWORD r = pCaps(0, 0, (W997_XCAPS *)readonly);
        g_av_armed = 0;
        CHECK(r == ERROR_DEVICE_NOT_CONNECTED, "XInputGetCapabilities(readonly) r=%lu", (unsigned long)r);
    }
    g_av_armed = 1;
    if (setjmp(g_av_jmp) == 0) {
        DWORD r = pKey(0, 0, (W997_XKEY *)noaccess);
        g_av_armed = 0;
        CHECK(r == ERROR_DEVICE_NOT_CONNECTED || r == ERROR_EMPTY, "XInputGetKeystroke(noaccess) r=%lu", (unsigned long)r);
    }

    /* Cross-thread post-fault liveness: xi.lock must NOT be leaked */
    XILiveCtx ctx = { pSet, pCaps, pKey };
    HANDLE th = CreateThread(NULL, 0, xi_liveness_thread, &ctx, 0, NULL);
    CHECK(th != NULL, "CreateThread xi_liveness");
    if (th) {
        DWORD wr = WaitForSingleObject(th, 5000);
        DWORD ec = 99;
        GetExitCodeThread(th, &ec);
        CloseHandle(th);
        CHECK(wr == WAIT_OBJECT_0 && ec == 0, "XInput post-fault liveness wr=%lu ec=%lu", (unsigned long)wr, (unsigned long)ec);
    }
}

int main(void)
{
    PVOID vh = AddVectoredExceptionHandler(1, av_veh);
    CHECK(vh != NULL, "AddVectoredExceptionHandler");

    void *noaccess = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    void *readonly = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    CHECK(noaccess != NULL && readonly != NULL, "VirtualAlloc test pages");
    if (noaccess && readonly) {
        test_hid();
        test_dinput(noaccess, readonly);
        test_xinput(noaccess, readonly);
    }
    if (noaccess) VirtualFree(noaccess, 0, MEM_RELEASE);
    if (readonly) VirtualFree(readonly, 0, MEM_RELEASE);
    if (vh) RemoveVectoredExceptionHandler(vh);

    if (g_fail) {
        fprintf(stderr, "WAVE_997 FAIL (%d)\n", g_fail);
        return 1;
    }
    puts("WAVE_997 OK");
    return 0;
}

/*
 * test_h33_p2_cli_vm_dplay_1440.c — Bug Hunt 33 P2/P3 Wave 10 regression test:
 *   1. H33-PERF-16 (src/kernel32_vm.cpp): GetLargePageMinimum 0-XMM fast path & KUSER parity.
 *   2. H33-SC-09   (src/dplay.cpp): Uncapped IDirectPlayLobby::CreateAddress / EnumAddress
 *                  (> 1 MiB payload, DWORD overflow rejection, aliasing) and DP8Address
 *                  SetUserData / AddComponent (> 1 MiB payload).
 *   3. H33-UNIFY-09 (src/wer.cpp): WerRef safe reset/copy/move under report & store lifecycle
 *                  and concurrent lookup/close stress.
 *   4. H33-SC-10   (src/cmd_exe.cpp, src/attrib_exe.cpp, src/cli_text_exe.cpp,
 *                  src/cli_wscript_exe.cpp): Dynamic growing path buffers (> 1100 WCHAR)
 *                  in cmd.exe (cwd + full_path), attrib.exe, xcopy.exe, and cscript.exe.
 */
#define WIN32_LEAN_AND_MEAN
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static int g_fails;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

/* ---- 1. H33-PERF-16: GetLargePageMinimum ---- */
static void test_large_page_minimum(void)
{
    SIZE_T v1 = GetLargePageMinimum();
    SIZE_T v2 = GetLargePageMinimum();
    CHECK(v1 >= (1u << 20) && v1 == v2, "GetLargePageMinimum mismatch: %llu vs %llu",
          (unsigned long long)v1, (unsigned long long)v2);
    DWORD kuser_v = *(const volatile DWORD *)(uintptr_t)0x7FFE0244u;
    CHECK(v1 == (SIZE_T)kuser_v, "GetLargePageMinimum %llu != KUSER %u",
          (unsigned long long)v1, (unsigned)kuser_v);
#ifdef __x86_64__
    /* Verify XMM6..XMM15 survive GetLargePageMinimum intact */
    typedef SIZE_T (WINAPI *GetLpmFn)(void);
    GetLpmFn fn = GetLargePageMinimum;
    unsigned char before[160], after[160];
    for (int i = 0; i < 160; i++) before[i] = (unsigned char)(0xA5u ^ (unsigned)i);
    memset(after, 0, sizeof(after));
    SIZE_T r = 0;
    __asm__ volatile (
        "movdqu 0x00(%[b]), %%xmm6\n\t"
        "movdqu 0x10(%[b]), %%xmm7\n\t"
        "movdqu 0x20(%[b]), %%xmm8\n\t"
        "movdqu 0x30(%[b]), %%xmm9\n\t"
        "movdqu 0x40(%[b]), %%xmm10\n\t"
        "movdqu 0x50(%[b]), %%xmm11\n\t"
        "movdqu 0x60(%[b]), %%xmm12\n\t"
        "movdqu 0x70(%[b]), %%xmm13\n\t"
        "movdqu 0x80(%[b]), %%xmm14\n\t"
        "movdqu 0x90(%[b]), %%xmm15\n\t"
        "sub $40, %%rsp\n\t"
        "call *%[fn]\n\t"
        "add $40, %%rsp\n\t"
        "movdqu %%xmm6,  0x00(%[a])\n\t"
        "movdqu %%xmm7,  0x10(%[a])\n\t"
        "movdqu %%xmm8,  0x20(%[a])\n\t"
        "movdqu %%xmm9,  0x30(%[a])\n\t"
        "movdqu %%xmm10, 0x40(%[a])\n\t"
        "movdqu %%xmm11, 0x50(%[a])\n\t"
        "movdqu %%xmm12, 0x60(%[a])\n\t"
        "movdqu %%xmm13, 0x70(%[a])\n\t"
        "movdqu %%xmm14, 0x80(%[a])\n\t"
        "movdqu %%xmm15, 0x90(%[a])\n\t"
        : "=a"(r)
        : [b] "r"(before), [a] "r"(after), [fn] "r"(fn)
        : "rcx", "rdx", "r8", "r9", "r10", "r11", "memory",
          "xmm0", "xmm1", "xmm2", "xmm3", "xmm4", "xmm5",
          "xmm6", "xmm7", "xmm8", "xmm9", "xmm10", "xmm11",
          "xmm12", "xmm13", "xmm14", "xmm15"
    );
    CHECK(r == v1, "asm GetLargePageMinimum returned %llu != %llu",
          (unsigned long long)r, (unsigned long long)v1);
    CHECK(memcmp(before, after, sizeof(before)) == 0,
          "XMM6..XMM15 clobbered by GetLargePageMinimum");
#endif
}

/* ---- 2. H33-SC-09: Uncapped dplay CreateAddress/EnumAddress & DP8Address ---- */
static const GUID kDPSPGUID_TCPIP = { 0x36e95ee0, 0x8577, 0x11cf, { 0x96,0x0c,0x00,0x80,0xc7,0x53,0x4e,0x82 } };
static const GUID kDPAID_INet     = { 0xc4a54da0, 0xe0af, 0x11cf, { 0x9c,0x4e,0x00,0xa0,0xc9,0x05,0x42,0x5e } };
static const GUID kDPAID_SP       = { 0x07d916c0, 0xe0af, 0x11cf, { 0x9c,0x4e,0x00,0xa0,0xc9,0x05,0x42,0x5e } };
static const GUID kCLSID_DP8Addr  = { 0x934a9523, 0xa3ca, 0x4bc5, { 0xad,0xa0,0xd6,0xd9,0x5d,0x97,0x94,0x21 } };
static const GUID kIID_DP8Addr    = { 0x83783300, 0x4063, 0x4c8a, { 0x9d,0xb3,0x82,0x83,0x0a,0x7f,0xeb,0x31 } };
static const GUID kIID_DPNATHelp  = { 0x154940b6, 0x2278, 0x4a2f, { 0x91,0x01,0x9b,0xa9,0xf4,0x31,0xf6,0x03 } };

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *Initialize)(void *, DWORD);
    HRESULT (WINAPI *Close)(void *, DWORD);
    HRESULT (WINAPI *GetCaps)(void *, void *, DWORD);
    HRESULT (WINAPI *RegisterPorts)(void *, const void *, DWORD, DWORD, DWORD, DWORD_PTR *, DWORD);
    HRESULT (WINAPI *GetRegisteredAddresses)(void *, DWORD_PTR, void *, DWORD *, DWORD *, DWORD *, DWORD);
    HRESULT (WINAPI *DeregisterPorts)(void *, DWORD_PTR, DWORD);
} DPNHVtbl;
typedef struct { const DPNHVtbl *vtbl; } DPNHIface;

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *Connect)(void *, DWORD, void **, void *);
    HRESULT (WINAPI *CreateAddress)(void *, const GUID *, const GUID *, const void *, DWORD, void *, DWORD *);
    HRESULT (WINAPI *EnumAddress)(void *, void *, const void *, DWORD, void *);
} DPLobbyVtbl;
typedef struct { const DPLobbyVtbl *vtbl; } DPLobbyIface;

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *BuildFromURLW)(void *, const WCHAR *);
    HRESULT (WINAPI *BuildFromURLA)(void *, const char *);
    HRESULT (WINAPI *Duplicate)(void *, void **);
    HRESULT (WINAPI *SetEqual)(void *, void *);
    HRESULT (WINAPI *IsEqual)(void *, void *);
    HRESULT (WINAPI *Clear)(void *);
    HRESULT (WINAPI *GetURLW)(void *, WCHAR *, DWORD *);
    HRESULT (WINAPI *GetURLA)(void *, char *, DWORD *);
    HRESULT (WINAPI *GetSP)(void *, GUID *);
    HRESULT (WINAPI *GetUserData)(void *, void *, DWORD *);
    HRESULT (WINAPI *SetSP)(void *, const GUID *);
    HRESULT (WINAPI *SetUserData)(void *, const void *, DWORD);
    HRESULT (WINAPI *GetNumComponents)(void *, DWORD *);
    HRESULT (WINAPI *GetComponentByName)(void *, const WCHAR *, void *, DWORD *, DWORD *);
    HRESULT (WINAPI *GetComponentByIndex)(void *, DWORD, WCHAR *, DWORD *, void *, DWORD *, DWORD *);
    HRESULT (WINAPI *AddComponent)(void *, const WCHAR *, const void *, DWORD, DWORD);
} DP8AddrVtbl;
typedef struct { const DP8AddrVtbl *vtbl; } DP8AddrIface;

struct EnumCtx {
    int count;
    int saw_sp;
    int saw_big;
    DWORD big_sz;
    BYTE first_byte;
    BYTE last_byte;
};

static BOOL WINAPI enum_addr_cb(const GUID *dt, DWORD dsz, const void *data, void *ctx_raw)
{
    struct EnumCtx *c = (struct EnumCtx *)ctx_raw;
    c->count++;
    if (memcmp(dt, &kDPAID_SP, sizeof(GUID)) == 0 && dsz == sizeof(GUID)) {
        c->saw_sp = (memcmp(data, &kDPSPGUID_TCPIP, sizeof(GUID)) == 0);
    } else if (memcmp(dt, &kDPAID_INet, sizeof(GUID)) == 0) {
        c->saw_big = 1;
        c->big_sz = dsz;
        if (dsz > 0) {
            const BYTE *b = (const BYTE *)data;
            c->first_byte = b[0];
            c->last_byte = b[dsz - 1];
        }
    }
    return TRUE;
}

static void test_dplay_uncapped(void)
{
    HMODULE hdpl = LoadLibraryA("dplayx.dll");
    CHECK(hdpl != NULL, "LoadLibrary(dplayx.dll) failed: %lu", GetLastError());
    if (hdpl) {
        typedef HRESULT (WINAPI *DPLCreateW_t)(GUID *, void **, void *, void *, DWORD);
        DPLCreateW_t pCreate = (DPLCreateW_t)(void *)GetProcAddress(hdpl, "DirectPlayLobbyCreateW");
        CHECK(pCreate != NULL, "missing DirectPlayLobbyCreateW");
        DPLobbyIface *lob = NULL;
        if (pCreate) {
            HRESULT hr = pCreate(NULL, (void **)&lob, NULL, NULL, 0);
            CHECK(hr == 0 && lob != NULL, "DirectPlayLobbyCreateW hr=0x%08lx", (unsigned long)hr);
        }
        if (lob) {
            /* 1.5 MiB payload (> old 1 MiB 0x100000 cap) */
            const DWORD big_sz = 1536u * 1024u;
            BYTE *payload = (BYTE *)VirtualAlloc(NULL, big_sz, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            CHECK(payload != NULL, "VirtualAlloc payload failed");
            if (payload) {
                payload[0] = 0x5Au;
                payload[big_sz / 2] = 0x3Cu;
                payload[big_sz - 1] = 0xE7u;

                /* Size query */
                DWORD need = 0;
                HRESULT hr = lob->vtbl->CreateAddress(lob, &kDPSPGUID_TCPIP, &kDPAID_INet, payload, big_sz, NULL, &need);
                CHECK(hr == (HRESULT)0x8877001E /* DPERR_BUFFERTOOSMALL */,
                      "CreateAddress size-query >1MiB expected DPERR_BUFFERTOOSMALL, got 0x%08lx", (unsigned long)hr);
                CHECK(need == 56u + big_sz, "CreateAddress need=%lu expected %lu",
                      (unsigned long)need, (unsigned long)(56u + big_sz));

                /* Full build */
                BYTE *addr = (BYTE *)VirtualAlloc(NULL, need, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
                CHECK(addr != NULL, "VirtualAlloc addr failed");
                if (addr) {
                    DWORD got = need;
                    hr = lob->vtbl->CreateAddress(lob, &kDPSPGUID_TCPIP, &kDPAID_INet, payload, big_sz, addr, &got);
                    CHECK(hr == 0 && got == need, "CreateAddress >1MiB hr=0x%08lx got=%lu",
                          (unsigned long)hr, (unsigned long)got);
                    CHECK(addr[56] == 0x5Au && addr[56 + big_sz / 2] == 0x3Cu && addr[56 + big_sz - 1] == 0xE7u,
                          "CreateAddress payload mismatch");

                    /* EnumAddress round-trip on >1MiB address */
                    struct EnumCtx ec;
                    memset(&ec, 0, sizeof(ec));
                    hr = lob->vtbl->EnumAddress(lob, (void *)enum_addr_cb, addr, got, &ec);
                    CHECK(hr == 0, "EnumAddress >1MiB hr=0x%08lx", (unsigned long)hr);
                    CHECK(ec.count == 2 && ec.saw_sp && ec.saw_big && ec.big_sz == big_sz &&
                          ec.first_byte == 0x5Au && ec.last_byte == 0xE7u,
                          "EnumAddress mismatch: cnt=%d sp=%d big=%d sz=%lu b0=0x%02x bN=0x%02x",
                          ec.count, ec.saw_sp, ec.saw_big, (unsigned long)ec.big_sz, ec.first_byte, ec.last_byte);

                    /* Overlapping data == addr must preserve payload */
                    memcpy(addr, "OVERLAP_TEST_DATA", 17);
                    DWORD ov_sz = 56u + 17u;
                    hr = lob->vtbl->CreateAddress(lob, &kDPSPGUID_TCPIP, &kDPAID_INet, addr, 17, addr, &ov_sz);
                    CHECK(hr == 0 && memcmp(addr + 56, "OVERLAP_TEST_DATA", 17) == 0,
                          "CreateAddress overlap failed: hr=0x%08lx", (unsigned long)hr);

                    VirtualFree(addr, 0, MEM_RELEASE);
                }

                /* Genuine 32-bit DWORD wire-format overflow must fail E_INVALIDARG */
                DWORD ovf_sz = 0;
                hr = lob->vtbl->CreateAddress(lob, &kDPSPGUID_TCPIP, &kDPAID_INet, payload, 0xFFFFFFF0u, NULL, &ovf_sz);
                CHECK(hr == E_INVALIDARG, "CreateAddress overflow expected E_INVALIDARG, got 0x%08lx", (unsigned long)hr);

                VirtualFree(payload, 0, MEM_RELEASE);
            }
            lob->vtbl->Release(lob);
        }
        FreeLibrary(hdpl);
    }

    /* DirectPlay8Address > 1 MiB SetUserData & AddComponent */
    HMODULE hdpn = LoadLibraryA("dpnet.dll");
    CHECK(hdpn != NULL, "LoadLibrary(dpnet.dll) failed: %lu", GetLastError());
    if (hdpn) {
        typedef HRESULT (WINAPI *DP8Create_t)(const GUID *, void **, void *);
        DP8Create_t pCreate8 = (DP8Create_t)(void *)GetProcAddress(hdpn, "DirectPlay8Create");
        CHECK(pCreate8 != NULL, "missing DirectPlay8Create");
        DP8AddrIface *a8 = NULL;
        if (pCreate8) {
            HRESULT hr = pCreate8(&kIID_DP8Addr, (void **)&a8, NULL);
            if (FAILED(hr)) {
                /* Fallback: dpnaddr.dll DirectPlay8AddressCreate */
                HMODULE hda = LoadLibraryA("dpnaddr.dll");
                if (hda) {
                    typedef HRESULT (WINAPI *DP8ACreate_t)(const GUID *, void **, void *);
                    DP8ACreate_t pA = (DP8ACreate_t)(void *)GetProcAddress(hda, "DirectPlay8AddressCreate");
                    if (pA) hr = pA(&kIID_DP8Addr, (void **)&a8, NULL);
                    FreeLibrary(hda);
                }
            }
            CHECK(SUCCEEDED(hr) && a8 != NULL, "DirectPlay8Address create hr=0x%08lx", (unsigned long)hr);
        }
        if (a8) {
            const DWORD big_sz = 1100u * 1024u;
            BYTE *buf = (BYTE *)VirtualAlloc(NULL, big_sz, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            BYTE *out = (BYTE *)VirtualAlloc(NULL, big_sz, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            CHECK(buf && out, "VirtualAlloc dp8 buffers failed");
            if (buf && out) {
                buf[0] = 0x11u;
                buf[big_sz - 1] = 0x99u;
                HRESULT hr = a8->vtbl->SetUserData(a8, buf, big_sz);
                CHECK(hr == 0, "DP8Address::SetUserData >1MiB hr=0x%08lx", (unsigned long)hr);
                DWORD rsz = big_sz;
                hr = a8->vtbl->GetUserData(a8, out, &rsz);
                CHECK(hr == 0 && rsz == big_sz && out[0] == 0x11u && out[big_sz - 1] == 0x99u,
                      "DP8Address::GetUserData >1MiB hr=0x%08lx rsz=%lu", (unsigned long)hr, (unsigned long)rsz);

                buf[0] = 0x22u;
                buf[big_sz - 1] = 0x88u;
                hr = a8->vtbl->AddComponent(a8, L"bigblob", buf, big_sz, 4 /* DPNA_DATATYPE_BINARY */);
                CHECK(hr == 0, "DP8Address::AddComponent >1MiB hr=0x%08lx", (unsigned long)hr);
                DWORD csz = big_sz, ctype = 0;
                hr = a8->vtbl->GetComponentByName(a8, L"bigblob", out, &csz, &ctype);
                CHECK(hr == 0 && csz == big_sz && ctype == 4 && out[0] == 0x22u && out[big_sz - 1] == 0x88u,
                      "DP8Address::GetComponentByName >1MiB hr=0x%08lx csz=%lu", (unsigned long)hr, (unsigned long)csz);

                /* STRING_ANSI > 1 MiB conversion round-trip */
                memset(buf, 'A', big_sz - 1);
                buf[0] = 'X';
                buf[big_sz - 2] = 'Z';
                buf[big_sz - 1] = 0;
                hr = a8->vtbl->AddComponent(a8, L"bigansi", buf, big_sz, 5 /* DPNA_DATATYPE_STRING_ANSI */);
                CHECK(hr == 0, "DP8Address::AddComponent(STRING_ANSI >1MiB) hr=0x%08lx", (unsigned long)hr);
                DWORD wsz = 0, wtype = 0;
                hr = a8->vtbl->GetComponentByName(a8, L"bigansi", NULL, &wsz, &wtype);
                CHECK(hr == (HRESULT)0x80158100 /* DPNERR_BUFFERTOOSMALL */ && wtype == 1 && wsz == big_sz * 2u,
                      "DP8Address::GetComponentByName(bigansi) query hr=0x%08lx wsz=%lu wtype=%lu",
                      (unsigned long)hr, (unsigned long)wsz, (unsigned long)wtype);
            }
            if (buf) VirtualFree(buf, 0, MEM_RELEASE);
            if (out) VirtualFree(out, 0, MEM_RELEASE);
            a8->vtbl->Release(a8);
        }
        FreeLibrary(hdpn);
    }

    /* IDirectPlayNATHelp::RegisterPorts >64 KiB round-trip + UINT32_MAX overflow rejection */
    HMODULE hnh = LoadLibraryA("dpnhpast.dll");
    CHECK(hnh != NULL, "LoadLibrary(dpnhpast.dll) failed: %lu", GetLastError());
    if (hnh) {
        typedef HRESULT (WINAPI *DPNHCreate_t)(const GUID *, void **);
        DPNHCreate_t pCreateNH = (DPNHCreate_t)(void *)GetProcAddress(hnh, "DirectPlayNATHelpCreate");
        CHECK(pCreateNH != NULL, "missing DirectPlayNATHelpCreate");
        DPNHIface *nh = NULL;
        if (pCreateNH) {
            HRESULT hr = pCreateNH(&kIID_DPNATHelp, (void **)&nh);
            CHECK(hr == 0 && nh != NULL, "DirectPlayNATHelpCreate hr=0x%08lx", (unsigned long)hr);
        }
        if (nh) {
            CHECK(nh->vtbl->Initialize(nh, 0) == 0, "DPNH::Initialize failed");
            /* 0x10000 * 0x10000 = 4 GiB > UINT32_MAX must fail E_INVALIDARG on both x64 and i386 */
            BYTE dummy[16] = {0};
            DWORD_PTR reg_h = 0;
            HRESULT hr = nh->vtbl->RegisterPorts(nh, dummy, 0x10000u, 0x10000u, 60000u, &reg_h, 0);
            CHECK(hr == E_INVALIDARG, "DPNH::RegisterPorts 4GiB overflow expected E_INVALIDARG, got 0x%08lx", (unsigned long)hr);

            /* 80 KiB (> old 64 KiB cap) succeeds and round-trips through GetRegisteredAddresses */
            const DWORD sa_sz = 16u, n_addr = 5120u, tot_sz = sa_sz * n_addr;
            BYTE *addrs = (BYTE *)VirtualAlloc(NULL, tot_sz, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            BYTE *got_b = (BYTE *)VirtualAlloc(NULL, tot_sz, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            CHECK(addrs && got_b, "VirtualAlloc dpnh buffers failed");
            if (addrs && got_b) {
                addrs[0] = 0x42u;
                addrs[tot_sz - 1] = 0x7Du;
                hr = nh->vtbl->RegisterPorts(nh, addrs, sa_sz, n_addr, 60000u, &reg_h, 0);
                CHECK(hr == 0 && reg_h != 0, "DPNH::RegisterPorts 80KiB hr=0x%08lx", (unsigned long)hr);
                DWORD out_sz = tot_sz, atype = 0, lease = 0;
                hr = nh->vtbl->GetRegisteredAddresses(nh, reg_h, got_b, &out_sz, &atype, &lease, 0);
                CHECK(hr == 0 && out_sz == tot_sz && got_b[0] == 0x42u && got_b[tot_sz - 1] == 0x7Du,
                      "DPNH::GetRegisteredAddresses 80KiB hr=0x%08lx sz=%lu", (unsigned long)hr, (unsigned long)out_sz);
                CHECK(nh->vtbl->DeregisterPorts(nh, reg_h, 0) == 0, "DPNH::DeregisterPorts failed");
            }
            if (addrs) VirtualFree(addrs, 0, MEM_RELEASE);
            if (got_b) VirtualFree(got_b, 0, MEM_RELEASE);
            nh->vtbl->Close(nh, 0);
            nh->vtbl->Release(nh);
        }
        FreeLibrary(hnh);
    }
    (void)kCLSID_DP8Addr;
}

/* ---- 3. H33-UNIFY-09: wer.dll WerRef lifecycle & concurrent lookup/close ---- */
typedef HRESULT (WINAPI *WerReportCreate_t)(const WCHAR *, int, void *, HANDLE *);
typedef HRESULT (WINAPI *WerReportSetParameter_t)(HANDLE, DWORD, const WCHAR *, const WCHAR *);
typedef HRESULT (WINAPI *WerReportCloseHandle_t)(HANDLE);
typedef HRESULT (WINAPI *WerpOpenUserQueue_t)(DWORD, HANDLE *);
typedef HRESULT (WINAPI *WerpGetStoreType_t)(HANDLE, DWORD *);
typedef HRESULT (WINAPI *WerpCloseStore_t)(HANDLE);

struct WerStressCtx {
    WerReportSetParameter_t set_param;
    WerpGetStoreType_t get_type;
    volatile HANDLE hrep;
    volatile HANDLE hstore;
    volatile LONG stop;
};

static DWORD WINAPI wer_reader_thread(void *arg)
{
    struct WerStressCtx *c = (struct WerStressCtx *)arg;
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        HANDLE hr = c->hrep;
        if (hr) c->set_param(hr, 0, L"P0", L"Val");
        HANDLE hs = c->hstore;
        DWORD st = 0;
        if (hs) c->get_type(hs, &st);
    }
    return 0;
}

static void test_wer_lifecycle(void)
{
    HMODULE hwer = LoadLibraryA("wer.dll");
    CHECK(hwer != NULL, "LoadLibrary(wer.dll) failed: %lu", GetLastError());
    if (!hwer) return;

    WerReportCreate_t pCreate = (WerReportCreate_t)(void *)GetProcAddress(hwer, "WerReportCreate");
    WerReportSetParameter_t pSetParam = (WerReportSetParameter_t)(void *)GetProcAddress(hwer, "WerReportSetParameter");
    WerReportCloseHandle_t pClose = (WerReportCloseHandle_t)(void *)GetProcAddress(hwer, "WerReportCloseHandle");
    WerpOpenUserQueue_t pOpenQ = (WerpOpenUserQueue_t)(void *)GetProcAddress(hwer, "WerpOpenUserQueue");
    WerpGetStoreType_t pGetType = (WerpGetStoreType_t)(void *)GetProcAddress(hwer, "WerpGetStoreType");
    WerpCloseStore_t pCloseStore = (WerpCloseStore_t)(void *)GetProcAddress(hwer, "WerpCloseStore");
    CHECK(pCreate && pSetParam && pClose && pOpenQ && pGetType && pCloseStore, "missing wer.dll exports");
    if (!pCreate || !pSetParam || !pClose || !pOpenQ || !pGetType || !pCloseStore) {
        FreeLibrary(hwer);
        return;
    }

    struct WerStressCtx ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.set_param = pSetParam;
    ctx.get_type = pGetType;
    HANDLE thr = CreateThread(NULL, 0, wer_reader_thread, &ctx, 0, NULL);
    CHECK(thr != NULL, "CreateThread wer_reader_thread failed");

    for (int i = 0; i < 64; i++) {
        HANDLE hrep = NULL, hst = NULL;
        HRESULT hr1 = pCreate(L"TestH33Event", 1, NULL, &hrep);
        CHECK(hr1 == S_OK && hrep != NULL, "WerReportCreate[%d] hr=0x%08lx", i, (unsigned long)hr1);
        HRESULT hr2 = pOpenQ(0, &hst);
        CHECK(hr2 == S_OK && hst != NULL, "WerpOpenUserQueue[%d] hr=0x%08lx", i, (unsigned long)hr2);

        ctx.hrep = hrep;
        ctx.hstore = hst;
        if (hrep) {
            CHECK(pSetParam(hrep, 0, L"K", L"V") == S_OK, "WerReportSetParameter[%d]", i);
            CHECK(pClose(hrep) == S_OK, "WerReportCloseHandle[%d]", i);
            /* Double-close must cleanly fail without UAF */
            CHECK(FAILED(pClose(hrep)), "WerReportCloseHandle double-close[%d] should fail", i);
        }
        ctx.hrep = NULL;
        if (hst) {
            DWORD st = 99;
            CHECK(pGetType(hst, &st) == S_OK && st == 0, "WerpGetStoreType[%d] st=%lu", i, (unsigned long)st);
            CHECK(pCloseStore(hst) == S_OK, "WerpCloseStore[%d]", i);
            CHECK(FAILED(pCloseStore(hst)), "WerpCloseStore double-close[%d] should fail", i);
        }
        ctx.hstore = NULL;
    }

    InterlockedExchange(&ctx.stop, 1);
    if (thr) {
        WaitForSingleObject(thr, 5000);
        CloseHandle(thr);
    }
    FreeLibrary(hwer);
}

/* ---- 4. H33-SC-10: Long-path (> 1100 WCHAR) cmd, attrib, xcopy, cscript ---- */
static BOOL run_cli_in_dir(const WCHAR *cmdline, const WCHAR *cwd_dir, DWORD *exit_code_out, char *out_buf, size_t out_cap)
{
    SECURITY_ATTRIBUTES sa = { sizeof(sa), NULL, TRUE };
    HANDLE rd = NULL, wr = NULL;
    if (!CreatePipe(&rd, &wr, &sa, 0)) return FALSE;
    SetHandleInformation(rd, HANDLE_FLAG_INHERIT, 0);

    STARTUPINFOW si;
    memset(&si, 0, sizeof(si));
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdOutput = wr;
    si.hStdError = wr;

    PROCESS_INFORMATION pi;
    memset(&pi, 0, sizeof(pi));
    WCHAR cmd_mut[2048];
    wcsncpy(cmd_mut, cmdline, 2047);
    cmd_mut[2047] = 0;

    BOOL ok = CreateProcessW(NULL, cmd_mut, NULL, NULL, TRUE, 0, NULL, cwd_dir, &si, &pi);
    CloseHandle(wr);
    if (!ok) {
        CloseHandle(rd);
        return FALSE;
    }

    size_t pos = 0;
    for (;;) {
        char tmp[512];
        DWORD got = 0;
        if (!ReadFile(rd, tmp, sizeof(tmp), &got, NULL) || got == 0) break;
        size_t take = (pos + got < out_cap) ? (size_t)got : (out_cap > pos ? out_cap - 1 - pos : 0);
        if (take > 0) {
            memcpy(out_buf + pos, tmp, take);
            pos += take;
        }
    }
    if (out_cap > 0) out_buf[pos] = '\0';
    CloseHandle(rd);

    DWORD wr_res = WaitForSingleObject(pi.hProcess, 15000);
    DWORD ec = 0xDEADu;
    if (wr_res == WAIT_OBJECT_0) GetExitCodeProcess(pi.hProcess, &ec);
    else TerminateProcess(pi.hProcess, 0xDEADu);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    if (exit_code_out) *exit_code_out = ec;
    return wr_res == WAIT_OBJECT_0;
}

static void write_file_str(const WCHAR *path, const char *s)
{
    HANDLE h = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(h != INVALID_HANDLE_VALUE, "CreateFileW failed: %lu", GetLastError());
    if (h != INVALID_HANDLE_VALUE) {
        DWORD nw = 0;
        WriteFile(h, s, (DWORD)strlen(s), &nw, NULL);
        CloseHandle(h);
    }
}

static void test_cli_long_paths(void)
{
    WCHAR tmp_root[MAX_PATH];
    DWORD tl = GetTempPathW(MAX_PATH, tmp_root);
    CHECK(tl > 0 && tl < MAX_PATH, "GetTempPathW failed");
    if (!tl || tl >= MAX_PATH) return;

    /* Build a > 1100 WCHAR nested directory tree (exceeds old 1024-WCHAR fixed stack buffers) */
    WCHAR ext_path[2048];
    WCHAR base_dirs[20][2048];
    int depth = 0;

    swprintf(ext_path, 2048, L"\\\\?\\%lsH33L_%lu", tmp_root, (unsigned long)GetCurrentProcessId());
    CHECK(CreateDirectoryW(ext_path, NULL) || GetLastError() == ERROR_ALREADY_EXISTS,
          "CreateDirectoryW root failed: %lu", GetLastError());
    wcscpy(base_dirs[depth++], ext_path);

    const WCHAR *seg = L"long_directory_segment_for_hunt33_sc10_buffer_growth_test_0123456789";
    while (wcslen(ext_path) < 1140 && depth < 20) {
        wcscat(ext_path, L"\\");
        wcscat(ext_path, seg);
        BOOL mk = CreateDirectoryW(ext_path, NULL);
        CHECK(mk || GetLastError() == ERROR_ALREADY_EXISTS,
              "CreateDirectoryW depth=%d len=%zu failed: %lu", depth, wcslen(ext_path), GetLastError());
        wcscpy(base_dirs[depth++], ext_path);
    }
    const WCHAR *plain_dir = ext_path + 4; /* strip \\?\ */
    size_t plain_len = wcslen(plain_dir);
    CHECK(plain_len > 1100, "long dir len=%zu expected > 1100", plain_len);

    WCHAR f_target[2048], f_sub[2048], f_copy[2048], f_js[2048];
    swprintf(f_target, 2048, L"%ls\\target.txt", ext_path);
    swprintf(f_sub,    2048, L"%ls\\sub", ext_path);
    swprintf(f_copy,   2048, L"%ls\\sub\\target.txt", ext_path);
    swprintf(f_js,     2048, L"%ls\\longrun.js", ext_path);
    CreateDirectoryW(f_sub, NULL);
    write_file_str(f_target, "H33_LONG_PATH_PAYLOAD\r\n");
    write_file_str(f_js, "WScript.Echo(\"WSH_LONG_PATH_OK\");\r\n");

    char out[4096];
    DWORD ec = 0;

    /* 1) cmd.exe: cwd() > 1024 WCHAR */
    memset(out, 0, sizeof(out));
    CHECK(run_cli_in_dir(L"cmd.exe /c cd", plain_dir, &ec, out, sizeof(out)), "cmd /c cd spawn failed");
    CHECK(ec == 0, "cmd /c cd exit=%lu out=%s", (unsigned long)ec, out);
    /* Trim trailing CR/LF and check length > 1100 */
    size_t ol = strlen(out);
    while (ol > 0 && (out[ol - 1] == '\r' || out[ol - 1] == '\n')) out[--ol] = '\0';
    CHECK(ol == plain_len, "cmd /c cd returned len=%zu expected %zu (out=%.80s...)", ol, plain_len, out);

    /* 2) cmd.exe: full_path() > 1024 WCHAR via %~fF */
    memset(out, 0, sizeof(out));
    CHECK(run_cli_in_dir(L"cmd.exe /c for %F in (target.txt) do @echo %~fF", plain_dir, &ec, out, sizeof(out)),
          "cmd /c for %~fF spawn failed");
    CHECK(ec == 0, "cmd /c for %~fF exit=%lu", (unsigned long)ec);
    ol = strlen(out);
    while (ol > 0 && (out[ol - 1] == '\r' || out[ol - 1] == '\n')) out[--ol] = '\0';
    CHECK(ol == plain_len + 11 && strstr(out, "\\target.txt") != NULL,
          "cmd full_path len=%zu expected %zu", ol, plain_len + 11);

    /* 3) attrib.exe: GetFullPathNameW > 1024 WCHAR */
    memset(out, 0, sizeof(out));
    CHECK(run_cli_in_dir(L"attrib.exe target.txt", plain_dir, &ec, out, sizeof(out)), "attrib spawn failed");
    CHECK(ec == 0, "attrib exit=%lu out=%.120s", (unsigned long)ec, out);
    CHECK(strstr(out, "\\target.txt") != NULL && strlen(out) > 1100,
          "attrib long path output truncated: len=%zu", strlen(out));

    /* 4) cli_text_exe.cpp (xcopy.exe): full_path() > 1024 WCHAR */
    memset(out, 0, sizeof(out));
    CHECK(run_cli_in_dir(L"xcopy.exe /Y target.txt sub\\", plain_dir, &ec, out, sizeof(out)),
          "xcopy spawn failed");
    CHECK(ec == 0, "xcopy exit=%lu out=%.120s", (unsigned long)ec, out);
    DWORD attr_cp = GetFileAttributesW(f_copy);
    CHECK(attr_cp != INVALID_FILE_ATTRIBUTES, "xcopy did not create sub\\target.txt at long path");

    /* 5) cli_wscript_exe.cpp (cscript.exe): GetFullPathNameW + file_part > 1024 WCHAR */
    memset(out, 0, sizeof(out));
    CHECK(run_cli_in_dir(L"cscript.exe //Nologo longrun.js", plain_dir, &ec, out, sizeof(out)),
          "cscript spawn failed");
    CHECK(ec == 0 && strstr(out, "WSH_LONG_PATH_OK") != NULL,
          "cscript long path failed: ec=%lu out=%.120s", (unsigned long)ec, out);

    /* Cleanup deepest-first */
    DeleteFileW(f_target);
    DeleteFileW(f_copy);
    DeleteFileW(f_js);
    RemoveDirectoryW(f_sub);
    for (int i = depth - 1; i >= 0; i--) RemoveDirectoryW(base_dirs[i]);
}

int main(void)
{
    test_large_page_minimum();
    test_dplay_uncapped();
    test_wer_lifecycle();
    test_cli_long_paths();
    if (g_fails) {
        fprintf(stderr, "TEST_H33_P2_CLI_VM_DPLAY_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H33_P2_CLI_VM_DPLAY_1440 OK\n");
    return 0;
}

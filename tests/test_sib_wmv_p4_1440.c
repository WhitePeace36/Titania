/*
 * Regression test for post-Push-108 wmvcore + P4/ACP/FIFO/EINTR/OOM/NX siblings:
 *   1. wmvcore.cpp:
 *      - SIB-IO-5: FIFO non-blocking open in IWMSyncReader::Open, IWMWriterFileSink::Open, IWMWriter::BeginWriting
 *      - LT-C3-01: off-lock guest memory writes under concurrent VirtualProtect(PAGE_NOACCESS) + VEH
 *   2. p4_tail_w4.cpp:
 *      - SIB-ACP-4: ATM*A/W non-ASCII ACP <-> UTF-8 interop (Add/Available/Status/GetFontPaths/Enum/Subst/Remove)
 *      - SIB-ACP-6: MimeOleDecodeHeader raw ACP -> VT_LPWSTR, MimeOleEncodeHeader VT_LPSTR -> DecodeHeader,
 *                   MimeOleGetFileInfoW non-ASCII extension -> ACP LPSTR
 *      - LT-C2-06: ATMEnumFontsA, ATMGetOutlineA, EssContentHintEncodeEx/DecodeEx reject NX callback
 *   3. p4_tail_w2.cpp:
 *      - SIB-ACP-8: ntprint INF parser decodes ANSI CP1252 (no BOM) and UTF-8 with BOM (skipping BOM on line 1)
 *   4. p4_tail_w1.cpp:
 *      - SIB-ACP-8: RouterLogRegisterA non-ASCII ACP
 *      - LT-C2-06: QueueWorkItem & SetIoCompletionProc reject NX callback
 *   5. p3_nobuiltin_a.cpp:
 *      - SIB-ACP-8: ConstructPartialMsgVA/IfA & WdsSetLogMessageA/W non-ASCII ACP/UTF-16
 *      - LT-C2-06: WdsSubscribeEx, WdsIterateQueue, EfsClientReadFileRaw, EfsClientWriteFileRaw reject NX callback
 *   6. wintab32.cpp:
 *      - SIB-ACP-7: WTMgrConfigReplaceExA/W & WTMgrPacketHookExA/W non-ASCII ACP
 *   7. cfb.cpp:
 *      - SIB-OOM-5: StgOpenStorageOnILockBytes rejects excessive FAT upfront with STG_E_INSUFFICIENTMEMORY (1 read)
 *                   + valid compound file create/open round-trip
 *   8. shobj.cpp:
 *      - SIB-IO-10: Named CreateFileMappingW / OpenFileMappingW under concurrent SuspendThread/ResumeThread SIGUSR1 storm
 */
#define _WIN32_WINNT 0x0A00
#define COBJMACROS
#include <windows.h>
#include <objbase.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

static void *alloc_nx_page(void)
{
    BYTE *p = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (p) {
        p[0] = 0xC3; /* ret - readable but non-executable */
    }
    return p;
}

/* =========================================================================
 * 1. wmvcore.cpp: SIB-IO-5 (FIFO no-hang) & LT-C3-01 (off-lock guest writes)
 * ========================================================================= */
typedef uint64_t QWORD_;

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *Open)(void *, const WCHAR *);
    HRESULT (WINAPI *Close)(void *);
} IWMSyncReader_vtbl_;
typedef struct { const IWMSyncReader_vtbl_ *lpVtbl; } IWMSyncReader_t;

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *OnHeader)(void *, void *);
    HRESULT (WINAPI *IsRealTime)(void *, BOOL *);
    HRESULT (WINAPI *AllocateDataUnit)(void *, DWORD, void **);
    HRESULT (WINAPI *OnDataUnit)(void *, void *);
    HRESULT (WINAPI *OnEndWriting)(void *);
    HRESULT (WINAPI *Open)(void *, const WCHAR *);
} IWMWriterFileSink_vtbl_;
typedef struct { const IWMWriterFileSink_vtbl_ *lpVtbl; } IWMWriterFileSink_t;

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *OnHeader)(void *, void *);
    HRESULT (WINAPI *IsRealTime)(void *, BOOL *);
    HRESULT (WINAPI *AllocateDataUnit)(void *, DWORD, void **);
    HRESULT (WINAPI *OnDataUnit)(void *, void *);
    HRESULT (WINAPI *OnEndWriting)(void *);
    HRESULT (WINAPI *SetMaximumClients)(void *, DWORD);
    HRESULT (WINAPI *GetMaximumClients)(void *, DWORD *);
    HRESULT (WINAPI *SetNetworkProtocol)(void *, int);
    HRESULT (WINAPI *GetNetworkProtocol)(void *, int *);
} IWMWriterNetworkSink_vtbl_;
typedef struct { const IWMWriterNetworkSink_vtbl_ *lpVtbl; } IWMWriterNetworkSink_t;

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *SetProfileByID)(void *, const GUID *);
    HRESULT (WINAPI *SetProfile)(void *, void *);
    HRESULT (WINAPI *SetOutputFilename)(void *, const WCHAR *);
    HRESULT (WINAPI *GetInputCount)(void *, DWORD *);
    HRESULT (WINAPI *GetInputProps)(void *, DWORD, void **);
    HRESULT (WINAPI *SetInputProps)(void *, DWORD, void *);
    HRESULT (WINAPI *GetInputFormatCount)(void *, DWORD, DWORD *);
    HRESULT (WINAPI *GetInputFormat)(void *, DWORD, DWORD, void **);
    HRESULT (WINAPI *BeginWriting)(void *);
    HRESULT (WINAPI *EndWriting)(void *);
} IWMWriter_vtbl_;
typedef struct { const IWMWriter_vtbl_ *lpVtbl; } IWMWriter_t;

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetSinkCount)(void *, DWORD *);
    HRESULT (WINAPI *GetSink)(void *, DWORD, void **);
    HRESULT (WINAPI *AddSink)(void *, void *);
    HRESULT (WINAPI *RemoveSink)(void *, void *);
    HRESULT (WINAPI *WriteStreamSample)(void *, WORD, QWORD_, DWORD, QWORD_, DWORD, void *);
    HRESULT (WINAPI *SetLiveSource)(void *, BOOL);
    HRESULT (WINAPI *IsRealTime)(void *, BOOL *);
    HRESULT (WINAPI *GetWriterTime)(void *, QWORD_ *);
    HRESULT (WINAPI *GetStatistics)(void *, WORD, void *);
    HRESULT (WINAPI *SetSyncTolerance)(void *, DWORD);
    HRESULT (WINAPI *GetSyncTolerance)(void *, DWORD *);
} IWMWriterAdvanced_vtbl_;
typedef struct { const IWMWriterAdvanced_vtbl_ *lpVtbl; } IWMWriterAdvanced_t;

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetAttributeCount)(void *, WORD, WORD *);
} IWMHeaderInfo_vtbl_;
typedef struct { const IWMHeaderInfo_vtbl_ *lpVtbl; } IWMHeaderInfo_t;

static const GUID kIID_IWMWriterAdvanced = { 0x96406be3, 0x2b2b, 0x11d3, { 0xb3, 0x6b, 0x00, 0xc0, 0x4f, 0x61, 0x08, 0xff } };
static const GUID kIID_IWMHeaderInfo     = { 0x96406bda, 0x2b2b, 0x11d3, { 0xb3, 0x6b, 0x00, 0xc0, 0x4f, 0x61, 0x08, 0xff } };

static BYTE *g_race_page = NULL;
static volatile LONG g_race_stop = 0;
static volatile LONG g_veh_hits = 0;

static LONG CALLBACK race_veh(PEXCEPTION_POINTERS ep)
{
    if (ep && ep->ExceptionRecord &&
        ep->ExceptionRecord->ExceptionCode == EXCEPTION_ACCESS_VIOLATION &&
        g_race_page) {
        uintptr_t addr = (uintptr_t)ep->ExceptionRecord->ExceptionInformation[1];
        uintptr_t base = (uintptr_t)g_race_page;
        if (addr >= base && addr < base + 4096) {
            if (InterlockedIncrement(&g_veh_hits) >= 64)
                InterlockedExchange(&g_race_stop, 1);
            DWORD old = 0;
            VirtualProtect(g_race_page, 4096, PAGE_READWRITE, &old);
            return EXCEPTION_CONTINUE_EXECUTION;
        }
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

static DWORD WINAPI protect_flip_thread(LPVOID arg)
{
    (void)arg;
    DWORD old = 0;
    DWORD t0 = GetTickCount();
    while (!InterlockedCompareExchange(&g_race_stop, 0, 0) && GetTickCount() - t0 < 250) {
        VirtualProtect(g_race_page, 4096, PAGE_NOACCESS, &old);
        VirtualProtect(g_race_page, 4096, PAGE_READWRITE, &old);
        Sleep(0);
    }
    VirtualProtect(g_race_page, 4096, PAGE_READWRITE, &old);
    return 0;
}

static void test_wmvcore(const char *fifo_dir)
{
    HMODULE hw = LoadLibraryA("wmvcore.dll");
    CHECK(hw != NULL, "LoadLibraryA(wmvcore.dll)");
    if (!hw) return;

    typedef HRESULT (WINAPI *create_sync_fn)(void *, DWORD, IWMSyncReader_t **);
    typedef HRESULT (WINAPI *create_writer_fn)(void *, IWMWriter_t **);
    typedef HRESULT (WINAPI *create_fsink_fn)(IWMWriterFileSink_t **);
    typedef HRESULT (WINAPI *create_nsink_fn)(IWMWriterNetworkSink_t **);

    create_sync_fn   pSync   = (create_sync_fn)(void *)GetProcAddress(hw, "WMCreateSyncReader");
    create_writer_fn pWriter = (create_writer_fn)(void *)GetProcAddress(hw, "WMCreateWriter");
    create_fsink_fn  pFSink  = (create_fsink_fn)(void *)GetProcAddress(hw, "WMCreateWriterFileSink");
    create_nsink_fn  pNSink  = (create_nsink_fn)(void *)GetProcAddress(hw, "WMCreateWriterNetworkSink");
    CHECK(pSync && pWriter && pFSink && pNSink, "wmvcore exports");
    if (!pSync || !pWriter || !pFSink || !pNSink) return;

    /* Part A: SIB-IO-5 FIFO non-blocking open */
    if (fifo_dir && fifo_dir[0]) {
        WCHAR dir_w[400] = {0}, in_fifo[512] = {0}, out_fifo[512] = {0};
        MultiByteToWideChar(CP_UTF8, 0, fifo_dir, -1, dir_w, 400);
        _snwprintf(in_fifo, 512, L"%ls\\in.wmv", dir_w);
        _snwprintf(out_fifo, 512, L"%ls\\out.wmv", dir_w);

        IWMSyncReader_t *sr = NULL;
        if (SUCCEEDED(pSync(NULL, 0, &sr)) && sr) {
            HRESULT hr = sr->lpVtbl->Open(sr, in_fifo);
            CHECK(FAILED(hr), "SIB-IO-5 SyncReader::Open(FIFO) must fail without hanging, hr=0x%08lx", (unsigned long)hr);
            sr->lpVtbl->Release(sr);
        }

        IWMWriterFileSink_t *fs = NULL;
        if (SUCCEEDED(pFSink(&fs)) && fs) {
            HRESULT hr = fs->lpVtbl->Open(fs, out_fifo);
            CHECK(FAILED(hr), "SIB-IO-5 WriterFileSink::Open(FIFO) must fail without hanging, hr=0x%08lx", (unsigned long)hr);
            fs->lpVtbl->Release(fs);
        }

        IWMWriter_t *wr = NULL;
        if (SUCCEEDED(pWriter(NULL, &wr)) && wr) {
            HRESULT hr1 = wr->lpVtbl->SetOutputFilename(wr, out_fifo);
            CHECK(SUCCEEDED(hr1), "SIB-IO-5 Writer::SetOutputFilename(FIFO) hr=0x%08lx", (unsigned long)hr1);
            HRESULT hr2 = wr->lpVtbl->BeginWriting(wr);
            CHECK(FAILED(hr2), "SIB-IO-5 Writer::BeginWriting(FIFO) must fail without hanging, hr=0x%08lx", (unsigned long)hr2);
            wr->lpVtbl->Release(wr);
        }
    }

    /* Part B: LT-C3-01 concurrent VirtualProtect(PAGE_NOACCESS) race with VEH.
     * Before fix: lock-held *out = ... faults while tt_nosuspend > 0 -> tt_host_fault_fatal.
     * After fix: off-lock *out = ... faults cleanly into race_veh, restores PAGE_READWRITE, survives! */
    g_race_page = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(g_race_page != NULL, "VirtualAlloc g_race_page");
    if (g_race_page) {
        PVOID veh = AddVectoredExceptionHandler(1, race_veh);
        IWMWriterNetworkSink_t *ns = NULL;
        IWMWriter_t *wr = NULL;
        IWMWriterAdvanced_t *wa = NULL;
        IWMHeaderInfo_t *hi = NULL;
        CHECK(SUCCEEDED(pNSink(&ns)) && ns, "create WriterNetworkSink");
        CHECK(SUCCEEDED(pWriter(NULL, &wr)) && wr, "create Writer");
        if (wr) {
            wr->lpVtbl->QueryInterface(wr, &kIID_IWMWriterAdvanced, (void **)&wa);
            wr->lpVtbl->QueryInterface(wr, &kIID_IWMHeaderInfo, (void **)&hi);
        }
        CHECK(wa && hi, "QI IWMWriterAdvanced & IWMHeaderInfo");
        if (ns && wa && hi) {
            InterlockedExchange(&g_race_stop, 0);
            InterlockedExchange(&g_veh_hits, 0);
            HANDLE ht = CreateThread(NULL, 0, protect_flip_thread, NULL, 0, NULL);
            CHECK(ht != NULL, "CreateThread protect_flip_thread");
            if (ht) {
                DWORD t0 = GetTickCount();
                DWORD *p_dw = (DWORD *)g_race_page;
                WORD  *p_w  = (WORD *)(g_race_page + 64);
                QWORD_ *p_qw = (QWORD_ *)(g_race_page + 128);
                int iters = 0;
                while (!InterlockedCompareExchange(&g_race_stop, 0, 0) &&
                       GetTickCount() - t0 < 150 && iters < 200000) {
                    ns->lpVtbl->GetMaximumClients(ns, p_dw);
                    wa->lpVtbl->GetSinkCount(wa, p_dw);
                    wa->lpVtbl->GetWriterTime(wa, p_qw);
                    hi->lpVtbl->GetAttributeCount(hi, 0, p_w);
                    iters++;
                }
                InterlockedExchange(&g_race_stop, 1);
                WaitForSingleObject(ht, 5000);
                CloseHandle(ht);
                DWORD old = 0;
                VirtualProtect(g_race_page, 4096, PAGE_READWRITE, &old);
                /* Verify normal return values still work cleanly after race */
                DWORD mc = 0, sc = 99;
                WORD ac = 99;
                CHECK(ns->lpVtbl->GetMaximumClients(ns, &mc) == S_OK && mc == 5, "GetMaximumClients=%lu", (unsigned long)mc);
                CHECK(wa->lpVtbl->GetSinkCount(wa, &sc) == S_OK && sc == 0, "GetSinkCount=%lu", (unsigned long)sc);
                CHECK(hi->lpVtbl->GetAttributeCount(hi, 0, &ac) == S_OK, "GetAttributeCount");
            }
        }
        if (hi) hi->lpVtbl->Release(hi);
        if (wa) wa->lpVtbl->Release(wa);
        if (wr) wr->lpVtbl->Release(wr);
        if (ns) ns->lpVtbl->Release(ns);
        if (veh) RemoveVectoredExceptionHandler(veh);
        VirtualFree(g_race_page, 0, MEM_RELEASE);
        g_race_page = NULL;
    }
}

/* =========================================================================
 * 2. p4_tail_w4.cpp: SIB-ACP-4 (ATM*A/W), SIB-ACP-6 (MimeOle), LT-C2-06 (NX)
 * ========================================================================= */
static int g_atm_found_cafe_acp = 0;
static int WINAPI atm_enum_cb_acp(LPCSTR menu, int style, LPARAM lp)
{
    (void)style; (void)lp;
    /* "caf\xE9" in CP1252 (not UTF-8 "caf\xC3\xA9") */
    if (menu && strcmp(menu, "caf\xE9") == 0) g_atm_found_cafe_acp = 1;
    return 1;
}

typedef struct {
    BOOL fRfc1522Allowed;
    BOOL fRfc1522Used;
    BOOL fAllow8bit;
    HANDLE hRfc1522Cset;
} RFC1522INFO_T;

typedef struct {
    WORD vt;
    WORD r1, r2, r3;
    union {
        LPSTR pszVal;
        LPWSTR pwszVal;
        DWORD ulVal;
        struct { ULONG cb; BYTE *p; } blob;
    };
} MIME_PV_T;

typedef struct {
    DWORD cbSize;
    void *(WINAPI *pfnAlloc)(size_t);
    void (WINAPI *pfnFree)(void *);
} CRYPT_ENCODE_PARA_T;

static void test_p4_tail_w4(void *nx_ptr)
{
    /* Part A: atmlib.dll SIB-ACP-4 + LT-C2-06 */
    HMODULE hatm = LoadLibraryA("atmlib.dll");
    CHECK(hatm != NULL, "LoadLibraryA(atmlib.dll)");
    if (hatm) {
        typedef int (WINAPI *add_a_t)(LPCSTR, LPCSTR, int);
        typedef int (WINAPI *add_w_t)(LPCWSTR, LPCWSTR, int);
        typedef int (WINAPI *rem_w_t)(LPCWSTR, int);
        typedef int (WINAPI *avail_a_t)(LPCSTR, int, int, int, int);
        typedef int (WINAPI *avail_w_t)(LPCWSTR, int, int, int, int);
        typedef int (WINAPI *stat_a_t)(LPCSTR, int, LPCSTR, LPCSTR);
        typedef int (WINAPI *stat_w_t)(LPCWSTR, int, LPCWSTR, LPCWSTR);
        typedef int (WINAPI *paths_a_t)(LPCSTR, int, LPSTR, int, LPSTR, int);
        typedef int (WINAPI *paths_w_t)(LPCWSTR, int, LPWSTR, int, LPWSTR, int);
        typedef int (WINAPI *enum_a_t)(void *, LPARAM);
        typedef int (WINAPI *sub_a_t)(LPCSTR, int, LPCSTR, int);
        typedef int (WINAPI *rsub_w_t)(LPCWSTR, int);
        typedef int (WINAPI *outl_a_t)(HDC, UINT, const void *, void *, void *, void *, void *, void *);

        add_a_t   pAddA   = (add_a_t)(void *)GetProcAddress(hatm, "ATMAddFontA");
        add_w_t   pAddW   = (add_w_t)(void *)GetProcAddress(hatm, "ATMAddFontW");
        rem_w_t   pRemW   = (rem_w_t)(void *)GetProcAddress(hatm, "ATMRemoveFontW");
        avail_a_t pAvailA = (avail_a_t)(void *)GetProcAddress(hatm, "ATMFontAvailableA");
        avail_w_t pAvailW = (avail_w_t)(void *)GetProcAddress(hatm, "ATMFontAvailableW");
        stat_a_t  pStatA  = (stat_a_t)(void *)GetProcAddress(hatm, "ATMFontStatusA");
        stat_w_t  pStatW  = (stat_w_t)(void *)GetProcAddress(hatm, "ATMFontStatusW");
        paths_a_t pPathsA = (paths_a_t)(void *)GetProcAddress(hatm, "ATMGetFontPathsA");
        paths_w_t pPathsW = (paths_w_t)(void *)GetProcAddress(hatm, "ATMGetFontPathsW");
        enum_a_t  pEnumA  = (enum_a_t)(void *)GetProcAddress(hatm, "ATMEnumFontsA");
        sub_a_t   pSubA   = (sub_a_t)(void *)GetProcAddress(hatm, "ATMInstallSubstFontA");
        rsub_w_t  pRSubW  = (rsub_w_t)(void *)GetProcAddress(hatm, "ATMRemoveSubstFontW");
        outl_a_t  pOutlA  = (outl_a_t)(void *)GetProcAddress(hatm, "ATMGetOutlineA");

        CHECK(pAddA && pAddW && pRemW && pAvailA && pAvailW && pStatA && pStatW &&
              pPathsA && pPathsW && pEnumA && pSubA && pRSubW && pOutlA, "atmlib exports");
        if (pAddA && pAddW && pRemW && pAvailA && pAvailW && pStatA && pStatW &&
            pPathsA && pPathsW && pEnumA && pSubA && pRSubW && pOutlA) {
            /* W -> A interop for "café" (U+00E9 <-> CP1252 0xE9) */
            CHECK(pAddW(L"C:\\f\\caf\x00E9.pfm", L"C:\\f\\caf\x00E9.pfb", 0) == 0, "ATMAddFontW cafe");
            CHECK(pAvailA("caf\xE9", 0, 0, 400, 0) == 0, "SIB-ACP-4 ATMFontAvailableA finds W-added cafe");
            CHECK(pStatA("caf\xE9", 0, NULL, NULL) == 1, "SIB-ACP-4 ATMFontStatusA finds W-added cafe");
            CHECK(pStatW(L"caf\x00E9", 0, NULL, NULL) == 1, "SIB-ACP-4 ATMFontStatusW finds W-added cafe (no double conv)");
            char pfmA[128] = {0}, pfbA[128] = {0};
            CHECK(pPathsA("caf\xE9", 0, pfmA, sizeof(pfmA), pfbA, sizeof(pfbA)) == 0 &&
                  strcmp(pfmA, "C:\\f\\caf\xE9.pfm") == 0,
                  "SIB-ACP-4 ATMGetFontPathsA ACP output got '%s'", pfmA);
            g_atm_found_cafe_acp = 0;
            pEnumA((void *)atm_enum_cb_acp, 0);
            CHECK(g_atm_found_cafe_acp == 1, "SIB-ACP-4 ATMEnumFontsA emits ACP 'caf\\xE9'");

            /* A -> W interop for "naïve" (CP1252 0xEF <-> U+00EF) */
            CHECK(pAddA("C:\\f\\na\xEFve.pfm", "C:\\f\\na\xEFve.pfb", 0) == 0, "ATMAddFontA naive");
            CHECK(pAvailW(L"na\x00EFve", 0, 0, 400, 0) == 0, "SIB-ACP-4 ATMFontAvailableW finds A-added naive");
            CHECK(pStatW(L"na\x00EFve", 0, NULL, NULL) == 1, "SIB-ACP-4 ATMFontStatusW finds A-added naive");
            WCHAR pfmW[128] = {0}, pfbW[128] = {0};
            CHECK(pPathsW(L"na\x00EFve", 0, pfmW, 128, pfbW, 128) == 0 &&
                  wcscmp(pfmW, L"C:\\f\\na\x00EFve.pfm") == 0,
                  "SIB-ACP-4 ATMGetFontPathsW finds A-added naive");
            CHECK(pRemW(L"na\x00EFve", 0) == 0, "SIB-ACP-4 ATMRemoveFontW removes A-added naive");

            /* Subst A -> W interop */
            CHECK(pSubA("caf\xE9", 0, "Arial", 0) == 0, "ATMInstallSubstFontA cafe");
            CHECK(pRSubW(L"caf\x00E9", 0) == 0, "SIB-ACP-4 ATMRemoveSubstFontW removes A-added cafe subst");
            pRemW(L"caf\x00E9", 0);

            /* LT-C2-06: NX callback rejection */
            CHECK(pEnumA(nx_ptr, 0) == -11 /* ATM_BADPARM */, "LT-C2-06 ATMEnumFontsA rejects NX cb");
            HDC hdc = CreateCompatibleDC(NULL);
            if (hdc) {
                CHECK(pOutlA(hdc, 'A', NULL, nx_ptr, NULL, NULL, NULL, NULL) == -11,
                      "LT-C2-06 ATMGetOutlineA rejects NX lpMoveTo");
                DeleteDC(hdc);
            }
        }
    }

    /* Part B: inetcomm.dll SIB-ACP-6 + LT-C2-06 */
    HMODULE hinet = LoadLibraryA("inetcomm.dll");
    CHECK(hinet != NULL, "LoadLibraryA(inetcomm.dll)");
    if (hinet) {
        typedef HRESULT (WINAPI *dec_hdr_t)(HANDLE, LPCSTR, MIME_PV_T *, RFC1522INFO_T *);
        typedef HRESULT (WINAPI *enc_hdr_t)(HANDLE, const MIME_PV_T *, LPSTR *, RFC1522INFO_T *);
        typedef HRESULT (WINAPI *finfo_w_t)(LPWSTR, LPSTR *, LPSTR *, LPSTR *, LPWSTR *, LPSTR *);
        typedef BOOL    (WINAPI *ess_enc_t)(DWORD, LPCSTR, const void *, DWORD, const CRYPT_ENCODE_PARA_T *, void *, DWORD *);
        typedef BOOL    (WINAPI *ess_dec_t)(DWORD, LPCSTR, const BYTE *, DWORD, DWORD, const CRYPT_ENCODE_PARA_T *, void *, DWORD *);

        dec_hdr_t pDec   = (dec_hdr_t)(void *)GetProcAddress(hinet, "MimeOleDecodeHeader");
        enc_hdr_t pEnc   = (enc_hdr_t)(void *)GetProcAddress(hinet, "MimeOleEncodeHeader");
        finfo_w_t pInfoW = (finfo_w_t)(void *)GetProcAddress(hinet, "MimeOleGetFileInfoW");
        ess_enc_t pEssE  = (ess_enc_t)(void *)GetProcAddress(hinet, "EssContentHintEncodeEx");
        ess_dec_t pEssD  = (ess_dec_t)(void *)GetProcAddress(hinet, "EssContentHintDecodeEx");
        CHECK(pDec && pEnc && pInfoW && pEssE && pEssD, "inetcomm exports");
        if (pDec && pEnc && pInfoW && pEssE && pEssD) {
            /* Raw ACP input (not RFC2047) -> VT_LPWSTR must decode as ACP, not UTF-8 U+FFFD */
            MIME_PV_T pv;
            memset(&pv, 0, sizeof(pv));
            pv.vt = 31 /* VT_LPWSTR */;
            RFC1522INFO_T rfc;
            memset(&rfc, 0, sizeof(rfc));
            HRESULT hr = pDec(NULL, "caf\xE9", &pv, &rfc);
            CHECK(hr == S_OK && pv.pwszVal && wcscmp(pv.pwszVal, L"caf\x00E9") == 0 && !rfc.fRfc1522Used,
                  "SIB-ACP-6 MimeOleDecodeHeader raw ACP->LPWSTR hr=0x%08lx val[3]=0x%04x",
                  (unsigned long)hr, pv.pwszVal ? (unsigned)pv.pwszVal[3] : 0u);
            if (pv.pwszVal) CoTaskMemFree(pv.pwszVal);

            /* EncodeHeader VT_LPSTR ACP -> RFC2047 UTF-8 -> DecodeHeader VT_LPWSTR round-trip */
            MIME_PV_T pvIn;
            memset(&pvIn, 0, sizeof(pvIn));
            pvIn.vt = 30 /* VT_LPSTR */;
            pvIn.pszVal = (LPSTR)"caf\xE9";
            LPSTR enc = NULL;
            hr = pEnc(NULL, &pvIn, &enc, &rfc);
            CHECK(hr == S_OK && enc != NULL && rfc.fRfc1522Used, "SIB-ACP-6 MimeOleEncodeHeader ACP->RFC2047");
            if (enc) {
                memset(&pv, 0, sizeof(pv));
                pv.vt = 31;
                hr = pDec(NULL, enc, &pv, &rfc);
                CHECK(hr == S_OK && pv.pwszVal && wcscmp(pv.pwszVal, L"caf\x00E9") == 0 && rfc.fRfc1522Used,
                      "SIB-ACP-6 MimeOleEncodeHeader/DecodeHeader round-trip");
                if (pv.pwszVal) CoTaskMemFree(pv.pwszVal);
                CoTaskMemFree(enc);
            }

            /* MimeOleGetFileInfoW: non-ASCII extension must come back in ACP (not UTF-8) */
            LPSTR pri = NULL, sub = NULL, desc = NULL, extA = NULL;
            LPWSTR fnW = NULL;
            hr = pInfoW(L"C:\\docs\\r\x00E9sum\x00E9.t\x00E9xt", &pri, &sub, &desc, &fnW, &extA);
            CHECK(hr == S_OK && fnW && wcscmp(fnW, L"r\x00E9sum\x00E9.t\x00E9xt") == 0 &&
                  extA && strcmp(extA, ".t\xE9xt") == 0,
                  "SIB-ACP-6 MimeOleGetFileInfoW ACP ext got '%s'", extA ? extA : "(null)");
            if (pri) CoTaskMemFree(pri);
            if (sub) CoTaskMemFree(sub);
            if (desc) CoTaskMemFree(desc);
            if (fnW) CoTaskMemFree(fnW);
            if (extA) CoTaskMemFree(extA);

            /* LT-C2-06: EssContentHintEncodeEx/DecodeEx reject NX pfnAlloc */
            DWORD dummy = 0x12345678u;
            CRYPT_ENCODE_PARA_T para;
            para.cbSize = sizeof(para);
            para.pfnAlloc = (void *(WINAPI *)(size_t))nx_ptr;
            para.pfnFree = NULL;
            void *out_ptr = NULL;
            DWORD cb = 0;
            SetLastError(0);
            BOOL okE = pEssE(1, NULL, &dummy, 0x00008000u /* CRYPT_ENCODE_ALLOC_FLAG */, &para, &out_ptr, &cb);
            CHECK(!okE && GetLastError() == ERROR_INVALID_PARAMETER,
                  "LT-C2-06 EssContentHintEncodeEx rejects NX pfnAlloc ok=%d gle=%lu", okE, (unsigned long)GetLastError());

            BYTE der[24] = {0};
            DWORD dcb = sizeof(der);
            BOOL okNorm = pEssE(1, NULL, &dummy, 0, NULL, der, &dcb);
            CHECK(okNorm && dcb >= 7, "EssContentHintEncodeEx normal");
            if (okNorm) {
                out_ptr = NULL; cb = 0;
                SetLastError(0);
                BOOL okD = pEssD(1, NULL, der, dcb, 0x00008000u, &para, &out_ptr, &cb);
                CHECK(!okD && GetLastError() == ERROR_INVALID_PARAMETER,
                      "LT-C2-06 EssContentHintDecodeEx rejects NX pfnAlloc ok=%d gle=%lu", okD, (unsigned long)GetLastError());
            }
        }
    }
}

/* =========================================================================
 * 3. p4_tail_w2.cpp: SIB-ACP-8 (ntprint INF ANSI vs UTF-8 BOM decoding)
 * ========================================================================= */
static void test_p4_tail_w2(void)
{
    HMODULE hntp = LoadLibraryA("ntprint.dll");
    CHECK(hntp != NULL, "LoadLibraryA(ntprint.dll)");
    if (!hntp) return;

    typedef HANDLE (WINAPI *cre_t)(HWND);
    typedef BOOL   (WINAPI *des_t)(HANDLE);
    typedef BOOL   (WINAPI *bld_t)(HANDLE, LPCWSTR, BOOL);
    typedef void  *(WINAPI *fnam_t)(HANDLE, LPCWSTR);
    typedef void   (WINAPI *dfnam_t)(void *);

    cre_t   pCre  = (cre_t)(void *)GetProcAddress(hntp, "PSetupCreatePrinterDeviceInfoList");
    des_t   pDes  = (des_t)(void *)GetProcAddress(hntp, "PSetupDestroyPrinterDeviceInfoList");
    bld_t   pBld  = (bld_t)(void *)GetProcAddress(hntp, "PSetupBuildDriversFromPath");
    fnam_t  pFnam = (fnam_t)(void *)GetProcAddress(hntp, "PSetupDriverInfoFromName");
    dfnam_t pDFn  = (dfnam_t)(void *)GetProcAddress(hntp, "PSetupDestroySelectedDriverInfo");
    CHECK(pCre && pDes && pBld && pFnam && pDFn, "ntprint exports");
    if (!pCre || !pDes || !pBld || !pFnam || !pDFn) return;

    WCHAR tmp[MAX_PATH] = {0};
    GetTempPathW(MAX_PATH, tmp);
    WCHAR inf_acp[MAX_PATH], inf_bom[MAX_PATH];
    _snwprintf(inf_acp, MAX_PATH, L"%lssib_acp_1440.inf", tmp);
    _snwprintf(inf_bom, MAX_PATH, L"%lssib_bom_1440.inf", tmp);

    /* ANSI CP1252 INF (no BOM): [Manuf\xE9] / "Pr\xFCnter" */
    {
        HANDLE f = CreateFileW(inf_acp, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        CHECK(f != INVALID_HANDLE_VALUE, "create inf_acp");
        if (f != INVALID_HANDLE_VALUE) {
            const char txt[] = "[Manuf\xE9]\r\n\"Pr\xFCnter\" = DRV_ACP\r\n";
            DWORD bw = 0;
            WriteFile(f, txt, (DWORD)(sizeof(txt) - 1), &bw, NULL);
            CloseHandle(f);
        }
        HANDLE lst = pCre(NULL);
        CHECK(lst != NULL, "PSetupCreatePrinterDeviceInfoList (acp)");
        if (lst) {
            CHECK(pBld(lst, inf_acp, TRUE), "PSetupBuildDriversFromPath(acp)");
            void *di = pFnam(lst, L"Pr\x00FCnter");
            CHECK(di != NULL, "SIB-ACP-8 ntprint ANSI CP1252 INF decoded 'Pr\\xFCnter' -> U+00FC");
            if (di) pDFn(di);
            pDes(lst);
        }
        DeleteFileW(inf_acp);
    }

    /* UTF-8 with BOM INF on line 1: \xEF\xBB\xBF[Manuf\xC3\xA9] / "Pr\xC3\xBCnter" */
    {
        HANDLE f = CreateFileW(inf_bom, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        CHECK(f != INVALID_HANDLE_VALUE, "create inf_bom");
        if (f != INVALID_HANDLE_VALUE) {
            const char txt[] = "\xEF\xBB\xBF[Manuf\xC3\xA9]\r\n\"Pr\xC3\xBCnter\" = DRV_UTF8\r\n";
            DWORD bw = 0;
            WriteFile(f, txt, (DWORD)(sizeof(txt) - 1), &bw, NULL);
            CloseHandle(f);
        }
        HANDLE lst = pCre(NULL);
        CHECK(lst != NULL, "PSetupCreatePrinterDeviceInfoList (bom)");
        if (lst) {
            CHECK(pBld(lst, inf_bom, TRUE), "PSetupBuildDriversFromPath(bom)");
            void *di = pFnam(lst, L"Pr\x00FCnter");
            CHECK(di != NULL, "SIB-ACP-8 ntprint UTF-8 BOM INF decoded line-1 section & 'Pr\\xC3\\xBCnter' -> U+00FC");
            if (di) pDFn(di);
            pDes(lst);
        }
        DeleteFileW(inf_bom);
    }
}

/* =========================================================================
 * 4. p4_tail_w1.cpp: SIB-ACP-8 (RouterLogRegisterA) + LT-C2-06 (NX callbacks)
 * ========================================================================= */
static void test_p4_tail_w1(void *nx_ptr)
{
    HMODULE hrt = LoadLibraryA("rtutils.dll");
    CHECK(hrt != NULL, "LoadLibraryA(rtutils.dll)");
    if (!hrt) return;

    typedef HANDLE (WINAPI *rl_rega_t)(LPCSTR);
    typedef HANDLE (WINAPI *rl_regw_t)(LPCWSTR);
    typedef void   (WINAPI *rl_dereg_t)(HANDLE);
    typedef DWORD  (WINAPI *qwi_t)(void *, PVOID, BOOL);
    typedef DWORD  (WINAPI *sioc_t)(HANDLE, void *);

    rl_rega_t  pRegA   = (rl_rega_t)(void *)GetProcAddress(hrt, "RouterLogRegisterA");
    rl_regw_t  pRegW   = (rl_regw_t)(void *)GetProcAddress(hrt, "RouterLogRegisterW");
    rl_dereg_t pDereg  = (rl_dereg_t)(void *)GetProcAddress(hrt, "RouterLogDeregisterA");
    rl_dereg_t pDeregW = (rl_dereg_t)(void *)GetProcAddress(hrt, "RouterLogDeregisterW");
    qwi_t      pQwi    = (qwi_t)(void *)GetProcAddress(hrt, "QueueWorkItem");
    sioc_t     pSioc   = (sioc_t)(void *)GetProcAddress(hrt, "SetIoCompletionProc");
    CHECK(pRegA && pRegW && pDereg && pDeregW && pQwi && pSioc, "rtutils exports");
    if (!pRegA || !pRegW || !pDereg || !pDeregW || !pQwi || !pSioc) return;

    HANDLE hlog = pRegA("caf\xE9_src");
    CHECK(hlog != NULL, "SIB-ACP-8 RouterLogRegisterA non-ASCII ACP");
    if (hlog) pDereg(hlog);
    HANDLE hlogW = pRegW(L"caf\x00E9_src");
    CHECK(hlogW != NULL, "SIB-ACP-8 RouterLogRegisterW non-ASCII UTF-16");
    if (hlogW) pDeregW(hlogW);

    /* LT-C2-06: NX callback rejection */
    CHECK(pQwi(nx_ptr, NULL, FALSE) == ERROR_INVALID_PARAMETER, "LT-C2-06 QueueWorkItem rejects NX callback");
    HANDLE hev = CreateEventW(NULL, TRUE, FALSE, NULL);
    if (hev) {
        CHECK(pSioc(hev, nx_ptr) == ERROR_INVALID_PARAMETER, "LT-C2-06 SetIoCompletionProc rejects NX callback");
        CloseHandle(hev);
    }
}

/* =========================================================================
 * 5. p3_nobuiltin_a.cpp: SIB-ACP-8 (WDS ACP/UTF-8) + LT-C2-06 (NX callbacks)
 * ========================================================================= */
static void test_p3_nobuiltin_a(void *nx_ptr)
{
    HMODULE hwds = LoadLibraryA("wdscore.dll");
    CHECK(hwds != NULL, "LoadLibraryA(wdscore.dll)");
    if (hwds) {
        typedef void     *(WINAPI *init_t)(void *, DWORD, const WCHAR *);
        typedef void      (WINAPI *dest_t)(void);
        typedef void     *(WINAPI *pmsg_va_t)(DWORD, const char *, void *);
        typedef void     *(__cdecl *pmsg_ifa_t)(BOOL, DWORD, const char *, ...);
        typedef BOOL      (WINAPI *set_a_t)(void *, DWORD, const char *, const char *, DWORD, const char *, void *);
        typedef BOOL      (WINAPI *set_w_t)(void *, DWORD, const WCHAR *, const WCHAR *, DWORD, const WCHAR *, void *);
        typedef ULONG_PTR (WINAPI *sub_t)(DWORD, const WCHAR *, DWORD, void *, void *);
        typedef BOOL      (WINAPI *iter_t)(DWORD, const WCHAR *, void *, void *);

        init_t     pInit  = (init_t)(void *)GetProcAddress(hwds, "WdsSetupLogInit");
        dest_t     pDest  = (dest_t)(void *)GetProcAddress(hwds, "WdsSetupLogDestroy");
        pmsg_va_t  pVA    = (pmsg_va_t)(void *)GetProcAddress(hwds, "ConstructPartialMsgVA");
        pmsg_ifa_t pIfA   = (pmsg_ifa_t)(void *)GetProcAddress(hwds, "ConstructPartialMsgIfA");
        set_a_t    pSetA  = (set_a_t)(void *)GetProcAddress(hwds, "WdsSetLogMessageA");
        set_w_t    pSetW  = (set_w_t)(void *)GetProcAddress(hwds, "WdsSetLogMessageW");
        sub_t      pSub   = (sub_t)(void *)GetProcAddress(hwds, "WdsSubscribeEx");
        iter_t     pIter  = (iter_t)(void *)GetProcAddress(hwds, "WdsIterateQueue");
        CHECK(pInit && pDest && pVA && pIfA && pSetA && pSetW && pSub && pIter, "wdscore exports");
        if (pInit && pDest && pVA && pIfA && pSetA && pSetW && pSub && pIter) {
            void *log = pInit(NULL, 0, NULL);
            CHECK(log != NULL, "WdsSetupLogInit");
            void *m1 = pVA(0, "caf\xE9", NULL);
            CHECK(m1 != NULL && pSetA(m1, 0, "mod\xE9", "fn\xFC", 1, "f\xE9.c", NULL),
                  "SIB-ACP-8 ConstructPartialMsgVA + WdsSetLogMessageA non-ASCII ACP");
            void *m2 = pIfA(TRUE, 0, "na\xEFve");
            CHECK(m2 != NULL && pSetW(m2, 0, L"mod\x00E9", L"fn\x00FC", 2, L"f\x00E9.c", NULL),
                  "SIB-ACP-8 ConstructPartialMsgIfA + WdsSetLogMessageW non-ASCII");
            pDest();

            /* LT-C2-06: NX callback rejection */
            SetLastError(0);
            CHECK(pSub(1, L"ev", 0, nx_ptr, NULL) == 0 && GetLastError() == ERROR_INVALID_PARAMETER,
                  "LT-C2-06 WdsSubscribeEx rejects NX callback");
            SetLastError(0);
            CHECK(!pIter(1, NULL, nx_ptr, NULL) && GetLastError() == ERROR_INVALID_PARAMETER,
                  "LT-C2-06 WdsIterateQueue rejects NX callback");
        }
    }

    HMODULE hfe = LoadLibraryA("feclient.dll");
    CHECK(hfe != NULL, "LoadLibraryA(feclient.dll)");
    if (hfe) {
        typedef DWORD (WINAPI *read_raw_t)(void *, void *, void *);
        typedef DWORD (WINAPI *write_raw_t)(void *, void *, void *);
        read_raw_t  pReadRaw  = (read_raw_t)(void *)GetProcAddress(hfe, "EfsClientReadFileRaw");
        write_raw_t pWriteRaw = (write_raw_t)(void *)GetProcAddress(hfe, "EfsClientWriteFileRaw");
        CHECK(pReadRaw && pWriteRaw, "feclient exports");
        if (pReadRaw && pWriteRaw) {
            int dummy_ctx = 1;
            CHECK(pReadRaw(nx_ptr, NULL, &dummy_ctx) == ERROR_INVALID_PARAMETER,
                  "LT-C2-06 EfsClientReadFileRaw rejects NX callback");
            CHECK(pWriteRaw(nx_ptr, NULL, &dummy_ctx) == ERROR_INVALID_PARAMETER,
                  "LT-C2-06 EfsClientWriteFileRaw rejects NX callback");
        }
    }
}

/* =========================================================================
 * 6. wintab32.cpp: SIB-ACP-7 (WTMgrConfigReplaceExA / WTMgrPacketHookExA)
 * ========================================================================= */
static void test_wintab32(void)
{
    HMODULE hwt = LoadLibraryA("wintab32.dll");
    CHECK(hwt != NULL, "LoadLibraryA(wintab32.dll)");
    if (!hwt) return;

    typedef HANDLE (WINAPI *mopen_t)(HWND, UINT);
    typedef BOOL   (WINAPI *mclose_t)(HANDLE);
    typedef BOOL   (WINAPI *cfg_a_t)(HANDLE, BOOL, LPSTR, LPSTR);
    typedef HANDLE (WINAPI *hk_a_t)(HANDLE, int, LPSTR, LPSTR);
    typedef BOOL   (WINAPI *unhk_t)(HANDLE);

    mopen_t  pOpen  = (mopen_t)(void *)GetProcAddress(hwt, "WTMgrOpen");
    mclose_t pClose = (mclose_t)(void *)GetProcAddress(hwt, "WTMgrClose");
    cfg_a_t  pCfgA  = (cfg_a_t)(void *)GetProcAddress(hwt, "WTMgrConfigReplaceExA");
    hk_a_t   pHkA   = (hk_a_t)(void *)GetProcAddress(hwt, "WTMgrPacketHookExA");
    unhk_t   pUnhk  = (unhk_t)(void *)GetProcAddress(hwt, "WTMgrPacketUnhook");
    CHECK(pOpen && pClose && pCfgA && pHkA && pUnhk, "wintab32 exports");
    if (!pOpen || !pClose || !pCfgA || !pHkA || !pUnhk) return;

    HANDLE mgr = pOpen(NULL, 1);
    CHECK(mgr != NULL, "WTMgrOpen");
    if (mgr) {
        CHECK(pCfgA(mgr, TRUE, (LPSTR)"caf\xE9.dll", (LPSTR)"Cfg\xFC"), "SIB-ACP-7 WTMgrConfigReplaceExA non-ASCII ACP");
        CHECK(pCfgA(mgr, FALSE, NULL, NULL), "WTMgrConfigReplaceExA uninstall");
        HANDLE hk = pHkA(mgr, 1, (LPSTR)"caf\xE9.dll", (LPSTR)"Hook\xFC");
        CHECK(hk != NULL, "SIB-ACP-7 WTMgrPacketHookExA non-ASCII ACP");
        if (hk) CHECK(pUnhk(hk), "WTMgrPacketUnhook");
        CHECK(pClose(mgr), "WTMgrClose");
    }
}

/* =========================================================================
 * 7. cfb.cpp: SIB-OOM-5 (cap excessive FAT upfront + valid CFB round-trip)
 * ========================================================================= */
static void wr16_le(BYTE *p, WORD v) { p[0] = (BYTE)v; p[1] = (BYTE)(v >> 8); }
static void wr32_le(BYTE *p, DWORD v) { p[0] = (BYTE)v; p[1] = (BYTE)(v >> 8); p[2] = (BYTE)(v >> 16); p[3] = (BYTE)(v >> 24); }

typedef struct {
    const ILockBytesVtbl *lpVtbl;
    uint64_t fsize;
    DWORD nfat;
    int read_calls;
} huge_fat_lb;

static HRESULT WINAPI hlb_qi(ILockBytes *s, REFIID r, void **p) { *p = s; (void)r; return S_OK; }
static ULONG   WINAPI hlb_ar(ILockBytes *s) { (void)s; return 2; }
static ULONG   WINAPI hlb_rl(ILockBytes *s) { (void)s; return 1; }
static HRESULT WINAPI hlb_readat(ILockBytes *self, ULARGE_INTEGER off, void *pv, ULONG cb, ULONG *pcbRead)
{
    huge_fat_lb *m = (huge_fat_lb *)self;
    m->read_calls++;
    if (off.QuadPart > 0) {
        if (pcbRead) *pcbRead = 0;
        return STG_E_ACCESSDENIED;
    }
    memset(pv, 0, cb);
    if (cb >= 512) {
        static const BYTE sig[8] = { 0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1 };
        BYTE *b = (BYTE *)pv;
        memcpy(b, sig, 8);
        wr16_le(b + 0x18, 0x003E);
        wr16_le(b + 0x1A, 4);      /* v4 */
        wr16_le(b + 0x1C, 0xFFFE);
        wr16_le(b + 0x1E, 12);     /* 4096-byte sectors */
        wr16_le(b + 0x20, 6);
        wr32_le(b + 0x2C, m->nfat);
        wr32_le(b + 0x30, 0);
        wr32_le(b + 0x38, 4096);
        wr32_le(b + 0x3C, 0xFFFFFFFEu);
        wr32_le(b + 0x44, 1);
        for (int i = 0; i < 109; i++) wr32_le(b + 0x4C + i * 4, (DWORD)i);
    }
    if (pcbRead) *pcbRead = cb;
    return S_OK;
}
static HRESULT WINAPI hlb_writeat(ILockBytes *s, ULARGE_INTEGER o, const void *p, ULONG c, ULONG *w) { (void)s; (void)o; (void)p; (void)c; (void)w; return STG_E_ACCESSDENIED; }
static HRESULT WINAPI hlb_flush(ILockBytes *s) { (void)s; return S_OK; }
static HRESULT WINAPI hlb_setsize(ILockBytes *s, ULARGE_INTEGER n) { (void)s; (void)n; return STG_E_ACCESSDENIED; }
static HRESULT WINAPI hlb_lock(ILockBytes *s, ULARGE_INTEGER o, ULARGE_INTEGER c, DWORD t) { (void)s; (void)o; (void)c; (void)t; return S_OK; }
static HRESULT WINAPI hlb_unlock(ILockBytes *s, ULARGE_INTEGER o, ULARGE_INTEGER c, DWORD t) { (void)s; (void)o; (void)c; (void)t; return S_OK; }
static HRESULT WINAPI hlb_stat(ILockBytes *self, STATSTG *ps, DWORD f)
{
    huge_fat_lb *m = (huge_fat_lb *)self;
    (void)f;
    memset(ps, 0, sizeof(*ps));
    ps->type = STGTY_LOCKBYTES;
    ps->cbSize.QuadPart = m->fsize;
    return S_OK;
}
static const ILockBytesVtbl g_hlb_vtbl = {
    hlb_qi, hlb_ar, hlb_rl, hlb_readat, hlb_writeat, hlb_flush, hlb_setsize, hlb_lock, hlb_unlock, hlb_stat
};

static void test_cfb_oom(void)
{
    /* v4 (4096B sectors, 1024 entries/sector): fsize = 32 GiB, nfat = 4194305 (> 2^32 [MS-CFB] FAT entries) */
    huge_fat_lb lb = { &g_hlb_vtbl, 32ULL << 30, 4194305u, 0 };
    IStorage *stg = NULL;
    HRESULT hr = StgOpenStorageOnILockBytes((ILockBytes *)&lb, NULL, STGM_READ | STGM_SHARE_EXCLUSIVE, NULL, 0, &stg);
    CHECK(hr == STG_E_INSUFFICIENTMEMORY && lb.read_calls == 1,
          "SIB-OOM-5 >2^32-entry FAT rejected upfront hr=0x%08lx read_calls=%d", (unsigned long)hr, lb.read_calls);
    if (stg) IStorage_Release(stg);

    /* Valid compound file create + reopen round-trip */
    ILockBytes *mem_lb = NULL;
    hr = CreateILockBytesOnHGlobal(NULL, TRUE, &mem_lb);
    CHECK(SUCCEEDED(hr) && mem_lb, "CreateILockBytesOnHGlobal");
    if (mem_lb) {
        IStorage *s1 = NULL;
        hr = StgCreateDocfileOnILockBytes(mem_lb, STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, &s1);
        CHECK(SUCCEEDED(hr) && s1, "StgCreateDocfileOnILockBytes hr=0x%08lx", (unsigned long)hr);
        if (s1) {
            IStream *stm = NULL;
            hr = IStorage_CreateStream(s1, L"Data", STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, 0, &stm);
            CHECK(SUCCEEDED(hr) && stm, "CreateStream");
            if (stm) {
                ULONG bw = 0;
                const char payload[] = "cfb-ok";
                IStream_Write(stm, payload, sizeof(payload), &bw);
                IStream_Release(stm);
            }
            IStorage_Commit(s1, STGC_DEFAULT);
            IStorage_Release(s1);
        }
        IStorage *s2 = NULL;
        hr = StgOpenStorageOnILockBytes(mem_lb, NULL, STGM_READWRITE | STGM_SHARE_EXCLUSIVE, NULL, 0, &s2);
        CHECK(SUCCEEDED(hr) && s2, "StgOpenStorageOnILockBytes RW check_writable mini-stream hr=0x%08lx", (unsigned long)hr);
        if (s2) {
            IStream *stm = NULL;
            hr = IStorage_OpenStream(s2, L"Data", NULL, STGM_READ | STGM_SHARE_EXCLUSIVE, 0, &stm);
            CHECK(SUCCEEDED(hr) && stm, "OpenStream mini-stream after RW reopen");
            if (stm) {
                char buf[16] = {0};
                ULONG br = 0;
                IStream_Read(stm, buf, sizeof(buf), &br);
                CHECK(br == 7 && strcmp(buf, "cfb-ok") == 0, "mini-stream payload round-trip got '%s'", buf);
                IStream_Release(stm);
            }
            IStorage_Release(s2);
        }
        ILockBytes_Release(mem_lb);
    }
}

/* =========================================================================
 * 8. shobj.cpp: SIB-IO-10 (named section create/open under SIGUSR1 storm)
 * ========================================================================= */
typedef struct {
    HANDLE target;
    volatile LONG stop;
} suspend_storm_ctx;

static DWORD WINAPI suspend_storm_thread(LPVOID arg)
{
    suspend_storm_ctx *c = (suspend_storm_ctx *)arg;
    DWORD t0 = GetTickCount();
    int n = 0;
    while (!InterlockedCompareExchange(&c->stop, 0, 0) && GetTickCount() - t0 < 1500) {
        DWORD r = SuspendThread(c->target);
        if (r != (DWORD)-1) ResumeThread(c->target);
        if ((++n & 7) == 0) Sleep(1);
        else Sleep(0);
    }
    return 0;
}

static void test_shobj_eintr(void)
{
    HANDLE cur = NULL;
    CHECK(DuplicateHandle(GetCurrentProcess(), GetCurrentThread(), GetCurrentProcess(), &cur,
                          THREAD_SUSPEND_RESUME, FALSE, 0), "DuplicateHandle current thread");
    if (!cur) return;

    suspend_storm_ctx ctx = { cur, 0 };
    HANDLE ht = CreateThread(NULL, 0, suspend_storm_thread, &ctx, 0, NULL);
    CHECK(ht != NULL, "CreateThread suspend_storm_thread");
    if (ht) {
        DWORD pid = GetCurrentProcessId();
        for (int i = 0; i < 60; i++) {
            WCHAR name[96];
            _snwprintf(name, 96, L"Local\\sib_shobj_1440_%lu_%d", (unsigned long)pid, i);
            HANDLE hm = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 4096, name);
            CHECK(hm != NULL, "SIB-IO-10 CreateFileMappingW iter=%d gle=%lu", i, (unsigned long)GetLastError());
            if (hm) {
                HANDLE ho = OpenFileMappingW(FILE_MAP_ALL_ACCESS, FALSE, name);
                CHECK(ho != NULL, "SIB-IO-10 OpenFileMappingW iter=%d gle=%lu", i, (unsigned long)GetLastError());
                void *v = MapViewOfFile(hm, FILE_MAP_ALL_ACCESS, 0, 0, 4096);
                CHECK(v != NULL, "SIB-IO-10 MapViewOfFile iter=%d", i);
                if (v) {
                    *(DWORD *)v = 0x5A5A0000u + (DWORD)i;
                    UnmapViewOfFile(v);
                }
                if (ho) CloseHandle(ho);
                CloseHandle(hm);
            }
        }
        InterlockedExchange(&ctx.stop, 1);
        WaitForSingleObject(ht, 5000);
        CloseHandle(ht);
    }
    CloseHandle(cur);
}

int main(int argc, char **argv)
{
    const char *fifo_dir = (argc > 1) ? argv[1] : NULL;
    void *nx_ptr = alloc_nx_page();
    CHECK(nx_ptr != NULL, "alloc_nx_page");
    if (!nx_ptr) return 1;

    test_wmvcore(fifo_dir);
    test_p4_tail_w4(nx_ptr);
    test_p4_tail_w2();
    test_p4_tail_w1(nx_ptr);
    test_p3_nobuiltin_a(nx_ptr);
    test_wintab32();
    test_cfb_oom();
    test_shobj_eintr();

    VirtualFree(nx_ptr, 0, MEM_RELEASE);

    if (g_fails) {
        fprintf(stderr, "TEST_SIB_WMV_P4_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_SIB_WMV_P4_1440 OK\n");
    return 0;
}

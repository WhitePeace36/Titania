/*
 * Hunt 37 P1 DDE + XAudio2 + VFW + DSSENH regression test:
 *   1. dde.cpp (H37-UNIFY-04 + H37-SC-07):
 *      - read_conv_context / DdeQueryConvInfo / DdeSetQualityOfService fault-safe peek/poke
 *        (zero SIGSEGV on straddling RW->NOACCESS/RO pages, zero RW->RO partial clobbers,
 *         zero concurrent-VirtualProtect TOCTOU crashes).
 *      - Artificial 16 MiB cap lifted on WM_DDE_POKE and WM_DDE_EXECUTE (> 16 MiB payloads
 *        delivered intact end-to-end).
 *   2. xaudio2.cpp (H37-UNIFY-04):
 *      - parse_src_format fault-safe single-snapshot peeking (straddling WAVEFORMATEX /
 *        WAVEFORMATEXTENSIBLE / ADPCM tails and concurrent VirtualProtect TOCTOU).
 *   3. vfw_codecs.cpp (H37-UNIFY-04):
 *      - read_bih / fill_icinfo / ICM_DECOMPRESS_GET_FORMAT / MCI_GETDEVCAPS fault-safe
 *        peek/poke (straddling RW->NOACCESS/RO pages, zero RW->RO partial clobbers,
 *        concurrent VirtualProtect TOCTOU).
 *   4. dssenh.cpp (H37-UNIFY-05 + H34-CONT-16):
 *      - Multi-threaded concurrent read-mostly lookup (ScopedRdLock) + write/alloc
 *        (ScopedWrLock + OOM-probed map inserts) with handle uniqueness & SHA-1 parity,
 *        plus fault-safe handle out-pointer writes (zero partial clobbers on RW->RO).
 */
#define COBJMACROS
#define INITGUID
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <ddeml.h>
#include <dde.h>
#include <mmreg.h>
#include <xaudio2.h>
#include <mmsystem.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fail = 0;
#define CHECK(cond, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [h37_p1_dde_xa2_vfw:%d]: ", __LINE__); \
        fprintf(stderr, __VA_ARGS__); \
        fprintf(stderr, " (gle=%lu)\n", (unsigned long)GetLastError()); \
        g_fail++; \
    } \
} while (0)

/* Two-page guard buffer: page 0 = RW, page 1 = prot (PAGE_NOACCESS or PAGE_READONLY). */
static BYTE *alloc_guard_pair(DWORD page1_prot)
{
    BYTE *p = (BYTE *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!p) return NULL;
    DWORD old = 0;
    if (!VirtualProtect(p + 4096, 4096, page1_prot, &old)) {
        VirtualFree(p, 0, MEM_RELEASE);
        return NULL;
    }
    return p;
}

typedef struct FlipCtx {
    void *page;
    volatile LONG stop;
} FlipCtx;

static DWORD WINAPI page_flipper_thread(LPVOID arg)
{
    FlipCtx *fc = (FlipCtx *)arg;
    DWORD old = 0;
    while (!InterlockedCompareExchange(&fc->stop, 0, 0)) {
        VirtualProtect(fc->page, 4096, PAGE_NOACCESS, &old);
        SwitchToThread();
        VirtualProtect(fc->page, 4096, PAGE_READWRITE, &old);
    }
    VirtualProtect(fc->page, 4096, PAGE_READWRITE, &old);
    return 0;
}

/* ================================================================== 1. DDE */

static DWORD g_dde_srv_inst = 0;
static int g_dde_poke_seen = 0;
static DWORD g_dde_poke_len = 0;
static BYTE g_dde_poke_first = 0, g_dde_poke_mid = 0, g_dde_poke_last = 0;
static int g_dde_exec_seen = 0;
static DWORD g_dde_exec_len = 0;
static WCHAR g_dde_exec_first = 0, g_dde_exec_mid = 0, g_dde_exec_last = 0;

static HDDEDATA CALLBACK dde_srv_cb(UINT uType, UINT uFmt, HCONV hconv, HSZ hsz1, HSZ hsz2,
                                    HDDEDATA hdata, ULONG_PTR d1, ULONG_PTR d2)
{
    (void)uFmt; (void)hconv; (void)hsz1; (void)hsz2; (void)d1; (void)d2;
    switch (uType) {
    case XTYP_CONNECT:
    case XTYP_CONNECT_CONFIRM:
        return (HDDEDATA)TRUE;
    case XTYP_POKE: {
        DWORD sz = 0;
        LPBYTE ptr = DdeAccessData(hdata, &sz);
        g_dde_poke_seen++;
        g_dde_poke_len = sz;
        if (ptr && sz > 0) {
            g_dde_poke_first = ptr[0];
            g_dde_poke_mid = ptr[sz / 2];
            g_dde_poke_last = ptr[sz - 1];
        }
        if (ptr) DdeUnaccessData(hdata);
        return (HDDEDATA)DDE_FACK;
    }
    case XTYP_EXECUTE: {
        DWORD sz = 0;
        LPBYTE ptr = DdeAccessData(hdata, &sz);
        g_dde_exec_seen++;
        g_dde_exec_len = sz;
        if (ptr && sz >= 4) {
            const WCHAR *w = (const WCHAR *)ptr;
            DWORD n = sz / sizeof(WCHAR);
            g_dde_exec_first = w[0];
            g_dde_exec_mid = w[n / 2];
            g_dde_exec_last = (n >= 2) ? w[n - 2] : 0;
        }
        if (ptr) DdeUnaccessData(hdata);
        return (HDDEDATA)DDE_FACK;
    }
    default:
        return NULL;
    }
}

static HWND g_raw_srv = NULL;
static int g_raw_acks = 0;
static UINT_PTR g_ack_lo = 0;

static LRESULT CALLBACK raw_cli_proc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp)
{
    if (msg == WM_DDE_ACK) {
        if (!g_raw_srv) {
            g_raw_srv = (HWND)wp;
        } else {
            UINT_PTR lo = 0, hi = 0;
            UnpackDDElParam(WM_DDE_ACK, lp, &lo, &hi);
            FreeDDElParam(WM_DDE_ACK, lp);
            g_ack_lo = lo;
            g_raw_acks++;
        }
        return 0;
    }
    return DefWindowProcW(hwnd, msg, wp, lp);
}

static void pump_until(const int *counter, int want, DWORD timeout_ms)
{
    DWORD end = GetTickCount() + timeout_ms;
    MSG msg;
    while (*counter < want && (LONG)(end - GetTickCount()) > 0) {
        while (PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE)) DispatchMessageW(&msg);
        if (*counter < want) Sleep(2);
    }
}

static void test_dde(void)
{
    g_dde_srv_inst = 0;
    CHECK(DdeInitializeW(&g_dde_srv_inst, dde_srv_cb, APPCLASS_STANDARD, 0) == DMLERR_NO_ERROR,
          "DdeInitializeW srv failed");
    HSZ hSvc = DdeCreateStringHandleW(g_dde_srv_inst, L"H37DdeSrv1440", CP_WINUNICODE);
    HSZ hTop = DdeCreateStringHandleW(g_dde_srv_inst, L"H37Topic", CP_WINUNICODE);
    CHECK(hSvc && hTop, "create HSZ");
    CHECK(DdeNameService(g_dde_srv_inst, hSvc, NULL, DNS_REGISTER) != NULL, "DdeNameService register");

    /* 1a. read_conv_context straddling RW->NOACCESS page */
    BYTE *na_pair = alloc_guard_pair(PAGE_NOACCESS);
    BYTE *ro_pair = alloc_guard_pair(PAGE_READONLY);
    CHECK(na_pair != NULL && ro_pair != NULL, "alloc guard pairs");
    if (na_pair && ro_pair) {
        CONVCONTEXT *cc_bad = (CONVCONTEXT *)(na_pair + 4096 - 8);
        cc_bad->cb = sizeof(CONVCONTEXT);
        cc_bad->wFlags = 0;
        HCONV bad_c = DdeConnect(g_dde_srv_inst, hSvc, hTop, cc_bad);
        CHECK(bad_c == NULL, "DdeConnect straddling CONVCONTEXT must fail cleanly");

        /* Valid connect to test DdeQueryConvInfo RW->RO zero-partial-clobber */
        HCONV good_c = DdeConnect(g_dde_srv_inst, hSvc, hTop, NULL);
        CHECK(good_c != NULL, "DdeConnect valid failed");
        if (good_c) {
            BYTE *ci_ptr = ro_pair + 4096 - 16;
            memset(ci_ptr, 0xA5, 16);
            ((CONVINFO *)ci_ptr)->cb = sizeof(CONVINFO);
            UINT qres = DdeQueryConvInfo(good_c, QID_SYNC, (CONVINFO *)ci_ptr);
            CHECK(qres == 0, "DdeQueryConvInfo RW->RO must fail cleanly, got %u", qres);
            int clean = 1;
            for (int i = 4; i < 16; i++) {
                if (ci_ptr[i] != 0xA5) { clean = 0; break; }
            }
            CHECK(clean, "DdeQueryConvInfo RW->RO partially clobbered page 0!");
            DdeDisconnect(good_c);
        }

        /* Concurrent VirtualProtect TOCTOU stress on read_conv_context */
        void *race_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(race_page != NULL, "alloc race_page");
        if (race_page) {
            CONVCONTEXT *cc_race = (CONVCONTEXT *)race_page;
            memset(cc_race, 0, sizeof(*cc_race));
            cc_race->cb = sizeof(CONVCONTEXT);
            cc_race->iCodePage = CP_WINUNICODE;
            FlipCtx fc = { race_page, 0 };
            HANDLE th = CreateThread(NULL, 0, page_flipper_thread, &fc, 0, NULL);
            CHECK(th != NULL, "CreateThread dde flipper");
            if (th) {
                for (int i = 0; i < 200; i++) {
                    HCONV c = DdeConnect(g_dde_srv_inst, hSvc, hTop, cc_race);
                    if (c) DdeDisconnect(c);
                }
                InterlockedExchange(&fc.stop, 1);
                WaitForSingleObject(th, 5000);
                CloseHandle(th);
            }
            VirtualFree(race_page, 0, MEM_RELEASE);
        }
    }
    if (na_pair) VirtualFree(na_pair, 0, MEM_RELEASE);
    if (ro_pair) VirtualFree(ro_pair, 0, MEM_RELEASE);

    /* 1b. H37-SC-07: >16 MiB WM_DDE_POKE and WM_DDE_EXECUTE payloads */
    WNDCLASSW wc;
    memset(&wc, 0, sizeof(wc));
    wc.lpfnWndProc = raw_cli_proc;
    wc.lpszClassName = L"H37RawDdeCliCls";
    wc.hInstance = GetModuleHandleW(NULL);
    RegisterClassW(&wc);
    HWND cli_hwnd = CreateWindowW(L"H37RawDdeCliCls", L"", WS_POPUP, 0, 0, 8, 8, NULL, NULL, wc.hInstance, NULL);
    CHECK(cli_hwnd != NULL, "CreateWindowW raw cli");
    if (cli_hwnd) {
        ATOM aSvc = GlobalAddAtomW(L"H37DdeSrv1440");
        ATOM aTop = GlobalAddAtomW(L"H37Topic");
        ATOM aItem = GlobalAddAtomW(L"BigItem");
        g_raw_srv = NULL;
        SendMessageW(HWND_BROADCAST, WM_DDE_INITIATE, (WPARAM)cli_hwnd, MAKELONG(aSvc, aTop));
        CHECK(g_raw_srv != NULL, "raw WM_DDE_INITIATE failed");
        if (g_raw_srv) {
            /* 18 MiB WM_DDE_POKE payload (> 16 MiB old artificial cap!) */
            const DWORD big_pay = 18u * 1024u * 1024u;
            HGLOBAL hg_poke = GlobalAlloc(GMEM_DDESHARE, 4u + big_pay);
            CHECK(hg_poke != NULL, "GlobalAlloc 18 MiB poke");
            if (hg_poke) {
                BYTE *p = (BYTE *)GlobalLock(hg_poke);
                CHECK(p != NULL, "GlobalLock 18 MiB poke");
                if (p) {
                    WORD flags = 0x2000; /* fRelease */
                    SHORT fmt = CF_TEXT;
                    memcpy(p, &flags, 2);
                    memcpy(p + 2, &fmt, 2);
                    memset(p + 4, 'B', big_pay);
                    p[4] = 'S';
                    p[4 + big_pay / 2] = 'M';
                    p[4 + big_pay - 1] = 'E';
                    GlobalUnlock(hg_poke);
                }
                g_raw_acks = 0;
                g_dde_poke_seen = 0;
                PostMessageW(g_raw_srv, WM_DDE_POKE, (WPARAM)cli_hwnd,
                             PackDDElParam(WM_DDE_POKE, (UINT_PTR)hg_poke, aItem));
                pump_until(&g_raw_acks, 1, 5000);
                CHECK(g_dde_poke_seen == 1 && g_raw_acks == 1 && (g_ack_lo & DDE_FACK),
                      "18 MiB WM_DDE_POKE ack failed: seen=%d acks=%d lo=0x%Ix",
                      g_dde_poke_seen, g_raw_acks, g_ack_lo);
                CHECK(g_dde_poke_len == big_pay &&
                      g_dde_poke_first == 'S' && g_dde_poke_mid == 'M' && g_dde_poke_last == 'E',
                      "18 MiB WM_DDE_POKE data mismatch: len=%lu (%c,%c,%c)",
                      (unsigned long)g_dde_poke_len, g_dde_poke_first, g_dde_poke_mid, g_dde_poke_last);
            }

            /* 17 MiB WM_DDE_EXECUTE payload (> 16 MiB old artificial cap!) */
            const DWORD big_exec = 17u * 1024u * 1024u;
            HGLOBAL hg_exec = GlobalAlloc(GMEM_DDESHARE, big_exec + 1u);
            CHECK(hg_exec != NULL, "GlobalAlloc 17 MiB exec");
            if (hg_exec) {
                char *p = (char *)GlobalLock(hg_exec);
                CHECK(p != NULL, "GlobalLock 17 MiB exec");
                if (p) {
                    memset(p, 'X', big_exec);
                    p[0] = '[';
                    p[big_exec / 2] = 'Z';
                    p[big_exec - 1] = ']';
                    p[big_exec] = '\0';
                    GlobalUnlock(hg_exec);
                }
                g_raw_acks = 0;
                g_dde_exec_seen = 0;
                PostMessageW(g_raw_srv, WM_DDE_EXECUTE, (WPARAM)cli_hwnd,
                             PackDDElParam(WM_DDE_EXECUTE, 0, (UINT_PTR)hg_exec));
                pump_until(&g_raw_acks, 1, 5000);
                CHECK(g_dde_exec_seen == 1 && g_raw_acks == 1 && (g_ack_lo & DDE_FACK),
                      "17 MiB WM_DDE_EXECUTE ack failed: seen=%d acks=%d lo=0x%Ix",
                      g_dde_exec_seen, g_raw_acks, g_ack_lo);
                CHECK(g_dde_exec_len == (big_exec + 1u) * sizeof(WCHAR) &&
                      g_dde_exec_first == L'[' && g_dde_exec_mid == L'Z' && g_dde_exec_last == L']',
                      "17 MiB WM_DDE_EXECUTE data mismatch: len=%lu (%u,%u,%u)",
                      (unsigned long)g_dde_exec_len, (unsigned)g_dde_exec_first,
                      (unsigned)g_dde_exec_mid, (unsigned)g_dde_exec_last);
                GlobalFree(hg_exec);
            }
            PostMessageW(g_raw_srv, WM_DDE_TERMINATE, (WPARAM)cli_hwnd, 0);
            MSG m;
            while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) DispatchMessageW(&m);
        }
        GlobalDeleteAtom(aSvc);
        GlobalDeleteAtom(aTop);
        GlobalDeleteAtom(aItem);
        DestroyWindow(cli_hwnd);
    }

    DdeNameService(g_dde_srv_inst, hSvc, NULL, DNS_UNREGISTER);
    DdeFreeStringHandle(g_dde_srv_inst, hSvc);
    DdeFreeStringHandle(g_dde_srv_inst, hTop);
    DdeUninitialize(g_dde_srv_inst);
}

/* ================================================================== 2. XAudio2 */

typedef HRESULT (WINAPI *fn_XAudio2Create)(IXAudio2 **, UINT32, XAUDIO2_PROCESSOR);

static void test_xaudio2(void)
{
    HMODULE mod = LoadLibraryA("xaudio2_9.dll");
    CHECK(mod != NULL, "LoadLibraryA(xaudio2_9.dll)");
    if (!mod) return;
    fn_XAudio2Create pCreate = (fn_XAudio2Create)GetProcAddress(mod, "XAudio2Create");
    CHECK(pCreate != NULL, "GetProcAddress(XAudio2Create)");
    if (!pCreate) { FreeLibrary(mod); return; }

    IXAudio2 *xa = NULL;
    HRESULT hr = pCreate(&xa, 0, XAUDIO2_DEFAULT_PROCESSOR);
    CHECK(SUCCEEDED(hr) && xa != NULL, "XAudio2Create hr=0x%08lx", (unsigned long)hr);
    if (!xa) { FreeLibrary(mod); return; }

    IXAudio2MasteringVoice *mv = NULL;
    hr = IXAudio2_CreateMasteringVoice(xa, &mv, 2, 48000, 0, NULL, NULL, 0);
    CHECK(SUCCEEDED(hr) && mv != NULL, "CreateMasteringVoice hr=0x%08lx", (unsigned long)hr);

    /* Valid WAVEFORMATEXTENSIBLE PCM succeeds */
    static const GUID pcm_subtype = { 0x00000001u, 0x0000, 0x0010, { 0x80, 0x00, 0x00, 0xAA, 0x00, 0x38, 0x9B, 0x71 } };
    WAVEFORMATEXTENSIBLE valid_wfe;
    memset(&valid_wfe, 0, sizeof(valid_wfe));
    valid_wfe.Format.wFormatTag = WAVE_FORMAT_EXTENSIBLE;
    valid_wfe.Format.nChannels = 2;
    valid_wfe.Format.nSamplesPerSec = 48000;
    valid_wfe.Format.wBitsPerSample = 16;
    valid_wfe.Format.nBlockAlign = 4;
    valid_wfe.Format.nAvgBytesPerSec = 48000 * 4;
    valid_wfe.Format.cbSize = 22;
    valid_wfe.Samples.wValidBitsPerSample = 16;
    valid_wfe.dwChannelMask = 3;
    valid_wfe.SubFormat = pcm_subtype;

    IXAudio2SourceVoice *sv = NULL;
    hr = IXAudio2_CreateSourceVoice(xa, &sv, &valid_wfe.Format, 0, 2.0f, NULL, NULL, NULL);
    CHECK(SUCCEEDED(hr) && sv != NULL, "CreateSourceVoice valid WAVEFORMATEXTENSIBLE hr=0x%08lx", (unsigned long)hr);
    if (sv) IXAudio2SourceVoice_DestroyVoice(sv);

    /* Straddling RW->NOACCESS formats must fail cleanly without host SIGSEGV */
    BYTE *na_pair = alloc_guard_pair(PAGE_NOACCESS);
    CHECK(na_pair != NULL, "alloc xa2 guard pair");
    if (na_pair) {
        /* 16 bytes readable, cbSize at offset 16 in PAGE_NOACCESS */
        WAVEFORMATEX *wf_split16 = (WAVEFORMATEX *)(na_pair + 4096 - 16);
        memcpy(wf_split16, &valid_wfe.Format, 16);
        sv = NULL;
        hr = IXAudio2_CreateSourceVoice(xa, &sv, wf_split16, 0, 2.0f, NULL, NULL, NULL);
        CHECK(FAILED(hr) && sv == NULL, "CreateSourceVoice split-16 expected fail, hr=0x%08lx", (unsigned long)hr);

        /* 18-byte header readable, 22-byte extensible tail straddles PAGE_NOACCESS */
        WAVEFORMATEX *wf_split_ext = (WAVEFORMATEX *)(na_pair + 4096 - 24);
        memcpy(wf_split_ext, &valid_wfe, 24);
        sv = NULL;
        hr = IXAudio2_CreateSourceVoice(xa, &sv, wf_split_ext, 0, 2.0f, NULL, NULL, NULL);
        CHECK(FAILED(hr) && sv == NULL, "CreateSourceVoice split-ext expected fail, hr=0x%08lx", (unsigned long)hr);
        VirtualFree(na_pair, 0, MEM_RELEASE);
    }

    /* Concurrent VirtualProtect TOCTOU stress on parse_src_format */
    void *race_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(race_page != NULL, "alloc xa2 race_page");
    if (race_page) {
        memcpy(race_page, &valid_wfe, sizeof(valid_wfe));
        FlipCtx fc = { race_page, 0 };
        HANDLE th = CreateThread(NULL, 0, page_flipper_thread, &fc, 0, NULL);
        CHECK(th != NULL, "CreateThread xa2 flipper");
        if (th) {
            for (int i = 0; i < 300; i++) {
                IXAudio2SourceVoice *v = NULL;
                if (SUCCEEDED(IXAudio2_CreateSourceVoice(xa, &v, (const WAVEFORMATEX *)race_page, 0, 2.0f, NULL, NULL, NULL)) && v)
                    IXAudio2SourceVoice_DestroyVoice(v);
            }
            InterlockedExchange(&fc.stop, 1);
            WaitForSingleObject(th, 5000);
            CloseHandle(th);
        }
        VirtualFree(race_page, 0, MEM_RELEASE);
    }

    if (mv) IXAudio2MasteringVoice_DestroyVoice(mv);
    IXAudio2_Release(xa);
    FreeLibrary(mod);
}

/* ================================================================== 3. VFW Codecs */

typedef LRESULT (WINAPI *fn_DriverProc)(DWORD_PTR, HANDLE, UINT, LPARAM, LPARAM);

#define ICM_GETINFO_T                 0x5002u
#define ICM_DECOMPRESS_GET_FORMAT_T   0x400Au
#define ICM_DECOMPRESS_QUERY_T        0x400Bu
#define ICM_COMPRESS_GET_FORMAT_T     0x4004u
#define ICM_COMPRESS_QUERY_T          0x4006u
#define DRV_OPEN_T                    0x0003u
#define DRV_CLOSE_T                   0x0004u
#define MCI_GETDEVCAPS_T              0x080Bu
#define MCI_GETDEVCAPS_ITEM_T         0x00000100u
#define MCI_GETDEVCAPS_CAN_PLAY_T     0x00004001u

typedef struct {
    DWORD dwSize;
    DWORD fccType;
    DWORD fccHandler;
    DWORD dwFlags;
    DWORD dwVersion;
    DWORD dwVersionICM;
    WCHAR szName[16];
    WCHAR szDescription[128];
    WCHAR szDriver[128];
} ICINFO_T;

typedef struct {
    DWORD_PTR dwCallback;
    DWORD     dwReturn;
    DWORD     dwItem;
} MCI_DEVCAPS_T;

static void test_vfw_codecs(void)
{
    HMODULE msrle = LoadLibraryA("msrle32.dll");
    HMODULE iyuv  = LoadLibraryA("iyuv_32.dll");
    HMODULE mci   = LoadLibraryA("mciavi32.dll");
    CHECK(msrle && iyuv && mci, "LoadLibraryA vfw codecs");
    if (!msrle || !iyuv || !mci) return;

    fn_DriverProc pRle = (fn_DriverProc)GetProcAddress(msrle, "DriverProc");
    fn_DriverProc pYuv = (fn_DriverProc)GetProcAddress(iyuv, "DriverProc");
    fn_DriverProc pMci = (fn_DriverProc)GetProcAddress(mci, "DriverProc");
    CHECK(pRle && pYuv && pMci, "GetProcAddress DriverProc");
    if (!pRle || !pYuv || !pMci) return;

    DWORD_PTR rle_id = (DWORD_PTR)pRle(0, NULL, DRV_OPEN_T, 0, 0);
    DWORD_PTR yuv_id = (DWORD_PTR)pYuv(0, NULL, DRV_OPEN_T, 0, 0);
    DWORD_PTR mci_id = (DWORD_PTR)pMci(0, NULL, DRV_OPEN_T, 0, 0);
    CHECK(rle_id != 0 && yuv_id != 0 && mci_id != 0, "DRV_OPEN codecs");

    BITMAPINFOHEADER bih;
    memset(&bih, 0, sizeof(bih));
    bih.biSize = sizeof(bih);
    bih.biWidth = 16;
    bih.biHeight = 16;
    bih.biPlanes = 1;
    bih.biBitCount = 8;
    bih.biCompression = BI_RLE8;
    CHECK(pRle(rle_id, NULL, ICM_DECOMPRESS_QUERY_T, (LPARAM)&bih, 0) == 0, "msrle valid query failed");

    BYTE *na_pair = alloc_guard_pair(PAGE_NOACCESS);
    BYTE *ro_pair = alloc_guard_pair(PAGE_READONLY);
    CHECK(na_pair != NULL && ro_pair != NULL, "alloc vfw guard pairs");
    if (na_pair && ro_pair) {
        /* read_bih straddling RW->NOACCESS */
        BYTE *bad_bih = na_pair + 4096 - 16;
        memcpy(bad_bih, &bih, 16);
        LRESULT qr = pRle(rle_id, NULL, ICM_DECOMPRESS_QUERY_T, (LPARAM)bad_bih, 0);
        CHECK(qr != 0, "msrle straddling BITMAPINFOHEADER must fail, got %Id", qr);

        /* fill_icinfo straddling RW->RO: must fail with 0 and zero RW->RO partial clobber */
        BYTE *bad_info = ro_pair + 4096 - 32;
        memset(bad_info, 0x5A, 32);
        LRESULT ir = pRle(rle_id, NULL, ICM_GETINFO_T, (LPARAM)bad_info, (LPARAM)sizeof(ICINFO_T));
        CHECK(ir == 0, "msrle ICM_GETINFO RW->RO expected 0, got %Id", ir);
        int clean = 1;
        for (int i = 0; i < 32; i++) if (bad_info[i] != 0x5A) { clean = 0; break; }
        CHECK(clean, "msrle ICM_GETINFO RW->RO partially clobbered page 0!");

        /* ICM_DECOMPRESS_GET_FORMAT output straddling RW->RO: zero partial clobber */
        BYTE *bad_out = ro_pair + 4096 - 16;
        memset(bad_out, 0x6B, 16);
        LRESULT gr = pRle(rle_id, NULL, ICM_DECOMPRESS_GET_FORMAT_T, (LPARAM)&bih, (LPARAM)bad_out);
        CHECK(gr != 0, "msrle GET_FORMAT RW->RO expected error, got %Id", gr);
        clean = 1;
        for (int i = 0; i < 16; i++) if (bad_out[i] != 0x6B) { clean = 0; break; }
        CHECK(clean, "msrle GET_FORMAT RW->RO partially clobbered page 0!");

        /* MCI_GETDEVCAPS straddling RW->RO: zero partial clobber */
        BYTE *bad_mci = ro_pair + 4096 - 4;
        memset(bad_mci, 0x7C, 4);
        LRESULT mr = pMci(mci_id, NULL, MCI_GETDEVCAPS_T, MCI_GETDEVCAPS_ITEM_T, (LPARAM)bad_mci);
        CHECK(mr != 0, "mciavi32 MCI_GETDEVCAPS RW->RO expected error, got %Id", mr);
        clean = 1;
        for (int i = 0; i < 4; i++) if (bad_mci[i] != 0x7C) { clean = 0; break; }
        CHECK(clean, "mciavi32 MCI_GETDEVCAPS RW->RO partially clobbered page 0!");

        VirtualFree(na_pair, 0, MEM_RELEASE);
        VirtualFree(ro_pair, 0, MEM_RELEASE);
    }

    /* Concurrent VirtualProtect TOCTOU stress on read_bih & ICM_GETINFO & MCI_GETDEVCAPS */
    void *race_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(race_page != NULL, "alloc vfw race_page");
    if (race_page) {
        memcpy(race_page, &bih, sizeof(bih));
        FlipCtx fc = { race_page, 0 };
        HANDLE th = CreateThread(NULL, 0, page_flipper_thread, &fc, 0, NULL);
        CHECK(th != NULL, "CreateThread vfw flipper");
        if (th) {
            for (int i = 0; i < 400; i++) {
                pRle(rle_id, NULL, ICM_DECOMPRESS_QUERY_T, (LPARAM)race_page, 0);
                pYuv(yuv_id, NULL, ICM_GETINFO_T, (LPARAM)((BYTE *)race_page + 256), (LPARAM)sizeof(ICINFO_T));
                MCI_DEVCAPS_T *mc = (MCI_DEVCAPS_T *)((BYTE *)race_page + 1024);
                pMci(mci_id, NULL, MCI_GETDEVCAPS_T, MCI_GETDEVCAPS_ITEM_T, (LPARAM)mc);
            }
            InterlockedExchange(&fc.stop, 1);
            WaitForSingleObject(th, 5000);
            CloseHandle(th);
        }
        VirtualFree(race_page, 0, MEM_RELEASE);
    }

    pRle(rle_id, NULL, DRV_CLOSE_T, 0, 0);
    pYuv(yuv_id, NULL, DRV_CLOSE_T, 0, 0);
    pMci(mci_id, NULL, DRV_CLOSE_T, 0, 0);
    FreeLibrary(mci);
    FreeLibrary(iyuv);
    FreeLibrary(msrle);
}

/* ================================================================== 4. DSSENH */

typedef BOOL (WINAPI *fn_CPAcquireContext)(ULONG_PTR *, const char *, DWORD, void *);
typedef BOOL (WINAPI *fn_CPReleaseContext)(ULONG_PTR, DWORD);
typedef BOOL (WINAPI *fn_CPCreateHash)(ULONG_PTR, DWORD, ULONG_PTR, DWORD, ULONG_PTR *);
typedef BOOL (WINAPI *fn_CPDestroyHash)(ULONG_PTR, ULONG_PTR);
typedef BOOL (WINAPI *fn_CPDuplicateHash)(ULONG_PTR, ULONG_PTR, DWORD *, DWORD, ULONG_PTR *);
typedef BOOL (WINAPI *fn_CPHashData)(ULONG_PTR, ULONG_PTR, const BYTE *, DWORD, DWORD);
typedef BOOL (WINAPI *fn_CPGetHashParam)(ULONG_PTR, ULONG_PTR, DWORD, BYTE *, DWORD *, DWORD);
typedef BOOL (WINAPI *fn_CPGetProvParam)(ULONG_PTR, DWORD, BYTE *, DWORD *, DWORD);

typedef struct DssWorkerCtx {
    fn_CPCreateHash pCreateHash;
    fn_CPDestroyHash pDestroyHash;
    fn_CPDuplicateHash pDupHash;
    fn_CPHashData pHashData;
    fn_CPGetHashParam pGetHashParam;
    fn_CPGetProvParam pGetProvParam;
    ULONG_PTR prov;
    int tid;
    LONG fails;
} DssWorkerCtx;

static DWORD WINAPI dss_worker_thread(LPVOID arg)
{
    /* SHA-1("abc") = a9993e364706816aba3e25717850c26c9cd0d89d */
    static const BYTE expected_sha1[20] = {
        0xa9,0x99,0x3e,0x36,0x47,0x06,0x81,0x6a,0xba,0x3e,
        0x25,0x71,0x78,0x50,0xc2,0x6c,0x9c,0xd0,0xd8,0x9d
    };
    DssWorkerCtx *ctx = (DssWorkerCtx *)arg;
    for (int i = 0; i < 64; i++) {
        ULONG_PTR h = 0, hdup = 0;
        if (!ctx->pCreateHash(ctx->prov, 0x8004u /* CALG_SHA1 */, 0, 0, &h) || !h) {
            ctx->fails++;
            continue;
        }
        /* Read-mostly lookups under ScopedRdLock */
        DWORD ptype = 0, plen = sizeof(ptype);
        if (!ctx->pGetProvParam(ctx->prov, 16u /* PP_PROVTYPE */, (BYTE *)&ptype, &plen, 0))
            ctx->fails++;
        if (!ctx->pHashData(ctx->prov, h, (const BYTE *)"ab", 2, 0))
            ctx->fails++;
        if (!ctx->pDupHash(ctx->prov, h, NULL, 0, &hdup) || !hdup || hdup == h) {
            ctx->fails++;
        } else {
            if (!ctx->pHashData(ctx->prov, hdup, (const BYTE *)"c", 1, 0))
                ctx->fails++;
            BYTE dig[20] = { 0 };
            DWORD dlen = sizeof(dig);
            if (!ctx->pGetHashParam(ctx->prov, hdup, 2u /* HP_HASHVAL */, dig, &dlen, 0) ||
                dlen != 20 || memcmp(dig, expected_sha1, 20) != 0)
                ctx->fails++;
            if (!ctx->pDestroyHash(ctx->prov, hdup))
                ctx->fails++;
        }
        if (!ctx->pDestroyHash(ctx->prov, h))
            ctx->fails++;
    }
    return 0;
}

static void test_dssenh(void)
{
    HMODULE mod = LoadLibraryA("dssenh.dll");
    CHECK(mod != NULL, "LoadLibraryA(dssenh.dll)");
    if (!mod) return;

    fn_CPAcquireContext pAcq = (fn_CPAcquireContext)GetProcAddress(mod, "CPAcquireContext");
    fn_CPReleaseContext pRel = (fn_CPReleaseContext)GetProcAddress(mod, "CPReleaseContext");
    fn_CPCreateHash     pCH  = (fn_CPCreateHash)GetProcAddress(mod, "CPCreateHash");
    fn_CPDestroyHash    pDH  = (fn_CPDestroyHash)GetProcAddress(mod, "CPDestroyHash");
    fn_CPDuplicateHash  pDup = (fn_CPDuplicateHash)GetProcAddress(mod, "CPDuplicateHash");
    fn_CPHashData       pHD  = (fn_CPHashData)GetProcAddress(mod, "CPHashData");
    fn_CPGetHashParam   pGHP = (fn_CPGetHashParam)GetProcAddress(mod, "CPGetHashParam");
    fn_CPGetProvParam   pGPP = (fn_CPGetProvParam)GetProcAddress(mod, "CPGetProvParam");
    CHECK(pAcq && pRel && pCH && pDH && pDup && pHD && pGHP && pGPP, "resolve dssenh exports");
    if (!pAcq || !pRel || !pCH || !pDH || !pDup || !pHD || !pGHP || !pGPP) { FreeLibrary(mod); return; }

    ULONG_PTR prov = 0;
    CHECK(pAcq(&prov, NULL, 0xF0000000u /* CRYPT_VERIFYCONTEXT */, NULL) && prov != 0,
          "CPAcquireContext failed");
    if (!prov) { FreeLibrary(mod); return; }

    /* Handle uniqueness across burst allocation (no aliasing, no 0 / INVALID_HANDLE_VALUE) */
    ULONG_PTR handles[128];
    memset(handles, 0, sizeof(handles));
    int uniq_ok = 1;
    for (int i = 0; i < 128; i++) {
        if (!pCH(prov, 0x8004u, 0, 0, &handles[i]) || handles[i] == 0 || handles[i] == ~(ULONG_PTR)0) {
            uniq_ok = 0;
            break;
        }
        for (int j = 0; j < i; j++) {
            if (handles[i] == handles[j]) { uniq_ok = 0; break; }
        }
    }
    CHECK(uniq_ok, "dssenh 128 hash handle uniqueness check failed");
    for (int i = 0; i < 128; i++) {
        if (handles[i]) CHECK(pDH(prov, handles[i]), "CPDestroyHash %d", i);
    }

    /* Fault-safe output handle pointer straddling RW->RO: zero partial clobber */
    BYTE *ro_pair = alloc_guard_pair(PAGE_READONLY);
    CHECK(ro_pair != NULL, "alloc dssenh ro_pair");
    if (ro_pair) {
        BYTE *bad_ph = ro_pair + 4096 - 2;
        bad_ph[0] = 0xCC;
        bad_ph[1] = 0xDD;
        BOOL r = pCH(prov, 0x8004u, 0, 0, (ULONG_PTR *)bad_ph);
        CHECK(!r && GetLastError() == ERROR_INVALID_PARAMETER,
              "CPCreateHash RW->RO expected ERROR_INVALID_PARAMETER, r=%d gle=%lu",
              r, (unsigned long)GetLastError());
        CHECK(bad_ph[0] == 0xCC && bad_ph[1] == 0xDD,
              "CPCreateHash RW->RO partially clobbered page 0!");
        VirtualFree(ro_pair, 0, MEM_RELEASE);
    }

    /* Multi-threaded concurrent ScopedRdLock + ScopedWrLock stress */
    DssWorkerCtx wctx[4];
    HANDLE ths[4] = { 0 };
    for (int t = 0; t < 4; t++) {
        wctx[t].pCreateHash = pCH;
        wctx[t].pDestroyHash = pDH;
        wctx[t].pDupHash = pDup;
        wctx[t].pHashData = pHD;
        wctx[t].pGetHashParam = pGHP;
        wctx[t].pGetProvParam = pGPP;
        wctx[t].prov = prov;
        wctx[t].tid = t;
        wctx[t].fails = 0;
        ths[t] = CreateThread(NULL, 0, dss_worker_thread, &wctx[t], 0, NULL);
        CHECK(ths[t] != NULL, "CreateThread dss worker %d", t);
    }
    for (int t = 0; t < 4; t++) {
        if (ths[t]) {
            WaitForSingleObject(ths[t], 15000);
            CloseHandle(ths[t]);
            CHECK(wctx[t].fails == 0, "dss worker %d fails=%ld", t, (long)wctx[t].fails);
        }
    }

    CHECK(pRel(prov, 0), "CPReleaseContext failed");
    FreeLibrary(mod);
}

int main(void)
{
    test_dde();
    test_xaudio2();
    test_vfw_codecs();
    test_dssenh();
    if (g_fail) {
        printf("TEST_H37_P1_DDE_XA2_VFW_1440 FAIL (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_H37_P1_DDE_XA2_VFW_1440 OK\n");
    return 0;
}

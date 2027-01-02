/*
 * Focused dual-arch regression test for Bug Hunt 88 P3 perf7 (H87-PRF-06 Wave 7):
 * Exercises SysvScoped{,Rd,Wr}Lock & preserved 0-spill Scoped*Lock paths across
 * all 16 modified TUs (httpapi, esent, hnetcfg, avifil32, winmm_midi, winmm_wave,
 * gdi_ddi_local_ext, imm, user32_mag_desk_ime_ext, dbghelp, p2_inst_ext, session,
 * xps, rtworkq, explorer, tapi32), plus multi-threaded lock contention and x64
 * XMM6-15 preservation checks across every section.
 */
#define COBJMACROS
#define CINTERFACE
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <objbase.h>
#include <ole2.h>
#include <oleauto.h>
#include <initguid.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static volatile LONG g_checks = 0;
static volatile LONG g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    InterlockedIncrement(&g_checks); \
    if (!(cond)) { \
        InterlockedIncrement(&g_fails); \
        fprintf(stderr, "FAIL [%s:%d]: " fmt " (gle=%lu)\n", __FILE__, __LINE__, ##__VA_ARGS__, (unsigned long)GetLastError()); \
        fflush(stderr); \
    } \
} while (0)

#ifdef __x86_64__
typedef struct { uint64_t lo, hi; } xmm128_t;
static const xmm128_t k_xmm_canary[10] = {
    { 0x1111111111111106ULL, 0xaaaaaaa000000006ULL },
    { 0x2222222222222207ULL, 0xbbbbbbb000000007ULL },
    { 0x3333333333333308ULL, 0xccccccc000000008ULL },
    { 0x4444444444444409ULL, 0xddddddd000000009ULL },
    { 0x555555555555550aULL, 0xeeeeeee00000000aULL },
    { 0x666666666666660bULL, 0xfffffff00000000bULL },
    { 0x777777777777770cULL, 0x123456700000000cULL },
    { 0x888888888888880dULL, 0x234567800000000dULL },
    { 0x999999999999990eULL, 0x345678900000000eULL },
    { 0x0a0a0a0a0a0a0a0fULL, 0x456789a00000000fULL },
};
static __attribute__((noinline)) void load_xmm_canary(xmm128_t *saved)
{
    __asm__ __volatile__(
        "movdqu %%xmm6,  0x00(%0)\n\t" "movdqu %%xmm7,  0x10(%0)\n\t"
        "movdqu %%xmm8,  0x20(%0)\n\t" "movdqu %%xmm9,  0x30(%0)\n\t"
        "movdqu %%xmm10, 0x40(%0)\n\t" "movdqu %%xmm11, 0x50(%0)\n\t"
        "movdqu %%xmm12, 0x60(%0)\n\t" "movdqu %%xmm13, 0x70(%0)\n\t"
        "movdqu %%xmm14, 0x80(%0)\n\t" "movdqu %%xmm15, 0x90(%0)\n\t"
        "movdqu 0x00(%1), %%xmm6\n\t"  "movdqu 0x10(%1), %%xmm7\n\t"
        "movdqu 0x20(%1), %%xmm8\n\t"  "movdqu 0x30(%1), %%xmm9\n\t"
        "movdqu 0x40(%1), %%xmm10\n\t" "movdqu 0x50(%1), %%xmm11\n\t"
        "movdqu 0x60(%1), %%xmm12\n\t" "movdqu 0x70(%1), %%xmm13\n\t"
        "movdqu 0x80(%1), %%xmm14\n\t" "movdqu 0x90(%1), %%xmm15\n\t"
        : : "r"(saved), "r"(k_xmm_canary) : "memory");
}
static __attribute__((noinline)) int check_and_restore_xmm(const xmm128_t *saved)
{
    xmm128_t cur[10];
    __asm__ __volatile__(
        "movdqu %%xmm6,  0x00(%0)\n\t" "movdqu %%xmm7,  0x10(%0)\n\t"
        "movdqu %%xmm8,  0x20(%0)\n\t" "movdqu %%xmm9,  0x30(%0)\n\t"
        "movdqu %%xmm10, 0x40(%0)\n\t" "movdqu %%xmm11, 0x50(%0)\n\t"
        "movdqu %%xmm12, 0x60(%0)\n\t" "movdqu %%xmm13, 0x70(%0)\n\t"
        "movdqu %%xmm14, 0x80(%0)\n\t" "movdqu %%xmm15, 0x90(%0)\n\t"
        "movdqu 0x00(%1), %%xmm6\n\t"  "movdqu 0x10(%1), %%xmm7\n\t"
        "movdqu 0x20(%1), %%xmm8\n\t"  "movdqu 0x30(%1), %%xmm9\n\t"
        "movdqu 0x40(%1), %%xmm10\n\t" "movdqu 0x50(%1), %%xmm11\n\t"
        "movdqu 0x60(%1), %%xmm12\n\t" "movdqu 0x70(%1), %%xmm13\n\t"
        "movdqu 0x80(%1), %%xmm14\n\t" "movdqu 0x90(%1), %%xmm15\n\t"
        : : "r"(cur), "r"(saved) : "memory");
    return memcmp(cur, k_xmm_canary, sizeof(cur)) == 0;
}
static __attribute__((noinline)) void run_xmm_guarded(void (*fn)(void), const char *tag)
{
    xmm128_t saved[10];
    load_xmm_canary(saved);
    fn();
    CHECK(check_and_restore_xmm(saved), "XMM6-15 clobbered in %s", tag);
}
#else
static void run_xmm_guarded(void (*fn)(void), const char *tag)
{
    (void)tag;
    fn();
}
#endif

/* ---- 1. httpapi.cpp ---- */
typedef struct { USHORT Major; USHORT Minor; } HTTPAPI_VER_;
static void test_httpapi(void)
{
    HMODULE m = LoadLibraryA("httpapi.dll");
    CHECK(m != NULL, "LoadLibrary(httpapi)");
    if (!m) return;
    typedef ULONG (WINAPI *pHttpInit)(HTTPAPI_VER_, ULONG, void *);
    typedef ULONG (WINAPI *pHttpTerm)(ULONG, void *);
    typedef ULONG (WINAPI *pCreateSess)(HTTPAPI_VER_, ULONGLONG *, ULONG);
    typedef ULONG (WINAPI *pCloseSess)(ULONGLONG);
    typedef ULONG (WINAPI *pCreateGrp)(ULONGLONG, ULONGLONG *, ULONG);
    typedef ULONG (WINAPI *pCloseGrp)(ULONGLONG);
    typedef ULONG (WINAPI *pRemUrlGrp)(ULONGLONG, const WCHAR *, ULONG);
    typedef ULONG (WINAPI *pCreateQ)(HTTPAPI_VER_, const WCHAR *, void *, ULONG, HANDLE *);
    typedef ULONG (WINAPI *pShutQ)(HANDLE);
    typedef ULONG (WINAPI *pCloseQ)(HANDLE);

    pHttpInit fnInit = (pHttpInit)GetProcAddress(m, "HttpInitialize");
    pHttpTerm fnTerm = (pHttpTerm)GetProcAddress(m, "HttpTerminate");
    pCreateSess fnCS = (pCreateSess)GetProcAddress(m, "HttpCreateServerSession");
    pCloseSess fnXS = (pCloseSess)GetProcAddress(m, "HttpCloseServerSession");
    pCreateGrp fnCG = (pCreateGrp)GetProcAddress(m, "HttpCreateUrlGroup");
    pCloseGrp fnXG = (pCloseGrp)GetProcAddress(m, "HttpCloseUrlGroup");
    pRemUrlGrp fnRG = (pRemUrlGrp)GetProcAddress(m, "HttpRemoveUrlFromUrlGroup");
    pCreateQ fnCQ = (pCreateQ)GetProcAddress(m, "HttpCreateRequestQueue");
    pShutQ fnSQ = (pShutQ)GetProcAddress(m, "HttpShutdownRequestQueue");
    pCloseQ fnXQ = (pCloseQ)GetProcAddress(m, "HttpCloseRequestQueue");
    CHECK(fnInit && fnTerm && fnCS && fnXS && fnCG && fnXG && fnRG && fnCQ && fnSQ && fnXQ, "httpapi exports");
    if (!fnInit || !fnTerm || !fnCS || !fnXS || !fnCG || !fnXG || !fnRG || !fnCQ || !fnSQ || !fnXQ) return;

    HTTPAPI_VER_ v2 = { 2, 0 };
    ULONG r = fnInit(v2, 1 /* HTTP_INITIALIZE_SERVER */, NULL);
    CHECK(r == NO_ERROR, "HttpInitialize -> %lu", (unsigned long)r);
    ULONGLONG sess = 0, grp = 0;
    r = fnCS(v2, &sess, 0);
    CHECK(r == NO_ERROR && sess != 0, "HttpCreateServerSession -> %lu", (unsigned long)r);
    r = fnCG(sess, &grp, 0);
    CHECK(r == NO_ERROR && grp != 0, "HttpCreateUrlGroup -> %lu", (unsigned long)r);
    r = fnRG(grp, NULL, 1 /* HTTP_URL_REMOVE_ALL */);
    CHECK(r == NO_ERROR || r == ERROR_FILE_NOT_FOUND, "HttpRemoveUrlFromUrlGroup -> %lu", (unsigned long)r);
    HANDLE q = NULL;
    r = fnCQ(v2, NULL, NULL, 0, &q);
    CHECK(r == NO_ERROR && q != NULL, "HttpCreateRequestQueue -> %lu", (unsigned long)r);
    if (q) {
        CHECK(fnSQ(q) == NO_ERROR, "HttpShutdownRequestQueue");
        CHECK(fnXQ(q) == NO_ERROR, "HttpCloseRequestQueue");
    }
    if (grp) CHECK(fnXG(grp) == NO_ERROR, "HttpCloseUrlGroup");
    if (sess) CHECK(fnXS(sess) == NO_ERROR, "HttpCloseServerSession");
    CHECK(fnTerm(1, NULL) == NO_ERROR, "HttpTerminate");
}

/* ---- 2. esent.cpp ---- */
static void test_esent(void)
{
    HMODULE m = LoadLibraryA("esent.dll");
    CHECK(m != NULL, "LoadLibrary(esent)");
    if (!m) return;
    typedef LONG (WINAPI *pCreateInstW)(ULONG_PTR *, const WCHAR *);
    typedef LONG (WINAPI *pInit)(ULONG_PTR *);
    typedef LONG (WINAPI *pTerm)(ULONG_PTR);
    typedef LONG (WINAPI *pBeginSessW)(ULONG_PTR, ULONG_PTR *, const WCHAR *, const WCHAR *);
    typedef LONG (WINAPI *pEndSess)(ULONG_PTR, ULONG);
    typedef LONG (WINAPI *pGetMisc)(ULONG_PTR, void *, ULONG, ULONG);
    typedef LONG (WINAPI *pGetVer)(ULONG_PTR, ULONG *);
    typedef LONG (WINAPI *pGetSessInfo)(ULONG_PTR, void *, ULONG, ULONG);
    typedef LONG (WINAPI *pGetCounter)(ULONG_PTR, ULONG, ULONG *);
    typedef LONG (WINAPI *pSetDbSizeW)(ULONG_PTR, const WCHAR *, ULONG, ULONG *);
    typedef LONG (WINAPI *pFreeBuf)(char *);
    typedef LONG (WINAPI *pSnapPrep)(ULONG_PTR *, ULONG);
    typedef LONG (WINAPI *pSnapAbort)(ULONG_PTR, ULONG);
    typedef LONG (WINAPI *pCreateDbW)(ULONG_PTR, const WCHAR *, const WCHAR *, ULONG *, ULONG);
    typedef LONG (WINAPI *pCreateTblW)(ULONG_PTR, ULONG, const WCHAR *, ULONG, ULONG, ULONG_PTR *);
    typedef LONG (WINAPI *pCloseTbl)(ULONG_PTR, ULONG_PTR);
    typedef LONG (WINAPI *pCloseDb)(ULONG_PTR, ULONG, ULONG);

    pCreateInstW fnCI = (pCreateInstW)GetProcAddress(m, "JetCreateInstanceW");
    pInit fnIn = (pInit)GetProcAddress(m, "JetInit");
    pTerm fnTm = (pTerm)GetProcAddress(m, "JetTerm");
    pBeginSessW fnBS = (pBeginSessW)GetProcAddress(m, "JetBeginSessionW");
    pEndSess fnES = (pEndSess)GetProcAddress(m, "JetEndSession");
    pGetMisc fnGM = (pGetMisc)GetProcAddress(m, "JetGetInstanceMiscInfo");
    pGetVer fnGV = (pGetVer)GetProcAddress(m, "JetGetVersion");
    pGetSessInfo fnGS = (pGetSessInfo)GetProcAddress(m, "JetGetSessionInfo");
    pGetCounter fnGC = (pGetCounter)GetProcAddress(m, "JetGetCounter");
    pSetDbSizeW fnSD = (pSetDbSizeW)GetProcAddress(m, "JetSetDatabaseSizeW");
    pFreeBuf fnFB = (pFreeBuf)GetProcAddress(m, "JetFreeBuffer");
    pSnapPrep fnSP = (pSnapPrep)GetProcAddress(m, "JetOSSnapshotPrepare");
    pSnapAbort fnSA = (pSnapAbort)GetProcAddress(m, "JetOSSnapshotAbort");
    pCreateDbW fnCD = (pCreateDbW)GetProcAddress(m, "JetCreateDatabaseW");
    pCreateTblW fnCT = (pCreateTblW)GetProcAddress(m, "JetCreateTableW");
    pCloseTbl fnXT = (pCloseTbl)GetProcAddress(m, "JetCloseTable");
    pCloseDb fnXD = (pCloseDb)GetProcAddress(m, "JetCloseDatabase");
    CHECK(fnCI && fnIn && fnTm && fnBS && fnES && fnGM && fnGV && fnGS && fnGC && fnSD && fnFB && fnSP && fnSA && fnCD && fnCT && fnXT && fnXD, "esent exports");
    if (!fnCI || !fnIn || !fnTm || !fnBS || !fnES) return;

    ULONG_PTR inst = 0, ses = 0;
    CHECK(fnCI(&inst, L"perf7_inst") == 0, "JetCreateInstanceW");
    CHECK(fnIn(&inst) == 0, "JetInit");
    CHECK(fnBS(inst, &ses, NULL, NULL) == 0, "JetBeginSessionW");
    DWORD misc_buf[4] = {0};
    ULONG ver = 0, sinfo = 0, cnt = 0, cpg = 0;
    CHECK(fnGM(inst, misc_buf, sizeof(misc_buf), 0) == 0, "JetGetInstanceMiscInfo");
    CHECK(fnGV(ses, &ver) == 0 && ver != 0, "JetGetVersion");
    CHECK(fnGS(ses, &sinfo, sizeof(sinfo), 0) == 0, "JetGetSessionInfo");
    CHECK(fnGC(ses, 0, &cnt) == 0, "JetGetCounter");
    CHECK(fnSD(ses, L"perf7.edb", 16, &cpg) == 0 && cpg == 16, "JetSetDatabaseSizeW");
    CHECK(fnFB(NULL) == 0, "JetFreeBuffer(NULL)");
    ULONG_PTR snap = 0;
    CHECK(fnSP(&snap, 0) == 0 && snap != 0, "JetOSSnapshotPrepare");
    if (snap) CHECK(fnSA(snap, 0) == 0, "JetOSSnapshotAbort");

    WCHAR dbpath[MAX_PATH];
    DWORD n = GetTempPathW(MAX_PATH - 32, dbpath);
    if (n > 0) {
        lstrcatW(dbpath, L"perf7_test.edb");
        DeleteFileW(dbpath);
        ULONG dbid = 0;
        ULONG_PTR tid = 0;
        LONG er = fnCD(ses, dbpath, NULL, &dbid, 0);
        CHECK(er == 0, "JetCreateDatabaseW -> %ld", (long)er);
        if (er == 0) {
            er = fnCT(ses, dbid, L"t1", 1, 80, &tid);
            CHECK(er == 0, "JetCreateTableW (DbMutLock) -> %ld", (long)er);
            if (er == 0) CHECK(fnXT(ses, tid) == 0, "JetCloseTable");
            CHECK(fnXD(ses, dbid, 0) == 0, "JetCloseDatabase");
        }
        DeleteFileW(dbpath);
    }
    CHECK(fnES(ses, 0) == 0, "JetEndSession");
    CHECK(fnTm(inst) == 0, "JetTerm");
}

/* ---- 3. avifil32.cpp ---- */
typedef struct {
    DWORD fccType, fccHandler, dwFlags, dwCaps;
    WORD wPriority, wLanguage;
    DWORD dwScale, dwRate, dwStart, dwLength, dwInitialFrames, dwSuggestedBufferSize, dwQuality, dwSampleSize;
    RECT rcFrame;
    DWORD dwEditCount, dwFormatChangeCount;
    WCHAR szName[64];
} AVISTREAMINFOW_;
static void test_avifil32(void)
{
    HMODULE m = LoadLibraryA("avifil32.dll");
    CHECK(m != NULL, "LoadLibrary(avifil32)");
    if (!m) return;
    typedef void (WINAPI *pVoid)(void);
    typedef HRESULT (WINAPI *pCreateEd)(IUnknown **, IUnknown *);
    typedef HRESULT (WINAPI *pClone)(IUnknown *, IUnknown **);
    typedef HRESULT (WINAPI *pCopy)(IUnknown *, LONG *, LONG *, IUnknown **);
    typedef HRESULT (WINAPI *pSetInfoW)(IUnknown *, AVISTREAMINFOW_ *, LONG);
    typedef HRESULT (WINAPI *pInfoW)(IUnknown *, AVISTREAMINFOW_ *, LONG);
    typedef LONG (WINAPI *pFind)(IUnknown *, LONG, LONG);

    pVoid fnInit = (pVoid)GetProcAddress(m, "AVIFileInit");
    pVoid fnExit = (pVoid)GetProcAddress(m, "AVIFileExit");
    pCreateEd fnCE = (pCreateEd)GetProcAddress(m, "CreateEditableStream");
    pClone fnCl = (pClone)GetProcAddress(m, "EditStreamClone");
    pCopy fnCp = (pCopy)GetProcAddress(m, "EditStreamCopy");
    pSetInfoW fnSI = (pSetInfoW)GetProcAddress(m, "EditStreamSetInfoW");
    pInfoW fnIn = (pInfoW)GetProcAddress(m, "AVIStreamInfoW");
    pFind fnFs = (pFind)GetProcAddress(m, "AVIStreamFindSample");
    CHECK(fnInit && fnExit && fnCE && fnCl && fnCp && fnSI && fnIn && fnFs, "avifil32 exports");
    if (!fnInit || !fnExit || !fnCE || !fnCl || !fnCp || !fnSI || !fnIn || !fnFs) return;

    fnInit();
    IUnknown *ed = NULL, *cl = NULL, *cp = NULL;
    HRESULT hr = fnCE(&ed, NULL);
    CHECK(SUCCEEDED(hr) && ed != NULL, "CreateEditableStream -> 0x%lx", (unsigned long)hr);
    if (ed) {
        AVISTREAMINFOW_ info;
        memset(&info, 0, sizeof(info));
        hr = fnIn(ed, &info, sizeof(info));
        CHECK(SUCCEEDED(hr), "AVIStreamInfoW -> 0x%lx", (unsigned long)hr);
        lstrcpyW(info.szName, L"perf7");
        hr = fnSI(ed, &info, sizeof(info));
        CHECK(SUCCEEDED(hr), "EditStreamSetInfoW -> 0x%lx", (unsigned long)hr);
        (void)fnFs(ed, 0, 0);
        hr = fnCl(ed, &cl);
        CHECK(SUCCEEDED(hr) && cl != NULL, "EditStreamClone -> 0x%lx", (unsigned long)hr);
        LONG st = 0, len = 1;
        hr = fnCp(ed, &st, &len, &cp);
        CHECK(hr == (HRESULT)0x8004406au && cp == NULL, "EditStreamCopy(empty) -> 0x%lx", (unsigned long)hr);
        if (cp) IUnknown_Release(cp);
        if (cl) IUnknown_Release(cl);
        IUnknown_Release(ed);
    }
    fnExit();
}

/* ---- 4 & 5. winmm_midi.cpp & winmm_wave.cpp ---- */
typedef struct {
    char *lpData;
    DWORD dwBufferLength, dwBytesRecorded;
    DWORD_PTR dwUser;
    DWORD dwFlags;
    void *lpNext;
    DWORD_PTR reserved;
    DWORD dwOffset;
    DWORD_PTR dwReserved[4];
} MIDIHDR_;
static void test_winmm(void)
{
    HMODULE m = LoadLibraryA("winmm.dll");
    CHECK(m != NULL, "LoadLibrary(winmm)");
    if (!m) return;
    typedef UINT (WINAPI *pGetNum)(void);
    typedef UINT (WINAPI *pMidiOutOpen)(HANDLE *, UINT, DWORD_PTR, DWORD_PTR, DWORD);
    typedef UINT (WINAPI *pMidiOutClose)(HANDLE);
    typedef UINT (WINAPI *pMidiOutReset)(HANDLE);
    typedef UINT (WINAPI *pMidiOutPrep)(HANDLE, MIDIHDR_ *, UINT);
    typedef UINT (WINAPI *pMidiOutLong)(HANDLE, MIDIHDR_ *, UINT);
    typedef UINT (WINAPI *pMidiOutShort)(HANDLE, DWORD);
    typedef UINT (WINAPI *pMidiConn)(HANDLE, HANDLE, void *);
    typedef UINT (WINAPI *pMixerMsg)(HANDLE, UINT, DWORD_PTR, DWORD_PTR);
    typedef UINT (WINAPI *pMixerClose)(HANDLE);
    typedef UINT (WINAPI *pMixerCapsW)(UINT_PTR, void *, UINT);

    pGetNum fnMidiN = (pGetNum)GetProcAddress(m, "midiOutGetNumDevs");
    pMidiOutOpen fnMO = (pMidiOutOpen)GetProcAddress(m, "midiOutOpen");
    pMidiOutClose fnMC = (pMidiOutClose)GetProcAddress(m, "midiOutClose");
    pMidiOutReset fnMR = (pMidiOutReset)GetProcAddress(m, "midiOutReset");
    pMidiOutPrep fnMP = (pMidiOutPrep)GetProcAddress(m, "midiOutPrepareHeader");
    pMidiOutPrep fnMU = (pMidiOutPrep)GetProcAddress(m, "midiOutUnprepareHeader");
    pMidiOutLong fnML = (pMidiOutLong)GetProcAddress(m, "midiOutLongMsg");
    pMidiOutShort fnMS = (pMidiOutShort)GetProcAddress(m, "midiOutShortMsg");
    pMidiConn fnCo = (pMidiConn)GetProcAddress(m, "midiConnect");
    pMidiConn fnDi = (pMidiConn)GetProcAddress(m, "midiDisconnect");
    pMixerMsg fnMM = (pMixerMsg)GetProcAddress(m, "mixerMessage");
    pMixerClose fnMX = (pMixerClose)GetProcAddress(m, "mixerClose");
    pMixerCapsW fnMK = (pMixerCapsW)GetProcAddress(m, "mixerGetDevCapsW");
    CHECK(fnMidiN && fnMO && fnMC && fnMR && fnMP && fnMU && fnML && fnMS && fnCo && fnDi && fnMM && fnMX && fnMK, "winmm exports");
    if (!fnMO || !fnMC || !fnMR || !fnMP || !fnMU || !fnML || !fnMS || !fnCo || !fnDi || !fnMM || !fnMX || !fnMK) return;

    if (fnMidiN() > 0) {
        HANDLE h = NULL;
        UINT r = fnMO(&h, (UINT)-1 /* MIDI_MAPPER */, 0, 0, 0);
        if (r == 0 && h) {
            CHECK(fnMR(h) == 0, "midiOutReset");
            CHECK(fnMS(h, 0x00403C90u) == 0, "midiOutShortMsg");
            BYTE sysex[4] = { 0xF0, 0x7E, 0x7F, 0xF7 };
            MIDIHDR_ hdr;
            memset(&hdr, 0, sizeof(hdr));
            hdr.lpData = (char *)sysex;
            hdr.dwBufferLength = sizeof(sysex);
            CHECK(fnMP(h, &hdr, sizeof(hdr)) == 0, "midiOutPrepareHeader");
            CHECK(fnML(h, &hdr, sizeof(hdr)) == 0, "midiOutLongMsg");
            CHECK(fnMU(h, &hdr, sizeof(hdr)) == 0, "midiOutUnprepareHeader");
            CHECK(fnCo(h, h, NULL) == 0, "midiConnect");
            CHECK(fnDi(h, h, NULL) == 0, "midiDisconnect");
            CHECK(fnMC(h) == 0, "midiOutClose");
        }
    }
    /* winmm_wave: mixer_handle_id<true>/<false> + mixerClose */
    CHECK(fnMX(NULL) == 5 /* MMSYSERR_INVALHANDLE */, "mixerClose(NULL)");
    CHECK(fnMM((HANDLE)(uintptr_t)0xdeadbeefu, 0, 0, 0) == 5, "mixerMessage(invalid)");
    BYTE caps[128] = {0};
    (void)fnMK((UINT_PTR)0xdeadbeefu, caps, sizeof(caps));
}

/* ---- 6. hnetcfg.cpp ---- */
DEFINE_GUID(CLSID_NetFwPolicy2_, 0xe2b3c97f, 0x6ae1, 0x41ac, 0x81, 0x7a, 0xf6, 0xf9, 0x21, 0x66, 0xd7, 0xdd);
DEFINE_GUID(IID_INetFwPolicy2_,  0x98325047, 0xc671, 0x4174, 0x8d, 0x81, 0xde, 0xfc, 0xd3, 0xf0, 0x31, 0x86);
DEFINE_GUID(CLSID_NetFwMgr_,     0x304ce942, 0x6e39, 0x40d8, 0x94, 0x3a, 0xb9, 0x13, 0xc4, 0x0c, 0x9c, 0xd4);
DEFINE_GUID(IID_INetFwMgr_,      0xf7898af5, 0xcac4, 0x4632, 0xa2, 0xec, 0xda, 0x06, 0xe5, 0x11, 0x1a, 0xf2);

static void test_hnetcfg(void)
{
    IDispatch *pol = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_NetFwPolicy2_, NULL, CLSCTX_INPROC_SERVER, &IID_INetFwPolicy2_, (void **)&pol);
    CHECK(SUCCEEDED(hr) && pol != NULL, "CoCreateInstance(NetFwPolicy2) -> 0x%lx", (unsigned long)hr);
    if (pol) {
        /* INetFwPolicy2 vtable: 0..6 IDispatch, 7 get_CurrentProfileTypes, 8 get_FirewallEnabled, 9 put_FirewallEnabled,
         * 10..21 ..., 22 get_DefaultInboundAction, 23 put_DefaultInboundAction */
        typedef HRESULT (WINAPI *pPutBool)(void *, LONG, VARIANT_BOOL);
        typedef HRESULT (WINAPI *pGetBool)(void *, LONG, VARIANT_BOOL *);
        typedef HRESULT (WINAPI *pPutAct)(void *, LONG, LONG);
        void **vt = *(void ***)pol;
        VARIANT_BOOL en = 0;
        CHECK(SUCCEEDED(((pGetBool)vt[8])(pol, 2 /* PRIVATE */, &en)), "FwPolicy2::get_FirewallEnabled");
        CHECK(SUCCEEDED(((pPutBool)vt[9])(pol, 2, en)), "FwPolicy2::put_FirewallEnabled");
        /* put_DefaultInboundAction (slot 24) invalid arg checks preserved 0-spill path */
        CHECK(((pPutAct)vt[24])(pol, 2, 99) == E_INVALIDARG, "FwPolicy2::put_DefaultInboundAction(invalid)");
        IDispatch_Release(pol);
    }
    IDispatch *mgr = NULL;
    hr = CoCreateInstance(&CLSID_NetFwMgr_, NULL, CLSCTX_INPROC_SERVER, &IID_INetFwMgr_, (void **)&mgr);
    CHECK(SUCCEEDED(hr) && mgr != NULL, "CoCreateInstance(NetFwMgr) -> 0x%lx", (unsigned long)hr);
    if (mgr) {
        typedef HRESULT (WINAPI *pGetObj)(void *, void **);
        typedef HRESULT (WINAPI *pGetBstr)(void *, BSTR *);
        typedef HRESULT (WINAPI *pRemPort)(void *, LONG, LONG);
        void *lpol = NULL, *prof = NULL, *ras = NULL, *ports = NULL;
        void **mvt = *(void ***)mgr;
        CHECK(SUCCEEDED(((pGetObj)mvt[7])(mgr, &lpol)) && lpol, "NetFwMgr::get_LocalPolicy");
        if (lpol) {
            void **lvt = *(void ***)lpol;
            CHECK(SUCCEEDED(((pGetObj)lvt[7])(lpol, &prof)) && prof, "NetFwPolicy::get_CurrentProfile");
            if (prof) {
                void **pvt = *(void ***)prof;
                /* 11 get_RemoteAdminSettings, 13 get_GloballyOpenPorts */
                if (SUCCEEDED(((pGetObj)pvt[11])(prof, &ras)) && ras) {
                    BSTR b = NULL;
                    void **rvt = *(void ***)ras;
                    CHECK(SUCCEEDED(((pGetBstr)rvt[11])(ras, &b)), "FwRemoteAdminSettings::get_RemoteAddresses");
                    if (b) SysFreeString(b);
                    IUnknown_Release((IUnknown *)ras);
                }
                if (SUCCEEDED(((pGetObj)pvt[13])(prof, &ports)) && ports) {
                    void **ovt = *(void ***)ports;
                    /* 9 Remove(port, proto) */
                    CHECK(SUCCEEDED(((pRemPort)ovt[9])(ports, 54321, 6 /* TCP */)), "FwOpenPorts::Remove");
                    IUnknown_Release((IUnknown *)ports);
                }
                IUnknown_Release((IUnknown *)prof);
            }
            IUnknown_Release((IUnknown *)lpol);
        }
        IDispatch_Release(mgr);
    }
}

/* ---- 7..16. gdi_ddi_local_ext, imm, user32_mag_desk_ime_ext, dbghelp, p2_inst_ext, session, xps, rtworkq, explorer, tapi32 ---- */
static void test_misc_tus(void)
{
    /* 7. gdi_ddi_local_ext: GdiTrackHCreate + GdiAssociateObject + GdiHandleBeingTracked */
    HMODULE gdi = GetModuleHandleA("gdi32.dll");
    if (gdi) {
        typedef HGDIOBJ (WINAPI *pTrack)(HGDIOBJ);
        typedef BOOL (WINAPI *pAssoc)(HGDIOBJ, ULONG_PTR);
        typedef BOOL (WINAPI *pTracked)(HGDIOBJ);
        pTrack fnTr = (pTrack)GetProcAddress(gdi, "GdiTrackHCreate");
        pAssoc fnAs = (pAssoc)GetProcAddress(gdi, "GdiAssociateObject");
        pTracked fnIs = (pTracked)GetProcAddress(gdi, "GdiHandleBeingTracked");
        if (fnTr && fnAs && fnIs) {
            HBRUSH br = CreateSolidBrush(RGB(1, 2, 3));
            CHECK(br != NULL, "CreateSolidBrush");
            if (br) {
                CHECK(fnTr(br) == br, "GdiTrackHCreate");
                CHECK(fnIs(br) == TRUE, "GdiHandleBeingTracked");
                CHECK(fnAs(br, 0x1234u) == TRUE, "GdiAssociateObject");
                CHECK(fnAs(br, 0) == TRUE, "GdiAssociateObject(clear)");
                DeleteObject(br);
            }
        }
    }

    /* 8. imm.cpp: ImmActivateLayout + ImmUnlockImeDpi */
    HMODULE imm = LoadLibraryA("imm32.dll");
    if (imm) {
        typedef BOOL (WINAPI *pAct)(HKL);
        typedef void (WINAPI *pUnl)(void *);
        pAct fnAct = (pAct)GetProcAddress(imm, "ImmActivateLayout");
        pUnl fnUnl = (pUnl)GetProcAddress(imm, "ImmUnlockImeDpi");
        if (fnAct) CHECK(fnAct(GetKeyboardLayout(0)) == TRUE, "ImmActivateLayout");
        if (fnUnl) fnUnl(NULL);
    }

    /* 9. user32_mag_desk_ime_ext: MakeThreadTSFEventAware / IsThreadTSFEventAware / RemoveThreadTSFEventAwareness */
    HMODULE u32 = GetModuleHandleA("user32.dll");
    if (u32) {
        typedef BOOL (WINAPI *pTsf)(DWORD);
        pTsf fnMk = (pTsf)GetProcAddress(u32, "MakeThreadTSFEventAware");
        pTsf fnIs = (pTsf)GetProcAddress(u32, "IsThreadTSFEventAware");
        pTsf fnRm = (pTsf)GetProcAddress(u32, "RemoveThreadTSFEventAwareness");
        if (fnMk && fnIs && fnRm) {
            DWORD tid = GetCurrentThreadId();
            CHECK(fnMk(tid) == TRUE, "MakeThreadTSFEventAware");
            CHECK(fnIs(tid) == TRUE, "IsThreadTSFEventAware(after make)");
            CHECK(fnRm(tid) == TRUE, "RemoveThreadTSFEventAwareness");
            CHECK(fnIs(tid) == FALSE, "IsThreadTSFEventAware(after remove)");
        }
    }

    /* 10. dbghelp.cpp: RangeMapCreate / RangeMapFree + SymAddrIncludeInlineTrace */
    HMODULE dbg = LoadLibraryA("dbghelp.dll");
    if (dbg) {
        typedef void *(WINAPI *pRmC)(void);
        typedef void (WINAPI *pRmF)(void *);
        typedef DWORD (WINAPI *pInl)(HANDLE, DWORD64);
        pRmC fnC = (pRmC)GetProcAddress(dbg, "RangeMapCreate");
        pRmF fnF = (pRmF)GetProcAddress(dbg, "RangeMapFree");
        pInl fnI = (pInl)GetProcAddress(dbg, "SymAddrIncludeInlineTrace");
        if (fnC && fnF) {
            void *rm = fnC();
            CHECK(rm != NULL, "RangeMapCreate");
            fnF(rm);
            fnF(NULL);
        }
        if (fnI) CHECK(fnI(GetCurrentProcess(), 0x1000u) == 0, "SymAddrIncludeInlineTrace");
    }

    /* 11. p2_inst_ext.cpp: WIMMountImageHandle / WIMUnmountImageHandle */
    HMODULE wim = LoadLibraryA("wimgapi.dll");
    if (wim) {
        typedef BOOL (WINAPI *pMnt)(HANDLE, const WCHAR *, DWORD);
        typedef BOOL (WINAPI *pUmnt)(HANDLE, DWORD);
        pMnt fnM = (pMnt)GetProcAddress(wim, "WIMMountImageHandle");
        pUmnt fnU = (pUmnt)GetProcAddress(wim, "WIMUnmountImageHandle");
        if (fnM) CHECK(fnM((HANDLE)(uintptr_t)0xdeadu, L"C:\\mnt", 0) == FALSE && GetLastError() == ERROR_INVALID_HANDLE, "WIMMountImageHandle");
        if (fnU) CHECK(fnU((HANDLE)(uintptr_t)0xdeadu, 0) == FALSE && GetLastError() == ERROR_INVALID_HANDLE, "WIMUnmountImageHandle");
    }

    /* 12. session.cpp: WTSRegisterSessionNotification / WTSUnRegisterSessionNotification */
    HMODULE wts = LoadLibraryA("wtsapi32.dll");
    if (wts) {
        typedef BOOL (WINAPI *pReg)(HWND, DWORD);
        typedef BOOL (WINAPI *pUnreg)(HWND);
        pReg fnR = (pReg)GetProcAddress(wts, "WTSRegisterSessionNotification");
        pUnreg fnU = (pUnreg)GetProcAddress(wts, "WTSUnRegisterSessionNotification");
        HWND hw = CreateWindowExA(0, "STATIC", "perf7", 0, 0, 0, 10, 10, NULL, NULL, NULL, NULL);
        if (hw && fnR && fnU) {
            CHECK(fnR(hw, 0) == TRUE, "WTSRegisterSessionNotification");
            CHECK(fnU(hw) == TRUE, "WTSUnRegisterSessionNotification");
        }
        if (hw) DestroyWindow(hw);
    }

    /* 13. xps.cpp: CreateSeekableBuffer + IStream::Clone */
    HMODULE xps = LoadLibraryA("xpssvcs.dll");
    if (xps) {
        typedef HRESULT (WINAPI *pCSB)(IUnknown *, void **);
        pCSB fnB = (pCSB)GetProcAddress(xps, "CreateSeekableBuffer");
        if (fnB) {
            IStream *stm = NULL, *cl = NULL;
            CHECK(SUCCEEDED(fnB(NULL, (void **)&stm)) && stm != NULL, "CreateSeekableBuffer");
            if (stm) {
                const char msg[] = "perf7xps";
                ULONG wr = 0;
                CHECK(SUCCEEDED(IStream_Write(stm, msg, sizeof(msg), &wr)) && wr == sizeof(msg), "SeekableBuffer::Write");
                CHECK(SUCCEEDED(IStream_Clone(stm, &cl)) && cl != NULL, "SeekableBuffer::Clone");
                if (cl) IStream_Release(cl);
                IStream_Release(stm);
            }
        }
    }

    /* 14. rtworkq.cpp: RtwqStartup / RtwqAllocateWorkQueue / RtwqUnlockWorkQueue / RtwqShutdown */
    HMODULE rtwq = LoadLibraryA("rtworkq.dll");
    if (rtwq) {
        typedef HRESULT (WINAPI *pSt)(void);
        typedef HRESULT (WINAPI *pAlloc)(int, DWORD *);
        typedef HRESULT (WINAPI *pUnl)(DWORD);
        pSt fnS = (pSt)GetProcAddress(rtwq, "RtwqStartup");
        pSt fnD = (pSt)GetProcAddress(rtwq, "RtwqShutdown");
        pAlloc fnA = (pAlloc)GetProcAddress(rtwq, "RtwqAllocateWorkQueue");
        pUnl fnU = (pUnl)GetProcAddress(rtwq, "RtwqUnlockWorkQueue");
        if (fnS && fnD && fnA && fnU) {
            CHECK(SUCCEEDED(fnS()), "RtwqStartup");
            DWORD qid = 0;
            CHECK(SUCCEEDED(fnA(1, &qid)) && qid >= 0x10000u, "RtwqAllocateWorkQueue");
            if (qid) CHECK(SUCCEEDED(fnU(qid)), "RtwqUnlockWorkQueue");
            CHECK(SUCCEEDED(fnD()), "RtwqShutdown");
        }
    }

    /* 15. explorer.cpp: CLSID_ShellWindows -> get_Count / Revoke(0) */
    {
        static const GUID CLSID_SW = { 0x9ba05972, 0xf6a8, 0x11cf, { 0xa4, 0x42, 0x00, 0xa0, 0xc9, 0x0a, 0x8f, 0x39 } };
        static const GUID IID_ISW  = { 0x85cb6900, 0x4d95, 0x11cf, { 0x96, 0x0c, 0x00, 0x80, 0xc7, 0xf4, 0xee, 0x85 } };
        IDispatch *sw = NULL;
        if (SUCCEEDED(CoCreateInstance(&CLSID_SW, NULL, CLSCTX_INPROC_SERVER, &IID_ISW, (void **)&sw)) && sw) {
            typedef HRESULT (WINAPI *pCnt)(void *, LONG *);
            typedef HRESULT (WINAPI *pRev)(void *, LONG);
            void **vt = *(void ***)sw;
            LONG c = -1;
            CHECK(SUCCEEDED(((pCnt)vt[7])(sw, &c)) && c >= 0, "ShellWindows::get_Count");
            CHECK(((pRev)vt[12])(sw, 0) == S_FALSE, "ShellWindows::Revoke(0)");
            IDispatch_Release(sw);
        }
    }

    /* 16. tapi32.cpp: lineInitializeExA / lineSetCurrentLocation (valid_line_app) / lineShutdown */
    HMODULE tapi = LoadLibraryA("tapi32.dll");
    if (tapi) {
        typedef LONG (WINAPI *pSetLoc)(DWORD, DWORD);
        pSetLoc fnLoc = (pSetLoc)GetProcAddress(tapi, "lineSetCurrentLocation");
        if (fnLoc) CHECK(fnLoc(0xdeadbeefu, 1) < 0, "lineSetCurrentLocation(invalid -> valid_line_app)");
    }
}

/* ---- Multi-threaded contention across modified SysvScopedLock TUs ---- */
static DWORD WINAPI mt_worker(LPVOID arg)
{
    int id = (int)(intptr_t)arg;
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    for (int i = 0; i < 16; i++) {
        if ((i + id) % 3 == 0) run_xmm_guarded(test_httpapi, "mt_httpapi");
        if ((i + id) % 3 == 1) run_xmm_guarded(test_avifil32, "mt_avifil32");
        if ((i + id) % 3 == 2) run_xmm_guarded(test_misc_tus, "mt_misc_tus");
    }
    CoUninitialize();
    return 0;
}

int main(void)
{
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    run_xmm_guarded(test_httpapi, "httpapi");
    run_xmm_guarded(test_esent, "esent");
    run_xmm_guarded(test_avifil32, "avifil32");
    run_xmm_guarded(test_winmm, "winmm");
    run_xmm_guarded(test_hnetcfg, "hnetcfg");
    run_xmm_guarded(test_misc_tus, "misc_tus");

    HANDLE th[4];
    for (int i = 0; i < 4; i++) {
        th[i] = CreateThread(NULL, 0, mt_worker, (LPVOID)(intptr_t)i, 0, NULL);
        CHECK(th[i] != NULL, "CreateThread %d", i);
    }
    for (int i = 0; i < 4; i++) {
        if (th[i]) {
            CHECK(WaitForSingleObject(th[i], 30000) == WAIT_OBJECT_0, "join thread %d", i);
            CloseHandle(th[i]);
        }
    }
    CoUninitialize();

    if (g_fails != 0) {
        fprintf(stderr, "TEST_H88_P3_PERF7_1440 FAILED (%ld/%ld)\n", (long)g_fails, (long)g_checks);
        return 1;
    }
    printf("TEST_H88_P3_PERF7_1440 OK (%ld checks)\n", (long)g_checks);
    return 0;
}

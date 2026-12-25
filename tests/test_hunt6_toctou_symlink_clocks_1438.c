/*
 * Wave 1438 Hunt-6 regression test:
 *  - avifil32: IAVIFile/IAVIStream off-lock probing & bouncing (no host fault on unmapped guest ptrs)
 *  - comctl32: DPA_LoadStream / DPA_SaveStream COM vtable validation (6 slots) + AppCall + snapshot
 *  - powrprof: WritePwrScheme off-lock guest string probing
 *  - esent: JetCreateInstanceW / JetBeginSessionW / JetDetachDatabaseW off-lock guest string probing
 *  - winmm / msacm32 / webservices / crypt32: guest-header TOCTOU / guard-page bounds checks
 *  - shell32 SHEmptyRecycleBinW + cabinet!Extract symlink non-follow + xcopy safe child name walk
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <commctrl.h>
#include <mmsystem.h>
#include <shellapi.h>
#include <vfw.h>
#include <wincrypt.h>
#include <stdio.h>
#include <stdint.h>
#include <setjmp.h>
#include <stdlib.h>
#include <string.h>

static int g_pass = 0, g_fail = 0;
#define CHECK(cond, msg) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; printf("FAIL [%s:%d]: %s\n", __FILE__, __LINE__, msg); } \
} while (0)

/* Two-page guard allocation: page 0 is RW, page 1 is PAGE_NOACCESS.
 * Placing a struct at (rw_end - k) lets us test exact boundary reads/writes into unmapped memory. */
typedef struct {
    BYTE *rw_page;
    BYTE *noaccess_page;
} GuardPages;

static GuardPages alloc_guard_pages(void)
{
    GuardPages g = { NULL, NULL };
    BYTE *base = (BYTE *)VirtualAlloc(NULL, 8192, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    if (!base) return g;
    DWORD oldp = 0;
    if (!VirtualProtect(base + 4096, 4096, PAGE_NOACCESS, &oldp)) {
        VirtualFree(base, 0, MEM_RELEASE);
        return g;
    }
    g.rw_page = base;
    g.noaccess_page = base + 4096;
    return g;
}

/* ================================================================ 1. avifil32 */
static void test_avifil32(void *unmapped)
{
    HMODULE avi = LoadLibraryA("avifil32.dll");
    CHECK(avi != NULL, "load avifil32.dll");
    if (!avi) return;

    typedef void    (WINAPI *pAVIFileInit)(void);
    typedef void    (WINAPI *pAVIFileExit)(void);
    typedef HRESULT (WINAPI *pAVIFileOpenW)(PAVIFILE *, LPCWSTR, UINT, LPCLSID);
    typedef ULONG   (WINAPI *pAVIFileRelease)(PAVIFILE);
    typedef HRESULT (WINAPI *pAVIFileInfoW)(PAVIFILE, AVIFILEINFOW *, LONG);
    typedef HRESULT (WINAPI *pAVIFileCreateStreamW)(PAVIFILE, PAVISTREAM *, AVISTREAMINFOW *);
    typedef HRESULT (WINAPI *pAVIFileWriteData)(PAVIFILE, DWORD, LPVOID, LONG);
    typedef HRESULT (WINAPI *pAVIFileReadData)(PAVIFILE, DWORD, LPVOID, LONG *);
    typedef ULONG   (WINAPI *pAVIStreamRelease)(PAVISTREAM);
    typedef HRESULT (WINAPI *pAVIStreamInfoW)(PAVISTREAM, AVISTREAMINFOW *, LONG);
    typedef HRESULT (WINAPI *pAVIStreamSetFormat)(PAVISTREAM, LONG, LPVOID, LONG);
    typedef HRESULT (WINAPI *pAVIStreamReadFormat)(PAVISTREAM, LONG, LPVOID, LONG *);
    typedef HRESULT (WINAPI *pAVIStreamWrite)(PAVISTREAM, LONG, LONG, LPVOID, LONG, DWORD, LONG *, LONG *);
    typedef HRESULT (WINAPI *pAVIStreamRead)(PAVISTREAM, LONG, LONG, LPVOID, LONG, LONG *, LONG *);

    pAVIFileInit fnInit = (pAVIFileInit)GetProcAddress(avi, "AVIFileInit");
    pAVIFileExit fnExit = (pAVIFileExit)GetProcAddress(avi, "AVIFileExit");
    pAVIFileOpenW fnOpen = (pAVIFileOpenW)GetProcAddress(avi, "AVIFileOpenW");
    pAVIFileRelease fnFRel = (pAVIFileRelease)GetProcAddress(avi, "AVIFileRelease");
    pAVIFileInfoW fnFInfo = (pAVIFileInfoW)GetProcAddress(avi, "AVIFileInfoW");
    pAVIFileCreateStreamW fnCreateS = (pAVIFileCreateStreamW)GetProcAddress(avi, "AVIFileCreateStreamW");
    pAVIFileWriteData fnFWr = (pAVIFileWriteData)GetProcAddress(avi, "AVIFileWriteData");
    pAVIFileReadData fnFRd = (pAVIFileReadData)GetProcAddress(avi, "AVIFileReadData");
    pAVIStreamRelease fnSRel = (pAVIStreamRelease)GetProcAddress(avi, "AVIStreamRelease");
    pAVIStreamInfoW fnSInfo = (pAVIStreamInfoW)GetProcAddress(avi, "AVIStreamInfoW");
    pAVIStreamSetFormat fnSetFmt = (pAVIStreamSetFormat)GetProcAddress(avi, "AVIStreamSetFormat");
    pAVIStreamReadFormat fnRdFmt = (pAVIStreamReadFormat)GetProcAddress(avi, "AVIStreamReadFormat");
    pAVIStreamWrite fnSWr = (pAVIStreamWrite)GetProcAddress(avi, "AVIStreamWrite");
    pAVIStreamRead fnSRd = (pAVIStreamRead)GetProcAddress(avi, "AVIStreamRead");

    CHECK(fnInit && fnExit && fnOpen && fnCreateS && fnSetFmt && fnSRd && fnSWr, "avifil32 exports loaded");
    if (!fnInit || !fnOpen || !fnCreateS || !fnSetFmt || !fnSRd || !fnSWr) return;

    fnInit();
    WCHAR tmp_dir[MAX_PATH], avi_path[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp_dir);
    wsprintfW(avi_path, L"%shunt6_test_%lu.avi", tmp_dir, (unsigned long)GetCurrentProcessId());
    DeleteFileW(avi_path);

    PAVIFILE pf = NULL;
    HRESULT hr = fnOpen(&pf, avi_path, OF_CREATE | OF_WRITE | OF_READWRITE, NULL);
    CHECK(SUCCEEDED(hr) && pf != NULL, "AVIFileOpenW create succeeded");
    if (SUCCEEDED(hr) && pf) {
        CHECK(FAILED(fnFInfo(pf, (AVIFILEINFOW *)unmapped, (LONG)sizeof(AVIFILEINFOW))), "AVIFileInfoW unmapped fails");
        CHECK(FAILED(fnFWr(pf, mmioFOURCC('T','E','S','T'), unmapped, 16)), "AVIFileWriteData unmapped fails");
        const char extra[8] = "HUNT6OK";
        CHECK(SUCCEEDED(fnFWr(pf, mmioFOURCC('T','E','S','T'), (LPVOID)extra, 8)), "AVIFileWriteData valid succeeds");
        LONG cb = 8;
        char rbuf[16] = { 0 };
        CHECK(FAILED(fnFRd(pf, mmioFOURCC('T','E','S','T'), unmapped, &cb)), "AVIFileReadData unmapped lpData fails");
        CHECK(FAILED(fnFRd(pf, mmioFOURCC('T','E','S','T'), rbuf, (LONG *)unmapped)), "AVIFileReadData unmapped lpcb fails");

        PAVISTREAM ps = NULL;
        CHECK(FAILED(fnCreateS(pf, &ps, (AVISTREAMINFOW *)unmapped)), "AVIFileCreateStreamW unmapped psi fails");

        AVISTREAMINFOW si;
        memset(&si, 0, sizeof(si));
        si.fccType = streamtypeVIDEO;
        si.fccHandler = mmioFOURCC('D','I','B',' ');
        si.dwScale = 1;
        si.dwRate = 30;
        si.rcFrame.right = 4;
        si.rcFrame.bottom = 4;
        hr = fnCreateS(pf, &ps, &si);
        CHECK(SUCCEEDED(hr) && ps != NULL, "AVIFileCreateStreamW valid succeeds");
        if (SUCCEEDED(hr) && ps) {
            CHECK(FAILED(fnSInfo(ps, (AVISTREAMINFOW *)unmapped, (LONG)sizeof(AVISTREAMINFOW))), "AVIStreamInfoW unmapped fails");
            CHECK(FAILED(fnSetFmt(ps, 0, unmapped, (LONG)sizeof(BITMAPINFOHEADER))), "AVIStreamSetFormat unmapped fails");

            BITMAPINFOHEADER bih;
            memset(&bih, 0, sizeof(bih));
            bih.biSize = sizeof(bih);
            bih.biWidth = 4;
            bih.biHeight = 4;
            bih.biPlanes = 1;
            bih.biBitCount = 24;
            bih.biCompression = BI_RGB;
            bih.biSizeImage = 48;
            CHECK(SUCCEEDED(fnSetFmt(ps, 0, &bih, (LONG)sizeof(bih))), "AVIStreamSetFormat valid succeeds");

            LONG fcb = (LONG)sizeof(bih);
            CHECK(FAILED(fnRdFmt(ps, 0, unmapped, &fcb)), "AVIStreamReadFormat unmapped lpFormat fails");
            CHECK(FAILED(fnRdFmt(ps, 0, &bih, (LONG *)unmapped)), "AVIStreamReadFormat unmapped lpcb fails");

            CHECK(FAILED(fnSWr(ps, 0, 1, unmapped, 48, AVIIF_KEYFRAME, NULL, NULL)), "AVIStreamWrite unmapped lpBuffer fails");

            BYTE frame[48];
            for (int i = 0; i < 48; i++) frame[i] = (BYTE)(i ^ 0x5A);
            LONG sw = 0, bw = 0;
            CHECK(SUCCEEDED(fnSWr(ps, 0, 1, frame, 48, AVIIF_KEYFRAME, &sw, &bw)) && bw == 48, "AVIStreamWrite valid succeeds");

            LONG rb = 0, rs = 0;
            CHECK(FAILED(fnSRd(ps, 0, 1, unmapped, 48, &rb, &rs)), "AVIStreamRead unmapped lpBuffer fails");
            CHECK(FAILED(fnSRd(ps, 0, 1, frame, 48, (LONG *)unmapped, NULL)), "AVIStreamRead unmapped plBytes fails");

            BYTE out[48] = { 0 };
            CHECK(SUCCEEDED(fnSRd(ps, 0, 1, out, 48, &rb, &rs)) && rb == 48 && rs == 1 && memcmp(out, frame, 48) == 0,
                  "AVIStreamRead valid round-trip matches");
            fnSRel(ps);
        }

        /* Review Must-Fix #1: IPersistFile::{GetClassID,Save,Load} off-lock probing */
        IPersistFile *ppf = NULL;
        HRESULT qhr = IUnknown_QueryInterface((IUnknown *)pf, &IID_IPersistFile, (void **)&ppf);
        CHECK(SUCCEEDED(qhr) && ppf != NULL, "IAVIFile QI IPersistFile succeeds");
        if (SUCCEEDED(qhr) && ppf) {
            CHECK(IPersistFile_GetClassID(ppf, (CLSID *)unmapped) == E_POINTER,
                  "IPersistFile::GetClassID unmapped pClassID -> E_POINTER");
            CHECK(FAILED(IPersistFile_Save(ppf, (LPCOLESTR)unmapped, FALSE)),
                  "IPersistFile::Save unmapped pszFileName fails cleanly");
            CHECK(FAILED(IPersistFile_Load(ppf, (LPCOLESTR)unmapped, OF_READ)),
                  "IPersistFile::Load unmapped pszFileName fails cleanly");
            IPersistFile_Release(ppf);
        }
        fnFRel(pf);
    }

    /* Review Must-Fix #1: empty EditableStreamImpl::ReadFormat off-lock probing */
    typedef HRESULT (WINAPI *pCreateEditableStream)(PAVISTREAM *, PAVISTREAM);
    pCreateEditableStream fnEdit = (pCreateEditableStream)GetProcAddress(avi, "CreateEditableStream");
    CHECK(fnEdit != NULL, "CreateEditableStream loaded");
    if (fnEdit) {
        PAVISTREAM pedit = NULL;
        CHECK(SUCCEEDED(fnEdit(&pedit, NULL)) && pedit != NULL, "CreateEditableStream empty succeeds");
        if (pedit) {
            CHECK(FAILED(fnRdFmt(pedit, 0, NULL, (LONG *)unmapped)),
                  "empty EditableStreamImpl::ReadFormat unmapped lpcbFormat fails cleanly");
            LONG zcb = 123;
            CHECK(fnRdFmt(pedit, 0, NULL, &zcb) == AVIERR_NODATA && zcb == 0,
                  "empty EditableStreamImpl::ReadFormat valid lpcbFormat zeroes and returns AVIERR_NODATA");
            fnSRel(pedit);
        }
    }

    DeleteFileW(avi_path);
    fnExit();
}

/* ================================================================ 2. comctl32 DPA_*Stream */
typedef struct { int iPos; void *pvItem; } DPA_SI;
typedef HRESULT (WINAPI *PFN_DPA_STREAM)(DPA_SI *, void *, void *);
typedef HRESULT (WINAPI *PFN_DPA_LOADSTREAM)(HDPA *, PFN_DPA_STREAM, IStream *, void *);
typedef HRESULT (WINAPI *PFN_DPA_SAVESTREAM)(HDPA, PFN_DPA_STREAM, IStream *, void *);

static HRESULT WINAPI dpa_noop_qi(void *t, const GUID *g, void **o) { (void)t; (void)g; if (o) *o = NULL; return E_NOINTERFACE; }
static ULONG   WINAPI dpa_noop_ar(void *t) { (void)t; return 1; }
static ULONG   WINAPI dpa_noop_rl(void *t) { (void)t; return 1; }

static HRESULT WINAPI dpa_save_cb(DPA_SI *info, void *pstm, void *inst)
{
    (void)inst;
    ULONG wr = 0;
    DWORD v = (DWORD)(uintptr_t)info->pvItem;
    return IStream_Write((IStream *)pstm, &v, sizeof(v), &wr);
}
static HRESULT WINAPI dpa_load_cb(DPA_SI *info, void *pstm, void *inst)
{
    (void)inst;
    ULONG rd = 0;
    DWORD v = 0;
    HRESULT hr = IStream_Read((IStream *)pstm, &v, sizeof(v), &rd);
    if (FAILED(hr) || rd != sizeof(v)) return E_FAIL;
    info->pvItem = (void *)(uintptr_t)v;
    return S_OK;
}

static void test_dpa_stream(GuardPages gp)
{
    HMODULE cc = LoadLibraryA("comctl32.dll");
    CHECK(cc != NULL, "load comctl32.dll");
    if (!cc) return;
    PFN_DPA_LOADSTREAM pLoad = (PFN_DPA_LOADSTREAM)GetProcAddress(cc, (LPCSTR)(ULONG_PTR)9);
    PFN_DPA_SAVESTREAM pSave = (PFN_DPA_SAVESTREAM)GetProcAddress(cc, (LPCSTR)(ULONG_PTR)10);
    CHECK(pLoad && pSave, "DPA_LoadStream/SaveStream ordinals loaded");
    if (!pLoad || !pSave) return;

    /* 2a. Truncated vtable sitting right at page boundary (only 3 slots readable, slots 3..5 unmapped) */
    void **trunc_vtbl = (void **)(gp.noaccess_page - 3 * sizeof(void *));
    trunc_vtbl[0] = (void *)dpa_noop_qi;
    trunc_vtbl[1] = (void *)dpa_noop_ar;
    trunc_vtbl[2] = (void *)dpa_noop_rl;
    struct { void **vtbl; } fake_trunc = { trunc_vtbl };

    /* 2b. Full-size vtable with NULL slot 0 (QI) / NULL Seek */
    void *bad_vtbl[6] = { NULL, (void *)dpa_noop_ar, (void *)dpa_noop_rl, (void *)dpa_noop_ar, (void *)dpa_noop_ar, (void *)dpa_noop_ar };
    struct { void **vtbl; } fake_nullslot = { bad_vtbl };

    HDPA out = NULL;
    CHECK(pLoad(&out, dpa_load_cb, (IStream *)&fake_trunc, NULL) == E_INVALIDARG && out == NULL,
          "DPA_LoadStream rejects truncated IStream vtable");
    CHECK(pLoad(&out, dpa_load_cb, (IStream *)&fake_nullslot, NULL) == E_INVALIDARG,
          "DPA_LoadStream rejects NULL slot in IStream vtable");
    CHECK(pLoad(&out, (PFN_DPA_STREAM)gp.noaccess_page, (IStream *)&fake_nullslot, NULL) == E_INVALIDARG,
          "DPA_LoadStream rejects unmapped callback");

    HDPA d = DPA_Create(4);
    CHECK(d != NULL, "DPA_Create succeeded");
    if (d) {
        DPA_InsertPtr(d, 0x7FFFFFFF /* DPA_APPEND */, (void *)(uintptr_t)0x1234);
        CHECK(pSave(d, dpa_save_cb, (IStream *)&fake_trunc, NULL) == E_INVALIDARG,
              "DPA_SaveStream rejects truncated IStream vtable");
        CHECK(pSave(d, dpa_save_cb, (IStream *)&fake_nullslot, NULL) == E_INVALIDARG,
              "DPA_SaveStream rejects NULL slot in IStream vtable");
        CHECK(pSave(d, (PFN_DPA_STREAM)gp.noaccess_page, (IStream *)&fake_nullslot, NULL) == E_INVALIDARG,
              "DPA_SaveStream rejects unmapped callback");

        IStream *stm = NULL;
        if (SUCCEEDED(CreateStreamOnHGlobal(NULL, TRUE, &stm)) && stm) {
            CHECK(pSave(d, dpa_save_cb, stm, NULL) == S_OK, "DPA_SaveStream valid round-trip S_OK");
            LARGE_INTEGER z = { 0 };
            IStream_Seek(stm, z, STREAM_SEEK_SET, NULL);
            HDPA loaded = NULL;
            CHECK(pLoad(&loaded, dpa_load_cb, stm, NULL) == S_OK && loaded != NULL &&
                  DPA_GetPtrCount(loaded) == 1 && DPA_GetPtr(loaded, 0) == (void *)(uintptr_t)0x1234,
                  "DPA_LoadStream valid round-trip S_OK");
            if (loaded) DPA_Destroy(loaded);
            IStream_Release(stm);
        }
        DPA_Destroy(d);
    }
}

/* ================================================================ 3. powrprof WritePwrScheme */
static void test_powrprof(void *unmapped)
{
    HMODULE pp = LoadLibraryA("powrprof.dll");
    CHECK(pp != NULL, "load powrprof.dll");
    if (!pp) return;

    typedef BOOLEAN (WINAPI *pWritePwrScheme)(UINT *, LPWSTR, LPWSTR, void *);
    typedef BOOLEAN (WINAPI *pDeletePwrScheme)(UINT);
    pWritePwrScheme fnWrite = (pWritePwrScheme)GetProcAddress(pp, "WritePwrScheme");
    pDeletePwrScheme fnDel = (pDeletePwrScheme)GetProcAddress(pp, "DeletePwrScheme");
    CHECK(fnWrite && fnDel, "powrprof exports loaded");
    if (!fnWrite || !fnDel) return;

    BYTE policy[256];
    memset(policy, 0, sizeof(policy));
    UINT id = (UINT)-1;
    SetLastError(0);
    BOOLEAN ok = fnWrite(&id, (LPWSTR)unmapped, L"desc", policy);
    CHECK(!ok && GetLastError() == ERROR_INVALID_PARAMETER, "WritePwrScheme unmapped lpszName fails cleanly");

    id = (UINT)-1;
    SetLastError(0);
    ok = fnWrite(&id, L"name", (LPWSTR)unmapped, policy);
    CHECK(!ok && GetLastError() == ERROR_INVALID_PARAMETER, "WritePwrScheme unmapped lpszDescription fails cleanly");

    id = (UINT)-1;
    ok = fnWrite(&id, L"Hunt6Scheme", L"Hunt6Desc", policy);
    CHECK(ok && id != (UINT)-1, "WritePwrScheme valid scheme succeeds");
    if (ok && id != (UINT)-1) fnDel(id);
}

/* ================================================================ 4. esent Jet* */
static void test_esent(void *unmapped)
{
    HMODULE ese = LoadLibraryA("esent.dll");
    CHECK(ese != NULL, "load esent.dll");
    if (!ese) return;

    typedef LONG (WINAPI *pJetCreateInstanceW)(ULONG_PTR *, LPCWSTR);
    typedef LONG (WINAPI *pJetInit)(ULONG_PTR *);
    typedef LONG (WINAPI *pJetTerm)(ULONG_PTR);
    typedef LONG (WINAPI *pJetBeginSessionW)(ULONG_PTR, ULONG_PTR *, LPCWSTR, LPCWSTR);
    typedef LONG (WINAPI *pJetEndSession)(ULONG_PTR, ULONG);
    typedef LONG (WINAPI *pJetDetachDatabaseW)(ULONG_PTR, LPCWSTR);

    pJetCreateInstanceW fnCreate = (pJetCreateInstanceW)GetProcAddress(ese, "JetCreateInstanceW");
    pJetInit fnInit = (pJetInit)GetProcAddress(ese, "JetInit");
    pJetTerm fnTerm = (pJetTerm)GetProcAddress(ese, "JetTerm");
    pJetBeginSessionW fnBegin = (pJetBeginSessionW)GetProcAddress(ese, "JetBeginSessionW");
    pJetEndSession fnEnd = (pJetEndSession)GetProcAddress(ese, "JetEndSession");
    pJetDetachDatabaseW fnDetach = (pJetDetachDatabaseW)GetProcAddress(ese, "JetDetachDatabaseW");
    CHECK(fnCreate && fnInit && fnTerm && fnBegin && fnEnd && fnDetach, "esent exports loaded");
    if (!fnCreate || !fnInit || !fnTerm || !fnBegin || !fnEnd || !fnDetach) return;

    ULONG_PTR inst = 0;
    CHECK(fnCreate(&inst, (LPCWSTR)unmapped) == -1003 /* JET_errInvalidParameter */,
          "JetCreateInstanceW unmapped name returns JET_errInvalidParameter");

    CHECK(fnCreate(&inst, L"hunt6_inst") == 0 && inst != 0, "JetCreateInstanceW valid succeeds");
    if (inst) {
        CHECK(fnInit(&inst) == 0, "JetInit succeeds");
        ULONG_PTR ses = 0;
        CHECK(fnBegin(inst, &ses, (LPCWSTR)unmapped, NULL) == -1003,
              "JetBeginSessionW unmapped user returns JET_errInvalidParameter");
        CHECK(fnBegin(inst, &ses, L"admin", NULL) == 0 && ses != 0, "JetBeginSessionW valid succeeds");
        if (ses) {
            CHECK(fnDetach(ses, (LPCWSTR)unmapped) == -1003,
                  "JetDetachDatabaseW unmapped filename returns JET_errInvalidParameter");
            fnEnd(ses, 0);
        }
        fnTerm(inst);
    }
}

/* ================================================================ 5. winmm / msacm32 / webservices / crypt32 */
static jmp_buf g_h6_wave_jb;
static volatile LONG g_h6_wave_armed;
static LONG CALLBACK h6_wave_av_veh(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode != EXCEPTION_ACCESS_VIOLATION || !g_h6_wave_armed)
        return EXCEPTION_CONTINUE_SEARCH;
    g_h6_wave_armed = 0;
    longjmp(g_h6_wave_jb, 1);
}

static void test_parsers_toctou(GuardPages gp)
{
    /* 5a. winmm waveOutOpen with unmapped / guard-straddling WAVEFORMATEXTENSIBLE */
    WAVEFORMATEX *trunc_ext = (WAVEFORMATEX *)(gp.noaccess_page - sizeof(WAVEFORMATEX));
    memset(trunc_ext, 0, sizeof(*trunc_ext));
    trunc_ext->wFormatTag = 0xFFFE;
    trunc_ext->nChannels = 2;
    trunc_ext->nSamplesPerSec = 44100;
    trunc_ext->wBitsPerSample = 16;
    trunc_ext->nBlockAlign = 4;
    trunc_ext->nAvgBytesPerSec = 176400;
    trunc_ext->cbSize = 22; /* claims 40-byte WAVEFORMATEXTENSIBLE, but only 18 bytes mapped */
    /* Win11 26100 (run6 sweep121 q1440.audio.waveOutOpen.mapper.noaccess_format, commit 0c45513df):
     * unreadable fmt raises STATUS_ACCESS_VIOLATION (0xC0000005). */
    {
        PVOID vh = AddVectoredExceptionHandler(1, h6_wave_av_veh);
        int av = 0;
        if (!setjmp(g_h6_wave_jb)) {
            g_h6_wave_armed = 1;
            (void)waveOutOpen(NULL, WAVE_MAPPER, (LPCWAVEFORMATEX)gp.noaccess_page, 0, 0, WAVE_FORMAT_QUERY);
        } else {
            av = 1;
        }
        g_h6_wave_armed = 0;
        if (vh) RemoveVectoredExceptionHandler(vh);
        CHECK(av == 1, "waveOutOpen unmapped fmt -> STATUS_ACCESS_VIOLATION");
    }
    CHECK(waveOutOpen(NULL, WAVE_MAPPER, trunc_ext, 0, 0, WAVE_FORMAT_QUERY) == MMSYSERR_INVALPARAM,
          "waveOutOpen guard-straddling WAVEFORMATEXTENSIBLE -> MMSYSERR_INVALPARAM");

    /* 5b. msacm32 cbStruct boundary & acmStreamSize */
    HMODULE acm = LoadLibraryA("msacm32.dll");
    CHECK(acm != NULL, "load msacm32.dll");
    if (acm) {
        typedef MMRESULT (WINAPI *pAcmFormatTagDetailsW)(HANDLE, void *, DWORD);
        typedef MMRESULT (WINAPI *pAcmStreamSize)(HANDLE, DWORD, DWORD *, DWORD);
        pAcmFormatTagDetailsW fnTagDet = (pAcmFormatTagDetailsW)GetProcAddress(acm, "acmFormatTagDetailsW");
        pAcmStreamSize fnStrmSz = (pAcmStreamSize)GetProcAddress(acm, "acmStreamSize");
        CHECK(fnTagDet && fnStrmSz, "msacm32 exports loaded");
        if (fnTagDet) {
            BYTE *p = gp.noaccess_page - 128; /* 128 bytes mapped; ACMFORMATTAGDETAILSW is 120 bytes */
            memset(p, 0, 128);
            *(DWORD *)p = 256; /* cbStruct extends into PAGE_NOACCESS */
            CHECK(fnTagDet(NULL, p, 1 /* FORMATTAG */) == MMSYSERR_INVALPARAM,
                  "acmFormatTagDetailsW oversized cbStruct into guard page -> MMSYSERR_INVALPARAM");
        }
        if (fnStrmSz) {
            DWORD out_sz = 0;
            CHECK(fnStrmSz(NULL, 1024, &out_sz, 0) == MMSYSERR_INVALHANDLE,
                  "acmStreamSize NULL handle -> MMSYSERR_INVALHANDLE");
            CHECK(fnStrmSz(NULL, 1024, (DWORD *)gp.noaccess_page, 0) != MMSYSERR_NOERROR,
                  "acmStreamSize unmapped output fails cleanly");
        }
    }

    /* 5c. webservices WsAddErrorString / WsEncodeUrl / WsCombineUrl / WsSetFaultErrorProperty */
    HMODULE ws = LoadLibraryA("webservices.dll");
    CHECK(ws != NULL, "load webservices.dll");
    if (ws) {
        typedef struct { ULONG length; WCHAR *chars; } WS_STRING_;
        typedef struct { ULONG length; BYTE *bytes; void *dictionary; ULONG id; } WS_XML_STRING_;
        typedef struct {
            uint32_t scheme;
            WS_STRING_ host;
            USHORT port;
            WS_STRING_ portAsString;
            WS_STRING_ path;
            WS_STRING_ query;
            WS_STRING_ fragment;
        } WS_HTTP_URL_;
        typedef struct { WS_STRING_ text; WS_STRING_ lang; } WS_FAULT_REASON_;
        typedef struct {
            void *code;
            WS_FAULT_REASON_ *reasons;
            ULONG reasonCount;
            WS_STRING_ actor;
            WS_STRING_ node;
            void *detail;
        } WS_FAULT_;

        typedef HRESULT (WINAPI *pWsCreateError)(void *, ULONG, void **);
        typedef void    (WINAPI *pWsFreeError)(void *);
        typedef HRESULT (WINAPI *pWsAddErrorString)(void *, const WS_STRING_ *);
        typedef HRESULT (WINAPI *pWsGetErrorString)(void *, ULONG, WS_STRING_ *);
        typedef HRESULT (WINAPI *pWsSetFaultErrorProperty)(void *, uint32_t, const void *, ULONG);
        typedef HRESULT (WINAPI *pWsCreateHeap)(SIZE_T, SIZE_T, void *, ULONG, void **, void *);
        typedef void    (WINAPI *pWsFreeHeap)(void *);
        typedef HRESULT (WINAPI *pWsEncodeUrl)(const void *, ULONG, void *, WS_STRING_ *, void *);
        typedef HRESULT (WINAPI *pWsCombineUrl)(const WS_STRING_ *, const WS_STRING_ *, ULONG, void *, WS_STRING_ *, void *);

        pWsCreateError fnCre = (pWsCreateError)GetProcAddress(ws, "WsCreateError");
        pWsFreeError fnFree = (pWsFreeError)GetProcAddress(ws, "WsFreeError");
        pWsAddErrorString fnAdd = (pWsAddErrorString)GetProcAddress(ws, "WsAddErrorString");
        pWsGetErrorString fnGet = (pWsGetErrorString)GetProcAddress(ws, "WsGetErrorString");
        pWsSetFaultErrorProperty fnSetFP = (pWsSetFaultErrorProperty)GetProcAddress(ws, "WsSetFaultErrorProperty");
        pWsCreateHeap fnCreHeap = (pWsCreateHeap)GetProcAddress(ws, "WsCreateHeap");
        pWsFreeHeap fnFreeHeap = (pWsFreeHeap)GetProcAddress(ws, "WsFreeHeap");
        pWsEncodeUrl fnEncUrl = (pWsEncodeUrl)GetProcAddress(ws, "WsEncodeUrl");
        pWsCombineUrl fnCombUrl = (pWsCombineUrl)GetProcAddress(ws, "WsCombineUrl");
        CHECK(fnCre && fnFree && fnAdd && fnGet && fnSetFP && fnCreHeap && fnFreeHeap && fnEncUrl && fnCombUrl,
              "webservices exports loaded");
        if (fnCre && fnFree && fnAdd && fnGet && fnSetFP && fnCreHeap && fnFreeHeap && fnEncUrl && fnCombUrl) {
            void *err = NULL;
            CHECK(SUCCEEDED(fnCre(NULL, 0, &err)) && err != NULL, "WsCreateError succeeds");
            if (err) {
                CHECK(fnAdd(err, (const WS_STRING_ *)gp.noaccess_page) == E_INVALIDARG,
                      "WsAddErrorString unmapped WS_STRING -> E_INVALIDARG");
                WS_STRING_ bad1 = { 64, (WCHAR *)gp.noaccess_page };
                CHECK(fnAdd(err, &bad1) == E_INVALIDARG,
                      "WsAddErrorString unmapped chars -> E_INVALIDARG");
                WS_STRING_ bad2 = { 0x7FFFFFFFu, (WCHAR *)gp.rw_page };
                CHECK(fnAdd(err, &bad2) == E_INVALIDARG,
                      "WsAddErrorString huge length -> E_INVALIDARG");
                WCHAR ok_txt[] = L"hunt6";
                WS_STRING_ ok_s = { 5, ok_txt };
                WS_STRING_ got_s = { 0, NULL };
                CHECK(fnAdd(err, &ok_s) == S_OK && fnGet(err, 0, &got_s) == S_OK && got_s.length == 5,
                      "WsAddErrorString valid round-trip succeeds");

                /* Review Must-Fix #2: WsSetFaultErrorProperty invalid/guard-page string descriptors */
                WS_XML_STRING_ bad_act = { 32, gp.noaccess_page, NULL, 0 };
                CHECK(fnSetFP(err, 1 /* WS_FAULT_ERROR_PROPERTY_ACTION */, &bad_act, (ULONG)sizeof(bad_act)) == E_INVALIDARG,
                      "WsSetFaultErrorProperty(ACTION) unmapped bytes -> E_INVALIDARG");
                WS_XML_STRING_ guard_act = { 32, gp.noaccess_page - 8, NULL, 0 };
                CHECK(fnSetFP(err, 1 /* WS_FAULT_ERROR_PROPERTY_ACTION */, &guard_act, (ULONG)sizeof(guard_act)) == E_INVALIDARG,
                      "WsSetFaultErrorProperty(ACTION) guard-straddling bytes -> E_INVALIDARG");

                WS_FAULT_REASON_ bad_reason;
                memset(&bad_reason, 0, sizeof(bad_reason));
                bad_reason.text.length = 16;
                bad_reason.text.chars = (WCHAR *)(gp.noaccess_page - 4);
                WS_FAULT_ bad_fault;
                memset(&bad_fault, 0, sizeof(bad_fault));
                bad_fault.reasons = &bad_reason;
                bad_fault.reasonCount = 1;
                CHECK(fnSetFP(err, 0 /* WS_FAULT_ERROR_PROPERTY_FAULT */, &bad_fault, (ULONG)sizeof(bad_fault)) == E_INVALIDARG,
                      "WsSetFaultErrorProperty(FAULT) guard-straddling reason -> E_INVALIDARG");

                fnFree(err);
            }

            void *heap = NULL;
            CHECK(SUCCEEDED(fnCreHeap(65536, 0, NULL, 0, &heap, NULL)) && heap != NULL, "WsCreateHeap succeeds");
            if (heap) {
                WS_STRING_ out_url = { 0, NULL };
                WS_HTTP_URL_ bad_url;
                memset(&bad_url, 0, sizeof(bad_url));
                bad_url.scheme = 0 /* WS_URL_HTTP_SCHEME_TYPE */;
                bad_url.host.length = 16;
                bad_url.host.chars = (WCHAR *)(gp.noaccess_page - 4);
                CHECK(fnEncUrl(&bad_url, 0, heap, &out_url, NULL) == E_INVALIDARG,
                      "WsEncodeUrl guard-straddling host -> E_INVALIDARG");

                WCHAR base_w[] = L"http://example.com/a/b";
                WS_STRING_ base_s = { 22, base_w };
                WS_STRING_ bad_ref = { 16, (WCHAR *)(gp.noaccess_page - 4) };
                CHECK(fnCombUrl(&base_s, &bad_ref, 0, heap, &out_url, NULL) == E_INVALIDARG,
                      "WsCombineUrl guard-straddling referenceUrl -> E_INVALIDARG");
                CHECK(fnCombUrl(&bad_ref, &base_s, 0, heap, &out_url, NULL) == E_INVALIDARG,
                      "WsCombineUrl guard-straddling baseUrl -> E_INVALIDARG");
                fnFreeHeap(heap);
            }
        }
    }

    /* 5d. crypt32 CertRegisterPhysicalStore */
    HMODULE cr = LoadLibraryA("crypt32.dll");
    CHECK(cr != NULL, "load crypt32.dll");
    if (cr) {
        typedef BOOL (WINAPI *pCertRegPhys)(const void *, DWORD, LPCWSTR, const CERT_PHYSICAL_STORE_INFO *, void *);
        pCertRegPhys fnReg = (pCertRegPhys)GetProcAddress(cr, "CertRegisterPhysicalStore");
        CHECK(fnReg != NULL, "CertRegisterPhysicalStore loaded");
        if (fnReg) {
            CERT_PHYSICAL_STORE_INFO bad_small;
            memset(&bad_small, 0, sizeof(bad_small));
            bad_small.cbSize = 4;
            CHECK(!fnReg(L"MY", CERT_SYSTEM_STORE_CURRENT_USER, L"Hunt6Phys", &bad_small, NULL),
                  "CertRegisterPhysicalStore small cbSize fails");

            CERT_PHYSICAL_STORE_INFO bad_blob;
            memset(&bad_blob, 0, sizeof(bad_blob));
            bad_blob.cbSize = sizeof(bad_blob);
            bad_blob.pszOpenStoreProvider = (LPSTR)(ULONG_PTR)10;
            bad_blob.OpenParameters.cbData = 32;
            bad_blob.OpenParameters.pbData = gp.noaccess_page;
            CHECK(!fnReg(L"MY", CERT_SYSTEM_STORE_CURRENT_USER, L"Hunt6Phys", &bad_blob, NULL),
                  "CertRegisterPhysicalStore unmapped OpenParameters.pbData fails");
        }
    }
}

/* ================================================================ 6. cabinet / SHEmptyRecycleBinW / xcopy */
static void wr_le16(BYTE *p, uint16_t v) { p[0] = (BYTE)v; p[1] = (BYTE)(v >> 8); }
static void wr_le32(BYTE *p, uint32_t v) { p[0] = (BYTE)v; p[1] = (BYTE)(v >> 8); p[2] = (BYTE)(v >> 16); p[3] = (BYTE)(v >> 24); }

/* Build a minimal valid uncompressed 1-file CAB archive on disk. */
static BOOL write_mini_cab(const char *cab_path, const char *entry_name, const char *payload)
{
    size_t nlen = strlen(entry_name) + 1;
    size_t plen = strlen(payload);
    size_t cffolder_off = 36;
    size_t cffile_off = cffolder_off + 8;
    size_t cfdata_off = cffile_off + 16 + nlen;
    size_t total = cfdata_off + 8 + plen;

    BYTE *buf = (BYTE *)calloc(1, total);
    if (!buf) return FALSE;
    /* CFHEADER (36 bytes) */
    memcpy(buf, "MSCF", 4);
    wr_le32(buf + 8, (uint32_t)total);
    wr_le32(buf + 16, (uint32_t)cffile_off);
    buf[24] = 3; buf[25] = 1; /* version 1.3 */
    wr_le16(buf + 26, 1); /* cFolders */
    wr_le16(buf + 28, 1); /* cFiles */
    /* CFFOLDER (8 bytes) */
    wr_le32(buf + cffolder_off + 0, (uint32_t)cfdata_off);
    wr_le16(buf + cffolder_off + 4, 1); /* cCFData */
    wr_le16(buf + cffolder_off + 6, 0); /* typeCompress = NONE */
    /* CFFILE (16 + nlen bytes) */
    wr_le32(buf + cffile_off + 0, (uint32_t)plen);
    wr_le32(buf + cffile_off + 4, 0);
    wr_le16(buf + cffile_off + 8, 0);
    memcpy(buf + cffile_off + 16, entry_name, nlen);
    /* CFDATA (8 + plen bytes, csum=0 disables checksum) */
    wr_le32(buf + cfdata_off + 0, 0);
    wr_le16(buf + cfdata_off + 4, (uint16_t)plen);
    wr_le16(buf + cfdata_off + 6, (uint16_t)plen);
    memcpy(buf + cfdata_off + 8, payload, plen);

    HANDLE hf = CreateFileA(cab_path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hf == INVALID_HANDLE_VALUE) { free(buf); return FALSE; }
    DWORD wr = 0;
    BOOL ok = WriteFile(hf, buf, (DWORD)total, &wr, NULL) && wr == (DWORD)total;
    CloseHandle(hf);
    free(buf);
    return ok;
}

typedef struct {
    INT   FileSize;
    struct { int oper, type; BOOL error; } Error;
    void *FileList;
    INT   FileCount;
    INT   Operation;
    char  Destination[MAX_PATH];
    char  CurrentFile[MAX_PATH];
    char  Reserved[MAX_PATH];
    void *FilterList;
} CAB_SESSION_;

static BOOL write_text_file_w(const WCHAR *path, const char *text)
{
    HANDLE hf = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hf == INVALID_HANDLE_VALUE) return FALSE;
    DWORD wr = 0, len = (DWORD)strlen(text);
    BOOL ok = WriteFile(hf, text, len, &wr, NULL) && wr == len;
    CloseHandle(hf);
    return ok;
}

static BOOL read_text_file_w(const WCHAR *path, char *out, DWORD cap)
{
    HANDLE hf = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hf == INVALID_HANDLE_VALUE) return FALSE;
    DWORD rd = 0;
    BOOL ok = ReadFile(hf, out, cap - 1, &rd, NULL);
    CloseHandle(hf);
    if (ok) out[rd] = '\0';
    return ok;
}

static void test_cabinet_symlinks(void)
{
    HMODULE cab = LoadLibraryA("cabinet.dll");
    CHECK(cab != NULL, "load cabinet.dll");
    if (!cab) return;
    typedef LONG (WINAPI *pExtract)(CAB_SESSION_ *, LPCSTR);
    pExtract fnExtract = (pExtract)GetProcAddress(cab, "Extract");
    CHECK(fnExtract != NULL, "cabinet!Extract loaded");
    if (!fnExtract) return;

    char tmpA[MAX_PATH];
    WCHAR tmpW[MAX_PATH];
    GetTempPathA(MAX_PATH, tmpA);
    GetTempPathW(MAX_PATH, tmpW);
    DWORD pid = GetCurrentProcessId();

    char baseA[MAX_PATH], dstA[MAX_PATH], outA[MAX_PATH], cabA[MAX_PATH];
    WCHAR baseW[MAX_PATH], dstW[MAX_PATH], outW[MAX_PATH];
    sprintf(baseA, "%shunt6_cab_%lu", tmpA, (unsigned long)pid);
    sprintf(dstA, "%s\\dst", baseA);
    sprintf(outA, "%s\\outside", baseA);
    wsprintfW(baseW, L"%shunt6_cab_%lu", tmpW, (unsigned long)pid);
    wsprintfW(dstW, L"%s\\dst", baseW);
    wsprintfW(outW, L"%s\\outside", baseW);
    CreateDirectoryW(baseW, NULL);
    CreateDirectoryW(dstW, NULL);
    CreateDirectoryW(outW, NULL);

    /* Case A: intermediate directory symlink dst\sub -> outside */
    WCHAR sym_sub[MAX_PATH], outside_evil[MAX_PATH];
    wsprintfW(sym_sub, L"%s\\sub", dstW);
    wsprintfW(outside_evil, L"%s\\evil.txt", outW);
    DeleteFileW(outside_evil);
    RemoveDirectoryW(sym_sub);
    BOOL sym_ok = CreateSymbolicLinkW(sym_sub, outW, SYMBOLIC_LINK_FLAG_DIRECTORY | 0x2 /* ALLOW_UNPRIVILEGED_CREATE */);
    CHECK(sym_ok, "CreateSymbolicLinkW dir symlink created for cabinet test");
    if (sym_ok) {
        sprintf(cabA, "%s\\symdir.cab", baseA);
        CHECK(write_mini_cab(cabA, "sub\\evil.txt", "PWNED"), "write symdir.cab");
        CAB_SESSION_ s;
        memset(&s, 0, sizeof(s));
        s.Operation = 2 /* EXTRACT_EXTRACTFILES */;
        lstrcpynA(s.Destination, dstA, MAX_PATH);
        LONG hr = fnExtract(&s, cabA);
        CHECK(FAILED(hr), "cabinet!Extract rejects extracting through intermediate dir symlink");
        CHECK(GetFileAttributesW(outside_evil) == INVALID_FILE_ATTRIBUTES,
              "cabinet!Extract did not write outside destination via dir symlink");
        DeleteFileA(cabA);
        RemoveDirectoryW(sym_sub);
    }

    /* Case B: destination file symlink dst\leaf.txt -> outside\keep.txt */
    WCHAR outside_keep[MAX_PATH], sym_leaf[MAX_PATH];
    wsprintfW(outside_keep, L"%s\\keep.txt", outW);
    wsprintfW(sym_leaf, L"%s\\leaf.txt", dstW);
    CHECK(write_text_file_w(outside_keep, "ORIGINAL"), "write outside keep.txt");
    DeleteFileW(sym_leaf);
    sym_ok = CreateSymbolicLinkW(sym_leaf, outside_keep, 0x2);
    CHECK(sym_ok, "CreateSymbolicLinkW file symlink created for cabinet test");
    if (sym_ok) {
        sprintf(cabA, "%s\\symfile.cab", baseA);
        CHECK(write_mini_cab(cabA, "leaf.txt", "OVERWRITTEN"), "write symfile.cab");
        CAB_SESSION_ s;
        memset(&s, 0, sizeof(s));
        s.Operation = 2;
        lstrcpynA(s.Destination, dstA, MAX_PATH);
        LONG hr = fnExtract(&s, cabA);
        CHECK(FAILED(hr), "cabinet!Extract rejects overwriting file symlink");
        char got[32] = { 0 };
        CHECK(read_text_file_w(outside_keep, got, sizeof(got)) && strcmp(got, "ORIGINAL") == 0,
              "cabinet!Extract left symlink target untouched");
        DeleteFileA(cabA);
        DeleteFileW(sym_leaf);
    }

    /* Case C: unsafe child component ("a\\..\\escape.txt" and "bad.") skipped cleanly */
    sprintf(cabA, "%s\\badname.cab", baseA);
    CHECK(write_mini_cab(cabA, "sub\\bad.", "NOPE"), "write badname.cab");
    {
        CAB_SESSION_ s;
        memset(&s, 0, sizeof(s));
        s.Operation = 2;
        lstrcpynA(s.Destination, dstA, MAX_PATH);
        fnExtract(&s, cabA);
        WCHAR bad_out[MAX_PATH];
        wsprintfW(bad_out, L"%s\\sub\\bad.", dstW);
        CHECK(GetFileAttributesW(bad_out) == INVALID_FILE_ATTRIBUTES, "cabinet!Extract rejects trailing-dot component");
    }
    DeleteFileA(cabA);

    /* Case D: normal nested extraction succeeds */
    sprintf(cabA, "%s\\good.cab", baseA);
    CHECK(write_mini_cab(cabA, "okdir\\hello.txt", "CAB_OK"), "write good.cab");
    {
        CAB_SESSION_ s;
        memset(&s, 0, sizeof(s));
        s.Operation = 2;
        lstrcpynA(s.Destination, dstA, MAX_PATH);
        LONG hr = fnExtract(&s, cabA);
        CHECK(hr == 0, "cabinet!Extract normal nested file returns S_OK");
        WCHAR good_out[MAX_PATH];
        wsprintfW(good_out, L"%s\\okdir\\hello.txt", dstW);
        char got[32] = { 0 };
        CHECK(read_text_file_w(good_out, got, sizeof(got)) && strcmp(got, "CAB_OK") == 0,
              "cabinet!Extract normal file payload matches");
        DeleteFileW(good_out);
        wsprintfW(good_out, L"%s\\okdir", dstW);
        RemoveDirectoryW(good_out);
    }
    DeleteFileA(cabA);
    DeleteFileW(outside_keep);
    RemoveDirectoryW(outW);
    RemoveDirectoryW(dstW);
    RemoveDirectoryW(baseW);
}

static void unix_to_z_win(const char *unix_p, WCHAR *out, int cap)
{
    int i = 0;
    if (cap < 4) return;
    out[i++] = L'Z';
    out[i++] = L':';
    for (const char *p = unix_p; *p && i < cap - 1; p++)
        out[i++] = (*p == '/') ? L'\\' : (WCHAR)(unsigned char)*p;
    out[i] = 0;
}

static void test_recycle_bin_symlinks(void)
{
    char xdg[MAX_PATH] = { 0 }, home[MAX_PATH] = { 0 }, prefix[MAX_PATH] = { 0 };
    char trash_u[MAX_PATH * 2] = { 0 };
    if (GetEnvironmentVariableA("XDG_DATA_HOME", xdg, sizeof(xdg)) > 0 && xdg[0] == '/') {
        snprintf(trash_u, sizeof(trash_u), "%s/Trash", xdg);
    } else if (GetEnvironmentVariableA("HOME", home, sizeof(home)) > 0 && home[0] == '/') {
        snprintf(trash_u, sizeof(trash_u), "%s/.local/share/Trash", home);
    }
    GetEnvironmentVariableA("TITANIA_PREFIX", prefix, sizeof(prefix));
    CHECK(trash_u[0] == '/' && prefix[0] == '/', "sandbox XDG/HOME and TITANIA_PREFIX available for Trash test");
    if (trash_u[0] != '/' || prefix[0] != '/') return;

    WCHAR trash_w[MAX_PATH * 2], files_w[MAX_PATH * 2], info_w[MAX_PATH * 2];
    unix_to_z_win(trash_u, trash_w, MAX_PATH * 2);
    wsprintfW(files_w, L"%s\\files", trash_w);
    wsprintfW(info_w, L"%s\\info", trash_w);
    for (WCHAR *p = trash_w + 3; (p = wcschr(p, L'\\')) != NULL; p++) {   /* a fresh home has no .local/share */
        *p = 0; CreateDirectoryW(trash_w, NULL); *p = L'\\';
    }
    CreateDirectoryW(trash_w, NULL);
    CreateDirectoryW(files_w, NULL);
    CreateDirectoryW(info_w, NULL);

    /* Create sentinel dir + file outside Trash that MUST survive SHEmptyRecycleBinW */
    WCHAR tmpW[MAX_PATH], keep_dir[MAX_PATH], keep_file[MAX_PATH];
    GetTempPathW(MAX_PATH, tmpW);
    DWORD pid = GetCurrentProcessId();
    wsprintfW(keep_dir, L"%shunt6_rbin_keep_%lu", tmpW, (unsigned long)pid);
    wsprintfW(keep_file, L"%s\\sentinel.txt", keep_dir);
    CreateDirectoryW(keep_dir, NULL);
    CHECK(write_text_file_w(keep_file, "KEEP_ME"), "write recycle-bin sentinel");

    /* Put a real dir in Trash containing a symlink to keep_dir + a top-level symlink to keep_dir */
    WCHAR item_dir[MAX_PATH * 2], nested_sym[MAX_PATH * 2], nested_file[MAX_PATH * 2], top_sym[MAX_PATH * 2];
    wsprintfW(item_dir, L"%s\\hunt6_dir_%lu", files_w, (unsigned long)pid);
    wsprintfW(nested_sym, L"%s\\link_out", item_dir);
    wsprintfW(nested_file, L"%s\\drop.txt", item_dir);
    wsprintfW(top_sym, L"%s\\hunt6_top_%lu", files_w, (unsigned long)pid);

    CreateDirectoryW(item_dir, NULL);
    CHECK(write_text_file_w(nested_file, "DROP"), "write trash drop.txt");
    CHECK(CreateSymbolicLinkW(nested_sym, keep_dir, SYMBOLIC_LINK_FLAG_DIRECTORY | 0x2), "create nested trash symlink");
    CHECK(CreateSymbolicLinkW(top_sym, keep_dir, SYMBOLIC_LINK_FLAG_DIRECTORY | 0x2), "create top-level trash symlink");

    /* Write corresponding .trashinfo files pointing inside TITANIA_PREFIX/drive_c */
    char ti_content[MAX_PATH * 2];
    WCHAR ti_path[MAX_PATH * 2];
    snprintf(ti_content, sizeof(ti_content), "[Trash Info]\nPath=%s/drive_c/hunt6_dir_%lu\n", prefix, (unsigned long)pid);
    wsprintfW(ti_path, L"%s\\hunt6_dir_%lu.trashinfo", info_w, (unsigned long)pid);
    CHECK(write_text_file_w(ti_path, ti_content), "write dir .trashinfo");

    snprintf(ti_content, sizeof(ti_content), "[Trash Info]\nPath=%s/drive_c/hunt6_top_%lu\n", prefix, (unsigned long)pid);
    wsprintfW(ti_path, L"%s\\hunt6_top_%lu.trashinfo", info_w, (unsigned long)pid);
    CHECK(write_text_file_w(ti_path, ti_content), "write top .trashinfo");

    SHQUERYRBINFO qinfo;
    memset(&qinfo, 0, sizeof(qinfo));
    qinfo.cbSize = sizeof(qinfo);
    CHECK(SUCCEEDED(SHQueryRecycleBinW(L"C:\\", &qinfo)) && qinfo.i64NumItems >= 2,
          "SHQueryRecycleBinW counts trash items via dir_rm walker");

    HRESULT hr = SHEmptyRecycleBinW(NULL, L"C:\\", SHERB_NOCONFIRMATION | SHERB_NOPROGRESSUI | SHERB_NOSOUND);
    CHECK(hr == S_OK, "SHEmptyRecycleBinW returns S_OK");
    CHECK(GetFileAttributesW(item_dir) == INVALID_FILE_ATTRIBUTES, "SHEmptyRecycleBinW removed trash dir");
    CHECK(GetFileAttributesW(top_sym) == INVALID_FILE_ATTRIBUTES, "SHEmptyRecycleBinW unlinked top-level symlink");
    char got[32] = { 0 };
    CHECK(read_text_file_w(keep_file, got, sizeof(got)) && strcmp(got, "KEEP_ME") == 0,
          "SHEmptyRecycleBinW never followed symlinks to delete outside sentinel");

    DeleteFileW(keep_file);
    RemoveDirectoryW(keep_dir);
}

static void test_xcopy_safe_walk(void)
{
    WCHAR tmpW[MAX_PATH], baseW[MAX_PATH], srcW[MAX_PATH], dstW[MAX_PATH], subW[MAX_PATH], fW[MAX_PATH];
    GetTempPathW(MAX_PATH, tmpW);
    DWORD pid = GetCurrentProcessId();
    wsprintfW(baseW, L"%shunt6_xcopy_%lu", tmpW, (unsigned long)pid);
    wsprintfW(srcW, L"%s\\src", baseW);
    wsprintfW(dstW, L"%s\\dst", baseW);
    wsprintfW(subW, L"%s\\sub", srcW);
    CreateDirectoryW(baseW, NULL);
    CreateDirectoryW(srcW, NULL);
    CreateDirectoryW(subW, NULL);
    CreateDirectoryW(dstW, NULL);

    wsprintfW(fW, L"%s\\a.txt", srcW);
    CHECK(write_text_file_w(fW, "AAA"), "write xcopy src a.txt");
    wsprintfW(fW, L"%s\\b.txt", subW);
    CHECK(write_text_file_w(fW, "BBB"), "write xcopy src sub\\b.txt");

    /* Create a directory symlink inside src pointing to baseW; xcopy /S must skip reparse dir and not loop */
    WCHAR symW[MAX_PATH];
    wsprintfW(symW, L"%s\\loop_sym", srcW);
    CreateSymbolicLinkW(symW, baseW, SYMBOLIC_LINK_FLAG_DIRECTORY | 0x2);

    WCHAR cmd[MAX_PATH * 3];
    wsprintfW(cmd, L"C:\\windows\\system32\\xcopy.exe \"%s\\*\" \"%s\\\" /S /Y", srcW, dstW);
    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof(si));
    memset(&pi, 0, sizeof(pi));
    si.cb = sizeof(si);
    BOOL ok = CreateProcessW(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);
    CHECK(ok, "xcopy.exe launched");
    if (ok) {
        WaitForSingleObject(pi.hProcess, 10000);
        DWORD ec = 99;
        GetExitCodeProcess(pi.hProcess, &ec);
        CloseHandle(pi.hProcess);
        CloseHandle(pi.hThread);
        CHECK(ec == 0, "xcopy.exe exited 0");

        char got[32] = { 0 };
        wsprintfW(fW, L"%s\\a.txt", dstW);
        CHECK(read_text_file_w(fW, got, sizeof(got)) && strcmp(got, "AAA") == 0, "xcopy copied a.txt");
        wsprintfW(fW, L"%s\\sub\\b.txt", dstW);
        CHECK(read_text_file_w(fW, got, sizeof(got)) && strcmp(got, "BBB") == 0, "xcopy copied sub\\b.txt");
        wsprintfW(fW, L"%s\\loop_sym", dstW);
        CHECK(GetFileAttributesW(fW) == INVALID_FILE_ATTRIBUTES, "xcopy did not traverse symlinked subdir");
    }

    /* Cleanup */
    RemoveDirectoryW(symW);
    wsprintfW(fW, L"%s\\a.txt", srcW); DeleteFileW(fW);
    wsprintfW(fW, L"%s\\b.txt", subW); DeleteFileW(fW);
    RemoveDirectoryW(subW);
    RemoveDirectoryW(srcW);
    wsprintfW(fW, L"%s\\a.txt", dstW); DeleteFileW(fW);
    wsprintfW(fW, L"%s\\sub\\b.txt", dstW); DeleteFileW(fW);
    wsprintfW(fW, L"%s\\sub", dstW); RemoveDirectoryW(fW);
    RemoveDirectoryW(dstW);
    RemoveDirectoryW(baseW);
}

int main(void)
{
    GuardPages gp = alloc_guard_pages();
    CHECK(gp.rw_page != NULL && gp.noaccess_page != NULL, "guard pages allocated");
    if (!gp.rw_page) return 1;

    test_avifil32(gp.noaccess_page);
    test_dpa_stream(gp);
    test_powrprof(gp.noaccess_page);
    test_esent(gp.noaccess_page);
    test_parsers_toctou(gp);
    test_cabinet_symlinks();
    test_recycle_bin_symlinks();
    test_xcopy_safe_walk();

    VirtualFree(gp.rw_page, 0, MEM_RELEASE);
    printf("hunt6_toctou_symlink_clocks_1438: %d passed, %d failed\n", g_pass, g_fail);
    if (g_fail == 0) printf("HUNT6_TOCTOU_SYMLINK_CLOCKS_1438 OK\n");
    return g_fail ? 1 : 0;
}

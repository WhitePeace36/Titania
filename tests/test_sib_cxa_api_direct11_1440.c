/* Dual-arch regression test for w1440-sib-cxa-api-direct11:
 * Exercises hot & cold cached tt_cached_builtin call sites across the 22 modified files
 * (repeatedly, covering both first-call slot fill and subsequent lock-free slot reuse).
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static int g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

static void test_msvcrt_scanf_and_fenv(void)
{
    char tmpdir[MAX_PATH], path[MAX_PATH];
    DWORD n = GetTempPathA(MAX_PATH, tmpdir);
    CHECK(n > 0 && n < MAX_PATH - 64, "GetTempPathA");
    snprintf(path, sizeof(path), "%stt_cxa_direct11_%lu.txt", tmpdir, (unsigned long)GetCurrentProcessId());

    /* Narrow fscanf (file_src -> _fgetc_nolock / _ungetc_nolock) x3 */
    FILE *fp = fopen(path, "wb");
    CHECK(fp != NULL, "fopen write");
    if (fp) {
        fputs("42 hello 99\n123 world 456\n", fp);
        fclose(fp);
    }
    for (int iter = 0; iter < 3; iter++) {
        fp = fopen(path, "rb");
        CHECK(fp != NULL, "fopen read iter=%d", iter);
        if (fp) {
            int a = 0, b = 0;
            char word[32] = {0};
            int r = fscanf(fp, "%d %31s %d", &a, word, &b);
            CHECK(r == 3 && a == 42 && strcmp(word, "hello") == 0 && b == 99,
                  "fscanf iter=%d r=%d a=%d word=%s b=%d", iter, r, a, word, b);
            fclose(fp);
        }
    }

    /* Wide fwscanf (wfile_src -> _fgetwc_nolock / _ungetwc_nolock) x3 */
    for (int iter = 0; iter < 3; iter++) {
        fp = fopen(path, "r");
        if (fp) {
            int a = 0, b = 0;
            wchar_t wword[32] = {0};
            int r = fwscanf(fp, L"%d %31ls %d", &a, wword, &b);
            CHECK(r == 3 && a == 42 && wcscmp(wword, L"hello") == 0 && b == 99,
                  "fwscanf iter=%d r=%d a=%d b=%d", iter, r, a, b);
            fclose(fp);
        }
    }
    DeleteFileA(path);

    /* msvcrt_fenv: _controlfp_s invalid mask -> controlfp_s_bad_ms cached msvcrt!_errno x3 */
    HMODULE hcrt = GetModuleHandleA("msvcrt.dll");
    if (!hcrt) hcrt = LoadLibraryA("msvcrt.dll");
    CHECK(hcrt != NULL, "msvcrt.dll loaded");
    if (hcrt) {
        typedef int (__cdecl *controlfp_s_t)(unsigned *, unsigned, unsigned);
        typedef int *(__cdecl *errno_t_fn)(void);
        controlfp_s_t p_cfps = (controlfp_s_t)(void *)GetProcAddress(hcrt, "_controlfp_s");
        errno_t_fn p_errno = (errno_t_fn)(void *)GetProcAddress(hcrt, "_errno");
        CHECK(p_cfps != NULL && p_errno != NULL, "resolve _controlfp_s/_errno");
        if (p_cfps && p_errno) {
            for (int iter = 0; iter < 3; iter++) {
                *p_errno() = 0;
                unsigned cur = 0xDEADBEEFu;
                int rc = p_cfps(&cur, 0x00008000u, 0x00008000u);
                CHECK(rc == 22 && *p_errno() == 22 && cur != 0xDEADBEEFu,
                      "_controlfp_s bad mask iter=%d rc=%d errno=%d", iter, rc, *p_errno());
            }
        }
    }
}

static void test_oleaut32_var_and_num(void)
{
    HMODULE hoa = LoadLibraryA("oleaut32.dll");
    CHECK(hoa != NULL, "LoadLibraryA(oleaut32.dll)");
    if (!hoa) return;

    typedef BSTR (WINAPI *sys_alloc_t)(const OLECHAR *);
    typedef void (WINAPI *sys_free_t)(BSTR);
    typedef HRESULT (WINAPI *var_add_t)(LPVARIANT, LPVARIANT, LPVARIANT);
    typedef HRESULT (WINAPI *var_cmp_t)(LPVARIANT, LPVARIANT, LCID, ULONG);
    typedef HRESULT (WINAPI *var_bstr_date_t)(DATE, LCID, ULONG, BSTR *);
    typedef HRESULT (WINAPI *var_date_str_t)(LPCOLESTR, LCID, ULONG, DATE *);
    typedef HRESULT (WINAPI *ole_trans_clr_t)(DWORD, HPALETTE, COLORREF *);

    sys_alloc_t pAlloc = (sys_alloc_t)(void *)GetProcAddress(hoa, "SysAllocString");
    sys_free_t pFree = (sys_free_t)(void *)GetProcAddress(hoa, "SysFreeString");
    var_add_t pVarAdd = (var_add_t)(void *)GetProcAddress(hoa, "VarAdd");
    var_cmp_t pVarCmp = (var_cmp_t)(void *)GetProcAddress(hoa, "VarCmp");
    var_bstr_date_t pBstrDate = (var_bstr_date_t)(void *)GetProcAddress(hoa, "VarBstrFromDate");
    var_date_str_t pDateStr = (var_date_str_t)(void *)GetProcAddress(hoa, "VarDateFromStr");
    ole_trans_clr_t pTransClr = (ole_trans_clr_t)(void *)GetProcAddress(hoa, "OleTranslateColor");

    CHECK(pAlloc && pFree && pVarAdd && pVarCmp && pBstrDate && pDateStr && pTransClr,
          "resolve oleaut32 exports");
    if (!(pAlloc && pFree && pVarAdd && pVarCmp && pBstrDate && pDateStr && pTransClr)) return;

    for (int iter = 0; iter < 3; iter++) {
        VARIANT a, b, res;
        memset(&a, 0, sizeof(a));
        memset(&b, 0, sizeof(b));
        memset(&res, 0, sizeof(res));
        V_VT(&a) = VT_BSTR; V_BSTR(&a) = pAlloc(L"foo");
        V_VT(&b) = VT_BSTR; V_BSTR(&b) = pAlloc(L"bar");

        HRESULT hr = pVarAdd(&a, &b, &res);
        CHECK(hr == S_OK && V_VT(&res) == VT_BSTR && wcscmp(V_BSTR(&res), L"foobar") == 0,
              "VarAdd BSTR iter=%d hr=0x%lx", iter, (unsigned long)hr);

        HRESULT cmp = pVarCmp(&a, &b, LOCALE_INVARIANT, 0);
        CHECK(cmp == VARCMP_GT, "VarCmp BSTR iter=%d cmp=0x%lx", iter, (unsigned long)cmp);

        pFree(V_BSTR(&a));
        pFree(V_BSTR(&b));
        if (V_VT(&res) == VT_BSTR && V_BSTR(&res)) pFree(V_BSTR(&res));

        DATE dt = 0.0;
        hr = pDateStr(L"2025-06-15 12:30:00", LOCALE_INVARIANT, 0, &dt);
        CHECK(hr == S_OK && dt > 40000.0, "VarDateFromStr iter=%d hr=0x%lx dt=%f", iter, (unsigned long)hr, dt);

        BSTR out = NULL;
        hr = pBstrDate(dt, LOCALE_INVARIANT, 0, &out);
        CHECK(hr == S_OK && out != NULL && out[0] != 0, "VarBstrFromDate iter=%d hr=0x%lx", iter, (unsigned long)hr);
        if (out) pFree(out);

        COLORREF cref = 0xDEADBEEFu;
        hr = pTransClr(0x80000005u /* COLOR_WINDOW */, NULL, &cref);
        CHECK(hr == S_OK && cref != 0xDEADBEEFu, "OleTranslateColor iter=%d hr=0x%lx", iter, (unsigned long)hr);
    }
}

static void test_ole32_storage_and_moniker(void)
{
    HMODULE hole = LoadLibraryA("ole32.dll");
    CHECK(hole != NULL, "LoadLibraryA(ole32.dll)");
    if (!hole) return;

    typedef HRESULT (WINAPI *co_init_t)(void *, DWORD);
    typedef void (WINAPI *co_uninit_t)(void);
    typedef HRESULT (WINAPI *stg_create_t)(const WCHAR *, DWORD, DWORD, IStorage **);
    typedef HRESULT (WINAPI *stg_open_t)(const WCHAR *, IStorage *, DWORD, void *, DWORD, IStorage **);
    typedef HRESULT (WINAPI *create_fm_t)(LPCOLESTR, IMoniker **);
    typedef HRESULT (WINAPI *create_bc_t)(DWORD, IBindCtx **);

    co_init_t pCoInit = (co_init_t)(void *)GetProcAddress(hole, "CoInitializeEx");
    co_uninit_t pCoUninit = (co_uninit_t)(void *)GetProcAddress(hole, "CoUninitialize");
    stg_create_t pStgCreate = (stg_create_t)(void *)GetProcAddress(hole, "StgCreateDocfile");
    stg_open_t pStgOpen = (stg_open_t)(void *)GetProcAddress(hole, "StgOpenStorage");
    create_fm_t pCreateFM = (create_fm_t)(void *)GetProcAddress(hole, "CreateFileMoniker");
    create_bc_t pCreateBC = (create_bc_t)(void *)GetProcAddress(hole, "CreateBindCtx");
    CHECK(pCoInit && pCoUninit && pStgCreate && pStgOpen && pCreateFM && pCreateBC, "resolve ole32 exports");
    if (!(pCoInit && pCoUninit && pStgCreate && pStgOpen && pCreateFM && pCreateBC)) return;

    HRESULT hrInit = pCoInit(NULL, COINIT_APARTMENTTHREADED);
    CHECK(SUCCEEDED(hrInit), "CoInitializeEx hr=0x%lx", (unsigned long)hrInit);

    WCHAR tmpdir[MAX_PATH], stg_path[MAX_PATH];
    DWORD n = GetTempPathW(MAX_PATH, tmpdir);
    CHECK(n > 0 && n < MAX_PATH - 64, "GetTempPathW");
    swprintf(stg_path, MAX_PATH, L"%stt_cxa_direct11_%lu.stg", tmpdir, (unsigned long)GetCurrentProcessId());

    for (int iter = 0; iter < 2; iter++) {
        IStorage *stg = NULL;
        HRESULT hr = pStgCreate(stg_path, STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, &stg);
        CHECK(hr == S_OK && stg != NULL, "StgCreateDocfile iter=%d hr=0x%lx", iter, (unsigned long)hr);
        if (stg) {
            IStream *stm = NULL;
            hr = stg->lpVtbl->CreateStream(stg, L"Data", STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, 0, &stm);
            CHECK(hr == S_OK && stm != NULL, "CreateStream iter=%d hr=0x%lx", iter, (unsigned long)hr);
            if (stm) {
                const char payload[] = "cached-builtin-ok";
                ULONG wr = 0;
                hr = stm->lpVtbl->Write(stm, payload, sizeof(payload), &wr);
                CHECK(hr == S_OK && wr == sizeof(payload), "Stream Write iter=%d", iter);
                stm->lpVtbl->Release(stm);
            }
            hr = stg->lpVtbl->Commit(stg, STGC_DEFAULT);
            CHECK(hr == S_OK, "Storage Commit iter=%d hr=0x%lx", iter, (unsigned long)hr);
            stg->lpVtbl->Release(stg);
        }

        IStorage *stg2 = NULL;
        hr = pStgOpen(stg_path, NULL, STGM_READ | STGM_SHARE_EXCLUSIVE, NULL, 0, &stg2);
        CHECK(hr == S_OK && stg2 != NULL, "StgOpenStorage iter=%d hr=0x%lx", iter, (unsigned long)hr);
        if (stg2) {
            IStream *stm2 = NULL;
            hr = stg2->lpVtbl->OpenStream(stg2, L"Data", NULL, STGM_READ | STGM_SHARE_EXCLUSIVE, 0, &stm2);
            CHECK(hr == S_OK && stm2 != NULL, "OpenStream iter=%d hr=0x%lx", iter, (unsigned long)hr);
            if (stm2) {
                char buf[32] = {0};
                ULONG rd = 0;
                hr = stm2->lpVtbl->Read(stm2, buf, sizeof(buf), &rd);
                CHECK(SUCCEEDED(hr) && strcmp(buf, "cached-builtin-ok") == 0, "Stream Read iter=%d buf=%s", iter, buf);
                stm2->lpVtbl->Release(stm2);
            }
            stg2->lpVtbl->Release(stg2);
        }

        /* FileMoniker + CommonPrefixWith + BindCtx */
        IMoniker *m1 = NULL, *m2 = NULL, *mp = NULL;
        IBindCtx *bc = NULL;
        CHECK(pCreateBC(0, &bc) == S_OK && bc != NULL, "CreateBindCtx iter=%d", iter);
        CHECK(pCreateFM(L"C:\\alpha\\beta\\one.txt", &m1) == S_OK && m1 != NULL, "CreateFileMoniker 1 iter=%d", iter);
        CHECK(pCreateFM(L"C:\\alpha\\beta\\two.txt", &m2) == S_OK && m2 != NULL, "CreateFileMoniker 2 iter=%d", iter);
        if (m1 && m2) {
            hr = m1->lpVtbl->CommonPrefixWith(m1, m2, &mp);
            CHECK(hr == S_OK && mp != NULL, "CommonPrefixWith iter=%d hr=0x%lx", iter, (unsigned long)hr);
            if (mp) mp->lpVtbl->Release(mp);
        }
        if (m1) m1->lpVtbl->Release(m1);
        if (m2) m2->lpVtbl->Release(m2);
        if (bc) bc->lpVtbl->Release(bc);
    }
    DeleteFileW(stg_path);

    if (SUCCEEDED(hrInit)) pCoUninit();
}

static void test_metafile_and_winmm(void)
{
    /* metafile.cpp: record + play EMF twice (hits new_recorder, G32, gdi_fns/fns(), MF_GDI_API) */
    for (int iter = 0; iter < 3; iter++) {
        HDC emfdc = CreateEnhMetaFileW(NULL, NULL, NULL, NULL);
        CHECK(emfdc != NULL, "CreateEnhMetaFileW iter=%d", iter);
        if (emfdc) {
            int saved = SaveDC(emfdc);
            Rectangle(emfdc, 0, 0, 32, 32);
            MoveToEx(emfdc, 1, 1, NULL);
            LineTo(emfdc, 30, 30);
            RestoreDC(emfdc, saved);
            HENHMETAFILE hemf = CloseEnhMetaFile(emfdc);
            CHECK(hemf != NULL, "CloseEnhMetaFile iter=%d", iter);
            if (hemf) {
                HDC memdc = CreateCompatibleDC(NULL);
                CHECK(memdc != NULL, "CreateCompatibleDC iter=%d", iter);
                if (memdc) {
                    RECT rc = {0, 0, 32, 32};
                    BOOL ok = PlayEnhMetaFile(memdc, hemf, &rc);
                    CHECK(ok != FALSE, "PlayEnhMetaFile iter=%d", iter);
                    DeleteDC(memdc);
                }
                DeleteEnhMetaFile(hemf);
            }
        }
    }

    /* mmio.cpp + mm_drivers.cpp: PlaySoundA / sndPlaySoundA / midiOutGetNumDevs / waveOutGetNumDevs */
    HMODULE hwinmm = LoadLibraryA("winmm.dll");
    CHECK(hwinmm != NULL, "LoadLibraryA(winmm.dll)");
    if (hwinmm) {
        typedef BOOL (WINAPI *ps_a_t)(LPCSTR, HMODULE, DWORD);
        typedef BOOL (WINAPI *sps_a_t)(LPCSTR, UINT);
        typedef UINT (WINAPI *num_devs_t)(void);
        ps_a_t pPS = (ps_a_t)(void *)GetProcAddress(hwinmm, "PlaySoundA");
        sps_a_t pSPS = (sps_a_t)(void *)GetProcAddress(hwinmm, "sndPlaySoundA");
        num_devs_t pMidiOut = (num_devs_t)(void *)GetProcAddress(hwinmm, "midiOutGetNumDevs");
        num_devs_t pWaveOut = (num_devs_t)(void *)GetProcAddress(hwinmm, "waveOutGetNumDevs");
        CHECK(pPS && pSPS && pMidiOut && pWaveOut, "resolve winmm exports");
        if (pPS && pSPS && pMidiOut && pWaveOut) {
            for (int iter = 0; iter < 3; iter++) {
                CHECK(pPS(NULL, NULL, 0) != FALSE, "PlaySoundA(NULL) iter=%d", iter);
                CHECK(pSPS(NULL, 0) != FALSE, "sndPlaySoundA(NULL) iter=%d", iter);
                (void)pMidiOut();
                (void)pWaveOut();
            }
        }
    }
}

static void test_ksuser_ninput_mf_hlink_p4_mv2(void)
{
    /* ksuser.cpp: KsCreateClock with valid temp disk file -> ERROR_PATH_NOT_FOUND (3) via cached GetFileType */
    HMODULE hks = LoadLibraryA("ksuser.dll");
    CHECK(hks != NULL, "LoadLibraryA(ksuser.dll)");
    if (hks) {
        typedef DWORD (WINAPI *ks_clock_t)(HANDLE, void *, HANDLE *);
        ks_clock_t pKsClock = (ks_clock_t)(void *)GetProcAddress(hks, "KsCreateClock");
        CHECK(pKsClock != NULL, "resolve KsCreateClock");
        if (pKsClock) {
            char tmpdir[MAX_PATH], path[MAX_PATH];
            GetTempPathA(MAX_PATH, tmpdir);
            snprintf(path, sizeof(path), "%stt_ks_%lu.tmp", tmpdir, (unsigned long)GetCurrentProcessId());
            HANDLE hf = CreateFileA(path, GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
            CHECK(hf != INVALID_HANDLE_VALUE, "CreateFileA for ksuser");
            if (hf != INVALID_HANDLE_VALUE) {
                DWORD dummy_params[4] = {0};
                HANDLE out_h = NULL;
                for (int iter = 0; iter < 3; iter++) {
                    DWORD e1 = pKsClock(hf, dummy_params, &out_h);
                    CHECK(e1 == ERROR_PATH_NOT_FOUND, "KsCreateClock(disk) iter=%d err=%lu", iter, (unsigned long)e1);
                    DWORD e2 = pKsClock(INVALID_HANDLE_VALUE, dummy_params, &out_h);
                    CHECK(e2 == ERROR_INVALID_HANDLE, "KsCreateClock(INVALID) iter=%d err=%lu", iter, (unsigned long)e2);
                }
                CloseHandle(hf);
                DeleteFileA(path);
            }
        }
    }

    /* ninput.cpp: DefaultInputHandler */
    HMODULE hnin = LoadLibraryA("ninput.dll");
    CHECK(hnin != NULL, "LoadLibraryA(ninput.dll)");
    if (hnin) {
        typedef LRESULT (WINAPI *dih_t)(HWND, UINT, WPARAM, LPARAM);
        dih_t pDIH = (dih_t)(void *)GetProcAddress(hnin, "DefaultInputHandler");
        CHECK(pDIH != NULL, "resolve DefaultInputHandler");
        if (pDIH) {
            HWND hw = CreateWindowExW(0, L"STATIC", L"ni", 0, 0, 0, 10, 10, NULL, NULL, NULL, NULL);
            CHECK(hw != NULL, "CreateWindowExW for DefaultInputHandler");
            for (int iter = 0; iter < 3; iter++) {
                CHECK(pDIH(NULL, WM_NULL, 0, 0) == 0, "DefaultInputHandler(NULL) iter=%d", iter);
                if (hw) CHECK(pDIH(hw, WM_NULL, 0, 0) == 0, "DefaultInputHandler(hwnd) iter=%d", iter);
            }
            if (hw) DestroyWindow(hw);
        }
    }

    /* mfbuffer.cpp: MFCreateMediaBufferFromMediaType -> cached MFCreateAlignedMemoryBuffer */
    HMODULE hmf = LoadLibraryA("mfplat.dll");
    CHECK(hmf != NULL, "LoadLibraryA(mfplat.dll)");
    if (hmf) {
        typedef HRESULT (WINAPI *mf_start_t)(ULONG, DWORD);
        typedef HRESULT (WINAPI *mf_stop_t)(void);
        typedef HRESULT (WINAPI *mf_ct_t)(void **);
        typedef HRESULT (WINAPI *mf_buf_mt_t)(void *, LONGLONG, DWORD, DWORD, void **);
        mf_start_t pStart = (mf_start_t)(void *)GetProcAddress(hmf, "MFStartup");
        mf_stop_t pStop = (mf_stop_t)(void *)GetProcAddress(hmf, "MFShutdown");
        mf_ct_t pCreateMT = (mf_ct_t)(void *)GetProcAddress(hmf, "MFCreateMediaType");
        mf_buf_mt_t pBufMT = (mf_buf_mt_t)(void *)GetProcAddress(hmf, "MFCreateMediaBufferFromMediaType");
        CHECK(pStart && pStop && pCreateMT && pBufMT, "resolve mfplat exports");
        if (pStart && pStop && pCreateMT && pBufMT) {
            if (SUCCEEDED(pStart(0x00020070u, 0))) {
                void *mt = NULL;
                if (SUCCEEDED(pCreateMT(&mt)) && mt) {
                    /* Set MF_MT_MAJOR_TYPE = MFMediaType_Audio, MF_MT_AUDIO_AVG_BYTES_PER_SECOND = 16000 via IMFAttributes */
                    typedef struct {
                        HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
                        ULONG (WINAPI *AddRef)(void *);
                        ULONG (WINAPI *Release)(void *);
                        void *pad[18];
                        HRESULT (WINAPI *SetUINT32)(void *, REFGUID, UINT32);
                        void *pad2[2];
                        HRESULT (WINAPI *SetGUID)(void *, REFGUID, REFGUID);
                    } AttrVtbl_;
                    static const GUID MF_MT_MAJOR_TYPE_ = {0x48eba18e, 0xf8c9, 0x4687, {0xbf, 0x11, 0x0a, 0x74, 0xc9, 0xf9, 0x6a, 0x8f}};
                    static const GUID MFMediaType_Audio_ = {0x73647561, 0x0000, 0x0010, {0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71}};
                    static const GUID MF_MT_AUDIO_AVG_BPS_ = {0x1aab75c8, 0xcfef, 0x451c, {0xab, 0x95, 0xac, 0x03, 0x4b, 0x8e, 0x17, 0x31}};
                    AttrVtbl_ *vt = *(AttrVtbl_ **)mt;
                    vt->SetGUID(mt, &MF_MT_MAJOR_TYPE_, &MFMediaType_Audio_);
                    vt->SetUINT32(mt, &MF_MT_AUDIO_AVG_BPS_, 16000u);
                    for (int iter = 0; iter < 3; iter++) {
                        void *buf = NULL;
                        HRESULT hr = pBufMT(mt, 1000000LL /* 100ms */, 64, 32, &buf);
                        CHECK(SUCCEEDED(hr) && buf != NULL, "MFCreateMediaBufferFromMediaType iter=%d hr=0x%lx", iter, (unsigned long)hr);
                        if (buf) {
                            IUnknown *u = (IUnknown *)buf;
                            u->lpVtbl->Release(u);
                        }
                    }
                    vt->Release(mt);
                }
                pStop();
            }
        }
    }

    /* hlink.cpp: HlinkCreateFromString -> cached HL_API */
    HMODULE hhl = LoadLibraryA("hlink.dll");
    CHECK(hhl != NULL, "LoadLibraryA(hlink.dll)");
    if (hhl) {
        HRESULT hrCom = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
        typedef HRESULT (WINAPI *hl_cfs_t)(LPCWSTR, LPCWSTR, LPCWSTR, void *, DWORD, IUnknown *, REFIID, void **);
        hl_cfs_t pCFS = (hl_cfs_t)(void *)GetProcAddress(hhl, "HlinkCreateFromString");
        CHECK(pCFS != NULL, "resolve HlinkCreateFromString");
        if (pCFS) {
            static const GUID IID_IUnknown_ = {0x00000000, 0x0000, 0x0000, {0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46}};
            for (int iter = 0; iter < 3; iter++) {
                IUnknown *hl = NULL;
                HRESULT hr = pCFS(L"http://example.com/test", NULL, L"Example", NULL, 0, NULL, &IID_IUnknown_, (void **)&hl);
                CHECK(SUCCEEDED(hr) && hl != NULL, "HlinkCreateFromString iter=%d hr=0x%lx", iter, (unsigned long)hr);
                if (hl) hl->lpVtbl->Release(hl);
            }
        }
        if (SUCCEEDED(hrCom)) CoUninitialize();
    }

    /* p4_tail_w1.cpp: odbc32!ODBSetTryWaitValue -> cached P4_API("odbc32", "ODBCSetTryWaitValue") */
    HMODULE hodbc = LoadLibraryA("odbc32.dll");
    CHECK(hodbc != NULL, "LoadLibraryA(odbc32.dll)");
    if (hodbc) {
        typedef BOOL (WINAPI *odb_tw_t)(DWORD);
        odb_tw_t pTW = (odb_tw_t)(void *)GetProcAddress(hodbc, "ODBSetTryWaitValue");
        CHECK(pTW != NULL, "resolve ODBSetTryWaitValue");
        if (pTW) {
            for (int iter = 0; iter < 3; iter++)
                CHECK(pTW(5) != FALSE, "ODBSetTryWaitValue iter=%d", iter);
        }
    }

    /* media_mv2_dlls.cpp: mfperfhelper ordinal 1 -> mfperf_emit_etw cached EventRegister/Enabled/Write */
    HMODULE hperf = LoadLibraryA("mfperfhelper.dll");
    if (hperf) {
        typedef HRESULT (WINAPI *ord1_t)(void);
        ord1_t pOrd1 = (ord1_t)(void *)GetProcAddress(hperf, MAKEINTRESOURCEA(1));
        if (pOrd1) {
            for (int iter = 0; iter < 3; iter++)
                CHECK(pOrd1() == S_OK, "mfperfhelper#1 iter=%d", iter);
        }
    }
}

int main(void)
{
    test_msvcrt_scanf_and_fenv();
    test_oleaut32_var_and_num();
    test_ole32_storage_and_moniker();
    test_metafile_and_winmm();
    test_ksuser_ninput_mf_hlink_p4_mv2();

    if (g_fail) {
        fprintf(stderr, "TEST_SIB_CXA_API_DIRECT11_1440 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_SIB_CXA_API_DIRECT11_1440 OK\n");
    return 0;
}

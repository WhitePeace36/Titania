/*
 * Focused regression test for Bug Hunt 52 P0+P1 fixes (w1440-h52-p0-av1-3):
 *   1. H52-AV-01: COM vtable/slot single-fetch validation (SHIsBadInterfacePtr, MFGetService,
 *                 fusion IApplicationContext, DirectML DMLCreateDeviceFromD3D12CommandQueue)
 *   2. H52-AV-02: MFCreateStreamDescriptor / MFCreatePresentationDescriptor snapshot, OOM & tt_poke rollback,
 *                 TypeHandler::IsMediaTypeSupported unwritable closest
 *   3. H52-AV-03: Guest double-fetch TOCTOU (CertFindCRLInStore CRL_FIND_ISSUED_FOR,
 *                 msvfw32 ICCompress IYUV overlapping memmove & unwritable output,
 *                 sxs IAssemblyCache::QueryAssemblyInfo unwritable info/buf)
 *   4. H52-AV-08: Partial tt_poke rollback ordering (SCardConnectW pdwActiveProtocol before phCard,
 *                 comctl32 Str_SetPtrW/A unwritable dst leaves old pointer untouched)
 *   5. H52-ABI-03: Non-LAA i386 <2 GiB GUID & vtable staging (CVssWriter vtable & slot 0 <2 GiB,
 *                  WIC IMILBitmapScaler::Initialize QI REFIID <2 GiB,
 *                  WinRT GameBar add_VisibilityChanged QI REFIID <2 GiB)
 *   6. H52-ABI-07 & H52-AV-06: Live PEB->SessionId in BaseGetNamedObjectDirectory & shobj namespace
 *                              canonicalization + CreateBoundaryDescriptorW/DeleteBoundaryDescriptor
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

static int failures = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        failures++; \
    } \
} while (0)

#if defined(__i386__) || defined(_M_IX86)
#define IS_I386 1
#else
#define IS_I386 0
#endif

/* ---- Helpers: RO page & mock COM objects ---- */

static void *alloc_ro_page(void)
{
    void *p = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!p) return NULL;
    memset(p, 0xA5, 4096);
    DWORD old = 0;
    VirtualProtect(p, 4096, PAGE_READONLY, &old);
    return p;
}

static uintptr_t g_last_qi_iid_addr = 0;
static int g_qi_calls = 0;
static int g_addref_calls = 0;
static int g_release_calls = 0;
static int g_getsvc_calls = 0;

struct MockObj;
typedef struct MockVtbl {
    HRESULT (WINAPI *QueryInterface)(struct MockObj *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(struct MockObj *);
    ULONG   (WINAPI *Release)(struct MockObj *);
    HRESULT (WINAPI *Slot3)(struct MockObj *, const GUID *, const GUID *, void **);
    void   *extra[16];
} MockVtbl;

typedef struct MockObj {
    const MockVtbl *vtbl;
    void *qi_target;
    HRESULT qi_hr;
} MockObj;

static HRESULT WINAPI mock_qi(MockObj *self, const GUID *riid, void **ppv)
{
    g_qi_calls++;
    g_last_qi_iid_addr = (uintptr_t)riid;
    if (ppv) *ppv = self->qi_target;
    return self->qi_hr;
}

static ULONG WINAPI mock_addref(MockObj *self) { (void)self; g_addref_calls++; return 2; }
static ULONG WINAPI mock_release(MockObj *self) { (void)self; g_release_calls++; return 1; }
static HRESULT WINAPI mock_getsvc(MockObj *self, const GUID *s, const GUID *iid, void **out)
{
    (void)self; (void)s; (void)iid;
    g_getsvc_calls++;
    if (out) *out = (void *)(uintptr_t)0x1234;
    return S_OK;
}

/* ---- 1. H52-AV-01: COM vtable/slot validation ---- */
static void test_av01(void)
{
    /* shell32 #84 SHIsBadInterfacePtr */
    HMODULE sh = LoadLibraryA("shell32.dll");
    CHECK(sh != NULL, "LoadLibrary(shell32)");
    if (sh) {
        typedef BOOL (WINAPI *sh_bad_t)(const void *, UINT);
        sh_bad_t fn = (sh_bad_t)GetProcAddress(sh, (LPCSTR)(uintptr_t)84);
        CHECK(fn != NULL, "shell32 #84 SHIsBadInterfacePtr");
        if (fn) {
            MockVtbl good_v = { mock_qi, mock_addref, mock_release, mock_getsvc };
            MockObj good = { &good_v, NULL, E_NOINTERFACE };
            CHECK(fn(&good, sizeof(void *) * 3) == FALSE, "SHIsBadInterfacePtr valid");
            CHECK(fn(NULL, sizeof(void *) * 3) == TRUE, "SHIsBadInterfacePtr NULL");
            MockObj null_vtbl = { NULL, NULL, E_NOINTERFACE };
            CHECK(fn(&null_vtbl, sizeof(void *) * 3) == TRUE, "SHIsBadInterfacePtr NULL vtbl");
            MockVtbl bad_rel_v = { mock_qi, mock_addref, NULL, NULL };
            MockObj bad_rel = { &bad_rel_v, NULL, E_NOINTERFACE };
            CHECK(fn(&bad_rel, sizeof(void *) * 3) == TRUE, "SHIsBadInterfacePtr NULL Release");
            MockObj bad_ptr = { (const MockVtbl *)(uintptr_t)0x1000, NULL, E_NOINTERFACE };
            CHECK(fn(&bad_ptr, sizeof(void *) * 3) == TRUE, "SHIsBadInterfacePtr unmapped vtbl");
        }
    }

    /* mf.dll MFGetService: valid vs non-callable slot 3 */
    HMODULE mf = LoadLibraryA("mf.dll");
    if (mf) {
        typedef HRESULT (WINAPI *mf_gs_t)(void *, const GUID *, const GUID *, void **);
        mf_gs_t pMFGetService = (mf_gs_t)GetProcAddress(mf, "MFGetService");
        CHECK(pMFGetService != NULL, "GetProcAddress(MFGetService)");
        if (pMFGetService) {
            MockVtbl bad_svc_v = { mock_qi, mock_addref, mock_release, (HRESULT (WINAPI *)(MockObj *, const GUID *, const GUID *, void **))(uintptr_t)0x1234 };
            MockObj bad_svc = { &bad_svc_v, NULL, E_NOINTERFACE };
            MockVtbl outer_v = { mock_qi, mock_addref, mock_release, NULL };
            MockObj outer = { &outer_v, &bad_svc, S_OK };
            GUID g = { 1, 2, 3, { 4, 5, 6, 7, 8, 9, 10, 11 } };
            void *out = NULL;
            HRESULT hr = pMFGetService(&outer, &g, &g, &out);
            CHECK(hr == E_UNEXPECTED, "MFGetService bad slot3 expected E_UNEXPECTED got 0x%08lx", (unsigned long)hr);

            MockVtbl ok_svc_v = { mock_qi, mock_addref, mock_release, mock_getsvc };
            MockObj ok_svc = { &ok_svc_v, NULL, E_NOINTERFACE };
            outer.qi_target = &ok_svc;
            g_getsvc_calls = 0;
            hr = pMFGetService(&outer, &g, &g, &out);
            CHECK(hr == S_OK && g_getsvc_calls == 1 && out == (void *)(uintptr_t)0x1234,
                  "MFGetService good slot3 hr=0x%08lx calls=%d", (unsigned long)hr, g_getsvc_calls);
        }
    }

    /* fusion.dll CreateApplicationContext + SetContextNameObject / GetContextNameObject */
    HMODULE fus = LoadLibraryA("fusion.dll");
    if (fus) {
        typedef HRESULT (WINAPI *create_ctx_t)(void *, void **);
        create_ctx_t pCreateCtx = (create_ctx_t)GetProcAddress(fus, "CreateApplicationContext");
        if (pCreateCtx) {
            void *ctx = NULL;
            HRESULT hr = pCreateCtx(NULL, &ctx);
            CHECK(hr == S_OK && ctx != NULL, "CreateApplicationContext hr=0x%08lx", (unsigned long)hr);
            if (ctx) {
                void **vtbl = *(void ***)ctx;
                typedef HRESULT (WINAPI *set_name_t)(void *, void *);
                typedef HRESULT (WINAPI *get_name_t)(void *, void **);
                typedef ULONG   (WINAPI *rel_t)(void *);
                set_name_t pSetName = (set_name_t)vtbl[3];
                get_name_t pGetName = (get_name_t)vtbl[4];
                rel_t pRel = (rel_t)vtbl[2];

                /* Reject mock with non-callable AddRef slot */
                MockVtbl bad_v = { mock_qi, NULL, mock_release, NULL };
                MockObj bad_name = { &bad_v, NULL, E_NOINTERFACE };
                hr = pSetName(ctx, &bad_name);
                CHECK(hr == E_POINTER, "fusion SetContextNameObject bad slot expected E_POINTER got 0x%08lx", (unsigned long)hr);

                /* Accept valid mock & verify AddRef/Release */
                MockVtbl ok_v = { mock_qi, mock_addref, mock_release, NULL };
                MockObj ok_name = { &ok_v, NULL, E_NOINTERFACE };
                g_addref_calls = g_release_calls = 0;
                hr = pSetName(ctx, &ok_name);
                CHECK(hr == S_OK && g_addref_calls == 1, "fusion SetContextNameObject ok hr=0x%08lx ar=%d", (unsigned long)hr, g_addref_calls);
                void *got = NULL;
                hr = pGetName(ctx, &got);
                CHECK(hr == S_OK && got == &ok_name && g_addref_calls == 2, "fusion GetContextNameObject ok");
                pRel(ctx);
                CHECK(g_release_calls == 1, "fusion ctx release calls Release once got %d", g_release_calls);
            }
        }
    }

    /* directml.dll DMLCreateDeviceFromD3D12CommandQueue with bad slot 7 */
    HMODULE dml = LoadLibraryA("DirectML.dll");
    if (dml) {
        typedef HRESULT (WINAPI *dml_cq_t)(void *, UINT32, const GUID *, void **);
        dml_cq_t pFromCQ = (dml_cq_t)GetProcAddress(dml, "DMLCreateDeviceFromD3D12CommandQueue");
        if (pFromCQ) {
            MockVtbl bad_q_v = { mock_qi, mock_addref, mock_release, NULL };
            MockObj bad_q = { &bad_q_v, NULL, E_NOINTERFACE };
            void *dev = NULL;
            GUID iid_unk = { 0, 0, 0, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } };
            HRESULT hr = pFromCQ(&bad_q, 0, &iid_unk, &dev);
            CHECK(hr == E_INVALIDARG && dev == NULL, "DMLCreateDeviceFromD3D12CommandQueue bad slot7 hr=0x%08lx", (unsigned long)hr);
        }
    }
}

/* ---- 2. H52-AV-02: mfsource.cpp snapshots & tt_poke rollback ---- */
static void test_av02(void *ro_page)
{
    HMODULE mfp = LoadLibraryA("mfplat.dll");
    CHECK(mfp != NULL, "LoadLibrary(mfplat)");
    if (!mfp) return;

    typedef HRESULT (WINAPI *mf_startup_t)(ULONG, DWORD);
    typedef HRESULT (WINAPI *mf_shutdown_t)(void);
    typedef HRESULT (WINAPI *mf_create_mt_t)(void **);
    typedef HRESULT (WINAPI *mf_create_sd_t)(DWORD, DWORD, void **, void **);
    typedef HRESULT (WINAPI *mf_create_pd_t)(DWORD, void **, void **);
    mf_startup_t pStart = (mf_startup_t)GetProcAddress(mfp, "MFStartup");
    mf_shutdown_t pStop = (mf_shutdown_t)GetProcAddress(mfp, "MFShutdown");
    mf_create_mt_t pMT = (mf_create_mt_t)GetProcAddress(mfp, "MFCreateMediaType");
    mf_create_sd_t pSD = (mf_create_sd_t)GetProcAddress(mfp, "MFCreateStreamDescriptor");
    mf_create_pd_t pPD = (mf_create_pd_t)GetProcAddress(mfp, "MFCreatePresentationDescriptor");
    if (!pStart || !pMT || !pSD || !pPD) return;

    pStart(0x00020070, 0);

    void *mt = NULL;
    HRESULT hr = pMT(&mt);
    CHECK(hr == S_OK && mt != NULL, "MFCreateMediaType hr=0x%08lx", (unsigned long)hr);
    if (mt) {
        /* Unwritable *out must return E_POINTER cleanly */
        hr = pSD(1, 1, &mt, (void **)ro_page);
        CHECK(hr == E_POINTER, "MFCreateStreamDescriptor RO out expected E_POINTER got 0x%08lx", (unsigned long)hr);

        void *sd = NULL;
        hr = pSD(1, 1, &mt, &sd);
        CHECK(hr == S_OK && sd != NULL, "MFCreateStreamDescriptor ok hr=0x%08lx", (unsigned long)hr);
        if (sd) {
            void **sd_vtbl = *(void ***)sd;
            typedef HRESULT (WINAPI *get_mth_t)(void *, void **);
            typedef ULONG   (WINAPI *rel_t)(void *);
            get_mth_t pGetMTH = (get_mth_t)sd_vtbl[34];
            void *mth = NULL;
            hr = pGetMTH(sd, (void **)ro_page);
            CHECK(hr == E_POINTER, "StreamDescriptor::GetMediaTypeHandler RO out expected E_POINTER got 0x%08lx", (unsigned long)hr);
            hr = pGetMTH(sd, &mth);
            CHECK(hr == S_OK && mth != NULL, "GetMediaTypeHandler ok");
            if (mth) {
                void **mth_vtbl = *(void ***)mth;
                typedef HRESULT (WINAPI *is_supp_t)(void *, void *, void **);
                is_supp_t pIsSupp = (is_supp_t)mth_vtbl[3];
                hr = pIsSupp(mth, mt, (void **)ro_page);
                CHECK(hr == E_POINTER, "TypeHandler::IsMediaTypeSupported RO closest expected E_POINTER got 0x%08lx", (unsigned long)hr);
                ((rel_t)mth_vtbl[2])(mth);
            }

            /* PresentationDescriptor: n=0 RO out, n=1 RO out, Clone RO out */
            hr = pPD(0, NULL, (void **)ro_page);
            CHECK(hr == E_INVALIDARG || hr == E_POINTER, "MFCreatePresentationDescriptor(0, RO) hr=0x%08lx", (unsigned long)hr);
            hr = pPD(1, &sd, (void **)ro_page);
            CHECK(hr == E_POINTER, "MFCreatePresentationDescriptor(1, RO) expected E_POINTER got 0x%08lx", (unsigned long)hr);

            void *pd = NULL;
            hr = pPD(1, &sd, &pd);
            CHECK(hr == S_OK && pd != NULL, "MFCreatePresentationDescriptor(1) ok");
            if (pd) {
                void **pd_vtbl = *(void ***)pd;
                typedef HRESULT (WINAPI *clone_t)(void *, void **);
                clone_t pClone = (clone_t)pd_vtbl[37];
                hr = pClone(pd, (void **)ro_page);
                CHECK(hr == E_POINTER, "PresentationDescriptor::Clone RO expected E_POINTER got 0x%08lx", (unsigned long)hr);
                void *pd2 = NULL;
                hr = pClone(pd, &pd2);
                CHECK(hr == S_OK && pd2 != NULL, "PresentationDescriptor::Clone ok");
                if (pd2) ((rel_t)(*(void ***)pd2)[2])(pd2);
                ((rel_t)pd_vtbl[2])(pd);
            }
            ((rel_t)sd_vtbl[2])(sd);
        }
        ((ULONG (WINAPI *)(void *))(*(void ***)mt)[2])(mt);
    }
    if (pStop) pStop();
}

/* ---- 3. H52-AV-03: Guest double-fetch TOCTOU ---- */
static void test_av03(void *ro_page)
{
    /* crypt32 CertFindCRLInStore CRL_FIND_ISSUED_FOR with bad nested pCertInfo */
    HMODULE cr = LoadLibraryA("crypt32.dll");
    if (cr) {
        typedef HANDLE (WINAPI *open_t)(LPCSTR, DWORD, ULONG_PTR, DWORD, const void *);
        typedef BOOL   (WINAPI *close_t)(HANDLE, DWORD);
        typedef const void *(WINAPI *find_crl_t)(HANDLE, DWORD, DWORD, DWORD, const void *, const void *);
        open_t pOpen = (open_t)GetProcAddress(cr, "CertOpenStore");
        close_t pClose = (close_t)GetProcAddress(cr, "CertCloseStore");
        find_crl_t pFind = (find_crl_t)GetProcAddress(cr, "CertFindCRLInStore");
        if (pOpen && pClose && pFind) {
            HANDLE st = pOpen((LPCSTR)(uintptr_t)2 /* CERT_STORE_PROV_MEMORY */, 0, 0, 0, NULL);
            CHECK(st != NULL, "CertOpenStore(MEMORY)");
            if (st) {
                struct { const void *pSubjectCert; const void *pIssuerCert; } para;
                para.pSubjectCert = (const void *)(uintptr_t)0x1000;
                para.pIssuerCert = (const void *)(uintptr_t)0x2000;
                const void *res = pFind(st, 1, 0, 3 /* CRL_FIND_ISSUED_FOR */, &para, NULL);
                CHECK(res == NULL, "CertFindCRLInStore(ISSUED_FOR) unmapped cert ptrs returns NULL");
                pClose(st, 0);
            }
        }
    }

    /* msvfw32 ICCompress IYUV overlapping memmove (dst > src and dst < src) + RO output */
    HMODULE vfw = LoadLibraryA("msvfw32.dll");
    if (vfw) {
        typedef HANDLE (WINAPI *ic_open_t)(DWORD, DWORD, UINT);
        typedef LRESULT (WINAPI *ic_close_t)(HANDLE);
        typedef LRESULT (WINAPI *ic_send_t)(HANDLE, UINT, DWORD_PTR, DWORD_PTR);
        ic_open_t pOpen = (ic_open_t)GetProcAddress(vfw, "ICOpen");
        ic_close_t pClose = (ic_close_t)GetProcAddress(vfw, "ICClose");
        ic_send_t pSend = (ic_send_t)GetProcAddress(vfw, "ICSendMessage");
        if (pOpen && pClose && pSend) {
            DWORD fccType = 'v' | ('i' << 8) | ('d' << 16) | ('c' << 24);
            DWORD fccIYUV = 'I' | ('Y' << 8) | ('U' << 16) | ('V' << 24);
            HANDLE hic = pOpen(fccType, fccIYUV, 1 /* ICMODE_COMPRESS */);
            if (hic) {
                BITMAPINFOHEADER biIn = { 0 }, biOut = { 0 };
                biIn.biSize = sizeof(biIn);
                biIn.biWidth = 64;
                biIn.biHeight = 64;
                biIn.biPlanes = 1;
                biIn.biBitCount = 12;
                biIn.biCompression = fccIYUV;
                biIn.biSizeImage = 64 * 64 * 3 / 2; /* 6144 bytes */
                biOut = biIn;

                uint8_t buf[8192];
                for (size_t i = 0; i < 6144; i++) buf[i] = (uint8_t)((i * 37u + 11u) & 0xFFu);

                struct {
                    DWORD dwFlags;
                    BITMAPINFOHEADER *lpbiOutput;
                    void *lpOutput;
                    BITMAPINFOHEADER *lpbiInput;
                    void *lpInput;
                    DWORD *lpckid;
                    DWORD *lpdwFlags;
                    LONG lFrameNum;
                    DWORD dwFrameSize;
                    DWORD dwQuality;
                    BITMAPINFOHEADER *lpbiPrev;
                    void *lpPrev;
                } icc;
                memset(&icc, 0, sizeof(icc));
                DWORD outFlags = 0;
                icc.lpbiInput = &biIn;
                icc.lpbiOutput = &biOut;
                icc.lpInput = buf;
                icc.lpOutput = buf + 512; /* dst > src overlapping! */
                icc.lpdwFlags = &outFlags;
                LRESULT r = pSend(hic, 0x4000 + 8 /* ICM_COMPRESS */, (DWORD_PTR)&icc, sizeof(icc));
                CHECK(r == 0 && biOut.biSizeImage == 6144, "ICCompress IYUV overlap dst>src r=%ld sz=%lu", (long)r, (unsigned long)biOut.biSizeImage);
                int match = 1;
                for (size_t i = 0; i < 6144; i++) {
                    if (buf[512 + i] != (uint8_t)((i * 37u + 11u) & 0xFFu)) { match = 0; break; }
                }
                CHECK(match, "ICCompress IYUV overlap dst>src bytes exact");

                /* Now dst < src overlapping */
                icc.lpInput = buf + 512;
                icc.lpOutput = buf;
                r = pSend(hic, 0x4000 + 8, (DWORD_PTR)&icc, sizeof(icc));
                CHECK(r == 0, "ICCompress IYUV overlap dst<src r=%ld", (long)r);
                match = 1;
                for (size_t i = 0; i < 6144; i++) {
                    if (buf[i] != (uint8_t)((i * 37u + 11u) & 0xFFu)) { match = 0; break; }
                }
                CHECK(match, "ICCompress IYUV overlap dst<src bytes exact");

                /* Unwritable lpOutput and unwritable in-place (lpInput == lpOutput == ro_page) */
                icc.lpInput = buf;
                icc.lpOutput = ro_page;
                r = pSend(hic, 0x4000 + 8, (DWORD_PTR)&icc, sizeof(icc));
                CHECK(r != 0, "ICCompress IYUV RO output rejected r=%ld", (long)r);

                icc.lpInput = ro_page;
                icc.lpOutput = ro_page;
                r = pSend(hic, 0x4000 + 8, (DWORD_PTR)&icc, sizeof(icc));
                CHECK(r != 0, "ICCompress IYUV RO in-place (dst==src) rejected r=%ld", (long)r);

                pClose(hic);
            }
        }
    }

    /* sxs.dll CreateAssemblyCache + QueryAssemblyInfo unwritable info */
    HMODULE sxs = LoadLibraryA("sxs.dll");
    if (sxs) {
        typedef HRESULT (WINAPI *cac_t)(void **, DWORD);
        cac_t pCAC = (cac_t)GetProcAddress(sxs, "CreateAssemblyCache");
        if (pCAC) {
            void *ac = NULL;
            HRESULT hr = pCAC(&ac, 0);
            CHECK(hr == S_OK && ac != NULL, "sxs CreateAssemblyCache hr=0x%08lx", (unsigned long)hr);
            if (ac) {
                void **vtbl = *(void ***)ac;
                typedef HRESULT (WINAPI *qai_t)(void *, DWORD, const WCHAR *, void *);
                qai_t pQAI = (qai_t)vtbl[4];
                hr = pQAI(ac, 0, L"Microsoft.Windows.Common-Controls,version=\"6.0.0.0\",type=\"win32\",processorArchitecture=\"amd64\"", ro_page);
                CHECK(hr == E_INVALIDARG, "sxs QueryAssemblyInfo RO info expected E_INVALIDARG got 0x%08lx", (unsigned long)hr);
                ((ULONG (WINAPI *)(void *))vtbl[2])(ac);
            }
        }
    }
}

/* ---- 4. H52-AV-08: Partial tt_poke rollback & Str_SetPtr ---- */
static void test_av08(void *ro_page)
{
    /* comctl32 Str_SetPtrW / Str_SetPtrA */
    HMODULE cc = LoadLibraryA("comctl32.dll");
    CHECK(cc != NULL, "LoadLibrary(comctl32)");
    if (cc) {
        typedef BOOL (WINAPI *set_w_t)(WCHAR **, const WCHAR *);
        typedef BOOL (WINAPI *set_a_t)(char **, const char *);
        set_w_t pSetW = (set_w_t)GetProcAddress(cc, (LPCSTR)(uintptr_t)236);
        set_a_t pSetA = (set_a_t)GetProcAddress(cc, (LPCSTR)(uintptr_t)234);
        CHECK(pSetW != NULL && pSetA != NULL, "comctl32 Str_SetPtrW/A ordinals");
        if (pSetW && pSetA) {
            WCHAR *ws = NULL;
            CHECK(pSetW(&ws, L"alpha") == TRUE && ws != NULL && wcscmp(ws, L"alpha") == 0, "Str_SetPtrW initial");
            CHECK(pSetW(&ws, L"beta_longer") == TRUE && ws != NULL && wcscmp(ws, L"beta_longer") == 0, "Str_SetPtrW replace");
            CHECK(pSetW(&ws, NULL) == TRUE && ws == NULL, "Str_SetPtrW free");
            CHECK(pSetW((WCHAR **)ro_page, L"fail") == FALSE, "Str_SetPtrW RO dst fails cleanly");

            char *as = NULL;
            CHECK(pSetA(&as, "hello") == TRUE && as != NULL && strcmp(as, "hello") == 0, "Str_SetPtrA initial");
            CHECK(pSetA(&as, "world_2") == TRUE && as != NULL && strcmp(as, "world_2") == 0, "Str_SetPtrA replace");
            CHECK(pSetA(&as, NULL) == TRUE && as == NULL, "Str_SetPtrA free");
            CHECK(pSetA((char **)ro_page, "fail") == FALSE, "Str_SetPtrA RO dst fails cleanly");
        }
    }

    /* winscard SCardConnectW: RO pdwActiveProtocol must NOT leave dangling handle in *phCard */
    HMODULE sc = LoadLibraryA("winscard.dll");
    if (sc) {
        typedef LONG (WINAPI *est_t)(DWORD, const void *, const void *, ULONG_PTR *);
        typedef LONG (WINAPI *rel_t)(ULONG_PTR);
        typedef LONG (WINAPI *conn_t)(ULONG_PTR, const WCHAR *, DWORD, DWORD, ULONG_PTR *, DWORD *);
        est_t pEst = (est_t)GetProcAddress(sc, "SCardEstablishContext");
        rel_t pRel = (rel_t)GetProcAddress(sc, "SCardReleaseContext");
        conn_t pConn = (conn_t)GetProcAddress(sc, "SCardConnectW");
        if (pEst && pRel && pConn) {
            ULONG_PTR hctx = 0;
            LONG rc = pEst(0 /* SCARD_SCOPE_USER */, NULL, NULL, &hctx);
            if (rc == 0 && hctx) {
                ULONG_PTR hcard = (ULONG_PTR)0x12345678u;
                rc = pConn(hctx, L"Titania Virtual Reader 0", 3 /* SCARD_SHARE_DIRECT */, 0, &hcard, (DWORD *)ro_page);
                CHECK(rc != 0, "SCardConnectW RO pdwActiveProtocol fails rc=0x%08lx", (unsigned long)rc);
                CHECK(hcard == (ULONG_PTR)0x12345678u, "SCardConnectW RO pdwActiveProtocol left *phCard untouched (got 0x%Ix)", (size_t)hcard);
                pRel(hctx);
            }
        }
    }
}

/* ---- 5. H52-ABI-03: Non-LAA i386 <2 GiB vtable & StackGuid ---- */
static void test_abi03(void)
{
    /* p3_kernel_sat: vssapi CVssWriter ctor writes <2 GiB vtable & <2 GiB slot 0 dtor */
    HMODULE vss = LoadLibraryA("vssapi.dll");
    CHECK(vss != NULL, "LoadLibrary(vssapi)");
    if (vss) {
#if IS_I386
        typedef void *(__thiscall *ctor_t)(void *);
        typedef void  (__thiscall *dtor_t)(void *);
        ctor_t pCtor = (ctor_t)GetProcAddress(vss, "??0CVssWriter@@QAE@XZ");
#else
        typedef void *(WINAPI *ctor_t)(void *);
        typedef void  (WINAPI *dtor_t)(void *);
        ctor_t pCtor = (ctor_t)GetProcAddress(vss, "??0CVssWriter@@QEAA@XZ");
#endif
        CHECK(pCtor != NULL, "GetProcAddress(CVssWriter::CVssWriter)");
        if (pCtor) {
            void *obj_mem[4] = { NULL, NULL, NULL, NULL };
            void *ret = pCtor(obj_mem);
            CHECK(ret == obj_mem, "CVssWriter ctor returns self");
            void **vtbl = (void **)obj_mem[0];
            CHECK(vtbl != NULL, "CVssWriter vtable non-NULL");
            if (vtbl) {
                void *slot0 = vtbl[0];
                CHECK(slot0 != NULL, "CVssWriter vtable[0] (dtor) non-NULL");
#if IS_I386
                CHECK((uintptr_t)vtbl < 0x80000000u, "i386 CVssWriter vtbl < 2GiB (got %p)", (void *)vtbl);
                CHECK((uintptr_t)slot0 < 0x80000000u, "i386 CVssWriter vtbl[0] < 2GiB (got %p)", slot0);
#endif
                if (slot0) {
                    dtor_t pDtor = (dtor_t)slot0;
                    pDtor(obj_mem);
                }
            }
        }
    }

    /* wic.cpp: IMILBitmapScaler::Initialize QI passes <2 GiB stack GUID on i386 */
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    static const GUID CLSID_WICFac = { 0xcacaf262, 0x9370, 0x4615, { 0xa1, 0x3b, 0x9f, 0x55, 0x39, 0xda, 0x4c, 0x0a } };
    static const GUID IID_WICFac = { 0xec5ec8a9, 0xc395, 0x4314, { 0x9c, 0x77, 0x54, 0xd7, 0xa9, 0x35, 0xff, 0x70 } };
    static const GUID IID_MILScaler = { 0xa767b0f0, 0x1c8c, 0x4aef, { 0x56, 0x8f, 0xad, 0xf9, 0x6d, 0xcf, 0xd5, 0xcb } };
    void *fac = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_WICFac, NULL, CLSCTX_INPROC_SERVER, &IID_WICFac, &fac);
    if (SUCCEEDED(hr) && fac) {
        void **fvtbl = *(void ***)fac;
        typedef HRESULT (WINAPI *create_scaler_t)(void *, void **);
        typedef HRESULT (WINAPI *qi_t)(void *, const GUID *, void **);
        typedef ULONG   (WINAPI *rel_t)(void *);
        /* IWICImagingFactory::CreateBitmapScaler is slot 11 */
        create_scaler_t pCreateScaler = (create_scaler_t)fvtbl[11];
        void *scaler = NULL;
        hr = pCreateScaler(fac, &scaler);
        if (SUCCEEDED(hr) && scaler) {
            void *mil = NULL;
            hr = ((qi_t)(*(void ***)scaler)[0])(scaler, &IID_MILScaler, &mil);
            CHECK(SUCCEEDED(hr) && mil != NULL, "Scaler QI(IMILBitmapScaler) hr=0x%08lx", (unsigned long)hr);
            if (mil) {
                /* IMILBitmapScaler::Initialize is slot 9 */
                typedef HRESULT (WINAPI *mil_init_t)(void *, void *, UINT, UINT, DWORD);
                mil_init_t pMilInit = (mil_init_t)(*(void ***)mil)[9];
                MockVtbl mv = { mock_qi, mock_addref, mock_release, NULL };
                MockObj msrc = { &mv, NULL, E_NOINTERFACE };
                g_last_qi_iid_addr = 0;
                g_qi_calls = 0;
                hr = pMilInit(mil, &msrc, 16, 16, 0);
                CHECK(hr == E_NOINTERFACE && g_qi_calls == 1, "IMILBitmapScaler::Initialize called mock QI");
#if IS_I386
                CHECK(g_last_qi_iid_addr != 0 && g_last_qi_iid_addr < 0x80000000u,
                      "i386 IMILBitmapScaler::Initialize REFIID < 2GiB (got 0x%Ix)", (size_t)g_last_qi_iid_addr);
#endif
                ((rel_t)(*(void ***)mil)[2])(mil);
            }
            ((rel_t)(*(void ***)scaler)[2])(scaler);
        }
        ((rel_t)fvtbl[2])(fac);
    }

    /* winrt_gamebar.cpp: GameBar::add_VisibilityChanged QI passes <2 GiB stack GUID on i386 */
    HMODULE comb = LoadLibraryA("combase.dll");
    if (comb) {
        typedef HRESULT (WINAPI *wcr_str_t)(const WCHAR *, UINT32, void **);
        typedef HRESULT (WINAPI *wdel_str_t)(void *);
        typedef HRESULT (WINAPI *ro_get_af_t)(void *, const GUID *, void **);
        wcr_str_t pCreateStr = (wcr_str_t)GetProcAddress(comb, "WindowsCreateString");
        wdel_str_t pDelStr = (wdel_str_t)GetProcAddress(comb, "WindowsDeleteString");
        ro_get_af_t pRoGetAF = (ro_get_af_t)GetProcAddress(comb, "RoGetActivationFactory");
        if (pCreateStr && pDelStr && pRoGetAF) {
            static const GUID IID_GBStatics = { 0x1DB9A292, 0xCC78, 0x4173, { 0xBE, 0x45, 0xB6, 0x1E, 0x67, 0x28, 0x3E, 0xA7 } };
            const WCHAR *cls = L"Windows.Gaming.UI.GameBar";
            void *hstr = NULL;
            if (SUCCEEDED(pCreateStr(cls, (UINT32)wcslen(cls), &hstr)) && hstr) {
                void *gb = NULL;
                hr = pRoGetAF(hstr, &IID_GBStatics, &gb);
                CHECK(SUCCEEDED(hr) && gb != NULL, "RoGetActivationFactory(GameBar) hr=0x%08lx", (unsigned long)hr);
                if (gb) {
                    /* IGameBarStatics::add_VisibilityChanged is slot 6 */
                    typedef HRESULT (WINAPI *add_vis_t)(void *, void *, int64_t *);
                    add_vis_t pAddVis = (add_vis_t)(*(void ***)gb)[6];
                    MockVtbl mv = { mock_qi, mock_addref, mock_release, NULL };
                    MockObj mh = { &mv, NULL, E_NOINTERFACE };
                    int64_t tok = -1;
                    g_last_qi_iid_addr = 0;
                    g_qi_calls = 0;
                    hr = pAddVis(gb, &mh, &tok);
                    CHECK(hr == E_NOINTERFACE && g_qi_calls == 1 && tok == 0, "GameBar add_VisibilityChanged called mock QI");
#if IS_I386
                    CHECK(g_last_qi_iid_addr != 0 && g_last_qi_iid_addr < 0x80000000u,
                          "i386 GameBar add_VisibilityChanged REFIID < 2GiB (got 0x%Ix)", (size_t)g_last_qi_iid_addr);
#endif
                    ((ULONG (WINAPI *)(void *))(*(void ***)gb)[2])(gb);
                }
                pDelStr(hstr);
            }
        }
    }
    CoUninitialize();
}

/* ---- 6. H52-ABI-07 & H52-AV-06: Live PEB->SessionId & BoundaryDescriptor ---- */
static uint8_t *get_peb(void)
{
    uint8_t *peb = NULL;
#if IS_I386
    __asm__ volatile("movl %%fs:0x30, %0" : "=r"(peb));
#else
    __asm__ volatile("movq %%gs:0x60, %0" : "=r"(peb));
#endif
    return peb;
}

static void test_abi07_av06(void)
{
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    HMODULE ntd = GetModuleHandleA("ntdll.dll");
    CHECK(k32 != NULL && ntd != NULL, "kernel32/ntdll handles");
    if (!k32 || !ntd) return;

    typedef LONG (WINAPI *base_bno_t)(HANDLE *);
    typedef LONG (WINAPI *nt_qo_t)(HANDLE, ULONG, void *, ULONG, ULONG *);
    base_bno_t pBNO = (base_bno_t)GetProcAddress(k32, "BaseGetNamedObjectDirectory");
    nt_qo_t pQO = (nt_qo_t)GetProcAddress(ntd, "NtQueryObject");
    CHECK(pBNO != NULL && pQO != NULL, "BaseGetNamedObjectDirectory / NtQueryObject");
    if (pBNO && pQO) {
        uint8_t *peb = get_peb();
        CHECK(peb != NULL, "live PEB non-NULL");
        if (peb) {
#if IS_I386
            volatile uint32_t *peb_sid = (volatile uint32_t *)(peb + 0x1D4);
#else
            volatile uint32_t *peb_sid = (volatile uint32_t *)(peb + 0x2C0);
#endif
            uint32_t orig_sid = *peb_sid;

            /* Default session 1 */
            *peb_sid = 1u;
            HANDLE d1 = NULL;
            LONG st = pBNO(&d1);
            CHECK(st == 0 && d1 != NULL, "BaseGetNamedObjectDirectory(sid=1) st=0x%08lx", (unsigned long)st);

            /* Flip PEB->SessionId live to 0 -> must switch to \BaseNamedObjects & Global namespace */
            *peb_sid = 0u;
            HANDLE d0 = NULL;
            st = pBNO(&d0);
            CHECK(st == 0 && d0 != NULL && d0 != d1, "BaseGetNamedObjectDirectory(sid=0) distinct dir d0=%p d1=%p", d0, d1);

            struct { USHORT Len, MaxLen; WCHAR *Buf; WCHAR data[256]; } name_info;
            ULONG rlen = 0;
            memset(&name_info, 0, sizeof(name_info));
            st = pQO(d0, 1 /* ObjectNameInformation */, &name_info, sizeof(name_info), &rlen);
            CHECK(st == 0 && name_info.Buf != NULL && wcsicmp(name_info.Buf, L"\\BaseNamedObjects") == 0,
                  "sid=0 dir name expected \\BaseNamedObjects got %ls", name_info.Buf ? name_info.Buf : L"(null)");

            /* shobj: CreateEventW("h52_sess0_ev") under PEB->SessionId == 0 must collide with Global\h52_sess0_ev */
            HANDLE ev_local = CreateEventW(NULL, FALSE, FALSE, L"h52_sess0_ev_1440");
            CHECK(ev_local != NULL, "CreateEventW under sid=0");
            if (ev_local) {
                HANDLE ev_global = OpenEventW(EVENT_ALL_ACCESS, FALSE, L"Global\\h52_sess0_ev_1440");
                CHECK(ev_global != NULL, "OpenEventW(Global\\...) sees sid=0 local event");
                if (ev_global) CloseHandle(ev_global);
                CloseHandle(ev_local);
            }

            /* Restore PEB->SessionId */
            *peb_sid = orig_sid;
        }
    }

    /* CreateBoundaryDescriptorW / DeleteBoundaryDescriptor */
    typedef HANDLE (WINAPI *cbd_t)(LPCWSTR, ULONG);
    typedef void   (WINAPI *dbd_t)(HANDLE);
    cbd_t pCBD = (cbd_t)GetProcAddress(k32, "CreateBoundaryDescriptorW");
    dbd_t pDBD = (dbd_t)GetProcAddress(k32, "DeleteBoundaryDescriptor");
    CHECK(pCBD != NULL && pDBD != NULL, "CreateBoundaryDescriptorW/DeleteBoundaryDescriptor");
    if (pCBD && pDBD) {
        HANDLE bd = pCBD(L"H52Boundary1440", 0);
        CHECK(bd != NULL, "CreateBoundaryDescriptorW succeeded");
        if (bd) pDBD(bd);
    }
}

int main(void)
{
    void *ro_page = alloc_ro_page();
    CHECK(ro_page != NULL, "alloc_ro_page");
    if (ro_page) {
        test_av01();
        test_av02(ro_page);
        test_av03(ro_page);
        test_av08(ro_page);
        test_abi03();
        test_abi07_av06();
        VirtualFree(ro_page, 0, MEM_RELEASE);
    }
    if (failures) {
        fprintf(stderr, "TEST_H52_P0_AV1_3_1440 FAILED (%d failures)\n", failures);
        return 1;
    }
    printf("TEST_H52_P0_AV1_3_1440 OK\n");
    return 0;
}

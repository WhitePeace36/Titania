/* Regression test for Bug Hunt 84 Wave 3 (Final Tail Package):
 *   - H84-DLK-15: process.cpp thread_let_go defer_undo->~UnwindUndo() outside tt_nosuspend
 *   - H84-DLK-17: ddraw.cpp surf_destroy_last boxed cleanup & guest COM Release
 *   - H84-AV-11:  nsi.cpp NsiObjectSecurity (default SD + custom SD + RO buffer),
 *                 p2_web_mshtml_classes.cpp HtmlLoadOptions QueryOption/SetOption fault-safe peek/poke,
 *                 cryptui.cpp LocalEnroll normal + read-only out-pointer fault-safe pokes
 *   - H84-PRF-09: wininet.cpp SysvRelock/SysvScopedLock + keep-ms fast paths,
 *                 ntdll_vm.cpp SysvScoped*Lock, com_runtime.cpp BindCtx/ROT SysvScoped*Lock,
 *                 crypto.cpp CryptoAPI/BCrypt MultiHash/CryptProtectMemory SysvScoped*Lock
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <wincrypt.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

static int g_fail;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

/* ---- 1. H84-DLK-15: process.cpp thread_let_go ---- */
static DWORD WINAPI thread_com_exit_proc(LPVOID param)
{
    HANDLE ev = (HANDLE)param;
    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    if (SUCCEEDED(hr)) {
        IBindCtx *bc = NULL;
        if (SUCCEEDED(CreateBindCtx(0, &bc)) && bc)
            bc->lpVtbl->Release(bc);
        CoUninitialize();
    }
    if (ev) SetEvent(ev);
    return 42;
}

static DWORD WINAPI thread_park_proc(LPVOID param)
{
    HANDLE ready = (HANDLE)param;
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    SetEvent(ready);
    Sleep(60000);
    return 0;
}

static void test_process_thread_teardown(void)
{
    HANDLE ev = CreateEventW(NULL, FALSE, FALSE, NULL);
    CHECK(ev != NULL, "CreateEventW");
    if (!ev) return;
    for (int i = 0; i < 8; i++) {
        HANDLE th = CreateThread(NULL, 0, thread_com_exit_proc, ev, 0, NULL);
        CHECK(th != NULL, "CreateThread %d", i);
        if (th) {
            CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0, "Wait thread %d", i);
            DWORD ec = 0;
            CHECK(GetExitCodeThread(th, &ec) && ec == 42, "exit code %lu", (unsigned long)ec);
            CloseHandle(th);
        }
    }
    /* Parked thread terminated via TerminateThread exercises thread_let_go */
    ResetEvent(ev);
    HANDLE pth = CreateThread(NULL, 0, thread_park_proc, ev, 0, NULL);
    CHECK(pth != NULL, "CreateThread park");
    if (pth) {
        CHECK(WaitForSingleObject(ev, 5000) == WAIT_OBJECT_0, "park ready");
        Sleep(10);
        CHECK(TerminateThread(pth, 99), "TerminateThread");
        CHECK(WaitForSingleObject(pth, 5000) == WAIT_OBJECT_0, "Wait terminated thread");
        DWORD ec = 0;
        CHECK(GetExitCodeThread(pth, &ec) && ec == 99, "terminated exit code %lu", (unsigned long)ec);
        CloseHandle(pth);
    }
    CloseHandle(ev);
}

/* ---- 2. H84-PRF-09: wininet.cpp SysvRelock & SysvScopedLock ---- */
static void test_wininet(void)
{
    HMODULE hmod = LoadLibraryA("wininet.dll");
    CHECK(hmod != NULL, "LoadLibrary(wininet.dll)");
    if (!hmod) return;

    typedef void *(WINAPI *fn_InternetOpenW)(const WCHAR *, DWORD, const WCHAR *, const WCHAR *, DWORD);
    typedef BOOL (WINAPI *fn_InternetCloseHandle)(void *);
    typedef BOOL (WINAPI *fn_InternetSetOptionW)(void *, DWORD, void *, DWORD);
    typedef BOOL (WINAPI *fn_InternetQueryOptionW)(void *, DWORD, void *, DWORD *);
    typedef BOOL (WINAPI *fn_CreateUrlCacheEntryW)(const WCHAR *, DWORD, const WCHAR *, WCHAR *, DWORD);
    typedef BOOL (WINAPI *fn_CommitUrlCacheEntryW)(const WCHAR *, const WCHAR *, FILETIME, FILETIME, DWORD, const WCHAR *, DWORD, const WCHAR *, const WCHAR *);
    typedef BOOL (WINAPI *fn_GetUrlCacheEntryInfoW)(const WCHAR *, void *, DWORD *);
    typedef BOOL (WINAPI *fn_DeleteUrlCacheEntryW)(const WCHAR *);
    typedef BOOL (WINAPI *fn_SetUrlCacheHeaderData)(DWORD, DWORD);
    typedef BOOL (WINAPI *fn_IncrementUrlCacheHeaderData)(DWORD, DWORD *);
    typedef DWORD (WINAPI *fn_UrlCacheSetGlobalLimit)(DWORD, ULONGLONG);
    typedef DWORD (WINAPI *fn_UrlCacheGetGlobalLimit)(DWORD, ULONGLONG *);

    fn_InternetOpenW pOpen = (fn_InternetOpenW)(void *)GetProcAddress(hmod, "InternetOpenW");
    fn_InternetCloseHandle pClose = (fn_InternetCloseHandle)(void *)GetProcAddress(hmod, "InternetCloseHandle");
    fn_InternetSetOptionW pSetOpt = (fn_InternetSetOptionW)(void *)GetProcAddress(hmod, "InternetSetOptionW");
    fn_InternetQueryOptionW pQueryOpt = (fn_InternetQueryOptionW)(void *)GetProcAddress(hmod, "InternetQueryOptionW");
    fn_CreateUrlCacheEntryW pCreateCE = (fn_CreateUrlCacheEntryW)(void *)GetProcAddress(hmod, "CreateUrlCacheEntryW");
    fn_CommitUrlCacheEntryW pCommitCE = (fn_CommitUrlCacheEntryW)(void *)GetProcAddress(hmod, "CommitUrlCacheEntryW");
    fn_GetUrlCacheEntryInfoW pGetCE = (fn_GetUrlCacheEntryInfoW)(void *)GetProcAddress(hmod, "GetUrlCacheEntryInfoW");
    fn_DeleteUrlCacheEntryW pDelCE = (fn_DeleteUrlCacheEntryW)(void *)GetProcAddress(hmod, "DeleteUrlCacheEntryW");
    fn_SetUrlCacheHeaderData pSetHdr = (fn_SetUrlCacheHeaderData)(void *)GetProcAddress(hmod, "SetUrlCacheHeaderData");
    fn_IncrementUrlCacheHeaderData pIncHdr = (fn_IncrementUrlCacheHeaderData)(void *)GetProcAddress(hmod, "IncrementUrlCacheHeaderData");
    fn_UrlCacheSetGlobalLimit pSetLim = (fn_UrlCacheSetGlobalLimit)(void *)GetProcAddress(hmod, "UrlCacheSetGlobalLimit");
    fn_UrlCacheGetGlobalLimit pGetLim = (fn_UrlCacheGetGlobalLimit)(void *)GetProcAddress(hmod, "UrlCacheGetGlobalLimit");

    CHECK(pOpen && pClose && pSetOpt && pQueryOpt, "wininet core exports");
    if (pOpen && pClose && pSetOpt && pQueryOpt) {
        void *h = pOpen(L"TitaniaH84Test", 1 /* INTERNET_OPEN_TYPE_DIRECT */, NULL, NULL, 0);
        CHECK(h != NULL, "InternetOpenW");
        if (h) {
            DWORD tmo = 12345, q = 0, qlen = sizeof(q);
            CHECK(pSetOpt(h, 2 /* INTERNET_OPTION_CONNECT_TIMEOUT */, &tmo, sizeof(tmo)), "InternetSetOptionW");
            CHECK(pQueryOpt(h, 2, &q, &qlen) && q == 12345, "InternetQueryOptionW got=%lu", (unsigned long)q);
            CHECK(pClose(h), "InternetCloseHandle");
        }
    }

    if (pCreateCE && pCommitCE && pGetCE && pDelCE) {
        const WCHAR *url = L"http://h84-p2-tail.example/test1440";
        WCHAR local_path[MAX_PATH] = {0};
        if (pCreateCE(url, 16, L"txt", local_path, 0)) {
            HANDLE fh = CreateFileW(local_path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
            if (fh != INVALID_HANDLE_VALUE) {
                DWORD bw = 0;
                WriteFile(fh, "h84-wininet-test", 16, &bw, NULL);
                CloseHandle(fh);
            }
            FILETIME z = {0, 0};
            CHECK(pCommitCE(url, local_path, z, z, 1 /* NORMAL_CACHE_ENTRY */, NULL, 0, L"txt", NULL), "CommitUrlCacheEntryW");
            BYTE info[2048];
            DWORD cb = sizeof(info);
            CHECK(pGetCE(url, info, &cb), "GetUrlCacheEntryInfoW");
            CHECK(pDelCE(url), "DeleteUrlCacheEntryW");
        }
    }

    if (pSetHdr && pIncHdr) {
        DWORD v = 0;
        CHECK(pSetHdr(3, 100), "SetUrlCacheHeaderData");
        CHECK(pIncHdr(3, &v) && v == 101, "IncrementUrlCacheHeaderData v=%lu", (unsigned long)v);
    }
    if (pSetLim && pGetLim) {
        ULONGLONG lim = 0;
        CHECK(pSetLim(0, 64ULL * 1024 * 1024) == 0, "UrlCacheSetGlobalLimit");
        CHECK(pGetLim(0, &lim) == 0 && lim == 64ULL * 1024 * 1024, "UrlCacheGetGlobalLimit");
    }

    FreeLibrary(hmod);
}

/* ---- 3. H84-PRF-09: ntdll_vm.cpp SysvScoped*Lock ---- */
static void test_ntdll_vm(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    CHECK(nt != NULL, "GetModuleHandle(ntdll.dll)");
    if (!nt) return;
    typedef LONG (WINAPI *fn_NtCreateSection)(HANDLE *, ACCESS_MASK, void *, LARGE_INTEGER *, ULONG, ULONG, HANDLE);
    typedef LONG (WINAPI *fn_NtMapViewOfSection)(HANDLE, HANDLE, void **, ULONG_PTR, SIZE_T, LARGE_INTEGER *, SIZE_T *, DWORD, ULONG, ULONG);
    typedef LONG (WINAPI *fn_NtUnmapViewOfSection)(HANDLE, void *);
    fn_NtCreateSection pCreate = (fn_NtCreateSection)(void *)GetProcAddress(nt, "NtCreateSection");
    fn_NtMapViewOfSection pMap = (fn_NtMapViewOfSection)(void *)GetProcAddress(nt, "NtMapViewOfSection");
    fn_NtUnmapViewOfSection pUnmap = (fn_NtUnmapViewOfSection)(void *)GetProcAddress(nt, "NtUnmapViewOfSection");
    CHECK(pCreate && pMap && pUnmap, "ntdll section exports");
    if (!pCreate || !pMap || !pUnmap) return;

    HANDLE sec = NULL;
    LARGE_INTEGER sz;
    sz.QuadPart = 65536;
    LONG st = pCreate(&sec, SECTION_ALL_ACCESS, NULL, &sz, PAGE_READWRITE, SEC_COMMIT, NULL);
    CHECK(st == 0 && sec != NULL, "NtCreateSection st=0x%lx", (unsigned long)st);
    if (st == 0 && sec) {
        void *base = NULL;
        SIZE_T vsz = 0;
        st = pMap(sec, GetCurrentProcess(), &base, 0, 0, NULL, &vsz, 2 /* ViewUnmap */, 0, PAGE_READWRITE);
        CHECK(st == 0 && base != NULL && vsz >= 65536, "NtMapViewOfSection st=0x%lx", (unsigned long)st);
        if (st == 0 && base) {
            ((volatile BYTE *)base)[0] = 0x5A;
            CHECK(((volatile BYTE *)base)[0] == 0x5A, "mapped section rw");
            CHECK(pUnmap(GetCurrentProcess(), base) == 0, "NtUnmapViewOfSection");
        }
        CloseHandle(sec);
    }
}

/* ---- 4. H84-PRF-09: com_runtime.cpp BindCtx & ROT ---- */
typedef struct DummyUnk {
    const IUnknownVtbl *lpVtbl;
    LONG refs;
    LONG released_to_zero;
} DummyUnk;

static HRESULT WINAPI dummy_qi(IUnknown *self, REFIID riid, void **ppv)
{
    if (!ppv) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown)) {
        self->lpVtbl->AddRef(self);
        *ppv = self;
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI dummy_addref(IUnknown *self)
{
    DummyUnk *d = (DummyUnk *)self;
    return (ULONG)InterlockedIncrement(&d->refs);
}
static ULONG WINAPI dummy_release(IUnknown *self)
{
    DummyUnk *d = (DummyUnk *)self;
    LONG r = InterlockedDecrement(&d->refs);
    if (r == 0) InterlockedIncrement(&d->released_to_zero);
    return (ULONG)r;
}
static const IUnknownVtbl g_dummy_vtbl = { dummy_qi, dummy_addref, dummy_release };

static void test_com_runtime(void)
{
    IBindCtx *bc = NULL;
    HRESULT hr = CreateBindCtx(0, &bc);
    CHECK(SUCCEEDED(hr) && bc != NULL, "CreateBindCtx hr=0x%lx", (unsigned long)hr);
    if (!bc) return;

    BIND_OPTS2 bo = {0};
    bo.cbStruct = sizeof(bo);
    bo.grfFlags = 1;
    bo.grfMode = STGM_READWRITE;
    bo.dwTickCountDeadline = 777;
    CHECK(SUCCEEDED(bc->lpVtbl->SetBindOptions(bc, (BIND_OPTS *)&bo)), "SetBindOptions");
    BIND_OPTS2 bo2 = {0};
    bo2.cbStruct = sizeof(bo2);
    CHECK(SUCCEEDED(bc->lpVtbl->GetBindOptions(bc, (BIND_OPTS *)&bo2)) && bo2.dwTickCountDeadline == 777, "GetBindOptions");

    DummyUnk d = { &g_dummy_vtbl, 1, 0 };
    CHECK(SUCCEEDED(bc->lpVtbl->RegisterObjectBound(bc, (IUnknown *)&d)), "RegisterObjectBound");
    CHECK(d.refs == 2, "bound addref refs=%ld", (long)d.refs);
    CHECK(SUCCEEDED(bc->lpVtbl->RevokeObjectBound(bc, (IUnknown *)&d)), "RevokeObjectBound");
    CHECK(d.refs == 1, "revoked release refs=%ld", (long)d.refs);

    CHECK(SUCCEEDED(bc->lpVtbl->RegisterObjectParam(bc, (LPOLESTR)L"H84Key", (IUnknown *)&d)), "RegisterObjectParam");
    IUnknown *got = NULL;
    CHECK(SUCCEEDED(bc->lpVtbl->GetObjectParam(bc, (LPOLESTR)L"H84Key", &got)) && got == (IUnknown *)&d, "GetObjectParam");
    if (got) got->lpVtbl->Release(got);
    CHECK(SUCCEEDED(bc->lpVtbl->RevokeObjectParam(bc, (LPOLESTR)L"H84Key")), "RevokeObjectParam");
    CHECK(d.refs == 1, "param revoked refs=%ld", (long)d.refs);

    IRunningObjectTable *rot = NULL;
    if (SUCCEEDED(GetRunningObjectTable(0, &rot)) && rot) {
        IMoniker *mk = NULL;
        if (SUCCEEDED(CreateItemMoniker(L"!", L"H84TailItem", &mk)) && mk) {
            DWORD reg = 0;
            hr = rot->lpVtbl->Register(rot, 0, (IUnknown *)&d, mk, &reg);
            CHECK(SUCCEEDED(hr) && reg != 0, "ROT::Register hr=0x%lx", (unsigned long)hr);
            if (SUCCEEDED(hr) && reg != 0) {
                CHECK(rot->lpVtbl->IsRunning(rot, mk) == S_OK, "ROT::IsRunning");
                IUnknown *ro = NULL;
                CHECK(SUCCEEDED(rot->lpVtbl->GetObject(rot, mk, &ro)) && ro != NULL, "ROT::GetObject");
                if (ro) ro->lpVtbl->Release(ro);
                CHECK(SUCCEEDED(rot->lpVtbl->Revoke(rot, reg)), "ROT::Revoke");
            }
            mk->lpVtbl->Release(mk);
        }
        rot->lpVtbl->Release(rot);
    }

    bc->lpVtbl->Release(bc);
}

/* ---- 5. H84-PRF-09: crypto.cpp CryptoAPI + BCrypt MultiHash + CryptProtectMemory ---- */
typedef struct {
    ULONG iHash;
    ULONG hashOperation;
    BYTE *pbBuffer;
    ULONG cbBuffer;
} MY_BCRYPT_MULTI_HASH_OP;

static void test_crypto(void)
{
    HCRYPTPROV prov = 0;
    BOOL ok = CryptAcquireContextW(&prov, NULL, NULL, PROV_RSA_AES, CRYPT_VERIFYCONTEXT);
    CHECK(ok && prov != 0, "CryptAcquireContextW err=%lu", (unsigned long)GetLastError());
    if (ok && prov) {
        CHECK(CryptContextAddRef(prov, NULL, 0), "CryptContextAddRef");
        HCRYPTHASH h = 0;
        CHECK(CryptCreateHash(prov, CALG_SHA_256, 0, 0, &h) && h != 0, "CryptCreateHash");
        if (h) {
            const BYTE msg[] = "h84-crypto-test";
            CHECK(CryptHashData(h, msg, 15, 0), "CryptHashData");
            BYTE digest[32] = {0};
            DWORD dlen = sizeof(digest);
            CHECK(CryptGetHashParam(h, HP_HASHVAL, digest, &dlen, 0) && dlen == 32, "CryptGetHashParam");
            CHECK(CryptDestroyHash(h), "CryptDestroyHash");
        }
        BYTE rnd[16] = {0};
        CHECK(CryptGenRandom(prov, sizeof(rnd), rnd), "CryptGenRandom");
        CHECK(CryptReleaseContext(prov, 0), "CryptReleaseContext 1");
        CHECK(CryptReleaseContext(prov, 0), "CryptReleaseContext 2");
    }

    HMODULE bc = LoadLibraryA("bcrypt.dll");
    CHECK(bc != NULL, "LoadLibrary(bcrypt.dll)");
    if (bc) {
        typedef LONG (WINAPI *fn_OpenAlg)(void **, const WCHAR *, const WCHAR *, ULONG);
        typedef LONG (WINAPI *fn_CloseAlg)(void *, ULONG);
        typedef LONG (WINAPI *fn_CreateMH)(void *, void **, ULONG, BYTE *, ULONG, BYTE *, ULONG, ULONG);
        typedef LONG (WINAPI *fn_ProcMO)(void *, ULONG, void *, ULONG, ULONG);
        typedef LONG (WINAPI *fn_DestroyH)(void *);
        fn_OpenAlg pOpen = (fn_OpenAlg)(void *)GetProcAddress(bc, "BCryptOpenAlgorithmProvider");
        fn_CloseAlg pClose = (fn_CloseAlg)(void *)GetProcAddress(bc, "BCryptCloseAlgorithmProvider");
        fn_CreateMH pCMH = (fn_CreateMH)(void *)GetProcAddress(bc, "BCryptCreateMultiHash");
        fn_ProcMO pPMO = (fn_ProcMO)(void *)GetProcAddress(bc, "BCryptProcessMultiOperations");
        fn_DestroyH pDH = (fn_DestroyH)(void *)GetProcAddress(bc, "BCryptDestroyHash");
        CHECK(pOpen && pClose && pCMH && pPMO && pDH, "bcrypt multihash exports");
        if (pOpen && pClose && pCMH && pPMO && pDH) {
            void *alg = NULL;
            CHECK(pOpen(&alg, L"SHA256", NULL, 0) == 0 && alg != NULL, "BCryptOpenAlgorithmProvider");
            if (alg) {
                void *mh = NULL;
                CHECK(pCMH(alg, &mh, 2, NULL, 0, NULL, 0, 0) == 0 && mh != NULL, "BCryptCreateMultiHash");
                if (mh) {
                    BYTE data0[] = "abc", data1[] = "def", out0[32] = {0}, out1[32] = {0};
                    MY_BCRYPT_MULTI_HASH_OP ops[4] = {
                        { 0, 1 /* HASH_DATA */, data0, 3 },
                        { 1, 1 /* HASH_DATA */, data1, 3 },
                        { 0, 2 /* FINISH_HASH */, out0, 32 },
                        { 1, 2 /* FINISH_HASH */, out1, 32 },
                    };
                    CHECK(pPMO(mh, 1 /* BCRYPT_OPERATION_TYPE_HASH */, ops, sizeof(ops), 0) == 0, "BCryptProcessMultiOperations");
                    CHECK(memcmp(out0, out1, 32) != 0, "multihash distinct outputs");
                    CHECK(pDH(mh) == 0, "BCryptDestroyHash(multihash)");
                }
                CHECK(pClose(alg, 0) == 0, "BCryptCloseAlgorithmProvider");
            }
        }
        FreeLibrary(bc);
    }

    HMODULE c32 = LoadLibraryA("crypt32.dll");
    if (c32) {
        typedef BOOL (WINAPI *fn_MemCrypt)(void *, DWORD, DWORD);
        fn_MemCrypt pProt = (fn_MemCrypt)(void *)GetProcAddress(c32, "CryptProtectMemory");
        fn_MemCrypt pUnprot = (fn_MemCrypt)(void *)GetProcAddress(c32, "CryptUnprotectMemory");
        if (pProt && pUnprot) {
            BYTE buf[32];
            memcpy(buf, "0123456789abcdef0123456789abcdef", 32);
            CHECK(pProt(buf, 32, 0), "CryptProtectMemory");
            CHECK(pUnprot(buf, 32, 0), "CryptUnprotectMemory");
            CHECK(memcmp(buf, "0123456789abcdef0123456789abcdef", 32) == 0, "CryptProtectMemory roundtrip");
        }
        FreeLibrary(c32);
    }
}

/* ---- 6. H84-DLK-17: ddraw.cpp surf_destroy_last guest COM Release ---- */
typedef struct {
    DWORD dwSize, dwFlags, dwHeight, dwWidth;
    LONG lPitch;
    DWORD dwBackBufferCount, dwMipMapCount, dwAlphaBitDepth, dwReserved;
    void *lpSurface;
    DWORD ddckCKDestOverlay[2], ddckCKDestBlt[2], ddckCKSrcOverlay[2], ddckCKSrcBlt[2];
    DWORD ddpfPixelFormat[8];
    DWORD ddsCaps[4];
    DWORD dwTextureStage;
} MY_DDSD2;

static const GUID IID_IDirectDraw7_t = { 0x15e65ec0, 0x3b9c, 0x11d2, { 0xb9, 0x2f, 0x00, 0x60, 0x97, 0x97, 0xea, 0x5b } };
static const GUID GUID_H84_PRIV      = { 0x84144001, 0x1111, 0x2222, { 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA } };

static void test_ddraw(void)
{
    HMODULE dd = LoadLibraryA("ddraw.dll");
    if (!dd) return;
    typedef HRESULT (WINAPI *fn_DDCreateEx)(const GUID *, void **, REFIID, IUnknown *);
    fn_DDCreateEx pCreateEx = (fn_DDCreateEx)(void *)GetProcAddress(dd, "DirectDrawCreateEx");
    CHECK(pCreateEx != NULL, "DirectDrawCreateEx export");
    if (!pCreateEx) { FreeLibrary(dd); return; }

    void *dd7 = NULL;
    HRESULT hr = pCreateEx(NULL, &dd7, &IID_IDirectDraw7_t, NULL);
    CHECK(SUCCEEDED(hr) && dd7 != NULL, "DirectDrawCreateEx hr=0x%lx", (unsigned long)hr);
    if (SUCCEEDED(hr) && dd7) {
        void **vtbl = *(void ***)dd7;
        typedef HRESULT (WINAPI *fn_SetCoop)(void *, HWND, DWORD);
        typedef HRESULT (WINAPI *fn_CreateSurf)(void *, MY_DDSD2 *, void **, IUnknown *);
        typedef ULONG (WINAPI *fn_Release)(void *);
        /* IDirectDraw7 vtbl: 0=QI,1=AddRef,2=Release, 6=CreateSurface, 20=SetCooperativeLevel */
        fn_SetCoop pSetCoop = (fn_SetCoop)vtbl[20];
        fn_CreateSurf pCreateSurf = (fn_CreateSurf)vtbl[6];
        fn_Release pRel = (fn_Release)vtbl[2];
        CHECK(SUCCEEDED(pSetCoop(dd7, NULL, 0x00000008u /* DDSCL_NORMAL */)), "DD7::SetCooperativeLevel");

        MY_DDSD2 desc;
        memset(&desc, 0, sizeof(desc));
        desc.dwSize = sizeof(desc);
        desc.dwFlags = 0x00000001u | 0x00000002u | 0x00000004u; /* CAPS | HEIGHT | WIDTH */
        desc.dwWidth = 32;
        desc.dwHeight = 32;
        desc.ddsCaps[0] = 0x00000040u | 0x00000800u; /* OFFSCREENPLAIN | SYSTEMMEMORY */
        void *surf = NULL;
        hr = pCreateSurf(dd7, &desc, &surf, NULL);
        CHECK(SUCCEEDED(hr) && surf != NULL, "DD7::CreateSurface hr=0x%lx", (unsigned long)hr);
        if (SUCCEEDED(hr) && surf) {
            void **svtbl = *(void ***)surf;
            /* IDirectDrawSurface7 vtbl: 2=Release, 40=SetPrivateData */
            typedef HRESULT (WINAPI *fn_SetPriv)(void *, REFGUID, void *, DWORD, DWORD);
            fn_SetPriv pSetPriv = (fn_SetPriv)svtbl[40];
            fn_Release pSRel = (fn_Release)svtbl[2];
            DummyUnk priv = { &g_dummy_vtbl, 1, 0 };
            hr = pSetPriv(surf, &GUID_H84_PRIV, &priv, sizeof(void *), 0x00000001u /* DDSPD_IUNKNOWNPOINTER */);
            CHECK(SUCCEEDED(hr) && priv.refs == 2, "DDS7::SetPrivateData hr=0x%lx refs=%ld", (unsigned long)hr, (long)priv.refs);
            pSRel(surf);
            CHECK(priv.refs == 1, "surf_destroy_last released guest priv IUnknown refs=%ld", (long)priv.refs);
        }
        pRel(dd7);
    }
    FreeLibrary(dd);
}

/* ---- 7. H84-AV-11: nsi.cpp NsiObjectSecurity ---- */
typedef struct {
    USHORT Length;
    ULONG Type;
    GUID Guid;
} MY_NPI_MOD;

typedef struct {
    void *unknown[2];
    const MY_NPI_MOD *module;
    ULONG_PTR table;
    DWORD sec_info;
    DWORD sec_desc_len;
    void *sec_desc;
} MY_NSI_OBJ_SEC_PARAMS;

static const MY_NPI_MOD MOD_NDIS_T = { sizeof(MY_NPI_MOD), 1, { 0xeb004a11, 0x9b1a, 0x11d4, { 0x91, 0x23, 0x00, 0x50, 0x04, 0x77, 0x59, 0xbc } } };

static void test_nsi(void *ro_page)
{
    HMODULE hnsi = LoadLibraryA("nsi.dll");
    CHECK(hnsi != NULL, "LoadLibrary(nsi.dll)");
    if (!hnsi) return;
    typedef DWORD (WINAPI *fn_NsiObjSec)(MY_NSI_OBJ_SEC_PARAMS *);
    fn_NsiObjSec pGet = (fn_NsiObjSec)(void *)GetProcAddress(hnsi, "NsiObjectSecurity");
    fn_NsiObjSec pSet = (fn_NsiObjSec)(void *)GetProcAddress(hnsi, "NsiSetObjectSecurity");
    CHECK(pGet && pSet, "nsi security exports");
    if (pGet && pSet) {
        BYTE sd[64] = {0};
        MY_NSI_OBJ_SEC_PARAMS sp = { {0, 0}, &MOD_NDIS_T, 0, DACL_SECURITY_INFORMATION, 0, NULL };
        CHECK(pGet(&sp) == ERROR_INSUFFICIENT_BUFFER && sp.sec_desc_len == 20, "NsiObjectSecurity default size len=%lu", (unsigned long)sp.sec_desc_len);
        sp.sec_desc = sd;
        sp.sec_desc_len = sizeof(sd);
        CHECK(pGet(&sp) == NO_ERROR && sp.sec_desc_len == 20 && sd[0] == 1 && sd[3] == 0x80, "NsiObjectSecurity default SD");

        /* Read-only output buffer rejected cleanly */
        sp.sec_desc = ro_page;
        sp.sec_desc_len = 64;
        CHECK(pGet(&sp) == ERROR_INVALID_PARAMETER, "NsiObjectSecurity RO buf rejected");

        /* Custom SD round-trip */
        BYTE custom[24] = {0};
        custom[0] = 1; custom[2] = 0x04; custom[3] = 0x80; custom[20] = 0x55; custom[23] = 0xAA;
        MY_NSI_OBJ_SEC_PARAMS ssp = { {0, 0}, &MOD_NDIS_T, 0, DACL_SECURITY_INFORMATION, sizeof(custom), custom };
        CHECK(pSet(&ssp) == NO_ERROR, "NsiSetObjectSecurity");
        memset(sd, 0, sizeof(sd));
        sp.sec_desc = sd;
        sp.sec_desc_len = sizeof(sd);
        CHECK(pGet(&sp) == NO_ERROR && sp.sec_desc_len == sizeof(custom) && memcmp(sd, custom, sizeof(custom)) == 0, "NsiObjectSecurity custom round-trip");
    }
    FreeLibrary(hnsi);
}

/* ---- 8. H84-AV-11: p2_web_mshtml_classes.cpp HtmlLoadOptions ---- */
static const GUID CLSID_HTMLLoadOptions_t = { 0x18845040, 0x0FA5, 0x11D1, { 0xBA, 0x19, 0x00, 0xC0, 0x4F, 0xD9, 0x12, 0xD0 } };
static const GUID IID_IOptionArray_t      = { 0x22B6D492, 0x0F88, 0x11D1, { 0xBA, 0x19, 0x00, 0xC0, 0x4F, 0xD9, 0x12, 0xD0 } };

typedef struct IOptionArray_t IOptionArray_t;
typedef struct IOptionArray_tVtbl {
    HRESULT (WINAPI *QueryInterface)(IOptionArray_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IOptionArray_t *);
    ULONG   (WINAPI *Release)(IOptionArray_t *);
    HRESULT (WINAPI *QueryOption)(IOptionArray_t *, DWORD, void *, ULONG *);
    HRESULT (WINAPI *SetOption)(IOptionArray_t *, DWORD, void *, ULONG);
} IOptionArray_tVtbl;
struct IOptionArray_t { const IOptionArray_tVtbl *lpVtbl; };

static void test_mshtml_options(void *na_page, void *ro_page)
{
    IOptionArray_t *oa = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_HTMLLoadOptions_t, NULL, CLSCTX_INPROC_SERVER, &IID_IOptionArray_t, (void **)&oa);
    CHECK(SUCCEEDED(hr) && oa != NULL, "CoCreateInstance(HTMLLoadOptions) hr=0x%lx", (unsigned long)hr);
    if (!oa) return;

    DWORD val = 0x12345678u;
    CHECK(oa->lpVtbl->SetOption(oa, 7, na_page, 4) == E_INVALIDARG, "SetOption NA buf -> E_INVALIDARG");
    CHECK(SUCCEEDED(oa->lpVtbl->SetOption(oa, 7, &val, sizeof(val))), "SetOption valid");

    DWORD out = 0;
    ULONG cb = sizeof(out);
    CHECK(SUCCEEDED(oa->lpVtbl->QueryOption(oa, 7, &out, &cb)) && cb == sizeof(out) && out == 0x12345678u, "QueryOption round-trip");

    /* Short buffer -> E_FAIL + required size */
    cb = 2;
    CHECK(oa->lpVtbl->QueryOption(oa, 7, &out, &cb) == E_FAIL && cb == sizeof(out), "QueryOption short buf cb=%lu", (unsigned long)cb);

    /* Fault-safe RO pcbBuf & RO pBuffer */
    CHECK(oa->lpVtbl->QueryOption(oa, 7, &out, (ULONG *)ro_page) == E_INVALIDARG, "QueryOption RO pcbBuf");
    cb = sizeof(out);
    CHECK(oa->lpVtbl->QueryOption(oa, 7, ro_page, &cb) == E_POINTER, "QueryOption RO pBuffer");

    /* Unset option -> S_OK, cb=0 */
    cb = 16;
    CHECK(SUCCEEDED(oa->lpVtbl->QueryOption(oa, 999, &out, &cb)) && cb == 0, "QueryOption unset");

    oa->lpVtbl->Release(oa);
}

/* ---- 9. H84-AV-11: cryptui.cpp LocalEnroll ---- */
static void test_cryptui(void *ro_page)
{
    HMODULE cui = LoadLibraryA("cryptui.dll");
    CHECK(cui != NULL, "LoadLibrary(cryptui.dll)");
    if (!cui) return;
    typedef LONG (WINAPI *fn_LocalEnroll)(
        DWORD, const WCHAR *, void *, BOOL, DWORD, BOOL, HWND, const WCHAR *, UINT,
        const WCHAR *, const WCHAR *, void *, void *, void *, void *, void *,
        const WCHAR *, const WCHAR *, const WCHAR *, const WCHAR *, void *, DWORD,
        DWORD, void *, const WCHAR *, void *, void *, void *);
    fn_LocalEnroll pEnroll = (fn_LocalEnroll)(void *)GetProcAddress(cui, "LocalEnroll");
    CHECK(pEnroll != NULL, "GetProcAddress(LocalEnroll)");
    if (!pEnroll) { FreeLibrary(cui); return; }

    /* Read-only output pointers must fail cleanly with E_INVALIDARG */
    LONG r1 = pEnroll(0, NULL, NULL, FALSE, 0, FALSE, NULL, NULL, 0, NULL, NULL,
                      ro_page, NULL, NULL, NULL, NULL, L"H84Test", NULL, NULL, NULL,
                      NULL, 0, 0, NULL, NULL, NULL, NULL, NULL);
    CHECK(r1 == (LONG)E_INVALIDARG, "LocalEnroll RO pCertBlob r=0x%lx", (unsigned long)r1);
    LONG r2 = pEnroll(0, NULL, NULL, FALSE, 0, FALSE, NULL, NULL, 0, NULL, NULL,
                      NULL, ro_page, NULL, NULL, NULL, L"H84Test", NULL, NULL, NULL,
                      NULL, 0, 0, NULL, NULL, NULL, NULL, NULL);
    CHECK(r2 == (LONG)E_INVALIDARG, "LocalEnroll RO pHashBlob r=0x%lx", (unsigned long)r2);
    LONG r3 = pEnroll(0, NULL, NULL, FALSE, 0, FALSE, NULL, NULL, 0, NULL, NULL,
                      NULL, NULL, NULL, NULL, NULL, L"H84Test", NULL, NULL, NULL,
                      NULL, 0, 0, NULL, NULL, NULL, ro_page, NULL);
    CHECK(r3 == (LONG)E_INVALIDARG, "LocalEnroll RO pCertContext r=0x%lx", (unsigned long)r3);
    LONG r4 = pEnroll(0, NULL, NULL, FALSE, 0, FALSE, NULL, NULL, 0, NULL, NULL,
                      NULL, NULL, NULL, NULL, NULL, L"H84Test", NULL, NULL, NULL,
                      NULL, 0, 0, NULL, NULL, NULL, NULL, ro_page);
    CHECK(r4 == (LONG)E_INVALIDARG, "LocalEnroll RO pRequestId r=0x%lx", (unsigned long)r4);

    /* Normal path: valid outputs populated cleanly */
    CRYPT_DATA_BLOB cert_blob = {0, NULL}, hash_blob = {0, NULL};
    PCCERT_CONTEXT cert = NULL;
    DWORD rid = 0;
    LONG ok = pEnroll(0, NULL, NULL, FALSE, 0, FALSE, NULL, NULL, 0, NULL, NULL,
                      &cert_blob, &hash_blob, NULL, NULL, NULL, L"H84TailCert", NULL, NULL, NULL,
                      NULL, 0, 0, NULL, NULL, NULL, &cert, &rid);
    CHECK(ok == 0 && cert != NULL && cert_blob.cbData > 0 && cert_blob.pbData != NULL &&
          hash_blob.cbData > 0 && hash_blob.pbData != NULL && rid == 1,
          "LocalEnroll normal ok=0x%lx cert=%p cb=%lu hcb=%lu rid=%lu",
          (unsigned long)ok, (void *)cert, (unsigned long)cert_blob.cbData,
          (unsigned long)hash_blob.cbData, (unsigned long)rid);
    if (cert_blob.pbData) LocalFree(cert_blob.pbData);
    if (hash_blob.pbData) LocalFree(hash_blob.pbData);
    if (cert) {
        HMODULE c32 = LoadLibraryA("crypt32.dll");
        if (c32) {
            typedef BOOL (WINAPI *fn_FreeCert)(PCCERT_CONTEXT);
            fn_FreeCert pFree = (fn_FreeCert)(void *)GetProcAddress(c32, "CertFreeCertificateContext");
            if (pFree) pFree(cert);
            FreeLibrary(c32);
        }
    }
    FreeLibrary(cui);
}

int main(void)
{
    void *na_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    void *ro_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    CHECK(na_page != NULL && ro_page != NULL, "VirtualAlloc probe pages");
    if (!na_page || !ro_page) return 1;

    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx");

    test_process_thread_teardown();
    test_wininet();
    test_ntdll_vm();
    test_com_runtime();
    test_crypto();
    test_ddraw();
    test_nsi(ro_page);
    test_mshtml_options(na_page, ro_page);
    test_cryptui(ro_page);

    CoUninitialize();
    VirtualFree(na_page, 0, MEM_RELEASE);
    VirtualFree(ro_page, 0, MEM_RELEASE);

    if (g_fail) {
        fprintf(stderr, "TEST_H84_P2_TAIL_1440 FAILED (%d checks)\n", g_fail);
        return 1;
    }
    printf("TEST_H84_P2_TAIL_1440 OK\n");
    return 0;
}

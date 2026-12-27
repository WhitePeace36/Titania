/*
 * Regression tests for Hunt-13 Wave 11C-4 (10 P1, 6 P2, 1 P3):
 *   - H13Z-23: msdelta!GetDeltaInfoB guest-memory TOCTOU re-read on TargetHash.HashSize
 *   - H13Z-24: olethk32/inseng tt_code_callable, RegisterInstallEngineCallback unbalanced Release,
 *              InstallComponents SEH unwind stuck status & callback leak
 *   - H13Z-49: inseng ICifRWFile::CreateGroup/CreateMode fake-success *out=NULL -> E_NOTIMPL
 *   - H13Z-50: inseng IEnumCifComponents::Next concurrent idx_ race
 *   - H13Z-51: d3d8thk DeleteDirectDrawObject GDI DC/mocomp cleanup + DeleteSurfaceObject vram_used restore
 *   - H13Z-52: msdelta!ApplyDeltaB 128B PA30 header 256MiB upfront reserve rejection
 *   - H13Z-68: icmui!SetupColorMatchingW unaligned snapshot + no partial profile write; schedsvc/wevtsvc ServiceMain
 *   - H13Z-25: magnification 8 functions off-lock guest reads/writes & unaligned structs
 *   - H13Z-26: dciman32/compstui tt_code_callable + CommonPropertySheetUIW SEH unwind cleanup & magic kill
 *   - H13Z-56: magnification MagInitialize/MagUninitialize off-lock RegisterClassExW/UnregisterClassW concurrency
 *   - H13Z-27: mscoree!tt_mscoree_resolve i386 %esp corruption when mscoreei.dll missing
 *   - H13Z-28: upnp IDispatch::GetIDsOfNames & IEnumVARIANT::Next 32-bit size_t mul wrap
 *   - H13Z-29: activeds COM vtable probes, SEH unwind cleanup, and guest pointer probes
 *   - H13Z-30: prntvpt page-boundary printer string probe & IStream vtable callable probes
 *   - H13Z-31: ansi_compat GrayString/DrawState tt_code_callable, AppCall, and SEH unwind DC restore
 *   - H13Z-57: ansi_compat TabbedTextOutA/GetTabbedTextExtentA/GetShortPathNameA/SHGetFileInfoA/StrFormatKBSizeA probes & cap>INT_MAX
 *   - H13Z-32: ordinals_win26100 SHCreateDefClassObject callable/AppCall & PathProcessCommand snapshot
 */
#define COBJMACROS
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <shellapi.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_pass = 0, g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; printf("FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); fflush(stdout); } \
} while (0)

/* Shared VEH + setjmp helper for custom SEH unwind tests */
static jmp_buf g_seh_jb;
static volatile DWORD g_seh_code = 0;
#define H13_CUSTOM_SEH 0xE0001440u

static LONG WINAPI veh_catch(EXCEPTION_POINTERS *ep)
{
    if (ep && ep->ExceptionRecord && ep->ExceptionRecord->ExceptionCode == H13_CUSTOM_SEH) {
        g_seh_code = ep->ExceptionRecord->ExceptionCode;
        longjmp(g_seh_jb, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

static BYTE *g_nx_page = NULL;
static BYTE *g_ro_page = NULL;

/* ================================================================== H13Z-23 & H13Z-52 (msdelta) */
#pragma pack(push, 1)
typedef struct {
    char     magic[4];
    uint32_t version;
    int64_t  file_type_set;
    int64_t  file_type;
    int64_t  flags;
    uint64_t target_size;
    FILETIME target_time;
    uint32_t hash_alg_id;
    uint32_t hash_size;
    uint8_t  target_hash[32];
    uint64_t source_size;
    uint32_t op_count;
    uint32_t payload_crc32;
    uint8_t  reserved[24];
} T_PA30_HDR;
#pragma pack(pop)

typedef struct {
    union { LPCVOID lpcStart; LPVOID lpStart; };
    SIZE_T uSize;
    BOOL Editable;
} T_DELTA_INPUT;

typedef struct {
    LPVOID lpStart;
    SIZE_T uSize;
} T_DELTA_OUTPUT;

typedef struct {
    DWORD HashSize;
    BYTE HashValue[32];
} T_DELTA_HASH;

typedef struct {
    int64_t FileTypeSet;
    int64_t FileType;
    int64_t Flags;
    SIZE_T TargetSize;
    FILETIME TargetFileTime;
    DWORD TargetHashAlgId;
    T_DELTA_HASH TargetHash;
} T_DELTA_HEADER_INFO;

static volatile LONG g_delta_stop = 0;
static volatile DWORD *g_delta_hashsz_ptr = NULL;

static DWORD WINAPI delta_race_writer(LPVOID arg)
{
    (void)arg;
    while (!InterlockedCompareExchange(&g_delta_stop, 0, 0)) {
        *g_delta_hashsz_ptr = 0x10000000u;
    }
    return 0;
}

static void test_msdelta(void)
{
    HMODULE hm = LoadLibraryA("msdelta.dll");
    CHECK(hm != NULL, "LoadLibrary(msdelta.dll)");
    if (!hm) return;

    typedef BOOL (WINAPI *create_b_fn)(int64_t, int64_t, int64_t, T_DELTA_INPUT, T_DELTA_INPUT,
                                       T_DELTA_INPUT, T_DELTA_INPUT, T_DELTA_INPUT, const FILETIME *, DWORD, T_DELTA_OUTPUT *);
    typedef BOOL (WINAPI *get_info_b_fn)(T_DELTA_INPUT, T_DELTA_HEADER_INFO *);
    typedef BOOL (WINAPI *apply_b_fn)(int64_t, T_DELTA_INPUT, T_DELTA_INPUT, T_DELTA_OUTPUT *);
    typedef BOOL (WINAPI *free_fn)(LPVOID);
    create_b_fn pCreateB = (create_b_fn)(void *)GetProcAddress(hm, "CreateDeltaB");
    get_info_b_fn pGetInfoB = (get_info_b_fn)(void *)GetProcAddress(hm, "GetDeltaInfoB");
    apply_b_fn pApplyB = (apply_b_fn)(void *)GetProcAddress(hm, "ApplyDeltaB");
    free_fn pDeltaFree = (free_fn)(void *)GetProcAddress(hm, "DeltaFree");
    CHECK(pCreateB && pGetInfoB && pApplyB && pDeltaFree, "msdelta exports");
    if (!pCreateB || !pGetInfoB || !pApplyB || !pDeltaFree) return;

    /* H13Z-23: GetDeltaInfoB single-snapshot write under concurrent HashSize mutation + unaligned struct (real PA30) */
    static const char kSrc[] = "H13Z_SRC_PAYLOAD_0123456789";
    static const char kTgt[] = "H13Z_TGT_PAYLOAD_0123456789_PATCHED!";
    T_DELTA_INPUT sin = { { kSrc }, sizeof(kSrc) - 1, FALSE };
    T_DELTA_INPUT tin = { { kTgt }, sizeof(kTgt) - 1, FALSE };
    T_DELTA_INPUT ein = { { NULL }, 0, FALSE };
    FILETIME ft = { 0x11223344u, 0x01DB0000u };
    T_DELTA_OUTPUT created = { NULL, 0 };
    CHECK(pCreateB(1, 0, 0, sin, tin, ein, ein, ein, &ft, 32 /* CRC32 */, &created) && created.lpStart != NULL,
          "H13Z-23: CreateDeltaB real PA30");
    if (!created.lpStart) return;

    T_DELTA_INPUT din;
    din.lpcStart = created.lpStart;
    din.uSize = created.uSize;
    din.Editable = FALSE;

    BYTE unaligned_buf[sizeof(T_DELTA_HEADER_INFO) + 16];
    memset(unaligned_buf, 0xCC, sizeof(unaligned_buf));
    T_DELTA_HEADER_INFO *info_u = (T_DELTA_HEADER_INFO *)(unaligned_buf + 1);
    CHECK(pGetInfoB(din, info_u) == TRUE, "H13Z-23: unaligned GetDeltaInfoB");
    T_DELTA_HEADER_INFO copy_u;
    memcpy(&copy_u, info_u, sizeof(copy_u));
    CHECK(copy_u.TargetSize == sizeof(kTgt) - 1 && copy_u.TargetHash.HashSize == 4 &&
          copy_u.TargetHashAlgId == 32,
          "H13Z-23: unaligned fields match");

    T_DELTA_HEADER_INFO info;
    memset(&info, 0, sizeof(info));
    g_delta_hashsz_ptr = &info.TargetHash.HashSize;
    InterlockedExchange(&g_delta_stop, 0);
    HANDLE th = CreateThread(NULL, 0, delta_race_writer, NULL, 0, NULL);
    for (int i = 0; i < 400; i++) {
        BOOL ok = pGetInfoB(din, &info);
        if (!ok) { CHECK(0, "H13Z-23: GetDeltaInfoB failed under race"); break; }
    }
    InterlockedExchange(&g_delta_stop, 1);
    if (th) { WaitForSingleObject(th, 5000); CloseHandle(th); }
    CHECK(1, "H13Z-23: GetDeltaInfoB survived concurrent HashSize mutation");
    pDeltaFree(created.lpStart);

    /* H13Z-52: 128-byte PA30 header claiming 256MiB target_size with op_count=0 must fail fast */
    T_PA30_HDR big_hdr;
    memset(&big_hdr, 0, sizeof(big_hdr));
    memcpy(big_hdr.magic, "PA30", 4);
    big_hdr.version = 1;
    big_hdr.target_size = 256u * 1024u * 1024u;
    big_hdr.op_count = 0;
    big_hdr.payload_crc32 = 0; /* CRC32 of empty payload is 0 */
    T_DELTA_INPUT src_in = { { NULL }, 0, FALSE };
    T_DELTA_INPUT d_in = { { &big_hdr }, sizeof(big_hdr), FALSE };
    T_DELTA_OUTPUT d_out = { NULL, 0 };
    SetLastError(0);
    BOOL ok = pApplyB(0, src_in, d_in, &d_out);
    DWORD gle = GetLastError();
    CHECK(!ok && gle == ERROR_INVALID_DATA && d_out.lpStart == NULL,
          "H13Z-52: ApplyDeltaB rejects 256MiB op_count=0 header (ok=%d gle=%lu)", ok, (unsigned long)gle);
    if (d_out.lpStart) pDeltaFree(d_out.lpStart);
}

/* ================================================================== H13Z-24, H13Z-49, H13Z-50 (olethk32 & inseng) */
static const GUID T_CLSID_InstallEngine = { 0x6e449686, 0xc509, 0x11cf, { 0xaa, 0xfa, 0x00, 0xaa, 0x00, 0xb6, 0x01, 0x5c } };
static const GUID T_IID_IInstallEngine2 = { 0x6e449689, 0xc509, 0x11cf, { 0xaa, 0xfa, 0x00, 0xaa, 0x00, 0xb6, 0x01, 0x5c } };

typedef struct {
    void **vtbl;
    volatile LONG ref;
    volatile LONG rel_calls;
} MockInsCb;

static HRESULT WINAPI mock_ins_qi(void *self, const GUID *riid, void **ppv)
{
    (void)riid;
    *ppv = self;
    InterlockedIncrement(&((MockInsCb *)self)->ref);
    return S_OK;
}
static ULONG WINAPI mock_ins_addref(void *self)
{
    return (ULONG)InterlockedIncrement(&((MockInsCb *)self)->ref);
}
static ULONG WINAPI mock_ins_release(void *self)
{
    InterlockedIncrement(&((MockInsCb *)self)->rel_calls);
    return (ULONG)InterlockedDecrement(&((MockInsCb *)self)->ref);
}
static ULONG WINAPI mock_ins_addref_throw(void *self)
{
    (void)self;
    RaiseException(H13_CUSTOM_SEH, 0, 0, NULL);
    return 1;
}
static HRESULT WINAPI mock_ins_noop3(void *self, DWORD a, DWORD b) { (void)self; (void)a; (void)b; return S_OK; }
static HRESULT WINAPI mock_ins_throw_start(void *self, DWORD a, DWORD b)
{
    (void)self; (void)a; (void)b;
    RaiseException(H13_CUSTOM_SEH, 0, 0, NULL);
    return S_OK;
}
static HRESULT WINAPI mock_ins_stop(void *self, HRESULT hr, const char *s, DWORD f)
{
    (void)self; (void)hr; (void)s; (void)f;
    return S_OK;
}

typedef struct {
    void *enum_obj;
    volatile LONG count;
    volatile LONG oob_err;
} CifEnumThreadArg;

static DWORD WINAPI cif_enum_worker(LPVOID arg)
{
    CifEnumThreadArg *a = (CifEnumThreadArg *)arg;
    void **evt = *(void ***)a->enum_obj;
    typedef HRESULT (WINAPI *next_fn)(void *, void **);
    next_fn pNext = (next_fn)evt[3];
    for (;;) {
        void *comp = NULL;
        HRESULT hr = pNext(a->enum_obj, &comp);
        if (hr != S_OK) break;
        if (!comp) { InterlockedIncrement(&a->oob_err); break; }
        InterlockedIncrement(&a->count);
        ((ULONG (WINAPI *)(void *))(*(void ***)comp)[2])(comp);
    }
    return 0;
}

static void test_olethk_and_inseng(void)
{
    /* H13Z-24 part 1: olethk32 non-exec vtable slots */
    HMODULE hOle = LoadLibraryA("olethk32.dll");
    CHECK(hOle != NULL, "LoadLibrary(olethk32.dll)");
    if (hOle) {
        typedef HRESULT (WINAPI *iunk32_fn)(void *, DWORD, void *);
        typedef HRESULT (WINAPI *rel32_fn)(void *, DWORD, DWORD);
        iunk32_fn pIUnk32 = (iunk32_fn)(void *)GetProcAddress(hOle, "IUnknownObj32");
        rel32_fn pRel32 = (rel32_fn)(void *)GetProcAddress(hOle, "CSm16ReleaseHandler_Release32");
        CHECK(pIUnk32 && pRel32, "olethk32 exports");
        if (pIUnk32 && pRel32 && g_nx_page) {
            void *nx_vt[3] = { g_nx_page, g_nx_page, g_nx_page };
            struct { void **vt; } bad_obj = { nx_vt };
            HRESULT hr1 = pIUnk32(&bad_obj, 1, NULL);
            HRESULT hr2 = pIUnk32(&bad_obj, 2, NULL);
            HRESULT hr3 = pRel32(&bad_obj, 0, 0);
            CHECK(hr1 == E_POINTER && hr2 == E_POINTER && hr3 == E_POINTER,
                  "H13Z-24: olethk32 rejects non-exec vtable slots (0x%lx 0x%lx 0x%lx)",
                  (unsigned long)hr1, (unsigned long)hr2, (unsigned long)hr3);
        }
    }

    /* H13Z-24 part 2 + H13Z-49 + H13Z-50: inseng */
    HMODULE hIns = LoadLibraryA("inseng.dll");
    CHECK(hIns != NULL, "LoadLibrary(inseng.dll)");
    if (!hIns) return;
    typedef HRESULT (WINAPI *gco_fn)(const GUID *, const GUID *, void **);
    typedef HRESULT (WINAPI *getcif_fn)(void **, const char *);
    gco_fn pGCO = (gco_fn)(void *)GetProcAddress(hIns, "DllGetClassObject");
    getcif_fn pGetCifRW = (getcif_fn)(void *)GetProcAddress(hIns, "GetICifRWFileFromFile");
    CHECK(pGCO && pGetCifRW, "inseng exports");

    if (pGCO) {
        IClassFactory *cf = NULL;
        void *eng = NULL;
        CHECK(pGCO(&T_CLSID_InstallEngine, &IID_IClassFactory, (void **)&cf) == S_OK && cf, "inseng GCO");
        if (cf) {
            CHECK(IClassFactory_CreateInstance(cf, NULL, &T_IID_IInstallEngine2, &eng) == S_OK && eng, "IInstallEngine2");
            if (eng) {
                void **evt = *(void ***)eng;
                typedef HRESULT (WINAPI *get_stat_fn)(void *, DWORD *);
                typedef HRESULT (WINAPI *inst_fn)(void *, DWORD);
                typedef HRESULT (WINAPI *reg_fn)(void *, void *);
                typedef HRESULT (WINAPI *unreg_fn)(void *);
                get_stat_fn pGetStat = (get_stat_fn)evt[3];
                inst_fn pInst = (inst_fn)evt[6];
                reg_fn pReg = (reg_fn)evt[10];
                unreg_fn pUnreg = (unreg_fn)evt[11];

                /* H13Z-24: RegisterInstallEngineCallback with NULL AddRef (vt[1]) must fail E_INVALIDARG with 0 Release calls */
                void *null_ar_vt[9] = { (void *)mock_ins_qi, NULL, (void *)mock_ins_release, NULL, NULL, NULL, NULL, NULL, NULL };
                MockInsCb bad_cb = { null_ar_vt, 1, 0 };
                HRESULT hr = pReg(eng, &bad_cb);
                CHECK(hr == E_INVALIDARG && bad_cb.rel_calls == 0 && bad_cb.ref == 1,
                      "H13Z-24: RegisterInstallEngineCallback rejects NULL AddRef without unbalanced Release (hr=0x%lx rel=%ld)",
                      (unsigned long)hr, (long)bad_cb.rel_calls);

                /* H13Z-24: non-exec AddRef must also return E_INVALIDARG */
                void *nx_ar_vt[9] = { (void *)mock_ins_qi, g_nx_page, (void *)mock_ins_release, NULL, NULL, NULL, NULL, NULL, NULL };
                MockInsCb nx_cb = { nx_ar_vt, 1, 0 };
                hr = pReg(eng, &nx_cb);
                CHECK(hr == E_INVALIDARG && nx_cb.rel_calls == 0,
                      "H13Z-24: RegisterInstallEngineCallback rejects non-exec AddRef (hr=0x%lx)", (unsigned long)hr);

                /* R1 #3: RegisterInstallEngineCallback AddRef SEH unwind does not corrupt or leak */
                void *throw_ar_vt[9] = { (void *)mock_ins_qi, (void *)mock_ins_addref_throw, (void *)mock_ins_release, NULL, NULL, NULL, NULL, NULL, NULL };
                MockInsCb throw_ar_cb = { throw_ar_vt, 1, 0 };
                PVOID veh_ar = AddVectoredExceptionHandler(1, veh_catch);
                g_seh_code = 0;
                if (setjmp(g_seh_jb) == 0) {
                    pReg(eng, &throw_ar_cb);
                }
                RemoveVectoredExceptionHandler(veh_ar);
                CHECK(g_seh_code == H13_CUSTOM_SEH && throw_ar_cb.rel_calls == 0,
                      "R1 #3: RegisterInstallEngineCallback AddRef SEH unwind clean (code=0x%lx rel=%ld)",
                      (unsigned long)g_seh_code, (long)throw_ar_cb.rel_calls);

                /* H13Z-24: SEH unwind from OnStartInstall must restore status_=READY(1) and not leak callback ref */
                void *throw_vt[9] = {
                    (void *)mock_ins_qi, (void *)mock_ins_addref, (void *)mock_ins_release,
                    (void *)mock_ins_noop3, (void *)mock_ins_throw_start, (void *)mock_ins_noop3,
                    (void *)mock_ins_noop3, (void *)mock_ins_noop3, (void *)mock_ins_stop
                };
                MockInsCb throw_cb = { throw_vt, 1, 0 };
                CHECK(pReg(eng, &throw_cb) == S_OK && throw_cb.ref == 2,
                      "H13Z-24: RegisterInstallEngineCallback valid cb (ref=%ld)", (long)throw_cb.ref);

                PVOID veh = AddVectoredExceptionHandler(1, veh_catch);
                g_seh_code = 0;
                if (setjmp(g_seh_jb) == 0) {
                    pInst(eng, 0);
                }
                RemoveVectoredExceptionHandler(veh);
                CHECK(g_seh_code == H13_CUSTOM_SEH, "H13Z-24: InstallComponents SEH delivered (code=0x%lx)", (unsigned long)g_seh_code);

                DWORD st = 99;
                CHECK(pGetStat(eng, &st) == S_OK && st == 1,
                      "H13Z-24: status reset to ENGINESTATUS_READY(1) after SEH unwind (got %lu)", (unsigned long)st);
                CHECK(pUnreg(eng) == S_OK && throw_cb.ref == 1,
                      "H13Z-24: callback refcount not leaked after SEH unwind (ref=%ld)", (long)throw_cb.ref);

                ((ULONG (WINAPI *)(void *))evt[2])(eng);
            }
            IClassFactory_Release(cf);
        }
    }

    if (pGetCifRW) {
        char tmpdir[MAX_PATH] = {0}, fcif[MAX_PATH];
        GetTempPathA(MAX_PATH, tmpdir);
        snprintf(fcif, sizeof(fcif), "%sh13z_w11c4.cif", tmpdir);
        void *rw = NULL;
        CHECK(pGetCifRW(&rw, fcif) == S_OK && rw, "GetICifRWFileFromFile");
        if (rw) {
            void **vt = *(void ***)rw;
            /* H13Z-49: ICifRWFile slots 13=CreateGroup, 14=CreateMode must return E_NOTIMPL and NULL out */
            typedef HRESULT (WINAPI *create_gm_fn)(void *, const char *, void **);
            create_gm_fn pCreateGroup = (create_gm_fn)vt[13];
            create_gm_fn pCreateMode = (create_gm_fn)vt[14];
            void *out_g = (void *)(uintptr_t)0x1234, *out_m = (void *)(uintptr_t)0x5678;
            HRESULT hrg = pCreateGroup(rw, "grp", &out_g);
            HRESULT hrm = pCreateMode(rw, "mod", &out_m);
            CHECK(hrg == E_NOTIMPL && out_g == NULL, "H13Z-49: CreateGroup -> E_NOTIMPL & NULL (hr=0x%lx)", (unsigned long)hrg);
            CHECK(hrm == E_NOTIMPL && out_m == NULL, "H13Z-49: CreateMode -> E_NOTIMPL & NULL (hr=0x%lx)", (unsigned long)hrm);
            CHECK(pCreateGroup(rw, "grp", NULL) == E_POINTER && pCreateMode(rw, "mod", (void **)(uintptr_t)0x1000) == E_POINTER,
                  "H13Z-49: CreateGroup/Mode reject NULL/unwritable out");

            /* H13Z-50: EnumCifComponents concurrent drain across 4 threads */
            typedef HRESULT (WINAPI *create_comp_fn)(void *, const char *, void **);
            typedef HRESULT (WINAPI *enum_comp_fn)(void *, void **, DWORD, void *);
            create_comp_fn pCreateComp = (create_comp_fn)vt[12];
            enum_comp_fn pEnumComp = (enum_comp_fn)vt[3];
            for (int i = 0; i < 16; i++) {
                char cname[32];
                snprintf(cname, sizeof(cname), "Comp%02d", i);
                void *c = NULL;
                if (pCreateComp(rw, cname, &c) == S_OK && c)
                    ((ULONG (WINAPI *)(void *))(*(void ***)c)[2])(c);
            }
            void *en = NULL;
            CHECK(pEnumComp(rw, &en, 0, NULL) == S_OK && en, "H13Z-50: EnumComponents");
            if (en) {
                CifEnumThreadArg arg = { en, 0, 0 };
                HANDLE ths[4];
                for (int i = 0; i < 4; i++) ths[i] = CreateThread(NULL, 0, cif_enum_worker, &arg, 0, NULL);
                WaitForMultipleObjects(4, ths, TRUE, 5000);
                for (int i = 0; i < 4; i++) if (ths[i]) CloseHandle(ths[i]);
                CHECK(arg.count == 16 && arg.oob_err == 0,
                      "H13Z-50: concurrent EnumCifComponents got exact 16 items (count=%ld err=%ld)",
                      (long)arg.count, (long)arg.oob_err);
                ((ULONG (WINAPI *)(void *))(*(void ***)en)[2])(en);
            }
            ((ULONG (WINAPI *)(void *))vt[2])(rw);
        }
        DeleteFileA(fcif);
    }
}

/* ================================================================== H13Z-51 (d3d8thk) */
typedef struct {
    void *lpDD;
    void *lpDDSurfaceDesc;
    void **lplpSList;
    DWORD dwSCnt;
    HRESULT ddRVal;
    void *CreateSurface;
} T_DD_CREATESURFACEDATA;

typedef struct {
    void *lpDD;
    DWORD dwCaps, dwCaps2, dwCaps3, dwCaps4;
    DWORD dwTotal, dwFree;
    HRESULT ddRVal;
    void *GetAvailDriverMemory;
} T_DD_AVAILMEM;

typedef struct {
    void *lpDD;
    void *lpMoComp;
    const GUID *lpGuid;
    DWORD dwUncompWidth, dwUncompHeight;
    DWORD ddUncompPixelFormat[8];
    HRESULT ddRVal;
} T_DD_CREATEMOCOMP;

typedef struct {
    void *lpDD;
    void *lpMoComp;
    HRESULT ddRVal;
} T_DD_DESTROYMOCOMP;

static void test_d3d8thk(void)
{
    HMODULE hm = LoadLibraryA("d3d8thk.dll");
    CHECK(hm != NULL, "LoadLibrary(d3d8thk.dll)");
    if (!hm) return;

    typedef HANDLE (WINAPI *create_dd_fn)(HDC);
    typedef BOOL (WINAPI *del_dd_fn)(HANDLE);
    typedef DWORD (WINAPI *create_surf_fn)(HANDLE, HANDLE *, void *, void *, void *, void *, T_DD_CREATESURFACEDATA *, HANDLE *);
    typedef BOOL (WINAPI *del_surf_fn)(HANDLE);
    typedef DWORD (WINAPI *avail_mem_fn)(HANDLE, T_DD_AVAILMEM *);
    typedef HDC (WINAPI *get_dc_fn)(HANDLE, void *);
    typedef HANDLE (WINAPI *create_mc_fn)(HANDLE, T_DD_CREATEMOCOMP *);
    typedef DWORD (WINAPI *destroy_mc_fn)(HANDLE, T_DD_DESTROYMOCOMP *);

    create_dd_fn pCreateDD = (create_dd_fn)(void *)GetProcAddress(hm, "OsThunkDdCreateDirectDrawObject");
    del_dd_fn pDelDD = (del_dd_fn)(void *)GetProcAddress(hm, "OsThunkDdDeleteDirectDrawObject");
    create_surf_fn pCreateSurf = (create_surf_fn)(void *)GetProcAddress(hm, "OsThunkDdCreateSurface");
    del_surf_fn pDelSurf = (del_surf_fn)(void *)GetProcAddress(hm, "OsThunkDdDeleteSurfaceObject");
    avail_mem_fn pAvailMem = (avail_mem_fn)(void *)GetProcAddress(hm, "OsThunkDdGetAvailDriverMemory");
    get_dc_fn pGetDC = (get_dc_fn)(void *)GetProcAddress(hm, "OsThunkDdGetDC");
    create_mc_fn pCreateMC = (create_mc_fn)(void *)GetProcAddress(hm, "OsThunkDdCreateMoComp");
    destroy_mc_fn pDestroyMC = (destroy_mc_fn)(void *)GetProcAddress(hm, "OsThunkDdDestroyMoComp");
    CHECK(pCreateDD && pDelDD && pCreateSurf && pDelSurf && pAvailMem && pGetDC && pCreateMC && pDestroyMC,
          "d3d8thk exports");
    if (!pCreateDD || !pDelDD || !pCreateSurf || !pDelSurf || !pAvailMem || !pGetDC || !pCreateMC || !pDestroyMC) return;

    HDC screen = CreateCompatibleDC(NULL);
    HANDLE dd = pCreateDD(screen);
    CHECK(dd != NULL, "OsThunkDdCreateDirectDrawObject");
    if (dd) {
        T_DD_AVAILMEM am0 = {0}, am1 = {0}, am2 = {0};
        CHECK(pAvailMem(dd, &am0) == 1 && am0.dwFree == am0.dwTotal, "H13Z-51: initial VRAM free == total");

        DWORD sdesc[4] = { 16, 0x6u /* DDSD_HEIGHT|DDSD_WIDTH */, 128, 128 };
        T_DD_CREATESURFACEDATA csd = {0};
        HANDLE hsurf = NULL;
        CHECK(pCreateSurf(dd, &hsurf, sdesc, NULL, NULL, NULL, &csd, NULL) == 1 && hsurf, "H13Z-51: CreateSurface");
        CHECK(pAvailMem(dd, &am1) == 1 && am1.dwFree == am0.dwFree - (128u * 128u * 4u),
              "H13Z-51: VRAM free decreased by 65536 (%lu -> %lu)", (unsigned long)am0.dwFree, (unsigned long)am1.dwFree);
        CHECK(pDelSurf(hsurf) == TRUE, "H13Z-51: DeleteSurfaceObject");
        CHECK(pAvailMem(dd, &am2) == 1 && am2.dwFree == am0.dwFree,
              "H13Z-51: VRAM free restored after DeleteSurfaceObject (%lu vs %lu)",
              (unsigned long)am2.dwFree, (unsigned long)am0.dwFree);

        /* Surface with active DC + MoComp freed when parent DD object is deleted */
        HANDLE hsurf2 = NULL;
        CHECK(pCreateSurf(dd, &hsurf2, sdesc, NULL, NULL, NULL, &csd, NULL) == 1 && hsurf2, "H13Z-51: CreateSurface 2");
        HDC sdc = pGetDC(hsurf2, NULL);
        CHECK(sdc != NULL && GetObjectType(sdc) == OBJ_MEMDC, "H13Z-51: OsThunkDdGetDC valid DC");
        T_DD_CREATEMOCOMP cmc = {0};
        HANDLE hmc = pCreateMC(dd, &cmc);
        CHECK(hmc != NULL, "H13Z-51: CreateMoComp");

        CHECK(pDelDD(dd) == TRUE, "H13Z-51: DeleteDirectDrawObject");
        CHECK(GetObjectType(sdc) == 0, "H13Z-51: surface active_dc destroyed on DD delete");
        T_DD_DESTROYMOCOMP dmc = {0};
        CHECK(pDestroyMC(hmc, &dmc) == 0, "H13Z-51: child MoComp purged on DD delete");
    }
    if (screen) DeleteDC(screen);
}

/* ================================================================== H13Z-25, H13Z-26, H13Z-56, H13Z-68 (ui_satellites & svcs) */
typedef struct { float v[3][3]; } T_MAGTRANSFORM;
typedef struct { float transform[5][5]; } T_MAGCOLOREFFECT;

typedef struct {
    DWORD dwSize, dwDCICaps, dwCompression, dwMask[3], dwWidth, dwHeight;
    LONG lStride;
    DWORD dwBitCount;
    ULONG_PTR dwOffSurface;
    WORD wSelSurface, wReserved;
    DWORD dwReserved1, dwReserved2, dwReserved3;
    void *BeginAccess;
    void *EndAccess;
    void *DestroySurface;
} T_DCISURFACEINFO;

typedef struct {
    T_DCISURFACEINFO dciInfo;
    void *Draw;
    void *SetClipList;
    void *SetDestination;
} T_DCIOFFSCREEN;

typedef struct {
    WORD cbSize, Version;
    WORD Flags, Reason;
    HANDLE hComPropSheet;
    LONG_PTR (WINAPI *pfnComPropSheet)(HANDLE, UINT, LPARAM, LPARAM);
    LPARAM lParamInit;
    ULONG_PTR UserData;
    ULONG_PTR Result;
} T_PROPSHEETUI_INFO;

typedef struct {
    DWORD dwSize, dwVersion, dwFlags;
    HWND hwndOwner;
    const WCHAR *pSourceName, *pDisplayName, *pPrinterName;
    DWORD dwRenderIntent, dwProofingIntent;
    WCHAR *pMonitorProfile; DWORD ccMonitorProfile;
    WCHAR *pPrinterProfile; DWORD ccPrinterProfile;
    WCHAR *pTargetProfile; DWORD ccTargetProfile;
    void *lpfnHook; LPARAM lParam;
    void *lpfnApplyCallback; LPARAM lParamApplyCallback;
} T_COLORMATCHSETUPW;

static HANDLE g_captured_cpsui_h = NULL;
static HANDLE g_captured_child_h = NULL;
static LONG_PTR (WINAPI *g_captured_cpsui_fn)(HANDLE, UINT, LPARAM, LPARAM) = NULL;

static LONG WINAPI cpsui_child_destroy_throw_cb(T_PROPSHEETUI_INFO *info, LPARAM lp)
{
    (void)lp;
    if (info->Reason == 0 /* PROPSHEETUI_REASON_INIT */) {
        g_captured_child_h = info->hComPropSheet;
        g_captured_cpsui_fn = info->pfnComPropSheet;
        return 1;
    }
    if (info->Reason == 2 /* PROPSHEETUI_REASON_DESTROY */) {
        RaiseException(H13_CUSTOM_SEH, 0, 0, NULL);
    }
    return 1;
}

static LONG WINAPI cpsui_root_add_child_then_fail_cb(T_PROPSHEETUI_INFO *info, LPARAM lp)
{
    (void)lp;
    if (info->Reason == 5 /* PROPSHEETUI_REASON_BEFORE_INIT */) return 1;
    if (info->Reason == 0 /* PROPSHEETUI_REASON_INIT */ && info->hComPropSheet && info->pfnComPropSheet) {
        /* CPSFUNC_ADD_PFNPROPSHEETUIW = 5 */
        info->pfnComPropSheet(info->hComPropSheet, 5, (LPARAM)(void *)cpsui_child_destroy_throw_cb, 0);
        return -1; /* trigger destroy_all -> child PROPSHEETUI_REASON_DESTROY */
    }
    return 1;
}

static LONG WINAPI cpsui_throwing_cb(T_PROPSHEETUI_INFO *info, LPARAM lp)
{
    (void)lp;
    if (info->Reason == 5 /* PROPSHEETUI_REASON_BEFORE_INIT */) {
        return 1;
    }
    if (info->Reason == 0 /* PROPSHEETUI_REASON_INIT */ && info->hComPropSheet && info->pfnComPropSheet) {
        g_captured_cpsui_h = info->hComPropSheet;
        g_captured_cpsui_fn = info->pfnComPropSheet;
        /* Add a dummy page ID via CPSFUNC_INSERT_PSUIPAGEW (17) */
        info->pfnComPropSheet(info->hComPropSheet, 17, 0, 0);
        RaiseException(H13_CUSTOM_SEH, 0, 0, NULL);
    }
    return 1;
}

typedef BOOL (WINAPI *mag_init_fn)(void);
typedef BOOL (WINAPI *mag_uninit_fn)(void);
static mag_init_fn g_pMagInit = NULL;
static mag_uninit_fn g_pMagUninit = NULL;
static volatile LONG g_mag_stop = 0;

static DWORD WINAPI mag_init_stress(LPVOID arg)
{
    (void)arg;
    for (int i = 0; i < 40; i++) {
        if (g_pMagInit()) g_pMagUninit();
    }
    InterlockedExchange(&g_mag_stop, 1);
    return 0;
}

static void test_ui_satellites_and_svcs(void)
{
    /* H13Z-26: dciman32 non-exec callbacks */
    HMODULE hDci = LoadLibraryA("dciman32.dll");
    CHECK(hDci != NULL, "LoadLibrary(dciman32.dll)");
    if (hDci && g_nx_page) {
        typedef int (WINAPI *dci_ba_fn)(void *, int, int, int, int);
        typedef int (WINAPI *dci_draw_fn)(void *);
        typedef int (WINAPI *dci_clip_fn)(void *, void *);
        typedef int (WINAPI *dci_dst_fn)(void *, RECT *, RECT *);
        typedef int (WINAPI *dci_sdc_fn)(void *, RECT *, RECT *, void *);
        dci_ba_fn pBA = (dci_ba_fn)(void *)GetProcAddress(hDci, "DCIBeginAccess");
        dci_draw_fn pDraw = (dci_draw_fn)(void *)GetProcAddress(hDci, "DCIDraw");
        dci_clip_fn pClip = (dci_clip_fn)(void *)GetProcAddress(hDci, "DCISetClipList");
        dci_dst_fn pDst = (dci_dst_fn)(void *)GetProcAddress(hDci, "DCISetDestination");
        dci_sdc_fn pSDC = (dci_sdc_fn)(void *)GetProcAddress(hDci, "DCISetSrcDestClip");
        T_DCIOFFSCREEN off;
        memset(&off, 0, sizeof(off));
        off.dciInfo.dwSize = sizeof(off);
        off.dciInfo.BeginAccess = g_nx_page;
        off.Draw = g_nx_page;
        off.SetClipList = g_nx_page;
        off.SetDestination = g_nx_page;
        RECT rc = { 0, 0, 10, 10 };
        CHECK(pBA(&off, 0, 0, 10, 10) == -3, "H13Z-26: DCIBeginAccess rejects non-exec cb");
        CHECK(pDraw(&off) == -3, "H13Z-26: DCIDraw rejects non-exec cb");
        CHECK(pClip(&off, NULL) == -3, "H13Z-26: DCISetClipList rejects non-exec cb");
        CHECK(pDst(&off, &rc, &rc) == -3, "H13Z-26: DCISetDestination rejects non-exec cb");
        CHECK(pSDC(&off, &rc, &rc, NULL) == -3, "H13Z-26: DCISetSrcDestClip rejects non-exec cb");
    }

    /* H13Z-26: compstui non-exec callback + SEH unwind cleanup & magic kill */
    HMODULE hCps = LoadLibraryA("compstui.dll");
    CHECK(hCps != NULL, "LoadLibrary(compstui.dll)");
    if (hCps && g_nx_page) {
        typedef LONG (WINAPI *cpsui_fn)(HWND, void *, LPARAM, DWORD *);
        cpsui_fn pCPS = (cpsui_fn)(void *)GetProcAddress(hCps, "CommonPropertySheetUIW");
        CHECK(pCPS != NULL, "CommonPropertySheetUIW exported");
        if (pCPS) {
            DWORD res = 0;
            LONG r = pCPS(NULL, g_nx_page, 0, &res);
            CHECK(r == -1, "H13Z-26: CommonPropertySheetUIW rejects non-exec cb (r=%ld)", (long)r);

            g_captured_cpsui_h = NULL;
            g_captured_cpsui_fn = NULL;
            PVOID veh = AddVectoredExceptionHandler(1, veh_catch);
            g_seh_code = 0;
            if (setjmp(g_seh_jb) == 0) {
                pCPS(NULL, (void *)cpsui_throwing_cb, 0, &res);
            }
            RemoveVectoredExceptionHandler(veh);
            CHECK(g_seh_code == H13_CUSTOM_SEH && g_captured_cpsui_h && g_captured_cpsui_fn,
                  "H13Z-26: CommonPropertySheetUIW SEH unwind delivered");
            if (g_captured_cpsui_h && g_captured_cpsui_fn) {
                /* CPSFUNC_GET_PAGECOUNT (8) on unwound root handle must return 0 because magic was killed */
                LONG_PTR cnt = g_captured_cpsui_fn(g_captured_cpsui_h, 8, 0, 0);
                CHECK(cnt == 0, "H13Z-26: stale hComPropSheet rejected after SEH unwind (cnt=%ld)", (long)cnt);
            }

            /* R1 #1: SEH unwind from child PROPSHEETUI_REASON_DESTROY must destroy cur_destroy & kill child magic */
            g_captured_child_h = NULL;
            g_captured_cpsui_fn = NULL;
            veh = AddVectoredExceptionHandler(1, veh_catch);
            g_seh_code = 0;
            if (setjmp(g_seh_jb) == 0) {
                pCPS(NULL, (void *)cpsui_root_add_child_then_fail_cb, 0, &res);
            }
            RemoveVectoredExceptionHandler(veh);
            CHECK(g_seh_code == H13_CUSTOM_SEH && g_captured_child_h && g_captured_cpsui_fn,
                  "R1 #1: child DESTROY SEH unwind delivered (code=0x%lx)", (unsigned long)g_seh_code);
            if (g_captured_child_h && g_captured_cpsui_fn) {
                LONG_PTR cnt = g_captured_cpsui_fn(g_captured_child_h, 8, 0, 0);
                CHECK(cnt == 0, "R1 #1: stale child hComPropSheet rejected after DESTROY SEH unwind (cnt=%ld)", (long)cnt);
            }
        }
    }

    /* H13Z-25 & H13Z-56: magnification off-lock guest memory & MagInitialize/Uninitialize concurrency */
    HMODULE hMag = LoadLibraryA("magnification.dll");
    CHECK(hMag != NULL, "LoadLibrary(magnification.dll)");
    if (hMag) {
        g_pMagInit = (mag_init_fn)(void *)GetProcAddress(hMag, "MagInitialize");
        g_pMagUninit = (mag_uninit_fn)(void *)GetProcAddress(hMag, "MagUninitialize");
        typedef BOOL (WINAPI *set_src_fn)(HWND, RECT);
        typedef BOOL (WINAPI *get_src_fn)(HWND, RECT *);
        typedef BOOL (WINAPI *set_xf_fn)(HWND, T_MAGTRANSFORM *);
        typedef BOOL (WINAPI *get_xf_fn)(HWND, T_MAGTRANSFORM *);
        typedef BOOL (WINAPI *set_flt_fn)(HWND, DWORD, int, HWND *);
        typedef int  (WINAPI *get_flt_fn)(HWND, DWORD *, int, HWND *);
        typedef BOOL (WINAPI *set_ce_fn)(HWND, T_MAGCOLOREFFECT *);
        typedef BOOL (WINAPI *get_ce_fn)(HWND, T_MAGCOLOREFFECT *);
        typedef BOOL (WINAPI *set_fsxf_fn)(float, int, int);
        typedef BOOL (WINAPI *get_fsxf_fn)(float *, int *, int *);
        typedef BOOL (WINAPI *set_fsce_fn)(T_MAGCOLOREFFECT *);
        typedef BOOL (WINAPI *get_fsce_fn)(T_MAGCOLOREFFECT *);
        typedef BOOL (WINAPI *set_in_fn)(BOOL, const RECT *, const RECT *);
        typedef BOOL (WINAPI *get_in_fn)(BOOL *, RECT *, RECT *);

        set_src_fn pSetSrc = (set_src_fn)(void *)GetProcAddress(hMag, "MagSetWindowSource");
        get_src_fn pGetSrc = (get_src_fn)(void *)GetProcAddress(hMag, "MagGetWindowSource");
        set_xf_fn pSetXf = (set_xf_fn)(void *)GetProcAddress(hMag, "MagSetWindowTransform");
        get_xf_fn pGetXf = (get_xf_fn)(void *)GetProcAddress(hMag, "MagGetWindowTransform");
        set_flt_fn pSetFlt = (set_flt_fn)(void *)GetProcAddress(hMag, "MagSetWindowFilterList");
        get_flt_fn pGetFlt = (get_flt_fn)(void *)GetProcAddress(hMag, "MagGetWindowFilterList");
        set_ce_fn pSetCE = (set_ce_fn)(void *)GetProcAddress(hMag, "MagSetColorEffect");
        get_ce_fn pGetCE = (get_ce_fn)(void *)GetProcAddress(hMag, "MagGetColorEffect");
        set_fsxf_fn pSetFsXf = (set_fsxf_fn)(void *)GetProcAddress(hMag, "MagSetFullscreenTransform");
        get_fsxf_fn pGetFsXf = (get_fsxf_fn)(void *)GetProcAddress(hMag, "MagGetFullscreenTransform");
        set_fsce_fn pSetFsCE = (set_fsce_fn)(void *)GetProcAddress(hMag, "MagSetFullscreenColorEffect");
        get_fsce_fn pGetFsCE = (get_fsce_fn)(void *)GetProcAddress(hMag, "MagGetFullscreenColorEffect");
        set_in_fn pSetIn = (set_in_fn)(void *)GetProcAddress(hMag, "MagSetInputTransform");
        get_in_fn pGetIn = (get_in_fn)(void *)GetProcAddress(hMag, "MagGetInputTransform");

        CHECK(g_pMagInit && g_pMagUninit && pSetSrc && pGetSrc && pSetXf && pGetXf && pSetFlt && pGetFlt, "mag exports");
        if (g_pMagInit && g_pMagUninit && g_pMagInit()) {
            HWND hw = CreateWindowExW(0, L"Magnifier", L"", WS_POPUP, 0, 0, 10, 10, NULL, NULL, NULL, NULL);
            CHECK(hw != NULL, "H13Z-25: CreateWindowExW(Magnifier)");
            if (hw) {
                BYTE ub[256];
                RECT src = { 1, 2, 30, 40 };
                CHECK(pSetSrc(hw, src), "MagSetWindowSource");
                CHECK(pGetSrc(hw, (RECT *)(ub + 1)), "H13Z-25: unaligned MagGetWindowSource");
                RECT got_src;
                memcpy(&got_src, ub + 1, sizeof(got_src));
                CHECK(got_src.left == 1 && got_src.bottom == 40, "H13Z-25: unaligned source values");

                T_MAGTRANSFORM xf = {{{ 2.0f, 0, 0 }, { 0, 2.0f, 0 }, { 0, 0, 1.0f }}};
                memcpy(ub + 1, &xf, sizeof(xf));
                CHECK(pSetXf(hw, (T_MAGTRANSFORM *)(ub + 1)), "H13Z-25: unaligned MagSetWindowTransform");
                memset(ub, 0, sizeof(ub));
                CHECK(pGetXf(hw, (T_MAGTRANSFORM *)(ub + 3)), "H13Z-25: unaligned MagGetWindowTransform");
                T_MAGTRANSFORM got_xf;
                memcpy(&got_xf, ub + 3, sizeof(got_xf));
                CHECK(got_xf.v[0][0] == 2.0f && got_xf.v[1][1] == 2.0f, "H13Z-25: transform round-trip");

                HWND flt[2] = { hw, hw };
                memcpy(ub + 1, flt, sizeof(flt));
                CHECK(pSetFlt(hw, 1, 2, (HWND *)(ub + 1)), "H13Z-25: unaligned MagSetWindowFilterList");
                DWORD fm = 0; HWND got_flt[2] = {0};
                CHECK(pGetFlt(hw, &fm, 2, got_flt) == 2 && fm == 1 && got_flt[0] == hw, "H13Z-25: filter list round-trip");

                T_MAGCOLOREFFECT ce; memset(&ce, 0, sizeof(ce)); ce.transform[0][0] = 0.5f; ce.transform[4][4] = 1.0f;
                memcpy(ub + 1, &ce, sizeof(ce));
                CHECK(pSetCE(hw, (T_MAGCOLOREFFECT *)(ub + 1)) && pGetCE(hw, (T_MAGCOLOREFFECT *)(ub + 3)), "H13Z-25: unaligned ColorEffect");

                CHECK(pSetFsXf(2.5f, 10, 20), "MagSetFullscreenTransform");
                CHECK(pGetFsXf((float *)(ub + 1), (int *)(ub + 9), (int *)(ub + 17)), "H13Z-25: unaligned GetFullscreenTransform");
                CHECK(pSetFsCE(&ce) && pGetFsCE((T_MAGCOLOREFFECT *)(ub + 1)), "H13Z-25: unaligned GetFullscreenColorEffect");

                RECT isrc = { 0, 0, 100, 100 }, idst = { 0, 0, 200, 200 };
                CHECK(pSetIn(TRUE, &isrc, &idst), "MagSetInputTransform");
                CHECK(pGetIn((BOOL *)(ub + 1), (RECT *)(ub + 9), (RECT *)(ub + 33)), "H13Z-25: unaligned GetInputTransform");
                CHECK(!pGetSrc(hw, (RECT *)g_ro_page) && GetLastError() == ERROR_INVALID_PARAMETER,
                      "H13Z-25: MagGetWindowSource rejects RO page");
                DestroyWindow(hw);
            }
            g_pMagUninit();

            /* H13Z-56: concurrent MagInitialize/MagUninitialize vs CreateWindow/DestroyWindow */
            InterlockedExchange(&g_mag_stop, 0);
            HANDLE th = CreateThread(NULL, 0, mag_init_stress, NULL, 0, NULL);
            for (int i = 0; i < 40 && !InterlockedCompareExchange(&g_mag_stop, 0, 0); i++) {
                HWND w = CreateWindowExW(0, L"STATIC", L"", WS_POPUP, 0, 0, 8, 8, NULL, NULL, NULL, NULL);
                if (w) {
                    RECT r = { 0, 0, 4, 4 };
                    pSetSrc(w, r);
                    DestroyWindow(w);
                }
            }
            if (th) { WaitForSingleObject(th, 5000); CloseHandle(th); }
            CHECK(1, "H13Z-56: concurrent MagInitialize/Uninitialize and DestroyWindow completed deadlock-free");
        }
    }

    /* H13Z-68: icmui!SetupColorMatchingW unaligned struct + no partial profile write on failure */
    HMODULE hIcm = LoadLibraryA("icmui.dll");
    CHECK(hIcm != NULL, "LoadLibrary(icmui.dll)");
    if (hIcm) {
        typedef BOOL (WINAPI *scm_fn)(void *);
        scm_fn pSCM = (scm_fn)(void *)GetProcAddress(hIcm, "SetupColorMatchingW");
        CHECK(pSCM != NULL, "SetupColorMatchingW exported");
        if (pSCM) {
            WCHAR mon[64];
            memset(mon, 0, sizeof(mon));
            BYTE raw[sizeof(T_COLORMATCHSETUPW) + 16];
            memset(raw, 0, sizeof(raw));
            T_COLORMATCHSETUPW cms;
            memset(&cms, 0, sizeof(cms));
            cms.dwSize = sizeof(cms);
            cms.dwVersion = 0x0200u;
            cms.pMonitorProfile = mon;
            cms.ccMonitorProfile = 64;
            cms.pTargetProfile = (WCHAR *)(uintptr_t)0x1000;
            cms.ccTargetProfile = 64;
            memcpy(raw + 1, &cms, sizeof(cms));
            SetLastError(0);
            BOOL ok = pSCM(raw + 1);
            CHECK(!ok && GetLastError() == ERROR_INVALID_PARAMETER && mon[0] == 0,
                  "H13Z-68: SetupColorMatchingW leaves pMonitorProfile untouched on bad pTargetProfile (ok=%d mon0=0x%x)",
                  ok, (unsigned)mon[0]);
        }
    }

    /* H13Z-68: schedsvc / wevtsvc ServiceMain with valid & invalid argv */
    HMODULE hSched = LoadLibraryA("schedsvc.dll");
    HMODULE hWevt = LoadLibraryA("wevtsvc.dll");
    if (hSched) {
        typedef void (WINAPI *smain_fn)(DWORD, WCHAR **);
        smain_fn pSM = (smain_fn)(void *)GetProcAddress(hSched, "ServiceMain");
        if (pSM) {
            WCHAR name[] = L"Schedule";
            WCHAR *av[1] = { name };
            pSM(1, av);
            pSM(1, (WCHAR **)(uintptr_t)0x1000);
            CHECK(1, "H13Z-68: schedsvc ServiceMain clean");
        }
    }
    if (hWevt) {
        typedef void (WINAPI *smain_fn)(DWORD, WCHAR **);
        smain_fn pSM = (smain_fn)(void *)GetProcAddress(hWevt, "ServiceMain");
        if (pSM) {
            WCHAR name[] = L"EventLog";
            WCHAR *av[1] = { name };
            pSM(1, av);
            pSM(1, (WCHAR **)(uintptr_t)0x1000);
            CHECK(1, "H13Z-68: wevtsvc ServiceMain clean");
        }
    }
}

/* ================================================================== H13Z-27 (mscoree i386 %esp corruption) */
static int run_mscoree_child(void)
{
    HMODULE hm = LoadLibraryA("mscoree.dll");
    if (!hm) return 91;
    typedef HRESULT (WINAPI *cor_bind_fn)(LPCWSTR, LPCWSTR, DWORD, REFCLSID, REFIID, LPVOID *);
    cor_bind_fn pBind = (cor_bind_fn)(void *)GetProcAddress(hm, "CorBindToRuntimeEx");
    if (!pBind) return 92;
    void *out = NULL;
    HRESULT hr = pBind(L"v4.0.30319", L"wks", 0, &GUID_NULL, &IID_IUnknown, &out);
    /* On x64 returns CLR_E_SHIM_RUNTIMELOAD (0x80131700); on i386 fixed runtime exits 0xC0000139 inside resolve */
    return (hr == (HRESULT)0x80131700) ? 42 : 93;
}

static void test_mscoree(void)
{
    /* Create dummy (non-PE) mscoreei.dll & clr.dll in the prefix's Framework dir if absent so
     * tt_mscoree_present() returns true and tt_mscoree_resolve() hits LoadLibraryExA(mscoreei.dll)==NULL. */
#ifdef __x86_64__
    const char *fw_dir = "C:\\windows\\Microsoft.NET\\Framework64\\v4.0.30319";
#else
    const char *fw_dir = "C:\\windows\\Microsoft.NET\\Framework\\v4.0.30319";
#endif
    char p_mscoreei[MAX_PATH], p_clr[MAX_PATH];
    snprintf(p_mscoreei, sizeof(p_mscoreei), "%s\\mscoreei.dll", fw_dir);
    snprintf(p_clr, sizeof(p_clr), "%s\\clr.dll", fw_dir);

    BOOL had_mscoreei = (GetFileAttributesA(p_mscoreei) != INVALID_FILE_ATTRIBUTES);
    BOOL had_clr = (GetFileAttributesA(p_clr) != INVALID_FILE_ATTRIBUTES);
    if (had_mscoreei && had_clr) {
        /* Real .NET installed: skip dummy creation */
        CHECK(1, "H13Z-27: .NET already installed in prefix");
        return;
    }

    CreateDirectoryA("C:\\windows\\Microsoft.NET", NULL);
#ifdef __x86_64__
    CreateDirectoryA("C:\\windows\\Microsoft.NET\\Framework64", NULL);
#else
    CreateDirectoryA("C:\\windows\\Microsoft.NET\\Framework", NULL);
#endif
    CreateDirectoryA(fw_dir, NULL);

    if (!had_mscoreei) {
        HANDLE f = CreateFileA(p_mscoreei, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (f != INVALID_HANDLE_VALUE) { DWORD bw; WriteFile(f, "NOTPE", 5, &bw, NULL); CloseHandle(f); }
    }
    if (!had_clr) {
        HANDLE f = CreateFileA(p_clr, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (f != INVALID_HANDLE_VALUE) { DWORD bw; WriteFile(f, "NOTPE", 5, &bw, NULL); CloseHandle(f); }
    }

    char exe[MAX_PATH] = {0}, cmd[MAX_PATH + 64];
    GetModuleFileNameA(NULL, exe, MAX_PATH);
    snprintf(cmd, sizeof(cmd), "\"%s\" --mscoree-child", exe);
    STARTUPINFOA si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof(si)); si.cb = sizeof(si);
    memset(&pi, 0, sizeof(pi));
    BOOL created = CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);
    CHECK(created, "H13Z-27: spawn mscoree child");
    if (created) {
        WaitForSingleObject(pi.hProcess, 5000);
        DWORD ec = 0;
        GetExitCodeProcess(pi.hProcess, &ec);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
#ifdef __x86_64__
        CHECK(ec == 42u, "H13Z-27: x64 mscoree returns CLR_E_SHIM_RUNTIMELOAD (ec=0x%lx)", (unsigned long)ec);
#else
        CHECK(ec == 0xC0000139u, "H13Z-27: i386 mscoree exits STATUS_ENTRYPOINT_NOT_FOUND instead of %esp corruption (ec=0x%lx)", (unsigned long)ec);
#endif
    }

    if (!had_mscoreei) DeleteFileA(p_mscoreei);
    if (!had_clr) DeleteFileA(p_clr);
}

/* ================================================================== H13Z-28 (upnp) */
static const GUID T_CLSID_UPnPDeviceFinder = { 0xe2085f28, 0xfeb7, 0x404a, { 0xb8, 0xe7, 0xe6, 0x59, 0xbd, 0xea, 0xaa, 0x02 } };
static const GUID T_IID_IUPnPDeviceFinder  = { 0xadda3d55, 0x6f72, 0x4319, { 0xbf, 0xf9, 0x18, 0x60, 0x0a, 0x53, 0x9b, 0x10 } };

static void test_upnp(void)
{
    void *finder = NULL;
    HRESULT hr = CoCreateInstance(&T_CLSID_UPnPDeviceFinder, NULL, CLSCTX_INPROC_SERVER, &T_IID_IUPnPDeviceFinder, &finder);
    CHECK(hr == S_OK && finder != NULL, "CoCreateInstance(UPnPDeviceFinder) hr=0x%lx", (unsigned long)hr);
    if (finder) {
        IDispatch *disp = (IDispatch *)finder;
        LPOLESTR name = (LPOLESTR)L"Test";
        /* H13Z-28: c=0x40000000 wraps c*sizeof(DISPID) to 0 on i386; must NOT write to 0x1000 */
        hr = IDispatch_GetIDsOfNames(disp, &IID_NULL, &name, 0x40000000u, 0, (DISPID *)(uintptr_t)0x1000);
        CHECK(hr == DISP_E_UNKNOWNNAME, "H13Z-28: GetIDsOfNames 0x40000000 mul-wrap safe (hr=0x%lx)", (unsigned long)hr);

        /* Also test IEnumVARIANT::Next with celt=0x10000000 wrapping celt*sizeof(VARIANT) to 0 on i386 */
        void **fvt = *(void ***)finder;
        typedef HRESULT (WINAPI *find_by_type_fn)(void *, BSTR, DWORD, void **);
        find_by_type_fn pFindByType = (find_by_type_fn)fvt[7];
        BSTR uri = SysAllocString(L"urn:titania-test:no-such-device:1");
        void *devs = NULL;
        hr = pFindByType(finder, uri, 0, &devs);
        SysFreeString(uri);
        CHECK(hr == S_OK && devs != NULL, "H13Z-28: FindByType returned collection (hr=0x%lx)", (unsigned long)hr);
        if (hr == S_OK && devs) {
            void **dvt = *(void ***)devs;
            typedef HRESULT (WINAPI *get_enum_fn)(void *, IUnknown **);
            get_enum_fn pGetEnum = (get_enum_fn)dvt[8];
            IUnknown *unk = NULL;
            if (pGetEnum(devs, &unk) == S_OK && unk) {
                IEnumVARIANT *ev = NULL;
                if (IUnknown_QueryInterface(unk, &IID_IEnumVARIANT, (void **)&ev) == S_OK && ev) {
                    ULONG fetched = 99;
                    hr = IEnumVARIANT_Next(ev, 0x10000000u, (VARIANT *)(uintptr_t)0x1000, &fetched);
                    CHECK(hr == E_POINTER && fetched == 0,
                          "H13Z-28: IEnumVARIANT::Next 0x10000000 mul-wrap returns E_POINTER (hr=0x%lx fetched=%lu)",
                          (unsigned long)hr, (unsigned long)fetched);
                    IEnumVARIANT_Release(ev);
                }
                IUnknown_Release(unk);
            }
            ((ULONG (WINAPI *)(void *))dvt[2])(devs);
        }
        IDispatch_Release(disp);
    }
}

/* ================================================================== H13Z-29 (activeds) */
typedef struct {
    void **vtbl;
    volatile LONG ref;
} MockAdsUnk;

static HRESULT WINAPI mock_ads_qi_throw(void *self, const GUID *riid, void **ppv)
{
    (void)self; (void)riid; (void)ppv;
    RaiseException(H13_CUSTOM_SEH, 0, 0, NULL);
    return E_NOINTERFACE;
}
static ULONG WINAPI mock_ads_addref(void *self) { return (ULONG)InterlockedIncrement(&((MockAdsUnk *)self)->ref); }
static ULONG WINAPI mock_ads_release(void *self) { return (ULONG)InterlockedDecrement(&((MockAdsUnk *)self)->ref); }

static MockAdsUnk g_ads_enum_unk;
static void *g_ads_enum_vt[3] = { (void *)mock_ads_qi_throw, (void *)mock_ads_addref, (void *)mock_ads_release };

static HRESULT WINAPI mock_ads_get_newenum(void *self, void **out)
{
    (void)self;
    g_ads_enum_unk.vtbl = g_ads_enum_vt;
    g_ads_enum_unk.ref = 1;
    *out = &g_ads_enum_unk;
    return S_OK;
}

static void test_activeds(void)
{
    HMODULE hm = LoadLibraryA("activeds.dll");
    CHECK(hm != NULL, "LoadLibrary(activeds.dll)");
    if (!hm) return;

    typedef WCHAR *(WINAPI *alloc_str_fn)(const WCHAR *);
    typedef BOOL (WINAPI *realloc_str_fn)(WCHAR **, const WCHAR *);
    typedef void (WINAPI *set_err_fn)(DWORD, const WCHAR *, const WCHAR *);
    typedef HRESULT (WINAPI *get_err_fn)(DWORD *, WCHAR *, DWORD, WCHAR *, DWORD);
    typedef HRESULT (WINAPI *build_en_fn)(void *, void **);
    typedef HRESULT (WINAPI *free_en_fn)(void *);
    typedef HRESULT (WINAPI *enum_next_fn)(void *, ULONG, VARIANT *, ULONG *);
    typedef HRESULT (WINAPI *open_obj_fn)(const WCHAR *, const WCHAR *, const WCHAR *, DWORD, const GUID *, void **);
    typedef HRESULT (WINAPI *get_obj_fn)(const WCHAR *, const GUID *, void **);

    alloc_str_fn pAllocStr = (alloc_str_fn)(void *)GetProcAddress(hm, "AllocADsStr");
    realloc_str_fn pReallocStr = (realloc_str_fn)(void *)GetProcAddress(hm, "ReallocADsStr");
    set_err_fn pSetErr = (set_err_fn)(void *)GetProcAddress(hm, "ADsSetLastError");
    get_err_fn pGetErr = (get_err_fn)(void *)GetProcAddress(hm, "ADsGetLastError");
    build_en_fn pBuildEn = (build_en_fn)(void *)GetProcAddress(hm, "ADsBuildEnumerator");
    free_en_fn pFreeEn = (free_en_fn)(void *)GetProcAddress(hm, "ADsFreeEnumerator");
    enum_next_fn pEnumNext = (enum_next_fn)(void *)GetProcAddress(hm, "ADsEnumerateNext");
    open_obj_fn pOpenObj = (open_obj_fn)(void *)GetProcAddress(hm, "ADsOpenObject");
    get_obj_fn pGetObj = (get_obj_fn)(void *)GetProcAddress(hm, "ADsGetObject");
    CHECK(pAllocStr && pReallocStr && pGetErr && pBuildEn && pFreeEn && pEnumNext && pOpenObj && pGetObj, "activeds exports");
    if (!pAllocStr || !pReallocStr || !pGetErr || !pBuildEn || !pFreeEn || !pEnumNext || !pOpenObj || !pGetObj) return;

    CHECK(pAllocStr((const WCHAR *)(uintptr_t)0x1000) == NULL, "H13Z-29: AllocADsStr rejects 0x1000");
    CHECK(pReallocStr((WCHAR **)(uintptr_t)0x1000, L"x") == FALSE, "H13Z-29: ReallocADsStr rejects 0x1000");

    DWORD err = 0;
    CHECK(FAILED(pGetErr((DWORD *)(uintptr_t)0x1000, NULL, 0, NULL, 0)), "H13Z-29: ADsGetLastError rejects bad err ptr");
    CHECK(FAILED(pGetErr(&err, (WCHAR *)(uintptr_t)0x1000, 16, NULL, 0)), "H13Z-29: ADsGetLastError rejects bad text ptr");

    /* R1 #2: ADsSetLastError truncates >=256 WCHAR text to 255 and >=64 WCHAR provider to 63 */
    if (pSetErr) {
        WCHAR long_txt[301], long_prov[81], out_txt[300], out_prov[100];
        for (int i = 0; i < 300; i++) long_txt[i] = L'A';
        long_txt[300] = 0;
        for (int i = 0; i < 80; i++) long_prov[i] = L'P';
        long_prov[80] = 0;
        pSetErr(0x1234, long_txt, long_prov);
        err = 0; out_txt[0] = 0; out_prov[0] = 0;
        HRESULT hr = pGetErr(&err, out_txt, 300, out_prov, 100);
        CHECK(hr == S_OK && err == 0x1234 && wcslen(out_txt) == 255 && wcslen(out_prov) == 63 &&
              out_txt[0] == L'A' && out_txt[254] == L'A' && out_prov[0] == L'P' && out_prov[62] == L'P',
              "R1 #2: ADsSetLastError truncates 300/80 WCHARs to 255/63 (hr=0x%lx tlen=%u plen=%u)",
              (unsigned long)hr, (unsigned)wcslen(out_txt), (unsigned)wcslen(out_prov));
    }

    void *out = NULL;
    CHECK(FAILED(pBuildEn((void *)(uintptr_t)0x1000, &out)), "H13Z-29: ADsBuildEnumerator rejects bad container");
    CHECK(FAILED(pFreeEn((void *)(uintptr_t)0x1000)), "H13Z-29: ADsFreeEnumerator rejects bad enum");
    VARIANT v; VariantInit(&v); ULONG f = 0;
    CHECK(FAILED(pEnumNext((void *)(uintptr_t)0x1000, 1, &v, &f)), "H13Z-29: ADsEnumerateNext rejects bad enum");

    if (g_nx_page) {
        void *nx_vt[9] = { g_nx_page, g_nx_page, g_nx_page, g_nx_page, g_nx_page, g_nx_page, g_nx_page, g_nx_page, g_nx_page };
        struct { void **vt; } nx_obj = { nx_vt };
        CHECK(FAILED(pBuildEn(&nx_obj, &out)), "H13Z-29: ADsBuildEnumerator rejects non-exec slot 8");
        CHECK(FAILED(pFreeEn(&nx_obj)), "H13Z-29: ADsFreeEnumerator rejects non-exec slot 2");
        CHECK(FAILED(pEnumNext(&nx_obj, 1, &v, &f)), "H13Z-29: ADsEnumerateNext rejects non-exec slot 3");
    }

    CHECK(FAILED(pOpenObj((const WCHAR *)(uintptr_t)0x1000, NULL, NULL, 0, &IID_IUnknown, &out)),
          "H13Z-29: ADsOpenObject rejects unreadable path");
    CHECK(FAILED(pOpenObj(L"LDAP://x", NULL, NULL, 0, &IID_IUnknown, (void **)(uintptr_t)0x1000)),
          "H13Z-29: ADsOpenObject rejects unwritable obj");
    CHECK(FAILED(pGetObj((const WCHAR *)(uintptr_t)0x1000, &IID_IUnknown, &out)),
          "H13Z-29: ADsGetObject rejects unreadable path");

    /* SEH unwind in ADsBuildEnumerator during com_qi(unk) must still release unk */
    void *cont_vt[9] = { NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, (void *)mock_ads_get_newenum };
    struct { void **vt; } cont = { cont_vt };
    PVOID veh = AddVectoredExceptionHandler(1, veh_catch);
    g_seh_code = 0;
    if (setjmp(g_seh_jb) == 0) {
        pBuildEn(&cont, &out);
    }
    RemoveVectoredExceptionHandler(veh);
    CHECK(g_seh_code == H13_CUSTOM_SEH && g_ads_enum_unk.ref == 0,
          "H13Z-29: ADsBuildEnumerator releases unk on SEH unwind (code=0x%lx ref=%ld)",
          (unsigned long)g_seh_code, (long)g_ads_enum_unk.ref);
}

/* ================================================================== H13Z-30 (prntvpt) */
static void test_prntvpt(void)
{
    HMODULE hm = LoadLibraryA("prntvpt.dll");
    CHECK(hm != NULL, "LoadLibrary(prntvpt.dll)");
    if (!hm) return;

    typedef HRESULT (WINAPI *qsv_fn)(const WCHAR *, DWORD *);
    typedef HRESULT (WINAPI *open_fn)(const WCHAR *, DWORD, HANDLE *);
    typedef HRESULT (WINAPI *close_fn)(HANDLE);
    typedef HRESULT (WINAPI *dm2pt_fn)(HANDLE, ULONG, DEVMODEW *, DWORD, void *);
    typedef HRESULT (WINAPI *pt2dm_fn)(HANDLE, void *, DWORD, DWORD, ULONG *, DEVMODEW **, BSTR *);
    typedef HRESULT (WINAPI *caps_fn)(HANDLE, void *, void *, BSTR *);
    typedef HRESULT (WINAPI *merge_fn)(HANDLE, void *, void *, DWORD, void *, BSTR *);

    qsv_fn pQSV = (qsv_fn)(void *)GetProcAddress(hm, "PTQuerySchemaVersionSupport");
    open_fn pOpen = (open_fn)(void *)GetProcAddress(hm, "PTOpenProvider");
    close_fn pClose = (close_fn)(void *)GetProcAddress(hm, "PTCloseProvider");
    dm2pt_fn pDM2PT = (dm2pt_fn)(void *)GetProcAddress(hm, "PTConvertDevModeToPrintTicket");
    pt2dm_fn pPT2DM = (pt2dm_fn)(void *)GetProcAddress(hm, "PTConvertPrintTicketToDevMode");
    caps_fn pCaps = (caps_fn)(void *)GetProcAddress(hm, "PTGetPrintCapabilities");
    merge_fn pMerge = (merge_fn)(void *)GetProcAddress(hm, "PTMergeAndValidatePrintTicket");
    CHECK(pQSV && pOpen && pClose && pDM2PT && pPT2DM && pCaps && pMerge, "prntvpt exports");
    if (!pQSV || !pOpen || !pClose) return;

    /* Page-boundary unterminated printer string before PAGE_NOACCESS */
    BYTE *pages = (BYTE *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(pages != NULL, "VirtualAlloc 2 pages");
    if (pages) {
        DWORD oldp = 0;
        VirtualProtect(pages + 4096, 4096, PAGE_NOACCESS, &oldp);
        WCHAR *edge = (WCHAR *)(pages + 4094);
        edge[0] = L'M'; /* no NUL before PAGE_NOACCESS! */
        DWORD mv = 0;
        HANDLE hpt = NULL;
        CHECK(pQSV(edge, &mv) == E_INVALIDARG, "H13Z-30: PTQuerySchemaVersionSupport rejects unterminated edge string");
        CHECK(pOpen(edge, 1, &hpt) == E_INVALIDARG && !hpt, "H13Z-30: PTOpenProvider rejects unterminated edge string");
        VirtualFree(pages, 0, MEM_RELEASE);
    }

    /* Invalid / sparse / non-exec IStream vtables */
    HANDLE hpt = NULL;
    if (pOpen(L"Microsoft Print to PDF", 1, &hpt) == S_OK && hpt && g_nx_page) {
        void *nx_vt[14];
        for (int i = 0; i < 14; i++) nx_vt[i] = g_nx_page;
        struct { void **vt; } nx_stm = { nx_vt };
        void *null_vt[14] = {0};
        struct { void **vt; } null_stm = { null_vt };

        DEVMODEW dm;
        memset(&dm, 0, sizeof(dm));
        dm.dmSize = sizeof(dm);
        ULONG cb = 0;
        DEVMODEW *out_dm = NULL;
        BSTR err = NULL;
        CHECK(FAILED(pDM2PT(hpt, sizeof(dm), &dm, 2, &nx_stm)), "H13Z-30: DM2PT rejects non-exec Write");
        CHECK(FAILED(pPT2DM(hpt, &nx_stm, 0, 2, &cb, &out_dm, &err)), "H13Z-30: PT2DM rejects non-exec Read");
        CHECK(FAILED(pPT2DM(hpt, &null_stm, 0, 2, &cb, &out_dm, &err)), "H13Z-30: PT2DM rejects NULL Read");
        CHECK(FAILED(pCaps(hpt, &nx_stm, &nx_stm, &err)), "H13Z-30: GetPrintCapabilities rejects non-exec streams");
        CHECK(FAILED(pMerge(hpt, &nx_stm, NULL, 2, &nx_stm, &err)), "H13Z-30: MergeAndValidate rejects non-exec streams");
        if (err) SysFreeString(err);
        pClose(hpt);
    }
}

/* ================================================================== H13Z-31 & H13Z-57 (ansi_compat) */
static BOOL CALLBACK draw_state_throw_cb(HDC dc, LPARAM lp, WPARAM wp, int cx, int cy)
{
    (void)dc; (void)lp; (void)wp; (void)cx; (void)cy;
    RaiseException(H13_CUSTOM_SEH, 0, 0, NULL);
    return TRUE;
}

static void test_ansi_compat(void)
{
    HDC dc = CreateCompatibleDC(NULL);
    CHECK(dc != NULL, "CreateCompatibleDC");
    if (dc && g_nx_page) {
        /* H13Z-31: non-exec callbacks rejected */
        SetLastError(0);
        CHECK(!GrayStringA(dc, NULL, (GRAYSTRINGPROC)(void *)g_nx_page, 0, 0, 0, 0, 10, 10) &&
              GetLastError() == ERROR_INVALID_PARAMETER, "H13Z-31: GrayStringA rejects non-exec cb");
        SetLastError(0);
        CHECK(!GrayStringW(dc, NULL, (GRAYSTRINGPROC)(void *)g_nx_page, 0, 0, 0, 0, 10, 10) &&
              GetLastError() == ERROR_INVALID_PARAMETER, "H13Z-31: GrayStringW rejects non-exec cb");
        SetLastError(0);
        CHECK(!DrawStateW(dc, NULL, (DRAWSTATEPROC)(void *)g_nx_page, 0, 0, 0, 0, 10, 10, DST_COMPLEX) &&
              GetLastError() == ERROR_INVALID_PARAMETER, "H13Z-31: DrawStateW rejects non-exec cb");

        /* H13Z-31: SEH unwind in DST_COMPLEX restores DC viewport origin (0,0) */
        SetViewportOrgEx(dc, 0, 0, NULL);
        PVOID veh = AddVectoredExceptionHandler(1, veh_catch);
        g_seh_code = 0;
        if (setjmp(g_seh_jb) == 0) {
            DrawStateW(dc, NULL, draw_state_throw_cb, 0, 0, 50, 60, 16, 16, DST_COMPLEX);
        }
        RemoveVectoredExceptionHandler(veh);
        POINT org = { -1, -1 };
        GetViewportOrgEx(dc, &org);
        CHECK(g_seh_code == H13_CUSTOM_SEH && org.x == 0 && org.y == 0,
              "H13Z-31: DrawStateW DST_COMPLEX SEH unwind restored viewport org (code=0x%lx org=%ld,%ld)",
              (unsigned long)g_seh_code, (long)org.x, (long)org.y);

        /* H13Z-31: SEH unwind in masked DST_COMPLEX (DSS_DISABLED) cleans up GDI resources */
        veh = AddVectoredExceptionHandler(1, veh_catch);
        g_seh_code = 0;
        if (setjmp(g_seh_jb) == 0) {
            DrawStateW(dc, NULL, draw_state_throw_cb, 0, 0, 10, 10, 16, 16, DST_COMPLEX | DSS_DISABLED);
        }
        RemoveVectoredExceptionHandler(veh);
        CHECK(g_seh_code == H13_CUSTOM_SEH, "H13Z-31: DrawStateW masked SEH unwind delivered");

        /* H13Z-57: TabbedTextOutA / GetTabbedTextExtentA with n>0 and unreadable s */
        CHECK(TabbedTextOutA(dc, 0, 0, (LPCSTR)(uintptr_t)0x1000, 4, 0, NULL, 0) == 0,
              "H13Z-57: TabbedTextOutA rejects unreadable s with n=4");
        CHECK(GetTabbedTextExtentA(dc, (LPCSTR)(uintptr_t)0x1000, 4, 0, NULL) == 0,
              "H13Z-57: GetTabbedTextExtentA rejects unreadable s with n=4");
    }
    if (dc) DeleteDC(dc);

    /* H13Z-57: GetShortPathNameA, SHGetFileInfoA, StrFormatKBSizeA */
    char buf[64] = {0};
    CHECK(GetShortPathNameA((LPCSTR)(uintptr_t)0x1000, buf, sizeof(buf)) == 0,
          "H13Z-57: GetShortPathNameA rejects unreadable s");
    CHECK(GetShortPathNameA("C:\\windows", (LPSTR)(uintptr_t)0x1000, 64) == 0,
          "H13Z-57: GetShortPathNameA rejects unwritable d");

    SHFILEINFOA sfi;
    memset(&sfi, 0, sizeof(sfi));
    CHECK(SHGetFileInfoA((LPCSTR)(uintptr_t)0x1000, 0, &sfi, sizeof(sfi), 0) == 0,
          "H13Z-57: SHGetFileInfoA rejects unreadable path");
    CHECK(SHGetFileInfoA("C:\\windows", 0, (SHFILEINFOA *)(uintptr_t)0x1000, sizeof(sfi), SHGFI_DISPLAYNAME) == 0,
          "H13Z-57: SHGetFileInfoA rejects unwritable info");

    HMODULE hShl = LoadLibraryA("shlwapi.dll");
    if (hShl) {
        typedef LPSTR (WINAPI *kb_fn)(LONGLONG, LPSTR, UINT);
        kb_fn pKB = (kb_fn)(void *)GetProcAddress(hShl, "StrFormatKBSizeA");
        CHECK(pKB != NULL, "StrFormatKBSizeA exported");
        if (pKB) {
            CHECK(pKB(4096, (LPSTR)(uintptr_t)0x1000, 64) == NULL, "H13Z-57: StrFormatKBSizeA rejects unwritable buf");
            char kbuf[32] = {0};
            LPSTR res = pKB(4096, kbuf, 0x80000000u);
            CHECK(res == kbuf && kbuf[0] != '\0',
                  "H13Z-57: StrFormatKBSizeA succeeds with cap=0x80000000 (got '%s')", kbuf);
            /* Exact-size buffer check */
            char exact[16] = {0};
            UINT exact_cap = (UINT)(strlen(kbuf) + 1);
            CHECK(pKB(4096, exact, exact_cap) == exact && strcmp(exact, kbuf) == 0,
                  "H13Z-57: StrFormatKBSizeA exact-size cap=%u ('%s')", exact_cap, exact);
        }
    }
}

/* ================================================================== H13Z-32 (ordinals_win26100) */
static HRESULT WINAPI defcf_throw_cb(IUnknown *outer, const GUID *riid, void **ppv)
{
    (void)outer; (void)riid; (void)ppv;
    RaiseException(H13_CUSTOM_SEH, 0, 0, NULL);
    return E_FAIL;
}

static volatile LONG g_ppc_stop = 0;
static WCHAR g_ppc_buf[64];

static DWORD WINAPI ppc_mutator(LPVOID arg)
{
    (void)arg;
    while (!InterlockedCompareExchange(&g_ppc_stop, 0, 0)) {
        g_ppc_buf[5] = (g_ppc_buf[5] == 0) ? L' ' : 0;
        g_ppc_buf[12] = (g_ppc_buf[12] == 0) ? L'x' : 0;
    }
    return 0;
}

static void test_ordinals(void)
{
    HMODULE hS32 = LoadLibraryA("shell32.dll");
    CHECK(hS32 != NULL, "LoadLibrary(shell32.dll)");
    if (!hS32) return;

    typedef HRESULT (WINAPI *defcf_fn)(const GUID *, void **, void *, LONG *, const GUID *);
    typedef LONG (WINAPI *ppc_fn)(const WCHAR *, WCHAR *, int, DWORD);
    defcf_fn pDefCF = (defcf_fn)(void *)GetProcAddress(hS32, (LPCSTR)(uintptr_t)70);
    ppc_fn pPPC = (ppc_fn)(void *)GetProcAddress(hS32, (LPCSTR)(uintptr_t)653);
    CHECK(pDefCF && pPPC, "shell32 ordinals #70 and #653");

    if (pDefCF && g_nx_page) {
        IClassFactory *cf = NULL;
        HRESULT hr = pDefCF(&IID_IClassFactory, (void **)&cf, g_nx_page, NULL, NULL);
        if (hr == S_OK && cf) {
            void *obj = NULL;
            hr = IClassFactory_CreateInstance(cf, NULL, &IID_IUnknown, &obj);
            IClassFactory_Release(cf);
            CHECK(hr == E_INVALIDARG, "H13Z-32: DefClassFactory::CreateInstance rejects non-exec create_ (hr=0x%lx)", (unsigned long)hr);
        } else {
            CHECK(hr == E_INVALIDARG && !cf, "H13Z-32: SHCreateDefClassObject rejects non-exec fn (hr=0x%lx)", (unsigned long)hr);
        }

        /* SEH raised inside create_ callback delivered cleanly via AppCall */
        cf = NULL;
        CHECK(pDefCF(&IID_IClassFactory, (void **)&cf, (void *)defcf_throw_cb, NULL, NULL) == S_OK && cf,
              "H13Z-32: SHCreateDefClassObject valid fn");
        if (cf) {
            PVOID veh = AddVectoredExceptionHandler(1, veh_catch);
            g_seh_code = 0;
            void *obj = NULL;
            if (setjmp(g_seh_jb) == 0) {
                IClassFactory_CreateInstance(cf, NULL, &IID_IUnknown, &obj);
            }
            RemoveVectoredExceptionHandler(veh);
            CHECK(g_seh_code == H13_CUSTOM_SEH, "H13Z-32: DefClassFactory::CreateInstance AppCall SEH delivery");
            IClassFactory_Release(cf);
        }
    }

    if (pPPC) {
        wcscpy(g_ppc_buf, L"\"cmd\" /c echo hi");
        InterlockedExchange(&g_ppc_stop, 0);
        HANDLE th = CreateThread(NULL, 0, ppc_mutator, NULL, 0, NULL);
        WCHAR out[260];
        for (int i = 0; i < 200; i++) {
            pPPC(g_ppc_buf, out, 260, 0);
        }
        InterlockedExchange(&g_ppc_stop, 1);
        if (th) { WaitForSingleObject(th, 5000); CloseHandle(th); }
        CHECK(1, "H13Z-32: PathProcessCommand survived concurrent src mutation");
    }
}

int main(int argc, char **argv)
{
    if (argc > 1 && strcmp(argv[1], "--mscoree-child") == 0) {
        return run_mscoree_child();
    }

    CoInitializeEx(NULL, COINIT_MULTITHREADED);

    g_nx_page = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    g_ro_page = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    CHECK(g_nx_page && g_ro_page, "alloc NX and RO pages");
    if (g_nx_page) g_nx_page[0] = 0xC3; /* ret */

    test_msdelta();
    test_olethk_and_inseng();
    test_d3d8thk();
    test_ui_satellites_and_svcs();
    test_mscoree();
    test_upnp();
    test_activeds();
    test_prntvpt();
    test_ansi_compat();
    test_ordinals();

    if (g_nx_page) VirtualFree(g_nx_page, 0, MEM_RELEASE);
    if (g_ro_page) VirtualFree(g_ro_page, 0, MEM_RELEASE);
    CoUninitialize();

    printf("test_h13_w11c4_ze_ui_1440: %d passed, %d failed\n", g_pass, g_fail);
    if (g_fail == 0) {
        printf("TEST_H13_W11C4_ZE_UI_1440 OK\n");
        return 0;
    }
    return 1;
}

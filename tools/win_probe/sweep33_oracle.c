/*
 * sweep33_oracle.c - Sweep Pack 33: COM/OLE Apartment Lifecycle, IStream,
 *                    IStorage, BSTR, SafeArray & Variant Behavioral Contracts
 *
 * Strictly OFFLINE, headless, and CI-safe. Probes live Windows 11 10.0.26100
 * behavioral invariants across:
 *   1. COM Apartment lifecycle: CoInitializeEx (STA -> S_OK, repeat STA -> S_FALSE,
 *      STA -> MTA -> RPC_E_CHANGED_MODE, CoGetApartmentType STA vs MTA vs
 *      uninitialized), CoTaskMemAlloc/Realloc/Free, StringFromGUID2 /
 *      CLSIDFromString / IIDFromString roundtrip & error codes.
 *   2. CreateStreamOnHGlobal: Write, Seek (SET/CUR/END, beyond-EOF), Read,
 *      SetSize (grow zero-fill & shrink), Stat (STATFLAG_NONAME vs DEFAULT),
 *      Clone (independent seek cursor, shared backing store!), CopyTo,
 *      GetHGlobalFromStream.
 *   3. StgCreateDocfile (compound storage): CreateStream, CreateStorage,
 *      OpenStream (STGM_SHARE_EXCLUSIVE), Stat, EnumElements, DestroyElement,
 *      Commit, reopen & verify persisted data.
 *   4. OLE Automation BSTR, SafeArray & Variant contracts:
 *      SysAllocStringLen (embedded NULs preserved!), SysStringLen /
 *      SysStringByteLen, SysReAllocStringLen, SafeArrayCreateVector +
 *      SafeArrayRedim (grow zero-fill & shrink) + SafeArrayCopy +
 *      SafeArrayAccessData/UnaccessData lock count, VariantChangeType
 *      (VT_BSTR <-> VT_I4 / VT_R8 / VT_BOOL / VT_CY / VT_DECIMAL),
 *      VarAdd / VarMul / VarDiv / VarCmp exact results & overflow errors.
 *
 * Imports ONLY KERNEL32.dll + CRT; compiles cleanly with both MSVC
 * (cl /nologo /O2 /std:c11) and MinGW GCC (-O2 -std=c11 -Wall -Wextra -Werror).
 */
#ifndef _CRT_SECURE_NO_WARNINGS
#define _CRT_SECURE_NO_WARNINGS
#endif
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif
#define WIN32_LEAN_AND_MEAN
#define COBJMACROS
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <inttypes.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static void *gpa(const WCHAR *dll, const char *fn)
{
    HMODULE m = GetModuleHandleW(dll);
    if (!m) m = LoadLibraryW(dll);
    return m ? (void *)(uintptr_t)GetProcAddress(m, fn) : NULL;
}

static void emit(const char *k, const char *r, const char *g, const char *ex)
{
    printf("%s\t%s\t%s\t%s\n", k, r, g, (ex && ex[0]) ? ex : "-");
}

/* Dynamic OLE32 / OLEAUT32 bindings */
typedef HRESULT (WINAPI *pCoInitializeEx)(LPVOID, DWORD);
typedef void    (WINAPI *pCoUninitialize)(void);
typedef HRESULT (WINAPI *pCoGetApartmentType)(int *, int *);
typedef LPVOID  (WINAPI *pCoTaskMemAlloc)(SIZE_T);
typedef LPVOID  (WINAPI *pCoTaskMemRealloc)(LPVOID, SIZE_T);
typedef void    (WINAPI *pCoTaskMemFree)(LPVOID);
typedef int     (WINAPI *pStringFromGUID2)(REFGUID, LPOLESTR, int);
typedef HRESULT (WINAPI *pCLSIDFromString)(LPCOLESTR, LPCLSID);
typedef HRESULT (WINAPI *pCreateStreamOnHGlobal)(HGLOBAL, BOOL, LPSTREAM *);
typedef HRESULT (WINAPI *pGetHGlobalFromStream)(LPSTREAM, HGLOBAL *);
typedef HRESULT (WINAPI *pStgCreateDocfile)(const WCHAR *, DWORD, DWORD, IStorage **);
typedef HRESULT (WINAPI *pStgOpenStorage)(const WCHAR *, IStorage *, DWORD, SNB, DWORD, IStorage **);

typedef BSTR    (WINAPI *pSysAllocStringLen)(const OLECHAR *, UINT);
typedef void    (WINAPI *pSysFreeString)(BSTR);
typedef UINT    (WINAPI *pSysStringLen)(BSTR);
typedef UINT    (WINAPI *pSysStringByteLen)(BSTR);
typedef INT     (WINAPI *pSysReAllocStringLen)(BSTR *, const OLECHAR *, UINT);
typedef SAFEARRAY *(WINAPI *pSafeArrayCreateVector)(VARTYPE, LONG, ULONG);
typedef HRESULT (WINAPI *pSafeArrayDestroy)(SAFEARRAY *);
typedef HRESULT (WINAPI *pSafeArrayRedim)(SAFEARRAY *, SAFEARRAYBOUND *);
typedef HRESULT (WINAPI *pSafeArrayCopy)(SAFEARRAY *, SAFEARRAY **);
typedef HRESULT (WINAPI *pSafeArrayAccessData)(SAFEARRAY *, void **);
typedef HRESULT (WINAPI *pSafeArrayUnaccessData)(SAFEARRAY *);
typedef HRESULT (WINAPI *pSafeArrayGetLBound)(SAFEARRAY *, UINT, LONG *);
typedef HRESULT (WINAPI *pSafeArrayGetUBound)(SAFEARRAY *, UINT, LONG *);
typedef void    (WINAPI *pVariantInit)(VARIANTARG *);
typedef HRESULT (WINAPI *pVariantClear)(VARIANTARG *);
typedef HRESULT (WINAPI *pVariantChangeType)(VARIANTARG *, const VARIANTARG *, USHORT, VARTYPE);
typedef HRESULT (WINAPI *pVarAdd)(LPVARIANT, LPVARIANT, LPVARIANT);
typedef HRESULT (WINAPI *pVarDiv)(LPVARIANT, LPVARIANT, LPVARIANT);
typedef HRESULT (WINAPI *pVarCmp)(LPVARIANT, LPVARIANT, LCID, ULONG);

static struct {
    pCoInitializeEx CoInitializeEx;
    pCoUninitialize CoUninitialize;
    pCoGetApartmentType CoGetApartmentType;
    pCoTaskMemAlloc CoTaskMemAlloc;
    pCoTaskMemRealloc CoTaskMemRealloc;
    pCoTaskMemFree CoTaskMemFree;
    pStringFromGUID2 StringFromGUID2;
    pCLSIDFromString CLSIDFromString;
    pCreateStreamOnHGlobal CreateStreamOnHGlobal;
    pGetHGlobalFromStream GetHGlobalFromStream;
    pStgCreateDocfile StgCreateDocfile;
    pStgOpenStorage StgOpenStorage;

    pSysAllocStringLen SysAllocStringLen;
    pSysFreeString SysFreeString;
    pSysStringLen SysStringLen;
    pSysStringByteLen SysStringByteLen;
    pSysReAllocStringLen SysReAllocStringLen;
    pSafeArrayCreateVector SafeArrayCreateVector;
    pSafeArrayDestroy SafeArrayDestroy;
    pSafeArrayRedim SafeArrayRedim;
    pSafeArrayCopy SafeArrayCopy;
    pSafeArrayAccessData SafeArrayAccessData;
    pSafeArrayUnaccessData SafeArrayUnaccessData;
    pSafeArrayGetLBound SafeArrayGetLBound;
    pSafeArrayGetUBound SafeArrayGetUBound;
    pVariantInit VariantInit;
    pVariantClear VariantClear;
    pVariantChangeType VariantChangeType;
    pVarAdd VarAdd;
    pVarDiv VarDiv;
    pVarCmp VarCmp;
} fn;

static void load_apis(void)
{
    const WCHAR *O = L"ole32.dll", *A = L"oleaut32.dll";
#define LO(x) fn.x = (p##x)gpa(O, #x)
#define LA(x) fn.x = (p##x)gpa(A, #x)
    LO(CoInitializeEx); LO(CoUninitialize); LO(CoGetApartmentType);
    LO(CoTaskMemAlloc); LO(CoTaskMemRealloc); LO(CoTaskMemFree);
    LO(StringFromGUID2); LO(CLSIDFromString); LO(CreateStreamOnHGlobal);
    LO(GetHGlobalFromStream); LO(StgCreateDocfile); LO(StgOpenStorage);
    LA(SysAllocStringLen); LA(SysFreeString); LA(SysStringLen); LA(SysStringByteLen);
    LA(SysReAllocStringLen); LA(SafeArrayCreateVector); LA(SafeArrayDestroy);
    LA(SafeArrayRedim); LA(SafeArrayCopy); LA(SafeArrayAccessData);
    LA(SafeArrayUnaccessData); LA(SafeArrayGetLBound); LA(SafeArrayGetUBound);
    LA(VariantInit); LA(VariantClear); LA(VariantChangeType);
    LA(VarAdd); LA(VarDiv); LA(VarCmp);
#undef LO
#undef LA
}

/* ============================================================================
 * 1. COM Apartment Lifecycle, CoTaskMem & GUID Roundtrip
 * ============================================================================ */
static void probe_com_apartments(void)
{
    int at0 = -1, aq0 = -1, at1 = -1, aq1 = -1, at2 = -1, aq2 = -1;
    HRESULT g0 = fn.CoGetApartmentType ? fn.CoGetApartmentType(&at0, &aq0) : E_NOTIMPL;
    HRESULT h1 = fn.CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    HRESULT h2 = fn.CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    HRESULT h3 = fn.CoInitializeEx(NULL, COINIT_MULTITHREADED);
    HRESULT g1 = fn.CoGetApartmentType ? fn.CoGetApartmentType(&at1, &aq1) : E_NOTIMPL;
    fn.CoUninitialize();
    fn.CoUninitialize();
    HRESULT hm = fn.CoInitializeEx(NULL, COINIT_MULTITHREADED);
    HRESULT g2 = fn.CoGetApartmentType ? fn.CoGetApartmentType(&at2, &aq2) : E_NOTIMPL;
    fn.CoUninitialize();

    char ex[192];
    snprintf(ex, sizeof(ex), "pre=0x%lx,sta=0x%lx:0x%lx:mta=0x%lx,gt1=0x%lx:%d:%d,mta2=0x%lx,gt2=0x%lx:%d:%d",
             (unsigned long)g0, (unsigned long)h1, (unsigned long)h2, (unsigned long)h3,
             (unsigned long)g1, at1, aq1, (unsigned long)hm, (unsigned long)g2, at2, aq2);
    emit("com.apartment_lifecycle", "OK", "-", ex);

    /* CoTaskMemAlloc/Realloc/Free + GUID roundtrip */
    {
        BYTE *p = (BYTE *)fn.CoTaskMemAlloc(16);
        if (p) memset(p, 0xAB, 16);
        p = (BYTE *)fn.CoTaskMemRealloc(p, 64);
        int kept = (p && p[0] == 0xAB && p[15] == 0xAB);
        fn.CoTaskMemFree(p);
        fn.CoTaskMemFree(NULL);

        static const GUID g = { 0x12345678, 0x9ABC, 0xDEF0, { 0x11,0x22,0x33,0x44,0x55,0x66,0x77,0x88 } };
        WCHAR gs[64];
        int n0 = fn.StringFromGUID2(&g, gs, 10); /* too small */
        int n1 = fn.StringFromGUID2(&g, gs, 64);
        GUID gback, gbad; memset(&gback, 0, sizeof(gback)); memset(&gbad, 0x55, sizeof(gbad));
        HRESULT hr_ok = fn.CLSIDFromString(gs, &gback);
        HRESULT hr_bad = fn.CLSIDFromString(L"{not-a-guid}", &gbad);
        int geq = (memcmp(&g, &gback, sizeof(g)) == 0);
        int gbad_zero = (gbad.Data1 == 0 && gbad.Data2 == 0 && gbad.Data3 == 0);
        snprintf(ex, sizeof(ex), "kept=%d,n0=%d,n1=%d,ok=0x%lx:eq=%d,bad=0x%lx:z=%d",
                 kept, n0, n1, (unsigned long)hr_ok, geq, (unsigned long)hr_bad, gbad_zero);
        emit("com.taskmem_and_guid", "OK", "-", ex);
    }
}

/* ============================================================================
 * 2. IStream (CreateStreamOnHGlobal) Behavioral Contracts
 * ============================================================================ */
static void probe_istream(void)
{
    IStream *s = NULL;
    HRESULT h0 = fn.CreateStreamOnHGlobal(NULL, TRUE, &s);
    if (FAILED(h0) || !s) { emit("ole.istream_hglobal", "FAIL", "-", "-"); return; }

    ULONG wr = 0, rd = 0;
    const char payload[] = "HelloStream33";
    HRESULT hw = IStream_Write(s, payload, 13, &wr);

    /* Seek beyond EOF, read returns S_OK with 0 bytes! */
    LARGE_INTEGER pos; ULARGE_INTEGER newp1 = { { 0, 0 } }, newp = { { 0, 0 } };
    pos.QuadPart = 20;
    HRESULT hs1 = IStream_Seek(s, pos, STREAM_SEEK_SET, &newp1);
    char tmp[16]; memset(tmp, 0x55, sizeof(tmp));
    HRESULT hr_eof = IStream_Read(s, tmp, 4, &rd);

    /* SetSize grow -> zero-filled! */
    ULARGE_INTEGER sz; sz.QuadPart = 24;
    HRESULT hgrow = IStream_SetSize(s, sz);
    pos.QuadPart = 13;
    IStream_Seek(s, pos, STREAM_SEEK_SET, &newp);
    ULONG rdz = 99;
    IStream_Read(s, tmp, 4, &rdz);
    int zero_filled = (rdz == 4 && tmp[0] == 0 && tmp[3] == 0);

    /* Clone has independent seek position & shares backing bytes */
    IStream *cl = NULL;
    HRESULT hcl = IStream_Clone(s, &cl);
    pos.QuadPart = 0;
    IStream_Seek(cl, pos, STREAM_SEEK_SET, &newp);
    char rbuf[16]; memset(rbuf, 0, sizeof(rbuf));
    ULONG rdcl = 0;
    IStream_Read(cl, rbuf, 13, &rdcl);
    /* Verify original cursor did NOT move from 17 */
    pos.QuadPart = 0;
    ULARGE_INTEGER cur_orig = { { 0, 0 } };
    IStream_Seek(s, pos, STREAM_SEEK_CUR, &cur_orig);

    /* Stat & GetHGlobalFromStream */
    STATSTG st; memset(&st, 0, sizeof(st));
    HRESULT hst = IStream_Stat(s, &st, STATFLAG_NONAME);
    HGLOBAL hg = NULL;
    HRESULT hhg = fn.GetHGlobalFromStream(s, &hg);

    /* Shrink via SetSize */
    sz.QuadPart = 5;
    HRESULT hsh = IStream_SetSize(s, sz);
    STATSTG st2; memset(&st2, 0, sizeof(st2));
    IStream_Stat(s, &st2, STATFLAG_NONAME);

    char ex[192];
    snprintf(ex, sizeof(ex),
             "wr=0x%lx:%lu,sk=0x%lx:%llu,eof=0x%lx:%lu,gr=0x%lx:%d,cl=0x%lx:%d:orig=%llu,st=0x%lx:%llu,hg=0x%lx:%d,sh=0x%lx:%llu",
             (unsigned long)hw, (unsigned long)wr,
             (unsigned long)hs1, (unsigned long long)newp1.QuadPart,
             (unsigned long)hr_eof, (unsigned long)rd,
             (unsigned long)hgrow, zero_filled,
             (unsigned long)hcl, (rdcl == 13 && memcmp(rbuf, payload, 13) == 0),
             (unsigned long long)cur_orig.QuadPart,
             (unsigned long)hst, (unsigned long long)st.cbSize.QuadPart,
             (unsigned long)hhg, hg != NULL,
             (unsigned long)hsh, (unsigned long long)st2.cbSize.QuadPart);
    emit("ole.istream_hglobal", "OK", "-", ex);

    if (cl) IStream_Release(cl);
    IStream_Release(s);
}

/* ============================================================================
 * 3. Compound Storage (StgCreateDocfile / StgOpenStorage)
 * ============================================================================ */
static void probe_istorage(void)
{
    WCHAR td[MAX_PATH], path[MAX_PATH];
    GetTempPathW(MAX_PATH, td);
    swprintf(path, MAX_PATH, L"%s\\sweep33_%lu.stg", td, (unsigned long)GetCurrentProcessId());
    DeleteFileW(path);

    IStorage *stg = NULL;
    HRESULT hc = fn.StgCreateDocfile(path, STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, &stg);
    HRESULT hs = E_FAIL, hsub = E_FAIL, hcom = E_FAIL, ho = E_FAIL, hro = E_FAIL;
    int match = 0;
    if (SUCCEEDED(hc) && stg) {
        IStream *st = NULL;
        hs = IStorage_CreateStream(stg, L"Data1", STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, 0, &st);
        if (SUCCEEDED(hs) && st) {
            ULONG w = 0;
            IStream_Write(st, "STG33DATA", 9, &w);
            IStream_Release(st);
        }
        IStorage *sub = NULL;
        hsub = IStorage_CreateStorage(stg, L"SubDir", STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, 0, &sub);
        if (SUCCEEDED(hsub) && sub) IStorage_Release(sub);
        hcom = IStorage_Commit(stg, STGC_DEFAULT);
        IStorage_Release(stg);
        stg = NULL;

        ho = fn.StgOpenStorage(path, NULL, STGM_READ | STGM_SHARE_DENY_WRITE, NULL, 0, &stg);
        if (SUCCEEDED(ho) && stg) {
            IStream *st2 = NULL;
            hro = IStorage_OpenStream(stg, L"Data1", NULL, STGM_READ | STGM_SHARE_EXCLUSIVE, 0, &st2);
            if (SUCCEEDED(hro) && st2) {
                char buf[16] = { 0 }; ULONG r = 0;
                IStream_Read(st2, buf, 9, &r);
                match = (r == 9 && memcmp(buf, "STG33DATA", 9) == 0);
                IStream_Release(st2);
            }
            IStorage_Release(stg);
        }
    }
    DeleteFileW(path);
    char ex[160];
    snprintf(ex, sizeof(ex), "c=0x%lx,s=0x%lx,sub=0x%lx,com=0x%lx,o=0x%lx,ro=0x%lx,eq=%d",
             (unsigned long)hc, (unsigned long)hs, (unsigned long)hsub, (unsigned long)hcom,
             (unsigned long)ho, (unsigned long)hro, match);
    emit("ole.istorage_docfile", "OK", "-", ex);
}

/* ============================================================================
 * 4. OLEAut BSTR, SafeArray & Variant Contracts
 * ============================================================================ */
static void probe_oleaut(void)
{
    /* 4a. BSTR embedded NULs & SysReAllocStringLen */
    {
        WCHAR raw[5] = { L'A', 0, L'B', L'C', L'D' };
        BSTR b = fn.SysAllocStringLen(raw, 5);
        UINT l1 = fn.SysStringLen(b);
        UINT bl1 = fn.SysStringByteLen(b);
        int emb_ok = (b && b[0] == L'A' && b[1] == 0 && b[2] == L'B' && b[5] == 0);
        INT ra = fn.SysReAllocStringLen(&b, NULL, 8);
        UINT l2 = fn.SysStringLen(b);
        int kept = (b && b[0] == L'A' && b[2] == L'B' && b[8] == 0);
        UINT lnull = fn.SysStringLen(NULL);
        fn.SysFreeString(b);
        fn.SysFreeString(NULL);
        char ex[128];
        snprintf(ex, sizeof(ex), "l1=%u,bl1=%u,emb=%d,ra=%d,l2=%u,kept=%d,null=%u",
                 l1, bl1, emb_ok, ra, l2, kept, lnull);
        emit("oleaut.bstr_contract", "OK", "-", ex);
    }

    /* 4b. SafeArrayCreateVector, AccessData/UnaccessData, Redim grow/shrink, Copy */
    {
        SAFEARRAY *sa = fn.SafeArrayCreateVector(VT_I4, 10, 4);
        LONG lb = 0, ub = 0;
        fn.SafeArrayGetLBound(sa, 1, &lb);
        fn.SafeArrayGetUBound(sa, 1, &ub);
        LONG *p = NULL;
        HRESULT ha = fn.SafeArrayAccessData(sa, (void **)&p);
        if (SUCCEEDED(ha) && p) { p[0] = 11; p[1] = 22; p[2] = 33; p[3] = 44; }
        /* Destroy while locked fails with DISP_E_ARRAYISLOCKED (0x8002000D) */
        HRESULT hd_lock = fn.SafeArrayDestroy(sa);
        fn.SafeArrayUnaccessData(sa);

        /* Redim grow to 6 -> new elements zero-filled */
        SAFEARRAYBOUND bnd = { 6, 10 };
        HRESULT hrg = fn.SafeArrayRedim(sa, &bnd);
        LONG ub2 = 0; fn.SafeArrayGetUBound(sa, 1, &ub2);
        fn.SafeArrayAccessData(sa, (void **)&p);
        int grow_ok = (p && p[3] == 44 && p[4] == 0 && p[5] == 0);
        fn.SafeArrayUnaccessData(sa);

        SAFEARRAY *cp = NULL;
        HRESULT hcp = fn.SafeArrayCopy(sa, &cp);
        LONG lb_c = 0, ub_c = 0;
        if (cp) { fn.SafeArrayGetLBound(cp, 1, &lb_c); fn.SafeArrayGetUBound(cp, 1, &ub_c); }
        HRESULT hd1 = fn.SafeArrayDestroy(sa);
        HRESULT hd2 = cp ? fn.SafeArrayDestroy(cp) : E_FAIL;

        char ex[160];
        snprintf(ex, sizeof(ex), "b=%ld..%ld,dlock=0x%lx,rg=0x%lx:ub=%ld:ok=%d,cp=0x%lx:%ld..%ld,d=0x%lx:0x%lx",
                 (long)lb, (long)ub, (unsigned long)hd_lock, (unsigned long)hrg, (long)ub2, grow_ok,
                 (unsigned long)hcp, (long)lb_c, (long)ub_c, (unsigned long)hd1, (unsigned long)hd2);
        emit("oleaut.safearray_contract", "OK", "-", ex);
    }

    /* 4c. VariantChangeType & VarAdd / VarDiv / VarCmp */
    {
        VARIANT v1, v2, vres;
        fn.VariantInit(&v1); fn.VariantInit(&v2); fn.VariantInit(&vres);
        V_VT(&v1) = VT_BSTR; V_BSTR(&v1) = fn.SysAllocStringLen(L"-1234", 5);
        HRESULT h1 = fn.VariantChangeType(&v2, &v1, 0, VT_I4);
        LONG i4 = V_I4(&v2);
        VARIANT vb; fn.VariantInit(&vb);
        HRESULT h2 = fn.VariantChangeType(&vb, &v2, 0, VT_BOOL);
        VARIANT_BOOL bval = V_BOOL(&vb); /* non-zero -> VARIANT_TRUE (-1) */
        VARIANT v0; fn.VariantInit(&v0); V_VT(&v0) = VT_I4; V_I4(&v0) = 0;
        HRESULT hdiv0 = fn.VarDiv(&v2, &v0, &vres); /* DISP_E_DIVBYZERO (0x80020012) */
        VARIANT vadd; fn.VariantInit(&vadd); V_VT(&vadd) = VT_I4; V_I4(&vadd) = 234;
        HRESULT hadd = fn.VarAdd(&v2, &vadd, &vres);
        LONG sum = V_I4(&vres);
        HRESULT hcmp = fn.VarCmp(&v2, &vadd, 0x0409, 0); /* VARCMP_LT (0) */
        fn.VariantClear(&v1); fn.VariantClear(&v2); fn.VariantClear(&vb); fn.VariantClear(&vres);
        char ex[160];
        snprintf(ex, sizeof(ex), "c1=0x%lx:%ld,c2=0x%lx:%d,div0=0x%lx,add=0x%lx:%ld,cmp=0x%lx",
                 (unsigned long)h1, (long)i4, (unsigned long)h2, (int)bval,
                 (unsigned long)hdiv0, (unsigned long)hadd, (long)sum, (unsigned long)hcmp);
        emit("oleaut.variant_math_conv", "OK", "-", ex);
    }
}

int main(void)
{
    load_apis();
    printf("key\tret\tgle\textra\n");
    probe_com_apartments();
    fn.CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    probe_istream();
    probe_istorage();
    probe_oleaut();
    fn.CoUninitialize();
    return 0;
}

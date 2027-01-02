/*
 * Bug Hunt 53 P2 Wave (w1440-h53-p2-uni6-stackguid):
 *   1. H53-COM-03 (src/dplay.cpp): DPVObj chained-SEH static void destroy(void*)
 *      + !tt_unwind_ending + host-only ~DPVObj(), draining bufs_3d & ds8 safely.
 *   2. H53-UNI-06 (22 disjoint files -> tt::StackGuid in include/com.h:310):
 *      <2 GiB i386/x64 guest-accessible REFIID/GUID staging and SEH unwind cleanup
 *      across dplayx, dpvoice, and propsys.
 *   3. H52-UNI-09 (8 disjoint files -> tt::KeepLastError in src/util/keep_last_error.h):
 *      Win32 LastError preservation across ntdll_proc_rtl, ntdll_thread,
 *      kernel32_win10_txf, and kernelbase_appmodel_ext even when inner calls fail.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static int g_pass = 0, g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; printf("FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); } \
} while (0)

static const GUID kCLSID_DPVClient = { 0xB9F3EB85, 0xB781, 0x4AC1, { 0x8D,0x90,0x93,0xA0,0x5E,0xE3,0x7D,0x7D } };
static const GUID kIID_IDPVClient  = { 0x1DFDC8EA, 0xBCF7, 0x41D6, { 0xB2,0x95,0xAB,0x64,0xB3,0xB2,0x33,0x06 } };
static const GUID kIID_IDS3DBuf    = { 0x279AFA86, 0x4981, 0x11CE, { 0xA5,0x21,0x00,0x20,0xAF,0x0B,0xE5,0x60 } };
static const GUID kDPSPGUID_TCPIP  = { 0x36E95EE0, 0x8577, 0x11CF, { 0x96,0x0C,0x00,0x80,0xC7,0x53,0x4E,0x82 } };
static const GUID kIID_IPropStore  = { 0x886D8EEB, 0x8CF2, 0x4446, { 0x8D,0x02,0xCD,0xBA,0x1D,0xBD,0xCF,0x99 } };
static const GUID kIID_IClassFac   = { 0x00000001, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };

static int guid_eq(const GUID *a, const GUID *b)
{
    return a && b && memcmp(a, b, sizeof(GUID)) == 0;
}

static int ptr_in_guest_range(const void *p)
{
    if (!p) return 0;
#ifndef _WIN64
    return (uintptr_t)p < 0x80000000u;
#else
    return 1;
#endif
}

/* ---- SEH unwind harness (VEH + longjmp) ---- */
static const DWORD kTestSehCode = 0xE0531440u;
static jmp_buf g_jmp;
static volatile int g_jmp_armed = 0;
static volatile int g_seh_caught = 0;

static LONG CALLBACK seh_veh(EXCEPTION_POINTERS *ep)
{
    if (g_jmp_armed && ep->ExceptionRecord->ExceptionCode == kTestSehCode) {
        g_jmp_armed = 0;
        g_seh_caught++;
        longjmp(g_jmp, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

/* ---- Guest COM object verifying tt::StackGuid REFIID staging & SEH unwind ---- */
typedef struct GuestUnkVtbl {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(void *self, const GUID *riid, void **ppv);
    ULONG   (STDMETHODCALLTYPE *AddRef)(void *self);
    ULONG   (STDMETHODCALLTYPE *Release)(void *self);
} GuestUnkVtbl;

typedef struct GuestUnk {
    const GuestUnkVtbl *vtbl;
    LONG refs;
    int qi_calls;
    int matched_expect;
    int in_guest_range;
    int raise_on_qi;
    GUID expect_iid;
} GuestUnk;

static HRESULT STDMETHODCALLTYPE guest_unk_qi(void *self, const GUID *riid, void **ppv)
{
    GuestUnk *g = (GuestUnk *)self;
    if (ppv) *ppv = NULL;
    g->qi_calls++;
    if (ptr_in_guest_range(riid)) g->in_guest_range++;
    if (guid_eq(riid, &g->expect_iid)) g->matched_expect++;
    if (g->raise_on_qi) {
        RaiseException(kTestSehCode, 0, 0, NULL);
    }
    if (guid_eq(riid, &g->expect_iid) && ppv) {
        g->refs++;
        *ppv = g;
        return S_OK;
    }
    return E_NOINTERFACE;
}

static ULONG STDMETHODCALLTYPE guest_unk_addref(void *self)
{
    GuestUnk *g = (GuestUnk *)self;
    return (ULONG)InterlockedIncrement(&g->refs);
}

static ULONG STDMETHODCALLTYPE guest_unk_release(void *self)
{
    GuestUnk *g = (GuestUnk *)self;
    return (ULONG)InterlockedDecrement(&g->refs);
}

static const GuestUnkVtbl kGuestUnkVtbl = {
    guest_unk_qi, guest_unk_addref, guest_unk_release
};

/* ---- DirectPlayVoice vtable subset ---- */
typedef struct IDPVClientVtbl {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(void *, const GUID *, void **);
    ULONG   (STDMETHODCALLTYPE *AddRef)(void *);
    ULONG   (STDMETHODCALLTYPE *Release)(void *);
    HRESULT (STDMETHODCALLTYPE *Initialize)(void *, void *, void *, void *, DWORD *, DWORD);
    void *pad[9];
    HRESULT (STDMETHODCALLTYPE *Create3DBuffer)(void *, DWORD, void *, DWORD, DWORD, void **);
    HRESULT (STDMETHODCALLTYPE *Delete3DBuffer)(void *, DWORD, void **);
} IDPVClientVtbl;

typedef struct IDPVClientObj {
    const IDPVClientVtbl *vtbl;
} IDPVClientObj;

typedef struct IClassFactoryVtbl_t {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(void *, const GUID *, void **);
    ULONG   (STDMETHODCALLTYPE *AddRef)(void *);
    ULONG   (STDMETHODCALLTYPE *Release)(void *);
    HRESULT (STDMETHODCALLTYPE *CreateInstance)(void *, void *, const GUID *, void **);
    HRESULT (STDMETHODCALLTYPE *LockServer)(void *, BOOL);
} IClassFactoryVtbl_t;

typedef struct IClassFactoryObj_t {
    const IClassFactoryVtbl_t *vtbl;
} IClassFactoryObj_t;

static void test_dplay_dpv_destroy_and_stackguid(void)
{
    HMODULE hdpv = LoadLibraryA("dpvoice.dll");
    CHECK(hdpv != NULL, "LoadLibraryA(dpvoice.dll) err=%lu", GetLastError());
    if (!hdpv) return;

    typedef HRESULT (WINAPI *dgco_t)(const GUID *, const GUID *, void **);
    dgco_t pDGCO = (dgco_t)GetProcAddress(hdpv, "DllGetClassObject");
    CHECK(pDGCO != NULL, "dpvoice!DllGetClassObject missing");
    if (!pDGCO) return;

    IClassFactoryObj_t *cf = NULL;
    HRESULT hr = pDGCO(&kCLSID_DPVClient, &kIID_IClassFac, (void **)&cf);
    CHECK(hr == S_OK && cf != NULL, "dpvoice DllGetClassObject hr=0x%08lx", (unsigned long)hr);
    if (!cf) return;

    /* 1. Normal multi-buffer creation + partial delete + DPVObj::destroy teardown */
    IDPVClientObj *dpv = NULL;
    hr = cf->vtbl->CreateInstance(cf, NULL, &kIID_IDPVClient, (void **)&dpv);
    CHECK(hr == S_OK && dpv != NULL, "DPV CreateInstance hr=0x%08lx", (unsigned long)hr);
    if (dpv) {
        hr = dpv->vtbl->Initialize(dpv, (void *)(uintptr_t)0x1234, NULL, NULL, NULL, 0);
        CHECK(hr == S_OK, "DPV Initialize hr=0x%08lx", (unsigned long)hr);

        void *b1 = NULL, *b2 = NULL;
        hr = dpv->vtbl->Create3DBuffer(dpv, 1, NULL, 0, 0, &b1);
        CHECK(hr == S_OK && b1 != NULL, "DPV Create3DBuffer(1) hr=0x%08lx", (unsigned long)hr);
        hr = dpv->vtbl->Create3DBuffer(dpv, 2, NULL, 0, 0, &b2);
        CHECK(hr == S_OK && b2 != NULL, "DPV Create3DBuffer(2) hr=0x%08lx", (unsigned long)hr);

        if (b1) {
            hr = dpv->vtbl->Delete3DBuffer(dpv, 1, &b1);
            CHECK(hr == S_OK && b1 == NULL, "DPV Delete3DBuffer(1) hr=0x%08lx b1=%p", (unsigned long)hr, b1);
        }
        if (b2) {
            ((IUnknown *)b2)->lpVtbl->Release((IUnknown *)b2);
        }

        /* 2. Guest lpdsSrc path exercising tt::StackGuid in dpv_Create3DBuf */
        GuestUnk gu;
        memset(&gu, 0, sizeof(gu));
        gu.vtbl = &kGuestUnkVtbl;
        gu.refs = 1;
        gu.expect_iid = kIID_IDS3DBuf;
        void *b3 = NULL;
        hr = dpv->vtbl->Create3DBuffer(dpv, 3, &gu, 0, 0, &b3);
        CHECK(hr == S_OK && b3 == &gu, "DPV Create3DBuffer(guest) hr=0x%08lx b3=%p", (unsigned long)hr, b3);
        CHECK(gu.qi_calls == 1 && gu.matched_expect == 1 && gu.in_guest_range == 1,
              "DPV StackGuid QI calls=%d match=%d range=%d", gu.qi_calls, gu.matched_expect, gu.in_guest_range);
        if (b3 == &gu) guest_unk_release(&gu);
        CHECK(gu.refs == 1, "guest_unk refs=%ld", gu.refs);

        /* 3. SEH unwind during guest QueryInterface with tt::StackGuid live */
        gu.raise_on_qi = 1;
        int caught_before = g_seh_caught;
        if (setjmp(g_jmp) == 0) {
            g_jmp_armed = 1;
            void *b4 = NULL;
            (void)dpv->vtbl->Create3DBuffer(dpv, 4, &gu, 0, 0, &b4);
            g_jmp_armed = 0;
        }
        CHECK(g_seh_caught == caught_before + 1, "DPV StackGuid SEH unwind not caught");

        /* Release DPVObj: drains remaining bufs_3d[2] + ds8 via DPVObj::destroy */
        ULONG rem = dpv->vtbl->Release(dpv);
        CHECK(rem == 0, "DPV Release returned %lu (expected 0)", (unsigned long)rem);
    }

    /* 4. Second DPVObj with 2 un-deleted bufs_3d entries drained together in DPVObj::destroy */
    IDPVClientObj *dpv2 = NULL;
    hr = cf->vtbl->CreateInstance(cf, NULL, &kIID_IDPVClient, (void **)&dpv2);
    CHECK(hr == S_OK && dpv2 != NULL, "DPV2 CreateInstance hr=0x%08lx", (unsigned long)hr);
    if (dpv2) {
        hr = dpv2->vtbl->Initialize(dpv2, (void *)(uintptr_t)0x5678, NULL, NULL, NULL, 0);
        CHECK(hr == S_OK, "DPV2 Initialize hr=0x%08lx", (unsigned long)hr);
        void *a = NULL, *b = NULL;
        hr = dpv2->vtbl->Create3DBuffer(dpv2, 10, NULL, 0, 0, &a);
        CHECK(hr == S_OK && a != NULL, "DPV2 Create3DBuffer(10) hr=0x%08lx", (unsigned long)hr);
        hr = dpv2->vtbl->Create3DBuffer(dpv2, 20, NULL, 0, 0, &b);
        CHECK(hr == S_OK && b != NULL, "DPV2 Create3DBuffer(20) hr=0x%08lx", (unsigned long)hr);
        if (a) ((IUnknown *)a)->lpVtbl->Release((IUnknown *)a);
        if (b) ((IUnknown *)b)->lpVtbl->Release((IUnknown *)b);
        ULONG rem = dpv2->vtbl->Release(dpv2);
        CHECK(rem == 0, "DPV2 Release returned %lu", (unsigned long)rem);
    }

    cf->vtbl->Release(cf);
}

/* ---- dplayx DirectPlayEnumerateA/W tt::StackGuid check ---- */
typedef struct EnumCtx {
    int calls;
    int guid_ok;
    int range_ok;
} EnumCtx;

static BOOL WINAPI dp_enum_cb_a(const GUID *sp, char *name, DWORD maj, DWORD min, void *ctx)
{
    (void)name; (void)maj; (void)min;
    EnumCtx *c = (EnumCtx *)ctx;
    c->calls++;
    if (guid_eq(sp, &kDPSPGUID_TCPIP)) c->guid_ok++;
    if (ptr_in_guest_range(sp)) c->range_ok++;
    return TRUE;
}

static BOOL WINAPI dp_enum_cb_w(const GUID *sp, WCHAR *name, DWORD maj, DWORD min, void *ctx)
{
    (void)name; (void)maj; (void)min;
    EnumCtx *c = (EnumCtx *)ctx;
    c->calls++;
    if (guid_eq(sp, &kDPSPGUID_TCPIP)) c->guid_ok++;
    if (ptr_in_guest_range(sp)) c->range_ok++;
    return TRUE;
}

static void test_stackguid_dplayx_and_propsys(void)
{
    HMODULE hdpx = LoadLibraryA("dplayx.dll");
    CHECK(hdpx != NULL, "LoadLibraryA(dplayx.dll) err=%lu", GetLastError());
    if (hdpx) {
        typedef HRESULT (WINAPI *enum_a_t)(void *, void *);
        typedef HRESULT (WINAPI *enum_w_t)(void *, void *);
        enum_a_t pA = (enum_a_t)GetProcAddress(hdpx, "DirectPlayEnumerateA");
        enum_w_t pW = (enum_w_t)GetProcAddress(hdpx, "DirectPlayEnumerateW");
        CHECK(pA && pW, "DirectPlayEnumerateA/W missing");
        if (pA) {
            EnumCtx ca = { 0, 0, 0 };
            HRESULT hr = pA((void *)dp_enum_cb_a, &ca);
            CHECK(hr == S_OK && ca.calls >= 1 && ca.guid_ok == ca.calls && ca.range_ok == ca.calls,
                  "DirectPlayEnumerateA hr=0x%08lx calls=%d guid=%d range=%d",
                  (unsigned long)hr, ca.calls, ca.guid_ok, ca.range_ok);
        }
        if (pW) {
            EnumCtx cw = { 0, 0, 0 };
            HRESULT hr = pW((void *)dp_enum_cb_w, &cw);
            CHECK(hr == S_OK && cw.calls >= 1 && cw.guid_ok == cw.calls && cw.range_ok == cw.calls,
                  "DirectPlayEnumerateW hr=0x%08lx calls=%d guid=%d range=%d",
                  (unsigned long)hr, cw.calls, cw.guid_ok, cw.range_ok);
        }
    }

    HMODULE hps = LoadLibraryA("propsys.dll");
    CHECK(hps != NULL, "LoadLibraryA(propsys.dll) err=%lu", GetLastError());
    if (hps) {
        typedef HRESULT (WINAPI *ps_from_obj_t)(void *, DWORD, const GUID *, void **);
        ps_from_obj_t pFromObj = (ps_from_obj_t)GetProcAddress(hps, "PSCreatePropertyStoreFromObject");
        CHECK(pFromObj != NULL, "PSCreatePropertyStoreFromObject missing");
        if (pFromObj) {
            GuestUnk gu;
            memset(&gu, 0, sizeof(gu));
            gu.vtbl = &kGuestUnkVtbl;
            gu.refs = 1;
            gu.expect_iid = kIID_IPropStore;

            void *out = NULL;
            HRESULT hr = pFromObj(&gu, 0, &kIID_IPropStore, &out);
            CHECK(hr == S_OK && out == &gu, "PSCreatePropertyStoreFromObject hr=0x%08lx out=%p",
                  (unsigned long)hr, out);
            CHECK(gu.qi_calls >= 1 && gu.matched_expect >= 1 && gu.in_guest_range == gu.qi_calls,
                  "propsys StackGuid QI calls=%d match=%d range=%d",
                  gu.qi_calls, gu.matched_expect, gu.in_guest_range);
            if (out == &gu) guest_unk_release(&gu);

            /* SEH unwind inside propsys tt::StackGuid QI */
            gu.raise_on_qi = 1;
            int caught_before = g_seh_caught;
            if (setjmp(g_jmp) == 0) {
                g_jmp_armed = 1;
                void *out2 = NULL;
                (void)pFromObj(&gu, 0, &kIID_IPropStore, &out2);
                g_jmp_armed = 0;
            }
            CHECK(g_seh_caught == caught_before + 1, "propsys StackGuid SEH unwind not caught");
        }
    }
}

/* ---- H52-UNI-09: tt::KeepLastError preservation across migrated files ---- */
typedef struct CLIENT_ID_T { HANDLE UniqueProcess; HANDLE UniqueThread; } CLIENT_ID_T;
typedef struct OBJECT_ATTRIBUTES_T {
    ULONG Length; HANDLE RootDirectory; void *ObjectName;
    ULONG Attributes; void *SecurityDescriptor; void *SecurityQualityOfService;
} OBJECT_ATTRIBUTES_T;

static void test_keep_last_error(void)
{
    const DWORD kSentinel = 0x13572468u;
    HMODULE hnt = GetModuleHandleA("ntdll.dll");
    HMODULE hkb = GetModuleHandleA("kernelbase.dll");
    HMODULE hk32 = GetModuleHandleA("kernel32.dll");
    CHECK(hnt && hkb && hk32, "core modules missing");

    /* 1. src/ntdll_proc_rtl.cpp: RtlTlsAlloc / RtlTlsSetValue (invalid idx clobbers inner GLE!) / RtlTlsFree */
    if (hnt) {
        typedef LONG    (WINAPI *rtl_tls_alloc_t)(ULONG *);
        typedef BOOLEAN (WINAPI *rtl_tls_set_t)(ULONG, void *);
        typedef BOOLEAN (WINAPI *rtl_tls_free_t)(ULONG);
        rtl_tls_alloc_t pAlloc = (rtl_tls_alloc_t)GetProcAddress(hnt, "RtlTlsAlloc");
        rtl_tls_set_t   pSet   = (rtl_tls_set_t)GetProcAddress(hnt, "RtlTlsSetValue");
        rtl_tls_free_t  pFree  = (rtl_tls_free_t)GetProcAddress(hnt, "RtlTlsFree");
        CHECK(pAlloc && pSet && pFree, "RtlTls* exports missing");
        if (pAlloc && pSet && pFree) {
            SetLastError(kSentinel);
            ULONG idx = 0xFFFFFFFFu;
            LONG ast = pAlloc(&idx);
            CHECK(ast == 0 && idx != 0xFFFFFFFFu && GetLastError() == kSentinel,
                  "RtlTlsAlloc st=0x%lx idx=%lu gle=0x%08lx", (unsigned long)ast, (unsigned long)idx, (unsigned long)GetLastError());

            SetLastError(kSentinel);
            BOOLEAN ok_bad = pSet(0xFFFFFFFEu, (void *)(uintptr_t)0x42);
            CHECK(!ok_bad && GetLastError() == kSentinel,
                  "RtlTlsSetValue(invalid) ok=%u gle=0x%08lx", (unsigned)ok_bad, (unsigned long)GetLastError());

            if (idx != 0xFFFFFFFFu) {
                SetLastError(kSentinel);
                BOOLEAN ok_f = pFree(idx);
                CHECK(ok_f && GetLastError() == kSentinel,
                      "RtlTlsFree ok=%u gle=0x%08lx", (unsigned)ok_f, (unsigned long)GetLastError());
            }
        }

        /* 2. src/ntdll_thread.cpp: NtOpenThread (valid & invalid CID) preserves LastError */
        typedef LONG (WINAPI *nt_open_thread_t)(HANDLE *, ACCESS_MASK, OBJECT_ATTRIBUTES_T *, CLIENT_ID_T *);
        nt_open_thread_t pOpenThread = (nt_open_thread_t)GetProcAddress(hnt, "NtOpenThread");
        CHECK(pOpenThread != NULL, "NtOpenThread missing");
        if (pOpenThread) {
            OBJECT_ATTRIBUTES_T oa;
            memset(&oa, 0, sizeof(oa));
            oa.Length = sizeof(oa);
            CLIENT_ID_T cid = { (HANDLE)(uintptr_t)GetCurrentProcessId(), (HANDLE)(uintptr_t)GetCurrentThreadId() };
            HANDLE ht = NULL;
            SetLastError(kSentinel);
            LONG st = pOpenThread(&ht, THREAD_QUERY_LIMITED_INFORMATION, &oa, &cid);
            CHECK(st == 0 && ht != NULL && GetLastError() == kSentinel,
                  "NtOpenThread(self) st=0x%08lx gle=0x%08lx", (unsigned long)st, (unsigned long)GetLastError());
            if (ht) CloseHandle(ht);

            CLIENT_ID_T bad_cid = { (HANDLE)(uintptr_t)0x7FFFFFF0u, (HANDLE)(uintptr_t)0x7FFFFFF4u };
            ht = NULL;
            SetLastError(kSentinel);
            st = pOpenThread(&ht, THREAD_QUERY_LIMITED_INFORMATION, &oa, &bad_cid);
            CHECK(st < 0 && GetLastError() == kSentinel,
                  "NtOpenThread(invalid) st=0x%08lx gle=0x%08lx", (unsigned long)st, (unsigned long)GetLastError());
        }
    }

    /* 3. src/kernelbase_appmodel_ext.cpp: GetCurrentPackageFullName preserves LastError */
    if (hkb) {
        typedef LONG (WINAPI *gcpfn_t)(UINT32 *, WCHAR *);
        gcpfn_t pGcpfn = (gcpfn_t)GetProcAddress(hkb, "GetCurrentPackageFullName");
        CHECK(pGcpfn != NULL, "GetCurrentPackageFullName missing");
        if (pGcpfn) {
            UINT32 len = 0;
            SetLastError(kSentinel);
            LONG rc = pGcpfn(&len, NULL);
            CHECK(rc != 0 && GetLastError() == kSentinel,
                  "GetCurrentPackageFullName rc=%ld gle=0x%08lx", (long)rc, (unsigned long)GetLastError());
        }
    }

    /* 4. src/kernel32_win10_txf.cpp: dprintf preserves LastError */
    if (hk32) {
        typedef int (__cdecl *dprintf_t)(const char *, ...);
        dprintf_t pDprintf = (dprintf_t)GetProcAddress(hk32, "dprintf");
        if (pDprintf) {
            SetLastError(kSentinel);
            (void)pDprintf("");
            CHECK(GetLastError() == kSentinel,
                  "kernel32!dprintf clobbered gle=0x%08lx", (unsigned long)GetLastError());
        }
    }
}

int main(void)
{
    PVOID veh = AddVectoredExceptionHandler(1, seh_veh);
    CHECK(veh != NULL, "AddVectoredExceptionHandler failed");

    test_dplay_dpv_destroy_and_stackguid();
    test_stackguid_dplayx_and_propsys();
    test_keep_last_error();

    if (veh) RemoveVectoredExceptionHandler(veh);
    printf("h53_p2_uni6_stackguid: %d passed, %d failed\n", g_pass, g_fail);
    if (g_fail == 0) printf("TEST_H53_P2_UNI6_STACKGUID_1440 OK\n");
    return g_fail ? 1 : 0;
}

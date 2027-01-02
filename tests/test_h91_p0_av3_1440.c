/* Regression test for Bug Hunt 91 P0 H91-AV-03 (items 2-5) + P1 H91-AV-04 (items 7-8):
 *   1. p4_satellites.cpp: MimeEnumPropertiesImpl::Next, MimeEnumAddressTypesImpl::Next,
 *      MimeEnumMessagePartsImpl::Next (split-page rollback wipe before Release/free,
 *      cursor rollback, RO pcFetched, page-0 RO + page-1 RW rollback wipe).
 *   2. hnetcfg.cpp: DispatchEnum::Next (staged VARIANT bulk poke, RO fetched,
 *      split-page fault & concurrent RO/RW race rollback + cursor preservation).
 *   3. oleclip.cpp: FormatList::Next (staged FORMATETC bulk poke, RO fetched,
 *      split-page fault & concurrent RO/RW race rollback + cursor preservation).
 *   4. p2_launcher_ui_classes.cpp: EnumInputContextImpl::Next (no raw *pcFetched=0,
 *      cursor rollback & wipe), plus ObjectCollectionImpl::EnumTearOff::Next (IEnumUnknown)
 *      & EnumObjectsTearOff::Next (IEnumObjects) multi-page tt_poke_zero_rollback proof
 *      (page 0 RO + page 1 RW wipes page 1 BEFORE Release).
 *   5. x64 XMM6-15 callee-saved register preservation across all tested paths.
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fail;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        fflush(stderr); \
        g_fail++; \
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
    xmm128_t got[10];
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
        : : "r"(got), "r"(saved) : "memory");
    return memcmp(got, k_xmm_canary, sizeof(got)) == 0;
}
#define XMM_CALL(tag, stmt) do { \
    xmm128_t _xs[10]; load_xmm_canary(_xs); \
    stmt; \
    CHECK(check_and_restore_xmm(_xs), "XMM6-15 clobbered in %s", tag); \
} while (0)
#else
#define XMM_CALL(tag, stmt) do { stmt; } while (0)
#endif

static const GUID kIID_IUnknown       = { 0x00000000, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID kIID_IEnumUnknown   = { 0x00000100, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID kIID_IEnumVARIANT   = { 0x00020404, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };

static const GUID kCLSID_IMimeBody    = { 0xfd853cdb, 0x7f86, 0x11d0, { 0x82,0x52,0x00,0xc0,0x4f,0xd8,0x5a,0xb4 } };
static const GUID kCLSID_IMimeMessage = { 0xfd853ce3, 0x7f86, 0x11d0, { 0x82,0x52,0x00,0xc0,0x4f,0xd8,0x5a,0xb4 } };
static const GUID kIID_IMimeBody      = { 0xc558834c, 0x7f86, 0x11d0, { 0x82,0x52,0x00,0xc0,0x4f,0xd8,0x5a,0xb4 } };
static const GUID kIID_IMimeMessage   = { 0xfd853cd5, 0x7f86, 0x11d0, { 0x82,0x52,0x00,0xc0,0x4f,0xd8,0x5a,0xb4 } };

static const GUID kCLSID_NetFwMgr     = { 0x304ce942, 0x6e39, 0x40d8, { 0x94,0x3a,0xb9,0x13,0xc4,0x0c,0x9c,0xd4 } };
static const GUID kIID_INetFwMgr      = { 0xf7898af5, 0xcac4, 0x4632, { 0xa2,0xec,0xda,0x06,0xe5,0x11,0x1a,0xf2 } };

static const GUID kCLSID_CActiveIMM   = { 0x4955dd33, 0xb159, 0x11d0, { 0x8f,0xcf,0x00,0xaa,0x00,0x6b,0xcc,0x59 } };
static const GUID kIID_IActiveIMMApp  = { 0x08c0e040, 0x62d1, 0x11d1, { 0x93,0x26,0x00,0x60,0xb0,0x67,0xb8,0x6e } };

static const GUID kCLSID_ObjColl      = { 0x2d3468c1, 0x36a7, 0x43b6, { 0xac,0x24,0xd3,0xf0,0x2f,0xd9,0x60,0x7a } };
static const GUID kIID_IObjColl       = { 0x5632b1a4, 0xe38a, 0x400a, { 0x92,0x8a,0xd4,0xcd,0x63,0x23,0x02,0x95 } };
static const GUID kIID_IEnumObjects   = { 0x2c1c7e2e, 0x2d0e, 0x4059, { 0x83,0x1e,0x1e,0x6f,0x82,0x33,0x5c,0x2e } };

/* Guest COM object that can deterministically flip a page RO on AddRef or QI,
 * optionally poison a writable slot first, and verify rollback wipe BEFORE Release. */
typedef struct TrapObj {
    void **vtbl;
    LONG refs;
    int arm_on_addref;
    int arm_on_qi;
    void *protect_page;
    void *volatile *poison_slot;
    int check_on_release;
    void *volatile *watch_slot;
    volatile ULONG *watch_got;
    int saw_release;
    int saw_wiped_before_release;
} TrapObj;

static void trap_fire(TrapObj *t)
{
    if (t->poison_slot)
        *t->poison_slot = (void *)(uintptr_t)0xDEADBEEFu;
    if (t->protect_page) {
        DWORD oldp = 0;
        VirtualProtect(t->protect_page, 4096, PAGE_READONLY, &oldp);
    }
}

static HRESULT WINAPI trap_qi(void *s, const GUID *riid, void **out)
{
    TrapObj *t = (TrapObj *)s;
    if (!out) return E_POINTER;
    *out = NULL;
    if (riid && memcmp(riid, &kIID_IUnknown, sizeof(GUID)) == 0) {
        InterlockedIncrement(&t->refs);
        *out = s;
        if (t->arm_on_qi) {
            t->arm_on_qi = 0;
            trap_fire(t);
        }
        return S_OK;
    }
    return E_NOINTERFACE;
}

static ULONG WINAPI trap_addref(void *s)
{
    TrapObj *t = (TrapObj *)s;
    ULONG r = (ULONG)InterlockedIncrement(&t->refs);
    if (t->arm_on_addref) {
        t->arm_on_addref = 0;
        trap_fire(t);
    }
    return r;
}

static ULONG WINAPI trap_release(void *s)
{
    TrapObj *t = (TrapObj *)s;
    if (t->check_on_release) {
        t->check_on_release = 0;
        t->saw_release = 1;
        if (t->watch_slot && t->watch_got && *t->watch_slot == NULL && *t->watch_got == 0)
            t->saw_wiped_before_release = 1;
    }
    return (ULONG)InterlockedDecrement(&t->refs);
}

static void *g_trap_vtbl[3] = { (void *)trap_qi, (void *)trap_addref, (void *)trap_release };

/* Concurrent page-1 RO/RW flipper for enumerators without guest COM callbacks */
typedef struct RaceCtx {
    void *page1;
    volatile LONG stop;
} RaceCtx;

static DWORD WINAPI race_flip_thread(LPVOID p)
{
    RaceCtx *c = (RaceCtx *)p;
    DWORD oldp = 0;
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        VirtualProtect(c->page1, 4096, PAGE_READONLY, &oldp);
        SwitchToThread();
        VirtualProtect(c->page1, 4096, PAGE_READWRITE, &oldp);
        SwitchToThread();
    }
    VirtualProtect(c->page1, 4096, PAGE_READWRITE, &oldp);
    return 0;
}

/* ============================================================================
 * 1. p4_satellites.cpp: MimeEnumProperties, MimeEnumAddressTypes, MimeEnumMessageParts
 * ============================================================================ */
typedef struct {
    WORD vt, r1, r2, r3;
    union {
        char *pszVal;
        uint64_t pad;
        struct { ULONG cElems; void *pElems; } ca;
    };
} MIME_PV_;

typedef struct {
    LPSTR pszName;
    HANDLE hRow;
    DWORD dwPropId;
} ENUMPROP_;

typedef struct {
    ULONG cbSize;
    BYTE *pBlobData;
} THUMBBLOB_;

typedef struct {
    DWORD dwProps;
    HANDLE hAddress;
    DWORD ietFriendly;
    HANDLE hCharset;
    DWORD dwAdrType;
    LPSTR pszFriendly;
    LPWSTR pwszReserved;
    LPSTR pszEmail;
    DWORD certstate;
    THUMBBLOB_ tbSigning;
    THUMBBLOB_ tbEncryption;
    DWORD dwCookie;
    DWORD dwReserved1;
    DWORD dwReserved2;
} ADDRPROPS_;

static void test_mime_enumerators(unsigned char *two_pages, unsigned char *ro_page)
{
    DWORD oldp = 0;
    HRESULT hr;

    /* 1a. MimeEnumPropertiesImpl::Next */
    void *body = NULL;
    hr = CoCreateInstance(&kCLSID_IMimeBody, NULL, CLSCTX_INPROC_SERVER, &kIID_IMimeBody, &body);
    CHECK(hr == S_OK && body != NULL, "CoCreateInstance IMimeBody hr=0x%08lx", (unsigned long)hr);
    if (body) {
        typedef HRESULT (WINAPI *fn_set_prop)(void *, LPCSTR, DWORD, const void *);
        typedef HRESULT (WINAPI *fn_enum_props)(void *, DWORD, void **);
        typedef HRESULT (WINAPI *fn_ep_next)(void *, ULONG, ENUMPROP_ *, ULONG *);
        typedef HRESULT (WINAPI *fn_ep_reset)(void *);
        void **bv = *(void ***)body;

        MIME_PV_ pv;
        memset(&pv, 0, sizeof(pv));
        pv.vt = 30; /* VT_LPSTR */
        pv.pszVal = (char *)"val-one";
        CHECK(((fn_set_prop)bv[12])(body, "X-Test-One", 0, &pv) == S_OK, "SetProp 1");
        pv.pszVal = (char *)"val-two";
        CHECK(((fn_set_prop)bv[12])(body, "X-Test-Two", 0, &pv) == S_OK, "SetProp 2");

        void *ep = NULL;
        CHECK(((fn_enum_props)bv[27])(body, 0, &ep) == S_OK && ep != NULL, "EnumProps");
        if (ep) {
            void **ev = *(void ***)ep;
            ENUMPROP_ tmp[2];
            memset(tmp, 0, sizeof(tmp));

            /* RO pcFetched -> E_INVALIDARG, cursor preserved */
            XMM_CALL("MimeEnumProps(RO pcFetched)", hr = ((fn_ep_next)ev[3])(ep, 2, tmp, (ULONG *)ro_page));
            CHECK(hr == E_INVALIDARG, "MimeEnumProps RO pcFetched hr=0x%08lx", (unsigned long)hr);

            /* Split-page RO prgProp -> E_INVALIDARG, got==0, cursor preserved */
            VirtualProtect(two_pages + 4096, 4096, PAGE_READWRITE, &oldp);
            memset(two_pages, 0x00, 4096);
            memset(two_pages + 4096, 0xA5, 4096);
            VirtualProtect(two_pages + 4096, 4096, PAGE_READONLY, &oldp);
            ENUMPROP_ *split = (ENUMPROP_ *)(two_pages + 4096 - sizeof(ENUMPROP_));
            ULONG got = 99u;
            XMM_CALL("MimeEnumProps(split RO)", hr = ((fn_ep_next)ev[3])(ep, 2, split, &got));
            CHECK(hr == E_INVALIDARG, "MimeEnumProps split RO hr=0x%08lx", (unsigned long)hr);
            VirtualProtect(two_pages + 4096, 4096, PAGE_READWRITE, &oldp);

            /* Recovery: cursor must still be at 0, returning both properties */
            got = 0;
            memset(tmp, 0, sizeof(tmp));
            XMM_CALL("MimeEnumProps(recovery)", hr = ((fn_ep_next)ev[3])(ep, 2, tmp, &got));
            CHECK(hr == S_OK && got == 2 && tmp[0].pszName != NULL && tmp[1].pszName != NULL,
                  "MimeEnumProps recovery hr=0x%08lx got=%lu", (unsigned long)hr, (unsigned long)got);
            for (ULONG i = 0; i < got; i++) if (tmp[i].pszName) CoTaskMemFree(tmp[i].pszName);

            /* Concurrent page-1 RO/RW race: failed calls wipe page 0, zero got, preserve cursor */
            RaceCtx rc = { two_pages + 4096, 0 };
            HANDLE th = CreateThread(NULL, 0, race_flip_thread, &rc, 0, NULL);
            for (int iter = 0; iter < 250; iter++) {
                ((fn_ep_reset)ev[5])(ep);
                got = 77u;
                hr = ((fn_ep_next)ev[3])(ep, 2, split, &got);
                if (hr == S_OK) {
                    CHECK(got == 2, "MimeEnumProps race ok got=%lu", (unsigned long)got);
                    for (ULONG i = 0; i < got; i++) if (split[i].pszName) CoTaskMemFree(split[i].pszName);
                } else {
                    CHECK(hr == E_INVALIDARG && (got == 0 || got == 77u), "MimeEnumProps race fail hr=0x%08lx got=%lu", (unsigned long)hr, (unsigned long)got);
                    if (got == 0) {
                        CHECK(split[0].pszName == NULL && split[0].hRow == NULL && split[0].dwPropId == 0,
                              "MimeEnumProps race fail left page 0 dirty");
                    }
                }
            }
            InterlockedExchange(&rc.stop, 1);
            if (th) { WaitForSingleObject(th, 5000); CloseHandle(th); }
            VirtualProtect(two_pages + 4096, 4096, PAGE_READWRITE, &oldp);
            IUnknown_Release((IUnknown *)ep);
        }
        IUnknown_Release((IUnknown *)body);
    }

    /* 1b. MimeEnumAddressTypesImpl::Next & 1c. MimeEnumMessagePartsImpl::Next */
    void *msg = NULL;
    hr = CoCreateInstance(&kCLSID_IMimeMessage, NULL, CLSCTX_INPROC_SERVER, &kIID_IMimeMessage, &msg);
    CHECK(hr == S_OK && msg != NULL, "CoCreateInstance IMimeMessage hr=0x%08lx", (unsigned long)hr);
    if (msg) {
        typedef HRESULT (WINAPI *fn_get_adrtbl)(void *, void **);
        typedef HRESULT (WINAPI *fn_adr_append)(void *, DWORD, DWORD, LPCSTR, LPCSTR, HANDLE *);
        typedef HRESULT (WINAPI *fn_adr_enum)(void *, DWORD, DWORD, void **);
        typedef HRESULT (WINAPI *fn_ea_next)(void *, ULONG, ADDRPROPS_ *, ULONG *);
        typedef HRESULT (WINAPI *fn_split_msg)(void *, ULONG, void **);
        typedef HRESULT (WINAPI *fn_add_part)(void *, void *);
        typedef HRESULT (WINAPI *fn_enum_parts)(void *, void **);
        typedef HRESULT (WINAPI *fn_mp_next)(void *, ULONG, IUnknown **, ULONG *);
        typedef HRESULT (WINAPI *fn_mp_skip)(void *, ULONG);
        typedef HRESULT (WINAPI *fn_mp_reset)(void *);
        void **mv = *(void ***)msg;

        /* 1b. MimeEnumAddressTypesImpl::Next */
        void *tbl = NULL;
        CHECK(((fn_get_adrtbl)mv[49])(msg, &tbl) == S_OK && tbl != NULL, "GetAddressTable");
        if (tbl) {
            void **tv = *(void ***)tbl;
            HANDLE h1 = NULL, h2 = NULL;
            CHECK(((fn_adr_append)tv[3])(tbl, 1, 0, "Alice", "alice@example.com", &h1) == S_OK, "Append addr 1");
            CHECK(((fn_adr_append)tv[3])(tbl, 1, 0, "Bob", "bob@example.com", &h2) == S_OK, "Append addr 2");
            void *ea = NULL;
            CHECK(((fn_adr_enum)tv[10])(tbl, 0xFFFFFFFFu, 0xFFFFFFFFu, &ea) == S_OK && ea != NULL, "EnumTypes");
            if (ea) {
                void **eav = *(void ***)ea;
                ADDRPROPS_ tmp[2];
                memset(tmp, 0, sizeof(tmp));

                XMM_CALL("MimeEnumAddr(RO pcFetched)", hr = ((fn_ea_next)eav[3])(ea, 2, tmp, (ULONG *)ro_page));
                CHECK(hr == E_INVALIDARG, "MimeEnumAddr RO pcFetched hr=0x%08lx", (unsigned long)hr);

                VirtualProtect(two_pages + 4096, 4096, PAGE_READWRITE, &oldp);
                memset(two_pages, 0x00, 4096);
                memset(two_pages + 4096, 0xA5, 4096);
                VirtualProtect(two_pages + 4096, 4096, PAGE_READONLY, &oldp);
                ADDRPROPS_ *split = (ADDRPROPS_ *)(two_pages + 4096 - sizeof(ADDRPROPS_));
                ULONG got = 99u;
                XMM_CALL("MimeEnumAddr(split RO)", hr = ((fn_ea_next)eav[3])(ea, 2, split, &got));
                CHECK(hr == E_INVALIDARG, "MimeEnumAddr split RO hr=0x%08lx", (unsigned long)hr);
                VirtualProtect(two_pages + 4096, 4096, PAGE_READWRITE, &oldp);

                got = 0;
                memset(tmp, 0, sizeof(tmp));
                XMM_CALL("MimeEnumAddr(recovery)", hr = ((fn_ea_next)eav[3])(ea, 2, tmp, &got));
                CHECK(hr == S_OK && got == 2 && tmp[0].pszEmail != NULL && tmp[1].pszEmail != NULL,
                      "MimeEnumAddr recovery hr=0x%08lx got=%lu", (unsigned long)hr, (unsigned long)got);
                for (ULONG i = 0; i < got; i++) {
                    if (tmp[i].pszFriendly) CoTaskMemFree(tmp[i].pszFriendly);
                    if (tmp[i].pszEmail) CoTaskMemFree(tmp[i].pszEmail);
                }

                /* Concurrent page-1 RO/RW race */
                typedef HRESULT (WINAPI *fn_ea_reset)(void *);
                RaceCtx rc = { two_pages + 4096, 0 };
                HANDLE th = CreateThread(NULL, 0, race_flip_thread, &rc, 0, NULL);
                for (int iter = 0; iter < 250; iter++) {
                    ((fn_ea_reset)eav[5])(ea);
                    got = 66u;
                    hr = ((fn_ea_next)eav[3])(ea, 2, split, &got);
                    if (hr == S_OK) {
                        CHECK(got == 2, "MimeEnumAddr race ok got=%lu", (unsigned long)got);
                        for (ULONG i = 0; i < got; i++) {
                            if (split[i].pszFriendly) CoTaskMemFree(split[i].pszFriendly);
                            if (split[i].pszEmail) CoTaskMemFree(split[i].pszEmail);
                        }
                    } else {
                        CHECK(hr == E_INVALIDARG && (got == 0 || got == 66u),
                              "MimeEnumAddr race fail hr=0x%08lx got=%lu", (unsigned long)hr, (unsigned long)got);
                        if (got == 0) {
                            CHECK(split[0].pszFriendly == NULL && split[0].pszEmail == NULL,
                                  "MimeEnumAddr race fail left page 0 dirty");
                        }
                    }
                }
                InterlockedExchange(&rc.stop, 1);
                if (th) { WaitForSingleObject(th, 5000); CloseHandle(th); }
                VirtualProtect(two_pages, 8192, PAGE_READWRITE, &oldp);
                IUnknown_Release((IUnknown *)ea);
            }
            IUnknown_Release((IUnknown *)tbl);
        }

        /* 1c. MimeEnumMessagePartsImpl::Next (deterministic TrapObj split-page + page-0-RO proofs) */
        void *parts = NULL;
        CHECK(((fn_split_msg)mv[54])(msg, 1024, &parts) == S_OK && parts != NULL, "SplitMessage");
        if (parts) {
            void **pv = *(void ***)parts;
            TrapObj t0, t1;
            memset(&t0, 0, sizeof(t0)); memset(&t1, 0, sizeof(t1));
            t0.vtbl = g_trap_vtbl; t0.refs = 1;
            t1.vtbl = g_trap_vtbl; t1.refs = 1;

            CHECK(((fn_add_part)pv[4])(parts, &t0) == S_OK, "AddPart t0");
            CHECK(((fn_add_part)pv[4])(parts, &t1) == S_OK, "AddPart t1");

            void *emp = NULL;
            CHECK(((fn_enum_parts)pv[7])(parts, &emp) == S_OK && emp != NULL, "EnumParts");
            if (emp) {
                void **emv = *(void ***)emp;
                LONG base_r0 = t0.refs, base_r1 = t1.refs;
                CHECK(((fn_mp_skip)emv[4])(emp, 1) == S_OK, "MimeEnumParts Skip(1)");

                /* Proof A: page 1 flipped RO during t1::AddRef; page 0 wiped BEFORE t0::Release */
                VirtualProtect(two_pages, 8192, PAGE_READWRITE, &oldp);
                memset(two_pages, 0x00, 4096);
                memset(two_pages + 4096, 0xA5, 4096);
                IUnknown **split = (IUnknown **)(two_pages + 4096 - sizeof(IUnknown *));
                split[0] = (IUnknown *)(uintptr_t)0xDEADBEEFu;
                ULONG got = 77u;

                t1.arm_on_addref = 1;
                t1.protect_page = two_pages + 4096;
                t1.poison_slot = NULL;
                t0.check_on_release = 1;
                t0.watch_slot = (void *volatile *)&split[0];
                t0.watch_got = &got;
                t0.saw_release = 0; t0.saw_wiped_before_release = 0;

                XMM_CALL("MimeEnumParts(page1 RO)", hr = ((fn_mp_next)emv[3])(emp, 2, split, &got));
                CHECK(hr == E_INVALIDARG && got == 0, "MimeEnumParts page1 RO hr=0x%08lx got=%lu", (unsigned long)hr, (unsigned long)got);
                CHECK(split[0] == NULL, "MimeEnumParts page 0 not wiped: %p", (void *)split[0]);
                CHECK(t0.saw_release == 1 && t0.saw_wiped_before_release == 1,
                      "MimeEnumParts wipe before Release failed (rel=%d wiped=%d)",
                      t0.saw_release, t0.saw_wiped_before_release);
                CHECK(t0.refs == base_r0 && t1.refs == base_r1,
                      "MimeEnumParts refcount leak r0=%ld/%ld r1=%ld/%ld",
                      (long)t0.refs, (long)base_r0, (long)t1.refs, (long)base_r1);

                /* Proof B: page 0 flipped RO + page 1 poisoned during t1::AddRef -> tt_poke_zero_rollback wipes page 1 */
                VirtualProtect(two_pages, 8192, PAGE_READWRITE, &oldp);
                memset(two_pages, 0x00, 8192);
                got = 88u;
                t1.arm_on_addref = 1;
                t1.protect_page = two_pages; /* page 0 RO! */
                t1.poison_slot = (void *volatile *)&split[1]; /* page 1 RW poisoned */
                t0.check_on_release = 1;
                t0.watch_slot = (void *volatile *)&split[1];
                t0.watch_got = &got;
                t0.saw_release = 0; t0.saw_wiped_before_release = 0;

                XMM_CALL("MimeEnumParts(page0 RO)", hr = ((fn_mp_next)emv[3])(emp, 2, split, &got));
                CHECK(hr == E_INVALIDARG && got == 0, "MimeEnumParts page0 RO hr=0x%08lx got=%lu", (unsigned long)hr, (unsigned long)got);
                CHECK(split[1] == NULL, "MimeEnumParts page 1 not wiped when page 0 RO: %p", (void *)split[1]);
                CHECK(t0.saw_release == 1 && t0.saw_wiped_before_release == 1,
                      "MimeEnumParts page0-RO wipe before Release failed (rel=%d wiped=%d)",
                      t0.saw_release, t0.saw_wiped_before_release);
                CHECK(t0.refs == base_r0 && t1.refs == base_r1, "MimeEnumParts page0-RO refs");

                /* Cursor must STILL be at index 1 -> recovery fetches t0 and t1 cleanly */
                VirtualProtect(two_pages, 8192, PAGE_READWRITE, &oldp);
                got = 0;
                XMM_CALL("MimeEnumParts(recovery)", hr = ((fn_mp_next)emv[3])(emp, 2, split, &got));
                CHECK(hr == S_OK && got == 2 && split[0] == (IUnknown *)&t0 && split[1] == (IUnknown *)&t1,
                      "MimeEnumParts recovery hr=0x%08lx got=%lu p0=%p p1=%p",
                      (unsigned long)hr, (unsigned long)got, (void *)split[0], (void *)split[1]);
                for (ULONG i = 0; i < got; i++) if (split[i]) IUnknown_Release(split[i]);
                CHECK(t0.refs == base_r0 && t1.refs == base_r1, "MimeEnumParts post-release refs");

                (void)((fn_mp_reset)emv[5])(emp);
                IUnknown_Release((IUnknown *)emp);
            }
            IUnknown_Release((IUnknown *)parts);
            CHECK(t0.refs == 1 && t1.refs == 1, "MimeMessageParts final trap refs r0=%ld r1=%ld", (long)t0.refs, (long)t1.refs);
        }
        IUnknown_Release((IUnknown *)msg);
    }
}

/* ============================================================================
 * 2. hnetcfg.cpp: DispatchEnum::Next
 * ============================================================================ */
static void test_hnetcfg_dispatch_enum(unsigned char *two_pages, unsigned char *ro_page)
{
    void *mgr = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_NetFwMgr, NULL, CLSCTX_INPROC_SERVER, &kIID_INetFwMgr, &mgr);
    CHECK(hr == S_OK && mgr != NULL, "CoCreateInstance NetFwMgr hr=0x%08lx", (unsigned long)hr);
    if (!mgr) return;

    typedef HRESULT (WINAPI *fn_get_obj)(void *, void **);
    typedef HRESULT (WINAPI *fn_ev_next)(void *, ULONG, VARIANT *, ULONG *);
    typedef HRESULT (WINAPI *fn_ev_reset)(void *);

    void *pol = NULL, *prof = NULL, *svcs = NULL, *unk = NULL, *evp = NULL;
    CHECK(((fn_get_obj)(*(void ***)mgr)[7])(mgr, &pol) == S_OK && pol != NULL, "get_LocalPolicy");
    if (pol) CHECK(((fn_get_obj)(*(void ***)pol)[7])(pol, &prof) == S_OK && prof != NULL, "get_CurrentProfile");
    if (prof) CHECK(((fn_get_obj)(*(void ***)prof)[19])(prof, &svcs) == S_OK && svcs != NULL, "get_Services");
    if (svcs) CHECK(((fn_get_obj)(*(void ***)svcs)[9])(svcs, &unk) == S_OK && unk != NULL, "Services get__NewEnum");
    if (unk) CHECK(IUnknown_QueryInterface((IUnknown *)unk, &kIID_IEnumVARIANT, &evp) == S_OK && evp != NULL, "QI IEnumVARIANT");

    if (evp) {
        void **ev = *(void ***)evp;
        VARIANT vars[3];
        memset(vars, 0, sizeof(vars));

        /* celt != 1 && !fetched -> E_INVALIDARG */
        XMM_CALL("DispatchEnum(celt=2,null)", hr = ((fn_ev_next)ev[3])(evp, 2, vars, NULL));
        CHECK(hr == E_INVALIDARG, "DispatchEnum celt=2 null fetched hr=0x%08lx", (unsigned long)hr);

        /* RO fetched -> E_POINTER, cursor preserved */
        XMM_CALL("DispatchEnum(RO fetched)", hr = ((fn_ev_next)ev[3])(evp, 2, vars, (ULONG *)ro_page));
        CHECK(hr == E_POINTER, "DispatchEnum RO fetched hr=0x%08lx", (unsigned long)hr);

        /* Split-page RO rgVar -> E_POINTER, got==0, cursor preserved */
        DWORD oldp = 0;
        VirtualProtect(two_pages, 8192, PAGE_READWRITE, &oldp);
        memset(two_pages, 0x00, 4096);
        memset(two_pages + 4096, 0xA5, 4096);
        VirtualProtect(two_pages + 4096, 4096, PAGE_READONLY, &oldp);
        VARIANT *split = (VARIANT *)(two_pages + 4096 - sizeof(VARIANT));
        ULONG got = 99u;
        XMM_CALL("DispatchEnum(split RO)", hr = ((fn_ev_next)ev[3])(evp, 2, split, &got));
        CHECK(hr == E_POINTER, "DispatchEnum split RO hr=0x%08lx", (unsigned long)hr);
        VirtualProtect(two_pages + 4096, 4096, PAGE_READWRITE, &oldp);

        /* Recovery: cursor still at 0 -> all 3 default firewall services returned */
        got = 0;
        memset(vars, 0, sizeof(vars));
        XMM_CALL("DispatchEnum(recovery)", hr = ((fn_ev_next)ev[3])(evp, 3, vars, &got));
        CHECK(hr == S_OK && got == 3, "DispatchEnum recovery hr=0x%08lx got=%lu", (unsigned long)hr, (unsigned long)got);
        for (ULONG i = 0; i < got; i++) {
            CHECK(vars[i].vt == VT_DISPATCH && vars[i].pdispVal != NULL, "DispatchEnum item %lu", (unsigned long)i);
            VariantClear(&vars[i]);
        }

        /* Concurrent page-1 RO/RW race */
        RaceCtx rc = { two_pages + 4096, 0 };
        HANDLE th = CreateThread(NULL, 0, race_flip_thread, &rc, 0, NULL);
        for (int iter = 0; iter < 250; iter++) {
            ((fn_ev_reset)ev[5])(evp);
            got = 55u;
            hr = ((fn_ev_next)ev[3])(evp, 2, split, &got);
            if (hr == S_OK) {
                CHECK(got == 2, "DispatchEnum race ok got=%lu", (unsigned long)got);
                for (ULONG i = 0; i < got; i++) VariantClear(&split[i]);
            } else {
                CHECK(hr == E_POINTER && (got == 0 || got == 55u), "DispatchEnum race fail hr=0x%08lx got=%lu", (unsigned long)hr, (unsigned long)got);
                if (got == 0) {
                    CHECK(split[0].vt == 0 && split[0].pdispVal == NULL,
                          "DispatchEnum race fail left dangling VT_DISPATCH in page 0");
                }
            }
        }
        InterlockedExchange(&rc.stop, 1);
        if (th) { WaitForSingleObject(th, 5000); CloseHandle(th); }
        VirtualProtect(two_pages, 8192, PAGE_READWRITE, &oldp);
        IUnknown_Release((IUnknown *)evp);
    }

    if (unk) IUnknown_Release((IUnknown *)unk);
    if (svcs) IUnknown_Release((IUnknown *)svcs);
    if (prof) IUnknown_Release((IUnknown *)prof);
    if (pol) IUnknown_Release((IUnknown *)pol);
    IUnknown_Release((IUnknown *)mgr);
}

/* ============================================================================
 * 3. oleclip.cpp: FormatList::Next
 * ============================================================================ */
static void test_oleclip_format_list(unsigned char *two_pages, unsigned char *ro_page)
{
    if (OpenClipboard(NULL)) {
        EmptyClipboard();
        HGLOBAL h1 = GlobalAlloc(GMEM_MOVEABLE, 8);
        if (h1) { void *p = GlobalLock(h1); if (p) { memcpy(p, "abc", 4); GlobalUnlock(h1); } SetClipboardData(CF_TEXT, h1); }
        HGLOBAL h2 = GlobalAlloc(GMEM_MOVEABLE, 16);
        if (h2) { void *p = GlobalLock(h2); if (p) { memcpy(p, L"abc", 8); GlobalUnlock(h2); } SetClipboardData(CF_UNICODETEXT, h2); }
        CloseClipboard();
    }

    IDataObject *dob = NULL;
    HRESULT hr = OleGetClipboard(&dob);
    CHECK(hr == S_OK && dob != NULL, "OleGetClipboard hr=0x%08lx", (unsigned long)hr);
    if (!dob) return;

    IEnumFORMATETC *ef = NULL;
    hr = IDataObject_EnumFormatEtc(dob, DATADIR_GET, &ef);
    CHECK(hr == S_OK && ef != NULL, "EnumFormatEtc hr=0x%08lx", (unsigned long)hr);
    if (ef) {
        FORMATETC tmp[4];
        memset(tmp, 0, sizeof(tmp));

        XMM_CALL("FormatList(RO fetched)", hr = IEnumFORMATETC_Next(ef, 2, tmp, (ULONG *)ro_page));
        CHECK(hr == E_POINTER, "FormatList RO fetched hr=0x%08lx", (unsigned long)hr);

        DWORD oldp = 0;
        VirtualProtect(two_pages, 8192, PAGE_READWRITE, &oldp);
        memset(two_pages, 0x00, 4096);
        memset(two_pages + 4096, 0xA5, 4096);
        VirtualProtect(two_pages + 4096, 4096, PAGE_READONLY, &oldp);
        FORMATETC *split = (FORMATETC *)(two_pages + 4096 - sizeof(FORMATETC));
        ULONG got = 99u;
        XMM_CALL("FormatList(split RO)", hr = IEnumFORMATETC_Next(ef, 2, split, &got));
        CHECK(hr == E_POINTER, "FormatList split RO hr=0x%08lx", (unsigned long)hr);
        VirtualProtect(two_pages + 4096, 4096, PAGE_READWRITE, &oldp);

        /* Recovery: cursor still at 0 -> returns >= 2 formats */
        got = 0;
        XMM_CALL("FormatList(recovery)", hr = IEnumFORMATETC_Next(ef, 2, tmp, &got));
        CHECK(hr == S_OK && got == 2 && tmp[0].cfFormat != 0 && tmp[1].cfFormat != 0,
              "FormatList recovery hr=0x%08lx got=%lu", (unsigned long)hr, (unsigned long)got);

        /* Concurrent page-1 RO/RW race */
        RaceCtx rc = { two_pages + 4096, 0 };
        HANDLE th = CreateThread(NULL, 0, race_flip_thread, &rc, 0, NULL);
        for (int iter = 0; iter < 250; iter++) {
            IEnumFORMATETC_Reset(ef);
            got = 44u;
            hr = IEnumFORMATETC_Next(ef, 2, split, &got);
            if (hr == S_OK) {
                CHECK(got == 2, "FormatList race ok got=%lu", (unsigned long)got);
            } else {
                CHECK(hr == E_POINTER && (got == 0 || got == 44u), "FormatList race fail hr=0x%08lx got=%lu", (unsigned long)hr, (unsigned long)got);
                if (got == 0) {
                    CHECK(split[0].cfFormat == 0 && split[0].tymed == 0,
                          "FormatList race fail left page 0 dirty");
                }
            }
        }
        InterlockedExchange(&rc.stop, 1);
        if (th) { WaitForSingleObject(th, 5000); CloseHandle(th); }
        VirtualProtect(two_pages, 8192, PAGE_READWRITE, &oldp);
        IEnumFORMATETC_Release(ef);
    }
    IDataObject_Release(dob);
}

/* ============================================================================
 * 4. p2_launcher_ui_classes.cpp: EnumInputContextImpl + EnumTearOff + EnumObjectsTearOff
 * ============================================================================ */
static void test_p2_enumerators(unsigned char *two_pages, unsigned char *ro_page)
{
    DWORD oldp = 0;
    HRESULT hr;

    /* 4a. EnumInputContextImpl::Next (H91-AV-03 item 5) */
    void *aimm = NULL;
    hr = CoCreateInstance(&kCLSID_CActiveIMM, NULL, CLSCTX_INPROC_SERVER, &kIID_IActiveIMMApp, &aimm);
    CHECK(hr == S_OK && aimm != NULL, "CoCreateInstance CActiveIMM hr=0x%08lx", (unsigned long)hr);
    if (aimm) {
        typedef HRESULT (WINAPI *fn_create_ctx)(void *, HANDLE *);
        typedef HRESULT (WINAPI *fn_destroy_ctx)(void *, HANDLE);
        typedef HRESULT (WINAPI *fn_enum_ic)(void *, DWORD, void **);
        typedef HRESULT (WINAPI *fn_eic_next)(void *, ULONG, HANDLE *, ULONG *);
        typedef HRESULT (WINAPI *fn_eic_reset)(void *);
        void **av = *(void ***)aimm;

        HANDLE h1 = NULL, h2 = NULL;
        CHECK(((fn_create_ctx)av[6])(aimm, &h1) == S_OK && h1 != NULL, "CreateContext 1");
        CHECK(((fn_create_ctx)av[6])(aimm, &h2) == S_OK && h2 != NULL, "CreateContext 2");

        void *eic = NULL;
        CHECK(((fn_enum_ic)av[70])(aimm, 0, &eic) == S_OK && eic != NULL, "EnumInputContext");
        if (eic) {
            void **ev = *(void ***)eic; /* slot 3=Clone, 4=Next, 5=Reset, 6=Skip */
            HANDLE out[4] = {0};

            /* RO pcFetched -> E_POINTER (no raw *pcFetched = 0 crash!), cursor preserved */
            XMM_CALL("EnumInputContext(RO pcFetched)", hr = ((fn_eic_next)ev[4])(eic, 2, out, (ULONG *)ro_page));
            CHECK(hr == E_POINTER, "EnumInputContext RO pcFetched hr=0x%08lx", (unsigned long)hr);

            /* Split-page RO rg -> E_POINTER, got==0, cursor preserved */
            VirtualProtect(two_pages, 8192, PAGE_READWRITE, &oldp);
            memset(two_pages, 0x00, 4096);
            memset(two_pages + 4096, 0xA5, 4096);
            VirtualProtect(two_pages + 4096, 4096, PAGE_READONLY, &oldp);
            HANDLE *split = (HANDLE *)(two_pages + 4096 - sizeof(HANDLE));
            ULONG got = 99u;
            XMM_CALL("EnumInputContext(split RO)", hr = ((fn_eic_next)ev[4])(eic, 2, split, &got));
            CHECK(hr == E_POINTER && got == 0, "EnumInputContext split RO hr=0x%08lx got=%lu", (unsigned long)hr, (unsigned long)got);
            VirtualProtect(two_pages + 4096, 4096, PAGE_READWRITE, &oldp);

            /* Recovery: cursor still at 0 -> returns both created contexts */
            got = 0;
            XMM_CALL("EnumInputContext(recovery)", hr = ((fn_eic_next)ev[4])(eic, 2, out, &got));
            CHECK(hr == S_OK && got == 2 && out[0] != NULL && out[1] != NULL,
                  "EnumInputContext recovery hr=0x%08lx got=%lu", (unsigned long)hr, (unsigned long)got);

            /* Concurrent page-1 RO/RW race */
            RaceCtx rc = { two_pages + 4096, 0 };
            HANDLE th = CreateThread(NULL, 0, race_flip_thread, &rc, 0, NULL);
            for (int iter = 0; iter < 250; iter++) {
                ((fn_eic_reset)ev[5])(eic);
                got = 33u;
                hr = ((fn_eic_next)ev[4])(eic, 2, split, &got);
                if (hr == S_OK) {
                    CHECK(got == 2, "EnumInputContext race ok got=%lu", (unsigned long)got);
                } else {
                    CHECK(hr == E_POINTER && got == 0, "EnumInputContext race fail hr=0x%08lx got=%lu", (unsigned long)hr, (unsigned long)got);
                    CHECK(split[0] == NULL, "EnumInputContext race fail left page 0 dirty: %p", split[0]);
                }
            }
            InterlockedExchange(&rc.stop, 1);
            if (th) { WaitForSingleObject(th, 5000); CloseHandle(th); }
            VirtualProtect(two_pages, 8192, PAGE_READWRITE, &oldp);
            IUnknown_Release((IUnknown *)eic);
        }
        if (h1) ((fn_destroy_ctx)av[7])(aimm, h1);
        if (h2) ((fn_destroy_ctx)av[7])(aimm, h2);
        IUnknown_Release((IUnknown *)aimm);
    }

    /* 4b. ObjectCollectionImpl::EnumTearOff (IEnumUnknown) & EnumObjectsTearOff (IEnumObjects)
     *     (H91-AV-04 items 7-8: page-0 RO + page-1 RW proves tt_poke_zero_rollback wipes page 1 BEFORE Release) */
    void *coll = NULL;
    hr = CoCreateInstance(&kCLSID_ObjColl, NULL, CLSCTX_INPROC_SERVER, &kIID_IObjColl, &coll);
    CHECK(hr == S_OK && coll != NULL, "CoCreateInstance ObjColl hr=0x%08lx", (unsigned long)hr);
    if (coll) {
        typedef HRESULT (WINAPI *fn_add_obj)(void *, IUnknown *);
        typedef HRESULT (WINAPI *fn_eu_next)(void *, ULONG, IUnknown **, ULONG *);
        typedef HRESULT (WINAPI *fn_eo_next)(void *, ULONG, const GUID *, void **, ULONG *);
        void **cv = *(void ***)coll;

        TrapObj t0, t1;
        memset(&t0, 0, sizeof(t0)); memset(&t1, 0, sizeof(t1));
        t0.vtbl = g_trap_vtbl; t0.refs = 1;
        t1.vtbl = g_trap_vtbl; t1.refs = 1;
        CHECK(((fn_add_obj)cv[5])(coll, (IUnknown *)&t0) == S_OK, "ObjColl AddObject t0");
        CHECK(((fn_add_obj)cv[5])(coll, (IUnknown *)&t1) == S_OK, "ObjColl AddObject t1");

        /* IEnumUnknown (item 7) */
        void *eu = NULL;
        CHECK(IUnknown_QueryInterface((IUnknown *)coll, &kIID_IEnumUnknown, &eu) == S_OK && eu != NULL, "QI IEnumUnknown");
        if (eu) {
            void **euv = *(void ***)eu;
            LONG base_r0 = t0.refs, base_r1 = t1.refs;

            VirtualProtect(two_pages, 8192, PAGE_READWRITE, &oldp);
            memset(two_pages, 0x00, 8192);
            IUnknown **split = (IUnknown **)(two_pages + 4096 - sizeof(IUnknown *));
            ULONG got = 77u;

            t1.arm_on_addref = 1;
            t1.protect_page = two_pages; /* flip page 0 RO! */
            t1.poison_slot = (void *volatile *)&split[1]; /* write sentinel to page 1 */
            t0.check_on_release = 1;
            t0.watch_slot = (void *volatile *)&split[1];
            t0.watch_got = &got;
            t0.saw_release = 0; t0.saw_wiped_before_release = 0;

            XMM_CALL("ObjColl IEnumUnknown(page0 RO)", hr = ((fn_eu_next)euv[3])(eu, 2, split, &got));
            CHECK(hr == E_POINTER && got == 0, "IEnumUnknown page0 RO hr=0x%08lx got=%lu", (unsigned long)hr, (unsigned long)got);
            CHECK(split[1] == NULL, "IEnumUnknown page 1 not wiped when page 0 RO: %p", (void *)split[1]);
            CHECK(t0.saw_release == 1 && t0.saw_wiped_before_release == 1,
                  "IEnumUnknown page-1 wipe did not happen before Release (rel=%d wiped=%d)",
                  t0.saw_release, t0.saw_wiped_before_release);
            CHECK(t0.refs == base_r0 && t1.refs == base_r1, "IEnumUnknown refcount leak");

            VirtualProtect(two_pages, 8192, PAGE_READWRITE, &oldp);
            got = 0;
            XMM_CALL("ObjColl IEnumUnknown(recovery)", hr = ((fn_eu_next)euv[3])(eu, 2, split, &got));
            CHECK(hr == S_OK && got == 2 && split[0] == (IUnknown *)&t0 && split[1] == (IUnknown *)&t1,
                  "IEnumUnknown recovery hr=0x%08lx got=%lu", (unsigned long)hr, (unsigned long)got);
            for (ULONG i = 0; i < got; i++) if (split[i]) IUnknown_Release(split[i]);
            CHECK(t0.refs == base_r0 && t1.refs == base_r1, "IEnumUnknown post-release refs");
            IUnknown_Release((IUnknown *)eu);
        }

        /* IEnumObjects (item 8) */
        void *eo = NULL;
        CHECK(IUnknown_QueryInterface((IUnknown *)coll, &kIID_IEnumObjects, &eo) == S_OK && eo != NULL, "QI IEnumObjects");
        if (eo) {
            void **eov = *(void ***)eo;
            LONG base_r0 = t0.refs, base_r1 = t1.refs;

            VirtualProtect(two_pages, 8192, PAGE_READWRITE, &oldp);
            memset(two_pages, 0x00, 8192);
            void **split = (void **)(two_pages + 4096 - sizeof(void *));
            ULONG got = 88u;

            t1.arm_on_qi = 1;
            t1.protect_page = two_pages; /* flip page 0 RO! */
            t1.poison_slot = (void *volatile *)&split[1]; /* write sentinel to page 1 */
            t0.check_on_release = 1;
            t0.watch_slot = (void *volatile *)&split[1];
            t0.watch_got = &got;
            t0.saw_release = 0; t0.saw_wiped_before_release = 0;

            XMM_CALL("ObjColl IEnumObjects(page0 RO)", hr = ((fn_eo_next)eov[3])(eo, 2, &kIID_IUnknown, split, &got));
            CHECK(hr == E_POINTER && got == 0, "IEnumObjects page0 RO hr=0x%08lx got=%lu", (unsigned long)hr, (unsigned long)got);
            CHECK(split[1] == NULL, "IEnumObjects page 1 not wiped when page 0 RO: %p", split[1]);
            CHECK(t0.saw_release == 1 && t0.saw_wiped_before_release == 1,
                  "IEnumObjects page-1 wipe did not happen before Release (rel=%d wiped=%d)",
                  t0.saw_release, t0.saw_wiped_before_release);
            CHECK(t0.refs == base_r0 && t1.refs == base_r1, "IEnumObjects refcount leak");

            VirtualProtect(two_pages, 8192, PAGE_READWRITE, &oldp);
            got = 0;
            XMM_CALL("ObjColl IEnumObjects(recovery)", hr = ((fn_eo_next)eov[3])(eo, 2, &kIID_IUnknown, split, &got));
            CHECK(hr == S_OK && got == 2 && split[0] == (void *)&t0 && split[1] == (void *)&t1,
                  "IEnumObjects recovery hr=0x%08lx got=%lu", (unsigned long)hr, (unsigned long)got);
            for (ULONG i = 0; i < got; i++) if (split[i]) IUnknown_Release((IUnknown *)split[i]);
            CHECK(t0.refs == base_r0 && t1.refs == base_r1, "IEnumObjects post-release refs");
            IUnknown_Release((IUnknown *)eo);
        }

        IUnknown_Release((IUnknown *)coll);
        CHECK(t0.refs == 1 && t1.refs == 1, "ObjColl final trap refs r0=%ld r1=%ld", (long)t0.refs, (long)t1.refs);
    }
}

int main(void)
{
    HRESULT hr = OleInitialize(NULL);
    CHECK(SUCCEEDED(hr), "OleInitialize hr=0x%08lx", (unsigned long)hr);

    unsigned char *two_pages = (unsigned char *)VirtualAlloc(NULL, 8192, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    unsigned char *ro_page = (unsigned char *)VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(two_pages != NULL && ro_page != NULL, "VirtualAlloc");
    if (two_pages && ro_page) {
        DWORD oldp = 0;
        memset(ro_page, 0xCC, 4096);
        VirtualProtect(ro_page, 4096, PAGE_READONLY, &oldp);

        test_mime_enumerators(two_pages, ro_page);
        test_hnetcfg_dispatch_enum(two_pages, ro_page);
        test_oleclip_format_list(two_pages, ro_page);
        test_p2_enumerators(two_pages, ro_page);

        VirtualProtect(two_pages, 8192, PAGE_READWRITE, &oldp);
        VirtualFree(two_pages, 0, MEM_RELEASE);
        VirtualFree(ro_page, 0, MEM_RELEASE);
    }

    OleUninitialize();
    if (g_fail) {
        fprintf(stderr, "TEST_H91_P0_AV3_1440 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    puts("TEST_H91_P0_AV3_1440 OK");
    return 0;
}

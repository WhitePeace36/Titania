/* Wave 1173: Regression tests for verified P0/P1/P2 audit fixes across
 * File/Lock/Console, BCrypt/NCrypt/CAPI, Crypt32/WinTrust, and OLE1/PropSet. */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <wincrypt.h>
#include <wintrust.h>
#include <softpub.h>
#include <bcrypt.h>
#include <objbase.h>
#include <ole2.h>
#include <propidl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <setjmp.h>

static int g_pass = 0, g_fail = 0;
#define CHECK(cond, ...) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; printf("FAIL [%s:%d]: ", __FILE__, __LINE__); printf(__VA_ARGS__); printf("\n"); } \
} while (0)

/* Guard-page helper: allocate a single PAGE_GUARD | PAGE_READWRITE page (re-armable). */
static void *alloc_guard_page(void)
{
    void *p = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!p) return NULL;
    memset(p, 0x41, 4096);
    DWORD old = 0;
    VirtualProtect(p, 4096, PAGE_READWRITE | PAGE_GUARD, &old);
    return p;
}
static void rearm_guard(void *p)
{
    DWORD old = 0;
    VirtualProtect(p, 4096, PAGE_READWRITE | PAGE_GUARD, &old);
}

/* VEH guard for expected access violations (e.g., WinVerifyTrust unreadable WINTRUST_DATA*). */
static volatile int g_veh_active = 0;
static volatile DWORD g_veh_code = 0;
static jmp_buf g_veh_jmp;
static LONG CALLBACK veh_handler(EXCEPTION_POINTERS *ep)
{
    if (g_veh_active && ep && ep->ExceptionRecord) {
        DWORD c = ep->ExceptionRecord->ExceptionCode;
        if (c == EXCEPTION_ACCESS_VIOLATION || c == EXCEPTION_GUARD_PAGE) {
            g_veh_code = c;
            g_veh_active = 0;
            longjmp(g_veh_jmp, 1);
        }
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

/* 1. P0 #1: BCryptEnumAlgorithms / BCryptEnumProviders / BCryptFreeBuffer heap safety */
static void test_bcrypt_free_buffer(void)
{
    ULONG cnt = 0;
    BCRYPT_ALGORITHM_IDENTIFIER *algs = NULL;
    NTSTATUS st = BCryptEnumAlgorithms(0, &cnt, &algs, 0);
    CHECK(st == 0 && cnt > 0 && algs != NULL, "BCryptEnumAlgorithms st=0x%lx cnt=%lu", (unsigned long)st, (unsigned long)cnt);
    if (algs) BCryptFreeBuffer(algs);

    HMODULE hbc = LoadLibraryA("bcrypt.dll");
    CHECK(hbc != NULL, "LoadLibrary bcrypt.dll");
    if (hbc) {
        typedef NTSTATUS (WINAPI *enum_prov_t)(LPCWSTR, ULONG *, void **, ULONG);
        enum_prov_t pEnumProv = (enum_prov_t)(void *)GetProcAddress(hbc, "BCryptEnumProviders");
        if (pEnumProv) {
            ULONG pcnt = 0;
            void *plist = NULL;
            st = pEnumProv(BCRYPT_AES_ALGORITHM, &pcnt, &plist, 0);
            CHECK(st == 0 && pcnt > 0 && plist != NULL, "BCryptEnumProviders st=0x%lx cnt=%lu", (unsigned long)st, (unsigned long)pcnt);
            if (plist) BCryptFreeBuffer(plist);
        }
    }

    /* NULL, guest HeapAlloc pointer, and bogus pointer must not crash host glibc free() */
    BCryptFreeBuffer(NULL);
    void *hp = HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, 64);
    CHECK(hp != NULL, "HeapAlloc for BCryptFreeBuffer");
    if (hp) BCryptFreeBuffer(hp);
    BCryptFreeBuffer((void *)(ULONG_PTR)0x12345678u);
    CHECK(1, "BCryptFreeBuffer safety");
}

/* 2. P0 #2: LockFileEx pending with PAGE_READONLY / PAGE_GUARD OVERLAPPED must not deadlock flocks_m */
static void test_lockfileex_guard_overlapped(void)
{
    char path[MAX_PATH];
    GetTempPathA(sizeof(path), path);
    char fn[MAX_PATH + 64];
    snprintf(fn, sizeof(fn), "%swave1173_lock_%lu.tmp", path, (unsigned long)GetCurrentProcessId());
    HANDLE h1 = CreateFileA(fn, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(h1 != INVALID_HANDLE_VALUE, "CreateFile h1 err=%lu", (unsigned long)GetLastError());
    if (h1 == INVALID_HANDLE_VALUE) return;
    DWORD bw = 0;
    WriteFile(h1, "0123456789abcdef0123456789abcdef", 32, &bw, NULL);

    HANDLE h2 = CreateFileA(fn, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL);
    CHECK(h2 != INVALID_HANDLE_VALUE, "CreateFile h2 overlapped err=%lu", (unsigned long)GetLastError());

    OVERLAPPED o1;
    memset(&o1, 0, sizeof(o1));
    CHECK(LockFileEx(h1, LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY, 0, 16, 0, &o1),
          "LockFileEx h1 exclusive err=%lu", (unsigned long)GetLastError());

    void *ro = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    void *gp = alloc_guard_page();
    CHECK(ro != NULL && gp != NULL, "VirtualAlloc ro/gp");
    if (ro && gp && h2 != INVALID_HANDLE_VALUE) {
        memset(ro, 0, sizeof(OVERLAPPED));
        DWORD old = 0;
        VirtualProtect(ro, 4096, PAGE_READONLY, &old);

        /* Inside VEH guard: must either fail cleanly with ERROR_NOACCESS or raise exception without deadlocking */
        volatile BOOL ok_ro = TRUE;
        volatile DWORD err_ro = 0;
        g_veh_code = 0;
        if (setjmp(g_veh_jmp) == 0) {
            g_veh_active = 1;
            ok_ro = LockFileEx(h2, LOCKFILE_EXCLUSIVE_LOCK, 0, 16, 0, (OVERLAPPED *)ro);
            err_ro = GetLastError();
            g_veh_active = 0;
        } else {
            ok_ro = FALSE;
        }
        CHECK(!ok_ro && (err_ro == ERROR_NOACCESS || g_veh_code != 0),
              "LockFileEx PAGE_READONLY ov ok=%d err=%lu exc=0x%lx", (int)ok_ro, (unsigned long)err_ro, (unsigned long)g_veh_code);

        volatile BOOL ok_gp = TRUE;
        volatile DWORD err_gp = 0;
        g_veh_code = 0;
        if (setjmp(g_veh_jmp) == 0) {
            g_veh_active = 1;
            ok_gp = LockFileEx(h2, LOCKFILE_EXCLUSIVE_LOCK, 0, 16, 0, (OVERLAPPED *)gp);
            err_gp = GetLastError();
            g_veh_active = 0;
        } else {
            ok_gp = FALSE;
        }
        CHECK(!ok_gp && (err_gp == ERROR_NOACCESS || g_veh_code != 0),
              "LockFileEx PAGE_GUARD ov ok=%d err=%lu exc=0x%lx", (int)ok_gp, (unsigned long)err_gp, (unsigned long)g_veh_code);

        /* Follow immediately with normal pending LockFileEx -> proves flocks_m is NOT deadlocked */
        OVERLAPPED o2;
        memset(&o2, 0, sizeof(o2));
        o2.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
        BOOL ok2 = LockFileEx(h2, LOCKFILE_EXCLUSIVE_LOCK, 0, 16, 0, &o2);
        CHECK(!ok2 && GetLastError() == ERROR_IO_PENDING,
              "LockFileEx pending after bad ov ok=%d err=%lu", ok2, (unsigned long)GetLastError());
        CHECK(UnlockFileEx(h1, 0, 16, 0, &o1), "UnlockFileEx h1 err=%lu", (unsigned long)GetLastError());
        DWORD wr = WaitForSingleObject(o2.hEvent, 5000);
        CHECK(wr == WAIT_OBJECT_0, "pending LockFileEx completed wr=%lu", (unsigned long)wr);
        UnlockFileEx(h2, 0, 16, 0, &o2);
        CloseHandle(o2.hEvent);
    }
    if (ro) VirtualFree(ro, 0, MEM_RELEASE);
    if (gp) VirtualFree(gp, 0, MEM_RELEASE);
    if (h2 != INVALID_HANDLE_VALUE) CloseHandle(h2);
    CloseHandle(h1);
    DeleteFileA(fn);
}

/* 3. P0 #4 + P2 #12: BCryptSetProperty / NCryptSetProperty / NCryptGetProperty with PAGE_GUARD
 *    + NCRYPT_PROVIDER_HANDLE_PROPERTY unwritable out-ptr (no handle leak) */
typedef LONG (WINAPI *pNCryptOpenStorageProvider_t)(ULONG_PTR *, LPCWSTR, DWORD);
typedef LONG (WINAPI *pNCryptCreatePersistedKey_t)(ULONG_PTR, ULONG_PTR *, LPCWSTR, LPCWSTR, DWORD, DWORD);
typedef LONG (WINAPI *pNCryptSetProperty_t)(ULONG_PTR, LPCWSTR, BYTE *, DWORD, DWORD);
typedef LONG (WINAPI *pNCryptGetProperty_t)(ULONG_PTR, LPCWSTR, BYTE *, DWORD, DWORD *, DWORD);
typedef LONG (WINAPI *pNCryptFreeObject_t)(ULONG_PTR);

static void test_cng_ncrypt_guard_props(void)
{
    void *gp = alloc_guard_page();
    void *ro = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(gp != NULL && ro != NULL, "VirtualAlloc for CNG/NCrypt");
    if (!gp || !ro) return;
    DWORD old = 0;
    VirtualProtect(ro, 4096, PAGE_READONLY, &old);

    BCRYPT_ALG_HANDLE hAlg = NULL;
    BCRYPT_KEY_HANDLE hKey = NULL;
    NTSTATUS st = BCryptOpenAlgorithmProvider(&hAlg, BCRYPT_AES_ALGORITHM, NULL, 0);
    CHECK(st == 0 && hAlg != NULL, "BCryptOpenAlgorithmProvider AES st=0x%lx", (unsigned long)st);
    if (hAlg) {
        BYTE raw[16] = { 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16 };
        st = BCryptGenerateSymmetricKey(hAlg, &hKey, NULL, 0, raw, sizeof(raw), 0);
        CHECK(st == 0 && hKey != NULL, "BCryptGenerateSymmetricKey st=0x%lx", (unsigned long)st);

        if (hKey) {
            rearm_guard(gp);
            st = BCryptSetProperty(hKey, (LPCWSTR)gp, (PUCHAR)BCRYPT_CHAIN_MODE_CBC, sizeof(BCRYPT_CHAIN_MODE_CBC), 0);
            CHECK(st != 0, "BCryptSetProperty guard prop st=0x%lx", (unsigned long)st);

            rearm_guard(gp);
            st = BCryptSetProperty(hKey, BCRYPT_CHAINING_MODE, (PUCHAR)gp, 32, 0);
            CHECK(st != 0, "BCryptSetProperty guard in st=0x%lx", (unsigned long)st);

            rearm_guard(gp);
            st = BCryptSetProperty(hKey, BCRYPT_INITIALIZATION_VECTOR, (PUCHAR)gp, 16, 0);
            CHECK(st != 0, "BCryptSetProperty guard IV st=0x%lx", (unsigned long)st);

            /* Normal Set/Get after guard failures must succeed (no lock leak/deadlock) */
            st = BCryptSetProperty(hKey, BCRYPT_CHAINING_MODE, (PUCHAR)BCRYPT_CHAIN_MODE_CBC, sizeof(BCRYPT_CHAIN_MODE_CBC), 0);
            CHECK(st == 0, "BCryptSetProperty valid after guard st=0x%lx", (unsigned long)st);
            ULONG res = 0;
            rearm_guard(gp);
            st = BCryptGetProperty(hKey, BCRYPT_INITIALIZATION_VECTOR, (PUCHAR)gp, 16, &res, 0);
            CHECK(st != 0, "BCryptGetProperty guard out st=0x%lx", (unsigned long)st);
            BYTE iv[16] = {0};
            st = BCryptGetProperty(hKey, BCRYPT_INITIALIZATION_VECTOR, iv, sizeof(iv), &res, 0);
            CHECK(st == 0 && res == 16, "BCryptGetProperty valid IV st=0x%lx res=%lu", (unsigned long)st, (unsigned long)res);

            BCryptDestroyKey(hKey);
        }
        BCryptCloseAlgorithmProvider(hAlg, 0);
    }

    /* NCrypt */
    HMODULE hnc = LoadLibraryA("ncrypt.dll");
    CHECK(hnc != NULL, "LoadLibrary ncrypt.dll");
    if (hnc) {
        pNCryptOpenStorageProvider_t pOpen = (pNCryptOpenStorageProvider_t)(void *)GetProcAddress(hnc, "NCryptOpenStorageProvider");
        pNCryptCreatePersistedKey_t pCreate = (pNCryptCreatePersistedKey_t)(void *)GetProcAddress(hnc, "NCryptCreatePersistedKey");
        pNCryptSetProperty_t pSet = (pNCryptSetProperty_t)(void *)GetProcAddress(hnc, "NCryptSetProperty");
        pNCryptGetProperty_t pGet = (pNCryptGetProperty_t)(void *)GetProcAddress(hnc, "NCryptGetProperty");
        pNCryptFreeObject_t pFree = (pNCryptFreeObject_t)(void *)GetProcAddress(hnc, "NCryptFreeObject");
        CHECK(pOpen && pCreate && pSet && pGet && pFree, "ncrypt exports");
        if (pOpen && pCreate && pSet && pGet && pFree) {
            ULONG_PTR hProv = 0, hNKey = 0;
            LONG r = pOpen(&hProv, L"Microsoft Software Key Storage Provider", 0);
            CHECK(r == 0 && hProv != 0, "NCryptOpenStorageProvider r=0x%lx", (unsigned long)r);
            if (hProv) {
                r = pCreate(hProv, &hNKey, L"RSA", NULL, 0, 0);
                CHECK(r == 0 && hNKey != 0, "NCryptCreatePersistedKey r=0x%lx", (unsigned long)r);
                if (hNKey) {
                    rearm_guard(gp);
                    r = pSet(hNKey, (LPCWSTR)gp, (BYTE *)&old, 4, 0);
                    CHECK(r != 0, "NCryptSetProperty guard prop r=0x%lx", (unsigned long)r);

                    rearm_guard(gp);
                    r = pSet(hNKey, L"Length", (BYTE *)gp, 4, 0);
                    CHECK(r != 0, "NCryptSetProperty guard in r=0x%lx", (unsigned long)r);

                    /* UI Policy with embedded PAGE_GUARD string pointer */
                    struct { DWORD ver, flags; const WCHAR *title, *friendly, *desc; } uip;
                    rearm_guard(gp);
                    uip.ver = 1; uip.flags = 0; uip.title = (const WCHAR *)gp; uip.friendly = NULL; uip.desc = NULL;
                    r = pSet(hNKey, L"UI Policy", (BYTE *)&uip, sizeof(uip), 0);
                    CHECK(r != 0, "NCryptSetProperty UI Policy guard title r=0x%lx", (unsigned long)r);

                    DWORD bits = 2048;
                    r = pSet(hNKey, L"Length", (BYTE *)&bits, sizeof(bits), 0);
                    CHECK(r == 0, "NCryptSetProperty valid Length after guard r=0x%lx", (unsigned long)r);

                    DWORD cb = 0;
                    rearm_guard(gp);
                    r = pGet(hNKey, (LPCWSTR)gp, (BYTE *)&bits, 4, &cb, 0);
                    CHECK(r != 0, "NCryptGetProperty guard prop r=0x%lx", (unsigned long)r);

                    rearm_guard(gp);
                    r = pGet(hNKey, L"Length", (BYTE *)gp, 4, &cb, 0);
                    CHECK(r != 0, "NCryptGetProperty guard out r=0x%lx", (unsigned long)r);

                    rearm_guard(gp);
                    r = pGet(hNKey, L"Length", (BYTE *)&bits, 4, (DWORD *)gp, 0);
                    CHECK(r != 0, "NCryptGetProperty guard res r=0x%lx", (unsigned long)r);

                    /* P2 #12: Provider Handle unwritable out-ptr must fail without leaking provider ref */
                    r = pGet(hNKey, L"Provider Handle", (BYTE *)ro, sizeof(ULONG_PTR), &cb, 0);
                    CHECK(r != 0, "NCryptGetProperty Provider Handle RO out r=0x%lx", (unsigned long)r);

                    ULONG_PTR hProv2 = 0;
                    r = pGet(hNKey, L"Provider Handle", (BYTE *)&hProv2, sizeof(hProv2), &cb, 0);
                    CHECK(r == 0 && hProv2 != 0 && cb == sizeof(hProv2), "NCryptGetProperty Provider Handle valid r=0x%lx", (unsigned long)r);
                    if (hProv2) CHECK(pFree(hProv2) == 0, "NCryptFreeObject hProv2");

                    CHECK(pFree(hNKey) == 0, "NCryptFreeObject hNKey");
                }
                CHECK(pFree(hProv) == 0, "NCryptFreeObject hProv");
            }
        }
    }

    VirtualFree(gp, 0, MEM_RELEASE);
    VirtualFree(ro, 0, MEM_RELEASE);
}

/* 4. P1 #5 + P2 #10: CertSetStoreProperty / CertSetCertificateContextProperty guard pointers
 *    + cyclic collection store A <-> B rejection */
static void test_crypt32_props_and_cycles(void)
{
    void *gp = alloc_guard_page();
    CHECK(gp != NULL, "alloc_guard_page crypt32");
    if (!gp) return;

    HCERTSTORE mem = CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, 0, NULL);
    CHECK(mem != NULL, "CertOpenStore MEMORY");
    if (mem) {
        rearm_guard(gp);
        CHECK(!CertSetStoreProperty(mem, CERT_STORE_LOCALIZED_NAME_PROP_ID, 0, gp),
              "CertSetStoreProperty guard BLOB");

        rearm_guard(gp);
        CRYPT_DATA_BLOB badb = { 16, (BYTE *)gp };
        CHECK(!CertSetStoreProperty(mem, CERT_STORE_LOCALIZED_NAME_PROP_ID, 0, &badb),
              "CertSetStoreProperty guard pbData");

        WCHAR nm[] = L"Wave1173Store";
        CRYPT_DATA_BLOB goodb = { sizeof(nm), (BYTE *)nm };
        CHECK(CertSetStoreProperty(mem, CERT_STORE_LOCALIZED_NAME_PROP_ID, 0, &goodb),
              "CertSetStoreProperty valid after guard");
        WCHAR outnm[64] = {0};
        DWORD cb = sizeof(outnm);
        CHECK(CertGetStoreProperty(mem, CERT_STORE_LOCALIZED_NAME_PROP_ID, outnm, &cb) && wcscmp(outnm, nm) == 0,
              "CertGetStoreProperty valid");
        CertCloseStore(mem, 0);
    }

    /* Certificate context properties with PAGE_GUARD */
    BYTE sub_der[64];
    DWORD sub_cb = sizeof(sub_der);
    CERT_NAME_BLOB subj = { 0, sub_der };
    if (CertStrToNameA(X509_ASN_ENCODING, "CN=Wave1173", CERT_X500_NAME_STR, NULL, sub_der, &sub_cb, NULL)) {
        subj.cbData = sub_cb;
        PCCERT_CONTEXT cc = CertCreateSelfSignCertificate(0, &subj, CERT_CREATE_SELFSIGN_NO_SIGN, NULL, NULL, NULL, NULL, NULL);
        CHECK(cc != NULL, "CertCreateSelfSignCertificate");
        if (cc) {
            rearm_guard(gp);
            CHECK(!CertSetCertificateContextProperty(cc, CERT_FRIENDLY_NAME_PROP_ID, 0, gp),
                  "CertSetCertificateContextProperty guard BLOB");

            rearm_guard(gp);
            CRYPT_DATA_BLOB b2 = { 8, (BYTE *)gp };
            CHECK(!CertSetCertificateContextProperty(cc, CERT_FRIENDLY_NAME_PROP_ID, 0, &b2),
                  "CertSetCertificateContextProperty guard pbData");

            rearm_guard(gp);
            CHECK(!CertSetCertificateContextProperty(cc, CERT_KEY_CONTEXT_PROP_ID, 0, gp),
                  "CertSetCertificateContextProperty guard KEY_CONTEXT");

            rearm_guard(gp);
            CHECK(!CertSetCertificateContextProperty(cc, CERT_KEY_SPEC_PROP_ID, 0, gp),
                  "CertSetCertificateContextProperty guard KEY_SPEC");

            rearm_guard(gp);
            CHECK(!CertSetCertificateContextProperty(cc, CERT_DATE_STAMP_PROP_ID, 0, gp),
                  "CertSetCertificateContextProperty guard DATE_STAMP");

            rearm_guard(gp);
            CHECK(!CertSetCertificateContextProperty(cc, CERT_KEY_PROV_INFO_PROP_ID, 0, gp),
                  "CertSetCertificateContextProperty guard KEY_PROV_INFO");

            /* Valid property set/get after guard failures proves no deadlock */
            WCHAR fn[] = L"Friendly1173";
            CRYPT_DATA_BLOB fb = { sizeof(fn), (BYTE *)fn };
            CHECK(CertSetCertificateContextProperty(cc, CERT_FRIENDLY_NAME_PROP_ID, 0, &fb),
                  "CertSetCertificateContextProperty valid after guard");
            WCHAR fgot[32] = {0};
            DWORD fcb = sizeof(fgot);
            CHECK(CertGetCertificateContextProperty(cc, CERT_FRIENDLY_NAME_PROP_ID, fgot, &fcb) && wcscmp(fgot, fn) == 0,
                  "CertGetCertificateContextProperty valid");
            CertFreeCertificateContext(cc);
        }
    }

    /* P2 #10: Cyclic collection store rejection (A -> B -> A, A -> A, A -> B -> C -> A) */
    HCERTSTORE cA = CertOpenStore(CERT_STORE_PROV_COLLECTION, 0, 0, 0, NULL);
    HCERTSTORE cB = CertOpenStore(CERT_STORE_PROV_COLLECTION, 0, 0, 0, NULL);
    HCERTSTORE cC = CertOpenStore(CERT_STORE_PROV_COLLECTION, 0, 0, 0, NULL);
    CHECK(cA && cB && cC, "CertOpenStore COLLECTION A/B/C");
    if (cA && cB && cC) {
        CHECK(!CertAddStoreToCollection(cA, cA, 0, 0) && GetLastError() == (DWORD)E_INVALIDARG,
              "CertAddStoreToCollection self-cycle rejected");
        CHECK(CertAddStoreToCollection(cA, cB, 0, 0), "CertAddStoreToCollection A -> B");
        CHECK(!CertAddStoreToCollection(cB, cA, 0, 0) && GetLastError() == (DWORD)E_INVALIDARG,
              "CertAddStoreToCollection 2-cycle B -> A rejected");
        CHECK(CertAddStoreToCollection(cB, cC, 0, 0), "CertAddStoreToCollection B -> C");
        CHECK(!CertAddStoreToCollection(cC, cA, 0, 0) && GetLastError() == (DWORD)E_INVALIDARG,
              "CertAddStoreToCollection 3-cycle C -> A rejected");
        CertCloseStore(cC, 0);
        CertCloseStore(cB, 0);
        CertCloseStore(cA, 0);
    }

    VirtualFree(gp, 0, MEM_RELEASE);
}

/* 5. P1 #6: a program's ILockBytes whose WriteAt calls back into the object that writes must not self-deadlock */
typedef struct ReentrantLB {
    ILockBytes iface;
    LONG refs;
    IStorage *stg;
    int inner_called;
    HRESULT inner_stat, inner_hr;
    BYTE buf[65536];
    ULONG size;
} ReentrantLB;

static HRESULT WINAPI rlb_QI(ILockBytes *iface, REFIID riid, void **ppv)
{
    if (!ppv) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_ILockBytes)) {
        *ppv = iface;
        ILockBytes_AddRef(iface);
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI rlb_AddRef(ILockBytes *iface)
{
    ReentrantLB *self = (ReentrantLB *)iface;
    return (ULONG)InterlockedIncrement(&self->refs);
}
static ULONG WINAPI rlb_Release(ILockBytes *iface)
{
    ReentrantLB *self = (ReentrantLB *)iface;
    return (ULONG)InterlockedDecrement(&self->refs);
}
static HRESULT WINAPI rlb_ReadAt(ILockBytes *iface, ULARGE_INTEGER off, void *pv, ULONG cb, ULONG *pcbRead)
{
    ReentrantLB *self = (ReentrantLB *)iface;
    ULONG n = 0;
    if (off.QuadPart < self->size) {
        n = self->size - (ULONG)off.QuadPart;
        if (n > cb) n = cb;
        memcpy(pv, self->buf + off.QuadPart, n);
    }
    if (pcbRead) *pcbRead = n;
    return S_OK;
}
static HRESULT WINAPI rlb_WriteAt(ILockBytes *iface, ULARGE_INTEGER off, const void *pv, ULONG cb, ULONG *pcbWritten)
{
    ReentrantLB *self = (ReentrantLB *)iface;
    if (self->stg && !self->inner_called) {
        self->inner_called = 1;
        STATSTG st;
        IStream *s = NULL;
        self->inner_stat = IStorage_Stat(self->stg, &st, STATFLAG_NONAME);
        self->inner_hr = IStorage_CreateStream(self->stg, L"inner", STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, 0, &s);
        if (s) { IStream_Write(s, "BBBB", 4, NULL); IStream_Release(s); }
    }
    if (pcbWritten) *pcbWritten = 0;
    if (off.QuadPart > sizeof(self->buf) || cb > sizeof(self->buf) - (ULONG)off.QuadPart) return STG_E_MEDIUMFULL;
    ULONG pos = (ULONG)off.QuadPart;
    memcpy(self->buf + pos, pv, cb);
    if (pos + cb > self->size) self->size = pos + cb;
    if (pcbWritten) *pcbWritten = cb;
    return S_OK;
}
static HRESULT WINAPI rlb_Flush(ILockBytes *iface) { (void)iface; return S_OK; }
static HRESULT WINAPI rlb_SetSize(ILockBytes *iface, ULARGE_INTEGER cb)
{
    ReentrantLB *self = (ReentrantLB *)iface;
    if (cb.QuadPart > sizeof(self->buf)) return STG_E_MEDIUMFULL;
    if ((ULONG)cb.QuadPart > self->size) memset(self->buf + self->size, 0, (ULONG)cb.QuadPart - self->size);
    self->size = (ULONG)cb.QuadPart;
    return S_OK;
}
static HRESULT WINAPI rlb_LockRegion(ILockBytes *iface, ULARGE_INTEGER a, ULARGE_INTEGER b, DWORD c) { (void)iface; (void)a; (void)b; (void)c; return S_OK; }
static HRESULT WINAPI rlb_UnlockRegion(ILockBytes *iface, ULARGE_INTEGER a, ULARGE_INTEGER b, DWORD c) { (void)iface; (void)a; (void)b; (void)c; return S_OK; }
static HRESULT WINAPI rlb_Stat(ILockBytes *iface, STATSTG *st, DWORD f)
{
    ReentrantLB *self = (ReentrantLB *)iface;
    (void)f;
    if (!st) return E_POINTER;
    memset(st, 0, sizeof(*st));
    st->type = STGTY_LOCKBYTES;
    st->cbSize.QuadPart = self->size;
    return S_OK;
}
static ILockBytesVtbl g_rlb_vtbl = {
    rlb_QI, rlb_AddRef, rlb_Release, rlb_ReadAt, rlb_WriteAt,
    rlb_Flush, rlb_SetSize, rlb_LockRegion, rlb_UnlockRegion, rlb_Stat
};

static void test_fill_lockbytes_reentrant(void)
{
    HMODULE hole = LoadLibraryA("ole32.dll");
    typedef HRESULT (WINAPI *get_flb_t)(ILockBytes *, IFillLockBytes **);
    get_flb_t pGetFLB = hole ? (get_flb_t)(void *)GetProcAddress(hole, "StgGetIFillLockBytesOnILockBytes") : NULL;
    CHECK(pGetFLB != NULL, "StgGetIFillLockBytesOnILockBytes export");
    if (!pGetFLB) return;

    static ReentrantLB rlb;
    memset(&rlb, 0, sizeof(rlb));
    rlb.iface.lpVtbl = &g_rlb_vtbl;
    rlb.refs = 1;

    IFillLockBytes *flb = NULL;
    HRESULT hr = pGetFLB(&rlb.iface, &flb);
    /* not implemented on Windows 11 (wave_1173:489): no program's array is ever filled */
    CHECK(hr == (HRESULT)0x800300FEu && flb == NULL, "StgGetIFillLockBytesOnILockBytes hr=0x%lx", (unsigned long)hr);
    CHECK(rlb.refs == 1 && rlb.inner_called == 0, "the array is left alone refs=%ld", (long)rlb.refs);

    /* the way that is left: a compound file over the program's array, whose WriteAt uses the same storage */
    const DWORD rw = STGM_READWRITE | STGM_SHARE_EXCLUSIVE;
    IStorage *stg = NULL;
    IStream *s = NULL;
    hr = StgCreateDocfileOnILockBytes(&rlb.iface, STGM_CREATE | rw, 0, &stg);
    CHECK(hr == S_OK && stg, "StgCreateDocfileOnILockBytes(program's array) hr=0x%lx", (unsigned long)hr);
    if (!stg) return;
    hr = IStorage_CreateStream(stg, L"outer", rw, 0, 0, &s);
    CHECK(hr == S_OK && s, "CreateStream(outer) hr=0x%lx", (unsigned long)hr);
    if (s) {
        rlb.stg = stg;
        CHECK(IStream_Write(s, "AAAA", 4, NULL) == S_OK, "write outer");
        IStream_Release(s);
        hr = IStorage_Commit(stg, STGC_DEFAULT);
        rlb.stg = NULL;
        CHECK(hr == S_OK && rlb.inner_called == 1 && rlb.inner_stat == S_OK && rlb.inner_hr == S_OK,
              "re-entrant WriteAt: commit 0x%lx called %d stat 0x%lx create 0x%lx", (unsigned long)hr, rlb.inner_called,
              (unsigned long)rlb.inner_stat, (unsigned long)rlb.inner_hr);
    }
    IStorage_Release(stg);
    stg = NULL;
    hr = StgOpenStorageOnILockBytes(&rlb.iface, NULL, STGM_READ | STGM_SHARE_EXCLUSIVE, NULL, 0, &stg);
    CHECK(hr == S_OK && stg, "reopen after a re-entrant WriteAt hr=0x%lx", (unsigned long)hr);
    static const struct { const WCHAR *name; const char *data; } want[] = { { L"outer", "AAAA" }, { L"inner", "BBBB" } };
    for (int i = 0; stg && i < 2; i++) {
        char b[8];
        ULONG n = 0;
        s = NULL;
        hr = IStorage_OpenStream(stg, want[i].name, NULL, STGM_READ | STGM_SHARE_EXCLUSIVE, 0, &s);
        CHECK(hr == S_OK && s && IStream_Read(s, b, sizeof b, &n) == S_OK && n == 4 && !memcmp(b, want[i].data, 4),
              "%ls after a re-entrant WriteAt hr=0x%lx n=%lu", want[i].name, (unsigned long)hr, n);
        if (s) IStream_Release(s);
    }
    if (stg) IStorage_Release(stg);
    CHECK(rlb.refs == 1, "the array is released refs=%ld", (long)rlb.refs);
}

/* 6. P1 #7: IPropertyStorage ReadMultiple/WriteMultiple/SetClass/Commit with PAGE_GUARD pointers */
static void test_propset_guard_ptrs(void)
{
    void *gp = alloc_guard_page();
    CHECK(gp != NULL, "alloc_guard_page propset");
    if (!gp) return;

    ILockBytes *lb = NULL;
    IStorage *stg = NULL;
    IPropertySetStorage *psstg = NULL;
    IPropertyStorage *pstg = NULL;
    HRESULT hr = CreateILockBytesOnHGlobal(NULL, TRUE, &lb);
    CHECK(hr == S_OK && lb, "CreateILockBytesOnHGlobal hr=0x%lx", (unsigned long)hr);
    if (lb) {
        hr = StgCreateDocfileOnILockBytes(lb, STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, &stg);
        CHECK(hr == S_OK && stg, "StgCreateDocfileOnILockBytes hr=0x%lx", (unsigned long)hr);
    }
    if (stg) {
        hr = StgCreatePropSetStg(stg, 0, &psstg);
        CHECK(hr == S_OK && psstg, "StgCreatePropSetStg hr=0x%lx", (unsigned long)hr);
    }
    if (psstg) {
        static const GUID fmt = { 0x11730001, 0x2222, 0x3333, { 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB } };
        hr = IPropertySetStorage_Create(psstg, &fmt, NULL, PROPSETFLAG_DEFAULT,
                                        STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, &pstg);
        CHECK(hr == S_OK && pstg, "IPropertySetStorage::Create hr=0x%lx", (unsigned long)hr);
    }
    if (pstg) {
        PROPSPEC spec_ok;
        spec_ok.ulKind = PRSPEC_PROPID;
        spec_ok.propid = 100;
        PROPVARIANT val_ok;
        PropVariantInit(&val_ok);
        val_ok.vt = VT_UI4;
        val_ok.ulVal = 0x1173u;

        rearm_guard(gp);
        hr = IPropertyStorage_WriteMultiple(pstg, 1, (const PROPSPEC *)gp, &val_ok, PID_FIRST_USABLE);
        CHECK(FAILED(hr), "WriteMultiple guard spec hr=0x%lx", (unsigned long)hr);

        rearm_guard(gp);
        hr = IPropertyStorage_WriteMultiple(pstg, 1, &spec_ok, (const PROPVARIANT *)gp, PID_FIRST_USABLE);
        CHECK(FAILED(hr), "WriteMultiple guard in hr=0x%lx", (unsigned long)hr);

        rearm_guard(gp);
        PROPSPEC spec_badnm;
        spec_badnm.ulKind = PRSPEC_LPWSTR;
        spec_badnm.lpwstr = (LPWSTR)gp;
        hr = IPropertyStorage_WriteMultiple(pstg, 1, &spec_badnm, &val_ok, PID_FIRST_USABLE);
        CHECK(FAILED(hr), "WriteMultiple guard lpwstr hr=0x%lx", (unsigned long)hr);

        rearm_guard(gp);
        PROPVARIANT val_badstr;
        PropVariantInit(&val_badstr);
        val_badstr.vt = VT_LPWSTR;
        val_badstr.pwszVal = (LPWSTR)gp;
        hr = IPropertyStorage_WriteMultiple(pstg, 1, &spec_ok, &val_badstr, PID_FIRST_USABLE);
        CHECK(FAILED(hr), "WriteMultiple guard pwszVal hr=0x%lx", (unsigned long)hr);

        /* Valid write after guard failures proves PropertyStorage::lock is NOT deadlocked */
        hr = IPropertyStorage_WriteMultiple(pstg, 1, &spec_ok, &val_ok, PID_FIRST_USABLE);
        CHECK(hr == S_OK, "WriteMultiple valid hr=0x%lx", (unsigned long)hr);

        rearm_guard(gp);
        PROPVARIANT out_v;
        PropVariantInit(&out_v);
        hr = IPropertyStorage_ReadMultiple(pstg, 1, (const PROPSPEC *)gp, &out_v);
        CHECK(FAILED(hr), "ReadMultiple guard spec hr=0x%lx", (unsigned long)hr);

        rearm_guard(gp);
        hr = IPropertyStorage_ReadMultiple(pstg, 1, &spec_ok, (PROPVARIANT *)gp);
        CHECK(FAILED(hr), "ReadMultiple guard out hr=0x%lx", (unsigned long)hr);

        hr = IPropertyStorage_ReadMultiple(pstg, 1, &spec_ok, &out_v);
        CHECK(hr == S_OK && out_v.vt == VT_UI4 && out_v.ulVal == 0x1173u,
              "ReadMultiple valid hr=0x%lx vt=%u val=0x%lx", (unsigned long)hr, out_v.vt, (unsigned long)out_v.ulVal);
        PropVariantClear(&out_v);

        rearm_guard(gp);
        hr = IPropertyStorage_SetClass(pstg, (const CLSID *)gp);
        CHECK(FAILED(hr), "SetClass guard clsid hr=0x%lx", (unsigned long)hr);

        static const GUID cls = { 0xAABBCCDD, 0x1122, 0x3344, { 1, 2, 3, 4, 5, 6, 7, 8 } };
        CHECK(IPropertyStorage_SetClass(pstg, &cls) == S_OK, "SetClass valid");
        CHECK(IPropertyStorage_Commit(pstg, 0) == S_OK, "Commit valid");

        IPropertyStorage_Release(pstg);
    }
    if (psstg) IPropertySetStorage_Release(psstg);
    if (stg) IStorage_Release(stg);
    if (lb) ILockBytes_Release(lb);
    VirtualFree(gp, 0, MEM_RELEASE);
}

/* 7. P1 #8: WinVerifyTrust unreadable WINTRUST_DATA* + concurrent WTHelperProvDataFromStateData vs CLOSE */
struct wvt_race_ctx {
    HANDLE hState;
    volatile LONG go;
};
static DWORD WINAPI wvt_reader_thread(void *arg)
{
    struct wvt_race_ctx *ctx = (struct wvt_race_ctx *)arg;
    while (!InterlockedCompareExchange(&ctx->go, 0, 0)) {}
    for (int i = 0; i < 50; i++) {
        CRYPT_PROVIDER_DATA *pd = WTHelperProvDataFromStateData(ctx->hState);
        if (pd) WTHelperGetProvSignerFromChain(pd, 0, FALSE, 0);
    }
    return 0;
}
static void test_wintrust_probes_and_race(void)
{
    GUID action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    void *gp = alloc_guard_page();
    CHECK(gp != NULL, "alloc_guard_page wintrust");
    if (gp) {
        g_veh_code = 0;
        volatile LONG r = 0;
        if (setjmp(g_veh_jmp) == 0) {
            g_veh_active = 1;
            r = WinVerifyTrust(NULL, &action, gp);
            g_veh_active = 0;
        }
        CHECK(g_veh_code == EXCEPTION_ACCESS_VIOLATION || r != 0,
              "WinVerifyTrust unreadable WINTRUST_DATA exc=0x%lx r=0x%lx", (unsigned long)g_veh_code, (unsigned long)r);
        VirtualFree(gp, 0, MEM_RELEASE);
    }

    /* Concurrent WTHelperProvDataFromStateData vs WTD_STATEACTION_CLOSE */
    BYTE sub_der[64];
    DWORD sub_cb = sizeof(sub_der);
    CERT_NAME_BLOB subj = { 0, sub_der };
    if (CertStrToNameA(X509_ASN_ENCODING, "CN=Wvt1173", CERT_X500_NAME_STR, NULL, sub_der, &sub_cb, NULL)) {
        subj.cbData = sub_cb;
        PCCERT_CONTEXT cc = CertCreateSelfSignCertificate(0, &subj, CERT_CREATE_SELFSIGN_NO_SIGN, NULL, NULL, NULL, NULL, NULL);
        if (cc) {
            for (int iter = 0; iter < 15; iter++) {
                WINTRUST_CERT_INFO ci;
                memset(&ci, 0, sizeof(ci));
                ci.cbStruct = sizeof(ci);
                ci.psCertContext = (CERT_CONTEXT *)cc;

                WINTRUST_DATA wd;
                memset(&wd, 0, sizeof(wd));
                wd.cbStruct = sizeof(wd);
                wd.dwUIChoice = WTD_UI_NONE;
                wd.fdwRevocationChecks = WTD_REVOKE_NONE;
                wd.dwUnionChoice = WTD_CHOICE_CERT;
                wd.pCert = &ci;
                wd.dwStateAction = WTD_STATEACTION_VERIFY;
                WinVerifyTrust(NULL, &action, &wd);
                if (wd.hWVTStateData) {
                    struct wvt_race_ctx rctx = { wd.hWVTStateData, 0 };
                    HANDLE th = CreateThread(NULL, 0, wvt_reader_thread, &rctx, 0, NULL);
                    InterlockedExchange(&rctx.go, 1);
                    wd.dwStateAction = WTD_STATEACTION_CLOSE;
                    WinVerifyTrust(NULL, &action, &wd);
                    if (th) { WaitForSingleObject(th, 5000); CloseHandle(th); }
                }
            }
            CHECK(1, "WinVerifyTrust concurrent reader/close completed without UAF");
            CertFreeCertificateContext(cc);
        }
    }
}

/* 8. P1 #9: CryptSetKeyIdentifierProperty persistence across child process */
static int g_kid_enum_hits = 0;
static BOOL WINAPI kid_enum_cb(const CRYPT_HASH_BLOB *pKeyId, DWORD dwFlags, void *pvReserved, void *pvArg,
                               DWORD cProp, DWORD *rgdwPropId, void **rgpvData, DWORD *rgcbData)
{
    const BYTE *want_id = (const BYTE *)pvArg;
    (void)dwFlags; (void)pvReserved;
    if (pKeyId && pKeyId->cbData == 8 && memcmp(pKeyId->pbData, want_id, 8) == 0) {
        for (DWORD i = 0; i < cProp; i++) {
            if (rgdwPropId[i] == 0x8173u && rgcbData[i] == 10 && memcmp(rgpvData[i], "PERSIST173", 10) == 0)
                g_kid_enum_hits++;
        }
    }
    return TRUE;
}
static int run_kid_child(const char *hex_id)
{
    BYTE id[8] = {0};
    for (int i = 0; i < 8; i++) {
        unsigned v = 0;
        if (sscanf(hex_id + i * 2, "%2x", &v) != 1) return 2;
        id[i] = (BYTE)v;
    }
    CRYPT_HASH_BLOB kid = { sizeof(id), id };
    BYTE buf[32] = {0};
    DWORD cb = sizeof(buf);
    if (!CryptGetKeyIdentifierProperty(&kid, 0x8173u, 0, NULL, NULL, buf, &cb)) {
        printf("CHILD FAIL: CryptGetKeyIdentifierProperty err=0x%lx\n", (unsigned long)GetLastError());
        return 3;
    }
    if (cb != 10 || memcmp(buf, "PERSIST173", 10) != 0) {
        printf("CHILD FAIL: unexpected payload cb=%lu\n", (unsigned long)cb);
        return 4;
    }
    g_kid_enum_hits = 0;
    if (!CryptEnumKeyIdentifierProperties(NULL, 0x8173u, 0, NULL, NULL, id, kid_enum_cb) || g_kid_enum_hits != 1) {
        printf("CHILD FAIL: CryptEnumKeyIdentifierProperties hits=%d err=0x%lx\n", g_kid_enum_hits, (unsigned long)GetLastError());
        return 5;
    }
    return 0;
}
static void test_keyid_xproc_persistence(void)
{
    char self_exe[MAX_PATH];
    GetModuleFileNameA(NULL, self_exe, sizeof(self_exe));
    DWORD pid = GetCurrentProcessId();
    BYTE id[8] = { 0x11, 0x73, (BYTE)(pid >> 24), (BYTE)(pid >> 16), (BYTE)(pid >> 8), (BYTE)pid, 0xA5, 0x5A };
    char hex_id[17];
    for (int i = 0; i < 8; i++) sprintf(hex_id + i * 2, "%02X", id[i]);
    hex_id[16] = 0;

    CRYPT_HASH_BLOB kid = { sizeof(id), id };
    const char *msg = "PERSIST173";
    CRYPT_DATA_BLOB val = { 10, (BYTE *)msg };
    CHECK(CryptSetKeyIdentifierProperty(&kid, 0x8173u, 0, NULL, NULL, &val),
          "CryptSetKeyIdentifierProperty set err=0x%lx", (unsigned long)GetLastError());

    char cmd[MAX_PATH + 64];
    snprintf(cmd, sizeof(cmd), "\"%s\" --kid-child %s", self_exe, hex_id);
    STARTUPINFOA si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof(si));
    si.cb = sizeof(si);
    memset(&pi, 0, sizeof(pi));
    BOOL ok = CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);
    CHECK(ok, "CreateProcess kid-child err=%lu", (unsigned long)GetLastError());
    if (ok) {
        WaitForSingleObject(pi.hProcess, 10000);
        DWORD ec = 99;
        GetExitCodeProcess(pi.hProcess, &ec);
        CHECK(ec == 0, "kid-child exit code=%lu", (unsigned long)ec);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    }

    CHECK(CryptSetKeyIdentifierProperty(&kid, 0, CRYPT_KEYID_DELETE_FLAG, NULL, NULL, NULL),
          "CryptSetKeyIdentifierProperty delete err=0x%lx", (unsigned long)GetLastError());
    DWORD cb = 0;
    CHECK(!CryptGetKeyIdentifierProperty(&kid, 0x8173u, 0, NULL, NULL, NULL, &cb) &&
          GetLastError() == ERROR_FILE_NOT_FOUND,
          "CryptGetKeyIdentifierProperty after delete err=%lu", (unsigned long)GetLastError());
}

/* 9. P2 #11: Concurrent CryptDuplicateKey vs CryptSetKeyParam(KP_SALT_EX / KP_IV / KP_MODE) */
struct capi_race_ctx {
    HCRYPTKEY hKey;
    volatile LONG stop;
    int errs;
};
static DWORD WINAPI capi_mutator_thread(void *arg)
{
    struct capi_race_ctx *ctx = (struct capi_race_ctx *)arg;
    BYTE s1[4] = { 1, 2, 3, 4 };
    BYTE s2[16] = { 0x10, 0x20, 0x30, 0x40, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12 };
    BYTE iv[16] = { 0xAA, 0xBB, 0xCC, 0xDD };
    for (int i = 0; i < 300; i++) {
        CRYPT_DATA_BLOB b;
        if (i % 3 == 0) { b.cbData = sizeof(s1); b.pbData = s1; }
        else if (i % 3 == 1) { b.cbData = sizeof(s2); b.pbData = s2; }
        else { b.cbData = 0; b.pbData = NULL; }
        if (!CryptSetKeyParam(ctx->hKey, KP_SALT_EX, (const BYTE *)&b, 0)) ctx->errs++;
        iv[0] = (BYTE)i;
        if (!CryptSetKeyParam(ctx->hKey, KP_IV, iv, 0)) ctx->errs++;
        DWORD mode = (i & 1) ? CRYPT_MODE_CBC : CRYPT_MODE_ECB;
        if (!CryptSetKeyParam(ctx->hKey, KP_MODE, (const BYTE *)&mode, 0)) ctx->errs++;
    }
    InterlockedExchange(&ctx->stop, 1);
    return 0;
}
static void test_capi_keyparam_race(void)
{
    HCRYPTPROV hProv = 0;
    HCRYPTKEY hKey = 0;
    CHECK(CryptAcquireContextA(&hProv, NULL, NULL, PROV_RSA_AES, CRYPT_VERIFYCONTEXT),
          "CryptAcquireContextA err=0x%lx", (unsigned long)GetLastError());
    if (!hProv) return;
    CHECK(CryptGenKey(hProv, CALG_AES_128, CRYPT_EXPORTABLE, &hKey),
          "CryptGenKey AES-128 err=0x%lx", (unsigned long)GetLastError());
    if (hKey) {
        struct capi_race_ctx ctx = { hKey, 0, 0 };
        HANDLE th = CreateThread(NULL, 0, capi_mutator_thread, &ctx, 0, NULL);
        CHECK(th != NULL, "CreateThread capi_mutator");
        int dup_ok = 0;
        while (!InterlockedCompareExchange(&ctx.stop, 0, 0) || dup_ok < 100) {
            HCRYPTKEY hDup = 0;
            if (CryptDuplicateKey(hKey, NULL, 0, &hDup)) {
                BYTE out[32];
                DWORD cb = sizeof(out);
                CryptGetKeyParam(hDup, KP_SALT, out, &cb, 0);
                CryptDestroyKey(hDup);
                dup_ok++;
            }
            if (dup_ok > 2000) break;
        }
        if (th) { WaitForSingleObject(th, 10000); CloseHandle(th); }
        CHECK(ctx.errs == 0 && dup_ok >= 100, "capi race errs=%d dup_ok=%d", ctx.errs, dup_ok);
        CryptDestroyKey(hKey);
    }
    CryptReleaseContext(hProv, 0);
}

int main(int argc, char **argv)
{
    if (argc == 3 && strcmp(argv[1], "--kid-child") == 0) {
        return run_kid_child(argv[2]);
    }
    PVOID vh = AddVectoredExceptionHandler(1, veh_handler);
    CoInitializeEx(NULL, COINIT_MULTITHREADED);

    test_bcrypt_free_buffer();
    test_lockfileex_guard_overlapped();
    test_cng_ncrypt_guard_props();
    test_crypt32_props_and_cycles();
    test_fill_lockbytes_reentrant();
    test_propset_guard_ptrs();
    test_wintrust_probes_and_race();
    test_keyid_xproc_persistence();
    test_capi_keyparam_race();

    CoUninitialize();
    if (vh) RemoveVectoredExceptionHandler(vh);

    if (g_fail == 0) {
        printf("WAVE_1173 OK (%d passed)\n", g_pass);
        return 0;
    }
    printf("WAVE_1173 FAILED (%d passed, %d failed)\n", g_pass, g_fail);
    return 1;
}

/* Regression tests for Sweep 124 Wave 2 (S124-OPEN-8, 9, 10, 11, 13; OPEN-12 deferred to Sweep 125):
 * Win11 26100 parity in crypt_msg.cpp, security_sd.cpp, credman.cpp. */
#include <windows.h>
#include <dpapi.h>
#include <sddl.h>
#include <wincred.h>
#ifndef CRED_ENUMERATE_ALL_CREDENTIALS
#define CRED_ENUMERATE_ALL_CREDENTIALS 0x1
#endif
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <wchar.h>

static int g_fails;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        printf("FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

static jmp_buf g_jb;
static volatile LONG g_catch;
static volatile DWORD g_exc_code;
static volatile DWORD g_catch_tid;

static LONG CALLBACK veh_handler(EXCEPTION_POINTERS *ep)
{
    if (g_catch && GetCurrentThreadId() == g_catch_tid &&
        ep->ExceptionRecord->ExceptionCode == EXCEPTION_ACCESS_VIOLATION) {
        g_exc_code = ep->ExceptionRecord->ExceptionCode;
        g_catch = 0;
        longjmp(g_jb, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

#define EXPECT_AV(label, call_expr) do { \
    g_exc_code = 0; \
    g_catch_tid = GetCurrentThreadId(); \
    g_catch = 1; \
    if (setjmp(g_jb) == 0) { \
        BOOL _r = (call_expr); \
        g_catch = 0; \
        CHECK(0, "%s: expected AV, got ret=%d err=%lu", (label), (int)_r, (unsigned long)GetLastError()); \
    } else { \
        CHECK(g_exc_code == EXCEPTION_ACCESS_VIOLATION, "%s: exc=0x%lX", (label), (unsigned long)g_exc_code); \
    } \
} while (0)

/* S124-OPEN-8: CryptUnprotectData short non-DPAPI garbage -> ERROR_INVALID_PARAMETER (87),
 * longer (>= 56B) non-DPAPI garbage & tampered blobs -> ERROR_INVALID_DATA (13). */
static void test_open8_dpapi_garbage(void)
{
    static const BYTE garb32[32] = "NOT_A_DPAPI_BLOB_12345678901234";
    BYTE garb1[1] = { 0x42 };
    BYTE garb55[55];
    BYTE garb96[96];
    memset(garb55, 0x55, sizeof garb55);
    for (int i = 0; i < 96; i++) garb96[i] = (BYTE)(i * 13 + 5);

    DATA_BLOB out = { 0, NULL };
    DATA_BLOB in32 = { sizeof garb32, (BYTE *)garb32 };
    SetLastError(0x12345678);
    CHECK(!CryptUnprotectData(&in32, NULL, NULL, NULL, NULL, 0, &out) &&
          GetLastError() == ERROR_INVALID_PARAMETER,
          "OPEN-8: 32B garbage want 87 got %lu", (unsigned long)GetLastError());

    DATA_BLOB in1 = { sizeof garb1, garb1 };
    SetLastError(0x12345678);
    CHECK(!CryptUnprotectData(&in1, NULL, NULL, NULL, NULL, 0, &out) &&
          GetLastError() == ERROR_INVALID_PARAMETER,
          "OPEN-8: 1B garbage want 87 got %lu", (unsigned long)GetLastError());

    DATA_BLOB in55 = { sizeof garb55, garb55 };
    SetLastError(0x12345678);
    CHECK(!CryptUnprotectData(&in55, NULL, NULL, NULL, NULL, 0, &out) &&
          GetLastError() == ERROR_INVALID_PARAMETER,
          "OPEN-8: 55B garbage want 87 got %lu", (unsigned long)GetLastError());

    DATA_BLOB in96 = { sizeof garb96, garb96 };
    SetLastError(0x12345678);
    CHECK(!CryptUnprotectData(&in96, NULL, NULL, NULL, NULL, 0, &out) &&
          GetLastError() == ERROR_INVALID_DATA,
          "OPEN-8: 96B garbage want 13 got %lu", (unsigned long)GetLastError());

    /* Tampered real blob and wrong entropy remain ERROR_INVALID_DATA (13) */
    BYTE msg[] = "hello";
    BYTE s1[] = "SALT1", s2[] = "SALT2";
    DATA_BLOB p = { 5, msg }, e1 = { 5, s1 }, e2 = { 5, s2 }, enc = { 0, NULL }, dec = { 0, NULL };
    CHECK(CryptProtectData(&p, L"d", &e1, NULL, NULL, 0, &enc) && enc.pbData, "OPEN-8: protect");
    if (enc.pbData) {
        SetLastError(0x12345678);
        CHECK(!CryptUnprotectData(&enc, NULL, &e2, NULL, NULL, 0, &dec) &&
              GetLastError() == ERROR_INVALID_DATA,
              "OPEN-8: wrong entropy want 13 got %lu", (unsigned long)GetLastError());
        enc.pbData[enc.cbData - 1] ^= 1;
        SetLastError(0x12345678);
        CHECK(!CryptUnprotectData(&enc, NULL, &e1, NULL, NULL, 0, &dec) &&
              GetLastError() == ERROR_INVALID_DATA,
              "OPEN-8: tampered blob want 13 got %lu", (unsigned long)GetLastError());
        LocalFree(enc.pbData);
    }
}

/* S124-OPEN-9: CryptProtectMemory / CryptUnprotectMemory accept flags == 4 (RTL_ENCRYPT_OPTION_FOR_SYSTEM) */
static void test_open9_protect_memory_flag4(void)
{
    BYTE b16[16], orig16[16];
    memcpy(orig16, "0123456789ABCDEF", 16);
    memcpy(b16, orig16, 16);

    SetLastError(0x12345678);
    CHECK(CryptProtectMemory(b16, 16, 4) && GetLastError() == 0x12345678,
          "OPEN-9: flags=4 16B protect err=%lu", (unsigned long)GetLastError());
    CHECK(memcmp(b16, orig16, 16) != 0, "OPEN-9: flags=4 ciphertext changed");
    SetLastError(0x12345678);
    CHECK(CryptUnprotectMemory(b16, 16, 4) && GetLastError() == 0x12345678,
          "OPEN-9: flags=4 16B unprotect err=%lu", (unsigned long)GetLastError());
    CHECK(memcmp(b16, orig16, 16) == 0, "OPEN-9: flags=4 plaintext restored");

    /* 8-byte multiple with flags=4 */
    BYTE b8[8] = "ABCDEFGH", orig8[8] = "ABCDEFGH";
    SetLastError(0x12345678);
    CHECK(CryptProtectMemory(b8, 8, 4) && memcmp(b8, orig8, 8) != 0 &&
          CryptUnprotectMemory(b8, 8, 4) && memcmp(b8, orig8, 8) == 0,
          "OPEN-9: flags=4 8B roundtrip");

    /* Invalid flags (3, 5, 7) still fail ERROR_INVALID_PARAMETER (87) */
    DWORD bad_flags[] = { 3, 5, 7 };
    for (int i = 0; i < 3; i++) {
        SetLastError(0x12345678);
        CHECK(!CryptProtectMemory(b16, 16, bad_flags[i]) && GetLastError() == ERROR_INVALID_PARAMETER,
              "OPEN-9: flags=%lu protect want 87 got %lu", (unsigned long)bad_flags[i], (unsigned long)GetLastError());
        SetLastError(0x12345678);
        CHECK(!CryptUnprotectMemory(b16, 16, bad_flags[i]) && GetLastError() == ERROR_INVALID_PARAMETER,
              "OPEN-9: flags=%lu unprotect want 87 got %lu", (unsigned long)bad_flags[i], (unsigned long)GetLastError());
    }
}

/* S124-OPEN-10: LookupAccountSidW/A raise AV on peUse == NULL or NULL name/dom with large *len */
static void test_open10_lookup_sid_nulls(void)
{
    PSID ev = NULL;
    CHECK(ConvertStringSidToSidW(L"S-1-1-0", &ev) && ev, "OPEN-10: parse S-1-1-0");
    if (!ev) return;

    WCHAR wn[64], wd[64];
    char an[64], ad[64];
    DWORD nl, dl;
    SID_NAME_USE use = 0;

    /* Valid size query with NULL buffers and 0 lengths still returns FALSE / 122 */
    nl = 0; dl = 0;
    SetLastError(0x12345678);
    CHECK(!LookupAccountSidW(NULL, ev, NULL, &nl, NULL, &dl, &use) &&
          GetLastError() == ERROR_INSUFFICIENT_BUFFER && nl == 9 && dl == 1,
          "OPEN-10: size query W err=%lu nl=%lu dl=%lu", (unsigned long)GetLastError(), (unsigned long)nl, (unsigned long)dl);

    /* peUse == NULL raises AV (W and A) */
    nl = 64; dl = 64;
    EXPECT_AV("OPEN-10: LookupAccountSidW peUse=NULL", LookupAccountSidW(NULL, ev, wn, &nl, wd, &dl, NULL));
    nl = 64; dl = 64;
    EXPECT_AV("OPEN-10: LookupAccountSidA peUse=NULL", LookupAccountSidA(NULL, ev, an, &nl, ad, &dl, NULL));

    /* name == NULL or dom == NULL with sufficient lengths raises AV (W and A) */
    nl = 64; dl = 64;
    EXPECT_AV("OPEN-10: LookupAccountSidW name=NULL nl=64", LookupAccountSidW(NULL, ev, NULL, &nl, wd, &dl, &use));
    nl = 64; dl = 64;
    EXPECT_AV("OPEN-10: LookupAccountSidW dom=NULL dl=64", LookupAccountSidW(NULL, ev, wn, &nl, NULL, &dl, &use));
    nl = 64; dl = 64;
    EXPECT_AV("OPEN-10: LookupAccountSidA name=NULL nl=64", LookupAccountSidA(NULL, ev, NULL, &nl, ad, &dl, &use));
    nl = 64; dl = 64;
    EXPECT_AV("OPEN-10: LookupAccountSidA dom=NULL dl=64", LookupAccountSidA(NULL, ev, an, &nl, NULL, &dl, &use));

    /* Non-NULL read-only page keeps ERROR_NOACCESS (998) */
    void *ro = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READONLY);
    if (ro) {
        nl = 64; dl = 64;
        SetLastError(0);
        CHECK(!LookupAccountSidW(NULL, ev, (LPWSTR)ro, &nl, wd, &dl, &use) && GetLastError() == ERROR_NOACCESS,
              "OPEN-10: ro name keeps 998 got %lu", (unsigned long)GetLastError());
        VirtualFree(ro, 0, MEM_RELEASE);
    }
    LocalFree(ev);
}

/* S124-OPEN-11: LookupAccountNameW/A partial-fail leaves dom untouched, rejects "LocalSystem", AV on peUse==NULL */
static void test_open11_lookup_name(void)
{
    BYTE sbuf[68];
    WCHAR wd[64];
    char ad[64];
    DWORD sl, dl;
    SID_NAME_USE use = 0;

    /* Partial-fail (sid == NULL, sl == 0, large dom) leaves dom untouched (W) */
    wcscpy(wd, L"ZZZZ");
    sl = 0; dl = 64;
    SetLastError(0x12345678);
    CHECK(!LookupAccountNameW(NULL, L"Everyone", NULL, &sl, wd, &dl, &use) &&
          GetLastError() == ERROR_INSUFFICIENT_BUFFER && sl == 12 && dl == 1 &&
          wcscmp(wd, L"ZZZZ") == 0,
          "OPEN-11: W sid=NULL dom untouched (err=%lu sl=%lu dl=%lu wd[0]=%u)",
          (unsigned long)GetLastError(), (unsigned long)sl, (unsigned long)dl, (unsigned)wd[0]);

    /* Partial-fail with non-NULL short sid (sl == 4) also leaves dom untouched (W & A) */
    wcscpy(wd, L"ZZZZ");
    sl = 4; dl = 64;
    SetLastError(0x12345678);
    CHECK(!LookupAccountNameW(NULL, L"NT AUTHORITY\\SYSTEM", sbuf, &sl, wd, &dl, &use) &&
          GetLastError() == ERROR_INSUFFICIENT_BUFFER && sl == 12 && dl == 13 &&
          wcscmp(wd, L"ZZZZ") == 0,
          "OPEN-11: W short sid dom untouched (wd[0]=%u)", (unsigned)wd[0]);

    strcpy(ad, "ZZZZ");
    sl = 0; dl = 64;
    SetLastError(0x12345678);
    CHECK(!LookupAccountNameA(NULL, "Everyone", NULL, &sl, ad, &dl, &use) &&
          GetLastError() == ERROR_INSUFFICIENT_BUFFER && sl == 12 && dl == 1 &&
          strcmp(ad, "ZZZZ") == 0,
          "OPEN-11: A sid=NULL dom untouched (err=%lu sl=%lu dl=%lu ad[0]=%u)",
          (unsigned long)GetLastError(), (unsigned long)sl, (unsigned long)dl, (unsigned)(unsigned char)ad[0]);

    strcpy(ad, "ZZZZ");
    sl = 4; dl = 64;
    SetLastError(0x12345678);
    CHECK(!LookupAccountNameA(NULL, "NT AUTHORITY\\SYSTEM", sbuf, &sl, ad, &dl, &use) &&
          GetLastError() == ERROR_INSUFFICIENT_BUFFER && sl == 12 && dl == 13 &&
          strcmp(ad, "ZZZZ") == 0,
          "OPEN-11: A short sid dom untouched (ad[0]=%u)", (unsigned)(unsigned char)ad[0]);

    /* "LocalSystem" is NOT mapped by LSA LookupAccountNameW/A (Win11 26100 -> ERROR_NONE_MAPPED 1332) */
    sl = sizeof sbuf; dl = 64;
    SetLastError(0x12345678);
    CHECK(!LookupAccountNameW(NULL, L"LocalSystem", sbuf, &sl, wd, &dl, &use) &&
          GetLastError() == ERROR_NONE_MAPPED,
          "OPEN-11: LocalSystem W want 1332 got %lu", (unsigned long)GetLastError());

    sl = sizeof sbuf; dl = 64;
    SetLastError(0x12345678);
    CHECK(!LookupAccountNameA(NULL, "LocalSystem", sbuf, &sl, ad, &dl, &use) &&
          GetLastError() == ERROR_NONE_MAPPED,
          "OPEN-11: LocalSystem A want 1332 got %lu", (unsigned long)GetLastError());

    /* "NT AUTHORITY\\SYSTEM" still resolves */
    sl = sizeof sbuf; dl = 64;
    CHECK(LookupAccountNameW(NULL, L"NT AUTHORITY\\SYSTEM", sbuf, &sl, wd, &dl, &use) &&
          use == SidTypeWellKnownGroup && wcscmp(wd, L"NT AUTHORITY") == 0,
          "OPEN-11: NT AUTHORITY\\SYSTEM still resolves");

    /* peUse == NULL raises AV (W and A) */
    sl = sizeof sbuf; dl = 64;
    EXPECT_AV("OPEN-11: LookupAccountNameW peUse=NULL", LookupAccountNameW(NULL, L"Everyone", sbuf, &sl, wd, &dl, NULL));
    sl = sizeof sbuf; dl = 64;
    EXPECT_AV("OPEN-11: LookupAccountNameA peUse=NULL", LookupAccountNameA(NULL, "Everyone", sbuf, &sl, ad, &dl, NULL));
}

/* S124-OPEN-13: CredEnumerateW/A zeroes *count and *out before failing ERROR_INVALID_FLAGS / ERROR_INVALID_PARAMETER */
static void test_open13_cred_enumerate_zero_out(void)
{
    DWORD cnt = 0x5555;
    PCREDENTIALW *arrw = (PCREDENTIALW *)(uintptr_t)0xDEADBEEF;
    SetLastError(0x12345678);
    CHECK(!CredEnumerateW(L"S124_W2_*", CRED_ENUMERATE_ALL_CREDENTIALS, &cnt, &arrw) &&
          GetLastError() == ERROR_INVALID_FLAGS && cnt == 0 && arrw == NULL,
          "OPEN-13: W ALL+filter err=%lu cnt=%lu arr=%p",
          (unsigned long)GetLastError(), (unsigned long)cnt, (void *)arrw);

    PCREDENTIALA *arra = (PCREDENTIALA *)(uintptr_t)0xDEADBEEF;
    cnt = 0x7777;
    SetLastError(0x12345678);
    CHECK(!CredEnumerateA("S124_W2_*", CRED_ENUMERATE_ALL_CREDENTIALS, &cnt, &arra) &&
          GetLastError() == ERROR_INVALID_FLAGS && cnt == 0 && arra == NULL,
          "OPEN-13: A ALL+filter err=%lu cnt=%lu arr=%p",
          (unsigned long)GetLastError(), (unsigned long)cnt, (void *)arra);

    cnt = 0x3333;
    arrw = (PCREDENTIALW *)(uintptr_t)0xCAFEBABE;
    SetLastError(0x12345678);
    CHECK(!CredEnumerateW(NULL, 2, &cnt, &arrw) &&
          GetLastError() == ERROR_INVALID_PARAMETER && cnt == 0 && arrw == NULL,
          "OPEN-13: W bad flags err=%lu cnt=%lu arr=%p",
          (unsigned long)GetLastError(), (unsigned long)cnt, (void *)arrw);

    /* End-to-end session credential write -> enumerate -> flag conflict zeroes count -> delete */
    WCHAR target[64], pat[64];
    swprintf(target, 64, L"S124_W2_Cred_%lu_A", (unsigned long)GetCurrentProcessId());
    swprintf(pat, 64, L"S124_W2_Cred_%lu_*", (unsigned long)GetCurrentProcessId());
    BYTE pw[] = "pw123";
    CREDENTIALW c;
    memset(&c, 0, sizeof c);
    c.Type = CRED_TYPE_GENERIC;
    c.TargetName = target;
    c.CredentialBlobSize = 5;
    c.CredentialBlob = pw;
    c.Persist = CRED_PERSIST_SESSION;
    c.UserName = (LPWSTR)L"alice";
    CHECK(CredWriteW(&c, 0), "OPEN-13: CredWriteW err=%lu", (unsigned long)GetLastError());

    cnt = 0; arrw = NULL;
    CHECK(CredEnumerateW(pat, 0, &cnt, &arrw) && cnt == 1 && arrw != NULL,
          "OPEN-13: CredEnumerateW match cnt=%lu", (unsigned long)cnt);
    if (arrw) CredFree(arrw);

    SetLastError(0x12345678);
    CHECK(!CredEnumerateW(pat, CRED_ENUMERATE_ALL_CREDENTIALS, &cnt, &arrw) &&
          GetLastError() == ERROR_INVALID_FLAGS && cnt == 0 && arrw == NULL,
          "OPEN-13: CredEnumerateW after match zeroes cnt=%lu arr=%p", (unsigned long)cnt, (void *)arrw);

    CHECK(CredDeleteW(target, CRED_TYPE_GENERIC, 0), "OPEN-13: CredDeleteW");
}

int main(void)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    PVOID veh = AddVectoredExceptionHandler(1, veh_handler);
    test_open8_dpapi_garbage();
    test_open9_protect_memory_flag4();
    test_open10_lookup_sid_nulls();
    test_open11_lookup_name();
    test_open13_cred_enumerate_zero_out();
    if (veh) RemoveVectoredExceptionHandler(veh);
    if (g_fails) {
        printf("TEST_S124_W2_SEC_DPAPI_1440 FAILED (%d)\n", g_fails);
        return 1;
    }
    printf("TEST_S124_W2_SEC_DPAPI_1440 OK\n");
    return 0;
}

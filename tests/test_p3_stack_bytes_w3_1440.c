/* Dual-arch regression test for all 33 sechost Win11 26100 i386 __stdcall arity fixes. */
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <wchar.h>

static int g_pass = 0;
static int g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; printf("FAIL [%d]: " fmt "\n", __LINE__, ##__VA_ARGS__); } \
} while (0)

#if defined(__i386__)
/* Call a __stdcall function with `nargs` 32-bit args, verify ESP popped == nargs*4,
 * and restore ESP if mismatched so failures report cleanly instead of corrupting the frame. */
static DWORD call_stdcall_chk(FARPROC fn, int nargs, const uintptr_t *args, int *popped_out)
{
    uintptr_t ax = (uintptr_t)fn;
    int cnt = nargs;
    int delta = 0;
    __asm__ __volatile__(
        "movl %%esp, %%esi\n\t"
        "testl %%ecx, %%ecx\n\t"
        "jz 2f\n\t"
        "1:\n\t"
        "decl %%ecx\n\t"
        "pushl (%%edi,%%ecx,4)\n\t"
        "jnz 1b\n\t"
        "2:\n\t"
        "call *%%eax\n\t"
        "movl %%esp, %%edx\n\t"
        "movl %%esi, %%esp\n\t"
        "subl %%esi, %%edx\n\t"
        : "+a"(ax), "=d"(delta), "+c"(cnt)
        : "D"(args)
        : "esi", "memory", "cc"
    );
    *popped_out = nargs * 4 + delta;
    return (DWORD)ax;
}
#else
static DWORD call_stdcall_chk(FARPROC fn, int nargs, const uintptr_t *a, int *popped_out)
{
    *popped_out = nargs * 4;
    switch (nargs) {
    case 1: return ((DWORD (WINAPI *)(uintptr_t))(void *)fn)(a[0]);
    case 2: return ((DWORD (WINAPI *)(uintptr_t, uintptr_t))(void *)fn)(a[0], a[1]);
    case 3: return ((DWORD (WINAPI *)(uintptr_t, uintptr_t, uintptr_t))(void *)fn)(a[0], a[1], a[2]);
    case 4: return ((DWORD (WINAPI *)(uintptr_t, uintptr_t, uintptr_t, uintptr_t))(void *)fn)(a[0], a[1], a[2], a[3]);
    case 5: return ((DWORD (WINAPI *)(uintptr_t, uintptr_t, uintptr_t, uintptr_t, uintptr_t))(void *)fn)(a[0], a[1], a[2], a[3], a[4]);
    case 6: return ((DWORD (WINAPI *)(uintptr_t, uintptr_t, uintptr_t, uintptr_t, uintptr_t, uintptr_t))(void *)fn)(a[0], a[1], a[2], a[3], a[4], a[5]);
    case 7: return ((DWORD (WINAPI *)(uintptr_t, uintptr_t, uintptr_t, uintptr_t, uintptr_t, uintptr_t, uintptr_t))(void *)fn)(a[0], a[1], a[2], a[3], a[4], a[5], a[6]);
    case 8: return ((DWORD (WINAPI *)(uintptr_t, uintptr_t, uintptr_t, uintptr_t, uintptr_t, uintptr_t, uintptr_t, uintptr_t))(void *)fn)(a[0], a[1], a[2], a[3], a[4], a[5], a[6], a[7]);
    case 9: return ((DWORD (WINAPI *)(uintptr_t, uintptr_t, uintptr_t, uintptr_t, uintptr_t, uintptr_t, uintptr_t, uintptr_t, uintptr_t))(void *)fn)(a[0], a[1], a[2], a[3], a[4], a[5], a[6], a[7], a[8]);
    default: return 0;
    }
}
#endif

static DWORD invoke_chk(HMODULE mod, const char *name, int want_bytes, const uintptr_t *args)
{
    FARPROC fn = GetProcAddress(mod, name);
    CHECK(fn != NULL, "resolve %s", name);
    if (!fn) return (DWORD)-1;
    int popped = -1;
    DWORD r = call_stdcall_chk(fn, want_bytes / 4, args, &popped);
    CHECK(popped == want_bytes, "%s stack pop=%d expected=%d", name, popped, want_bytes);
    return r;
}

int main(void)
{
    HMODULE hsec = LoadLibraryW(L"sechost.dll");
    HMODULE hadv = LoadLibraryW(L"advapi32.dll");
    CHECK(hsec != NULL && hadv != NULL, "LoadLibrary sechost/advapi32");
    if (!hsec || !hadv) return 1;

    /* 1-2. BuildSecurityDescriptorForSharingAccess (@16) & Ex (@20) */
    {
        void *sd1 = NULL, *sd2 = NULL;
        uintptr_t a1[4] = { 0, 0, 0, (uintptr_t)&sd1 };
        DWORD r1 = invoke_chk(hsec, "BuildSecurityDescriptorForSharingAccess", 16, a1);
        CHECK(r1 == ERROR_SUCCESS && sd1 != NULL, "BuildSecurityDescriptorForSharingAccess rc=%lu", (unsigned long)r1);
        if (sd1) LocalFree(sd1);

        uintptr_t a2[5] = { 0, 0, 0, 0, (uintptr_t)&sd2 };
        DWORD r2 = invoke_chk(hsec, "BuildSecurityDescriptorForSharingAccessEx", 20, a2);
        CHECK(r2 == ERROR_SUCCESS && sd2 != NULL, "BuildSecurityDescriptorForSharingAccessEx rc=%lu", (unsigned long)r2);
        if (sd2) LocalFree(sd2);
    }

    /* 3-6. Isolation containers & mitigation policy */
    {
        void *sid = NULL;
        uintptr_t ac[4] = { (uintptr_t)L"w1440_iso_test", (uintptr_t)L"Disp", (uintptr_t)L"Desc", (uintptr_t)&sid };
        DWORD rc = invoke_chk(hsec, "CreateIsolationContainer", 16, ac);
        CHECK(rc == ERROR_SUCCESS && sid != NULL, "CreateIsolationContainer rc=%lu", (unsigned long)rc);
        if (sid) LocalFree(sid);

        uintptr_t ad[3] = { (uintptr_t)L"w1440_iso_test", 0, 0 };
        DWORD rd = invoke_chk(hsec, "DeleteIsolationContainer", 12, ad);
        CHECK(rd == ERROR_SUCCESS, "DeleteIsolationContainer rc=%lu", (unsigned long)rd);

        uintptr_t ap[7] = { 0, 0, 0, 0, 0, 0, 0 };
        SetLastError(0);
        DWORD rp = invoke_chk(hsec, "CreateIsolatedProcess", 28, ap);
        CHECK(rp == FALSE && GetLastError() == ERROR_NOT_SUPPORTED,
              "CreateIsolatedProcess rc=%lu gle=%lu", (unsigned long)rp, (unsigned long)GetLastError());

        DWORD pol = 0xDEADBEEFu;
        uintptr_t am[4] = { (uintptr_t)L"C:\\Windows\\System32\\cmd.exe", (uintptr_t)&pol, 0, 0 };
        DWORD rm = invoke_chk(hsec, "GetEmbeddedImageMitigationPolicy", 16, am);
        CHECK(rm == ERROR_SUCCESS && pol == 0, "GetEmbeddedImageMitigationPolicy rc=%lu pol=%lu",
              (unsigned long)rm, (unsigned long)pol);
    }

    /* 7-15. SDDL conditional ACE / attribute / operator / operand helpers */
    {
        WCHAR ch = 0;
        uintptr_t agc[2] = { 10, (uintptr_t)&ch };
        DWORD rgc = invoke_chk(hsec, "GetCharFromDigit", 8, agc);
        CHECK(rgc == ERROR_SUCCESS && ch == L'A', "GetCharFromDigit(10) rc=%lu ch=%u", (unsigned long)rgc, (unsigned)ch);

        const WCHAR raw[] = L"a!b";
        WCHAR *enc = NULL, *dec = NULL;
        uintptr_t ae[3] = { (uintptr_t)raw, 3, (uintptr_t)&enc };
        DWORD re = invoke_chk(hsec, "EncodeAttributeName", 12, ae);
        CHECK(re == ERROR_SUCCESS && enc != NULL && wcscmp(enc, L"a%0021b") == 0,
              "EncodeAttributeName rc=%lu", (unsigned long)re);
        if (enc) {
            uintptr_t ad[3] = { (uintptr_t)enc, (DWORD)wcslen(enc), (uintptr_t)&dec };
            DWORD rd = invoke_chk(hsec, "DecodeAttributeName", 12, ad);
            CHECK(rd == ERROR_SUCCESS && dec != NULL && wcscmp(dec, raw) == 0,
                  "DecodeAttributeName rc=%lu", (unsigned long)rd);
            if (dec) LocalFree(dec);
            LocalFree(enc);
        }

        uintptr_t aoi[1] = { (uintptr_t)L"Exists" };
        DWORD idx = invoke_chk(hsec, "GetOperatorIndexByToken", 4, aoi);
        CHECK(idx != (DWORD)-1, "GetOperatorIndexByToken(Exists) idx=%lu", (unsigned long)idx);

        uintptr_t aoc[1] = { idx };
        DWORD code = invoke_chk(hsec, "GetOperatorCodeAtIndex", 4, aoc);
        CHECK((code & 0xFFu) == 0x87u, "GetOperatorCodeAtIndex(%lu) code=0x%lx", (unsigned long)idx, (unsigned long)code);

        uintptr_t aou[1] = { idx };
        DWORD un = invoke_chk(hsec, "GetOperatorUnaryAtIndex", 4, aou);
        CHECK(un == TRUE, "GetOperatorUnaryAtIndex(%lu) un=%lu", (unsigned long)idx, (unsigned long)un);

        BYTE opbuf[11] = { 0x01, 42, 0, 0, 0, 0, 0, 0, 0, 0, 0 };
        DWORD consumed = 0;
        void *val = NULL;
        uintptr_t aov[9] = { (uintptr_t)opbuf, sizeof(opbuf), (uintptr_t)&consumed, (uintptr_t)&val, 0, 0, 0, 0, 0 };
        DWORD rov = invoke_chk(hsec, "GetOperandValue", 36, aov);
        CHECK(rov == ERROR_SUCCESS && consumed == 11 && val != NULL, "GetOperandValue rc=%lu", (unsigned long)rov);
        if (val) LocalFree(val);

        WCHAR *pstr = NULL;
        DWORD plen = 0;
        uintptr_t apv[8] = { (uintptr_t)opbuf, sizeof(opbuf), (uintptr_t)&pstr, (uintptr_t)&plen, 0, 0, 0, 0 };
        DWORD rpv = invoke_chk(hsec, "GetPrintableOperandValue", 32, apv);
        CHECK(rpv == ERROR_SUCCESS && pstr != NULL && wcscmp(pstr, L"42") == 0,
              "GetPrintableOperandValue rc=%lu", (unsigned long)rpv);
        if (pstr) LocalFree(pstr);

        void *sid = NULL;
        DWORD sid_len = 0;
        uintptr_t als[8] = { (uintptr_t)L"S-1-1-0", (uintptr_t)&sid, (uintptr_t)&sid_len, 0, 0, 0, 0, 0 };
        DWORD rls = invoke_chk(hsec, "LocalGetSidForString", 32, als);
        CHECK(rls == ERROR_SUCCESS && sid != NULL && sid_len >= 12,
              "LocalGetSidForString rc=%lu len=%lu", (unsigned long)rls, (unsigned long)sid_len);
        if (sid) LocalFree(sid);
    }

    /* 16-18. Identity Providers */
    {
        void *info = (void *)(uintptr_t)1;
        uintptr_t a1[1] = { (uintptr_t)&info };
        DWORD r1 = invoke_chk(hsec, "GetDefaultIdentityProvider", 4, a1);
        CHECK(r1 == ERROR_NOT_FOUND && info == NULL, "GetDefaultIdentityProvider rc=%lu", (unsigned long)r1);

        GUID g = {0};
        info = (void *)(uintptr_t)1;
        uintptr_t a2[3] = { (uintptr_t)&g, (uintptr_t)&info, 0 };
        DWORD r2 = invoke_chk(hsec, "GetIdentityProviderInfoByGUID", 12, a2);
        CHECK(r2 == ERROR_NOT_FOUND && info == NULL, "GetIdentityProviderInfoByGUID rc=%lu", (unsigned long)r2);

        info = (void *)(uintptr_t)1;
        uintptr_t a3[3] = { (uintptr_t)L"MicrosoftAccount", (uintptr_t)&info, 0 };
        DWORD r3 = invoke_chk(hsec, "GetIdentityProviderInfoByName", 12, a3);
        CHECK(r3 == ERROR_NOT_FOUND && info == NULL, "GetIdentityProviderInfoByName rc=%lu", (unsigned long)r3);
    }

    /* 19-33. SCM / Service / Svchost / PnP / Power / RPC / LSA */
    {
        HANDLE tok = NULL;
        uintptr_t agt[3] = { GetCurrentProcessId(), (uintptr_t)&tok, 0 };
        DWORD rgt = invoke_chk(hsec, "GetServiceProcessToken", 12, agt);
        CHECK(rgt == ERROR_SUCCESS && tok != NULL, "GetServiceProcessToken rc=%lu", (unsigned long)rgt);
        if (tok) CloseHandle(tok);

        uintptr_t asv[1] = { (uintptr_t)(void *)0x1234 };
        DWORD rsv = invoke_chk(hsec, "I_RegisterSvchostNotificationCallback", 4, asv);
        CHECK(rsv == ERROR_SUCCESS, "I_RegisterSvchostNotificationCallback rc=%lu", (unsigned long)rsv);

        uintptr_t apr[2] = { (uintptr_t)(void *)0x1234, 1 };
        DWORD rpr = invoke_chk(hsec, "I_ScRegisterPreshutdownRestart", 8, apr);
        CHECK(rpr == ERROR_SUCCESS, "I_ScRegisterPreshutdownRestart rc=%lu", (unsigned long)rpr);
        DWORD rpr_adv = invoke_chk(hadv, "I_ScRegisterPreshutdownRestart", 8, apr);
        CHECK(rpr_adv == ERROR_SUCCESS, "advapi32!I_ScRegisterPreshutdownRestart rc=%lu", (unsigned long)rpr_adv);

        uintptr_t aba[1] = { (uintptr_t)"localhost" };
        DWORD rba = invoke_chk(hsec, "I_ScRpcBindA", 4, aba);
        CHECK(rba == RPC_S_SERVER_UNAVAILABLE, "I_ScRpcBindA rc=%lu", (unsigned long)rba);

        uintptr_t abw[1] = { (uintptr_t)L"localhost" };
        DWORD rbw = invoke_chk(hsec, "I_ScRpcBindW", 4, abw);
        CHECK(rbw == RPC_S_SERVER_UNAVAILABLE, "I_ScRpcBindW rc=%lu", (unsigned long)rbw);

        DWORD pnp_res = 99;
        uintptr_t apnp[7] = { (uintptr_t)(void *)0x1234, 0, 0, 0, 0, (uintptr_t)&pnp_res, 0 };
        DWORD rpnp = invoke_chk(hsec, "I_ScSendPnPMessage", 28, apnp);
        CHECK(rpnp == ERROR_SUCCESS && pnp_res == ERROR_SUCCESS, "I_ScSendPnPMessage rc=%lu", (unsigned long)rpnp);
        pnp_res = 99;
        DWORD rpnp_adv = invoke_chk(hadv, "I_ScSendPnPMessage", 28, apnp);
        CHECK(rpnp_adv == ERROR_SUCCESS && pnp_res == ERROR_SUCCESS, "advapi32!I_ScSendPnPMessage rc=%lu", (unsigned long)rpnp_adv);

        HANDLE vh = (HANDLE)(uintptr_t)1;
        uintptr_t avs[4] = { 0, (uintptr_t)L"PlugPlay", (uintptr_t)&vh, 0 };
        DWORD rvs = invoke_chk(hsec, "I_ScValidatePnPService", 16, avs);
        CHECK(rvs == ERROR_SUCCESS && vh == NULL, "I_ScValidatePnPService rc=%lu", (unsigned long)rvs);
        vh = (HANDLE)(uintptr_t)1;
        DWORD rvs_adv = invoke_chk(hadv, "I_ScValidatePnPService", 16, avs);
        CHECK(rvs_adv == ERROR_SUCCESS && vh == NULL, "advapi32!I_ScValidatePnPService rc=%lu", (unsigned long)rvs_adv);

        void *bind = (void *)(uintptr_t)1;
        uintptr_t albc[5] = { (uintptr_t)L"ep", 0, 0, (uintptr_t)&bind, 0 };
        DWORD rlbc = invoke_chk(hsec, "LocalRpcBindingCreateWithSecurity", 20, albc);
        CHECK(rlbc == ERROR_CALL_NOT_IMPLEMENTED && bind == NULL,
              "LocalRpcBindingCreateWithSecurity rc=%lu", (unsigned long)rlbc);

        uintptr_t alba[2] = { (uintptr_t)(void *)0x1234, 0 };
        DWORD rlba = invoke_chk(hsec, "LocalRpcBindingSetAuthInfoEx", 8, alba);
        CHECK(rlba == ERROR_CALL_NOT_IMPLEMENTED, "LocalRpcBindingSetAuthInfoEx rc=%lu", (unsigned long)rlba);

        HANDLE pol = NULL;
        struct { ULONG Len; HANDLE Root; void *Name; ULONG Attrs; void *Sd; void *Qos; } oa = { sizeof(oa), 0, 0, 0, 0, 0 };
        uintptr_t alop[6] = { 0, (uintptr_t)&oa, 0x00000001u, 0, (uintptr_t)&pol, 0 };
        DWORD rlop = invoke_chk(hsec, "LsaIOpenPolicyWithCreds", 24, alop);
        CHECK(rlop == 0 && pol != NULL, "LsaIOpenPolicyWithCreds st=0x%lx", (unsigned long)rlop);
        if (pol) {
            typedef LONG (WINAPI *pLsaClose)(HANDLE);
            pLsaClose fnClose = (pLsaClose)GetProcAddress(hsec, "LsaLookupClose");
            if (fnClose) fnClose(pol);
        }

        WCHAR ubuf[64] = {0};
        DWORD ucch = 64;
        LUID luid = { 1, 0 };
        uintptr_t aqus[5] = { (uintptr_t)L"OneSyncSvc", (uintptr_t)&luid, (uintptr_t)ubuf, (uintptr_t)&ucch, 0 };
        DWORD rqus = invoke_chk(hsec, "QueryUserServiceName", 20, aqus);
        CHECK(rqus == ERROR_SUCCESS && wcscmp(ubuf, L"OneSyncSvc") == 0,
              "QueryUserServiceName rc=%lu", (unsigned long)rqus);

        ubuf[0] = 0; ucch = 64;
        uintptr_t aquc[5] = { (uintptr_t)L"CDPUserSvc", 0, (uintptr_t)ubuf, (uintptr_t)&ucch, 0 };
        DWORD rquc = invoke_chk(hsec, "QueryUserServiceNameForContext", 20, aquc);
        CHECK(rquc == ERROR_SUCCESS && wcscmp(ubuf, L"CDPUserSvc") == 0,
              "QueryUserServiceNameForContext rc=%lu", (unsigned long)rquc);

        uintptr_t arsc[3] = { (uintptr_t)(void *)0x1234, 0, 0 };
        DWORD rrsc = invoke_chk(hsec, "ReparseServiceConfig", 12, arsc);
        CHECK(rrsc == ERROR_SUCCESS, "ReparseServiceConfig rc=%lu", (unsigned long)rrsc);

        uintptr_t arcc[1] = { (uintptr_t)L"internetClient" };
        DWORD rrcc = invoke_chk(hsec, "RpcClientCapabilityCheck", 4, arcc);
        CHECK(rrcc == ERROR_SUCCESS, "RpcClientCapabilityCheck rc=%lu", (unsigned long)rrcc);

        uintptr_t aspm[5] = { (uintptr_t)(void *)0x1234, 0, 0, 0, 0 };
        DWORD rspm = invoke_chk(hsec, "ScSendSynchronousPowerMessage", 20, aspm);
        CHECK(rspm == ERROR_SUCCESS, "ScSendSynchronousPowerMessage rc=%lu", (unsigned long)rspm);
    }

    printf("test_p3_stack_bytes_w3_1440: %d passed, %d failed\n", g_pass, g_fail);
    if (g_fail == 0) printf("TEST_P3_STACK_BYTES_W3_1440 OK\n");
    return g_fail ? 1 : 0;
}

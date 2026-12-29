/* Wave 1440 P3 regressions:
 *  - RG-6 (src/reg_exe.cpp): reg query /f with /k, /d, /v, /s, /c, /e, wildcards, syntax validation, /reg:32|/reg:64.
 *  - R9   (src/registry.cpp, verified fixed): deleting values one-by-one keeps creation-order enumeration intact.
 *  - CT-7 (src/crypt_cmsg*.cpp, verified fixed): concurrent CryptMsgUpdate/GetParam/Control on one HCRYPTMSG. */
#include "cli_run.h"
#include <stdlib.h>
#include <wincrypt.h>

#define BASE_KEY "Software\\TitaniaP3RegCryptMsg1440"
#define REG "C:\\windows\\system32\\reg.exe "
#define ENC (X509_ASN_ENCODING | PKCS_7_ASN_ENCODING)

static int reg(const char *args)
{
    char c[2048];
    snprintf(c, sizeof c, REG "%s", args);
    return run(c);
}

static void test_rg6_reg_query_k(void)
{
    RegDeleteTreeA(HKEY_CURRENT_USER, BASE_KEY);

    /* Build test hierarchy */
    CHECK(reg("add HKCU\\" BASE_KEY " /v AlphaVal /d \"HelloNeedleWorld\" /f") == 0);
    CHECK(reg("add HKCU\\" BASE_KEY " /v NeedleName /d \"PlainData\" /f") == 0);
    CHECK(reg("add HKCU\\" BASE_KEY " /v BothNeedle /d \"BothNeedleData\" /f") == 0);
    CHECK(reg("add HKCU\\" BASE_KEY " /v HexVal /t REG_DWORD /d 0x1a2b /f") == 0);
    CHECK(reg("add HKCU\\" BASE_KEY " /v BinVal /t REG_BINARY /d 0aFF /f") == 0);
    CHECK(reg("add HKCU\\" BASE_KEY "\\SubNeedle /v InnerVal /d \"NoMatch\" /f") == 0);
    CHECK(reg("add HKCU\\" BASE_KEY "\\SubNeedle\\ChildOnly /v LeafVal /d \"Nothing\" /f") == 0);
    CHECK(reg("add HKCU\\" BASE_KEY "\\OtherSub /v OtherVal /d \"NeedleInSub\" /f") == 0);
    CHECK(reg("add HKCU\\" BASE_KEY "\\OtherSub\\DeepNEEDLE /v DeepVal /d \"ok\" /f") == 0);
    CHECK(reg("add HKCU\\" BASE_KEY "\\ExactKey /v V /d \"ExactData\" /f") == 0);
    CHECK(reg("add HKCU\\" BASE_KEY "\\ExactKeyExtra /v V /d \"ExactDataExtra\" /f") == 0);
    CHECK(reg("add HKCU\\" BASE_KEY "\\Star*Key /v V /d \"lit\" /f") == 0);

    /* Usage mentions /f and /k */
    CHECK(reg("query /?") == 0 && strstr(out, "/f") && strstr(out, "/k"));

    /* Syntax errors: /k, /d, /c, /e and bare /v require /f; /f requires pattern; /v Name + /f and /ve + /f invalid */
    CHECK(reg("query HKCU\\" BASE_KEY " /k") == 1 && strstr(err, "ERROR: Invalid syntax."));
    CHECK(reg("query HKCU\\" BASE_KEY " /d") == 1 && strstr(err, "ERROR: Invalid syntax."));
    CHECK(reg("query HKCU\\" BASE_KEY " /c") == 1 && strstr(err, "ERROR: Invalid syntax."));
    CHECK(reg("query HKCU\\" BASE_KEY " /e") == 1 && strstr(err, "ERROR: Invalid syntax."));
    CHECK(reg("query HKCU\\" BASE_KEY " /f") == 1 && strstr(err, "ERROR: Invalid syntax."));
    CHECK(reg("query HKCU\\" BASE_KEY " /f a /f b") == 1 && strstr(err, "ERROR: Invalid syntax."));
    CHECK(reg("query HKCU\\" BASE_KEY " /f a /k /k") == 1 && strstr(err, "ERROR: Invalid syntax."));
    CHECK(reg("query HKCU\\" BASE_KEY " /v AlphaVal /f a") == 1 && strstr(err, "ERROR: Invalid syntax."));
    CHECK(reg("query HKCU\\" BASE_KEY " /ve /f a") == 1 && strstr(err, "ERROR: Invalid syntax."));
    CHECK(reg("query HKCU\\" BASE_KEY " /v") == 1 && strstr(err, "ERROR: Invalid syntax."));
    CHECK(reg("query HKCU\\" BASE_KEY " /v /s") == 1 && strstr(err, "ERROR: Invalid syntax."));

    /* Missing base key still fails with exit code 1 */
    CHECK(reg("query HKCU\\" BASE_KEY "\\NoSuchKey /f Needle /k") == 1 &&
          strstr(err, "unable to find the specified registry key or value"));

    /* /f ... /k non-recursive: only immediate subkey names (not root name, not values, not deep subkeys) */
    CHECK(reg("query HKCU\\" BASE_KEY " /f Needle /k") == 0 &&
          strstr(out, "HKEY_CURRENT_USER\\" BASE_KEY "\\SubNeedle\r\n") &&
          !strstr(out, "DeepNEEDLE") &&
          !strstr(out, "NeedleName") &&
          !strstr(out, "AlphaVal") &&
          strstr(out, "End of search: 1 match(es) found.\r\n"));

    /* /k before /f works identically */
    CHECK(reg("query HKCU\\" BASE_KEY " /k /f Needle") == 0 &&
          strstr(out, "HKEY_CURRENT_USER\\" BASE_KEY "\\SubNeedle\r\n") &&
          strstr(out, "End of search: 1 match(es) found.\r\n"));

    /* Starting key's own name is NOT matched by /k */
    CHECK(reg("query HKCU\\" BASE_KEY " /f TitaniaP3RegCryptMsg1440 /k") == 0 &&
          strstr(out, "End of search: 0 match(es) found.\r\n"));

    /* /f ... /k /s recursive: matches leaf key names at all depths, does NOT false-match ChildOnly under SubNeedle */
    CHECK(reg("query HKCU\\" BASE_KEY " /f Needle /k /s") == 0 &&
          strstr(out, "HKEY_CURRENT_USER\\" BASE_KEY "\\SubNeedle\r\n") &&
          strstr(out, "HKEY_CURRENT_USER\\" BASE_KEY "\\OtherSub\\DeepNEEDLE\r\n") &&
          !strstr(out, "ChildOnly") &&
          !strstr(out, "NeedleInSub") &&
          strstr(out, "End of search: 2 match(es) found.\r\n"));

    /* /c case-sensitive with /k /s */
    CHECK(reg("query HKCU\\" BASE_KEY " /f NEEDLE /k /s /c") == 0 &&
          !strstr(out, "SubNeedle") &&
          strstr(out, "HKEY_CURRENT_USER\\" BASE_KEY "\\OtherSub\\DeepNEEDLE\r\n") &&
          strstr(out, "End of search: 1 match(es) found.\r\n"));

    /* /e exact match vs substring and literal wildcard with /e */
    CHECK(reg("query HKCU\\" BASE_KEY " /f exactkey /k /e") == 0 &&
          strstr(out, "HKEY_CURRENT_USER\\" BASE_KEY "\\ExactKey\r\n") &&
          !strstr(out, "ExactKeyExtra") &&
          strstr(out, "End of search: 1 match(es) found.\r\n"));
    CHECK(reg("query HKCU\\" BASE_KEY " /f exactkey /k /e /c") == 0 &&
          strstr(out, "End of search: 0 match(es) found.\r\n"));
    CHECK(reg("query HKCU\\" BASE_KEY " /f \"Star*Key\" /k /e") == 0 &&
          strstr(out, "HKEY_CURRENT_USER\\" BASE_KEY "\\Star*Key\r\n") &&
          strstr(out, "End of search: 1 match(es) found.\r\n"));

    /* Wildcards * and ? without /e (including multi-star non-backtracking & overlapping prefix) */
    CHECK(reg("query HKCU\\" BASE_KEY " /f \"Sub*dle\" /k") == 0 &&
          strstr(out, "HKEY_CURRENT_USER\\" BASE_KEY "\\SubNeedle\r\n") &&
          strstr(out, "End of search: 1 match(es) found.\r\n"));
    CHECK(reg("query HKCU\\" BASE_KEY " /f \"Exact?ey\" /k") == 0 &&
          strstr(out, "HKEY_CURRENT_USER\\" BASE_KEY "\\ExactKey\r\n") &&
          strstr(out, "HKEY_CURRENT_USER\\" BASE_KEY "\\ExactKeyExtra\r\n") &&
          strstr(out, "End of search: 2 match(es) found.\r\n"));
    CHECK(reg("query HKCU\\" BASE_KEY " /f \"e*a*c*t*k*e*y*z\" /k") == 0 &&
          strstr(out, "End of search: 0 match(es) found.\r\n"));

    /* /f ... /d (data only: REG_SZ, REG_DWORD, REG_BINARY) */
    CHECK(reg("query HKCU\\" BASE_KEY " /f Needle /d") == 0 &&
          strstr(out, "    AlphaVal    REG_SZ    HelloNeedleWorld\r\n") &&
          strstr(out, "    BothNeedle    REG_SZ    BothNeedleData\r\n") &&
          !strstr(out, "NeedleName") &&
          !strstr(out, "SubNeedle") &&
          strstr(out, "End of search: 2 match(es) found.\r\n"));
    CHECK(reg("query HKCU\\" BASE_KEY " /f 0x1a2b /d /e") == 0 &&
          strstr(out, "    HexVal    REG_DWORD    0x1a2b\r\n") &&
          strstr(out, "End of search: 1 match(es) found.\r\n"));
    CHECK(reg("query HKCU\\" BASE_KEY " /f 0aff /d") == 0 &&
          strstr(out, "    BinVal    REG_BINARY    0AFF\r\n") &&
          strstr(out, "End of search: 1 match(es) found.\r\n"));

    /* /f ... /v and /v /f ... (value names only) */
    CHECK(reg("query HKCU\\" BASE_KEY " /f Needle /v") == 0 &&
          strstr(out, "    NeedleName    REG_SZ    PlainData\r\n") &&
          strstr(out, "    BothNeedle    REG_SZ    BothNeedleData\r\n") &&
          !strstr(out, "AlphaVal") &&
          !strstr(out, "SubNeedle") &&
          strstr(out, "End of search: 2 match(es) found.\r\n"));
    CHECK(reg("query HKCU\\" BASE_KEY " /v /f Needle") == 0 &&
          strstr(out, "End of search: 2 match(es) found.\r\n"));

    /* Default /f (keys + value names + data): BothNeedle counted once; SubNeedle key counted once */
    CHECK(reg("query HKCU\\" BASE_KEY " /f Needle") == 0 &&
          strstr(out, "    AlphaVal    REG_SZ    HelloNeedleWorld\r\n") &&
          strstr(out, "    NeedleName    REG_SZ    PlainData\r\n") &&
          strstr(out, "    BothNeedle    REG_SZ    BothNeedleData\r\n") &&
          strstr(out, "HKEY_CURRENT_USER\\" BASE_KEY "\\SubNeedle\r\n") &&
          strstr(out, "End of search: 4 match(es) found.\r\n"));

    /* Combined /k /d skips value-name-only match (NeedleName) */
    CHECK(reg("query HKCU\\" BASE_KEY " /f Needle /k /d") == 0 &&
          strstr(out, "    AlphaVal    REG_SZ    HelloNeedleWorld\r\n") &&
          strstr(out, "    BothNeedle    REG_SZ    BothNeedleData\r\n") &&
          strstr(out, "HKEY_CURRENT_USER\\" BASE_KEY "\\SubNeedle\r\n") &&
          !strstr(out, "NeedleName") &&
          strstr(out, "End of search: 3 match(es) found.\r\n"));

    /* WOW64 /reg:32 vs /reg:64 with /f /k */
    CHECK(reg("add HKLM\\Software\\TitaniaRG6View\\ViewKey32 /v V /d 1 /f /reg:32") == 0);
    CHECK(reg("query HKLM\\Software\\TitaniaRG6View /f ViewKey32 /k /reg:32") == 0 &&
          strstr(out, "ViewKey32") && strstr(out, "End of search: 1 match(es) found.\r\n"));
    CHECK(reg("query HKLM\\Software\\TitaniaRG6View /f ViewKey32 /k /reg:64") == 1);
    CHECK(reg("delete HKLM\\Software\\TitaniaRG6View /f /reg:32") == 0);

    RegDeleteTreeA(HKEY_CURRENT_USER, BASE_KEY);
}

static void test_r9_mass_delete_order(void)
{
    HKEY k = NULL;
    RegDeleteTreeA(HKEY_CURRENT_USER, BASE_KEY "\\R9");
    CHECK(RegCreateKeyExA(HKEY_CURRENT_USER, BASE_KEY "\\R9", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &k, NULL) == 0);
    if (!k) return;

    const int N = 500;
    char name[40], got[40];
    for (int i = 0; i < N; i++) {
        DWORD v = (DWORD)i;
        snprintf(name, sizeof name, "val_%04d", (i * 257) % N);
        CHECK(RegSetValueExA(k, name, 0, REG_DWORD, (const BYTE *)&v, sizeof v) == 0);
    }
    for (int i = 0; i < N; i++) {
        DWORD nl = sizeof got, val = 0, vl = sizeof val, ty = 0;
        snprintf(name, sizeof name, "val_%04d", (i * 257) % N);
        LONG r = RegEnumValueA(k, 0, got, &nl, NULL, &ty, (BYTE *)&val, &vl);
        if (r != 0 || strcmp(got, name) != 0 || val != (DWORD)i) {
            CHECK(0);
            break;
        }
        CHECK(RegDeleteValueA(k, got) == 0);
    }
    DWORD nl = sizeof got;
    CHECK(RegEnumValueA(k, 0, got, &nl, NULL, NULL, NULL, NULL) == ERROR_NO_MORE_ITEMS);
    RegCloseKey(k);
    RegDeleteTreeA(HKEY_CURRENT_USER, BASE_KEY);
}

static HCRYPTMSG g_msg;
static BYTE g_encoded[65536];
static DWORD g_encoded_len;
static volatile LONG g_gate;

static DWORD WINAPI ct7_decoder_thread(void *arg)
{
    int id = (int)(INT_PTR)arg;
    InterlockedIncrement(&g_gate);
    while (g_gate < 4) YieldProcessor();
    if (id < 2) {
        BOOL ok = CryptMsgUpdate(g_msg, g_encoded, g_encoded_len, TRUE);
        return ok ? 0u : GetLastError();
    }
    for (int i = 0; i < 64; i++) {
        DWORD type = 0, tl = sizeof type, cl = 0;
        CryptMsgGetParam(g_msg, CMSG_TYPE_PARAM, 0, &type, &tl);
        CryptMsgGetParam(g_msg, CMSG_CONTENT_PARAM, 0, NULL, &cl);
        CryptMsgControl(g_msg, 0, CMSG_CTRL_VERIFY_HASH, NULL);
    }
    return 0u;
}

static void test_ct7_concurrent_decode(void)
{
    static BYTE payload[32768];
    for (DWORD i = 0; i < sizeof payload; i++) payload[i] = (BYTE)(i * 13 + 7);
    CMSG_HASHED_ENCODE_INFO hi;
    memset(&hi, 0, sizeof hi);
    hi.cbSize = sizeof hi;
    hi.HashAlgorithm.pszObjId = (LPSTR)szOID_NIST_sha256;

    HCRYPTMSG enc = CryptMsgOpenToEncode(ENC, 0, CMSG_HASHED, &hi, NULL, NULL);
    g_encoded_len = sizeof g_encoded;
    CHECK(enc != NULL &&
          CryptMsgUpdate(enc, payload, sizeof payload, TRUE) &&
          CryptMsgGetParam(enc, CMSG_CONTENT_PARAM, 0, g_encoded, &g_encoded_len));
    CryptMsgClose(enc);

    for (int round = 0; round < 30; round++) {
        HANDLE th[4];
        DWORD rc[4] = { 99, 99, 99, 99 };
        g_msg = CryptMsgOpenToDecode(ENC, 0, 0, 0, NULL, NULL);
        CHECK(g_msg != NULL);
        g_gate = 0;
        for (int i = 0; i < 4; i++)
            th[i] = CreateThread(NULL, 0, ct7_decoder_thread, (void *)(INT_PTR)i, 0, NULL);
        CHECK(WaitForMultipleObjects(4, th, TRUE, 30000) == WAIT_OBJECT_0);
        for (int i = 0; i < 4; i++) {
            GetExitCodeThread(th[i], &rc[i]);
            CloseHandle(th[i]);
        }
        CHECK((rc[0] == 0 && rc[1] == (DWORD)CRYPT_E_MSG_ERROR) ||
              (rc[1] == 0 && rc[0] == (DWORD)CRYPT_E_MSG_ERROR));
        CHECK(CryptMsgControl(g_msg, 0, CMSG_CTRL_VERIFY_HASH, NULL));
        CryptMsgClose(g_msg);
    }
}

int main(void)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    test_rg6_reg_query_k();
    test_r9_mass_delete_order();
    test_ct7_concurrent_decode();
    if (!fails) printf("TEST_P3_REG_CRYPTMSG_1440 OK\n");
    return fails != 0;
}

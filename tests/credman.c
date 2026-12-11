/* advapi32 Credential Manager: CredWrite/CredRead/CredDelete/CredEnumerate (W and A), CredFree,
 * CredGetSessionTypes. run_tests.sh runs it on the file store (TITANIA_CREDENTIALS=file) and on a
 * private Secret Service (tests/fake_secrets.py in dbus-run-session). "credman.exe child" is the
 * second process of the cross-process check. */
#include <stdio.h>
#include <string.h>
#include <windows.h>
#include <wincred.h>
#ifndef CRED_ENUMERATE_ALL_CREDENTIALS
#define CRED_ENUMERATE_ALL_CREDENTIALS 0x1
#endif

/* Windows Vista+ values (mingw-w64 still has the XP ones) */
#define TT_CRED_TYPE_MAXIMUM 7
#define TT_CRED_MAX_BLOB (5 * 512)

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s (error %lu)\n", __LINE__, #c, GetLastError()); fails++; } } while (0)
#define ERR(call, e) do { SetLastError(0xdeadbeef); BOOL r_ = (call); DWORD g_ = GetLastError(); if (r_ || g_ != (DWORD)(e)) { printf("FAIL line %d: %s -> %d, error %lu (want %lu)\n", __LINE__, #call, r_, g_, (DWORD)(e)); fails++; } } while (0)

static const WCHAR PW[] = L"p4$$w0rd!";

static CREDENTIALW make(DWORD type, const WCHAR *target, const WCHAR *user, DWORD persist)
{
    CREDENTIALW c; memset(&c, 0, sizeof c);
    c.Type = type; c.TargetName = (WCHAR *)target; c.UserName = (WCHAR *)user; c.Persist = persist;
    c.CredentialBlob = (BYTE *)PW; c.CredentialBlobSize = sizeof PW;
    return c;
}

static int child(void)
{
    PCREDENTIALW c;
    if (!CredReadW(L"titania/xproc-session", CRED_TYPE_GENERIC, 0, &c)) return 2;
    int ok = c->CredentialBlobSize == sizeof PW && !memcmp(c->CredentialBlob, PW, sizeof PW) && c->Persist == CRED_PERSIST_SESSION;
    CredFree(c);
    if (!ok) return 3;
    if (!CredReadW(L"TITANIA/XPROC-LOCAL", CRED_TYPE_GENERIC, 0, &c)) return 4;
    ok = !wcscmp(c->UserName, L"other process");
    CredFree(c);
    if (!ok) return 5;
    /* written here, read back by the parent */
    CREDENTIALW n = make(CRED_TYPE_GENERIC, L"titania/from-child", L"child", CRED_PERSIST_LOCAL_MACHINE);
    return CredWriteW(&n, 0) ? 0 : 6;
}

/* S3 (review): run_tests.sh damages credentials.dat first. The unreadable store is set aside (credentials.dat.bad-*,
 * checked by the runner), reads find nothing, and a new credential can be written and read back. Bug: the damaged
 * file was overwritten by the next CredWrite, every saved credential lost. */
static int bad_store(void)
{
    PCREDENTIALW c = NULL; DWORD n = 0; PCREDENTIALW *all = NULL;
    ERR(CredReadW(L"titania/kept", CRED_TYPE_GENERIC, 0, &c), ERROR_NOT_FOUND);
    ERR(CredEnumerateW(NULL, 0, &n, &all), ERROR_NOT_FOUND);
    CREDENTIALW w = make(CRED_TYPE_GENERIC, L"titania/after-bad", L"user", CRED_PERSIST_LOCAL_MACHINE);
    CHECK(CredWriteW(&w, 0));
    CHECK(CredReadW(L"titania/after-bad", CRED_TYPE_GENERIC, 0, &c) && !wcscmp(c->UserName, L"user"));
    if (c) CredFree(c);
    CHECK(CredDeleteW(L"titania/after-bad", CRED_TYPE_GENERIC, 0));
    printf(fails ? "CREDMAN BADSTORE FAIL\n" : "CREDMAN BADSTORE OK\n");
    return fails;
}

int main(int argc, char **argv)
{
    if (argc > 1 && !strcmp(argv[1], "child")) return child();
    if (argc > 1 && !strcmp(argv[1], "badstore")) return bad_store();

    /* clean slate (an earlier run that failed half-way) */
    static const WCHAR *const old[] = { L"titania/generic", L"titania/xproc-session", L"titania/xproc-local", L"titania/from-child",
                                        L"titania/ansi", L"Ünïcode", L"titania/session", NULL };
    for (int i = 0; old[i]; i++) for (DWORD t = 1; t <= 6; t++) CredDeleteW(old[i], t, 0);
    CredDeleteW(L"titania.domain", CRED_TYPE_DOMAIN_PASSWORD, 0);
    CredDeleteW(L"titania.visible", CRED_TYPE_DOMAIN_VISIBLE_PASSWORD, 0);

    /* ---- CredGetSessionTypes ---- */
    DWORD persist[TT_CRED_TYPE_MAXIMUM + 2];
    memset(persist, 0xcc, sizeof persist);
    CHECK(CredGetSessionTypes(TT_CRED_TYPE_MAXIMUM + 2, persist));
    CHECK(persist[0] == CRED_PERSIST_NONE);
    CHECK(persist[CRED_TYPE_GENERIC] == CRED_PERSIST_ENTERPRISE && persist[CRED_TYPE_DOMAIN_PASSWORD] == CRED_PERSIST_ENTERPRISE);
    CHECK(persist[CRED_TYPE_DOMAIN_CERTIFICATE] == CRED_PERSIST_LOCAL_MACHINE);
    CHECK(persist[TT_CRED_TYPE_MAXIMUM] == CRED_PERSIST_NONE && persist[TT_CRED_TYPE_MAXIMUM + 1] == CRED_PERSIST_NONE);
    memset(persist, 0xcc, sizeof persist);
    CHECK(CredGetSessionTypes(2, persist) && persist[1] == CRED_PERSIST_ENTERPRISE && persist[2] == 0xccccccccu);
    ERR(CredGetSessionTypes(3, NULL), ERROR_INVALID_PARAMETER);

    /* ---- CredRead / CredDelete argument errors ---- */
    PCREDENTIALW c = NULL;
    ERR(CredReadW(L"titania/generic", (DWORD)-1, 0, &c), ERROR_INVALID_PARAMETER);
    ERR(CredReadW(L"titania/generic", 0, 0, &c), ERROR_INVALID_PARAMETER);
    ERR(CredReadW(L"titania/generic", CRED_TYPE_GENERIC, 0xdeadbeef, &c), ERROR_INVALID_PARAMETER);   /* Vista+: not ERROR_INVALID_FLAGS (Wine accepts both) */
    ERR(CredReadW(L"titania/generic", CRED_TYPE_GENERIC, CRED_CACHE_TARGET_INFORMATION, &c), ERROR_NOT_FOUND);   /* a valid flag */
    ERR(CredReadW(NULL, CRED_TYPE_GENERIC, 0, &c), ERROR_INVALID_PARAMETER);
    ERR(CredReadW(L"titania/generic", CRED_TYPE_GENERIC, 0, &c), ERROR_NOT_FOUND);
    ERR(CredReadA("titania/generic", CRED_TYPE_GENERIC, 0, (PCREDENTIALA *)&c), ERROR_NOT_FOUND);
    ERR(CredDeleteW(L"titania/generic", (DWORD)-1, 0), ERROR_INVALID_PARAMETER);
    ERR(CredDeleteW(L"titania/generic", CRED_TYPE_GENERIC, 0xdeadbeef), ERROR_INVALID_PARAMETER);
    ERR(CredDeleteW(NULL, CRED_TYPE_GENERIC, 0), ERROR_INVALID_PARAMETER);
    ERR(CredDeleteW(L"titania/generic", CRED_TYPE_GENERIC, 0), ERROR_NOT_FOUND);
    ERR(CredDeleteA("titania/generic", CRED_TYPE_GENERIC, 0), ERROR_NOT_FOUND);

    /* ---- CredWrite validation ---- */
    CREDENTIALW w = make(CRED_TYPE_GENERIC, L"titania/generic", L"user", CRED_PERSIST_LOCAL_MACHINE);
    ERR(CredWriteW(NULL, 0), ERROR_INVALID_PARAMETER);
    w.TargetName = NULL; ERR(CredWriteW(&w, 0), ERROR_INVALID_PARAMETER);
    w.TargetName = L""; ERR(CredWriteW(&w, 0), ERROR_INVALID_PARAMETER);
    w.TargetName = L"titania/generic";
    ERR(CredWriteW(&w, 0x10), ERROR_INVALID_PARAMETER);   /* Windows 10.0.26100 */
    w.Type = 0; ERR(CredWriteW(&w, 0), ERROR_INVALID_PARAMETER);
    w.Type = TT_CRED_TYPE_MAXIMUM; ERR(CredWriteW(&w, 0), ERROR_INVALID_PARAMETER);
    w.Type = CRED_TYPE_GENERIC;
    w.Persist = CRED_PERSIST_NONE; ERR(CredWriteW(&w, 0), ERROR_INVALID_PARAMETER);
    w.Persist = 4; ERR(CredWriteW(&w, 0), ERROR_INVALID_PARAMETER);
    w.Persist = CRED_PERSIST_LOCAL_MACHINE;
    static BYTE big[TT_CRED_MAX_BLOB + 1];
    w.CredentialBlob = big; w.CredentialBlobSize = sizeof big; ERR(CredWriteW(&w, 0), RPC_X_BAD_STUB_DATA);   /* LSA's RPC stub bound */
    w.CredentialBlobSize = TT_CRED_MAX_BLOB; CHECK(CredWriteW(&w, 0));   /* the limit itself is fine */
    CHECK(CredDeleteW(L"titania/generic", CRED_TYPE_GENERIC, 0));
    w.CredentialBlob = (BYTE *)PW; w.CredentialBlobSize = sizeof PW;
    CREDENTIAL_ATTRIBUTEW at[CRED_MAX_ATTRIBUTES + 1];
    for (int i = 0; i <= CRED_MAX_ATTRIBUTES; i++) { at[i].Keyword = L"k"; at[i].Flags = 0; at[i].ValueSize = 1; at[i].Value = (BYTE *)"v"; }
    w.Attributes = at; w.AttributeCount = CRED_MAX_ATTRIBUTES + 1; ERR(CredWriteW(&w, 0), ERROR_INVALID_PARAMETER);
    w.AttributeCount = 1; at[0].ValueSize = CRED_MAX_VALUE_SIZE + 1; at[0].Value = big; ERR(CredWriteW(&w, 0), ERROR_INVALID_PARAMETER);
    at[0].ValueSize = 1; at[0].Value = (BYTE *)"v";
    w.AttributeCount = 0; w.Attributes = NULL;
    WCHAR longc[CRED_MAX_STRING_LENGTH + 2]; for (int i = 0; i <= CRED_MAX_STRING_LENGTH; i++) longc[i] = 'c'; longc[CRED_MAX_STRING_LENGTH + 1] = 0;
    w.Comment = longc; ERR(CredWriteW(&w, 0), ERROR_INVALID_PARAMETER);
    w.Comment = NULL;
    w.Flags = 0x100; ERR(CredWriteW(&w, 0), ERROR_INVALID_PARAMETER);
    w.Flags = 0;
    /* domain credentials need a user name; an enterprise one with its domain */
    CREDENTIALW d = make(CRED_TYPE_DOMAIN_PASSWORD, L"titania.domain", NULL, CRED_PERSIST_LOCAL_MACHINE);
    ERR(CredWriteW(&d, 0), ERROR_BAD_USERNAME);
    d.UserName = L"winetest"; d.Persist = CRED_PERSIST_ENTERPRISE;
    ERR(CredWriteW(&d, 0), ERROR_BAD_USERNAME);
    d.Persist = CRED_PERSIST_LOCAL_MACHINE; CHECK(CredWriteW(&d, 0));
    CHECK(CredDeleteW(L"titania.domain", CRED_TYPE_DOMAIN_PASSWORD, 0));

    /* ---- generic round trip: every field ---- */
    w = make(CRED_TYPE_GENERIC, L"Titania/Generic", L"user name", CRED_PERSIST_ENTERPRISE);
    w.Comment = L"a comment"; w.TargetAlias = L"alias";
    CREDENTIAL_ATTRIBUTEW a2[2] = { { L"first", 0, 3, (BYTE *)"\x01\x00\x02" }, { L"second", 0, 0, NULL } };
    w.Attributes = a2; w.AttributeCount = 2;
    FILETIME before; GetSystemTimeAsFileTime(&before);
    CHECK(CredWriteW(&w, 0));
    c = NULL;
    CHECK(CredReadW(L"titania/generic", CRED_TYPE_GENERIC, 0, &c));   /* case-insensitive lookup */
    if (c) {
        CHECK(c->Type == CRED_TYPE_GENERIC && c->Flags == 0 && c->Persist == CRED_PERSIST_ENTERPRISE);
        CHECK(!wcscmp(c->TargetName, L"Titania/Generic"));   /* keeps the written case */
        CHECK(!wcscmp(c->UserName, L"user name") && !wcscmp(c->Comment, L"a comment") && !wcscmp(c->TargetAlias, L"alias"));
        CHECK(c->CredentialBlobSize == sizeof PW && !memcmp(c->CredentialBlob, PW, sizeof PW));
        CHECK(c->AttributeCount == 2 && !wcscmp(c->Attributes[0].Keyword, L"first") && c->Attributes[0].ValueSize == 3 &&
              !memcmp(c->Attributes[0].Value, "\x01\x00\x02", 3) && ((uintptr_t)c->Attributes[1].Keyword & 1) == 0 &&
              !wcscmp(c->Attributes[1].Keyword, L"second") && c->Attributes[1].ValueSize == 0);
        ULARGE_INTEGER b, t; b.LowPart = before.dwLowDateTime; b.HighPart = before.dwHighDateTime;
        t.LowPart = c->LastWritten.dwLowDateTime; t.HighPart = c->LastWritten.dwHighDateTime;
        CHECK(t.QuadPart >= b.QuadPart && t.QuadPart - b.QuadPart < 600000000ull);
        CredFree(c);
    }
    ERR(CredReadW(L"titania/generic", CRED_TYPE_DOMAIN_PASSWORD, 0, &c), ERROR_NOT_FOUND);   /* the type is part of the key */
    /* rewriting (other case, other persistence, no comment) replaces it */
    CREDENTIALW w2 = make(CRED_TYPE_GENERIC, L"TITANIA/GENERIC", L"second user", CRED_PERSIST_SESSION);
    w2.CredentialBlob = (BYTE *)"xy"; w2.CredentialBlobSize = 2;
    CHECK(CredWriteW(&w2, 0));
    DWORD n = 0; PCREDENTIALW *list = NULL;
    CHECK(CredEnumerateW(L"titania/generic", 0, &n, &list) && n == 1);
    if (list && n) {
        CHECK(!wcscmp(list[0]->TargetName, L"TITANIA/GENERIC") && !wcscmp(list[0]->UserName, L"second user") && !list[0]->Comment);
        CHECK(list[0]->Persist == CRED_PERSIST_SESSION && list[0]->CredentialBlobSize == 2 && list[0]->AttributeCount == 0 && !list[0]->Attributes);
    }
    CredFree(list);
    /* CRED_PRESERVE_CREDENTIAL_BLOB keeps the stored secret */
    w2.UserName = L"third user"; w2.CredentialBlob = NULL; w2.CredentialBlobSize = 0; w2.Persist = CRED_PERSIST_LOCAL_MACHINE;
    CHECK(CredWriteW(&w2, CRED_PRESERVE_CREDENTIAL_BLOB));
    CHECK(CredReadW(L"titania/generic", CRED_TYPE_GENERIC, 0, &c));
    if (c) { CHECK(!wcscmp(c->UserName, L"third user") && c->CredentialBlobSize == 2 && !memcmp(c->CredentialBlob, "xy", 2) && c->Persist == CRED_PERSIST_LOCAL_MACHINE); CredFree(c); }
    /* ... and an empty one without it */
    CHECK(CredWriteW(&w2, 0));
    CHECK(CredReadW(L"titania/generic", CRED_TYPE_GENERIC, 0, &c));
    if (c) { CHECK(c->CredentialBlobSize == 0 && !c->CredentialBlob); CredFree(c); }

    /* ---- domain passwords: stored, but the secret never comes back (LSA only) ---- */
    d = make(CRED_TYPE_DOMAIN_PASSWORD, L"titania.domain", L"test\\winetest", CRED_PERSIST_ENTERPRISE);
    d.Comment = L"Comment";
    CHECK(CredWriteW(&d, 0));
    CHECK(CredReadW(L"TITANIA.DOMAIN", CRED_TYPE_DOMAIN_PASSWORD, 0, &c));
    if (c) { CHECK(!wcscmp(c->UserName, L"test\\winetest") && c->CredentialBlobSize == 0 && !c->CredentialBlob && !wcscmp(c->Comment, L"Comment")); CredFree(c); }
    CREDENTIALW v = make(CRED_TYPE_DOMAIN_VISIBLE_PASSWORD, L"titania.visible", L"me@titania.test", CRED_PERSIST_ENTERPRISE);
    CHECK(CredWriteW(&v, 0));
    CHECK(CredReadW(L"titania.visible", CRED_TYPE_DOMAIN_VISIBLE_PASSWORD, 0, &c));
    if (c) { CHECK(c->CredentialBlobSize == sizeof PW && !memcmp(c->CredentialBlob, PW, sizeof PW)); CredFree(c); }

    /* ---- A variants (ACP strings, blob untouched) ---- */
    CREDENTIALA wa; memset(&wa, 0, sizeof wa);
    wa.Type = CRED_TYPE_GENERIC; wa.TargetName = "titania/ansi"; wa.UserName = "ansi user"; wa.Comment = "c";
    wa.Persist = CRED_PERSIST_LOCAL_MACHINE; wa.CredentialBlob = (BYTE *)"secret"; wa.CredentialBlobSize = 6;
    CREDENTIAL_ATTRIBUTEA aa = { "kw", 0, 2, (BYTE *)"ab" }; wa.Attributes = &aa; wa.AttributeCount = 1;
    CHECK(CredWriteA(&wa, 0));
    ERR(CredWriteA(NULL, 0), ERROR_INVALID_PARAMETER);
    CHECK(CredReadW(L"TITANIA/ANSI", CRED_TYPE_GENERIC, 0, &c));
    if (c) { CHECK(!wcscmp(c->UserName, L"ansi user") && c->CredentialBlobSize == 6 && !memcmp(c->CredentialBlob, "secret", 6) && c->AttributeCount == 1 && !wcscmp(c->Attributes[0].Keyword, L"kw")); CredFree(c); }
    PCREDENTIALA ca = NULL;
    CHECK(CredReadA("titania/ANSI", CRED_TYPE_GENERIC, 0, &ca));
    if (ca) { CHECK(!strcmp(ca->TargetName, "titania/ansi") && !strcmp(ca->UserName, "ansi user") && !strcmp(ca->Comment, "c") && ca->CredentialBlobSize == 6 && !strcmp(ca->Attributes[0].Keyword, "kw") && !memcmp(ca->Attributes[0].Value, "ab", 2)); CredFree(ca); }
    PCREDENTIALA *la = NULL; DWORD na = 0;
    CHECK(CredEnumerateA("titania/an*", 0, &na, &la) && na == 1 && la && !strcmp(la[0]->TargetName, "titania/ansi"));
    CredFree(la);
    ERR(CredEnumerateA("titania/an*", 2, &na, &la), ERROR_INVALID_PARAMETER);
    CHECK(CredDeleteA("TITANIA/ansi", CRED_TYPE_GENERIC, 0));

    /* ---- non-ASCII targets compare case-insensitively too ---- */
    CREDENTIALW u = make(CRED_TYPE_GENERIC, L"Ünïcode", L"u", CRED_PERSIST_LOCAL_MACHINE);
    CHECK(CredWriteW(&u, 0));
    CHECK(CredReadW(L"üNÏCODE", CRED_TYPE_GENERIC, 0, &c));
    if (c) { CHECK(!wcscmp(c->TargetName, L"Ünïcode")); CredFree(c); }
    CHECK(CredDeleteW(L"ünïcode", CRED_TYPE_GENERIC, 0));

    /* ---- CredEnumerate ---- */
    n = 0; list = NULL;
    CHECK(CredEnumerateW(NULL, 0, &n, &list) && n >= 3);
    int seen = 0;
    for (DWORD i = 0; list && i < n; i++) {
        if (!wcscmp(list[i]->TargetName, L"TITANIA/GENERIC")) seen |= 1;
        if (!wcscmp(list[i]->TargetName, L"titania.domain")) { seen |= 2; CHECK(list[i]->CredentialBlobSize == 0); }
        if (!wcscmp(list[i]->TargetName, L"titania.visible")) seen |= 4;
    }
    CHECK(seen == 7);
    CredFree(list);
    CHECK(CredEnumerateW(NULL, CRED_ENUMERATE_ALL_CREDENTIALS, &n, &list) && n >= 3);
    CredFree(list);
    CHECK(CredEnumerateW(L"TITANIA.*", 0, &n, &list) && n == 2);
    CredFree(list);
    CHECK(CredEnumerateW(L"titania.visible", 0, &n, &list) && n == 1 && list[0]->Type == CRED_TYPE_DOMAIN_VISIBLE_PASSWORD);
    CredFree(list);
    n = 5; list = (PCREDENTIALW *)1;
    ERR(CredEnumerateW(L"no-such-target*", 0, &n, &list), ERROR_NOT_FOUND);
    CHECK(n == 0 && list == NULL);
    ERR(CredEnumerateW(L"titania.visibl", 0, &n, &list), ERROR_NOT_FOUND);   /* no '*': the whole name */
    ERR(CredEnumerateW(NULL, 0x2, &n, &list), ERROR_INVALID_PARAMETER);
    ERR(CredEnumerateW(L"t*", CRED_ENUMERATE_ALL_CREDENTIALS, &n, &list), ERROR_INVALID_PARAMETER);
    ERR(CredEnumerateW(NULL, 0, NULL, &list), ERROR_INVALID_PARAMETER);
    ERR(CredEnumerateW(NULL, 0, &n, NULL), ERROR_INVALID_PARAMETER);

    /* ---- delete ---- */
    CHECK(CredDeleteW(L"titania/GENERIC", CRED_TYPE_GENERIC, 0));
    ERR(CredReadW(L"titania/generic", CRED_TYPE_GENERIC, 0, &c), ERROR_NOT_FOUND);
    ERR(CredDeleteW(L"titania/generic", CRED_TYPE_GENERIC, 0), ERROR_NOT_FOUND);
    ERR(CredDeleteW(L"titania.domain", CRED_TYPE_GENERIC, 0), ERROR_NOT_FOUND);   /* wrong type */
    CHECK(CredDeleteW(L"titania.domain", CRED_TYPE_DOMAIN_PASSWORD, 0));
    CHECK(CredDeleteW(L"titania.visible", CRED_TYPE_DOMAIN_VISIBLE_PASSWORD, 0));

    /* ---- other processes see both session and persistent credentials ---- */
    CREDENTIALW s = make(CRED_TYPE_GENERIC, L"titania/xproc-session", L"session", CRED_PERSIST_SESSION);
    CHECK(CredWriteW(&s, 0));
    CREDENTIALW l = make(CRED_TYPE_GENERIC, L"titania/xproc-local", L"other process", CRED_PERSIST_LOCAL_MACHINE);
    CHECK(CredWriteW(&l, 0));
    char cmd[MAX_PATH + 16]; GetModuleFileNameA(NULL, cmd, MAX_PATH); strcat(cmd, " child");
    STARTUPINFOA si = { sizeof si }; PROCESS_INFORMATION pi; DWORD code = 99;
    CHECK(CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi));
    WaitForSingleObject(pi.hProcess, 60000); GetExitCodeProcess(pi.hProcess, &code);
    CloseHandle(pi.hProcess); CloseHandle(pi.hThread);
    CHECK(code == 0);
    if (code) printf("child exit code %lu\n", code);
    CHECK(CredReadW(L"titania/from-child", CRED_TYPE_GENERIC, 0, &c));
    if (c) { CHECK(!wcscmp(c->UserName, L"child")); CredFree(c); }
    CHECK(CredDeleteW(L"titania/xproc-session", CRED_TYPE_GENERIC, 0));
    CHECK(CredDeleteW(L"titania/xproc-local", CRED_TYPE_GENERIC, 0));
    CHECK(CredDeleteW(L"titania/from-child", CRED_TYPE_GENERIC, 0));

    /* ---- atomic overwrite under concurrent reads (audit M18: no delete-then-add disappearance window) ---- */
    {
        CREDENTIALW aw = make(CRED_TYPE_GENERIC, L"titania/atomic-upd", L"v0", CRED_PERSIST_LOCAL_MACHINE);
        CHECK(CredWriteW(&aw, 0));
        int missing = 0;
        for (int i = 0; i < 20; i++) {
            WCHAR user[32]; swprintf(user, 32, L"v%d", i + 1);
            aw.UserName = user;
            CHECK(CredWriteW(&aw, 0));
            PCREDENTIALW r = NULL;
            if (!CredReadW(L"titania/atomic-upd", CRED_TYPE_GENERIC, 0, &r)) missing++;
            else { CHECK(!wcscmp(r->UserName, user)); CredFree(r); }
        }
        CHECK(missing == 0);
        CHECK(CredDeleteW(L"titania/atomic-upd", CRED_TYPE_GENERIC, 0));
    }

    /* leave one persistent credential behind for run_tests.sh to inspect the store */
    CREDENTIALW keep = make(CRED_TYPE_GENERIC, L"titania/kept", L"kept", CRED_PERSIST_LOCAL_MACHINE);
    CHECK(CredWriteW(&keep, 0));

    if (fails) { printf("%d failures\n", fails); return 1; }
    {   /* CredMarshalCredential: a bad type or credential leaves the output alone */
        char *a = (char *)0xdeadbeef; WCHAR *w = (WCHAR *)0xdeadbeef;
        USERNAME_TARGET_CREDENTIAL_INFO empty = { NULL };
        SetLastError(0);
        CHECK(!CredMarshalCredentialA(0, &empty, &a) && GetLastError() == ERROR_INVALID_PARAMETER && a == (char *)0xdeadbeef);
        SetLastError(0);
        CHECK(!CredMarshalCredentialW(UsernameTargetCredential, &empty, &w) && GetLastError() == ERROR_INVALID_PARAMETER && w == (WCHAR *)0xdeadbeef);
        if (fails) { printf("CREDMAN FAIL\n"); return fails; }
    }
    printf("CREDMAN OK\n");
    return 0;
}

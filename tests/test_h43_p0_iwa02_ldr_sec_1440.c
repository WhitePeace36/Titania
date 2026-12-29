#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

static int g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

typedef LONG NTSTATUS;
typedef struct {
    USHORT Length;
    USHORT MaximumLength;
    PWSTR  Buffer;
} UNICODE_STRING_;

#define ST_SUCCESS_            ((NTSTATUS)0x00000000L)
#define ST_ACCESS_VIOLATION_   ((NTSTATUS)0xC0000005L)
#define ST_BUFFER_TOO_SMALL_   ((NTSTATUS)0xC0000023L)
#define ST_BUFFER_OVERFLOW_    ((NTSTATUS)0x80000005L)
#define ST_PRIVILEGE_NOT_HELD_ ((NTSTATUS)0xC0000061L)
#define ST_INVALID_ACL_        ((NTSTATUS)0xC0000077L)
#define ST_GUARD_PAGE_         ((NTSTATUS)0x80000001L)

typedef NTSTATUS (WINAPI *pRtlDosApplyFileIsolationRedirection_Ustr)(
    ULONG, const UNICODE_STRING_ *, const UNICODE_STRING_ *,
    UNICODE_STRING_ *, UNICODE_STRING_ *, UNICODE_STRING_ **,
    ULONG *, SIZE_T *, SIZE_T *);
typedef NTSTATUS (WINAPI *pLdrQueryImageFileKeyOption)(
    HANDLE, const WCHAR *, ULONG, void *, ULONG, ULONG *);
typedef BOOLEAN  (WINAPI *pRtlFirstFreeAce)(void *, void **);
typedef NTSTATUS (WINAPI *pRtlSetSecurityObjectEx)(
    SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSECURITY_DESCRIPTOR *,
    ULONG, PGENERIC_MAPPING, HANDLE);
typedef NTSTATUS (WINAPI *pRtlCreateAndSetSD)(
    const void *, ULONG, PSID, PSID, PSECURITY_DESCRIPTOR *);
typedef NTSTATUS (WINAPI *pRtlDeleteSecurityObject)(PSECURITY_DESCRIPTOR *);
typedef BOOLEAN  (WINAPI *pRtlFreeHeap)(HANDLE, ULONG, void *);

/* ---- 1. RtlDosApplyFileIsolationRedirection_Ustr ---- */

struct iso_race_ctx {
    UNICODE_STRING_ *sstr;
    PWSTR good_buf;
    PWSTR bad_buf;
    volatile LONG stop;
};

static DWORD WINAPI iso_race_thread(LPVOID arg)
{
    struct iso_race_ctx *c = (struct iso_race_ctx *)arg;
    unsigned i = 0;
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        c->sstr->Buffer = (i++ & 1u) ? c->bad_buf : c->good_buf;
    }
    return 0;
}

static BOOL write_all_w(const WCHAR *path, const char *data, DWORD len)
{
    HANDLE h = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) return FALSE;
    DWORD wr = 0;
    BOOL ok = WriteFile(h, data, len, &wr, NULL) && wr == len;
    CloseHandle(h);
    return ok;
}

static void test_file_isolation(HMODULE ntdll)
{
    pRtlDosApplyFileIsolationRedirection_Ustr pIso =
        (pRtlDosApplyFileIsolationRedirection_Ustr)(void *)GetProcAddress(ntdll, "RtlDosApplyFileIsolationRedirection_Ustr");
    pRtlFreeHeap pFreeHeap = (pRtlFreeHeap)(void *)GetProcAddress(ntdll, "RtlFreeHeap");
    CHECK(pIso != NULL && pFreeHeap != NULL, "resolve RtlDosApplyFileIsolationRedirection_Ustr/RtlFreeHeap");
    if (!pIso || !pFreeHeap) return;

    WCHAR tmp[MAX_PATH], dir[MAX_PATH], man[MAX_PATH];
    DWORD n = GetTempPathW(MAX_PATH, tmp);
    CHECK(n > 0 && n < MAX_PATH - 40, "GetTempPathW");
    wsprintfW(dir, L"%lsh43_iwa02_%lu", tmp, (unsigned long)GetCurrentProcessId());
    CreateDirectoryW(dir, NULL);
    wsprintfW(man, L"%ls\\iso.manifest", dir);

    const char *xml =
        "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\r\n"
        "<assembly xmlns=\"urn:schemas-microsoft-com:asm.v1\" manifestVersion=\"1.0\">"
        "<assemblyIdentity type=\"win32\" name=\"Test.H43.IWA02\" version=\"1.0.0.0\" processorArchitecture=\"*\"/>"
        "<file name=\"h43_iwa02_iso.dll\"/>"
        "</assembly>";
    CHECK(write_all_w(man, xml, (DWORD)strlen(xml)), "write manifest");

    ACTCTXW ac;
    memset(&ac, 0, sizeof ac);
    ac.cbSize = sizeof ac;
    ac.lpSource = man;
    HANDLE hact = CreateActCtxW(&ac);
    CHECK(hact != INVALID_HANDLE_VALUE, "CreateActCtxW err=%lu", (unsigned long)GetLastError());
    if (hact == INVALID_HANDLE_VALUE) goto cleanup_files;

    ULONG_PTR cookie = 0;
    CHECK(ActivateActCtx(hact, &cookie), "ActivateActCtx");
    if (!cookie) goto cleanup_actctx;

    WCHAR qname[] = L"h43_iwa02_iso.dll";
    UNICODE_STRING_ orig = { (USHORT)(lstrlenW(qname) * 2), (USHORT)((lstrlenW(qname) + 1) * 2), qname };

    /* 1a. Static buffer happy path */
    WCHAR sbuf[512];
    memset(sbuf, 0xCC, sizeof sbuf);
    UNICODE_STRING_ sstr = { 0, sizeof sbuf, sbuf };
    UNICODE_STRING_ *chosen = NULL;
    ULONG out_flags = 0xDEADBEEFu;
    SIZE_T fns = 0, req = 0;
    NTSTATUS st = pIso(1, &orig, NULL, &sstr, NULL, &chosen, &out_flags, &fns, &req);
    CHECK(st == ST_SUCCESS_ && chosen == &sstr && out_flags == 0 &&
          sstr.Length == fns && req == fns + sizeof(WCHAR) &&
          sstr.Buffer[sstr.Length / 2] == 0,
          "iso static ok st=0x%lx flags=%lu len=%u fns=%lu req=%lu",
          (unsigned long)st, (unsigned long)out_flags, (unsigned)sstr.Length,
          (unsigned long)fns, (unsigned long)req);

    /* 1b. Dynamic buffer happy path */
    UNICODE_STRING_ small_s = { 0, 4, sbuf };
    UNICODE_STRING_ dstr = { 0, 0, NULL };
    chosen = NULL;
    out_flags = 0;
    st = pIso(1, &orig, NULL, &small_s, &dstr, &chosen, &out_flags, &fns, &req);
    CHECK(st == ST_SUCCESS_ && chosen == &dstr && out_flags == 1 && dstr.Buffer != NULL &&
          dstr.Length == fns && dstr.Buffer[dstr.Length / 2] == 0,
          "iso dynamic ok st=0x%lx flags=%lu buf=%p", (unsigned long)st, (unsigned long)out_flags, dstr.Buffer);
    if (dstr.Buffer) pFreeHeap(GetProcessHeap(), 0, dstr.Buffer);

    /* 1c. Buffer too small (no dynamic_str) updates req & fns */
    SIZE_T req2 = 0, fns2 = 0;
    st = pIso(1, &orig, NULL, &small_s, NULL, &chosen, &out_flags, &fns2, &req2);
    CHECK(st == ST_BUFFER_TOO_SMALL_ && req2 == req && fns2 == fns,
          "iso too small st=0x%lx req2=%lu fns2=%lu", (unsigned long)st, (unsigned long)req2, (unsigned long)fns2);

    /* Allocate 2-page region: page 0 = RW, page 1 = RO */
    BYTE *pages = (BYTE *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(pages != NULL, "VirtualAlloc 2 pages");
    if (pages) {
        DWORD oldp = 0;
        CHECK(VirtualProtect(pages + 4096, 4096, PAGE_READONLY, &oldp), "VirtualProtect page1 RO");

        /* 1d. RO static_str->Buffer must fail with AV and clobber ZERO outputs */
        UNICODE_STRING_ ro_s = { 0x1234, 1024, (PWSTR)(pages + 4096) };
        chosen = (UNICODE_STRING_ *)(ULONG_PTR)0xCAFE0001u;
        out_flags = 0xCAFE0002u;
        fns2 = 0xCAFE0003u;
        req2 = 0xCAFE0004u;
        st = pIso(1, &orig, NULL, &ro_s, NULL, &chosen, &out_flags, &fns2, &req2);
        CHECK(st == ST_ACCESS_VIOLATION_ && ro_s.Length == 0x1234 &&
              chosen == (UNICODE_STRING_ *)(ULONG_PTR)0xCAFE0001u &&
              out_flags == 0xCAFE0002u && fns2 == 0xCAFE0003u && req2 == 0xCAFE0004u,
              "iso RO static->Buffer zero clobber st=0x%lx len=0x%x flags=0x%lx req=0x%lx",
              (unsigned long)st, (unsigned)ro_s.Length, (unsigned long)out_flags, (unsigned long)req2);

        /* 1e. RW->RO straddling static_str->Buffer: zero partial write to RW page 0, zero scalar clobber */
        memset(pages + 4096 - 16, 0xA5, 16);
        UNICODE_STRING_ span_s = { 0x2222, 1024, (PWSTR)(pages + 4096 - 8) };
        chosen = (UNICODE_STRING_ *)(ULONG_PTR)0xBEEF0001u;
        out_flags = 0xBEEF0002u;
        fns2 = 0xBEEF0003u;
        req2 = 0xBEEF0004u;
        st = pIso(1, &orig, NULL, &span_s, NULL, &chosen, &out_flags, &fns2, &req2);
        int intact = 1;
        for (int i = 0; i < 16; i++) if (pages[4096 - 16 + i] != 0xA5) intact = 0;
        CHECK(st == ST_ACCESS_VIOLATION_ && intact && span_s.Length == 0x2222 &&
              chosen == (UNICODE_STRING_ *)(ULONG_PTR)0xBEEF0001u &&
              out_flags == 0xBEEF0002u && fns2 == 0xBEEF0003u && req2 == 0xBEEF0004u,
              "iso RW->RO static->Buffer zero clobber st=0x%lx intact=%d len=0x%x",
              (unsigned long)st, intact, (unsigned)span_s.Length);

        /* 1f. RO new_flags / required_length must fail AV with zero clobber to static_str->Buffer */
        memset(sbuf, 0x5A, sizeof sbuf);
        UNICODE_STRING_ rw_s = { 0x3333, sizeof sbuf, sbuf };
        st = pIso(1, &orig, NULL, &rw_s, NULL, &chosen, (ULONG *)(pages + 4096), &fns2, &req2);
        CHECK(st == ST_ACCESS_VIOLATION_ && rw_s.Length == 0x3333 && ((BYTE *)sbuf)[0] == 0x5A,
              "iso RO new_flags zero clobber st=0x%lx len=0x%x b0=0x%x",
              (unsigned long)st, (unsigned)rw_s.Length, (unsigned)((BYTE *)sbuf)[0]);

        /* 1g. Concurrent TOCTOU race mutating static_str->Buffer -> never crashes host */
        UNICODE_STRING_ race_s = { 0, sizeof sbuf, sbuf };
        struct iso_race_ctx rctx = { &race_s, sbuf, (PWSTR)(pages + 4096), 0 };
        HANDLE th = CreateThread(NULL, 0, iso_race_thread, &rctx, 0, NULL);
        CHECK(th != NULL, "CreateThread iso_race");
        if (th) {
            int ok_c = 0, av_c = 0, other_c = 0;
            for (int i = 0; i < 1000; i++) {
                NTSTATUS rst = pIso(1, &orig, NULL, &race_s, NULL, &chosen, &out_flags, &fns2, &req2);
                if (rst == ST_SUCCESS_) ok_c++;
                else if (rst == ST_ACCESS_VIOLATION_ || rst == ST_GUARD_PAGE_) av_c++;
                else other_c++;
            }
            InterlockedExchange(&rctx.stop, 1);
            WaitForSingleObject(th, 5000);
            CloseHandle(th);
            CHECK(other_c == 0 && (ok_c + av_c) == 1000,
                  "iso TOCTOU race ok=%d av=%d other=%d", ok_c, av_c, other_c);
        }

        VirtualFree(pages, 0, MEM_RELEASE);
    }

    DeactivateActCtx(0, cookie);
cleanup_actctx:
    ReleaseActCtx(hact);
cleanup_files:
    DeleteFileW(man);
    RemoveDirectoryW(dir);
}

/* ---- 2. LdrQueryImageFileKeyOption ---- */

struct key_race_ctx {
    BYTE *page;
    volatile LONG stop;
};

static DWORD WINAPI key_race_thread(LPVOID arg)
{
    struct key_race_ctx *c = (struct key_race_ctx *)arg;
    unsigned i = 0;
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        DWORD oldp = 0;
        VirtualProtect(c->page, 4096, (i++ & 1u) ? PAGE_READONLY : PAGE_READWRITE, &oldp);
    }
    return 0;
}

static void test_ldr_key_option(HMODULE ntdll)
{
    pLdrQueryImageFileKeyOption pKey =
        (pLdrQueryImageFileKeyOption)(void *)GetProcAddress(ntdll, "LdrQueryImageFileKeyOption");
    CHECK(pKey != NULL, "resolve LdrQueryImageFileKeyOption");
    if (!pKey) return;

    WCHAR sub[256];
    wsprintfW(sub, L"Software\\Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options\\titania_h43_iwa02_%lu.exe",
              (unsigned long)GetCurrentProcessId());
    HKEY hk = NULL;
    LONG rc = RegCreateKeyExW(HKEY_LOCAL_MACHINE, sub, 0, NULL, REG_OPTION_VOLATILE,
                              KEY_READ | KEY_WRITE, NULL, &hk, NULL);
    CHECK(rc == ERROR_SUCCESS && hk != NULL, "RegCreateKeyExW rc=%ld", rc);
    if (rc != ERROR_SUCCESS || !hk) return;

    BYTE payload[256];
    for (int i = 0; i < 256; i++) payload[i] = (BYTE)(i ^ 0x5Au);
    CHECK(RegSetValueExW(hk, L"BinOpt", 0, REG_BINARY, payload, sizeof payload) == ERROR_SUCCESS,
          "RegSetValueExW BinOpt");

    BYTE *pages = (BYTE *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(pages != NULL, "VirtualAlloc keyopt pages");
    if (pages) {
        DWORD oldp = 0;
        CHECK(VirtualProtect(pages + 4096, 4096, PAGE_READONLY, &oldp), "VirtualProtect keyopt page1 RO");

        /* 2a. Happy path */
        ULONG rlen = 0;
        memset(pages, 0, 256);
        NTSTATUS st = pKey(hk, L"BinOpt", REG_BINARY, pages, 256, &rlen);
        CHECK(st == ST_SUCCESS_ && rlen == 256 && memcmp(pages, payload, 256) == 0,
              "keyopt happy st=0x%lx rlen=%lu", (unsigned long)st, (unsigned long)rlen);

        /* 2b. RO buf -> AV, ret_len untouched */
        rlen = 0xDEAD1234u;
        st = pKey(hk, L"BinOpt", REG_BINARY, pages + 4096, 256, &rlen);
        CHECK(st == ST_ACCESS_VIOLATION_ && rlen == 0xDEAD1234u,
              "keyopt RO buf st=0x%lx rlen=0x%lx", (unsigned long)st, (unsigned long)rlen);

        /* 2c. RW->RO straddling buf -> AV, zero RW partial clobber, ret_len untouched */
        memset(pages + 4096 - 16, 0x7E, 16);
        rlen = 0xDEAD5678u;
        st = pKey(hk, L"BinOpt", REG_BINARY, pages + 4096 - 16, 256, &rlen);
        int intact = 1;
        for (int i = 0; i < 16; i++) if (pages[4096 - 16 + i] != 0x7E) intact = 0;
        CHECK(st == ST_ACCESS_VIOLATION_ && intact && rlen == 0xDEAD5678u,
              "keyopt RW->RO buf st=0x%lx intact=%d rlen=0x%lx",
              (unsigned long)st, intact, (unsigned long)rlen);

        /* 2d. RO ret_len -> AV, RW buf untouched */
        memset(pages, 0x3C, 256);
        st = pKey(hk, L"BinOpt", REG_BINARY, pages, 256, (ULONG *)(pages + 4096));
        CHECK(st == ST_ACCESS_VIOLATION_ && pages[0] == 0x3C && pages[255] == 0x3C,
              "keyopt RO ret_len st=0x%lx b0=0x%x", (unsigned long)st, (unsigned)pages[0]);

        /* 2e. Concurrent RW<->RO page flip during LdrQueryImageFileKeyOption -> never crashes host */
        BYTE *flip_page = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(flip_page != NULL, "VirtualAlloc flip_page");
        if (flip_page) {
            struct key_race_ctx kctx = { flip_page, 0 };
            HANDLE th = CreateThread(NULL, 0, key_race_thread, &kctx, 0, NULL);
            CHECK(th != NULL, "CreateThread key_race");
            if (th) {
                int ok_c = 0, av_c = 0, other_c = 0;
                for (int i = 0; i < 500; i++) {
                    NTSTATUS rst = pKey(hk, L"BinOpt", REG_BINARY, flip_page, 256, (ULONG *)(flip_page + 512));
                    if (rst == ST_SUCCESS_) ok_c++;
                    else if (rst == ST_ACCESS_VIOLATION_ || rst == ST_GUARD_PAGE_) av_c++;
                    else other_c++;
                }
                InterlockedExchange(&kctx.stop, 1);
                WaitForSingleObject(th, 5000);
                CloseHandle(th);
                CHECK(other_c == 0 && (ok_c + av_c) == 500,
                      "keyopt RW<->RO race ok=%d av=%d other=%d", ok_c, av_c, other_c);
            }
            VirtualFree(flip_page, 0, MEM_RELEASE);
        }

        VirtualFree(pages, 0, MEM_RELEASE);
    }

    RegCloseKey(hk);
    RegDeleteKeyW(HKEY_LOCAL_MACHINE, sub);
}

/* ---- 3. RtlFirstFreeAce + rtl_sacl_label_needs_relabel (RtlSetSecurityObjectEx) ---- */

static void test_sec_acl_and_relabel(HMODULE ntdll)
{
    pRtlFirstFreeAce pFFA = (pRtlFirstFreeAce)(void *)GetProcAddress(ntdll, "RtlFirstFreeAce");
    pRtlSetSecurityObjectEx pSetSOEx =
        (pRtlSetSecurityObjectEx)(void *)GetProcAddress(ntdll, "RtlSetSecurityObjectEx");
    pRtlCreateAndSetSD pCreateSD =
        (pRtlCreateAndSetSD)(void *)GetProcAddress(ntdll, "RtlCreateAndSetSD");
    pRtlDeleteSecurityObject pDelSD =
        (pRtlDeleteSecurityObject)(void *)GetProcAddress(ntdll, "RtlDeleteSecurityObject");
    CHECK(pFFA && pSetSOEx && pCreateSD && pDelSD, "resolve security exports");
    if (!pFFA || !pSetSOEx || !pCreateSD || !pDelSD) return;

    /* 3a. RtlFirstFreeAce: AceCount=1, AceSize=0 (Win11 parity) */
    BYTE acl[64];
    memset(acl, 0, sizeof acl);
    acl[0] = 2; /* ACL_REVISION */
    *(WORD *)(acl + 2) = 32;
    *(WORD *)(acl + 4) = 1; /* AceCount = 1, AceSize = 0 */
    void *ff = (void *)(ULONG_PTR)0xdeadbeefu;
    CHECK(pFFA(acl, &ff) && ff == acl + 8, "RtlFirstFreeAce AceCount=1 AceSize=0 ff=%p", ff);

    /* 3b. RtlFirstFreeAce: AceCount=65535, AceSize=0 must break cleanly without spinning */
    *(WORD *)(acl + 4) = 0xFFFFu;
    ff = (void *)(ULONG_PTR)0xdeadbeefu;
    CHECK(pFFA(acl, &ff) && ff == acl + 8, "RtlFirstFreeAce AceCount=65535 AceSize=0 ff=%p", ff);

    /* 3c. RtlFirstFreeAce: 0 < AceSize < sizeof(ACE_HEADER) fails cleanly */
    *(WORD *)(acl + 4) = 1;
    *(WORD *)(acl + 10) = 2; /* AceSize = 2 < 4 */
    ff = (void *)(ULONG_PTR)0xdeadbeefu;
    CHECK(!pFFA(acl, &ff) && ff == NULL, "RtlFirstFreeAce AceSize=2 must fail ff=%p", ff);

    /* 3d. RtlFirstFreeAce: out-of-bounds AceSize fails cleanly */
    *(WORD *)(acl + 10) = 100; /* > 32 - 8 */
    ff = (void *)(ULONG_PTR)0xdeadbeefu;
    CHECK(!pFFA(acl, &ff) && ff == NULL, "RtlFirstFreeAce OOB AceSize must fail ff=%p", ff);

    /* 3e. RtlFirstFreeAce: valid 16-byte ACE */
    *(WORD *)(acl + 10) = 16;
    ff = NULL;
    CHECK(pFFA(acl, &ff) && ff == acl + 24, "RtlFirstFreeAce valid 16B ACE ff=%p", ff);

    /* 3f. RtlSetSecurityObjectEx with short/truncated 0x11 mandatory-label ACEs */
    PSECURITY_DESCRIPTOR obj_sd = NULL;
    NTSTATUS st = pCreateSD(NULL, 0, NULL, NULL, &obj_sd);
    CHECK(st == ST_SUCCESS_ && obj_sd != NULL, "RtlCreateAndSetSD st=0x%lx", (unsigned long)st);
    if (st != ST_SUCCESS_ || !obj_sd) return;

    GENERIC_MAPPING gm = { FILE_GENERIC_READ, FILE_GENERIC_WRITE, FILE_GENERIC_EXECUTE, FILE_ALL_ACCESS };

    /* Place a 24-byte SACL (8-byte ACL + 16-byte 0x11 ACE with 0-subauth SID) right before a NOACCESS page */
    BYTE *guard_pair = (BYTE *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(guard_pair != NULL, "VirtualAlloc guard_pair");
    if (guard_pair) {
        DWORD oldp = 0;
        CHECK(VirtualProtect(guard_pair + 4096, 4096, PAGE_NOACCESS, &oldp), "VirtualProtect NOACCESS");

        /* Case A: 16-byte 0x11 ACE (valid 0-subauth SID, < 20 bytes) flush against NOACCESS page */
        BYTE *sacl16 = guard_pair + 4096 - 24;
        memset(sacl16, 0, 24);
        sacl16[0] = 2;             /* AclRevision */
        *(WORD *)(sacl16 + 2) = 24;/* AclSize = 8 + 16 */
        *(WORD *)(sacl16 + 4) = 1; /* AceCount = 1 */
        sacl16[8] = 0x11;          /* SYSTEM_MANDATORY_LABEL_ACE_TYPE */
        sacl16[9] = 0;
        *(WORD *)(sacl16 + 10) = 16; /* AceSize = 16 (< 20) */
        *(DWORD *)(sacl16 + 12) = 1; /* SYSTEM_MANDATORY_LABEL_NO_WRITE_UP */
        sacl16[16] = 1;            /* SID Revision = 1 */
        sacl16[17] = 0;            /* SubAuthorityCount = 0 -> 8-byte SID, no SubAuthority[0]! */
        sacl16[23] = 0x10;         /* SECURITY_MANDATORY_LABEL_AUTHORITY */

        SECURITY_DESCRIPTOR mod_sd;
        InitializeSecurityDescriptor(&mod_sd, SECURITY_DESCRIPTOR_REVISION);
        /* Set SACL pointer directly in absolute SD (SetSecurityDescriptorSacl allows valid ACL) */
        CHECK(SetSecurityDescriptorSacl(&mod_sd, TRUE, (PACL)sacl16, FALSE), "SetSecurityDescriptorSacl 16B");
        st = pSetSOEx(LABEL_SECURITY_INFORMATION, &mod_sd, &obj_sd, 0, &gm, NULL);
        CHECK(st == ST_SUCCESS_, "RtlSetSecurityObjectEx 16B 0x11 ACE st=0x%lx", (unsigned long)st);

        /* Case B: 8-byte truncated 0x11 ACE (no SID bytes at all) -> rejected cleanly as INVALID_ACL */
        BYTE *sacl8 = guard_pair + 4096 - 16;
        memset(sacl8, 0, 16);
        sacl8[0] = 2;
        *(WORD *)(sacl8 + 2) = 16; /* AclSize = 8 + 8 */
        *(WORD *)(sacl8 + 4) = 1;
        sacl8[8] = 0x11;
        *(WORD *)(sacl8 + 10) = 8; /* AceSize = 8 (truncated) */
        *(DWORD *)(sacl8 + 12) = 1;

        InitializeSecurityDescriptor(&mod_sd, SECURITY_DESCRIPTOR_REVISION);
        mod_sd.Control |= SE_SACL_PRESENT;
        mod_sd.Sacl = (PACL)sacl8;
        st = pSetSOEx(LABEL_SECURITY_INFORMATION, &mod_sd, &obj_sd, 0, &gm, NULL);
        CHECK(st == ST_INVALID_ACL_, "RtlSetSecurityObjectEx 8B truncated 0x11 ACE st=0x%lx", (unsigned long)st);

        /* Case C: 20-byte 0x11 ACE with System IL (0x4000) still enforces SeRelabelPrivilege */
        BYTE *sacl20 = guard_pair + 4096 - 28;
        memset(sacl20, 0, 28);
        sacl20[0] = 2;
        *(WORD *)(sacl20 + 2) = 28; /* AclSize = 8 + 20 */
        *(WORD *)(sacl20 + 4) = 1;
        sacl20[8] = 0x11;
        *(WORD *)(sacl20 + 10) = 20;
        *(DWORD *)(sacl20 + 12) = 1;
        sacl20[16] = 1;             /* SID Rev = 1 */
        sacl20[17] = 1;             /* SubAuthorityCount = 1 */
        sacl20[23] = 0x10;          /* SECURITY_MANDATORY_LABEL_AUTHORITY */
        *(DWORD *)(sacl20 + 24) = 0x4000u; /* System IL > Medium/High */

        InitializeSecurityDescriptor(&mod_sd, SECURITY_DESCRIPTOR_REVISION);
        CHECK(SetSecurityDescriptorSacl(&mod_sd, TRUE, (PACL)sacl20, FALSE), "SetSecurityDescriptorSacl 20B");
        st = pSetSOEx(LABEL_SECURITY_INFORMATION, &mod_sd, &obj_sd, 0, &gm, NULL);
        CHECK(st == ST_PRIVILEGE_NOT_HELD_, "RtlSetSecurityObjectEx System IL requires SeRelabelPrivilege st=0x%lx",
              (unsigned long)st);

        VirtualFree(guard_pair, 0, MEM_RELEASE);
    }

    pDelSD(&obj_sd);
}

int main(void)
{
    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    CHECK(ntdll != NULL, "GetModuleHandleA(ntdll.dll)");
    if (ntdll) {
        test_file_isolation(ntdll);
        test_ldr_key_option(ntdll);
        test_sec_acl_and_relabel(ntdll);
    }
    if (g_fail) {
        fprintf(stderr, "TEST_H43_P0_IWA02_LDR_SEC_1440 FAILED (%d)\n", g_fail);
        return 1;
    }
    printf("TEST_H43_P0_IWA02_LDR_SEC_1440 OK\n");
    return 0;
}

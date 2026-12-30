/*
 * test_h46_p1_sec3_nls_r9_1440.c — Regression tests for:
 *   1. H46-SEC-03 remaining (P0): Unlabeled-SD empty-guard removal on NT directories,
 *      NT symlinks, and ALPC/LPC ports (default Medium-IL NO_WRITE_UP + < 2 impersonation).
 *   2. H46-NLS-10 remaining (P2): usp10 ScriptBreak ASCII fast path (exact SCRIPT_LOGATTR
 *      bit parity) and DirectWrite font fallback cache across threads & long names.
 *   3. H46-RMW-09 remaining (P2): Zero-RMW GetExitCodeProcess (exited & running) and
 *      GetThreadPriority (pseudo, real, restricted, invalid, exited handles).
 */
#define _WIN32_WINNT 0x0A00
#define WIN32_LEAN_AND_MEAN
#define COBJMACROS
#include <windows.h>
#include <usp10.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static int g_pass = 0;
static int g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (cond) { g_pass++; } \
    else { \
        g_fail++; \
        fprintf(stderr, "FAIL [%s:%d] (gle=%lu): " fmt "\n", __FILE__, __LINE__, (unsigned long)GetLastError(), ##__VA_ARGS__); \
        fflush(stderr); \
    } \
} while (0)

typedef LONG NTSTATUS_;
#define ST_OK_            ((NTSTATUS_)0x00000000)
#define ST_NAME_EXISTS_   ((NTSTATUS_)0x40000000)
#define ST_TIMEOUT_       ((NTSTATUS_)0x00000102)
#define ST_ACCESS_DENIED_ ((NTSTATUS_)0xC0000022)

typedef struct { USHORT Length; USHORT MaximumLength; WCHAR *Buffer; } USTR_;
typedef struct {
    ULONG Length;
    HANDLE RootDirectory;
    USTR_ *ObjectName;
    ULONG Attributes;
    PVOID SecurityDescriptor;
    PVOID SecurityQualityOfService;
} OA_;

typedef struct {
    ULONG Flags;
    ULONG QosLength;
    ULONG QosImpersonationLevel;
    BYTE QosContextTrackingMode;
    BYTE QosEffectiveOnly;
    BYTE QosPad[2];
    SIZE_T MaxMessageLength;
    SIZE_T MemoryBandwidth;
    SIZE_T MaxPoolUsage;
    SIZE_T MaxSectionSize;
    SIZE_T MaxViewSize;
    SIZE_T MaxTotalSectionSize;
    ULONG DupObjectTypes;
#ifdef _WIN64
    ULONG Reserved;
#endif
} ALPC_PA_;

typedef NTSTATUS_ (WINAPI *pNtOpenDirectoryObject)(HANDLE *, ACCESS_MASK, const OA_ *);
typedef NTSTATUS_ (WINAPI *pNtCreateDirectoryObject)(HANDLE *, ACCESS_MASK, const OA_ *);
typedef NTSTATUS_ (WINAPI *pNtOpenSymbolicLinkObject)(HANDLE *, ACCESS_MASK, const OA_ *);
typedef NTSTATUS_ (WINAPI *pNtCreateSymbolicLinkObject)(HANDLE *, ACCESS_MASK, const OA_ *, const USTR_ *);
typedef NTSTATUS_ (WINAPI *pNtQueryObject)(HANDLE, ULONG, PVOID, ULONG, PULONG);
typedef NTSTATUS_ (WINAPI *pNtAlpcCreatePort)(HANDLE *, const OA_ *, const ALPC_PA_ *);
typedef NTSTATUS_ (WINAPI *pNtAlpcConnectPort)(HANDLE *, const USTR_ *, const OA_ *, const ALPC_PA_ *, ULONG, PSID, PVOID, SIZE_T *, PVOID, PVOID, const LARGE_INTEGER *);
typedef NTSTATUS_ (WINAPI *pNtSetInformationThread)(HANDLE, ULONG, PVOID, ULONG);

static void init_us(USTR_ *u, const WCHAR *s)
{
    USHORT b = (USHORT)(wcslen(s) * sizeof(WCHAR));
    u->Length = b;
    u->MaximumLength = (USHORT)(b + sizeof(WCHAR));
    u->Buffer = (WCHAR *)s;
}

static void init_oa(OA_ *oa, USTR_ *name, ULONG attrs)
{
    memset(oa, 0, sizeof *oa);
    oa->Length = sizeof *oa;
    oa->ObjectName = name;
    oa->Attributes = attrs;
}

static BOOL set_tok_il(HANDLE tok, DWORD rid)
{
    SID_IDENTIFIER_AUTHORITY ml = SECURITY_MANDATORY_LABEL_AUTHORITY;
    PSID sid = NULL;
    if (!AllocateAndInitializeSid(&ml, 1, rid, 0, 0, 0, 0, 0, 0, 0, &sid)) return FALSE;
    TOKEN_MANDATORY_LABEL tml;
    tml.Label.Sid = sid;
    tml.Label.Attributes = SE_GROUP_INTEGRITY;
    BOOL ok = SetTokenInformation(tok, TokenIntegrityLevel, &tml, sizeof tml + GetLengthSid(sid));
    DWORD e = GetLastError();
    FreeSid(sid);
    SetLastError(e);
    return ok;
}

/* ================================================================== 1. H46-SEC-03 */
static void test_sec03_ntobj_alpc(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    pNtOpenDirectoryObject fOpenDir = (pNtOpenDirectoryObject)(void *)GetProcAddress(nt, "NtOpenDirectoryObject");
    pNtCreateDirectoryObject fCreateDir = (pNtCreateDirectoryObject)(void *)GetProcAddress(nt, "NtCreateDirectoryObject");
    pNtOpenSymbolicLinkObject fOpenSym = (pNtOpenSymbolicLinkObject)(void *)GetProcAddress(nt, "NtOpenSymbolicLinkObject");
    pNtCreateSymbolicLinkObject fCreateSym = (pNtCreateSymbolicLinkObject)(void *)GetProcAddress(nt, "NtCreateSymbolicLinkObject");
    pNtQueryObject fQueryObj = (pNtQueryObject)(void *)GetProcAddress(nt, "NtQueryObject");
    pNtAlpcCreatePort fAlpcCreate = (pNtAlpcCreatePort)(void *)GetProcAddress(nt, "NtAlpcCreatePort");
    pNtAlpcConnectPort fAlpcConnect = (pNtAlpcConnectPort)(void *)GetProcAddress(nt, "NtAlpcConnectPort");
    CHECK(fOpenDir && fCreateDir && fOpenSym && fCreateSym && fQueryObj && fAlpcCreate && fAlpcConnect, "ntdll exports");
    if (!fOpenDir || !fCreateDir || !fOpenSym || !fCreateSym || !fQueryObj || !fAlpcCreate || !fAlpcConnect) return;

    /* Create an unlabeled ALPC server port (NULL SD) */
    WCHAR port_name_buf[96];
    _snwprintf(port_name_buf, 96, L"\\RPC Control\\h46_sec03_alpc_%lu", (unsigned long)GetCurrentProcessId());
    USTR_ us_port, us_root, us_bno, us_sym, us_tgt;
    init_us(&us_port, port_name_buf);
    init_us(&us_root, L"\\");
    init_us(&us_bno, L"\\BaseNamedObjects");
    init_us(&us_sym, L"\\??\\C:");
    init_us(&us_tgt, L"\\Device\\HarddiskVolume1");

    OA_ oa_port, oa_root, oa_bno, oa_sym;
    init_oa(&oa_port, &us_port, 0x40 /* OBJ_CASE_INSENSITIVE */);
    init_oa(&oa_root, &us_root, 0x40 | 0x80 /* OBJ_OPENIF */);
    init_oa(&oa_bno, &us_bno, 0x40 | 0x80);
    init_oa(&oa_sym, &us_sym, 0x40 | 0x80);

    ALPC_PA_ pa;
    memset(&pa, 0, sizeof pa);
    pa.MaxMessageLength = 256;
    HANDLE srv_port = NULL;
    NTSTATUS_ st = fAlpcCreate(&srv_port, &oa_port, &pa);
    CHECK(st == ST_OK_ && srv_port, "NtAlpcCreatePort st=0x%08lx", (unsigned long)st);

    /* Part A: < 2 impersonation (SecurityIdentification and SecurityAnonymous) must be denied */
    SECURITY_IMPERSONATION_LEVEL levels[2] = { SecurityIdentification, SecurityAnonymous };
    for (int li = 0; li < 2; li++) {
        CHECK(ImpersonateSelf(levels[li]), "ImpersonateSelf(%d)", (int)levels[li]);
        HANDLE h = NULL;
        st = fOpenDir(&h, 1 /* DIRECTORY_QUERY */, &oa_root);
        CHECK(st == ST_ACCESS_DENIED_ && !h, "lvl=%d OpenDir(\\) st=0x%08lx", (int)levels[li], (unsigned long)st);
        if (h) { CloseHandle(h); h = NULL; }

        st = fOpenDir(&h, 1, &oa_bno);
        CHECK(st == ST_ACCESS_DENIED_ && !h, "lvl=%d OpenDir(BNO) st=0x%08lx", (int)levels[li], (unsigned long)st);
        if (h) { CloseHandle(h); h = NULL; }

        st = fCreateDir(&h, 1, &oa_root);
        CHECK(st == ST_ACCESS_DENIED_ && !h, "lvl=%d CreateDir(OPENIF \\) st=0x%08lx", (int)levels[li], (unsigned long)st);
        if (h) { CloseHandle(h); h = NULL; }

        st = fCreateDir(&h, 1, &oa_bno);
        CHECK(st == ST_ACCESS_DENIED_ && !h, "lvl=%d CreateDir(OPENIF BNO) st=0x%08lx", (int)levels[li], (unsigned long)st);
        if (h) { CloseHandle(h); h = NULL; }

        st = fOpenSym(&h, 1 /* SYMBOLIC_LINK_QUERY */, &oa_sym);
        CHECK(st == ST_ACCESS_DENIED_ && !h, "lvl=%d OpenSym(C:) st=0x%08lx", (int)levels[li], (unsigned long)st);
        if (h) { CloseHandle(h); h = NULL; }

        st = fCreateSym(&h, 1, &oa_sym, &us_tgt);
        CHECK(st == ST_ACCESS_DENIED_ && !h, "lvl=%d CreateSym(OPENIF C:) st=0x%08lx", (int)levels[li], (unsigned long)st);
        if (h) { CloseHandle(h); h = NULL; }

        if (srv_port) {
            LARGE_INTEGER to;
            to.QuadPart = -100000LL; /* 10ms */
            st = fAlpcConnect(&h, &us_port, NULL, &pa, 0, NULL, NULL, NULL, NULL, NULL, &to);
            CHECK(st == ST_ACCESS_DENIED_ && !h, "lvl=%d AlpcConnect unlabeled st=0x%08lx", (int)levels[li], (unsigned long)st);
            if (h) { CloseHandle(h); h = NULL; }
        }
        CHECK(RevertToSelf(), "RevertToSelf");
    }

    /* Part B: Low-IL impersonation must enforce default Medium-IL NO_WRITE_UP */
    HANDLE ptok = NULL, low_tok = NULL;
    CHECK(OpenProcessToken(GetCurrentProcess(), TOKEN_DUPLICATE | TOKEN_QUERY, &ptok), "OpenProcessToken");
    if (ptok) {
        CHECK(DuplicateTokenEx(ptok, TOKEN_ALL_ACCESS, NULL, SecurityImpersonation, TokenImpersonation, &low_tok), "DuplicateTokenEx low");
        if (low_tok) {
            CHECK(set_tok_il(low_tok, 0x1000 /* SECURITY_MANDATORY_LOW_RID */), "set_tok_il Low");
            CHECK(ImpersonateLoggedOnUser(low_tok), "ImpersonateLoggedOnUser low");

            HANDLE h = NULL;
            /* Read-only query on unlabeled dirs/symlinks succeeds at Low IL */
            st = fOpenDir(&h, 1 /* DIRECTORY_QUERY */, &oa_root);
            CHECK(st == ST_OK_ && h, "Low-IL OpenDir(\\, QUERY) st=0x%08lx", (unsigned long)st);
            if (h) { CloseHandle(h); h = NULL; }

            st = fOpenDir(&h, 1, &oa_bno);
            CHECK(st == ST_OK_ && h, "Low-IL OpenDir(BNO, QUERY) st=0x%08lx", (unsigned long)st);
            if (h) { CloseHandle(h); h = NULL; }

            st = fOpenSym(&h, 1 /* SYMBOLIC_LINK_QUERY */, &oa_sym);
            CHECK(st == ST_OK_ && h, "Low-IL OpenSym(C:, QUERY) st=0x%08lx", (unsigned long)st);
            if (h) { CloseHandle(h); h = NULL; }

            /* Write/DELETE/WRITE_DAC/ALL_ACCESS blocked by NO_WRITE_UP */
            const ACCESS_MASK blocked_dir[] = { DELETE, WRITE_DAC, WRITE_OWNER, 0x4 /* DIRECTORY_CREATE_OBJECT */, GENERIC_WRITE, 0xF000F };
            for (int i = 0; i < (int)(sizeof(blocked_dir) / sizeof(blocked_dir[0])); i++) {
                st = fOpenDir(&h, blocked_dir[i], &oa_root);
                CHECK(st == ST_ACCESS_DENIED_ && !h, "Low-IL OpenDir(\\, 0x%lx) st=0x%08lx", (unsigned long)blocked_dir[i], (unsigned long)st);
                if (h) { CloseHandle(h); h = NULL; }

                st = fCreateDir(&h, blocked_dir[i], &oa_root);
                CHECK(st == ST_ACCESS_DENIED_ && !h, "Low-IL CreateDir(OPENIF \\, 0x%lx) st=0x%08lx", (unsigned long)blocked_dir[i], (unsigned long)st);
                if (h) { CloseHandle(h); h = NULL; }

                st = fCreateDir(&h, blocked_dir[i], &oa_bno);
                CHECK(st == ST_ACCESS_DENIED_ && !h, "Low-IL CreateDir(OPENIF BNO, 0x%lx) st=0x%08lx", (unsigned long)blocked_dir[i], (unsigned long)st);
                if (h) { CloseHandle(h); h = NULL; }
            }

            /* MAXIMUM_ALLOWED on unlabeled dir at Low IL strips write/DELETE/WRITE_DAC/WRITE_OWNER */
            st = fOpenDir(&h, MAXIMUM_ALLOWED, &oa_bno);
            CHECK(st == ST_OK_ && h, "Low-IL OpenDir(BNO, MAX_ALLOWED) st=0x%08lx", (unsigned long)st);
            if (h) {
                ULONG ob[14] = { 0 };
                ULONG rl = 0;
                CHECK(fQueryObj(h, 0, ob, sizeof ob, &rl) == ST_OK_, "NtQueryObject(BNO)");
                CHECK((ob[1] & (DELETE | WRITE_DAC | WRITE_OWNER | 0x4 | 0x8)) == 0 && (ob[1] & 1) == 1,
                      "Low-IL BNO MAX_ALLOWED granted=0x%08lx", (unsigned long)ob[1]);
                CloseHandle(h);
                h = NULL;
            }

            /* Unlabeled symlink: DELETE / WRITE_DAC / GENERIC_WRITE / ALL_ACCESS blocked at Low IL */
            const ACCESS_MASK blocked_sym[] = { DELETE, WRITE_DAC, WRITE_OWNER, GENERIC_WRITE, 0xF0003 };
            for (int i = 0; i < (int)(sizeof(blocked_sym) / sizeof(blocked_sym[0])); i++) {
                st = fOpenSym(&h, blocked_sym[i], &oa_sym);
                CHECK(st == ST_ACCESS_DENIED_ && !h, "Low-IL OpenSym(C:, 0x%lx) st=0x%08lx", (unsigned long)blocked_sym[i], (unsigned long)st);
                if (h) { CloseHandle(h); h = NULL; }

                st = fCreateSym(&h, blocked_sym[i], &oa_sym, &us_tgt);
                CHECK(st == ST_ACCESS_DENIED_ && !h, "Low-IL CreateSym(OPENIF C:, 0x%lx) st=0x%08lx", (unsigned long)blocked_sym[i], (unsigned long)st);
                if (h) { CloseHandle(h); h = NULL; }
            }
            st = fCreateSym(&h, 1 /* SYMBOLIC_LINK_QUERY */, &oa_sym, &us_tgt);
            CHECK((st == ST_OK_ || st == ST_NAME_EXISTS_) && h, "Low-IL CreateSym(OPENIF C:, QUERY) st=0x%08lx", (unsigned long)st);
            if (h) { CloseHandle(h); h = NULL; }

            /* Unlabeled ALPC port: PORT_CONNECT is in GenericWrite -> blocked at Low IL */
            if (srv_port) {
                LARGE_INTEGER to;
                to.QuadPart = -100000LL;
                st = fAlpcConnect(&h, &us_port, NULL, &pa, 0, NULL, NULL, NULL, NULL, NULL, &to);
                CHECK(st == ST_ACCESS_DENIED_ && !h, "Low-IL AlpcConnect unlabeled st=0x%08lx", (unsigned long)st);
                if (h) { CloseHandle(h); h = NULL; }
            }

            CHECK(RevertToSelf(), "RevertToSelf low");
            CloseHandle(low_tok);
        }
        CloseHandle(ptok);
    }

    /* Sanity: Medium-IL caller passes lookup_named_port access check (returns timeout, not ACCESS_DENIED) */
    if (srv_port) {
        HANDLE h = NULL;
        LARGE_INTEGER to;
        to.QuadPart = -50000LL; /* 5ms */
        st = fAlpcConnect(&h, &us_port, NULL, &pa, 0, NULL, NULL, NULL, NULL, NULL, &to);
        CHECK(st != ST_ACCESS_DENIED_, "Medium-IL AlpcConnect not denied st=0x%08lx", (unsigned long)st);
        if (h) CloseHandle(h);
        CloseHandle(srv_port);
    }
}

/* ================================================================== 2. H46-NLS-10 */
typedef HRESULT (WINAPI *pScriptItemize)(const WCHAR *, int, int, const SCRIPT_CONTROL *, const SCRIPT_STATE *, SCRIPT_ITEM *, int *);
typedef HRESULT (WINAPI *pScriptBreak)(const WCHAR *, int, const SCRIPT_ANALYSIS *, SCRIPT_LOGATTR *);
static void test_nls10_usp10_scriptbreak(void)
{
    HMODULE u10 = LoadLibraryA("usp10.dll");
    CHECK(u10 != NULL, "LoadLibrary(usp10.dll)");
    if (!u10) return;
    pScriptItemize fItemize = (pScriptItemize)(void *)GetProcAddress(u10, "ScriptItemize");
    pScriptBreak fBreak = (pScriptBreak)(void *)GetProcAddress(u10, "ScriptBreak");
    CHECK(fItemize && fBreak, "usp10 exports");
    if (!fItemize || !fBreak) { FreeLibrary(u10); return; }

    /* Plain [A-Za-z0-9 ] fast path */
    {
        static const WCHAR s[] = L"Hello world 123  end";
        int n = (int)wcslen(s);
        SCRIPT_ITEM items[8];
        SCRIPT_LOGATTR la[32];
        int nitems = 0;
        CHECK(fItemize(s, n, 7, NULL, NULL, items, &nitems) == S_OK, "ScriptItemize plain");
        memset(la, 0xA5, sizeof la);
        CHECK(fBreak(s, n, &items[0].a, la) == S_OK, "ScriptBreak plain");
        for (int i = 0; i < n; i++) {
            int is_sp = (s[i] == L' ');
            int after_sp = (i > 0 && !is_sp && s[i - 1] == L' ');
            CHECK(la[i].fCharStop == 1, "plain[%d] fCharStop=%u", i, (unsigned)la[i].fCharStop);
            CHECK(la[i].fWhiteSpace == is_sp, "plain[%d] fWhiteSpace=%u", i, (unsigned)la[i].fWhiteSpace);
            CHECK(la[i].fWordStop == after_sp, "plain[%d] fWordStop=%u", i, (unsigned)la[i].fWordStop);
            CHECK(la[i].fSoftBreak == after_sp, "plain[%d] fSoftBreak=%u", i, (unsigned)la[i].fSoftBreak);
            CHECK(la[i].fInvalid == 0 && la[i].fReserved == 0, "plain[%d] inv/res", i);
        }
    }
    /* Leading & trailing spaces */
    {
        static const WCHAR s[] = L"  ab  ";
        int n = (int)wcslen(s);
        SCRIPT_ANALYSIS sa;
        memset(&sa, 0, sizeof sa);
        SCRIPT_LOGATTR la[8];
        CHECK(fBreak(s, n, &sa, la) == S_OK, "ScriptBreak spaces");
        CHECK(la[0].fWhiteSpace && la[0].fCharStop && !la[0].fSoftBreak && !la[0].fWordStop, "sp[0]");
        CHECK(la[1].fWhiteSpace && la[1].fCharStop && !la[1].fSoftBreak && !la[1].fWordStop, "sp[1]");
        CHECK(!la[2].fWhiteSpace && la[2].fCharStop && la[2].fSoftBreak && la[2].fWordStop, "sp[2]");
        CHECK(!la[3].fWhiteSpace && la[3].fCharStop && !la[3].fSoftBreak && !la[3].fWordStop, "sp[3]");
        CHECK(la[4].fWhiteSpace && la[4].fCharStop && !la[4].fSoftBreak && !la[4].fWordStop, "sp[4]");
        CHECK(la[5].fWhiteSpace && la[5].fCharStop && !la[5].fSoftBreak && !la[5].fWordStop, "sp[5]");
    }
    /* Printable ASCII with punctuation (skips UBRK_CHARACTER, keeps UBRK_WORD/UBRK_LINE parity) */
    {
        static const WCHAR s[] = L"Hi there! a-b 1,234";
        int n = (int)wcslen(s);
        SCRIPT_ITEM items[32];
        SCRIPT_LOGATTR la[32];
        int nitems = 0;
        CHECK(fItemize(s, n, 31, NULL, NULL, items, &nitems) == S_OK, "ScriptItemize punct");
        CHECK(fBreak(s, n, &items[0].a, la) == S_OK, "ScriptBreak punct");
        for (int i = 0; i < n; i++) {
            CHECK(la[i].fCharStop == 1, "punct[%d] fCharStop", i);
            CHECK(la[i].fWhiteSpace == (s[i] == L' '), "punct[%d] fWhiteSpace", i);
        }
        CHECK(la[3].fSoftBreak && la[3].fWordStop, "punct 'there'");
        CHECK(!la[8].fWordStop, "punct '!' not word");
        CHECK(la[12].fSoftBreak && la[12].fWordStop, "punct after hyphen 'b'");
        CHECK(!la[16].fWordStop && !la[16].fSoftBreak, "punct inside '1,234'");
    }
    /* Non-ASCII surrogate pair + Arabic leading soft break */
    {
        static const WCHAR pair[] = { L'a', 0xD83D, 0xDE00, L'b' };
        SCRIPT_ANALYSIS sa;
        memset(&sa, 0, sizeof sa);
        SCRIPT_LOGATTR la[4];
        CHECK(fBreak(pair, 4, &sa, la) == S_OK, "ScriptBreak surrogate");
        CHECK(la[0].fCharStop && la[1].fCharStop && !la[2].fCharStop && la[3].fCharStop, "surrogate char stops");

        static const WCHAR ar[] = L"\x0627\x0644\x0633\x0644\x0627\x0645";
        SCRIPT_ITEM it[8];
        int cnt = 0;
        CHECK(fItemize(ar, 6, 7, NULL, NULL, it, &cnt) == S_OK && cnt >= 1, "ScriptItemize Arabic");
        /* Test SC_ARABIC eScript on plain ASCII fast path too */
        SCRIPT_LOGATTR ala[4];
        CHECK(fBreak(L"ab c", 4, &it[0].a, ala) == S_OK, "ScriptBreak Arabic-eScript ASCII");
        CHECK(ala[0].fSoftBreak == 1 && ala[3].fSoftBreak == 1 && ala[3].fWordStop == 1, "Arabic eScript soft break");
    }
    FreeLibrary(u10);
}

/* DirectWrite IDWriteFactory2::GetSystemFontFallback / MapCharacters exercise */
typedef struct IDWriteTextAnalysisSourceVtbl_ {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(void *, REFIID, void **);
    ULONG   (STDMETHODCALLTYPE *AddRef)(void *);
    ULONG   (STDMETHODCALLTYPE *Release)(void *);
    HRESULT (STDMETHODCALLTYPE *GetTextAtPosition)(void *, UINT32, const WCHAR **, UINT32 *);
    HRESULT (STDMETHODCALLTYPE *GetTextBeforePosition)(void *, UINT32, const WCHAR **, UINT32 *);
    int     (STDMETHODCALLTYPE *GetParagraphReadingDirection)(void *);
    HRESULT (STDMETHODCALLTYPE *GetLocaleName)(void *, UINT32, UINT32 *, const WCHAR **);
    HRESULT (STDMETHODCALLTYPE *GetNumberSubstitution)(void *, UINT32, UINT32 *, void **);
} TAS_Vtbl;
typedef struct { const TAS_Vtbl *vtbl; const WCHAR *text; UINT32 len; const WCHAR *loc; } MiniSource;
static HRESULT STDMETHODCALLTYPE ms_qi(void *t, REFIID r, void **o) { (void)r; *o = t; return S_OK; }
static ULONG   STDMETHODCALLTYPE ms_ar(void *t) { (void)t; return 1; }
static HRESULT STDMETHODCALLTYPE ms_gt(void *t, UINT32 p, const WCHAR **s, UINT32 *l)
{ MiniSource *m = (MiniSource *)t; if (p >= m->len) { *s = NULL; *l = 0; } else { *s = m->text + p; *l = m->len - p; } return S_OK; }
static HRESULT STDMETHODCALLTYPE ms_gb(void *t, UINT32 p, const WCHAR **s, UINT32 *l)
{ MiniSource *m = (MiniSource *)t; if (!p) { *s = NULL; *l = 0; } else { *s = m->text; *l = p > m->len ? m->len : p; } return S_OK; }
static int     STDMETHODCALLTYPE ms_rd(void *t) { (void)t; return 0; }
static HRESULT STDMETHODCALLTYPE ms_gl(void *t, UINT32 p, UINT32 *l, const WCHAR **loc)
{ MiniSource *m = (MiniSource *)t; *l = p < m->len ? m->len - p : 0; *loc = m->loc; return S_OK; }
static HRESULT STDMETHODCALLTYPE ms_gn(void *t, UINT32 p, UINT32 *l, void **ns)
{ MiniSource *m = (MiniSource *)t; *l = p < m->len ? m->len - p : 0; *ns = NULL; return S_OK; }
static const TAS_Vtbl g_tas_vtbl = { ms_qi, ms_ar, ms_ar, ms_gt, ms_gb, ms_rd, ms_gl, ms_gn };

typedef HRESULT (WINAPI *pDWriteCreateFactory)(int, REFIID, void **);
static const GUID IID_IDWriteFactory2_ = { 0x0439fc60, 0xca44, 0x4994, { 0x8d,0xee,0x3a,0x9a,0xf7,0xb7,0x32,0xec } };

static DWORD WINAPI dwrite_fb_worker(LPVOID arg)
{
    void *fb = arg;
    typedef HRESULT (STDMETHODCALLTYPE *MapCharacters_fn)(void *, void *, UINT32, UINT32, void *, const WCHAR *, int, int, int, UINT32 *, void **, FLOAT *);
    typedef ULONG (STDMETHODCALLTYPE *Release_fn)(void *);
    void **vt = *(void ***)fb;
    MapCharacters_fn map_ch = (MapCharacters_fn)vt[3];

    static const WCHAR sample[] = { L'A', 0x25A0, 0x2605, 0x4E2D, 0x0416, 0 };
    MiniSource src = { &g_tas_vtbl, sample, 5, L"en-US" };
    /* Repeated hits exercise TLS list + cp + symbol caches, plus long family name (no artificial cap) */
    WCHAR long_fam[400];
    for (int i = 0; i < 399; i++) long_fam[i] = L'F';
    long_fam[399] = 0;

    for (int iter = 0; iter < 16; iter++) {
        const WCHAR *fam = (iter & 1) ? long_fam : L"Segoe UI";
        for (UINT32 pos = 0; pos < 5; pos++) {
            UINT32 mapped = 0;
            void *font = NULL;
            FLOAT scale = 0.0f;
            HRESULT hr = map_ch(fb, &src, pos, 5 - pos, NULL, fam, 400, 0, 5, &mapped, &font, &scale);
            if (hr != S_OK || mapped == 0) return 1;
            if (font) ((Release_fn)((*(void ***)font)[2]))(font);
        }
    }
    return 0;
}

static void test_nls10_dwrite_fallback(void)
{
    HMODULE dw = LoadLibraryA("dwrite.dll");
    CHECK(dw != NULL, "LoadLibrary(dwrite.dll)");
    if (!dw) return;
    pDWriteCreateFactory fCreate = (pDWriteCreateFactory)(void *)GetProcAddress(dw, "DWriteCreateFactory");
    CHECK(fCreate != NULL, "DWriteCreateFactory");
    if (!fCreate) { FreeLibrary(dw); return; }

    void *fac2 = NULL;
    HRESULT hr = fCreate(0 /* DWRITE_FACTORY_TYPE_SHARED */, &IID_IDWriteFactory2_, &fac2);
    CHECK(hr == S_OK && fac2, "DWriteCreateFactory(Factory2) hr=0x%08lx", (unsigned long)hr);
    if (!fac2) { FreeLibrary(dw); return; }

    typedef HRESULT (STDMETHODCALLTYPE *GetSysFB_fn)(void *, void **);
    typedef ULONG (STDMETHODCALLTYPE *Release_fn)(void *);
    /* IDWriteFactory2::GetSystemFontFallback is vtable slot 26 (3 IUnknown + 21 IDWriteFactory + 2 IDWriteFactory1) */
    void **fvt = *(void ***)fac2;
    void *fb = NULL;
    hr = ((GetSysFB_fn)fvt[26])(fac2, &fb);
    CHECK(hr == S_OK && fb, "GetSystemFontFallback hr=0x%08lx", (unsigned long)hr);
    if (fb) {
        CHECK(dwrite_fb_worker(fb) == 0, "dwrite_fb_worker main thread");
        HANDLE th = CreateThread(NULL, 0, dwrite_fb_worker, fb, 0, NULL);
        CHECK(th != NULL, "CreateThread dwrite_fb_worker");
        if (th) {
            CHECK(WaitForSingleObject(th, 15000) == WAIT_OBJECT_0, "wait dwrite_fb_worker");
            DWORD ec = 99;
            CHECK(GetExitCodeThread(th, &ec) && ec == 0, "dwrite_fb_worker ec=%lu", (unsigned long)ec);
            CloseHandle(th);
        }
        ((Release_fn)((*(void ***)fb)[2]))(fb);
    }
    ((Release_fn)fvt[2])(fac2);
    FreeLibrary(dw);
}

/* ================================================================== 3. H46-RMW-09 */
struct prio_arg { HANDLE ready; HANDLE go; };
static DWORD WINAPI prio_worker(LPVOID p)
{
    struct prio_arg *a = (struct prio_arg *)p;
    SetEvent(a->ready);
    WaitForSingleObject(a->go, 10000);
    return 77;
}

static void test_rmw09_exitcode_and_prio(void)
{
    /* GetExitCodeProcess: pseudo-handle, invalid, bad ptr, running, exited, restricted */
    DWORD code = 0;
    CHECK(GetExitCodeProcess(GetCurrentProcess(), &code) && code == STILL_ACTIVE, "GetExitCodeProcess(-1) code=%lu", (unsigned long)code);
    SetLastError(0);
    CHECK(!GetExitCodeProcess(GetCurrentProcess(), NULL) && GetLastError() == ERROR_INVALID_PARAMETER, "GetExitCodeProcess(NULL)");
    SetLastError(0);
    CHECK(!GetExitCodeProcess((HANDLE)(ULONG_PTR)0xDEAD1234, &code) && GetLastError() == ERROR_INVALID_HANDLE, "GetExitCodeProcess(bad h)");

    /* Spawn self with --child-exit 42 */
    char exe[MAX_PATH];
    DWORD elen = GetModuleFileNameA(NULL, exe, MAX_PATH);
    CHECK(elen > 0 && elen < MAX_PATH, "GetModuleFileNameA");
    if (elen > 0) {
        char cmd[MAX_PATH + 64];
        snprintf(cmd, sizeof cmd, "\"%s\" --child-exit 42", exe);
        STARTUPINFOA si;
        PROCESS_INFORMATION pi;
        memset(&si, 0, sizeof si);
        si.cb = sizeof si;
        memset(&pi, 0, sizeof pi);
        CHECK(CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi), "CreateProcessA child");
        if (pi.hProcess) {
            /* Duplicate with SYNCHRONIZE only (denied) and QUERY_LIMITED_INFORMATION (allowed) */
            HANDLE h_no = NULL, h_lim = NULL;
            CHECK(DuplicateHandle(GetCurrentProcess(), pi.hProcess, GetCurrentProcess(), &h_no, SYNCHRONIZE, FALSE, 0), "dup SYNCHRONIZE");
            CHECK(DuplicateHandle(GetCurrentProcess(), pi.hProcess, GetCurrentProcess(), &h_lim, PROCESS_QUERY_LIMITED_INFORMATION, FALSE, 0), "dup QLI");

            CHECK(WaitForSingleObject(pi.hProcess, 15000) == WAIT_OBJECT_0, "wait child exit");
            /* Repeated exited queries hit zero-RMW fast path */
            for (int i = 0; i < 128; i++) {
                code = 0;
                if (!GetExitCodeProcess(pi.hProcess, &code) || code != 42) {
                    CHECK(0, "GetExitCodeProcess exited iter=%d code=%lu", i, (unsigned long)code);
                    break;
                }
            }
            CHECK(code == 42, "GetExitCodeProcess exited=42");

            if (h_lim) {
                code = 0;
                CHECK(GetExitCodeProcess(h_lim, &code) && code == 42, "GetExitCodeProcess(QLI) code=%lu", (unsigned long)code);
                CloseHandle(h_lim);
            }
            if (h_no) {
                SetLastError(0);
                CHECK(!GetExitCodeProcess(h_no, &code) && GetLastError() == ERROR_ACCESS_DENIED, "GetExitCodeProcess(SYNCHRONIZE) denied");
                CloseHandle(h_no);
            }
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
        }
    }

    /* GetThreadPriority: pseudo-handle, real handle, restricted, invalid, exited, absolute priority */
    int orig = GetThreadPriority(GetCurrentThread());
    CHECK(orig == THREAD_PRIORITY_NORMAL, "GetThreadPriority(-2)=%d", orig);
    CHECK(SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_ABOVE_NORMAL), "SetThreadPriority(+1)");
    CHECK(GetThreadPriority(GetCurrentThread()) == THREAD_PRIORITY_ABOVE_NORMAL, "GetThreadPriority(-2) after +1");
    CHECK(SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_NORMAL), "SetThreadPriority(0)");
    CHECK(GetThreadPriority(GetCurrentThread()) == THREAD_PRIORITY_NORMAL, "GetThreadPriority(-2) restored");

    SetLastError(0);
    CHECK(GetThreadPriority((HANDLE)(ULONG_PTR)0xDEAD1234) == THREAD_PRIORITY_ERROR_RETURN && GetLastError() == ERROR_INVALID_HANDLE,
          "GetThreadPriority(bad h)");

    struct prio_arg pa = { CreateEventA(NULL, TRUE, FALSE, NULL), CreateEventA(NULL, TRUE, FALSE, NULL) };
    HANDLE th = CreateThread(NULL, 0, prio_worker, &pa, 0, NULL);
    CHECK(th != NULL, "CreateThread prio_worker");
    if (th) {
        WaitForSingleObject(pa.ready, 5000);
        HANDLE h_no = NULL, h_qli = NULL;
        CHECK(DuplicateHandle(GetCurrentProcess(), th, GetCurrentProcess(), &h_no, SYNCHRONIZE, FALSE, 0), "dup thr SYNCHRONIZE");
        CHECK(DuplicateHandle(GetCurrentProcess(), th, GetCurrentProcess(), &h_qli, THREAD_QUERY_LIMITED_INFORMATION, FALSE, 0), "dup thr QLI");

        const int prios[] = { THREAD_PRIORITY_LOWEST, THREAD_PRIORITY_BELOW_NORMAL, THREAD_PRIORITY_NORMAL,
                              THREAD_PRIORITY_ABOVE_NORMAL, THREAD_PRIORITY_HIGHEST, THREAD_PRIORITY_IDLE, THREAD_PRIORITY_TIME_CRITICAL };
        for (int i = 0; i < (int)(sizeof(prios) / sizeof(prios[0])); i++) {
            CHECK(SetThreadPriority(th, prios[i]), "SetThreadPriority(%d)", prios[i]);
            int got = GetThreadPriority(th);
            CHECK(got == prios[i], "GetThreadPriority got=%d exp=%d", got, prios[i]);
            if (h_qli) {
                int got2 = GetThreadPriority(h_qli);
                CHECK(got2 == prios[i], "GetThreadPriority(QLI) got=%d exp=%d", got2, prios[i]);
            }
        }
        if (h_no) {
            SetLastError(0);
            CHECK(GetThreadPriority(h_no) == THREAD_PRIORITY_ERROR_RETURN && GetLastError() == ERROR_ACCESS_DENIED,
                  "GetThreadPriority(SYNCHRONIZE) denied");
            CloseHandle(h_no);
        }

        /* Also exercise NtSetInformationThread(ThreadPriority=2) so abs_prio_cnt > 0 fallback works */
        pNtSetInformationThread fSetInfoThr = (pNtSetInformationThread)(void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtSetInformationThread");
        if (fSetInfoThr) {
            LONG abs_p = 10;
            if (fSetInfoThr(th, 2 /* ThreadPriority */, &abs_p, sizeof abs_p) == ST_OK_) {
                int gp = GetThreadPriority(th);
                CHECK(gp != THREAD_PRIORITY_ERROR_RETURN, "GetThreadPriority after abs prio=%d", gp);
            }
        }
        CHECK(SetThreadPriority(th, THREAD_PRIORITY_BELOW_NORMAL), "SetThreadPriority(-1) before exit");
        SetEvent(pa.go);
        WaitForSingleObject(th, 5000);
        CHECK(GetThreadPriority(th) == THREAD_PRIORITY_BELOW_NORMAL, "GetThreadPriority after exit");
        if (h_qli) CloseHandle(h_qli);
        CloseHandle(th);
    }
    CloseHandle(pa.ready);
    CloseHandle(pa.go);
}

int main(int argc, char **argv)
{
    if (argc >= 3 && strcmp(argv[1], "--child-exit") == 0) {
        Sleep(20);
        return atoi(argv[2]);
    }
    test_sec03_ntobj_alpc();
    test_nls10_usp10_scriptbreak();
    test_nls10_dwrite_fallback();
    test_rmw09_exitcode_and_prio();
    printf("TEST_H46_P1_SEC3_NLS_R9_1440 %s (pass=%d fail=%d)\n", g_fail == 0 ? "OK" : "FAIL", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}

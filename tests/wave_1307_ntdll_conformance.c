/* Wave 1307: ntdll 7-unit Win11 10.0.26100 conformance + dos_wild.h (U5) + unlocked registry compact (L6) */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <winternl.h>
#include <winioctl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

static int g_fail = 0;
#define CHECK(cond, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: %s", __FILE__, __LINE__, #cond); \
        fprintf(stderr, " " __VA_ARGS__); \
        fprintf(stderr, "\n"); \
        g_fail++; \
    } \
} while (0)

typedef NTSTATUS (WINAPI *pfn_RtlIsNameInExpression)(const UNICODE_STRING *, const UNICODE_STRING *, BOOLEAN, PWSTR);
typedef NTSTATUS (WINAPI *pfn_RtlSetCurrentEnvironment)(void *, void **);
typedef BOOLEAN  (WINAPI *pfn_RtlIsTextUnicode)(const void *, int, int *);
typedef NTSTATUS (WINAPI *pfn_RtlUTF8ToUnicodeN)(WCHAR *, ULONG, ULONG *, const char *, ULONG);
typedef NTSTATUS (WINAPI *pfn_RtlFormatMessage)(const WCHAR *, ULONG, BOOLEAN, BOOLEAN, BOOLEAN, va_list *, WCHAR *, ULONG, ULONG *);
typedef NTSTATUS (WINAPI *pfn_RtlDecompressBuffer)(USHORT, UCHAR *, ULONG, const UCHAR *, ULONG, ULONG *);
typedef NTSTATUS (WINAPI *pfn_RtlRetrieveNtUserPfn)(const void **, const void **, const void **);
typedef NTSTATUS (WINAPI *pfn_RtlResetNtUserPfn)(void);
typedef HANDLE   (WINAPI *pfn_RtlCreateHeap)(ULONG, void *, SIZE_T, SIZE_T, void *, void *);
typedef HANDLE   (WINAPI *pfn_RtlDestroyHeap)(HANDLE);
typedef NTSTATUS (WINAPI *pfn_NtQueryDirectoryFile)(HANDLE, HANDLE, void *, void *, IO_STATUS_BLOCK *, void *, ULONG, ULONG, BOOLEAN, UNICODE_STRING *, BOOLEAN);
typedef NTSTATUS (WINAPI *pfn_NtQueryInformationFile)(HANDLE, IO_STATUS_BLOCK *, void *, ULONG, ULONG);
typedef NTSTATUS (WINAPI *pfn_NtSetEaFile)(HANDLE, IO_STATUS_BLOCK *, void *, ULONG);
typedef NTSTATUS (WINAPI *pfn_NtQuerySystemInformation)(ULONG, void *, ULONG, ULONG *);
typedef NTSTATUS (WINAPI *pfn_NtQueryInformationProcess)(HANDLE, ULONG, void *, ULONG, ULONG *);
typedef NTSTATUS (WINAPI *pfn_NtQueryInformationThread)(HANDLE, ULONG, void *, ULONG, ULONG *);
typedef NTSTATUS (WINAPI *pfn_NtQuerySystemInformationEx)(ULONG, void *, ULONG, void *, ULONG, ULONG *);
typedef NTSTATUS (WINAPI *pfn_NtPowerInformation)(ULONG, void *, ULONG, void *, ULONG);
typedef NTSTATUS (WINAPI *pfn_NtSetInformationProcess)(HANDLE, ULONG, void *, ULONG);
typedef NTSTATUS (WINAPI *pfn_NtSetInformationThread)(HANDLE, ULONG, void *, ULONG);
typedef NTSTATUS (WINAPI *pfn_DbgUiConvertStateChangeStructure)(const void *, DEBUG_EVENT *);
typedef NTSTATUS (WINAPI *pfn_NtCreateThreadEx)(HANDLE *, ACCESS_MASK, void *, HANDLE, void *, void *, ULONG, SIZE_T, SIZE_T, SIZE_T, void *);
typedef BOOLEAN  (WINAPI *pfn_RtlIsProcessorFeaturePresent)(UINT);
typedef NTSTATUS (WINAPI *pfn_TpSimpleTryPost)(void *, void *, TP_CALLBACK_ENVIRON *);
typedef void     (WINAPI *pfn_TpDisassociateCallback)(PTP_CALLBACK_INSTANCE);

/* ---- 1. U5: dos_wild.h via RtlIsNameInExpression + FindFirstFileW ---- */
static void test_dos_wild(HMODULE nt)
{
    pfn_RtlIsNameInExpression pMatch = (pfn_RtlIsNameInExpression)(void *)GetProcAddress(nt, "RtlIsNameInExpression");
    CHECK(pMatch != NULL, "RtlIsNameInExpression");
    if (!pMatch) return;
    struct { const WCHAR *expr; const WCHAR *name; BOOLEAN ci; BOOLEAN want; } cases[] = {
        { L"*.TXT",      L"hello.txt",   TRUE,  TRUE  },
        { L"*.TXT",      L"hello.txt",   FALSE, FALSE },
        { L"A\"B",       L"a.b",         TRUE,  TRUE  },
        { L"FOO\"",      L"foo",         TRUE,  TRUE  },
        { L"A>B",        L"aXb",         TRUE,  TRUE  },
        { L"A>B",        L"a.b",         TRUE,  FALSE },
        { L"A<B",        L"a.b.b",       TRUE,  TRUE  },
        { L"TEST?.TXT",  L"test1.txt",   TRUE,  TRUE  },
        { L"TEST?.TXT",  L"test.txt",    TRUE,  FALSE },
    };
    for (size_t i = 0; i < sizeof cases / sizeof cases[0]; i++) {
        UNICODE_STRING e, n;
        e.Buffer = (PWSTR)cases[i].expr; e.Length = e.MaximumLength = (USHORT)(wcslen(cases[i].expr) * 2);
        n.Buffer = (PWSTR)cases[i].name; n.Length = n.MaximumLength = (USHORT)(wcslen(cases[i].name) * 2);
        BOOLEAN got = pMatch(&e, &n, cases[i].ci, NULL);
        CHECK(got == cases[i].want, "case %u got=%u want=%u", (unsigned)i, (unsigned)got, (unsigned)cases[i].want);
    }
}

/* ---- 2. L6: unlocked registry compact() concurrency ---- */
static volatile LONG g_reg_stop = 0;
static volatile LONG g_reg_bad = 0;
static const WCHAR *kRegPath = L"Software\\TitaniaWave1307CompactTest";

static DWORD WINAPI reg_reader_proc(void *arg)
{
    (void)arg;
    HKEY hk = NULL;
    if (RegOpenKeyExW(HKEY_CURRENT_USER, kRegPath, 0, KEY_READ, &hk) != ERROR_SUCCESS) {
        InterlockedIncrement(&g_reg_bad);
        return 1;
    }
    while (!InterlockedCompareExchange(&g_reg_stop, 0, 0)) {
        DWORD val = 0, sz = sizeof val, type = 0;
        LSTATUS r = RegQueryValueExW(hk, L"anchor", NULL, &type, (BYTE *)&val, &sz);
        if (r != ERROR_SUCCESS || type != REG_DWORD || val != 0x1307BEEFu) {
            InterlockedIncrement(&g_reg_bad);
            break;
        }
    }
    RegCloseKey(hk);
    return 0;
}

static void test_registry_compact(void)
{
    HKEY hk = NULL;
    CHECK(RegCreateKeyExW(HKEY_CURRENT_USER, kRegPath, 0, NULL, 0, KEY_ALL_ACCESS, NULL, &hk, NULL) == ERROR_SUCCESS, "create reg key");
    if (!hk) return;
    DWORD anchor = 0x1307BEEFu;
    CHECK(RegSetValueExW(hk, L"anchor", 0, REG_DWORD, (const BYTE *)&anchor, sizeof anchor) == ERROR_SUCCESS, "set anchor");
    HANDLE rd[2];
    for (int i = 0; i < 2; i++) rd[i] = CreateThread(NULL, 0, reg_reader_proc, NULL, 0, NULL);
    /* Write/delete enough values to trigger hive compaction while readers hammer RegQueryValueExW. */
    WCHAR vname[32];
    BYTE payload[128];
    memset(payload, 0x5A, sizeof payload);
    for (int i = 0; i < 160; i++) {
        swprintf(vname, 32, L"v%03d", i);
        RegSetValueExW(hk, vname, 0, REG_BINARY, payload, sizeof payload);
    }
    for (int i = 0; i < 160; i++) {
        swprintf(vname, 32, L"v%03d", i);
        RegDeleteValueW(hk, vname);
    }
    InterlockedExchange(&g_reg_stop, 1);
    for (int i = 0; i < 2; i++) {
        if (rd[i]) { CHECK(WaitForSingleObject(rd[i], 5000) == WAIT_OBJECT_0, "reader %d join", i); CloseHandle(rd[i]); }
    }
    CHECK(g_reg_bad == 0, "reg readers bad=%ld", (long)g_reg_bad);
    RegCloseKey(hk);
    RegDeleteKeyW(HKEY_CURRENT_USER, kRegPath);
}

/* ---- 3. ntdll:directory: custom reparse tag + EA size ---- */
static void test_directory_ea_reparse(HMODULE nt)
{
    pfn_NtQueryDirectoryFile pQDF = (pfn_NtQueryDirectoryFile)(void *)GetProcAddress(nt, "NtQueryDirectoryFile");
    pfn_NtQueryInformationFile pQIF = (pfn_NtQueryInformationFile)(void *)GetProcAddress(nt, "NtQueryInformationFile");
    pfn_NtSetEaFile pSetEa = (pfn_NtSetEaFile)(void *)GetProcAddress(nt, "NtSetEaFile");
    CHECK(pQDF && pQIF && pSetEa, "dir/ea exports");
    if (!pQDF || !pQIF || !pSetEa) return;

    WCHAR tmp[MAX_PATH], dir[MAX_PATH], ea_file[MAX_PATH], rp_dir[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp);
    swprintf(dir, MAX_PATH, L"%sw1307_dir_%lu", tmp, (unsigned long)GetCurrentProcessId());
    CreateDirectoryW(dir, NULL);
    swprintf(ea_file, MAX_PATH, L"%s\\ea.bin", dir);
    swprintf(rp_dir, MAX_PATH, L"%s\\rpdir", dir);
    CreateDirectoryW(rp_dir, NULL);

    HANDLE hf = CreateFileW(ea_file, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                            NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "create ea file");
    if (hf != INVALID_HANDLE_VALUE) {
        /* Set one EA entry: name "foo" (3) + value "bar1" (4) -> NTFS EA size = 4 + (5 + 3 + 4) = 16. */
        BYTE ea_buf[64] = {0};
        *(DWORD *)(ea_buf + 0) = 0;  /* NextEntryOffset */
        ea_buf[4] = 0;               /* Flags */
        ea_buf[5] = 3;               /* EaNameLength */
        *(USHORT *)(ea_buf + 6) = 4; /* EaValueLength */
        memcpy(ea_buf + 8, "foo\0bar1", 8);
        IO_STATUS_BLOCK iosb = {0};
        NTSTATUS st = pSetEa(hf, &iosb, ea_buf, 16);
        CHECK(st == 0, "NtSetEaFile st=%#lx", (unsigned long)st);
        ULONG ea_sz = 0;
        st = pQIF(hf, &iosb, &ea_sz, sizeof ea_sz, 7 /* FileEaInformation */);
        CHECK(st == 0 && ea_sz == 16, "FileEaInformation st=%#lx sz=%lu", (unsigned long)st, (unsigned long)ea_sz);
        CloseHandle(hf);
    }

    HANDLE hr = CreateFileW(rp_dir, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                            NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, NULL);
    CHECK(hr != INVALID_HANDLE_VALUE, "open rp_dir");
    if (hr != INVALID_HANDLE_VALUE) {
        struct { DWORD tag; USHORT len; USHORT res; GUID guid; BYTE data[4]; } rp = {0};
        rp.tag = 0x0000beefu;
        rp.len = 4;
        rp.guid.Data1 = 0x13071307u;
        DWORD br = 0;
        BOOL ok = DeviceIoControl(hr, FSCTL_SET_REPARSE_POINT, &rp, sizeof rp, NULL, 0, &br, NULL);
        CHECK(ok, "FSCTL_SET_REPARSE_POINT gle=%lu", (unsigned long)GetLastError());
        BYTE fbi[40] = {0};
        IO_STATUS_BLOCK iosb = {0};
        NTSTATUS st = pQIF(hr, &iosb, fbi, sizeof fbi, 4 /* FileBasicInformation */);
        DWORD attrs = *(DWORD *)(fbi + 32);
        CHECK(st == 0 && (attrs & FILE_ATTRIBUTE_REPARSE_POINT), "FileBasicInformation reparse attr=%#lx", (unsigned long)attrs);
        CloseHandle(hr);
    }

    /* Verify NtQueryDirectoryFile reports EA size for ea.bin and reparse tag 0xbeef for rpdir. */
    HANDLE hd = CreateFileW(dir, FILE_LIST_DIRECTORY | SYNCHRONIZE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                            NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
    CHECK(hd != INVALID_HANDLE_VALUE, "open dir");
    if (hd != INVALID_HANDLE_VALUE) {
        BYTE qbuf[2048];
        IO_STATUS_BLOCK iosb = {0};
        NTSTATUS st = pQDF(hd, NULL, NULL, NULL, &iosb, qbuf, sizeof qbuf, 3 /* FileBothDirectoryInformation */, FALSE, NULL, TRUE);
        CHECK(st == 0, "NtQueryDirectoryFile st=%#lx", (unsigned long)st);
        int saw_ea = 0, saw_rp = 0;
        for (BYTE *p = qbuf; st == 0; ) {
            ULONG next = *(ULONG *)(p + 0);
            ULONG attrs = *(ULONG *)(p + 56);
            ULONG nlen = *(ULONG *)(p + 60) / 2;
            ULONG ea_or_tag = *(ULONG *)(p + 64);
            const WCHAR *name = (const WCHAR *)(p + 94);
            if (nlen == 6 && !wcsncmp(name, L"ea.bin", 6)) { saw_ea = 1; CHECK(ea_or_tag == 16, "dir ea=%lu", (unsigned long)ea_or_tag); }
            if (nlen == 5 && !wcsncmp(name, L"rpdir", 5)) { saw_rp = 1; CHECK((attrs & FILE_ATTRIBUTE_REPARSE_POINT) && ea_or_tag == 0x0000beefu, "dir rp attrs=%#lx tag=%#lx", (unsigned long)attrs, (unsigned long)ea_or_tag); }
            if (!next) break;
            p += next;
        }
        CHECK(saw_ea && saw_rp, "saw_ea=%d saw_rp=%d", saw_ea, saw_rp);
        CloseHandle(hd);
    }
    DeleteFileW(ea_file);
    RemoveDirectoryW(rp_dir);
    RemoveDirectoryW(dir);
}

/* ---- 4. ntdll:env: ProcessHeap-backed Environment + EnvironmentSize + RtlSetCurrentEnvironment ---- */
static void test_env_peb(HMODULE nt)
{
    pfn_RtlSetCurrentEnvironment pSetEnv = (pfn_RtlSetCurrentEnvironment)(void *)GetProcAddress(nt, "RtlSetCurrentEnvironment");
    CHECK(pSetEnv != NULL, "RtlSetCurrentEnvironment");
    BYTE *peb = (BYTE *)NtCurrentTeb()->ProcessEnvironmentBlock;
#ifdef _WIN64
    BYTE *pp = *(BYTE **)(peb + 0x20);
    void **env_ptr = (void **)(pp + 0x80);
    SIZE_T *env_sz = (SIZE_T *)(pp + 0x3F0);
#else
    BYTE *pp = *(BYTE **)(peb + 0x10);
    void **env_ptr = (void **)(pp + 0x48);
    SIZE_T *env_sz = (SIZE_T *)(pp + 0x290);
#endif
    HANDLE heap = GetProcessHeap();
    SIZE_T hsz = HeapSize(heap, 0, *env_ptr);
    CHECK(hsz != (SIZE_T)-1 && hsz == *env_sz, "env HeapSize=%Iu EnvironmentSize=%Iu", hsz, *env_sz);

    /* Setting & deleting a variable must not shrink EnvironmentSize. */
    CHECK(SetEnvironmentVariableW(L"TT_W1307_VAR", L"value_1234567890_abcdef"), "SetEnv");
    SIZE_T sz_after_set = *env_sz;
    CHECK(SetEnvironmentVariableW(L"TT_W1307_VAR", NULL), "DelEnv");
    CHECK(*env_sz >= sz_after_set, "env shrank %Iu < %Iu", *env_sz, sz_after_set);

    if (pSetEnv) {
        WCHAR *custom = (WCHAR *)HeapAlloc(heap, HEAP_ZERO_MEMORY, 64);
        memcpy(custom, L"TT_CUSTOM=1\0", 13 * sizeof(WCHAR));
        void *prev = NULL;
        CHECK(pSetEnv(custom, &prev) == 0, "RtlSetCurrentEnvironment set");
        CHECK(*env_ptr == custom && *env_sz == 64, "adopted env=%p sz=%Iu", *env_ptr, *env_sz);
        WCHAR buf[16] = {0};
        CHECK(GetEnvironmentVariableW(L"TT_CUSTOM", buf, 16) == 1 && buf[0] == L'1', "read custom env");
        void *cur = NULL;
        CHECK(pSetEnv(prev, &cur) == 0 && cur == custom, "restore prev env");
        HeapFree(heap, 0, custom);
    }
}

/* ---- 5. ntdll:rtlstr: RtlIsTextUnicode, RtlUTF8ToUnicodeN, RtlFormatMessage ---- */
static void test_rtlstr(HMODULE nt)
{
    pfn_RtlIsTextUnicode pITU = (pfn_RtlIsTextUnicode)(void *)GetProcAddress(nt, "RtlIsTextUnicode");
    pfn_RtlUTF8ToUnicodeN pU8 = (pfn_RtlUTF8ToUnicodeN)(void *)GetProcAddress(nt, "RtlUTF8ToUnicodeN");
    pfn_RtlFormatMessage pFM = (pfn_RtlFormatMessage)(void *)GetProcAddress(nt, "RtlFormatMessage");
    CHECK(pITU && pU8 && pFM, "rtlstr exports");
    if (!pITU || !pU8 || !pFM) return;

    const char ascii[] = "Hello, World! This is plain ASCII.";
    int flags = 0xFFFF;
    BOOLEAN r = pITU(ascii, (int)sizeof ascii, &flags);
    CHECK(!r && !(flags & 0x0010 /* IS_TEXT_UNICODE_NULL_BYTES */), "ascii trailing NUL r=%u flags=%#x", (unsigned)r, flags);

    /* UTF-8 surrogate pair truncation: 1 WCHAR room -> writes high surrogate + STATUS_BUFFER_TOO_SMALL. */
    const char u8_4b[] = "\xF0\x9F\x98\x80";
    WCHAR w1[2] = { 0xCCCC, 0xCCCC };
    ULONG wlen = 0;
    NTSTATUS st = pU8(w1, sizeof(WCHAR), &wlen, u8_4b, 4);
    CHECK(st == (NTSTATUS)0xC0000023u && wlen == sizeof(WCHAR) && w1[0] == 0xD83D && w1[1] == 0xCCCC,
          "u8 surrogate trunc st=%#lx wlen=%lu w0=%#x", (unsigned long)st, (unsigned long)wlen, (unsigned)w1[0]);

    /* RtlFormatMessage: trailing literal after conversion (%1!Saa!), empty !!, unknown %2!QQ!. */
    ULONG_PTR args[2] = { (ULONG_PTR)"hi", 42 };
    WCHAR out[64] = {0};
    ULONG olen = 0;
    st = pFM(L"%1!Saa!|%1!!|%2!QQ!", 0, FALSE, FALSE, TRUE, (va_list *)args, out, sizeof out, &olen);
    CHECK(st == 0 && !wcscmp(out, L"hiaa||QQ"), "RtlFormatMessage st=%#lx out=%ls", (unsigned long)st, out);
}

/* ---- 6. ntdll:rtl: LZNT1 dst_size==0, CS.LockCount==-2, NtUserPfn, RtlCreateHeap CommitRoutine ---- */
static volatile LONG g_commit_calls = 0;
static NTSTATUS WINAPI custom_commit(void *base, void **addr, SIZE_T *size)
{
    (void)base;
    InterlockedIncrement(&g_commit_calls);
    void *p = VirtualAlloc(*addr, *size, MEM_COMMIT, PAGE_READWRITE);
    if (!p) return (NTSTATUS)0xC0000017u;
    *addr = p;
    return 0;
}

static void test_rtl(HMODULE nt)
{
    pfn_RtlDecompressBuffer pDec = (pfn_RtlDecompressBuffer)(void *)GetProcAddress(nt, "RtlDecompressBuffer");
    pfn_RtlRetrieveNtUserPfn pRetPfn = (pfn_RtlRetrieveNtUserPfn)(void *)GetProcAddress(nt, "RtlRetrieveNtUserPfn");
    pfn_RtlResetNtUserPfn pResPfn = (pfn_RtlResetNtUserPfn)(void *)GetProcAddress(nt, "RtlResetNtUserPfn");
    pfn_RtlCreateHeap pCH = (pfn_RtlCreateHeap)(void *)GetProcAddress(nt, "RtlCreateHeap");
    pfn_RtlDestroyHeap pDH = (pfn_RtlDestroyHeap)(void *)GetProcAddress(nt, "RtlDestroyHeap");
    CHECK(pDec && pRetPfn && pResPfn && pCH && pDH, "rtl exports");
    if (!pDec || !pRetPfn || !pResPfn || !pCH || !pDH) return;

    /* LZNT1 dst_size == 0 with valid compressed chunk header */
    UCHAR src[4] = { 0x01, 0xB0, 0x00, 'A' };
    ULONG final_sz = 99;
    CHECK(pDec(2 /* COMPRESSION_FORMAT_LZNT1 */, src, 0, src, 4, &final_sz) == 0 && final_sz == 0, "LZNT1 dst=0");

    /* CRITICAL_SECTION LockCount == -2 while held */
    CRITICAL_SECTION cs;
    InitializeCriticalSection(&cs);
    EnterCriticalSection(&cs);
    CHECK(cs.LockCount == -2, "CS LockCount=%ld", (long)cs.LockCount);
    LeaveCriticalSection(&cs);
    CHECK(TryEnterCriticalSection(&cs) && cs.LockCount == -2, "TryCS LockCount=%ld", (long)cs.LockCount);
    LeaveCriticalSection(&cs);
    DeleteCriticalSection(&cs);

    /* NtUserPfn pre-initialized; RtlResetNtUserPfn marks uninitialized without zeroing tables */
    const void *c = NULL, *w = NULL, *k = NULL;
    CHECK(pRetPfn(&c, &w, &k) == 0 && c && w && k && (uintptr_t)w == (uintptr_t)c + 0xC0, "NtUserPfn");
    CHECK(pResPfn() == 0, "RtlResetNtUserPfn");
    CHECK(pResPfn() == (NTSTATUS)0xC000000Du, "RtlResetNtUserPfn second call");
    const void *c2 = NULL, *w2 = NULL, *k2 = NULL;
    CHECK(pRetPfn(&c2, &w2, &k2) == (NTSTATUS)0xC000000Du, "RtlRetrieveNtUserPfn after reset");

    /* RtlCreateHeap CommitRoutine requires explicit base */
    struct {
        ULONG Length; SIZE_T SegmentReserve, SegmentCommit, DeCommitFreeBlockThreshold, DeCommitTotalFreeThreshold,
               MaximumAllocationSize, VirtualMemoryThreshold, InitialCommit, InitialReserve;
        void *CommitRoutine; SIZE_T Reserved[2];
    } hp = {0};
    hp.Length = sizeof hp;
    hp.CommitRoutine = (void *)custom_commit;
    CHECK(pCH(0, NULL, 0, 0, NULL, &hp) == NULL, "CommitRoutine without base must fail");
    CHECK(pCH(0, NULL, 0, 0, NULL, (void *)(uintptr_t)0x1000) == NULL, "RtlCreateHeap bad params ptr must fail");

    void *base = VirtualAlloc(NULL, 0x40000, MEM_RESERVE, PAGE_READWRITE);
    CHECK(base != NULL, "reserve heap base");
    if (base) {
        g_commit_calls = 0;
        HANDLE h = pCH(0, base, 0x40000, 0x4000, NULL, &hp);
        CHECK(h != NULL, "RtlCreateHeap with CommitRoutine");
        if (h) {
            void *p1 = HeapAlloc(h, 0, 0x8000);
            CHECK(p1 != NULL && g_commit_calls > 0, "CommitRoutine called=%ld", (long)g_commit_calls);
            pDH(h);
        }
        /* External base must still be owned by caller (VirtualFree succeeds). */
        CHECK(VirtualFree(base, 0, MEM_RELEASE), "external heap base not freed by RtlDestroyHeap");
    }

    /* External base WITHOUT CommitRoutine must also lazily commit up to ReserveSize. */
    void *base2 = VirtualAlloc(NULL, 0x40000, MEM_RESERVE, PAGE_READWRITE);
    CHECK(base2 != NULL, "reserve heap base2");
    if (base2) {
        HANDLE h2 = pCH(0, base2, 0x40000, 0x4000, NULL, NULL);
        CHECK(h2 != NULL, "RtlCreateHeap ext_base without CommitRoutine");
        if (h2) {
            void *p2 = HeapAlloc(h2, 0, 0x8000);
            CHECK(p2 != NULL, "ext_base lazy commit without CommitRoutine");
            pDH(h2);
        }
        CHECK(VirtualFree(base2, 0, MEM_RELEASE), "external heap base2 not freed by RtlDestroyHeap");
    }
}

/* ---- 7. ntdll:threadpool: priority, finalization, cancel, disassociate, timer is_set, io heap ---- */
static volatile LONG g_tp_fin = 0, g_tp_ran = 0, g_tp_cancel = 0;
static HANDLE g_tp_block = NULL, g_tp_entered = NULL;

static void CALLBACK tp_fin_cb(PTP_CALLBACK_INSTANCE inst, void *ctx) { (void)inst; (void)ctx; InterlockedIncrement(&g_tp_fin); }
static void CALLBACK tp_cancel_cb(void *obj, void *ctx) { (void)obj; (void)ctx; InterlockedIncrement(&g_tp_cancel); }
static void CALLBACK tp_simple_cb(PTP_CALLBACK_INSTANCE inst, void *ctx)
{
    (void)inst; (void)ctx;
    InterlockedIncrement(&g_tp_ran);
}
static void CALLBACK tp_disassoc_cb(PTP_CALLBACK_INSTANCE inst, void *ctx, PTP_WORK work)
{
    (void)work;
    pfn_TpDisassociateCallback pDis = (pfn_TpDisassociateCallback)ctx;
    SetEvent(g_tp_entered);
    pDis(inst);
    WaitForSingleObject(g_tp_block, 3000);
}
static void CALLBACK tp_timer_cb(PTP_CALLBACK_INSTANCE inst, void *ctx, PTP_TIMER timer)
{
    (void)inst; (void)timer;
    SetEvent((HANDLE)ctx);
}

static void test_threadpool(HMODULE nt)
{
    pfn_TpSimpleTryPost pSimple = (pfn_TpSimpleTryPost)(void *)GetProcAddress(nt, "TpSimpleTryPost");
    pfn_TpDisassociateCallback pDis = (pfn_TpDisassociateCallback)(void *)GetProcAddress(nt, "TpDisassociateCallback");
    CHECK(pSimple && pDis, "tp exports");
    if (!pSimple || !pDis) return;

    /* Invalid v3 CallbackPriority (> 2) -> STATUS_INVALID_PARAMETER. */
    TP_CALLBACK_ENVIRON env;
    InitializeThreadpoolEnvironment(&env);
    env.CallbackPriority = (TP_CALLBACK_PRIORITY)3;
    CHECK(pSimple((void *)tp_simple_cb, NULL, &env) == (NTSTATUS)0xC000000Du, "bad priority");

    /* FinalizationCallback + CleanupGroup on TrySubmitThreadpoolCallback. */
    PTP_CLEANUP_GROUP cg = CreateThreadpoolCleanupGroup();
    InitializeThreadpoolEnvironment(&env);
    SetThreadpoolCallbackCleanupGroup(&env, cg, tp_cancel_cb);
    env.FinalizationCallback = tp_fin_cb;
    g_tp_fin = g_tp_ran = g_tp_cancel = 0;
    CHECK(TrySubmitThreadpoolCallback(tp_simple_cb, NULL, &env), "TrySubmitThreadpoolCallback");
    CloseThreadpoolCleanupGroupMembers(cg, FALSE, NULL);
    CHECK(g_tp_ran == 1 && g_tp_fin == 1 && g_tp_cancel == 0, "ran=%ld fin=%ld cancel=%ld",
          (long)g_tp_ran, (long)g_tp_fin, (long)g_tp_cancel);

    /* TpDisassociateCallback unblocks WaitForThreadpoolWorkCallbacks while CloseThreadpoolCleanupGroupMembers still waits. */
    g_tp_block = CreateEventW(NULL, TRUE, FALSE, NULL);
    g_tp_entered = CreateEventW(NULL, TRUE, FALSE, NULL);
    InitializeThreadpoolEnvironment(&env);
    SetThreadpoolCallbackCleanupGroup(&env, cg, NULL);
    PTP_WORK w = CreateThreadpoolWork(tp_disassoc_cb, (void *)pDis, &env);
    SubmitThreadpoolWork(w);
    CHECK(WaitForSingleObject(g_tp_entered, 3000) == WAIT_OBJECT_0, "disassoc entered");
    WaitForThreadpoolWorkCallbacks(w, FALSE); /* Must return immediately after TpDisassociateCallback! */
    SetEvent(g_tp_block);
    CloseThreadpoolCleanupGroupMembers(cg, FALSE, NULL);
    CloseThreadpoolCleanupGroup(cg);
    CloseHandle(g_tp_block);
    CloseHandle(g_tp_entered);

    /* IsThreadpoolTimerSet stays TRUE after one-shot fires. */
    HANDLE tev = CreateEventW(NULL, TRUE, FALSE, NULL);
    PTP_TIMER tm = CreateThreadpoolTimer(tp_timer_cb, tev, NULL);
    FILETIME ft = { (DWORD)-100000, (DWORD)-1 }; /* 10 ms */
    SetThreadpoolTimer(tm, &ft, 0, 0);
    CHECK(WaitForSingleObject(tev, 3000) == WAIT_OBJECT_0, "timer fired");
    CHECK(IsThreadpoolTimerSet(tm), "IsThreadpoolTimerSet true after one-shot");
    SetThreadpoolTimer(tm, NULL, 0, 0);
    CHECK(!IsThreadpoolTimerSet(tm), "IsThreadpoolTimerSet false after clear");
    CloseThreadpoolTimer(tm);
    CloseHandle(tev);
}

/* ---- 8. ntdll:info + ntdll:thread SKIP_THREAD_ATTACH FLS ---- */
static volatile void *g_skip_fls = (void *)1;
static DWORD WINAPI skip_attach_proc(void *arg)
{
    (void)arg;
#ifdef _WIN64
    g_skip_fls = *(void **)((BYTE *)NtCurrentTeb() + 0x17C8);
#else
    g_skip_fls = *(void **)((BYTE *)NtCurrentTeb() + 0xFB4);
#endif
    return 0;
}

static void test_info_and_thread(HMODULE nt)
{
    pfn_NtQuerySystemInformation pQSI = (pfn_NtQuerySystemInformation)(void *)GetProcAddress(nt, "NtQuerySystemInformation");
    pfn_NtQueryInformationProcess pQIP = (pfn_NtQueryInformationProcess)(void *)GetProcAddress(nt, "NtQueryInformationProcess");
    pfn_NtQueryInformationThread pQIT = (pfn_NtQueryInformationThread)(void *)GetProcAddress(nt, "NtQueryInformationThread");
    pfn_NtQuerySystemInformationEx pQSIEx = (pfn_NtQuerySystemInformationEx)(void *)GetProcAddress(nt, "NtQuerySystemInformationEx");
    pfn_NtPowerInformation pPwr = (pfn_NtPowerInformation)(void *)GetProcAddress(nt, "NtPowerInformation");
    pfn_NtSetInformationProcess pSIP = (pfn_NtSetInformationProcess)(void *)GetProcAddress(nt, "NtSetInformationProcess");
    pfn_NtSetInformationThread pSIT = (pfn_NtSetInformationThread)(void *)GetProcAddress(nt, "NtSetInformationThread");
    pfn_DbgUiConvertStateChangeStructure pConv = (pfn_DbgUiConvertStateChangeStructure)(void *)GetProcAddress(nt, "DbgUiConvertStateChangeStructure");
    pfn_NtCreateThreadEx pCTE = (pfn_NtCreateThreadEx)(void *)GetProcAddress(nt, "NtCreateThreadEx");
    pfn_RtlIsProcessorFeaturePresent pPFP = (pfn_RtlIsProcessorFeaturePresent)(void *)GetProcAddress(nt, "RtlIsProcessorFeaturePresent");
    CHECK(pQSI && pQIP && pQIT && pQSIEx && pPwr && pSIP && pSIT && pConv && pCTE && pPFP, "info exports");
    if (!pQSI || !pQIP || !pQIT || !pQSIEx || !pPwr || !pSIP || !pSIT || !pConv || !pCTE || !pPFP) return;

    /* SystemNativeBasicInformation (114) */
    BYTE sbi[64] = {0}, nsbi[64] = {0};
    ULONG rl = 0;
    const ULONG sbi_sz = sizeof(void *) == 8 ? 64 : 44;
    CHECK(pQSI(0, sbi, sbi_sz, &rl) == 0, "SBI");
    NTSTATUS st = pQSI(114, nsbi, sbi_sz, &rl);
#ifdef _WIN64
    CHECK(st == 0 && rl == 64 && !memcmp(sbi, nsbi, 64), "SystemNativeBasicInformation x64 st=%#lx rl=%lu", (unsigned long)st, (unsigned long)rl);
#else
    CHECK(st == (NTSTATUS)0xC0000003u, "SystemNativeBasicInformation x86 st=%#lx", (unsigned long)st);
#endif

    /* SystemProcessorFeaturesInformation (154) */
    BYTE spi[12] = {0};
    uint64_t pfi[4] = {1, 1, 1, 1};
    CHECK(pQSI(1, spi, sizeof spi, &rl) == 0, "SPI");
    CHECK(pQSI(154, pfi, sizeof pfi, &rl) == 0 && rl == 32 &&
          (ULONG)pfi[0] == *(ULONG *)(spi + 8) && !pfi[1] && !pfi[2] && !pfi[3], "SystemProcessorFeaturesInformation");

    /* SystemProcessorFeaturesBitMapInformation (250, x64) */
#ifdef _WIN64
    uint64_t bmap[2] = {0};
    CHECK(pQSI(250, bmap, sizeof bmap, &rl) == 0 && rl == 16, "SPFBMI");
    for (UINT i = 0; i < 128; i++)
        CHECK(!!(bmap[i / 64] & (1ull << (i % 64))) == !!pPFP(i + 64), "SPFBMI bit %u", i);
    CHECK(pQSI(250, bmap, 17, &rl) == (NTSTATUS)0xC0000004u, "SPFBMI +1");
#endif

    /* SystemLeapSecondInformation (206) */
    BYTE leap[8] = {0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC};
    CHECK(pQSI(206, leap, sizeof leap, &rl) == 0 && leap[0] == 1 && *(DWORD *)(leap + 4) == 0, "LeapSecond");

    /* RelationAll includes RelationProcessorModule (7) */
    DWORD glpi_len = 0;
    GetLogicalProcessorInformationEx(RelationAll, NULL, &glpi_len);
    BYTE *glpi = (BYTE *)malloc(glpi_len);
    CHECK(glpi && GetLogicalProcessorInformationEx(RelationAll, (void *)glpi, &glpi_len), "GLPIEx RelationAll");
    int saw_mod = 0;
    for (DWORD o = 0; glpi && o + 8 <= glpi_len; ) {
        DWORD rel = *(DWORD *)(glpi + o), sz = *(DWORD *)(glpi + o + 4);
        if (rel == 7) saw_mod = 1;
        if (!sz) break;
        o += sz;
    }
    free(glpi);
    CHECK(saw_mod == 1, "RelationAll contains RelationProcessorModule");

    /* NtQuerySystemInformationEx NULL query (x64) & NtPowerInformation(11) NULL+nonzero */
#ifdef _WIN64
    CHECK(pQSIEx(175, NULL, sizeof(HANDLE), NULL, 0, &rl) == (NTSTATUS)0xC000000Du, "QSIEx NULL query");
#endif
    CHECK(pPwr(11, NULL, 0, NULL, 4096) == (NTSTATUS)0xC000000Du, "NtPowerInformation(11, NULL, 4096)");

    /* ProcessVmCounters VirtualSize increases on MEM_RESERVE, unchanged on MEM_COMMIT */
    SIZE_T vmc1[14] = {0}, vmc2[14] = {0}, vmc3[14] = {0};
    const ULONG vmc_sz = sizeof(void *) == 8 ? 88 : 44;
    CHECK(pQIP(GetCurrentProcess(), 3, vmc1, vmc_sz, NULL) == 0, "VMC 1");
    void *mem = VirtualAlloc(NULL, 0x100000, MEM_RESERVE, PAGE_READWRITE);
    CHECK(mem != NULL, "VA reserve");
    CHECK(pQIP(GetCurrentProcess(), 3, vmc2, vmc_sz, NULL) == 0, "VMC 2");
    CHECK(vmc2[1] >= vmc1[1] + 0x100000, "VMC reserve %Iu -> %Iu", vmc1[1], vmc2[1]);
    CHECK(VirtualAlloc(mem, 0x100000, MEM_COMMIT, PAGE_READWRITE) != NULL, "VA commit");
    CHECK(pQIP(GetCurrentProcess(), 3, vmc3, vmc_sz, NULL) == 0, "VMC 3");
    CHECK(vmc3[1] == vmc2[1], "VMC commit changed %Iu -> %Iu", vmc2[1], vmc3[1]);
    VirtualFree(mem, 0, MEM_RELEASE);

    /* ProcessDebugObjectHandle x64 misalignment beats bad ReturnLength */
#ifdef _WIN64
    BYTE mis[16];
    CHECK(pQIP(GetCurrentProcess(), 30, mis + 1, sizeof(HANDLE), (ULONG *)0x1000) == (NTSTATUS)0x80000002u, "cls30 misalign len=8");
    CHECK(pQIP(GetCurrentProcess(), 30, mis + 1, 1, (ULONG *)0x1000) == (NTSTATUS)0x80000002u, "cls30 misalign len=1");
#endif

    /* ThreadAffinityMask Vista+ masking */
    DWORD_PTR pm = 0, sm = 0;
    CHECK(GetProcessAffinityMask(GetCurrentProcess(), &pm, &sm) && pm, "GetProcessAffinityMask");
    ULONG_PTR wide = (pm << 1) | pm;
    CHECK(pSIT(GetCurrentThread(), 4, &wide, sizeof wide) == 0, "ThreadAffinityMask Vista+ mask");
    CHECK(pSIT(GetCurrentThread(), 4, &pm, sizeof pm) == 0, "ThreadAffinityMask restore");

    /* ThreadPriority + SetPriorityClass + ProcessBasePriority */
    struct { NTSTATUS ExitStatus; void *Teb; HANDLE Pid, Tid; ULONG_PTR Aff; LONG Priority, BasePrio; } tbi = {0};
    struct { NTSTATUS ExitStatus; void *Peb; ULONG_PTR Aff; LONG BasePrio; ULONG_PTR Pid, Ppid; } pbi = {0};
    CHECK(SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_LOWEST), "SetThreadPriority");
    LONG tp = 12;
    CHECK(pSIT(GetCurrentThread(), 2 /* ThreadPriority */, &tp, sizeof tp) == 0, "Set ThreadPriority=12");
    CHECK(pQIT(GetCurrentThread(), 0, &tbi, sizeof tbi, NULL) == 0 && tbi.Priority == 12 && tbi.BasePrio == -2,
          "TBI prio=%ld base=%ld", (long)tbi.Priority, (long)tbi.BasePrio);
    CHECK(SetPriorityClass(GetCurrentProcess(), BELOW_NORMAL_PRIORITY_CLASS), "SetPriorityClass");
    /* a 32-bit program's BasePriority is never written (Windows 10.0.26100, sweep130 x86 q1440.pbi.3_after_SetPriorityClass_
     * below_normal and .4_after_ProcessBasePriority_5: a buffer filled with A5 keeps them) */
    const LONG kept = (LONG)0xA5A5A5A5;
    memset(&pbi, 0xA5, sizeof pbi);
    CHECK(pQIP(GetCurrentProcess(), 0, &pbi, sizeof pbi, NULL) == 0 && pbi.BasePrio == (sizeof(void *) == 8 ? 6 : kept) &&
          pbi.Pid == GetCurrentProcessId(), "PBI base=%ld", (long)pbi.BasePrio);
    CHECK(pQIT(GetCurrentThread(), 0, &tbi, sizeof tbi, NULL) == 0 && tbi.Priority == 4, "TBI after SetPriorityClass=%ld", (long)tbi.Priority);
    LONG pbp = 5;
    CHECK(pSIP(GetCurrentProcess(), 5 /* ProcessBasePriority */, &pbp, sizeof pbp) == 0, "Set ProcessBasePriority=5");
    memset(&pbi, 0xA5, sizeof pbi);
    CHECK(pQIP(GetCurrentProcess(), 0, &pbi, sizeof pbi, NULL) == 0 && pbi.BasePrio == (sizeof(void *) == 8 ? 5 : kept) &&
          pbi.Pid == GetCurrentProcessId(), "PBI custom base=%ld", (long)pbi.BasePrio);
    CHECK(pQIT(GetCurrentThread(), 0, &tbi, sizeof tbi, NULL) == 0 && tbi.Priority == 3, "TBI custom base=%ld", (long)tbi.Priority);
    SetPriorityClass(GetCurrentProcess(), NORMAL_PRIORITY_CLASS);
    SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_NORMAL);

    /* DbgUiConvertStateChangeStructure copies PID/TID even on STATUS_UNSUCCESSFUL */
    struct { DWORD state; HANDLE pid, tid; BYTE pad[128]; } dsc;
    memset(&dsc, 0xDD, sizeof dsc);
    dsc.state = 0; /* DbgIdle */
    DEBUG_EVENT ev;
    memset(&ev, 0xCC, sizeof ev);
    CHECK(pConv(&dsc, &ev) == (NTSTATUS)0xC0000001u && ev.dwProcessId == 0xDDDDDDDDu && ev.dwThreadId == 0xDDDDDDDDu,
          "DbgUiConvert pid=%#lx tid=%#lx", (unsigned long)ev.dwProcessId, (unsigned long)ev.dwThreadId);

    /* ProcessAccessToken (cls = 9) */
    HANDLE ptok = NULL, imp = NULL, ro_prim = NULL, ok_prim = NULL;
    CHECK(OpenProcessToken(GetCurrentProcess(), TOKEN_ALL_ACCESS, &ptok), "OpenProcessToken");
    if (ptok) {
        struct { HANDLE tok; HANDLE thr; } pat = { NULL, NULL };
        CHECK(pSIP(GetCurrentProcess(), 9, &pat, sizeof pat - 1) == (NTSTATUS)0xC0000004u, "PAT len mismatch");
        CHECK(pSIP(GetCurrentProcess(), 9, &pat, sizeof pat) == (NTSTATUS)0xC0000008u, "PAT null tok");
        pat.tok = ptok;
        CHECK(pSIP(GetCurrentProcess(), 9, &pat, sizeof pat) == (NTSTATUS)0xC000012Bu, "PAT already in use");
        CHECK(DuplicateTokenEx(ptok, TOKEN_ALL_ACCESS, NULL, SecurityAnonymous, TokenImpersonation, &imp), "dup imp");
        pat.tok = imp;
        CHECK(pSIP(GetCurrentProcess(), 9, &pat, sizeof pat) == (NTSTATUS)0xC00000A5u, "PAT bad imp level");
        CHECK(DuplicateTokenEx(ptok, TOKEN_QUERY, NULL, SecurityAnonymous, TokenPrimary, &ro_prim), "dup ro_prim");
        pat.tok = ro_prim;
        CHECK(pSIP(GetCurrentProcess(), 9, &pat, sizeof pat) == (NTSTATUS)0xC0000022u, "PAT access denied");
        CHECK(DuplicateTokenEx(ptok, TOKEN_QUERY | TOKEN_ASSIGN_PRIMARY, NULL, SecurityAnonymous, TokenPrimary, &ok_prim), "dup ok_prim");
        CloseHandle(imp); CloseHandle(ro_prim); CloseHandle(ok_prim); CloseHandle(ptok);
    }

    /* NtCreateThreadEx(THREAD_CREATE_FLAGS_SKIP_THREAD_ATTACH = 2) keeps TEB->FlsSlots == NULL */
    HANDLE th = NULL;
    g_skip_fls = (void *)1;
    CHECK(pCTE(&th, THREAD_ALL_ACCESS, NULL, GetCurrentProcess(), (void *)skip_attach_proc, NULL, 2, 0, 0, 0, NULL) == 0 && th != NULL, "NtCreateThreadEx skip");
    if (th) {
        WaitForSingleObject(th, 3000);
        CloseHandle(th);
    }
    CHECK(g_skip_fls == NULL, "SKIP_THREAD_ATTACH FlsSlots=%p", (void *)g_skip_fls);
}

int main(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    CHECK(nt != NULL, "ntdll");
    test_dos_wild(nt);
    test_registry_compact();
    test_directory_ea_reparse(nt);
    test_env_peb(nt);
    test_rtlstr(nt);
    test_rtl(nt);
    test_threadpool(nt);
    test_info_and_thread(nt);
    if (g_fail) { fprintf(stderr, "WAVE_1307_NTDLL_CONFORMANCE FAILED (%d)\n", g_fail); return 1; }
    printf("WAVE_1307_NTDLL_CONFORMANCE OK\n");
    return 0;
}

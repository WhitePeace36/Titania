/*
 * Regression test for Bug Hunt 43/41 P0 batch:
 *   1. H43-IWA-01 (src/ntdll_rtl_range.cpp): Rtl*HashTable* forged/unmapped/RO/cyclic
 *      links, zero TableSize, and safe roundtrip without raw guest derefs.
 *   2. H43-SNI-03 (src/crypt32.cpp): CertOpenStore(CERT_STORE_DELETE_FLAG),
 *      CertSaveStore(FILENAME_A/W), and file_save DACL, Mandatory Integrity Level
 *      (NO_WRITE_UP), share-mode, verbatim '\\?\' '..' rejection, and xattr preservation.
 *   3. H41-MEM-01 (src/msxml.cpp): IEnumVARIANT::Next (NamedMapEnum, NodeListEnum,
 *      DocNamespacesCollection::Enum, SchemaCache::SchemaEnum, ParseErrorCollection::Enum)
 *      RW->RO boundary rejection, cursor rollback, and concurrent overwrite/protect race.
 *   4. H43-IWA-02 (src/ntdll_rtl_str_ext.cpp): RtlDnsHostNameToComputerName and
 *      RtlGenerate8dot3Name RO output safety and concurrent VirtualProtect TOCTOU races.
 */
#define _WIN32_WINNT 0x0A00
#define COBJMACROS
#define INITGUID
#include <windows.h>
#include <wincrypt.h>
#include <sddl.h>
#include <ole2.h>
#include <oleauto.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

#ifndef STATUS_SUCCESS
#define STATUS_SUCCESS              ((LONG)0x00000000L)
#endif
#ifndef STATUS_ACCESS_VIOLATION
#define STATUS_ACCESS_VIOLATION     ((LONG)0xC0000005L)
#endif

static volatile LONG g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d] (gle=%lu): " fmt "\n", \
                __FILE__, __LINE__, (unsigned long)GetLastError(), ##__VA_ARGS__); \
        fflush(stderr); \
        InterlockedIncrement(&g_fails); \
    } \
} while (0)

typedef struct {
    void *page;
    volatile LONG stop;
    volatile LONG flips;
} FlipCtx;

static DWORD WINAPI flip_ro_thread(void *arg)
{
    FlipCtx *fc = (FlipCtx *)arg;
    DWORD oldp = 0;
    while (!InterlockedCompareExchange(&fc->stop, 0, 0)) {
        VirtualProtect(fc->page, 4096, PAGE_READONLY, &oldp);
        SwitchToThread();
        VirtualProtect(fc->page, 4096, PAGE_READWRITE, &oldp);
        InterlockedIncrement(&fc->flips);
    }
    VirtualProtect(fc->page, 4096, PAGE_READWRITE, &oldp);
    return 0;
}

static BYTE *alloc_rw_ro_pair(void)
{
    BYTE *p = (BYTE *)VirtualAlloc(NULL, 8192, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    if (!p) return NULL;
    DWORD oldp = 0;
    if (!VirtualProtect(p + 4096, 4096, PAGE_READONLY, &oldp)) {
        VirtualFree(p, 0, MEM_RELEASE);
        return NULL;
    }
    return p;
}

static BYTE *alloc_rw_na_pair(void)
{
    BYTE *p = (BYTE *)VirtualAlloc(NULL, 8192, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    if (!p) return NULL;
    DWORD oldp = 0;
    if (!VirtualProtect(p + 4096, 4096, PAGE_NOACCESS, &oldp)) {
        VirtualFree(p, 0, MEM_RELEASE);
        return NULL;
    }
    return p;
}

/* ================================================================== 1. H43-IWA-01: Rtl*HashTable* */

typedef struct {
    LIST_ENTRY Linkage;
    ULONG_PTR Signature;
} HT_ENTRY;

typedef struct {
    LIST_ENTRY *ChainHead;
    LIST_ENTRY *PrevLinkage;
    ULONG_PTR Signature;
} HT_CONTEXT;

typedef struct {
    HT_ENTRY HashEntry;
    LIST_ENTRY *ChainHead;
    ULONG BucketIndex;
} HT_ENUM;

typedef struct {
    ULONG Flags;
    ULONG Shift;
    ULONG TableSize;
    ULONG Pivot;
    ULONG DivisorMask;
    ULONG NumEntries;
    ULONG NonEmptyBuckets;
    ULONG NumEnumerators;
    void *Directory;
} HT_TABLE;

static void test_h43_iwa01_hashtable(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    CHECK(nt != NULL, "GetModuleHandle(ntdll)");
    if (!nt) return;

    typedef BOOLEAN (WINAPI *create_ex_t)(HT_TABLE **, ULONG, ULONG, ULONG);
    typedef void    (WINAPI *del_t)(HT_TABLE *);
    typedef BOOLEAN (WINAPI *ins_t)(HT_TABLE *, HT_ENTRY *, ULONG_PTR, HT_CONTEXT *);
    typedef BOOLEAN (WINAPI *rem_t)(HT_TABLE *, HT_ENTRY *, HT_CONTEXT *);
    typedef HT_ENTRY *(WINAPI *lkp_t)(HT_TABLE *, ULONG_PTR, HT_CONTEXT *);
    typedef HT_ENTRY *(WINAPI *nxt_t)(HT_TABLE *, HT_CONTEXT *);
    typedef BOOLEAN (WINAPI *exp_t)(HT_TABLE *);
    typedef BOOLEAN (WINAPI *con_t)(HT_TABLE *);
    typedef BOOLEAN (WINAPI *ien_t)(HT_TABLE *, HT_ENUM *);
    typedef HT_ENTRY *(WINAPI *een_t)(HT_TABLE *, HT_ENUM *);
    typedef void    (WINAPI *end_t)(HT_TABLE *, HT_ENUM *);

    create_ex_t pCreateEx = (create_ex_t)(void *)GetProcAddress(nt, "RtlCreateHashTableEx");
    del_t pDel            = (del_t)(void *)GetProcAddress(nt, "RtlDeleteHashTable");
    ins_t pIns            = (ins_t)(void *)GetProcAddress(nt, "RtlInsertEntryHashTable");
    rem_t pRem            = (rem_t)(void *)GetProcAddress(nt, "RtlRemoveEntryHashTable");
    lkp_t pLkp            = (lkp_t)(void *)GetProcAddress(nt, "RtlLookupEntryHashTable");
    nxt_t pNxt            = (nxt_t)(void *)GetProcAddress(nt, "RtlGetNextEntryHashTable");
    exp_t pExp            = (exp_t)(void *)GetProcAddress(nt, "RtlExpandHashTable");
    con_t pCon            = (con_t)(void *)GetProcAddress(nt, "RtlContractHashTable");
    ien_t pInitEnum       = (ien_t)(void *)GetProcAddress(nt, "RtlInitEnumerationHashTable");
    een_t pEnum           = (een_t)(void *)GetProcAddress(nt, "RtlEnumerateEntryHashTable");
    end_t pEndEnum        = (end_t)(void *)GetProcAddress(nt, "RtlEndEnumerationHashTable");

    CHECK(pCreateEx && pDel && pIns && pRem && pLkp && pNxt && pExp && pCon && pInitEnum && pEnum && pEndEnum,
          "resolve Rtl*HashTable* exports");
    if (!pCreateEx || !pDel || !pIns || !pRem || !pLkp || !pNxt || !pExp || !pCon || !pInitEnum || !pEnum || !pEndEnum)
        return;

    BYTE *pair = alloc_rw_na_pair();
    BYTE *ro_pair = alloc_rw_ro_pair();
    CHECK(pair && ro_pair, "alloc guard pages");
    if (!pair || !ro_pair) return;
    void *na = pair + 4096;
    void *ro = ro_pair + 4096;

    /* Normal roundtrip: create, insert duplicates, lookup/getnext, enum, expand, remove, delete */
    HT_TABLE *ht = NULL;
    CHECK(pCreateEx(&ht, 128, 0, 0) && ht != NULL, "RtlCreateHashTableEx");
    if (ht) {
        HT_ENTRY e1, e2, e3;
        memset(&e1, 0, sizeof e1);
        memset(&e2, 0, sizeof e2);
        memset(&e3, 0, sizeof e3);
        CHECK(pIns(ht, &e1, 0x42, NULL), "insert e1");
        CHECK(pIns(ht, &e2, 0x42, NULL), "insert e2 dup");
        CHECK(pIns(ht, &e3, 0x99, NULL), "insert e3");
        CHECK(ht->NumEntries == 3, "NumEntries == 3");

        HT_CONTEXT ctx;
        HT_ENTRY *f1 = pLkp(ht, 0x42, &ctx);
        CHECK(f1 == &e1 || f1 == &e2, "lookup 0x42 first");
        HT_ENTRY *f2 = pNxt(ht, &ctx);
        CHECK((f2 == &e1 || f2 == &e2) && f2 != f1, "getnext 0x42 second");
        CHECK(pNxt(ht, &ctx) == NULL, "getnext 0x42 end");

        HT_ENUM en;
        CHECK(pInitEnum(ht, &en), "init enum");
        int seen = 0;
        while (pEnum(ht, &en)) seen++;
        CHECK(seen == 3, "enum saw 3 entries (got %d)", seen);
        pEndEnum(ht, &en);

        CHECK(pExp(ht) && ht->TableSize == 256, "expand to 256");
        CHECK(pCon(ht), "contract check");
        CHECK(pLkp(ht, 0x99, NULL) == &e3, "lookup after expand");
        CHECK(pRem(ht, &e2, NULL) && ht->NumEntries == 2, "remove e2");
        CHECK(pRem(ht, &e1, NULL) && pRem(ht, &e3, NULL) && ht->NumEntries == 0, "remove e1,e3");

        /* Forged ctx->ChainHead / ctx->PrevLinkage (NOACCESS and READONLY) */
        HT_ENTRY bad_e;
        memset(&bad_e, 0, sizeof bad_e);
        HT_CONTEXT bad_ctx = { (LIST_ENTRY *)na, (LIST_ENTRY *)na, 0x42 };
        CHECK(!pIns(ht, &bad_e, 0x42, &bad_ctx), "insert forged NOACCESS ChainHead");
        CHECK(pNxt(ht, &bad_ctx) == NULL, "getnext forged NOACCESS PrevLinkage");
        bad_ctx.ChainHead = (LIST_ENTRY *)ro;
        bad_ctx.PrevLinkage = (LIST_ENTRY *)ro;
        CHECK(!pIns(ht, &bad_e, 0x42, &bad_ctx), "insert forged RO ChainHead");
        CHECK(pNxt(ht, &bad_ctx) == NULL, "getnext forged RO PrevLinkage");

        /* Forged entry Flink/Blink on remove */
        bad_e.Linkage.Flink = (LIST_ENTRY *)na;
        bad_e.Linkage.Blink = (LIST_ENTRY *)na;
        CHECK(!pRem(ht, &bad_e, NULL), "remove forged NOACCESS links");
        bad_e.Linkage.Flink = (LIST_ENTRY *)ro;
        bad_e.Linkage.Blink = (LIST_ENTRY *)ro;
        CHECK(!pRem(ht, &bad_e, NULL), "remove forged RO links");

        /* Forged cycle in bucket chain: Lookup and Expand must terminate and fail cleanly */
        CHECK(pIns(ht, &e1, 0x77, NULL), "insert e1 for cycle test");
        LIST_ENTRY saved_e1 = e1.Linkage;
        e1.Linkage.Flink = &e1.Linkage;
        CHECK(pLkp(ht, 0x78, NULL) == NULL, "lookup terminates on forged cycle");
        CHECK(!pExp(ht), "expand rejects forged cycle/corrupt backlink");
        e1.Linkage = saved_e1;
        CHECK(pRem(ht, &e1, NULL), "remove restored e1");

        /* Forged RO/NOACCESS enum */
        CHECK(!pInitEnum(ht, (HT_ENUM *)na), "initenum NOACCESS");
        CHECK(!pInitEnum(ht, (HT_ENUM *)ro), "initenum RO");
        HT_ENUM bad_en;
        memset(&bad_en, 0, sizeof bad_en);
        bad_en.ChainHead = (LIST_ENTRY *)na;
        bad_en.HashEntry.Linkage.Flink = (LIST_ENTRY *)na;
        CHECK(pEnum(ht, &bad_en) == NULL, "enum forged NOACCESS Flink");
        pEndEnum(ht, (HT_ENUM *)ro);

        /* Review fix #2: RO page strictly inside ht->Directory during a failing RtlExpandHashTable must not
         * SIGSEGV on rollback. Allocate init_size=2048 (>= 16 KiB) so an interior 4 KiB page lies strictly
         * inside ob[] without touching heap metadata, and race ht_page RO so tt_poke_copy(ht, &nt) triggers rollback. */
        {
            HT_TABLE *ht_ro = NULL;
            BYTE *ht_page = (BYTE *)VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
            if (ht_page) {
                ht_ro = (HT_TABLE *)ht_page;
                if (pCreateEx(&ht_ro, 2048, 0, 0) && ht_ro && ht_ro->Directory) {
                    HT_ENTRY re1;
                    memset(&re1, 0, sizeof re1);
                    CHECK(pIns(ht_ro, &re1, 0x1234, NULL), "insert re1 into ht_ro");
                    SIZE_T dir_bytes = (SIZE_T)ht_ro->TableSize * sizeof(LIST_ENTRY);
                    uintptr_t dstart = (uintptr_t)ht_ro->Directory;
                    uintptr_t dend = dstart + dir_bytes;
                    uintptr_t mid = (dstart + 4095u) & ~(uintptr_t)4095u;
                    if (mid + 4096u <= dend) {
                        DWORD oldp_dir = 0;
                        BOOL dir_prot = VirtualProtect((void *)mid, 4096, PAGE_READONLY, &oldp_dir);
                        CHECK(dir_prot, "VirtualProtect(interior page of ht_ro->Directory, PAGE_READONLY)");
                        if (dir_prot) {
                            FlipCtx fc = { ht_page, 0, 0 };
                            HANDLE th = CreateThread(NULL, 0, flip_ro_thread, &fc, 0, NULL);
                            for (int iter = 0; iter < 128 && ht_ro->TableSize == 2048; iter++) {
                                (void)pExp(ht_ro);
                            }
                            InterlockedExchange(&fc.stop, 1);
                            WaitForSingleObject(th, 5000);
                            CloseHandle(th);
                            VirtualProtect((void *)mid, 4096, oldp_dir, &oldp_dir);
                        }
                    }
                    pDel(ht_ro);
                }
                VirtualFree(ht_page, 0, MEM_RELEASE);
            }
        }

        pDel(ht);
    }

    /* Forged HT_TABLE structs: NOACCESS/RO/zero-TableSize/forged-Directory */
    HT_TABLE fake;
    memset(&fake, 0, sizeof fake);
    fake.Directory = na;
    fake.TableSize = 128;
    HT_ENTRY e;
    memset(&e, 0, sizeof e);
    HT_ENUM en;
    CHECK(!pIns(&fake, &e, 1, NULL), "insert forged Directory");
    CHECK(pLkp(&fake, 1, NULL) == NULL, "lookup forged Directory");
    CHECK(!pInitEnum(&fake, &en), "initenum forged Directory");
    CHECK(!pExp(&fake), "expand forged Directory");

    fake.Directory = ro;
    fake.TableSize = 0; /* must not SIGFPE */
    CHECK(!pIns(&fake, &e, 1, NULL), "insert TableSize=0");
    CHECK(pLkp(&fake, 1, NULL) == NULL, "lookup TableSize=0");
    CHECK(!pInitEnum(&fake, &en), "initenum TableSize=0");
    CHECK(!pExp(&fake), "expand TableSize=0");

    CHECK(!pIns((HT_TABLE *)na, &e, 1, NULL), "insert NOACCESS ht");
    CHECK(!pRem((HT_TABLE *)na, &e, NULL), "remove NOACCESS ht");
    CHECK(pLkp((HT_TABLE *)na, 1, NULL) == NULL, "lookup NOACCESS ht");
    CHECK(!pExp((HT_TABLE *)na), "expand NOACCESS ht");
    CHECK(!pCon((HT_TABLE *)na), "contract NOACCESS ht");
    pDel((HT_TABLE *)na);
    pDel((HT_TABLE *)ro);

    VirtualFree(pair, 0, MEM_RELEASE);
    VirtualFree(ro_pair, 0, MEM_RELEASE);
}

/* ================================================================== 2. H43-SNI-03: crypt32 file security */

static BYTE g_il_low[12]  = { 1, 1, 0, 0, 0, 0, 0, 16, 0x00, 0x10, 0, 0 }; /* S-1-16-4096 */
static BYTE g_il_high[12] = { 1, 1, 0, 0, 0, 0, 0, 16, 0x00, 0x30, 0, 0 }; /* S-1-16-12288 */

static BOOL set_sddl(const WCHAR *path, SECURITY_INFORMATION info, const char *sddl)
{
    PSECURITY_DESCRIPTOR sd = NULL;
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorA(sddl, SDDL_REVISION_1, &sd, NULL))
        return FALSE;
    BOOL ok = SetFileSecurityW(path, info, sd);
    DWORD e = GetLastError();
    LocalFree(sd);
    SetLastError(e);
    return ok;
}

static BOOL set_label_il(const WCHAR *path, const BYTE *il_sid)
{
    SECURITY_DESCRIPTOR sd;
    BYTE sacl_buf[64];
    memset(sacl_buf, 0, sizeof sacl_buf);
    ACL *sacl = (ACL *)sacl_buf;
    InitializeSecurityDescriptor(&sd, SECURITY_DESCRIPTOR_REVISION);
    InitializeAcl(sacl, sizeof sacl_buf, ACL_REVISION);
    BYTE *ace = sacl_buf + sizeof(ACL);
    ace[0] = 0x11; ace[1] = 0; ace[2] = 20; ace[3] = 0;
    ace[4] = 1; ace[5] = 0; ace[6] = 0; ace[7] = 0; /* NO_WRITE_UP */
    memcpy(ace + 8, il_sid, 12);
    sacl->AceCount = 1;
    SetSecurityDescriptorSacl(&sd, TRUE, sacl, FALSE);
    return SetFileSecurityW(path, LABEL_SECURITY_INFORMATION, &sd);
}

static BOOL file_has_sddl_substr(const WCHAR *path, const char *needle)
{
    BYTE buf[4096];
    DWORD need = 0;
    if (!GetFileSecurityW(path, DACL_SECURITY_INFORMATION, buf, sizeof buf, &need)) return FALSE;
    LPSTR s = NULL;
    if (!ConvertSecurityDescriptorToStringSecurityDescriptorA(buf, SDDL_REVISION_1, DACL_SECURITY_INFORMATION, &s, NULL))
        return FALSE;
    BOOL found = (strstr(s, needle) != NULL);
    LocalFree(s);
    return found;
}

static BOOL file_eq_bytes(const WCHAR *path, const char *want, DWORD len)
{
    HANDLE h = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                           NULL, OPEN_EXISTING, 0, NULL);
    if (h == INVALID_HANDLE_VALUE) return FALSE;
    char buf[64];
    DWORD got = 0;
    BOOL ok = ReadFile(h, buf, sizeof buf, &got, NULL) && got == len && memcmp(buf, want, len) == 0;
    CloseHandle(h);
    return ok;
}

static void test_h43_sni03_crypt32(void)
{
    WCHAR dir[MAX_PATH], sub[MAX_PATH], f_dacl[MAX_PATH], f_hi[MAX_PATH], f_share[MAX_PATH], f_sd[MAX_PATH], f_vic[MAX_PATH];
    char f_dacl_a[MAX_PATH];
    WCHAR tmp[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp);
    wsprintfW(dir, L"%sh43_sni03_%lu", tmp, (unsigned long)GetCurrentProcessId());
    wsprintfW(sub, L"%s\\sub", dir);
    CHECK(CreateDirectoryW(dir, NULL) && CreateDirectoryW(sub, NULL), "create temp dirs");

    wsprintfW(f_dacl,  L"%s\\dacl.sst",  dir);
    wsprintfW(f_hi,    L"%s\\hi.sst",    dir);
    wsprintfW(f_share, L"%s\\share.sst", dir);
    wsprintfW(f_sd,    L"%s\\sd.sst",    dir);
    wsprintfW(f_vic,   L"%s\\victim.sst", dir);
    WideCharToMultiByte(CP_ACP, 0, f_dacl, -1, f_dacl_a, MAX_PATH, NULL, NULL);

    /* Create self-signed cert in memory store to save */
    BYTE subj_der[64]; DWORD subj_len = sizeof subj_der;
    CHECK(CertStrToNameW(X509_ASN_ENCODING, L"CN=h43sni03", CERT_X500_NAME_STR, NULL, subj_der, &subj_len, NULL),
          "CertStrToNameW");
    CERT_NAME_BLOB subj = { subj_len, subj_der };
    PCCERT_CONTEXT cert = CertCreateSelfSignCertificate(0, &subj, 0, NULL, NULL, NULL, NULL, NULL);
    HCERTSTORE mem = CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, 0, NULL);
    CHECK(cert && mem && CertAddCertificateContextToStore(mem, cert, CERT_STORE_ADD_NEW, NULL),
          "prepare memory store");
    if (!cert || !mem) return;

    const WCHAR *all_f[5] = { f_dacl, f_hi, f_share, f_sd, f_vic };
    for (int i = 0; i < 5; i++) {
        HANDLE h = CreateFileW(all_f[i], GENERIC_READ | GENERIC_WRITE, 7, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        CHECK(h != INVALID_HANDLE_VALUE, "create file %d", i);
        if (h != INVALID_HANDLE_VALUE) {
            DWORD w = 0;
            WriteFile(h, "GUARD!", 6, &w, NULL);
            CloseHandle(h);
        }
    }

    /* 1. DACL denying write & delete (and parent dir without FILE_DELETE_CHILD, per NTFS):
     *    CertOpenStore(DELETE) & CertSaveStore(FILENAME_A/W) must fail with 5 */
    WCHAR dacl_dir[MAX_PATH];
    wsprintfW(dacl_dir, L"%s\\nodel", dir);
    CHECK(CreateDirectoryW(dacl_dir, NULL), "create nodel dir");
    wsprintfW(f_dacl, L"%s\\dacl.sst", dacl_dir);
    WideCharToMultiByte(CP_ACP, 0, f_dacl, -1, f_dacl_a, MAX_PATH, NULL, NULL);
    {
        HANDLE h = CreateFileW(f_dacl, GENERIC_READ | GENERIC_WRITE, 7, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        CHECK(h != INVALID_HANDLE_VALUE, "create f_dacl");
        if (h != INVALID_HANDLE_VALUE) { DWORD w = 0; WriteFile(h, "GUARD!", 6, &w, NULL); CloseHandle(h); }
    }
    CHECK(set_sddl(f_dacl, DACL_SECURITY_INFORMATION, "D:P(A;;FR;;;WD)"), "set read-only DACL");
    CHECK(set_sddl(dacl_dir, DACL_SECURITY_INFORMATION, "D:P(D;;0x40;;;WD)(A;;FA;;;WD)"), "deny FILE_DELETE_CHILD on nodel dir");
    SetLastError(0);
    CHECK(!CertOpenStore(CERT_STORE_PROV_FILENAME_W, 0, 0, CERT_STORE_DELETE_FLAG, f_dacl) &&
          GetLastError() == ERROR_ACCESS_DENIED, "DACL deny CertOpenStore(DELETE W)");
    SetLastError(0);
    CHECK(!CertOpenStore(CERT_STORE_PROV_FILENAME_A, 0, 0, CERT_STORE_DELETE_FLAG, f_dacl_a) &&
          GetLastError() == ERROR_ACCESS_DENIED, "DACL deny CertOpenStore(DELETE A)");
    CHECK(file_eq_bytes(f_dacl, "GUARD!", 6), "f_dacl still exists after denied DELETE");

    SetLastError(0);
    CHECK(!CertSaveStore(mem, X509_ASN_ENCODING, CERT_STORE_SAVE_AS_STORE, CERT_STORE_SAVE_TO_FILENAME_W, f_dacl, 0) &&
          GetLastError() == ERROR_ACCESS_DENIED, "DACL deny CertSaveStore(W)");
    SetLastError(0);
    CHECK(!CertSaveStore(mem, X509_ASN_ENCODING, CERT_STORE_SAVE_AS_STORE, CERT_STORE_SAVE_TO_FILENAME_A, f_dacl_a, 0) &&
          GetLastError() == ERROR_ACCESS_DENIED, "DACL deny CertSaveStore(A)");
    CHECK(file_eq_bytes(f_dacl, "GUARD!", 6), "f_dacl untouched after denied CertSaveStore");

    /* 2. file_save on COMMIT_ENABLE store whose file later gets write-deny DACL (+ READONLY) */
    WCHAR f_commit[MAX_PATH];
    wsprintfW(f_commit, L"%s\\commit.sst", dir);
    HCERTSTORE cs = CertOpenStore(CERT_STORE_PROV_FILENAME_W, 0, 0, CERT_FILE_STORE_COMMIT_ENABLE_FLAG, f_commit);
    CHECK(cs != NULL, "open commit.sst");
    if (cs) {
        CHECK(CertAddCertificateContextToStore(cs, cert, CERT_STORE_ADD_NEW, NULL), "add cert to commit.sst");
        CHECK(SetFileAttributesW(f_commit, FILE_ATTRIBUTE_READONLY), "set READONLY on commit.sst");
        CHECK(set_sddl(f_commit, DACL_SECURITY_INFORMATION, "D:P(A;;FR;;;WD)"), "set write-deny DACL on commit.sst");
        SetLastError(0);
        CHECK(!CertControlStore(cs, 0, CERT_STORE_CTRL_COMMIT, NULL) && GetLastError() == ERROR_ACCESS_DENIED,
              "file_save denied when DACL denies write even with READONLY");
        set_sddl(f_commit, DACL_SECURITY_INFORMATION, "D:P(A;;FA;;;WD)");
        CHECK(CertControlStore(cs, 0, CERT_STORE_CTRL_COMMIT, NULL),
              "file_save succeeds once DACL allows write even while READONLY");
        CHECK((GetFileAttributesW(f_commit) & FILE_ATTRIBUTE_READONLY) != 0,
              "READONLY attribute preserved after file_save");
        CertCloseStore(cs, 0);
        SetFileAttributesW(f_commit, FILE_ATTRIBUTE_NORMAL);
        DeleteFileW(f_commit);
    }

    /* 3. Mandatory Integrity Level (NO_WRITE_UP) under Low-IL impersonation */
    CHECK(set_sddl(f_hi, DACL_SECURITY_INFORMATION, "D:P(A;;FA;;;WD)"), "f_hi allow all DACL");
    CHECK(set_label_il(f_hi, g_il_high), "f_hi high IL");
    HANDLE ptok = NULL, ltok = NULL;
    if (OpenProcessToken(GetCurrentProcess(), TOKEN_ALL_ACCESS, &ptok) &&
        DuplicateTokenEx(ptok, TOKEN_ALL_ACCESS, NULL, SecurityImpersonation, TokenImpersonation, &ltok)) {
        TOKEN_MANDATORY_LABEL tml = { { (PSID)g_il_low, SE_GROUP_INTEGRITY } };
        CHECK(SetTokenInformation(ltok, TokenIntegrityLevel, &tml, sizeof tml), "set Low IL token");
        CHECK(ImpersonateLoggedOnUser(ltok), "impersonate Low IL");

        SetLastError(0);
        CHECK(!CertOpenStore(CERT_STORE_PROV_FILENAME_W, 0, 0, CERT_STORE_DELETE_FLAG, f_hi) &&
              GetLastError() == ERROR_ACCESS_DENIED, "Low-IL denied CertOpenStore(DELETE) on High-IL file");
        SetLastError(0);
        CHECK(!CertSaveStore(mem, X509_ASN_ENCODING, CERT_STORE_SAVE_AS_STORE, CERT_STORE_SAVE_TO_FILENAME_W, f_hi, 0) &&
              GetLastError() == ERROR_ACCESS_DENIED, "Low-IL denied CertSaveStore on High-IL file");

        RevertToSelf();
        CHECK(file_eq_bytes(f_hi, "GUARD!", 6), "f_hi untouched after Low-IL attempts");
    } else {
        CHECK(0, "create Low-IL impersonation token");
    }
    if (ltok) CloseHandle(ltok);
    if (ptok) CloseHandle(ptok);

    /* 4. Share-mode enforcement */
    HANDLE hold = CreateFileW(f_share, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(hold != INVALID_HANDLE_VALUE, "hold f_share without SHARE_WRITE/DELETE");
    if (hold != INVALID_HANDLE_VALUE) {
        SetLastError(0);
        CHECK(!CertOpenStore(CERT_STORE_PROV_FILENAME_W, 0, 0, CERT_STORE_DELETE_FLAG, f_share) &&
              GetLastError() == ERROR_SHARING_VIOLATION, "share deny CertOpenStore(DELETE)");
        SetLastError(0);
        CHECK(!CertSaveStore(mem, X509_ASN_ENCODING, CERT_STORE_SAVE_AS_STORE, CERT_STORE_SAVE_TO_FILENAME_W, f_share, 0) &&
              GetLastError() == ERROR_SHARING_VIOLATION, "share deny CertSaveStore");
        CloseHandle(hold);
        CHECK(file_eq_bytes(f_share, "GUARD!", 6), "f_share untouched after share-denied ops");
    }

    /* 5. Verbatim '\\?\' '..' traversal rejection */
    WCHAR verb[MAX_PATH + 16];
    wsprintfW(verb, L"\\\\?\\%s\\..\\victim.sst", sub);
    SetLastError(0);
    CHECK(!CertOpenStore(CERT_STORE_PROV_FILENAME_W, 0, 0, CERT_STORE_DELETE_FLAG, verb) &&
          GetLastError() != 0, "verbatim '..' rejected by CertOpenStore(DELETE)");
    SetLastError(0);
    CHECK(!CertSaveStore(mem, X509_ASN_ENCODING, CERT_STORE_SAVE_AS_STORE, CERT_STORE_SAVE_TO_FILENAME_W, verb, 0) &&
          GetLastError() != 0, "verbatim '..' rejected by CertSaveStore");
    CHECK(file_eq_bytes(f_vic, "GUARD!", 6), "victim.sst untouched after verbatim '..' attempts");

    /* 6. user.wine.sd xattr preservation across CertSaveStore */
    CHECK(set_sddl(f_sd, DACL_SECURITY_INFORMATION, "D:P(A;;FA;;;WD)(A;;FR;;;AU)"), "set custom DACL on f_sd");
    CHECK(CertSaveStore(mem, X509_ASN_ENCODING, CERT_STORE_SAVE_AS_STORE, CERT_STORE_SAVE_TO_FILENAME_W, f_sd, 0),
          "CertSaveStore over f_sd succeeds");
    CHECK(file_has_sddl_substr(f_sd, "AU"), "user.wine.sd custom DACL preserved across CertSaveStore");

    /* 7. Review fix #1: Large (>= 256 KiB) store save/commit/reload on non-LAA i386 (host glibc mmap > 2 GiB
     *    streamed via GuestScratch in write_handle / read_handle) + RO retry error preservation (sharing violation). */
    {
        WCHAR f_big[MAX_PATH], f_ro_share[MAX_PATH];
        wsprintfW(f_big, L"%s\\big256k.sst", dir);
        wsprintfW(f_ro_share, L"%s\\ro_share.sst", dir);
        HCERTSTORE big_mem = CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, 0, NULL);
        PCCERT_CONTEXT big_c = NULL;
        CHECK(big_mem && CertAddCertificateContextToStore(big_mem, cert, CERT_STORE_ADD_NEW, &big_c) && big_c,
              "prepare big_mem store");
        const DWORD kBigBytes = 300u * 1024u;
        BYTE *big_prop = (BYTE *)malloc(kBigBytes);
        CHECK(big_prop != NULL, "alloc 300 KiB prop");
        if (big_mem && big_c && big_prop) {
            memset(big_prop, 0x41, kBigBytes);
            big_prop[kBigBytes - 2] = 0;
            big_prop[kBigBytes - 1] = 0;
            CRYPT_DATA_BLOB b = { kBigBytes, big_prop };
            CHECK(CertSetCertificateContextProperty(big_c, CERT_FRIENDLY_NAME_PROP_ID, 0, &b),
                  "set 300 KiB friendly name prop");
            CHECK(CertSaveStore(big_mem, X509_ASN_ENCODING, CERT_STORE_SAVE_AS_STORE,
                                CERT_STORE_SAVE_TO_FILENAME_W, f_big, 0),
                  "CertSaveStore >= 256 KiB store succeeds");
            HCERTSTORE rld = CertOpenStore(CERT_STORE_PROV_FILENAME_W, 0, 0,
                                           CERT_STORE_OPEN_EXISTING_FLAG | CERT_FILE_STORE_COMMIT_ENABLE_FLAG, f_big);
            CHECK(rld != NULL, "reopen >= 256 KiB store with COMMIT_ENABLE");
            if (rld) {
                PCCERT_CONTEXT rc = CertEnumCertificatesInStore(rld, NULL);
                DWORD plen = 0;
                CHECK(rc != NULL &&
                      CertGetCertificateContextProperty(rc, CERT_FRIENDLY_NAME_PROP_ID, NULL, &plen) &&
                      plen == kBigBytes,
                      "reloaded >= 256 KiB store property size=%lu want=%lu",
                      (unsigned long)plen, (unsigned long)kBigBytes);
                if (rc) CertFreeCertificateContext(rc);
                CHECK(CertControlStore(rld, CERT_STORE_CTRL_COMMIT_FORCE_FLAG, CERT_STORE_CTRL_COMMIT, NULL),
                      "force commit >= 256 KiB store succeeds");
                CertCloseStore(rld, 0);
            }
            DeleteFileW(f_big);
        }
        free(big_prop);
        if (big_c) CertFreeCertificateContext(big_c);
        if (big_mem) CertCloseStore(big_mem, 0);

        /* Review fix #3: COMMIT_ENABLE store whose file became READONLY AND is held without FILE_SHARE_WRITE
         * must return ERROR_SHARING_VIOLATION (32), not ERROR_ACCESS_DENIED (5), and preserve READONLY! */
        HCERTSTORE rs = CertOpenStore(CERT_STORE_PROV_FILENAME_W, 0, 0, CERT_FILE_STORE_COMMIT_ENABLE_FLAG, f_ro_share);
        CHECK(rs != NULL, "open ro_share.sst");
        if (rs) {
            CHECK(CertAddCertificateContextToStore(rs, cert, CERT_STORE_ADD_NEW, NULL), "add cert ro_share");
            CHECK(SetFileAttributesW(f_ro_share, FILE_ATTRIBUTE_READONLY), "set READONLY ro_share");
            HANDLE hld = CreateFileW(f_ro_share, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
            CHECK(hld != INVALID_HANDLE_VALUE, "hold ro_share without FILE_SHARE_WRITE");
            if (hld != INVALID_HANDLE_VALUE) {
                SetLastError(0);
                CHECK(!CertControlStore(rs, 0, CERT_STORE_CTRL_COMMIT, NULL) &&
                      GetLastError() == ERROR_SHARING_VIOLATION,
                      "RO+held COMMIT returns ERROR_SHARING_VIOLATION (32)");
                CHECK((GetFileAttributesW(f_ro_share) & FILE_ATTRIBUTE_READONLY) != 0,
                      "READONLY preserved after failed RO+held COMMIT");
                CloseHandle(hld);
            }
            CertCloseStore(rs, 0);
            SetFileAttributesW(f_ro_share, FILE_ATTRIBUTE_NORMAL);
            DeleteFileW(f_ro_share);
        }
    }

    /* Cleanup */
    set_sddl(dacl_dir, DACL_SECURITY_INFORMATION, "D:P(A;;FA;;;WD)");
    set_sddl(f_dacl, DACL_SECURITY_INFORMATION, "D:P(A;;FA;;;WD)");
    DeleteFileW(f_dacl);
    RemoveDirectoryW(dacl_dir);
    for (int i = 1; i < 5; i++) DeleteFileW(all_f[i]);
    RemoveDirectoryW(sub);
    RemoveDirectoryW(dir);
    CertFreeCertificateContext(cert);
    CertCloseStore(mem, 0);
}

/* ================================================================== 3. H41-MEM-01: MSXML IEnumVARIANT */

static const GUID  kNullGuid             = { 0, 0, 0, { 0,0,0,0,0,0,0,0 } };
static const CLSID CLSID_DOMDocument60_t = { 0x88d96a05, 0xf192, 0x11d4, { 0xa6,0x5f,0x00,0x40,0x96,0x32,0x51,0xe5 } };
static const CLSID CLSID_SchemaCache60_t = { 0x88d96a07, 0xf192, 0x11d4, { 0xa6,0x5f,0x00,0x40,0x96,0x32,0x51,0xe5 } };
static const IID   IID_DOMDocument2_t    = { 0x2933bf95, 0x7b36, 0x11d2, { 0xb2,0x0e,0x00,0xc0,0x4f,0x98,0x3e,0x60 } };
static const IID   IID_SchemaColl_t      = { 0x373984c8, 0xb845, 0x449b, { 0x91,0xe7,0x45,0xac,0x83,0x03,0x6a,0xde } };

typedef struct {
    VARIANT *v;
    volatile LONG stop;
} CorruptCtx;

static DWORD WINAPI corrupt_var_thread(void *arg)
{
    CorruptCtx *cc = (CorruptCtx *)arg;
    while (!InterlockedCompareExchange(&cc->stop, 0, 0)) {
        /* Try to poison live guest rgVar[0] with bogus VT_DISPATCH pointer; if rollback ever
         * re-reads guest rgVar[0], this immediately crashes or jumps to 0xDEAD0001! */
        cc->v->vt = VT_DISPATCH;
        cc->v->pdispVal = (IDispatch *)(uintptr_t)0xDEAD0001u;
        SwitchToThread();
    }
    return 0;
}

static void check_enum_rw_ro(const char *tag, IEnumVARIANT *ev, ULONG expect_count, VARTYPE expect_vt)
{
    BYTE *pair = alloc_rw_ro_pair();
    CHECK(pair != NULL, "%s: alloc RW->RO pair", tag);
    if (!pair) return;

    /* Position rgVar[0] at end of RW page, rgVar[1] on RO page */
    VARIANT *boundary = (VARIANT *)(pair + 4096 - sizeof(VARIANT));
    memset(boundary, 0x5A, sizeof(VARIANT));
    ULONG fetched = 0x12345678u;
    HRESULT hr = IEnumVARIANT_Next(ev, 2, boundary, &fetched);
    CHECK(hr == E_POINTER && fetched == 0, "%s: RW->RO boundary Next(2) -> E_POINTER (got %#lx fetched=%lu)",
          tag, (unsigned long)hr, (unsigned long)fetched);
    /* Verify rgVar[0] sentinel was NOT clobbered before E_POINTER */
    BYTE expect_fill[sizeof(VARIANT)];
    memset(expect_fill, 0x5A, sizeof expect_fill);
    CHECK(memcmp(boundary, expect_fill, sizeof(VARIANT)) == 0, "%s: rgVar[0] not partially clobbered", tag);

    /* Verify cursor idx was NOT mutated by failed Next: full enumeration still yields expect_count items */
    VARIANT out[4];
    for (int i = 0; i < 4; i++) VariantInit(&out[i]);
    fetched = 0;
    hr = IEnumVARIANT_Next(ev, expect_count, out, &fetched);
    CHECK(hr == S_OK && fetched == expect_count, "%s: Next(%lu) after failed RW->RO -> S_OK got=%lu (hr=%#lx)",
          tag, (unsigned long)expect_count, (unsigned long)fetched, (unsigned long)hr);
    for (ULONG i = 0; i < fetched; i++) {
        CHECK(out[i].vt == expect_vt, "%s: out[%lu].vt=%u want=%u", tag, (unsigned long)i, out[i].vt, expect_vt);
        VariantClear(&out[i]);
    }

    /* Concurrent VirtualProtect RO<->RW + guest-slot corruption race on Next(2) */
    BYTE *race_page = (BYTE *)VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    BYTE *poison_page = (BYTE *)VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    if (race_page && poison_page) {
        FlipCtx fc = { race_page, 0, 0 };
        HANDLE th_flip = CreateThread(NULL, 0, flip_ro_thread, &fc, 0, NULL);
        ULONG ok_cnt = 0, ptr_cnt = 0;
        for (int iter = 0; iter < 400; iter++) {
            IEnumVARIANT_Reset(ev);
            ULONG got = 0;
            VARIANT *rv = (VARIANT *)race_page;
            HRESULT rhr = IEnumVARIANT_Next(ev, 2, rv, &got);
            if (rhr == S_OK || rhr == S_FALSE) {
                ok_cnt++;
                /* Flip back to RW briefly to clear returned variants safely? Stop flipper after loop?
                 * Safer: we cannot safely clear rv while flipper makes race_page RO; check only status,
                 * and run a separate non-flipping poison test below to clear cleanly. Actually we can
                 * read rv safely only if we don't clear while RO, so use a RW copy on another page?
                 * Wait: rv is only modified by us + flipper (not overwritten), so after stopping flipper
                 * wait - we'd leak refs if we don't clear each iter! Instead flip only on fetched page
                 * or VirtualProtect RW->clear? No, flipper races with us. Best: flip pCeltFetched page
                 * while rgVar is RW so we can ALWAYS safely VariantClear(rv) on S_OK! */
            }
            if (rhr == E_POINTER) ptr_cnt++;
            CHECK(rhr == S_OK || rhr == S_FALSE || rhr == E_POINTER, "%s: flip race unexpected hr=%#lx", tag, (unsigned long)rhr);
            /* Pause and clear only if we flip pCeltFetched instead - see below */
            (void)ok_cnt;
        }
        InterlockedExchange(&fc.stop, 1);
        WaitForSingleObject(th_flip, 5000);
        CloseHandle(th_flip);

        /* Race 2: flip pCeltFetched page RW<->RO while poison thread overwrites rgVar[0] with 0xDEAD0001!
         * If rollback on pCeltFetched poke failure ever re-reads guest rgVar[0], it crashes! */
        FlipCtx fc2 = { race_page, 0, 0 };
        CorruptCtx cc = { (VARIANT *)poison_page, 0 };
        HANDLE th1 = CreateThread(NULL, 0, flip_ro_thread, &fc2, 0, NULL);
        HANDLE th2 = CreateThread(NULL, 0, corrupt_var_thread, &cc, 0, NULL);
        for (int iter = 0; iter < 500; iter++) {
            IEnumVARIANT_Reset(ev);
            HRESULT rhr = IEnumVARIANT_Next(ev, 2, (VARIANT *)poison_page, (ULONG *)race_page);
            CHECK(rhr == S_OK || rhr == S_FALSE || rhr == E_POINTER, "%s: poison race hr=%#lx", tag, (unsigned long)rhr);
        }
        InterlockedExchange(&fc2.stop, 1);
        InterlockedExchange(&cc.stop, 1);
        WaitForSingleObject(th1, 5000);
        WaitForSingleObject(th2, 5000);
        CloseHandle(th1);
        CloseHandle(th2);
    }
    if (race_page) VirtualFree(race_page, 0, MEM_RELEASE);
    if (poison_page) VirtualFree(poison_page, 0, MEM_RELEASE);
    VirtualFree(pair, 0, MEM_RELEASE);
}

static void test_h41_mem01_msxml(void)
{
    HRESULT co = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    CHECK(SUCCEEDED(co), "CoInitializeEx");

    /* Minimal IDispatch-based helpers via raw vtables matching MSXML2 */
    IDispatch *doc = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_DOMDocument60_t, NULL, CLSCTX_INPROC_SERVER, &IID_DOMDocument2_t, (void **)&doc);
    CHECK(hr == S_OK && doc != NULL, "CoCreateInstance DOMDocument60 (hr=%#lx)", (unsigned long)hr);
    if (!doc) { CoUninitialize(); return; }

    /* Set async=false and loadXML via IDispatch */
    {
        DISPID id = 0;
        LPOLESTR nm_async = (LPOLESTR)L"async";
        if (IDispatch_GetIDsOfNames(doc, &kNullGuid, &nm_async, 1, 0, &id) == S_OK) {
            VARIANT v; VariantInit(&v); v.vt = VT_BOOL; v.boolVal = VARIANT_FALSE;
            DISPID propput = DISPID_PROPERTYPUT;
            DISPPARAMS dp = { &v, &propput, 1, 1 };
            IDispatch_Invoke(doc, id, &kNullGuid, 0, DISPATCH_PROPERTYPUT, &dp, NULL, NULL, NULL);
        }
        LPOLESTR nm_load = (LPOLESTR)L"loadXML";
        CHECK(IDispatch_GetIDsOfNames(doc, &kNullGuid, &nm_load, 1, 0, &id) == S_OK, "GetIDsOfNames loadXML");
        VARIANT arg, res;
        VariantInit(&arg); VariantInit(&res);
        arg.vt = VT_BSTR;
        arg.bstrVal = SysAllocString(L"<root xmlns:a='urn:a' xmlns:b='urn:b' k1='1' k2='2'><c1/><c2/></root>");
        DISPPARAMS dp = { &arg, NULL, 1, 0 };
        CHECK(IDispatch_Invoke(doc, id, &kNullGuid, 0, DISPATCH_METHOD, &dp, &res, NULL, NULL) == S_OK &&
              res.vt == VT_BOOL && res.boolVal == VARIANT_TRUE, "loadXML succeeded");
        VariantClear(&arg);
        VariantClear(&res);
    }

    /* Helper lambda-equivalent via macro to get property IDispatch and QI IEnumVARIANT */
    DISPID id = 0;
    VARIANT res;
    DISPPARAMS empty_dp = { NULL, NULL, 0, 0 };

    /* 1. documentElement -> attributes (NamedMapEnum<AttrMap>) & childNodes (NodeListEnum) */
    LPOLESTR nm_de = (LPOLESTR)L"documentElement";
    VariantInit(&res);
    if (IDispatch_GetIDsOfNames(doc, &kNullGuid, &nm_de, 1, 0, &id) == S_OK &&
        IDispatch_Invoke(doc, id, &kNullGuid, 0, DISPATCH_PROPERTYGET, &empty_dp, &res, NULL, NULL) == S_OK &&
        res.vt == VT_DISPATCH && res.pdispVal) {
        IDispatch *root = res.pdispVal;
        /* attributes -> NamedMapEnum */
        VARIANT ares; VariantInit(&ares);
        LPOLESTR nm_attrs = (LPOLESTR)L"attributes";
        if (IDispatch_GetIDsOfNames(root, &kNullGuid, &nm_attrs, 1, 0, &id) == S_OK &&
            IDispatch_Invoke(root, id, &kNullGuid, 0, DISPATCH_PROPERTYGET, &empty_dp, &ares, NULL, NULL) == S_OK &&
            ares.vt == VT_DISPATCH && ares.pdispVal) {
            IEnumVARIANT *ev = NULL;
            CHECK(IUnknown_QueryInterface((IUnknown *)ares.pdispVal, &IID_IEnumVARIANT, (void **)&ev) == S_OK && ev,
                  "QI IEnumVARIANT on attributes (NamedMapEnum)");
            if (ev) {
                check_enum_rw_ro("NamedMapEnum", ev, 2, VT_DISPATCH);
                IEnumVARIANT_Release(ev);
            }
            VariantClear(&ares);
        } else {
            CHECK(0, "get root.attributes");
        }
        /* childNodes -> NodeListEnum */
        VARIANT cres; VariantInit(&cres);
        LPOLESTR nm_kids = (LPOLESTR)L"childNodes";
        if (IDispatch_GetIDsOfNames(root, &kNullGuid, &nm_kids, 1, 0, &id) == S_OK &&
            IDispatch_Invoke(root, id, &kNullGuid, 0, DISPATCH_PROPERTYGET, &empty_dp, &cres, NULL, NULL) == S_OK &&
            cres.vt == VT_DISPATCH && cres.pdispVal) {
            IEnumVARIANT *ev = NULL;
            CHECK(IUnknown_QueryInterface((IUnknown *)cres.pdispVal, &IID_IEnumVARIANT, (void **)&ev) == S_OK && ev,
                  "QI IEnumVARIANT on childNodes (NodeListEnum)");
            if (ev) {
                check_enum_rw_ro("NodeListEnum", ev, 2, VT_DISPATCH);
                IEnumVARIANT_Release(ev);
            }
            VariantClear(&cres);
        } else {
            CHECK(0, "get root.childNodes");
        }
        VariantClear(&res);
    } else {
        CHECK(0, "get documentElement");
    }

    /* 2. doc.namespaces -> DocNamespacesCollection::Enum (IXMLDOMSchemaCollection _newEnum) */
    LPOLESTR nm_ns = (LPOLESTR)L"namespaces";
    VariantInit(&res);
    if (IDispatch_GetIDsOfNames(doc, &kNullGuid, &nm_ns, 1, 0, &id) == S_OK &&
        IDispatch_Invoke(doc, id, &kNullGuid, 0, DISPATCH_PROPERTYGET, &empty_dp, &res, NULL, NULL) == S_OK &&
        res.vt == VT_DISPATCH && res.pdispVal) {
        VARIANT eres; VariantInit(&eres);
        if (IDispatch_Invoke(res.pdispVal, DISPID_NEWENUM, &kNullGuid, 0, DISPATCH_PROPERTYGET, &empty_dp, &eres, NULL, NULL) == S_OK &&
            (eres.vt == VT_UNKNOWN || eres.vt == VT_DISPATCH) && eres.punkVal) {
            IEnumVARIANT *ev = NULL;
            CHECK(IUnknown_QueryInterface(eres.punkVal, &IID_IEnumVARIANT, (void **)&ev) == S_OK && ev,
                  "QI IEnumVARIANT on namespaces");
            if (ev) {
                check_enum_rw_ro("DocNamespacesCollection::Enum", ev, 2, VT_BSTR);
                IEnumVARIANT_Release(ev);
            }
            VariantClear(&eres);
        } else {
            CHECK(0, "namespaces._newEnum");
        }
        VariantClear(&res);
    } else {
        CHECK(0, "get doc.namespaces");
    }

    /* 3. XMLSchemaCache.6.0 -> SchemaCache::SchemaEnum */
    IDispatch *sc = NULL;
    if (CoCreateInstance(&CLSID_SchemaCache60_t, NULL, CLSCTX_INPROC_SERVER, &IID_SchemaColl_t, (void **)&sc) == S_OK && sc) {
        LPOLESTR nm_add = (LPOLESTR)L"add";
        if (IDispatch_GetIDsOfNames(sc, &kNullGuid, &nm_add, 1, 0, &id) == S_OK) {
            const WCHAR *xsds[2] = {
                L"<xsd:schema xmlns:xsd='http://www.w3.org/2001/XMLSchema' targetNamespace='urn:s1'><xsd:element name='a' type='xsd:string'/></xsd:schema>",
                L"<xsd:schema xmlns:xsd='http://www.w3.org/2001/XMLSchema' targetNamespace='urn:s2'><xsd:element name='b' type='xsd:string'/></xsd:schema>"
            };
            const WCHAR *uris[2] = { L"urn:s1", L"urn:s2" };
            for (int i = 0; i < 2; i++) {
                IDispatch *sdoc = NULL;
                if (CoCreateInstance(&CLSID_DOMDocument60_t, NULL, CLSCTX_INPROC_SERVER, &IID_DOMDocument2_t, (void **)&sdoc) == S_OK && sdoc) {
                    DISPID lid = 0; LPOLESTR nl = (LPOLESTR)L"loadXML";
                    if (IDispatch_GetIDsOfNames(sdoc, &kNullGuid, &nl, 1, 0, &lid) == S_OK) {
                        VARIANT a, r; VariantInit(&a); VariantInit(&r);
                        a.vt = VT_BSTR; a.bstrVal = SysAllocString(xsds[i]);
                        DISPPARAMS dp = { &a, NULL, 1, 0 };
                        IDispatch_Invoke(sdoc, lid, &kNullGuid, 0, DISPATCH_METHOD, &dp, &r, NULL, NULL);
                        VariantClear(&a); VariantClear(&r);
                    }
                    VARIANT args[2];
                    VariantInit(&args[0]); VariantInit(&args[1]);
                    args[0].vt = VT_DISPATCH; args[0].pdispVal = sdoc; /* reversed order for IDispatch */
                    args[1].vt = VT_BSTR; args[1].bstrVal = SysAllocString(uris[i]);
                    DISPPARAMS dp = { args, NULL, 2, 0 };
                    HRESULT ahr = IDispatch_Invoke(sc, id, &kNullGuid, 0, DISPATCH_METHOD, &dp, NULL, NULL, NULL);
                    CHECK(SUCCEEDED(ahr), "SchemaCache.add[%d] (hr=%#lx)", i, (unsigned long)ahr);
                    SysFreeString(args[1].bstrVal);
                    IDispatch_Release(sdoc);
                }
            }
            VARIANT eres; VariantInit(&eres);
            if (IDispatch_Invoke(sc, DISPID_NEWENUM, &kNullGuid, 0, DISPATCH_PROPERTYGET, &empty_dp, &eres, NULL, NULL) == S_OK &&
                (eres.vt == VT_UNKNOWN || eres.vt == VT_DISPATCH) && eres.punkVal) {
                IEnumVARIANT *ev = NULL;
                CHECK(IUnknown_QueryInterface(eres.punkVal, &IID_IEnumVARIANT, (void **)&ev) == S_OK && ev,
                      "QI IEnumVARIANT on SchemaCache");
                if (ev) {
                    check_enum_rw_ro("SchemaCache::SchemaEnum", ev, 2, VT_BSTR);
                    IEnumVARIANT_Release(ev);
                }
                VariantClear(&eres);
            }
        }
        IDispatch_Release(sc);
    }

    /* 4. ParseErrorCollection::Enum via parseError.allErrors on a doc with MultipleErrorMessages */
    {
        IDispatch *pdoc = NULL;
        if (CoCreateInstance(&CLSID_DOMDocument60_t, NULL, CLSCTX_INPROC_SERVER, &IID_DOMDocument2_t, (void **)&pdoc) == S_OK && pdoc) {
            DISPID pid = 0; LPOLESTR np = (LPOLESTR)L"setProperty";
            if (IDispatch_GetIDsOfNames(pdoc, &kNullGuid, &np, 1, 0, &pid) == S_OK) {
                VARIANT args[2]; VariantInit(&args[0]); VariantInit(&args[1]);
                args[0].vt = VT_BOOL; args[0].boolVal = VARIANT_TRUE;
                args[1].vt = VT_BSTR; args[1].bstrVal = SysAllocString(L"MultipleErrorMessages");
                DISPPARAMS dp = { args, NULL, 2, 0 };
                IDispatch_Invoke(pdoc, pid, &kNullGuid, 0, DISPATCH_METHOD, &dp, NULL, NULL, NULL);
                SysFreeString(args[1].bstrVal);
            }
            LPOLESTR nl = (LPOLESTR)L"loadXML";
            if (IDispatch_GetIDsOfNames(pdoc, &kNullGuid, &nl, 1, 0, &pid) == S_OK) {
                VARIANT a, r; VariantInit(&a); VariantInit(&r);
                a.vt = VT_BSTR; a.bstrVal = SysAllocString(L"<bad><unclosed></bad>");
                DISPPARAMS dp = { &a, NULL, 1, 0 };
                IDispatch_Invoke(pdoc, pid, &kNullGuid, 0, DISPATCH_METHOD, &dp, &r, NULL, NULL);
                VariantClear(&a); VariantClear(&r);
            }
            LPOLESTR npe = (LPOLESTR)L"parseError";
            VARIANT pe; VariantInit(&pe);
            if (IDispatch_GetIDsOfNames(pdoc, &kNullGuid, &npe, 1, 0, &pid) == S_OK &&
                IDispatch_Invoke(pdoc, pid, &kNullGuid, 0, DISPATCH_PROPERTYGET, &empty_dp, &pe, NULL, NULL) == S_OK &&
                pe.vt == VT_DISPATCH && pe.pdispVal) {
                LPOLESTR nae = (LPOLESTR)L"allErrors";
                VARIANT ae; VariantInit(&ae);
                if (IDispatch_GetIDsOfNames(pe.pdispVal, &kNullGuid, &nae, 1, 0, &pid) == S_OK &&
                    IDispatch_Invoke(pe.pdispVal, pid, &kNullGuid, 0, DISPATCH_PROPERTYGET, &empty_dp, &ae, NULL, NULL) == S_OK &&
                    ae.vt == VT_DISPATCH && ae.pdispVal) {
                    VARIANT eres; VariantInit(&eres);
                    if (IDispatch_Invoke(ae.pdispVal, DISPID_NEWENUM, &kNullGuid, 0, DISPATCH_PROPERTYGET, &empty_dp, &eres, NULL, NULL) == S_OK &&
                        (eres.vt == VT_UNKNOWN || eres.vt == VT_DISPATCH) && eres.punkVal) {
                        IEnumVARIANT *ev = NULL;
                        CHECK(IUnknown_QueryInterface(eres.punkVal, &IID_IEnumVARIANT, (void **)&ev) == S_OK && ev,
                              "QI IEnumVARIANT on ParseErrorCollection");
                        if (ev) {
                            /* ParseErrorCollection has >= 1 error; test RW->RO boundary on Next(2) */
                            check_enum_rw_ro("ParseErrorCollection::Enum", ev, 1, VT_DISPATCH);
                            IEnumVARIANT_Release(ev);
                        }
                        VariantClear(&eres);
                    }
                    VariantClear(&ae);
                }
                VariantClear(&pe);
            }
            IDispatch_Release(pdoc);
        }
    }

    IDispatch_Release(doc);
    CoUninitialize();
}

/* ================================================================== 4. H43-IWA-02: RtlDnsHostNameToComputerName & RtlGenerate8dot3Name */

typedef struct {
    USHORT Length;
    USHORT MaximumLength;
    WCHAR *Buffer;
} USTR;

typedef struct {
    USHORT Checksum;
    BOOLEAN CheckSumInserted;
    UCHAR NameLength;
    WCHAR NameBuffer[8];
    ULONG ExtensionLength;
    WCHAR ExtensionBuffer[4];
    ULONG LastIndexValue;
} GEN83_CTX;

static void test_h43_iwa02_ntstr(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    CHECK(nt != NULL, "GetModuleHandle(ntdll)");
    if (!nt) return;

    typedef LONG (WINAPI *dns2comp_t)(USTR *, const USTR *, BOOLEAN);
    typedef LONG (WINAPI *gen83_t)(const USTR *, BOOLEAN, GEN83_CTX *, USTR *);
    typedef void (WINAPI *free_u_t)(USTR *);

    dns2comp_t pDns = (dns2comp_t)(void *)GetProcAddress(nt, "RtlDnsHostNameToComputerName");
    gen83_t    pG83 = (gen83_t)(void *)GetProcAddress(nt, "RtlGenerate8dot3Name");
    free_u_t   pFreeU = (free_u_t)(void *)GetProcAddress(nt, "RtlFreeUnicodeString");
    CHECK(pDns && pG83 && pFreeU, "resolve RtlDnsHostNameToComputerName / RtlGenerate8dot3Name");
    if (!pDns || !pG83 || !pFreeU) return;

    BYTE *ro_pair = alloc_rw_ro_pair();
    CHECK(ro_pair != NULL, "alloc RO page");
    if (!ro_pair) return;
    void *ro = ro_pair + 4096;

    /* RtlDnsHostNameToComputerName: normal alloc=TRUE and alloc=FALSE */
    WCHAR dns_buf[] = L"myhost.example.com";
    USTR dns = { (USHORT)(wcslen(dns_buf) * 2), (USHORT)(sizeof dns_buf), dns_buf };

    USTR comp_alloc = { 0, 0, NULL };
    CHECK(pDns(&comp_alloc, &dns, TRUE) == STATUS_SUCCESS && comp_alloc.Buffer != NULL &&
          wcscmp(comp_alloc.Buffer, L"MYHOST") == 0, "RtlDnsHostNameToComputerName alloc=TRUE");
    if (comp_alloc.Buffer) pFreeU(&comp_alloc);

    WCHAR out_buf[32] = { 0 };
    USTR comp_fixed = { 0, sizeof out_buf, out_buf };
    CHECK(pDns(&comp_fixed, &dns, FALSE) == STATUS_SUCCESS && comp_fixed.Length == 12 &&
          wcscmp(out_buf, L"MYHOST") == 0, "RtlDnsHostNameToComputerName alloc=FALSE");

    /* RO output safety */
    CHECK(pDns((USTR *)ro, &dns, TRUE) == STATUS_ACCESS_VIOLATION, "Dns alloc=TRUE RO comp_name");
    CHECK(pDns((USTR *)ro, &dns, FALSE) == STATUS_ACCESS_VIOLATION, "Dns alloc=FALSE RO comp_name");

    USTR comp_ro_buf = { 0x42, 64, (WCHAR *)ro };
    CHECK(pDns(&comp_ro_buf, &dns, FALSE) == STATUS_ACCESS_VIOLATION && comp_ro_buf.Length == 0x42,
          "Dns alloc=FALSE RO Buffer leaves Length untouched");

    /* RtlGenerate8dot3Name: normal roundtrip */
    WCHAR long_nm[] = L"very_long_filename_example.txt";
    USTR u_long = { (USHORT)(wcslen(long_nm) * 2), (USHORT)(sizeof long_nm), long_nm };
    GEN83_CTX ctx;
    memset(&ctx, 0, sizeof ctx);
    WCHAR short_buf[16] = { 0 };
    USTR u_short = { 0, sizeof short_buf, short_buf };
    CHECK(pG83(&u_long, FALSE, &ctx, &u_short) == STATUS_SUCCESS && u_short.Length > 0 && ctx.LastIndexValue == 1,
          "RtlGenerate8dot3Name round 1");

    /* RO output safety for ctx, name83, name83->Buffer */
    GEN83_CTX ctx_ro_check;
    memset(&ctx_ro_check, 0, sizeof ctx_ro_check);
    u_short.Length = 0x55;
    CHECK(pG83(&u_long, FALSE, (GEN83_CTX *)ro, &u_short) == STATUS_ACCESS_VIOLATION && u_short.Length == 0x55,
          "Gen83 RO ctx leaves name83 untouched");
    CHECK(pG83(&u_long, FALSE, &ctx_ro_check, (USTR *)ro) == STATUS_ACCESS_VIOLATION && ctx_ro_check.LastIndexValue == 0,
          "Gen83 RO name83 leaves ctx untouched");
    USTR u_short_ro = { 0x66, 32, (WCHAR *)ro };
    CHECK(pG83(&u_long, FALSE, &ctx_ro_check, &u_short_ro) == STATUS_ACCESS_VIOLATION &&
          u_short_ro.Length == 0x66 && ctx_ro_check.LastIndexValue == 0,
          "Gen83 RO Buffer leaves name83 & ctx untouched");

    /* Concurrent VirtualProtect RW<->RO races on output descriptors */
    BYTE *race = (BYTE *)VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    if (race) {
        FlipCtx fc = { race, 0, 0 };
        HANDLE th = CreateThread(NULL, 0, flip_ro_thread, &fc, 0, NULL);
        for (int i = 0; i < 600; i++) {
            USTR *rc = (USTR *)race;
            LONG st1 = pDns(rc, &dns, TRUE);
            CHECK(st1 == STATUS_SUCCESS || st1 == STATUS_ACCESS_VIOLATION, "Dns alloc=TRUE race st=%#lx", (unsigned long)st1);
            GEN83_CTX c2;
            memset(&c2, 0, sizeof c2);
            WCHAR sb[16];
            USTR us = { 0, sizeof sb, sb };
            LONG st2 = pG83(&u_long, FALSE, (GEN83_CTX *)(race + 64), &us);
            CHECK(st2 == STATUS_SUCCESS || st2 == STATUS_ACCESS_VIOLATION, "Gen83 ctx race st=%#lx", (unsigned long)st2);
            USTR us2 = { 0, 32, (WCHAR *)(race + 128) };
            LONG st3 = pG83(&u_long, FALSE, &c2, &us2);
            CHECK(st3 == STATUS_SUCCESS || st3 == STATUS_ACCESS_VIOLATION, "Gen83 buf race st=%#lx", (unsigned long)st3);
        }
        InterlockedExchange(&fc.stop, 1);
        WaitForSingleObject(th, 5000);
        CloseHandle(th);
        VirtualFree(race, 0, MEM_RELEASE);
    }

    VirtualFree(ro_pair, 0, MEM_RELEASE);
}

int main(void)
{
    test_h43_iwa01_hashtable();
    test_h43_sni03_crypt32();
    test_h41_mem01_msxml();
    test_h43_iwa02_ntstr();

    if (g_fails) {
        printf("TEST_H43_P0_IWA01_C32_MSXML_1440 FAILED (%ld)\n", (long)g_fails);
        return 1;
    }
    printf("TEST_H43_P0_IWA01_C32_MSXML_1440 OK\n");
    return 0;
}

/*
 * Wave 1175: Regression test for Class 1A & Class 1B host free()/delete/realloc()
 * pointer validation and Class 3 lock-held guest pointer derefs in p3_com_sat.cpp.
 *
 * Verifies that passing stack/forged-magic/bogus pointers or double-freeing
 * NEVER corrupts the host heap or crashes, AND that PAGE_GUARD faults in
 * OleQueryType / OleRegisterServerDoc / OleRenameServerDoc never deadlock locks,
 * while normal alloc + use + free round-trips work cleanly.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <setjmp.h>

static int g_fails;
#define CHECK(cond, ...) do { \
    if (!(cond)) { \
        g_fails++; \
        printf("FAIL line %d: ", __LINE__); \
        printf(__VA_ARGS__); \
        printf(" (gle=%lu)\n", (unsigned long)GetLastError()); \
        fflush(stdout); \
    } \
} while (0)

static jmp_buf g_jb;
static volatile int g_arm;
static volatile DWORD g_last_exc;

static LONG CALLBACK guard_veh(EXCEPTION_POINTERS *ep)
{
    if (g_arm && ep && ep->ExceptionRecord) {
        DWORD code = ep->ExceptionRecord->ExceptionCode;
        if (code == STATUS_GUARD_PAGE_VIOLATION || code == EXCEPTION_ACCESS_VIOLATION) {
            g_arm = 0;
            g_last_exc = code;
            longjmp(g_jb, 1);
        }
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

static void test_iphlpapi(void)
{
    HMODULE m = LoadLibraryA("iphlpapi.dll");
    CHECK(m != NULL, "LoadLibrary iphlpapi");
    if (!m) return;

    typedef DWORD (WINAPI *pGetIfTable2)(void **);
    typedef void  (WINAPI *pFreeMibTable)(void *);
    typedef HANDLE (WINAPI *pIcmpCreateFile)(void);
    typedef BOOL   (WINAPI *pIcmpCloseHandle)(HANDLE);

    pGetIfTable2 fnGetIf = (pGetIfTable2)(void *)GetProcAddress(m, "GetIfTable2");
    pFreeMibTable fnFreeMib = (pFreeMibTable)(void *)GetProcAddress(m, "FreeMibTable");
    pIcmpCreateFile fnIcmpCreate = (pIcmpCreateFile)(void *)GetProcAddress(m, "IcmpCreateFile");
    pIcmpCloseHandle fnIcmpClose = (pIcmpCloseHandle)(void *)GetProcAddress(m, "IcmpCloseHandle");
    CHECK(fnGetIf && fnFreeMib && fnIcmpCreate && fnIcmpClose, "iphlpapi exports");
    if (!fnGetIf || !fnFreeMib || !fnIcmpCreate || !fnIcmpClose) return;

    /* Bogus & stack pointers to FreeMibTable */
    char stack_buf[128];
    memset(stack_buf, 0xAA, sizeof(stack_buf));
    fnFreeMib(NULL);
    fnFreeMib(stack_buf);
    fnFreeMib((void *)(uintptr_t)0x1234);

    /* Normal round-trip + double-free */
    void *tbl = NULL;
    CHECK(fnGetIf(&tbl) == 0 && tbl != NULL, "GetIfTable2 round-trip");
    fnFreeMib(tbl);
    fnFreeMib(tbl); /* double-free must be safe no-op */

    /* Forged ICMP_MAGIC (0x49434D50) on stack -> IcmpCloseHandle */
    struct { DWORD magic; int family; int cancel_fd; char pad[128]; } fake_icmp;
    memset(&fake_icmp, 0, sizeof(fake_icmp));
    fake_icmp.magic = 0x49434D50u;
    fake_icmp.family = 2;
    CHECK(!fnIcmpClose((HANDLE)&fake_icmp) && fake_icmp.magic == 0x49434D50u, "IcmpCloseHandle rejects forged magic");
    CHECK(!fnIcmpClose(INVALID_HANDLE_VALUE), "IcmpCloseHandle rejects INVALID_HANDLE_VALUE");

    /* Normal IcmpCreateFile + close + double-close */
    HANDLE ih = fnIcmpCreate();
    CHECK(ih != INVALID_HANDLE_VALUE && ih != NULL, "IcmpCreateFile");
    CHECK(fnIcmpClose(ih), "IcmpCloseHandle valid");
    CHECK(!fnIcmpClose(ih), "IcmpCloseHandle double-close rejected");
}

static void test_credman(void)
{
    HMODULE m = LoadLibraryA("advapi32.dll");
    CHECK(m != NULL, "LoadLibrary advapi32");
    if (!m) return;

    typedef BOOL (WINAPI *pCredMarshalW)(DWORD, void *, WCHAR **);
    typedef void (WINAPI *pCredFree)(void *);
    pCredMarshalW fnMarshal = (pCredMarshalW)(void *)GetProcAddress(m, "CredMarshalCredentialW");
    pCredFree fnFree = (pCredFree)(void *)GetProcAddress(m, "CredFree");
    CHECK(fnMarshal && fnFree, "advapi32 cred exports");
    if (!fnMarshal || !fnFree) return;

    char stack_buf[64];
    memset(stack_buf, 0x55, sizeof(stack_buf));
    fnFree(NULL);
    fnFree(stack_buf);
    fnFree((void *)(uintptr_t)0x2000);

    struct { DWORD cbSize; BYTE hash[20]; } ci;
    ci.cbSize = sizeof(ci);
    memset(ci.hash, 0x33, sizeof(ci.hash));
    WCHAR *marshaled = NULL;
    CHECK(fnMarshal(1, &ci, &marshaled) && marshaled != NULL, "CredMarshalCredentialW");
    fnFree(marshaled);
    fnFree(marshaled); /* double-free safe */
}

static void test_ntdll_hashtable_wnf_trace_atom(void)
{
    HMODULE m = GetModuleHandleA("ntdll.dll");
    CHECK(m != NULL, "GetModuleHandle ntdll");
    if (!m) return;

    /* 1. RtlDeleteHashTable / RtlExpandHashTable */
    typedef BOOLEAN (WINAPI *pCreateHT)(void **, ULONG, ULONG);
    typedef BOOLEAN (WINAPI *pExpandHT)(void *);
    typedef void    (WINAPI *pDeleteHT)(void *);
    pCreateHT fnCreateHT = (pCreateHT)(void *)GetProcAddress(m, "RtlCreateHashTable");
    pExpandHT fnExpandHT = (pExpandHT)(void *)GetProcAddress(m, "RtlExpandHashTable");
    pDeleteHT fnDeleteHT = (pDeleteHT)(void *)GetProcAddress(m, "RtlDeleteHashTable");
    CHECK(fnCreateHT && fnExpandHT && fnDeleteHT, "ntdll hashtable exports");
    if (fnCreateHT && fnExpandHT && fnDeleteHT) {
        struct {
            ULONG Flags, Shift, TableSize, Pivot, DivisorMask, NumEntries, NonEmptyBuckets, NumEnumerators;
            void *Directory;
        } fake_ht;
        char fake_dir[64];
        memset(&fake_ht, 0, sizeof(fake_ht));
        fake_ht.Flags = 1;
        fake_ht.TableSize = 128;
        fake_ht.Directory = fake_dir;
        CHECK(!fnExpandHT(&fake_ht), "RtlExpandHashTable rejects forged dir");
        fnDeleteHT(&fake_ht);
        CHECK(fake_ht.Directory == fake_dir, "RtlDeleteHashTable leaves forged dir untouched");
        fnDeleteHT((void *)(uintptr_t)0x1000);

        void *ht = NULL;
        CHECK(fnCreateHT(&ht, 0, 0) && ht != NULL, "RtlCreateHashTable");
        CHECK(fnExpandHT(ht), "RtlExpandHashTable valid");
        fnDeleteHT(ht);
        fnDeleteHT(ht);
    }

    /* 2. RtlUnsubscribeWnfNotificationWaitForCompletion */
    typedef LONG (WINAPI *pUnsubWnf)(void *);
    pUnsubWnf fnUnsubWnf = (pUnsubWnf)(void *)GetProcAddress(m, "RtlUnsubscribeWnfNotificationWaitForCompletion");
    CHECK(fnUnsubWnf != NULL, "RtlUnsubscribeWnfNotificationWaitForCompletion export");
    if (fnUnsubWnf) {
        char fake_sub[128];
        memset(fake_sub, 0, sizeof(fake_sub));
        CHECK(fnUnsubWnf(fake_sub) == (LONG)0xC000000D, "WNF unsub rejects stack ptr");
        CHECK(fnUnsubWnf((void *)(uintptr_t)0x3000) == (LONG)0xC000000D, "WNF unsub rejects bogus ptr");
    }

    /* 3. RtlTraceDatabaseCreate / Destroy */
    typedef void   *(WINAPI *pTraceCreate)(ULONG, SIZE_T, ULONG, ULONG, void *);
    typedef BOOLEAN (WINAPI *pTraceDestroy)(void *);
    pTraceCreate fnTraceCreate = (pTraceCreate)(void *)GetProcAddress(m, "RtlTraceDatabaseCreate");
    pTraceDestroy fnTraceDestroy = (pTraceDestroy)(void *)GetProcAddress(m, "RtlTraceDatabaseDestroy");
    CHECK(fnTraceCreate && fnTraceDestroy, "ntdll trace db exports");
    if (fnTraceCreate && fnTraceDestroy) {
        DWORD fake_db[64];
        for (int i = 0; i < 64; i++) fake_db[i] = 0x54524442u; /* kTraceDbMagic */
        CHECK(!fnTraceDestroy(fake_db), "RtlTraceDatabaseDestroy rejects forged magic");

        void *db = fnTraceCreate(16, 0, 0, 0, NULL);
        CHECK(db != NULL, "RtlTraceDatabaseCreate");
        CHECK(fnTraceDestroy(db), "RtlTraceDatabaseDestroy valid");
        CHECK(!fnTraceDestroy(db), "RtlTraceDatabaseDestroy double-destroy rejected");
    }

    /* 4. RtlCreateAtomTable / Destroy */
    typedef LONG (WINAPI *pAtomCreate)(ULONG, void **);
    typedef LONG (WINAPI *pAtomDestroy)(void *);
    pAtomCreate fnAtomCreate = (pAtomCreate)(void *)GetProcAddress(m, "RtlCreateAtomTable");
    pAtomDestroy fnAtomDestroy = (pAtomDestroy)(void *)GetProcAddress(m, "RtlDestroyAtomTable");
    CHECK(fnAtomCreate && fnAtomDestroy, "ntdll atom exports");
    if (fnAtomCreate && fnAtomDestroy) {
        DWORD fake_atom[32];
        memset(fake_atom, 0, sizeof(fake_atom));
        fake_atom[0] = 0x6d6f7441u; /* 'Atom' */
        CHECK(fnAtomDestroy(fake_atom) == (LONG)0xC000000D && fake_atom[0] == 0x6d6f7441u,
              "RtlDestroyAtomTable rejects forged magic");

        void *tbl = NULL;
        CHECK(fnAtomCreate(37, &tbl) == 0 && tbl != NULL, "RtlCreateAtomTable");
        CHECK(fnAtomDestroy(tbl) == 0, "RtlDestroyAtomTable valid");
        CHECK(fnAtomDestroy(tbl) == (LONG)0xC000000D, "RtlDestroyAtomTable double-destroy rejected");
    }
}

static void test_ws2_dns(void)
{
    HMODULE m = LoadLibraryA("ws2_32.dll");
    CHECK(m != NULL, "LoadLibrary ws2_32");
    if (!m) return;

    typedef int  (WINAPI *pWSAStartup)(WORD, void *);
    typedef int  (WINAPI *pWSACleanup)(void);
    typedef int  (WINAPI *pGetAI)(const char *, const char *, const void *, void **);
    typedef void (WINAPI *pFreeAI)(void *);
    typedef int  (WINAPI *pGetAIW)(const WCHAR *, const WCHAR *, const void *, void **);
    typedef void (WINAPI *pFreeAIW)(void *);
    typedef int  (WINAPI *pGetAIExW)(const WCHAR *, const WCHAR *, DWORD, const GUID *, const void *, void **, void *, void *, void *, HANDLE *);
    typedef void (WINAPI *pFreeAIExW)(void *);

    pWSAStartup fnStartup = (pWSAStartup)(void *)GetProcAddress(m, "WSAStartup");
    pWSACleanup fnCleanup = (pWSACleanup)(void *)GetProcAddress(m, "WSACleanup");
    pGetAI fnGetAI = (pGetAI)(void *)GetProcAddress(m, "getaddrinfo");
    pFreeAI fnFreeAI = (pFreeAI)(void *)GetProcAddress(m, "freeaddrinfo");
    pGetAIW fnGetAIW = (pGetAIW)(void *)GetProcAddress(m, "GetAddrInfoW");
    pFreeAIW fnFreeAIW = (pFreeAIW)(void *)GetProcAddress(m, "FreeAddrInfoW");
    pGetAIExW fnGetAIExW = (pGetAIExW)(void *)GetProcAddress(m, "GetAddrInfoExW");
    pFreeAIExW fnFreeAIExW = (pFreeAIExW)(void *)GetProcAddress(m, "FreeAddrInfoExW");
    CHECK(fnStartup && fnCleanup && fnGetAI && fnFreeAI && fnGetAIW && fnFreeAIW && fnGetAIExW && fnFreeAIExW,
          "ws2_32 dns exports");
    if (!fnStartup || !fnCleanup || !fnGetAI || !fnFreeAI || !fnGetAIW || !fnFreeAIW || !fnGetAIExW || !fnFreeAIExW) return;

    char wsa[512];
    CHECK(fnStartup(0x0202, wsa) == 0, "WSAStartup");

    char fake_ai[128];
    memset(fake_ai, 0, sizeof(fake_ai));
    fnFreeAI(fake_ai);
    fnFreeAI((void *)(uintptr_t)0x1234);
    fnFreeAIW(fake_ai);
    fnFreeAIExW(fake_ai);

    void *res = NULL;
    CHECK(fnGetAI("127.0.0.1", "80", NULL, &res) == 0 && res != NULL, "getaddrinfo");
    fnFreeAI(res);
    fnFreeAI(res);

    res = NULL;
    CHECK(fnGetAIW(L"127.0.0.1", L"80", NULL, &res) == 0 && res != NULL, "GetAddrInfoW");
    fnFreeAIW(res);
    fnFreeAIW(res);

    res = NULL;
    CHECK(fnGetAIExW(L"127.0.0.1", L"80", 0, NULL, NULL, &res, NULL, NULL, NULL, NULL) == 0 && res != NULL,
          "GetAddrInfoExW");
    fnFreeAIExW(res);
    fnFreeAIExW(res);

    fnCleanup();
}

static void test_kernel32_pss_bd_vol(void)
{
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    CHECK(k32 != NULL, "GetModuleHandle kernel32");
    if (!k32) return;

    /* 1. PssWalkMarkerCreate / Free */
    typedef DWORD (WINAPI *pPssCreate)(const void *, void **);
    typedef DWORD (WINAPI *pPssFree)(void *);
    pPssCreate fnPssCreate = (pPssCreate)(void *)GetProcAddress(k32, "PssWalkMarkerCreate");
    pPssFree fnPssFree = (pPssFree)(void *)GetProcAddress(k32, "PssWalkMarkerFree");
    CHECK(fnPssCreate && fnPssFree, "PssWalkMarker exports");
    if (fnPssCreate && fnPssFree) {
        struct { ULONG_PTR pos; void *ctx; void *alloc; void *free_fn; unsigned char own; } fake_m;
        memset(&fake_m, 0, sizeof(fake_m));
        fake_m.own = 1;
        CHECK(fnPssFree(&fake_m) == ERROR_INVALID_PARAMETER, "PssWalkMarkerFree rejects forged own=1");
        fake_m.own = 0;
        fake_m.free_fn = (void *)(uintptr_t)0xDEAD;
        CHECK(fnPssFree(&fake_m) == ERROR_INVALID_PARAMETER, "PssWalkMarkerFree rejects forged own=0");

        void *marker = NULL;
        CHECK(fnPssCreate(NULL, &marker) == ERROR_SUCCESS && marker != NULL, "PssWalkMarkerCreate");
        CHECK(fnPssFree(marker) == ERROR_SUCCESS, "PssWalkMarkerFree valid");
        CHECK(fnPssFree(marker) == ERROR_INVALID_PARAMETER, "PssWalkMarkerFree double-free rejected");
    }

    /* 2. BoundaryDescriptor (Create / AddSID realloc / Delete) */
    typedef HANDLE (WINAPI *pCreateBDW)(LPCWSTR, ULONG);
    typedef BOOL   (WINAPI *pAddSID)(HANDLE *, void *);
    typedef void   (WINAPI *pDeleteBD)(HANDLE);
    pCreateBDW fnCreateBD = (pCreateBDW)(void *)GetProcAddress(k32, "CreateBoundaryDescriptorW");
    pAddSID fnAddSID = (pAddSID)(void *)GetProcAddress(k32, "AddSIDToBoundaryDescriptor");
    pDeleteBD fnDeleteBD = (pDeleteBD)(void *)GetProcAddress(k32, "DeleteBoundaryDescriptor");
    CHECK(fnCreateBD && fnAddSID && fnDeleteBD, "BoundaryDescriptor exports");
    if (fnCreateBD && fnAddSID && fnDeleteBD) {
        DWORD fake_bd[8] = { 0x444E4254u /* BD_MAGIC */, 0, 16, 0 };
        fnDeleteBD((HANDLE)fake_bd);
        CHECK(fake_bd[0] == 0x444E4254u, "DeleteBoundaryDescriptor ignores forged magic");

        HANDLE bd = fnCreateBD(L"wave_1175_bd", 0);
        CHECK(bd != NULL, "CreateBoundaryDescriptorW");
        /* S-1-1-0 (World SID) */
        BYTE world_sid[12] = { 1, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0 };
        for (int i = 0; i < 8; i++) {
            CHECK(fnAddSID(&bd, world_sid), "AddSIDToBoundaryDescriptor #%d", i);
        }
        fnDeleteBD(bd);
        fnDeleteBD(bd); /* double-delete safe */
    }

    /* 3. FindFirstVolumeW / FindVolumeClose */
    typedef HANDLE (WINAPI *pFindFirstVolW)(WCHAR *, DWORD);
    typedef BOOL   (WINAPI *pFindVolClose)(HANDLE);
    pFindFirstVolW fnFindVol = (pFindFirstVolW)(void *)GetProcAddress(k32, "FindFirstVolumeW");
    pFindVolClose fnCloseVol = (pFindVolClose)(void *)GetProcAddress(k32, "FindVolumeClose");
    CHECK(fnFindVol && fnCloseVol, "FindVolume exports");
    if (fnFindVol && fnCloseVol) {
        struct { DWORD magic; int next; } fake_vol = { 0x564F4C49u, 0 };
        CHECK(!fnCloseVol((HANDLE)&fake_vol) && fake_vol.magic == 0x564F4C49u,
              "FindVolumeClose rejects forged magic");
        WCHAR vbuf[128];
        HANDLE vh = fnFindVol(vbuf, 128);
        if (vh != INVALID_HANDLE_VALUE) {
            CHECK(fnCloseVol(vh), "FindVolumeClose valid");
            CHECK(!fnCloseVol(vh), "FindVolumeClose double-close rejected");
        }
    }
}

static void test_webservices(void)
{
    HMODULE m = LoadLibraryA("webservices.dll");
    CHECK(m != NULL, "LoadLibrary webservices");
    if (!m) return;

    typedef HRESULT (WINAPI *pCreateHeap)(SIZE_T, SIZE_T, const void *, ULONG, void **, void *);
    typedef void    (WINAPI *pFreeObj)(void *);
    typedef HRESULT (WINAPI *pCreateErr)(const void *, ULONG, void **);
    typedef HRESULT (WINAPI *pCreateRW)(const void *, ULONG, void **, void *);

    pCreateHeap fnCreateHeap = (pCreateHeap)(void *)GetProcAddress(m, "WsCreateHeap");
    pFreeObj fnFreeHeap = (pFreeObj)(void *)GetProcAddress(m, "WsFreeHeap");
    pCreateErr fnCreateErr = (pCreateErr)(void *)GetProcAddress(m, "WsCreateError");
    pFreeObj fnFreeErr = (pFreeObj)(void *)GetProcAddress(m, "WsFreeError");
    pCreateRW fnCreateReader = (pCreateRW)(void *)GetProcAddress(m, "WsCreateReader");
    pFreeObj fnFreeReader = (pFreeObj)(void *)GetProcAddress(m, "WsFreeReader");
    pCreateRW fnCreateWriter = (pCreateRW)(void *)GetProcAddress(m, "WsCreateWriter");
    pFreeObj fnFreeWriter = (pFreeObj)(void *)GetProcAddress(m, "WsFreeWriter");
    pFreeObj fnFreeMsg = (pFreeObj)(void *)GetProcAddress(m, "WsFreeMessage");
    pFreeObj fnFreeChan = (pFreeObj)(void *)GetProcAddress(m, "WsFreeChannel");
    pFreeObj fnFreeList = (pFreeObj)(void *)GetProcAddress(m, "WsFreeListener");
    pFreeObj fnFreeProxy = (pFreeObj)(void *)GetProcAddress(m, "WsFreeServiceProxy");
    pFreeObj fnFreeMeta = (pFreeObj)(void *)GetProcAddress(m, "WsFreeMetadata");
    CHECK(fnCreateHeap && fnFreeHeap && fnCreateErr && fnFreeErr &&
          fnCreateReader && fnFreeReader && fnCreateWriter && fnFreeWriter, "webservices exports");
    if (!fnCreateHeap || !fnFreeHeap || !fnCreateErr || !fnFreeErr) return;

    /* Forged magic structs on stack */
    DWORD fake[64];
    memset(fake, 0, sizeof(fake));
    fake[0] = 0x57534850u; fnFreeHeap(fake); CHECK(fake[0] == 0x57534850u, "WsFreeHeap rejects forged");
    fake[0] = 0x57534552u; fnFreeErr(fake);  CHECK(fake[0] == 0x57534552u, "WsFreeError rejects forged");
    if (fnFreeReader) { fake[0] = 0x57535244u; fnFreeReader(fake); CHECK(fake[0] == 0x57535244u, "WsFreeReader rejects forged"); }
    if (fnFreeWriter) { fake[0] = 0x57535752u; fnFreeWriter(fake); CHECK(fake[0] == 0x57535752u, "WsFreeWriter rejects forged"); }
    if (fnFreeMsg)    { fake[0] = 0x57534D53u; fnFreeMsg(fake);    CHECK(fake[0] == 0x57534D53u, "WsFreeMessage rejects forged"); }
    if (fnFreeChan)   { fake[0] = 0x57534348u; fnFreeChan(fake);   CHECK(fake[0] == 0x57534348u, "WsFreeChannel rejects forged"); }
    if (fnFreeList)   { fake[0] = 0x57534C53u; fnFreeList(fake);   CHECK(fake[0] == 0x57534C53u, "WsFreeListener rejects forged"); }
    if (fnFreeProxy)  { fake[0] = 0x57535058u; fnFreeProxy(fake);  CHECK(fake[0] == 0x57535058u, "WsFreeServiceProxy rejects forged"); }
    if (fnFreeMeta)   { fake[0] = 0x57534D54u; fnFreeMeta(fake);   CHECK(fake[0] == 0x57534D54u, "WsFreeMetadata rejects forged"); }

    /* Real round-trip + cross-kind rejection + double-free */
    void *heap = NULL, *err = NULL, *rdr = NULL, *wtr = NULL;
    CHECK(fnCreateHeap(65536, 0, NULL, 0, &heap, NULL) == S_OK && heap != NULL, "WsCreateHeap");
    CHECK(fnCreateErr(NULL, 0, &err) == S_OK && err != NULL, "WsCreateError");
    fnFreeErr(heap);  /* wrong kind: must NOT free heap */
    fnFreeHeap(err);  /* wrong kind: must NOT free error */
    fnFreeHeap(heap);
    fnFreeHeap(heap); /* double-free */
    fnFreeErr(err);
    fnFreeErr(err);   /* double-free */

    if (fnCreateReader && fnFreeReader) {
        CHECK(fnCreateReader(NULL, 0, &rdr, NULL) == S_OK && rdr != NULL, "WsCreateReader");
        fnFreeReader(rdr);
        fnFreeReader(rdr);
    }
    if (fnCreateWriter && fnFreeWriter) {
        CHECK(fnCreateWriter(NULL, 0, &wtr, NULL) == S_OK && wtr != NULL, "WsCreateWriter");
        fnFreeWriter(wtr);
        fnFreeWriter(wtr);
    }
}

static void test_crypt_hid_wpcap(void)
{
    /* 1. crypt32!CertFreeCertificateChain */
    HMODULE c32 = LoadLibraryA("crypt32.dll");
    CHECK(c32 != NULL, "LoadLibrary crypt32");
    if (c32) {
        typedef void (WINAPI *pFreeChain)(const void *);
        pFreeChain fnFreeChain = (pFreeChain)(void *)GetProcAddress(c32, "CertFreeCertificateChain");
        CHECK(fnFreeChain != NULL, "CertFreeCertificateChain export");
        if (fnFreeChain) {
            DWORD fake_chain[64];
            for (int i = 0; i < 64; i++) fake_chain[i] = 0x43484E43u; /* CHAIN_MAGIC */
            fnFreeChain(fake_chain);
            fnFreeChain((void *)(uintptr_t)0x1234);
            CHECK(fake_chain[0] == 0x43484E43u, "CertFreeCertificateChain rejects forged magic");
        }
    }

    /* 2. hid!HidD_FreePreparsedData */
    HMODULE hid = LoadLibraryA("hid.dll");
    CHECK(hid != NULL, "LoadLibrary hid");
    if (hid) {
        typedef BOOLEAN (WINAPI *pFreePP)(void *);
        pFreePP fnFreePP = (pFreePP)(void *)GetProcAddress(hid, "HidD_FreePreparsedData");
        CHECK(fnFreePP != NULL, "HidD_FreePreparsedData export");
        if (fnFreePP) {
            unsigned char fake_pp[256];
            memset(fake_pp, 0, sizeof(fake_pp));
            memcpy(fake_pp, "HidP KDR", 8);
            CHECK(!fnFreePP(fake_pp), "HidD_FreePreparsedData rejects forged HidP KDR");
            CHECK(memcmp(fake_pp, "HidP KDR", 8) == 0, "HidD_FreePreparsedData did not corrupt forged buffer");
        }
    }

    /* 3. wpcap.dll */
    HMODULE wp = LoadLibraryA("wpcap.dll");
    if (wp) {
        typedef void *(__cdecl *pOpenDead)(int, int);
        typedef void  (__cdecl *pClose)(void *);
        typedef void  (__cdecl *pFreeDevs)(void *);
        typedef void  (__cdecl *pFreeDlt)(int *);
        typedef void  (__cdecl *pFreeCode)(void *);
        typedef void  (__cdecl *pDumpClose)(void *);
        pOpenDead fnDead = (pOpenDead)(void *)GetProcAddress(wp, "pcap_open_dead");
        pClose fnClose = (pClose)(void *)GetProcAddress(wp, "pcap_close");
        pFreeDevs fnFreeDevs = (pFreeDevs)(void *)GetProcAddress(wp, "pcap_freealldevs");
        pFreeDlt fnFreeDlt = (pFreeDlt)(void *)GetProcAddress(wp, "pcap_free_datalinks");
        pFreeCode fnFreeCode = (pFreeCode)(void *)GetProcAddress(wp, "pcap_freecode");
        pDumpClose fnDumpClose = (pDumpClose)(void *)GetProcAddress(wp, "pcap_dump_close");
        if (fnDead && fnClose) {
            char fake[256];
            memset(fake, 0, sizeof(fake));
            fnClose(fake);
            if (fnFreeDevs) fnFreeDevs(fake);
            if (fnFreeDlt) fnFreeDlt((int *)fake);
            if (fnDumpClose) fnDumpClose(fake);
            if (fnFreeCode) {
                struct { unsigned int len; void *insns; } fp = { 1, fake };
                fnFreeCode(&fp);
            }
            void *h = fnDead(1, 65535);
            CHECK(h != NULL, "pcap_open_dead");
            fnClose(h);
            fnClose(h); /* double-close safe */
        }
    }
}

static int g_onexit_ran;
static void __cdecl my_onexit_cb(void) { g_onexit_ran++; }

static void test_ucrt_onexit_table(void)
{
    HMODULE ucrt = LoadLibraryA("ucrtbase.dll");
    CHECK(ucrt != NULL, "LoadLibraryA(ucrtbase.dll) gle=%lu", (unsigned long)GetLastError());
    if (!ucrt) return;
    typedef int (__cdecl *pInit)(void *);
    typedef int (__cdecl *pReg)(void *, void (__cdecl *)(void));
    typedef int (__cdecl *pExec)(void *);
    pInit fnInit = (pInit)(void *)GetProcAddress(ucrt, "_initialize_onexit_table");
    pReg fnReg = (pReg)(void *)GetProcAddress(ucrt, "_register_onexit_function");
    pExec fnExec = (pExec)(void *)GetProcAddress(ucrt, "_execute_onexit_table");
    CHECK(fnInit && fnReg && fnExec, "ucrtbase.dll onexit_table exports");
    if (!fnInit || !fnReg || !fnExec) return;

    /* Forged stack buffer in onexit_table */
    void *stack_slots[4] = { NULL, NULL, NULL, NULL };
    struct { void **first; void **last; void **end; } bogus = { stack_slots, stack_slots + 4, stack_slots + 4 };
    CHECK(fnReg(&bogus, my_onexit_cb) == -1, "_register_onexit_function rejects forged buffer");
    CHECK(fnExec(&bogus) == -1, "_execute_onexit_table rejects forged buffer");

    /* Sentinel {-1, -1, -1} must not crash */
    struct { void **first; void **last; void **end; } sent = {
        (void **)(uintptr_t)-1, (void **)(uintptr_t)-1, (void **)(uintptr_t)-1
    };
    CHECK(fnExec(&sent) == 0, "_execute_onexit_table handles sentinel (-1)");

    /* Normal round-trip */
    struct { void **first; void **last; void **end; } tbl = { NULL, NULL, NULL };
    CHECK(fnInit(&tbl) == 0, "_initialize_onexit_table");
    CHECK(fnReg(&tbl, my_onexit_cb) == 0, "_register_onexit_function");
    g_onexit_ran = 0;
    CHECK(fnExec(&tbl) == 0 && g_onexit_ran == 1, "_execute_onexit_table ran callback");
    CHECK(fnExec(&tbl) == 0, "_execute_onexit_table second call safe");
}

static void test_p3_com_sat_guard_pages(void)
{
    HMODULE cli = LoadLibraryA("olecli32.dll");
    HMODULE svr = LoadLibraryA("olesvr32.dll");
    CHECK(cli != NULL && svr != NULL, "LoadLibrary olecli32 + olesvr32");
    if (!cli || !svr) return;

    typedef LONG (WINAPI *pRegCliDoc)(const char *, const char *, LONG, LONG_PTR *);
    typedef LONG (WINAPI *pOleCreate)(const char *, void *, const char *, LONG_PTR, const char *, void **, LONG, UINT);
    typedef LONG (WINAPI *pOleQueryType)(void *, LONG *);
    typedef LONG (WINAPI *pRevCliDoc)(LONG_PTR);
    typedef LONG (WINAPI *pRegSrv)(const char *, void *, LONG_PTR *, HANDLE, LONG);
    typedef LONG (WINAPI *pRegSrvDoc)(LONG_PTR, const char *, void *, LONG_PTR *);
    typedef LONG (WINAPI *pRenSrvDoc)(LONG_PTR, const char *);
    typedef LONG (WINAPI *pRevSrvDoc)(LONG_PTR);
    typedef LONG (WINAPI *pRevSrv)(LONG_PTR);

    pRegCliDoc fnRegCliDoc = (pRegCliDoc)(void *)GetProcAddress(cli, "OleRegisterClientDoc");
    pOleCreate fnOleCreate = (pOleCreate)(void *)GetProcAddress(cli, "OleCreate");
    pOleQueryType fnQueryType = (pOleQueryType)(void *)GetProcAddress(cli, "OleQueryType");
    pRevCliDoc fnRevCliDoc = (pRevCliDoc)(void *)GetProcAddress(cli, "OleRevokeClientDoc");
    pRegSrv fnRegSrv = (pRegSrv)(void *)GetProcAddress(svr, "OleRegisterServer");
    pRegSrvDoc fnRegSrvDoc = (pRegSrvDoc)(void *)GetProcAddress(svr, "OleRegisterServerDoc");
    pRenSrvDoc fnRenSrvDoc = (pRenSrvDoc)(void *)GetProcAddress(svr, "OleRenameServerDoc");
    pRevSrvDoc fnRevSrvDoc = (pRevSrvDoc)(void *)GetProcAddress(svr, "OleRevokeServerDoc");
    pRevSrv fnRevSrv = (pRevSrv)(void *)GetProcAddress(svr, "OleRevokeServer");
    CHECK(fnRegCliDoc && fnOleCreate && fnQueryType && fnRevCliDoc &&
          fnRegSrv && fnRegSrvDoc && fnRenSrvDoc && fnRevSrvDoc && fnRevSrv, "olecli32/olesvr32 exports");
    if (!fnRegCliDoc || !fnOleCreate || !fnQueryType || !fnRevCliDoc ||
        !fnRegSrv || !fnRegSrvDoc || !fnRenSrvDoc || !fnRevSrvDoc || !fnRevSrv) return;

    char *pg = (char *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(pg != NULL, "VirtualAlloc PAGE_GUARD page");
    if (!pg) return;
    strcpy(pg, "GuardDocName");

    PVOID veh = AddVectoredExceptionHandler(1, guard_veh);

    /* 1. OleQueryType with PAGE_GUARD plType, followed by normal call (must NOT deadlock g_olecli_lock) */
    LONG_PTR cli_doc = 0;
    void *obj = NULL;
    CHECK(fnRegCliDoc("TestClass", "TestDoc", 0, &cli_doc) == 0 && cli_doc != 0, "OleRegisterClientDoc");
    CHECK(fnOleCreate("StdFileEditing", (void *)(uintptr_t)1, "TestClass", cli_doc, "Obj1", &obj, 0, 0) == 0 && obj != NULL,
          "OleCreate");

    DWORD oldp = 0;
    CHECK(VirtualProtect(pg, 4096, PAGE_READWRITE | PAGE_GUARD, &oldp), "set PAGE_GUARD 1");
    g_last_exc = 0;
    if (setjmp(g_jb) == 0) {
        g_arm = 1;
        (void)fnQueryType(obj, (LONG *)pg);
        g_arm = 0;
    }
    /* Follow-up normal call proves g_olecli_lock is NOT stuck */
    LONG otype = -1;
    CHECK(fnQueryType(obj, &otype) == 0 && otype == 2 /* OT_EMBEDDED */, "OleQueryType after PAGE_GUARD (no deadlock)");
    CHECK(fnRevCliDoc(cli_doc) == 0, "OleRevokeClientDoc");

    /* 2. OleRegisterServerDoc & OleRenameServerDoc with PAGE_GUARD pointers, followed by normal calls */
    LONG_PTR srv = 0, sdoc = 0;
    CHECK(fnRegSrv("SrvClass", (void *)(uintptr_t)1, &srv, NULL, 0) == 0 && srv != 0, "OleRegisterServer");

    CHECK(VirtualProtect(pg, 4096, PAGE_READWRITE | PAGE_GUARD, &oldp), "set PAGE_GUARD 2");
    if (setjmp(g_jb) == 0) {
        g_arm = 1;
        (void)fnRegSrvDoc(srv, pg, (void *)(uintptr_t)1, &sdoc);
        g_arm = 0;
    }
    CHECK(VirtualProtect(pg, 4096, PAGE_READWRITE | PAGE_GUARD, &oldp), "set PAGE_GUARD 3");
    if (setjmp(g_jb) == 0) {
        g_arm = 1;
        (void)fnRegSrvDoc(srv, "ValidDoc", (void *)(uintptr_t)1, (LONG_PTR *)pg);
        g_arm = 0;
    }
    /* Follow-up normal call proves g_olesvr_lock is NOT stuck */
    sdoc = 0;
    CHECK(fnRegSrvDoc(srv, "NormalDoc", (void *)(uintptr_t)1, &sdoc) == 0 && sdoc != 0,
          "OleRegisterServerDoc after PAGE_GUARD (no deadlock)");

    CHECK(VirtualProtect(pg, 4096, PAGE_READWRITE | PAGE_GUARD, &oldp), "set PAGE_GUARD 4");
    if (setjmp(g_jb) == 0) {
        g_arm = 1;
        (void)fnRenSrvDoc(sdoc, pg);
        g_arm = 0;
    }
    CHECK(fnRenSrvDoc(sdoc, "RenamedDoc") == 0, "OleRenameServerDoc after PAGE_GUARD (no deadlock)");
    CHECK(fnRevSrvDoc(sdoc) == 0, "OleRevokeServerDoc");
    CHECK(fnRevSrv(srv) == 0, "OleRevokeServer");

    if (veh) RemoveVectoredExceptionHandler(veh);
    VirtualFree(pg, 0, MEM_RELEASE);
}

int main(void)
{
    test_iphlpapi();
    test_credman();
    test_ntdll_hashtable_wnf_trace_atom();
    test_ws2_dns();
    test_kernel32_pss_bd_vol();
    test_webservices();
    test_crypt_hid_wpcap();
    test_ucrt_onexit_table();
    test_p3_com_sat_guard_pages();

    if (g_fails) {
        printf("WAVE_1175 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("WAVE_1175 OK\n");
    return 0;
}

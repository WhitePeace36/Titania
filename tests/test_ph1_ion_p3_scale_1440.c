#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <windns.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static int g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

/* =========================================================================
 * 1. Sharded file_map: concurrent CreateFileMapping + CreateFile share checks
 * ========================================================================= */

#define FM_NUM_FILES 32
#define FM_NUM_THREADS 8
#define FM_ITERS 80

static WCHAR g_fm_paths[FM_NUM_FILES][MAX_PATH];
static volatile LONG g_fm_err = 0;

static DWORD WINAPI fm_worker(LPVOID arg)
{
    int tid = (int)(INT_PTR)arg;
    for (int it = 0; it < FM_ITERS; it++) {
        int idx = (tid * 7 + it * 3) % FM_NUM_FILES;
        /* Even files have an active PAGE_READWRITE section held by main thread:
         * - CreateFile WITHOUT FILE_SHARE_WRITE must fail with ERROR_SHARING_VIOLATION.
         * - CreateFile WITH FILE_SHARE_READ | FILE_SHARE_WRITE must succeed.
         * Odd files have an active PAGE_READONLY section held by main thread:
         * - CreateFile WITH FILE_SHARE_READ (no FILE_SHARE_WRITE) must succeed. */
        if ((idx & 1) == 0) {
            HANDLE hNoW = CreateFileW(g_fm_paths[idx], GENERIC_READ, FILE_SHARE_READ,
                                      NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
            if (hNoW != INVALID_HANDLE_VALUE) {
                CloseHandle(hNoW);
                InterlockedIncrement(&g_fm_err);
            } else if (GetLastError() != ERROR_SHARING_VIOLATION) {
                InterlockedIncrement(&g_fm_err);
            }
            HANDLE hOk = CreateFileW(g_fm_paths[idx], GENERIC_READ,
                                     FILE_SHARE_READ | FILE_SHARE_WRITE,
                                     NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
            if (hOk == INVALID_HANDLE_VALUE) {
                InterlockedIncrement(&g_fm_err);
            } else {
                HANDLE hMap = CreateFileMappingW(hOk, NULL, PAGE_READONLY, 0, 4096, NULL);
                if (!hMap) {
                    InterlockedIncrement(&g_fm_err);
                } else {
                    void *p = MapViewOfFile(hMap, FILE_MAP_READ, 0, 0, 4096);
                    if (!p) InterlockedIncrement(&g_fm_err);
                    else UnmapViewOfFile(p);
                    CloseHandle(hMap);
                }
                CloseHandle(hOk);
            }
        } else {
            HANDLE hRo = CreateFileW(g_fm_paths[idx], GENERIC_READ, FILE_SHARE_READ,
                                     NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
            if (hRo == INVALID_HANDLE_VALUE) {
                InterlockedIncrement(&g_fm_err);
            } else {
                HANDLE hMap = CreateFileMappingW(hRo, NULL, PAGE_READONLY, 0, 4096, NULL);
                if (!hMap) {
                    InterlockedIncrement(&g_fm_err);
                } else {
                    void *p = MapViewOfFile(hMap, FILE_MAP_READ, 0, 0, 4096);
                    if (!p) InterlockedIncrement(&g_fm_err);
                    else UnmapViewOfFile(p);
                    CloseHandle(hMap);
                }
                CloseHandle(hRo);
            }
        }
    }
    return 0;
}

static void test_file_map_sharding(void)
{
    WCHAR tmp[MAX_PATH];
    DWORD n = GetTempPathW(MAX_PATH, tmp);
    CHECK(n > 0 && n < MAX_PATH - 64, "GetTempPathW");
    DWORD pid = GetCurrentProcessId();

    HANDLE maps[FM_NUM_FILES];
    memset(maps, 0, sizeof(maps));

    BYTE page[4096];
    memset(page, 0x5A, sizeof(page));

    for (int i = 0; i < FM_NUM_FILES; i++) {
        swprintf(g_fm_paths[i], MAX_PATH, L"%sph1_fm_%lu_%02d.bin", tmp, (unsigned long)pid, i);
        HANDLE hf = CreateFileW(g_fm_paths[i], GENERIC_READ | GENERIC_WRITE,
                                FILE_SHARE_READ | FILE_SHARE_WRITE,
                                NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        CHECK(hf != INVALID_HANDLE_VALUE, "create fm file %d", i);
        if (hf == INVALID_HANDLE_VALUE) continue;
        DWORD wr = 0;
        CHECK(WriteFile(hf, page, sizeof(page), &wr, NULL) && wr == sizeof(page), "write fm file %d", i);
        DWORD prot = ((i & 1) == 0) ? PAGE_READWRITE : PAGE_READONLY;
        maps[i] = CreateFileMappingW(hf, NULL, prot, 0, sizeof(page), NULL);
        CHECK(maps[i] != NULL, "CreateFileMappingW %d", i);
        /* Close file handle so only file_map section tracking enforces share checks. */
        CloseHandle(hf);
    }

    /* Verify single-threaded share checks across all 32 files (spanning all 16 shards). */
    for (int i = 0; i < FM_NUM_FILES; i++) {
        HANDLE h = CreateFileW(g_fm_paths[i], GENERIC_READ, FILE_SHARE_READ,
                               NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        if ((i & 1) == 0) {
            CHECK(h == INVALID_HANDLE_VALUE && GetLastError() == ERROR_SHARING_VIOLATION,
                  "RW mapping file %d rejects no-SHARE_WRITE (h=%p err=%lu)", i, h, (unsigned long)GetLastError());
            if (h != INVALID_HANDLE_VALUE) CloseHandle(h);
        } else {
            CHECK(h != INVALID_HANDLE_VALUE, "RO mapping file %d allows SHARE_READ", i);
            if (h != INVALID_HANDLE_VALUE) CloseHandle(h);
        }
    }

    /* Concurrent share-check & mapping churn across distinct files. */
    HANDLE threads[FM_NUM_THREADS];
    for (int t = 0; t < FM_NUM_THREADS; t++) {
        threads[t] = CreateThread(NULL, 0, fm_worker, (LPVOID)(INT_PTR)t, 0, NULL);
        CHECK(threads[t] != NULL, "CreateThread fm_worker %d", t);
    }
    WaitForMultipleObjects(FM_NUM_THREADS, threads, TRUE, 30000);
    for (int t = 0; t < FM_NUM_THREADS; t++) {
        if (threads[t]) CloseHandle(threads[t]);
    }
    CHECK(g_fm_err == 0, "concurrent file_map worker errors=%ld", (long)g_fm_err);

    /* Close all mappings and verify exclusive open (share=0) now succeeds on every file. */
    for (int i = 0; i < FM_NUM_FILES; i++) {
        if (maps[i]) CloseHandle(maps[i]);
    }
    for (int i = 0; i < FM_NUM_FILES; i++) {
        HANDLE h = CreateFileW(g_fm_paths[i], GENERIC_READ | GENERIC_WRITE, 0,
                               NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        CHECK(h != INVALID_HANDLE_VALUE, "post-untrack exclusive open file %d err=%lu",
              i, (unsigned long)GetLastError());
        if (h != INVALID_HANDLE_VALUE) CloseHandle(h);
        DeleteFileW(g_fm_paths[i]);
    }
}

/* =========================================================================
 * 2. Registry EnumCache: 8-way LRU + interleaved RegSetValueEx/RegEnumValue
 *    ordering across >2 keys + multi-append + overwrite + delete + RegEnumKey
 * ========================================================================= */

#define REG_NUM_KEYS 12
#define REG_INTERLEAVED_ROUNDS 20
#define REG_BATCH_APPEND 5

static void make_val_name(WCHAR *buf, size_t cap, int seq_idx)
{
    /* Deliberately non-alphabetical prefixes so seq order != alphabetical order. */
    static const WCHAR prefixes[] = L"zamnbvcxzlqwkjhgfdsapoiuytre";
    WCHAR p = prefixes[seq_idx % 28];
    swprintf(buf, cap, L"%c_val_%03d", p, seq_idx);
}

static void verify_key_values(HKEY hk, const int *expected_ids, int count, int kidx, const char *phase)
{
    for (int i = 0; i < count; i++) {
        WCHAR name[64];
        DWORD nlen = 64, type = 0, val = 0, vlen = sizeof(val);
        LONG r = RegEnumValueW(hk, (DWORD)i, name, &nlen, NULL, &type, (BYTE *)&val, &vlen);
        WCHAR want[64];
        make_val_name(want, 64, expected_ids[i]);
        CHECK(r == ERROR_SUCCESS, "RegEnumValueW %s key=%d idx=%d r=%ld", phase, kidx, i, (long)r);
        if (r == ERROR_SUCCESS) {
            CHECK(wcscmp(name, want) == 0, "RegEnumValueW %s key=%d idx=%d got='%ls' want='%ls'",
                  phase, kidx, i, name, want);
            DWORD want_val = (DWORD)(kidx * 10000 + expected_ids[i]);
            if (expected_ids[i] == 3 && strcmp(phase, "interleaved") != 0)
                want_val += 77777; /* overwritten value check */
            CHECK(type == REG_DWORD && val == want_val,
                  "RegEnumValueW %s key=%d idx=%d val=%lu want=%lu",
                  phase, kidx, i, (unsigned long)val, (unsigned long)want_val);
        }
    }
    WCHAR extra[64];
    DWORD elen = 64;
    CHECK(RegEnumValueW(hk, (DWORD)count, extra, &elen, NULL, NULL, NULL, NULL) == ERROR_NO_MORE_ITEMS,
          "RegEnumValueW %s key=%d end count=%d", phase, kidx, count);
}

static void test_registry_enum_cache(void)
{
    WCHAR root_path[128];
    swprintf(root_path, 128, L"Software\\TitaniaPh1IonP3_%lu", (unsigned long)GetCurrentProcessId());
    HKEY hRoot = NULL;
    LONG r = RegCreateKeyExW(HKEY_CURRENT_USER, root_path, 0, NULL, REG_OPTION_VOLATILE,
                             KEY_ALL_ACCESS, NULL, &hRoot, NULL);
    CHECK(r == ERROR_SUCCESS && hRoot != NULL, "RegCreateKeyExW root r=%ld", (long)r);
    if (!hRoot) return;

    HKEY keys[REG_NUM_KEYS];
    memset(keys, 0, sizeof(keys));
    for (int k = 0; k < REG_NUM_KEYS; k++) {
        WCHAR sub[32];
        swprintf(sub, 32, L"Key_%02d", k);
        r = RegCreateKeyExW(hRoot, sub, 0, NULL, REG_OPTION_VOLATILE,
                            KEY_ALL_ACCESS, NULL, &keys[k], NULL);
        CHECK(r == ERROR_SUCCESS && keys[k] != NULL, "RegCreateKeyExW sub %d", k);
    }

    int expected[REG_INTERLEAVED_ROUNDS + REG_BATCH_APPEND + 2];
    /* Phase A: interleaved single RegSetValueExW + RegEnumValueW across all 12 keys (>2 ways). */
    for (int round = 0; round < REG_INTERLEAVED_ROUNDS; round++) {
        expected[round] = round;
        WCHAR vname[64];
        make_val_name(vname, 64, round);
        for (int k = 0; k < REG_NUM_KEYS; k++) {
            DWORD val = (DWORD)(k * 10000 + round);
            r = RegSetValueExW(keys[k], vname, 0, REG_DWORD, (const BYTE *)&val, sizeof(val));
            CHECK(r == ERROR_SUCCESS, "RegSetValueExW interleaved k=%d round=%d", k, round);
            verify_key_values(keys[k], expected, round + 1, k, "interleaved");
        }
    }

    /* Phase B: overwrite existing value index 3 with upper-cased name: must preserve slot & original casing. */
    {
        WCHAR vname[64];
        make_val_name(vname, 64, 3);
        vname[0] = (WCHAR)(vname[0] - L'a' + L'A');
        for (int k = 0; k < REG_NUM_KEYS; k++) {
            DWORD val = (DWORD)(k * 10000 + 3 + 77777);
            r = RegSetValueExW(keys[k], vname, 0, REG_DWORD, (const BYTE *)&val, sizeof(val));
            CHECK(r == ERROR_SUCCESS, "RegSetValueExW overwrite k=%d", k);
            verify_key_values(keys[k], expected, REG_INTERLEAVED_ROUNDS, k, "overwrite");
        }
    }

    /* Phase C: multi-append batch (5 new values before enumerating) -> append_base_gen path. */
    int total = REG_INTERLEAVED_ROUNDS;
    for (int b = 0; b < REG_BATCH_APPEND; b++) {
        int id = REG_INTERLEAVED_ROUNDS + b;
        expected[total++] = id;
        WCHAR vname[64];
        make_val_name(vname, 64, id);
        for (int k = 0; k < REG_NUM_KEYS; k++) {
            DWORD val = (DWORD)(k * 10000 + id);
            r = RegSetValueExW(keys[k], vname, 0, REG_DWORD, (const BYTE *)&val, sizeof(val));
            CHECK(r == ERROR_SUCCESS, "RegSetValueExW batch k=%d b=%d", k, b);
        }
    }
    for (int k = 0; k < REG_NUM_KEYS; k++)
        verify_key_values(keys[k], expected, total, k, "batch");

    /* Phase D: delete middle entry (index 5), enumerate, then append one more, then delete index 0. */
    {
        WCHAR del5[64];
        make_val_name(del5, 64, expected[5]);
        for (int i = 5; i + 1 < total; i++) expected[i] = expected[i + 1];
        total--;
        for (int k = 0; k < REG_NUM_KEYS; k++) {
            CHECK(RegDeleteValueW(keys[k], del5) == ERROR_SUCCESS, "RegDeleteValueW idx 5 k=%d", k);
            verify_key_values(keys[k], expected, total, k, "after_del5");
        }

        int tail_id = REG_INTERLEAVED_ROUNDS + REG_BATCH_APPEND;
        expected[total++] = tail_id;
        WCHAR tail_name[64];
        make_val_name(tail_name, 64, tail_id);
        for (int k = 0; k < REG_NUM_KEYS; k++) {
            DWORD val = (DWORD)(k * 10000 + tail_id);
            CHECK(RegSetValueExW(keys[k], tail_name, 0, REG_DWORD, (const BYTE *)&val, sizeof(val)) == ERROR_SUCCESS,
                  "RegSetValueExW after_del k=%d", k);
            verify_key_values(keys[k], expected, total, k, "after_del_append");
        }

        WCHAR del0[64];
        make_val_name(del0, 64, expected[0]);
        for (int i = 0; i + 1 < total; i++) expected[i] = expected[i + 1];
        total--;
        for (int k = 0; k < REG_NUM_KEYS; k++) {
            CHECK(RegDeleteValueW(keys[k], del0) == ERROR_SUCCESS, "RegDeleteValueW idx 0 k=%d", k);
            verify_key_values(keys[k], expected, total, k, "after_del0");
        }
    }

    /* Phase E: RegEnumKeyExW alphabetical ordering across 4 parent keys with >2 ways. */
    {
        static const WCHAR *create_order[6] = { L"delta", L"alpha", L"charlie", L"bravo", L"echo", L"foxtrot" };
        static const WCHAR *sorted_all[6]   = { L"alpha", L"bravo", L"charlie", L"delta", L"echo", L"foxtrot" };
        static const WCHAR *sorted_del[5]   = { L"alpha", L"bravo", L"delta", L"echo", L"foxtrot" };
        for (int k = 0; k < 4; k++) {
            for (int s = 0; s < 6; s++) {
                HKEY hk = NULL;
                CHECK(RegCreateKeyExW(keys[k], create_order[s], 0, NULL, REG_OPTION_VOLATILE,
                                      KEY_ALL_ACCESS, NULL, &hk, NULL) == ERROR_SUCCESS && hk != NULL,
                      "create subkey k=%d s=%d", k, s);
                if (hk) RegCloseKey(hk);
            }
        }
        for (int round = 0; round < 3; round++) {
            for (int k = 0; k < 4; k++) {
                for (int s = 0; s < 6; s++) {
                    WCHAR nm[64];
                    DWORD nlen = 64;
                    CHECK(RegEnumKeyExW(keys[k], (DWORD)s, nm, &nlen, NULL, NULL, NULL, NULL) == ERROR_SUCCESS &&
                          _wcsicmp(nm, sorted_all[s]) == 0,
                          "RegEnumKeyExW k=%d s=%d got='%ls' want='%ls'", k, s, nm, sorted_all[s]);
                }
            }
        }
        for (int k = 0; k < 4; k++) {
            CHECK(RegDeleteKeyW(keys[k], L"charlie") == ERROR_SUCCESS, "RegDeleteKeyW charlie k=%d", k);
            for (int s = 0; s < 5; s++) {
                WCHAR nm[64];
                DWORD nlen = 64;
                CHECK(RegEnumKeyExW(keys[k], (DWORD)s, nm, &nlen, NULL, NULL, NULL, NULL) == ERROR_SUCCESS &&
                      _wcsicmp(nm, sorted_del[s]) == 0,
                      "RegEnumKeyExW post-del k=%d s=%d got='%ls' want='%ls'", k, s, nm, sorted_del[s]);
            }
        }
    }

    for (int k = 0; k < REG_NUM_KEYS; k++) {
        if (keys[k]) RegCloseKey(keys[k]);
    }
    RegDeleteTreeW(hRoot, NULL);
    RegCloseKey(hRoot);
    RegDeleteKeyW(HKEY_CURRENT_USER, root_path);
}

/* =========================================================================
 * 3. mDNS sd_remote_cache: hash-index lookup, update, TTL=0 goodbye & expiry
 * ========================================================================= */

typedef struct {
    LPWSTR pszInstanceName;
    LPWSTR pszHostName;
    DWORD *ip4Address;
    BYTE  *ip6Address;
    WORD   wPort;
    WORD   wPriority;
    WORD   wWeight;
    DWORD  dwPropertyCount;
    LPWSTR *keys;
    LPWSTR *values;
    DWORD  dwInterfaceIndex;
} DNS_SVC_INST_;

typedef struct {
    PVOID reserved;
} DNS_SVC_CANCEL_;

typedef VOID (WINAPI *pfn_BrowseCb)(DWORD Status, PVOID pQueryContext, PDNS_RECORDW pDnsRecord);
typedef VOID (WINAPI *pfn_ResolveCb)(DWORD Status, PVOID pQueryContext, DNS_SVC_INST_ *pInstance);

typedef struct {
    ULONG Version;
    ULONG InterfaceIndex;
    PCWSTR QueryName;
    union {
        pfn_BrowseCb pBrowseCallback;
        PVOID pBrowseCallbackV2;
    };
    PVOID pQueryContext;
} DNS_SVC_BROWSE_REQ_;

typedef struct {
    ULONG Version;
    ULONG InterfaceIndex;
    PWSTR QueryName;
    pfn_ResolveCb pResolveCompletionCallback;
    PVOID pQueryContext;
} DNS_SVC_RESOLVE_REQ_;

typedef DNS_STATUS (WINAPI *pfn_Browse)(const DNS_SVC_BROWSE_REQ_ *, DNS_SVC_CANCEL_ *);
typedef DNS_STATUS (WINAPI *pfn_BrowseCancel)(DNS_SVC_CANCEL_ *);
typedef DNS_STATUS (WINAPI *pfn_Resolve)(const DNS_SVC_RESOLVE_REQ_ *, DNS_SVC_CANCEL_ *);
typedef VOID       (WINAPI *pfn_FreeInst)(DNS_SVC_INST_ *);
typedef DNS_STATUS (WINAPI *pfn_DnsQueryW)(PCWSTR, WORD, DWORD, PVOID, PDNS_RECORDW *, PVOID *);
typedef VOID       (WINAPI *pfn_DnsFree)(PVOID, DNS_FREE_TYPE);

static pfn_DnsFree g_dns_free = NULL;
static pfn_FreeInst g_svc_free = NULL;

typedef struct {
    HANDLE ev;
    WCHAR wait_target[128];
} mdns_browse_wait;

static VOID WINAPI on_mdns_browse(DWORD status, PVOID ctx, PDNS_RECORDW recs)
{
    mdns_browse_wait *w = (mdns_browse_wait *)ctx;
    if (status == 0 && w) {
        for (PDNS_RECORDW r = recs; r; r = r->pNext) {
            if (r->wType == DNS_TYPE_PTR && r->Data.PTR.pNameHost) {
                if (w->wait_target[0] && _wcsicmp(r->Data.PTR.pNameHost, w->wait_target) == 0)
                    SetEvent(w->ev);
            }
        }
    }
    if (recs && g_dns_free) g_dns_free(recs, DnsFreeRecordList);
}

typedef struct {
    HANDLE ev;
    DWORD status;
    WORD port;
    DWORD ip4;
    DWORD prop_cnt;
    WCHAR host[128];
    WCHAR prop0_val[64];
} mdns_resolve_wait;

static VOID WINAPI on_mdns_resolve(DWORD status, PVOID ctx, DNS_SVC_INST_ *inst)
{
    mdns_resolve_wait *r = (mdns_resolve_wait *)ctx;
    r->status = status;
    if (inst) {
        r->port = inst->wPort;
        r->ip4 = inst->ip4Address ? *inst->ip4Address : 0;
        r->prop_cnt = inst->dwPropertyCount;
        if (inst->pszHostName) {
            wcsncpy(r->host, inst->pszHostName, 127);
            r->host[127] = 0;
        }
        if (inst->dwPropertyCount > 0 && inst->values && inst->values[0]) {
            wcsncpy(r->prop0_val, inst->values[0], 63);
            r->prop0_val[63] = 0;
        }
        if (g_svc_free) g_svc_free(inst);
    }
    SetEvent(r->ev);
}

static size_t put_dns_label(BYTE *buf, size_t p, const char *lbl)
{
    size_t n = strlen(lbl);
    buf[p++] = (BYTE)n;
    memcpy(buf + p, lbl, n);
    return p + n;
}

static void put_be32(BYTE *buf, size_t p, DWORD v)
{
    buf[p]     = (BYTE)((v >> 24) & 0xFF);
    buf[p + 1] = (BYTE)((v >> 16) & 0xFF);
    buf[p + 2] = (BYTE)((v >> 8) & 0xFF);
    buf[p + 3] = (BYTE)(v & 0xFF);
}

static size_t build_mdns_resp(BYTE *pkt, const char *inst, const char *svc, const char *proto,
                              const char *host, WORD port, DWORD ip4_net, DWORD ttl, const char *txt)
{
    memset(pkt, 0, 12);
    pkt[2] = 0x84; /* QR=1, AA=1 */
    pkt[7] = 4;    /* ANCOUNT = 4 (PTR + SRV + TXT + A) */
    size_t p = 12;

    /* 1. PTR: <svc>.<proto>.local -> <inst>.<svc>.<proto>.local */
    size_t off_svc = p;
    p = put_dns_label(pkt, p, svc);
    p = put_dns_label(pkt, p, proto);
    p = put_dns_label(pkt, p, "local");
    pkt[p++] = 0;
    pkt[p++] = 0; pkt[p++] = 12; /* PTR */
    pkt[p++] = 0; pkt[p++] = 1;  /* IN */
    put_be32(pkt, p, ttl); p += 4;
    size_t rdlen_pos = p; p += 2;
    size_t off_inst = p;
    p = put_dns_label(pkt, p, inst);
    pkt[p++] = (BYTE)(0xC0 | ((off_svc >> 8) & 0x3F));
    pkt[p++] = (BYTE)(off_svc & 0xFF);
    WORD rdl = (WORD)(p - rdlen_pos - 2);
    pkt[rdlen_pos] = (BYTE)(rdl >> 8);
    pkt[rdlen_pos + 1] = (BYTE)(rdl & 0xFF);

    /* 2. SRV: <ptr to inst> -> <host>.local:port */
    pkt[p++] = (BYTE)(0xC0 | ((off_inst >> 8) & 0x3F));
    pkt[p++] = (BYTE)(off_inst & 0xFF);
    pkt[p++] = 0; pkt[p++] = 33; /* SRV */
    pkt[p++] = 0x80; pkt[p++] = 1;
    put_be32(pkt, p, ttl); p += 4;
    rdlen_pos = p; p += 2;
    pkt[p++] = 0; pkt[p++] = 0; /* prio */
    pkt[p++] = 0; pkt[p++] = 0; /* weight */
    pkt[p++] = (BYTE)(port >> 8);
    pkt[p++] = (BYTE)(port & 0xFF);
    size_t off_host = p;
    p = put_dns_label(pkt, p, host);
    p = put_dns_label(pkt, p, "local");
    pkt[p++] = 0;
    rdl = (WORD)(p - rdlen_pos - 2);
    pkt[rdlen_pos] = (BYTE)(rdl >> 8);
    pkt[rdlen_pos + 1] = (BYTE)(rdl & 0xFF);

    /* 3. TXT: <ptr to inst> -> txt */
    pkt[p++] = (BYTE)(0xC0 | ((off_inst >> 8) & 0x3F));
    pkt[p++] = (BYTE)(off_inst & 0xFF);
    pkt[p++] = 0; pkt[p++] = 16; /* TXT */
    pkt[p++] = 0x80; pkt[p++] = 1;
    put_be32(pkt, p, ttl); p += 4;
    size_t tlen = strlen(txt);
    WORD trdl = (WORD)(1 + tlen);
    pkt[p++] = (BYTE)(trdl >> 8);
    pkt[p++] = (BYTE)(trdl & 0xFF);
    p = put_dns_label(pkt, p, txt);

    /* 4. A: <ptr to host> -> ip4_net */
    pkt[p++] = (BYTE)(0xC0 | ((off_host >> 8) & 0x3F));
    pkt[p++] = (BYTE)(off_host & 0xFF);
    pkt[p++] = 0; pkt[p++] = 1; /* A */
    pkt[p++] = 0x80; pkt[p++] = 1;
    put_be32(pkt, p, ttl); p += 4;
    pkt[p++] = 0; pkt[p++] = 4;
    memcpy(pkt + p, &ip4_net, 4);
    p += 4;
    return p;
}

static void resolve_and_check(pfn_Resolve pResolve, const WCHAR *qname, WORD want_port,
                              DWORD want_ip, const WCHAR *want_host, const WCHAR *want_val,
                              const char *tag)
{
    mdns_resolve_wait rctx;
    memset(&rctx, 0, sizeof(rctx));
    rctx.ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    DNS_SVC_RESOLVE_REQ_ rreq;
    memset(&rreq, 0, sizeof(rreq));
    DNS_SVC_CANCEL_ rcan;
    memset(&rcan, 0, sizeof(rcan));
    rreq.Version = 1;
    rreq.QueryName = (PWSTR)qname;
    rreq.pResolveCompletionCallback = on_mdns_resolve;
    rreq.pQueryContext = &rctx;
    CHECK(pResolve(&rreq, &rcan) == DNS_REQUEST_PENDING, "%s DnsServiceResolve pending", tag);
    CHECK(WaitForSingleObject(rctx.ev, 3000) == WAIT_OBJECT_0, "%s DnsServiceResolve wait", tag);
    CHECK(rctx.status == 0 && rctx.port == want_port && rctx.ip4 == want_ip,
          "%s resolve status=%lu port=%u(want %u) ip=0x%08lx(want 0x%08lx)",
          tag, (unsigned long)rctx.status, (unsigned)rctx.port, (unsigned)want_port,
          (unsigned long)rctx.ip4, (unsigned long)want_ip);
    CHECK(_wcsicmp(rctx.host, want_host) == 0, "%s host got='%ls' want='%ls'", tag, rctx.host, want_host);
    if (want_val)
        CHECK(_wcsicmp(rctx.prop0_val, want_val) == 0, "%s prop got='%ls' want='%ls'", tag, rctx.prop0_val, want_val);
    CloseHandle(rctx.ev);
}

static void test_mdns_remote_cache(void)
{
    WSADATA wsa;
    CHECK(WSAStartup(MAKEWORD(2, 2), &wsa) == 0, "WSAStartup");

    HMODULE hDns = LoadLibraryA("dnsapi.dll");
    CHECK(hDns != NULL, "LoadLibrary(dnsapi.dll)");
    if (!hDns) return;

    pfn_Browse pBrowse = (pfn_Browse)GetProcAddress(hDns, "DnsServiceBrowse");
    pfn_BrowseCancel pBrowseCan = (pfn_BrowseCancel)GetProcAddress(hDns, "DnsServiceBrowseCancel");
    pfn_Resolve pResolve = (pfn_Resolve)GetProcAddress(hDns, "DnsServiceResolve");
    g_svc_free = (pfn_FreeInst)GetProcAddress(hDns, "DnsServiceFreeInstance");
    pfn_DnsQueryW pQueryW = (pfn_DnsQueryW)GetProcAddress(hDns, "DnsQuery_W");
    g_dns_free = (pfn_DnsFree)GetProcAddress(hDns, "DnsFree");
    CHECK(pBrowse && pBrowseCan && pResolve && g_svc_free && pQueryW && g_dns_free, "dnsapi exports");

    /* Pick a free loopback UDP port for mDNS test mode. */
    SOCKET probe = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    struct sockaddr_in bind_sa;
    memset(&bind_sa, 0, sizeof(bind_sa));
    bind_sa.sin_family = AF_INET;
    bind_sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    bind_sa.sin_port = 0;
    CHECK(probe != INVALID_SOCKET && bind(probe, (struct sockaddr *)&bind_sa, sizeof(bind_sa)) == 0, "probe bind");
    int salen = (int)sizeof(bind_sa);
    getsockname(probe, (struct sockaddr *)&bind_sa, &salen);
    WORD mdns_port = ntohs(bind_sa.sin_port);
    closesocket(probe);

    char port_str[16];
    snprintf(port_str, sizeof(port_str), "%u", (unsigned)mdns_port);
    SetEnvironmentVariableA("TITANIA_TEST_MDNS_PORT", port_str);

    mdns_browse_wait bctx;
    memset(&bctx, 0, sizeof(bctx));
    bctx.ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    wcscpy(bctx.wait_target, L"ByeSvc._ph1ion._udp.local");

    DNS_SVC_BROWSE_REQ_ breq;
    memset(&breq, 0, sizeof(breq));
    DNS_SVC_CANCEL_ bcan;
    memset(&bcan, 0, sizeof(bcan));
    breq.Version = 1;
    breq.QueryName = L"_ph1ion._udp.local";
    breq.pBrowseCallback = on_mdns_browse;
    breq.pQueryContext = &bctx;
    CHECK(pBrowse(&breq, &bcan) == DNS_REQUEST_PENDING, "DnsServiceBrowse pending");

    SOCKET tx = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    CHECK(tx != INVALID_SOCKET, "mDNS tx sock");
    struct sockaddr_in dst;
    memset(&dst, 0, sizeof(dst));
    dst.sin_family = AF_INET;
    dst.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    dst.sin_port = htons(mdns_port);

    /* Inject 40 distinct remote services + 1 short-TTL (1s) service + 1 goodbye-target service. */
    BYTE pkt[512];
    for (int i = 0; i < 40; i++) {
        char inst[32], host[32], ip_s[32], txt[32];
        snprintf(inst, sizeof(inst), "Svc%02d", i);
        snprintf(host, sizeof(host), "host%02d", i);
        snprintf(ip_s, sizeof(ip_s), "198.51.100.%d", 10 + i);
        snprintf(txt, sizeof(txt), "ver=%d", i);
        size_t len = build_mdns_resp(pkt, inst, "_ph1ion", "_udp", host,
                                     (WORD)(28000 + i), inet_addr(ip_s), 120, txt);
        sendto(tx, (const char *)pkt, (int)len, 0, (struct sockaddr *)&dst, sizeof(dst));
    }
    DWORD short_ip = inet_addr("198.51.100.200");
    DWORD bye_ip   = inet_addr("198.51.100.201");
    size_t slen = build_mdns_resp(pkt, "ShortSvc", "_ph1ion", "_udp", "shorthost", 28900, short_ip, 1, "ver=short");
    sendto(tx, (const char *)pkt, (int)slen, 0, (struct sockaddr *)&dst, sizeof(dst));
    size_t blen = build_mdns_resp(pkt, "ByeSvc", "_ph1ion", "_udp", "byehost", 28901, bye_ip, 120, "ver=bye");
    sendto(tx, (const char *)pkt, (int)blen, 0, (struct sockaddr *)&dst, sizeof(dst));

    CHECK(WaitForSingleObject(bctx.ev, 3000) == WAIT_OBJECT_0, "browse saw ByeSvc");

    /* Verify hash-indexed lookups for services & .local hosts. */
    resolve_and_check(pResolve, L"Svc00._ph1ion._udp.local", 28000, inet_addr("198.51.100.10"), L"host00.local", L"0", "Svc00");
    resolve_and_check(pResolve, L"Svc19._ph1ion._udp.local", 28019, inet_addr("198.51.100.29"), L"host19.local", L"19", "Svc19");
    resolve_and_check(pResolve, L"Svc39._ph1ion._udp.local", 28039, inet_addr("198.51.100.49"), L"host39.local", L"39", "Svc39");

    PDNS_RECORDW qrec = NULL;
    CHECK(pQueryW(L"shorthost.local", DNS_TYPE_A, 0, NULL, &qrec, NULL) == 0 && qrec && qrec->Data.A.IpAddress == short_ip,
          "shorthost.local cached before expiry");
    if (qrec) { g_dns_free(qrec, DnsFreeRecordList); qrec = NULL; }

    CHECK(pQueryW(L"byehost.local", DNS_TYPE_A, 0, NULL, &qrec, NULL) == 0 && qrec && qrec->Data.A.IpAddress == bye_ip,
          "byehost.local cached before goodbye");
    if (qrec) { g_dns_free(qrec, DnsFreeRecordList); qrec = NULL; }

    /* In-place update of Svc19 + TTL=0 goodbye for ByeSvc, synchronized by sentinel AfterBye. */
    ResetEvent(bctx.ev);
    wcscpy(bctx.wait_target, L"AfterBye._ph1ion._udp.local");
    size_t ulen = build_mdns_resp(pkt, "Svc19", "_ph1ion", "_udp", "host19", 29999, inet_addr("198.51.100.29"), 120, "ver=updated");
    sendto(tx, (const char *)pkt, (int)ulen, 0, (struct sockaddr *)&dst, sizeof(dst));
    size_t glen = build_mdns_resp(pkt, "ByeSvc", "_ph1ion", "_udp", "byehost", 28901, bye_ip, 0, "ver=bye");
    sendto(tx, (const char *)pkt, (int)glen, 0, (struct sockaddr *)&dst, sizeof(dst));
    DWORD after_bye_ip = inet_addr("198.51.100.202");
    size_t alen = build_mdns_resp(pkt, "AfterBye", "_ph1ion", "_udp", "afterbye", 28902, after_bye_ip, 120, "ver=after");
    sendto(tx, (const char *)pkt, (int)alen, 0, (struct sockaddr *)&dst, sizeof(dst));
    CHECK(WaitForSingleObject(bctx.ev, 3000) == WAIT_OBJECT_0, "browse saw AfterBye");

    resolve_and_check(pResolve, L"Svc19._ph1ion._udp.local", 29999, inet_addr("198.51.100.29"), L"host19.local", L"updated", "Svc19-updated");
    CHECK(pQueryW(L"byehost.local", DNS_TYPE_A, 0, NULL, &qrec, NULL) != 0 && qrec == NULL,
          "byehost.local purged by TTL=0 goodbye");

    /* Wait for ShortSvc (TTL=1s) to expire, inject TriggerSweep to trigger compaction sweep,
     * verify expired bucket is gone while live buckets remain intact. */
    Sleep(1300);
    ResetEvent(bctx.ev);
    wcscpy(bctx.wait_target, L"TriggerSweep._ph1ion._udp.local");
    DWORD sweep_ip = inet_addr("198.51.100.203");
    size_t wlen = build_mdns_resp(pkt, "TriggerSweep", "_ph1ion", "_udp", "triggersweep", 28903, sweep_ip, 120, "ver=sweep");
    sendto(tx, (const char *)pkt, (int)wlen, 0, (struct sockaddr *)&dst, sizeof(dst));
    CHECK(WaitForSingleObject(bctx.ev, 3000) == WAIT_OBJECT_0, "browse saw TriggerSweep");

    CHECK(pQueryW(L"shorthost.local", DNS_TYPE_A, 0, NULL, &qrec, NULL) != 0 && qrec == NULL,
          "shorthost.local expired and compacted");
    CHECK(pQueryW(L"host00.local", DNS_TYPE_A, 0, NULL, &qrec, NULL) == 0 && qrec && qrec->Data.A.IpAddress == inet_addr("198.51.100.10"),
          "host00.local survives sweep");
    if (qrec) { g_dns_free(qrec, DnsFreeRecordList); qrec = NULL; }
    CHECK(pQueryW(L"host39.local", DNS_TYPE_A, 0, NULL, &qrec, NULL) == 0 && qrec && qrec->Data.A.IpAddress == inet_addr("198.51.100.49"),
          "host39.local survives sweep");
    if (qrec) { g_dns_free(qrec, DnsFreeRecordList); qrec = NULL; }
    CHECK(pQueryW(L"triggersweep.local", DNS_TYPE_A, 0, NULL, &qrec, NULL) == 0 && qrec && qrec->Data.A.IpAddress == sweep_ip,
          "triggersweep.local resolved after sweep");
    if (qrec) { g_dns_free(qrec, DnsFreeRecordList); qrec = NULL; }

    CHECK(pBrowseCan(&bcan) == 0, "DnsServiceBrowseCancel");
    closesocket(tx);
    CloseHandle(bctx.ev);
    SetEnvironmentVariableA("TITANIA_TEST_MDNS_PORT", NULL);
    FreeLibrary(hDns);
    WSACleanup();
}

int main(void)
{
    test_file_map_sharding();
    test_registry_enum_cache();
    test_mdns_remote_cache();
    if (g_fail != 0) {
        fprintf(stderr, "TEST_PH1_ION_P3_SCALE_1440 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_PH1_ION_P3_SCALE_1440 OK\n");
    return 0;
}

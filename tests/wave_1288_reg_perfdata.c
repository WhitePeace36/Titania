/*
 * Wave 1288 regression test: authentic Win11 HKEY_PERFORMANCE_DATA,
 * HKEY_PERFORMANCE_TEXT, and HKEY_PERFORMANCE_NLSTEXT performance counter
 * data blocks (PERF_DATA_BLOCK / PERF_OBJECT_TYPE / PERF_COUNTER_DEFINITION /
 * PERF_INSTANCE_DEFINITION / PERF_COUNTER_BLOCK) and Counter/Help REG_MULTI_SZ.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <winperf.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <wchar.h>

static int g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

static BYTE *query_perf_w(HKEY key, const WCHAR *val, DWORD *out_size)
{
    DWORD cap = 4096;
    for (int tries = 0; tries < 16; tries++) {
        BYTE *buf = (BYTE *)malloc(cap);
        if (!buf) return NULL;
        DWORD type = 0xdeadbeef, cb = cap;
        LONG r = RegQueryValueExW(key, val, NULL, &type, buf, &cb);
        if (r == ERROR_SUCCESS) {
            CHECK(type == REG_BINARY, "expected REG_BINARY for %ls, got %lu", val ? val : L"(null)", type);
            *out_size = cb;
            return buf;
        }
        free(buf);
        if (r != ERROR_MORE_DATA) {
            CHECK(0, "RegQueryValueExW(%ls) failed with %ld", val ? val : L"(null)", r);
            return NULL;
        }
        cap *= 2;
    }
    CHECK(0, "RegQueryValueExW(%ls) exceeded growth cap", val ? val : L"(null)");
    return NULL;
}

static const PERF_COUNTER_DEFINITION *find_cdef(const PERF_OBJECT_TYPE *obj, DWORD idx)
{
    const BYTE *base = (const BYTE *)obj;
    const PERF_COUNTER_DEFINITION *defs = (const PERF_COUNTER_DEFINITION *)(base + obj->HeaderLength);
    for (DWORD i = 0; i < obj->NumCounters; i++) {
        if (defs[i].CounterNameTitleIndex == idx) return &defs[i];
    }
    return NULL;
}

static uint64_t read_counter_val(const PERF_COUNTER_BLOCK *cb, const PERF_COUNTER_DEFINITION *def)
{
    const BYTE *p = (const BYTE *)cb + def->CounterOffset;
    if (def->CounterSize == 8) {
        uint64_t v = 0;
        memcpy(&v, p, 8);
        return v;
    }
    DWORD v = 0;
    memcpy(&v, p, 4);
    return (uint64_t)v;
}

static void validate_object_layout(const PERF_OBJECT_TYPE *obj, DWORD avail_bytes)
{
    const BYTE *base = (const BYTE *)obj;
    CHECK(((uintptr_t)obj & 7u) == 0, "PERF_OBJECT_TYPE not 8-byte aligned");
    CHECK(obj->HeaderLength == sizeof(PERF_OBJECT_TYPE), "obj %lu HeaderLength %lu != %u",
          obj->ObjectNameTitleIndex, obj->HeaderLength, (unsigned)sizeof(PERF_OBJECT_TYPE));
    CHECK(obj->TotalByteLength <= avail_bytes && obj->TotalByteLength >= obj->DefinitionLength,
          "obj %lu bad TotalByteLength %lu (avail %lu, def %lu)",
          obj->ObjectNameTitleIndex, obj->TotalByteLength, avail_bytes, obj->DefinitionLength);
    CHECK((obj->TotalByteLength & 7u) == 0, "obj %lu TotalByteLength %lu not 8-byte aligned",
          obj->ObjectNameTitleIndex, obj->TotalByteLength);
    CHECK((obj->DefinitionLength & 7u) == 0, "obj %lu DefinitionLength %lu not 8-byte aligned",
          obj->ObjectNameTitleIndex, obj->DefinitionLength);
    CHECK(obj->DefinitionLength == obj->HeaderLength + obj->NumCounters * sizeof(PERF_COUNTER_DEFINITION),
          "obj %lu DefinitionLength mismatch", obj->ObjectNameTitleIndex);
    CHECK(obj->ObjectHelpTitleIndex == obj->ObjectNameTitleIndex + 1,
          "obj %lu HelpTitleIndex %lu", obj->ObjectNameTitleIndex, obj->ObjectHelpTitleIndex);
    CHECK(obj->CodePage == 0, "obj %lu CodePage %lu != 0", obj->ObjectNameTitleIndex, obj->CodePage);
    CHECK(obj->NumCounters > 0, "obj %lu has 0 counters", obj->ObjectNameTitleIndex);
    CHECK(obj->DefaultCounter >= -1 && obj->DefaultCounter < (LONG)obj->NumCounters,
          "obj %lu bad DefaultCounter %ld", obj->ObjectNameTitleIndex, obj->DefaultCounter);

    const PERF_COUNTER_DEFINITION *defs = (const PERF_COUNTER_DEFINITION *)(base + obj->HeaderLength);
    for (DWORD i = 0; i < obj->NumCounters; i++) {
        CHECK(defs[i].ByteLength == sizeof(PERF_COUNTER_DEFINITION), "cdef %lu ByteLength %lu", i, defs[i].ByteLength);
        CHECK(defs[i].CounterHelpTitleIndex == defs[i].CounterNameTitleIndex + 1,
              "cdef %lu help idx mismatch", defs[i].CounterNameTitleIndex);
        CHECK(defs[i].CounterSize == 4 || defs[i].CounterSize == 8,
              "cdef %lu size %lu", defs[i].CounterNameTitleIndex, defs[i].CounterSize);
        if (defs[i].CounterSize == 8) {
            CHECK((defs[i].CounterOffset & 7u) == 0,
                  "cdef %lu 8B offset %lu not 8-byte aligned", defs[i].CounterNameTitleIndex, defs[i].CounterOffset);
        }
    }

    if (obj->NumInstances == PERF_NO_INSTANCES) {
        const PERF_COUNTER_BLOCK *cb = (const PERF_COUNTER_BLOCK *)(base + obj->DefinitionLength);
        CHECK(((uintptr_t)cb & 7u) == 0, "obj %lu cb not 8-byte aligned", obj->ObjectNameTitleIndex);
        CHECK((cb->ByteLength & 7u) == 0, "obj %lu cb->ByteLength %lu not 8B aligned", obj->ObjectNameTitleIndex, cb->ByteLength);
        CHECK(obj->DefinitionLength + cb->ByteLength == obj->TotalByteLength,
              "obj %lu total mismatch (%lu + %lu != %lu)",
              obj->ObjectNameTitleIndex, obj->DefinitionLength, cb->ByteLength, obj->TotalByteLength);
        for (DWORD i = 0; i < obj->NumCounters; i++) {
            CHECK(defs[i].CounterOffset + defs[i].CounterSize <= cb->ByteLength,
                  "obj %lu cdef %lu out of cb bounds", obj->ObjectNameTitleIndex, defs[i].CounterNameTitleIndex);
        }
    } else {
        CHECK(obj->NumInstances >= 0, "obj %lu negative NumInstances %ld", obj->ObjectNameTitleIndex, obj->NumInstances);
        DWORD off = obj->DefinitionLength;
        for (LONG k = 0; k < obj->NumInstances; k++) {
            CHECK(off + sizeof(PERF_INSTANCE_DEFINITION) <= obj->TotalByteLength, "obj %lu inst %ld truncated", obj->ObjectNameTitleIndex, k);
            const PERF_INSTANCE_DEFINITION *id = (const PERF_INSTANCE_DEFINITION *)(base + off);
            CHECK(((uintptr_t)id & 7u) == 0, "obj %lu inst %ld not 8B aligned", obj->ObjectNameTitleIndex, k);
            CHECK((id->ByteLength & 7u) == 0 && id->ByteLength >= sizeof(PERF_INSTANCE_DEFINITION),
                  "obj %lu inst %ld bad ByteLength %lu", obj->ObjectNameTitleIndex, k, id->ByteLength);
            CHECK(id->NameOffset == sizeof(PERF_INSTANCE_DEFINITION),
                  "obj %lu inst %ld NameOffset %lu", obj->ObjectNameTitleIndex, k, id->NameOffset);
            CHECK(id->NameLength >= sizeof(WCHAR) && (id->NameLength & 1u) == 0 &&
                  id->NameOffset + id->NameLength <= id->ByteLength,
                  "obj %lu inst %ld NameLength %lu", obj->ObjectNameTitleIndex, k, id->NameLength);
            const WCHAR *nm = (const WCHAR *)((const BYTE *)id + id->NameOffset);
            CHECK(nm[id->NameLength / sizeof(WCHAR) - 1] == 0, "obj %lu inst %ld name not NUL-terminated", obj->ObjectNameTitleIndex, k);
            off += id->ByteLength;

            CHECK(off + sizeof(PERF_COUNTER_BLOCK) <= obj->TotalByteLength, "obj %lu inst %ld cb truncated", obj->ObjectNameTitleIndex, k);
            const PERF_COUNTER_BLOCK *cb = (const PERF_COUNTER_BLOCK *)(base + off);
            CHECK(((uintptr_t)cb & 7u) == 0, "obj %lu inst %ld cb not 8B aligned", obj->ObjectNameTitleIndex, k);
            CHECK((cb->ByteLength & 7u) == 0 && off + cb->ByteLength <= obj->TotalByteLength,
                  "obj %lu inst %ld bad cb->ByteLength %lu", obj->ObjectNameTitleIndex, k, cb->ByteLength);
            for (DWORD i = 0; i < obj->NumCounters; i++) {
                CHECK(defs[i].CounterOffset + defs[i].CounterSize <= cb->ByteLength,
                      "obj %lu inst %ld cdef %lu out of cb bounds", obj->ObjectNameTitleIndex, k, defs[i].CounterNameTitleIndex);
            }
            off += cb->ByteLength;
        }
        CHECK(off == obj->TotalByteLength, "obj %lu end offset %lu != TotalByteLength %lu",
              obj->ObjectNameTitleIndex, off, obj->TotalByteLength);
    }
}

static void test_global_block(void)
{
    /* NULL buffer and small buffer must return ERROR_MORE_DATA without modifying size or corrupting buffer */
    DWORD type = 0xdeadbeef, cb = 0;
    LONG r = RegQueryValueExW(HKEY_PERFORMANCE_DATA, L"Global", NULL, &type, NULL, &cb);
    CHECK(r == ERROR_MORE_DATA && cb == 0, "NULL buf: r=%ld cb=%lu", r, cb);

    BYTE canary[80];
    memset(canary, 0xA5, sizeof(canary));
    cb = 64;
    r = RegQueryValueExW(HKEY_PERFORMANCE_DATA, L"Global", NULL, &type, canary, &cb);
    CHECK(r == ERROR_MORE_DATA && cb == 64, "small buf: r=%ld cb=%lu", r, cb);
    for (size_t i = 0; i < sizeof(canary); i++) {
        if (canary[i] != 0xA5) {
            CHECK(0, "small buf corrupted at byte %u (0x%02x)", (unsigned)i, canary[i]);
            break;
        }
    }

    DWORD size = 0;
    BYTE *buf = query_perf_w(HKEY_PERFORMANCE_DATA, L"Global", &size);
    if (!buf) return;

    const PERF_DATA_BLOCK *pdb = (const PERF_DATA_BLOCK *)buf;
    CHECK(size >= sizeof(PERF_DATA_BLOCK), "size %lu too small", size);
    CHECK(memcmp(pdb->Signature, L"PERF", 8) == 0, "bad Signature");
    CHECK(pdb->LittleEndian == 1 && pdb->Version == 1 && pdb->Revision == 1,
          "bad hdr %lu/%lu/%lu", pdb->LittleEndian, pdb->Version, pdb->Revision);
    CHECK(pdb->TotalByteLength == size && (size & 7u) == 0, "TotalByteLength %lu != %lu", pdb->TotalByteLength, size);
    CHECK((pdb->HeaderLength & 7u) == 0 && pdb->HeaderLength >= sizeof(PERF_DATA_BLOCK) + pdb->SystemNameLength,
          "bad HeaderLength %lu", pdb->HeaderLength);
    CHECK(pdb->SystemNameOffset == sizeof(PERF_DATA_BLOCK) && pdb->SystemNameLength >= sizeof(WCHAR),
          "bad SystemName %lu/%lu", pdb->SystemNameOffset, pdb->SystemNameLength);
    CHECK(pdb->DefaultObject == 238, "DefaultObject %ld != 238", (long)pdb->DefaultObject);
    CHECK(pdb->NumObjectTypes >= 4, "NumObjectTypes %lu < 4", pdb->NumObjectTypes);

    int saw_sys = 0, saw_mem = 0, saw_cpu = 0, saw_proc = 0;
    DWORD my_pid = GetCurrentProcessId();
    int found_self = 0;

    DWORD off = pdb->HeaderLength;
    for (DWORD i = 0; i < pdb->NumObjectTypes; i++) {
        CHECK(off + sizeof(PERF_OBJECT_TYPE) <= size, "object %lu out of range", i);
        const PERF_OBJECT_TYPE *obj = (const PERF_OBJECT_TYPE *)(buf + off);
        validate_object_layout(obj, size - off);

        if (obj->ObjectNameTitleIndex == 2) {
            saw_sys = 1;
            CHECK(obj->NumInstances == PERF_NO_INSTANCES, "System NumInstances %ld", obj->NumInstances);
            const PERF_COUNTER_BLOCK *pcb = (const PERF_COUNTER_BLOCK *)((const BYTE *)obj + obj->DefinitionLength);
            const PERF_COUNTER_DEFINITION *c_ctxt = find_cdef(obj, 150);
            const PERF_COUNTER_DEFINITION *c_sys  = find_cdef(obj, 152);
            const PERF_COUNTER_DEFINITION *c_pr   = find_cdef(obj, 248);
            const PERF_COUNTER_DEFINITION *c_th   = find_cdef(obj, 250);
            const PERF_COUNTER_DEFINITION *c_up   = find_cdef(obj, 674);
            CHECK(c_ctxt && c_sys && c_pr && c_th && c_up, "System missing required counters");
            if (c_pr && c_th && c_up) {
                CHECK(read_counter_val(pcb, c_pr) >= 1, "System Processes == 0");
                CHECK(read_counter_val(pcb, c_th) >= 1, "System Threads == 0");
                uint64_t boot_ft = read_counter_val(pcb, c_up);
                CHECK(obj->PerfFreq.QuadPart > 0 && (uint64_t)obj->PerfTime.QuadPart >= boot_ft, "System Up Time invalid");
            }
        } else if (obj->ObjectNameTitleIndex == 4) {
            saw_mem = 1;
            CHECK(obj->NumInstances == PERF_NO_INSTANCES, "Memory NumInstances %ld", obj->NumInstances);
            const PERF_COUNTER_BLOCK *pcb = (const PERF_COUNTER_BLOCK *)((const BYTE *)obj + obj->DefinitionLength);
            const PERF_COUNTER_DEFINITION *c_av = find_cdef(obj, 24);
            const PERF_COUNTER_DEFINITION *c_cm = find_cdef(obj, 26);
            const PERF_COUNTER_DEFINITION *c_cl = find_cdef(obj, 30);
            const PERF_COUNTER_DEFINITION *c_pf = find_cdef(obj, 28);
            const PERF_COUNTER_DEFINITION *c_pp = find_cdef(obj, 56);
            const PERF_COUNTER_DEFINITION *c_pn = find_cdef(obj, 58);
            CHECK(c_av && c_cm && c_cl && c_pf && c_pp && c_pn, "Memory missing required counters");
            if (c_av && c_cl) {
                CHECK(read_counter_val(pcb, c_av) > 0, "Memory Available Bytes == 0");
                CHECK(read_counter_val(pcb, c_cl) > 0, "Memory Commit Limit == 0");
            }
        } else if (obj->ObjectNameTitleIndex == 238) {
            saw_cpu = 1;
            CHECK(obj->NumInstances >= 2, "Processor NumInstances %ld < 2", obj->NumInstances);
            CHECK(find_cdef(obj, 6) && find_cdef(obj, 142) && find_cdef(obj, 144) &&
                  find_cdef(obj, 1746) && find_cdef(obj, 148), "Processor missing required counters");
            int saw_total = 0, saw_cpu0 = 0;
            DWORD ioff = obj->DefinitionLength;
            for (LONG k = 0; k < obj->NumInstances; k++) {
                const PERF_INSTANCE_DEFINITION *id = (const PERF_INSTANCE_DEFINITION *)((const BYTE *)obj + ioff);
                const WCHAR *nm = (const WCHAR *)((const BYTE *)id + id->NameOffset);
                if (wcscmp(nm, L"_Total") == 0) saw_total = 1;
                if (wcscmp(nm, L"0") == 0) saw_cpu0 = 1;
                ioff += id->ByteLength;
                const PERF_COUNTER_BLOCK *pcb = (const PERF_COUNTER_BLOCK *)((const BYTE *)obj + ioff);
                ioff += pcb->ByteLength;
            }
            CHECK(saw_total && saw_cpu0, "Processor missing _Total or 0 (%d/%d)", saw_total, saw_cpu0);
        } else if (obj->ObjectNameTitleIndex == 230) {
            saw_proc = 1;
            CHECK(obj->NumInstances >= 2, "Process NumInstances %ld < 2", obj->NumInstances);
            const PERF_COUNTER_DEFINITION *c_pid  = find_cdef(obj, 784);
            const PERF_COUNTER_DEFINITION *c_ppid = find_cdef(obj, 786);
            const PERF_COUNTER_DEFINITION *c_thr  = find_cdef(obj, 680);
            const PERF_COUNTER_DEFINITION *c_hnd  = find_cdef(obj, 952);
            const PERF_COUNTER_DEFINITION *c_ws   = find_cdef(obj, 180);
            const PERF_COUNTER_DEFINITION *c_priv = find_cdef(obj, 186);
            const PERF_COUNTER_DEFINITION *c_virt = find_cdef(obj, 174);
            const PERF_COUNTER_DEFINITION *c_cpu  = find_cdef(obj, 6);
            CHECK(c_pid && c_ppid && c_thr && c_hnd && c_ws && c_priv && c_virt && c_cpu,
                  "Process missing required counters");
            int saw_total = 0;
            DWORD ioff = obj->DefinitionLength;
            for (LONG k = 0; k < obj->NumInstances; k++) {
                const PERF_INSTANCE_DEFINITION *id = (const PERF_INSTANCE_DEFINITION *)((const BYTE *)obj + ioff);
                const WCHAR *nm = (const WCHAR *)((const BYTE *)id + id->NameOffset);
                if (k == 0 && wcscmp(nm, L"_Total") == 0) saw_total = 1;
                ioff += id->ByteLength;
                const PERF_COUNTER_BLOCK *pcb = (const PERF_COUNTER_BLOCK *)((const BYTE *)obj + ioff);
                if (c_pid && (DWORD)read_counter_val(pcb, c_pid) == my_pid) {
                    found_self = 1;
                    if (c_thr)  CHECK(read_counter_val(pcb, c_thr) >= 1, "self Thread Count == 0");
                    if (c_ws)   CHECK(read_counter_val(pcb, c_ws) > 0, "self Working Set == 0");
                    if (c_virt) CHECK(read_counter_val(pcb, c_virt) > 0, "self Virtual Bytes == 0");
                }
                ioff += pcb->ByteLength;
            }
            CHECK(saw_total, "Process first instance not _Total");
        }
        off += obj->TotalByteLength;
    }
    CHECK(off == size, "Global block trailing bytes: off=%lu size=%lu", off, size);
    CHECK(saw_sys && saw_mem && saw_cpu && saw_proc, "missing core objects: %d/%d/%d/%d", saw_sys, saw_mem, saw_cpu, saw_proc);
    CHECK(found_self, "Process object did not contain own PID %lu", my_pid);
    free(buf);
}

static void test_targeted_queries(void)
{
    /* "4 238" -> ONLY Objects 4 and 238 */
    DWORD size = 0;
    BYTE *buf = query_perf_w(HKEY_PERFORMANCE_DATA, L"4 238", &size);
    if (buf) {
        const PERF_DATA_BLOCK *pdb = (const PERF_DATA_BLOCK *)buf;
        CHECK(pdb->NumObjectTypes == 2, "4 238: NumObjectTypes %lu != 2", pdb->NumObjectTypes);
        DWORD off = pdb->HeaderLength;
        DWORD ids[2] = { 0, 0 };
        for (DWORD i = 0; i < pdb->NumObjectTypes && i < 2; i++) {
            const PERF_OBJECT_TYPE *obj = (const PERF_OBJECT_TYPE *)(buf + off);
            validate_object_layout(obj, size - off);
            ids[i] = obj->ObjectNameTitleIndex;
            off += obj->TotalByteLength;
        }
        CHECK(ids[0] == 4 && ids[1] == 238, "4 238: got objects %lu, %lu", ids[0], ids[1]);
        CHECK(off == size, "4 238: off=%lu != size=%lu", off, size);
        free(buf);
    }

    /* "234 510" -> PhysicalDisk & Network Interface */
    buf = query_perf_w(HKEY_PERFORMANCE_DATA, L"234 510", &size);
    if (buf) {
        const PERF_DATA_BLOCK *pdb = (const PERF_DATA_BLOCK *)buf;
        CHECK(pdb->NumObjectTypes == 2, "234 510: NumObjectTypes %lu != 2", pdb->NumObjectTypes);
        DWORD off = pdb->HeaderLength;
        for (DWORD i = 0; i < pdb->NumObjectTypes; i++) {
            const PERF_OBJECT_TYPE *obj = (const PERF_OBJECT_TYPE *)(buf + off);
            validate_object_layout(obj, size - off);
            off += obj->TotalByteLength;
        }
        CHECK(off == size, "234 510: off=%lu != size=%lu", off, size);
        free(buf);
    }

    /* "Costly" -> >= 4 objects */
    buf = query_perf_w(HKEY_PERFORMANCE_DATA, L"Costly", &size);
    if (buf) {
        const PERF_DATA_BLOCK *pdb = (const PERF_DATA_BLOCK *)buf;
        CHECK(pdb->NumObjectTypes >= 4, "Costly: NumObjectTypes %lu < 4", pdb->NumObjectTypes);
        free(buf);
    }

    /* Unknown query -> valid header with 0 objects */
    buf = query_perf_w(HKEY_PERFORMANCE_DATA, L"invalid counter name", &size);
    if (buf) {
        const PERF_DATA_BLOCK *pdb = (const PERF_DATA_BLOCK *)buf;
        CHECK(pdb->NumObjectTypes == 0 && pdb->TotalByteLength == pdb->HeaderLength,
              "invalid query: objs=%lu total=%lu hdr=%lu", pdb->NumObjectTypes, pdb->TotalByteLength, pdb->HeaderLength);
        free(buf);
    }

    /* ANSI RegQueryValueExA targeted "230" */
    DWORD cap = 65536, type = 0;
    BYTE *abuf = (BYTE *)malloc(cap);
    if (abuf) {
        LONG r = RegQueryValueExA(HKEY_PERFORMANCE_DATA, "230", NULL, &type, abuf, &cap);
        CHECK(r == ERROR_SUCCESS && type == REG_BINARY, "ANSI 230: r=%ld type=%lu", r, type);
        if (r == ERROR_SUCCESS) {
            const PERF_DATA_BLOCK *pdb = (const PERF_DATA_BLOCK *)abuf;
            CHECK(pdb->NumObjectTypes == 1, "ANSI 230: NumObjectTypes %lu != 1", pdb->NumObjectTypes);
            const PERF_OBJECT_TYPE *obj = (const PERF_OBJECT_TYPE *)(abuf + pdb->HeaderLength);
            CHECK(obj->ObjectNameTitleIndex == 230, "ANSI 230: obj %lu != 230", obj->ObjectNameTitleIndex);
        }
        free(abuf);
    }
}

static const WCHAR *find_multi_sz_pair_w(const WCHAR *msz, const WCHAR *key)
{
    const WCHAR *p = msz;
    while (*p) {
        const WCHAR *k = p;
        p += wcslen(p) + 1;
        if (!*p) break;
        const WCHAR *v = p;
        p += wcslen(p) + 1;
        if (wcscmp(k, key) == 0) return v;
    }
    return NULL;
}

static void check_perf_text_key(HKEY hkey, const char *label)
{
    /* Counter */
    DWORD type = 0, cb = 0;
    LONG r = RegQueryValueExW(hkey, L"Counter", NULL, &type, NULL, &cb);
    CHECK(r == ERROR_SUCCESS && type == REG_MULTI_SZ && cb >= 16, "%s Counter size query: r=%ld type=%lu cb=%lu", label, r, type, cb);

    WCHAR *wbuf = (WCHAR *)malloc(cb);
    if (wbuf) {
        DWORD small_cb = 4;
        CHECK(RegQueryValueExW(hkey, L"Counter", NULL, &type, (BYTE *)wbuf, &small_cb) == ERROR_MORE_DATA && small_cb == cb,
              "%s Counter small buf", label);
        DWORD got = cb;
        r = RegQueryValueExW(hkey, L"Counter", NULL, &type, (BYTE *)wbuf, &got);
        CHECK(r == ERROR_SUCCESS && type == REG_MULTI_SZ && got == cb, "%s Counter read: r=%ld got=%lu", label, r, got);
        size_t n = got / sizeof(WCHAR);
        CHECK(n >= 4 && wbuf[n - 1] == 0 && wbuf[n - 2] == 0 && wbuf[n - 3] != 0, "%s Counter double-NUL", label);

        /* Verify strictly sorted numeric indices and expected pairs */
        const WCHAR *p = wbuf;
        unsigned prev = 0;
        while (*p) {
            unsigned idx = (unsigned)wcstoul(p, NULL, 10);
            CHECK(idx > prev, "%s Counter unsorted index %u <= %u", label, idx, prev);
            prev = idx;
            p += wcslen(p) + 1;
            CHECK(*p != 0, "%s Counter missing value for %u", label, idx);
            p += wcslen(p) + 1;
        }
        const WCHAR *v;
        v = find_multi_sz_pair_w(wbuf, L"2");    CHECK(v && wcscmp(v, L"System") == 0, "%s Counter 2", label);
        v = find_multi_sz_pair_w(wbuf, L"4");    CHECK(v && wcscmp(v, L"Memory") == 0, "%s Counter 4", label);
        v = find_multi_sz_pair_w(wbuf, L"230");  CHECK(v && wcscmp(v, L"Process") == 0, "%s Counter 230", label);
        v = find_multi_sz_pair_w(wbuf, L"238");  CHECK(v && wcscmp(v, L"Processor") == 0, "%s Counter 238", label);
        v = find_multi_sz_pair_w(wbuf, L"784");  CHECK(v && wcscmp(v, L"ID Process") == 0, "%s Counter 784", label);
        v = find_multi_sz_pair_w(wbuf, L"786");  CHECK(v && wcscmp(v, L"Creating Process ID") == 0, "%s Counter 786", label);
        v = find_multi_sz_pair_w(wbuf, L"1846"); CHECK(v && wcscmp(v, L"End Marker") == 0, "%s Counter 1846", label);
        free(wbuf);
    }

    /* Help */
    cb = 0; type = 0;
    r = RegQueryValueExW(hkey, L"Help", NULL, &type, NULL, &cb);
    CHECK(r == ERROR_SUCCESS && type == REG_MULTI_SZ && cb >= 64, "%s Help size query: r=%ld type=%lu cb=%lu", label, r, type, cb);
    wbuf = (WCHAR *)malloc(cb);
    if (wbuf) {
        DWORD got = cb;
        r = RegQueryValueExW(hkey, L"Help", NULL, &type, (BYTE *)wbuf, &got);
        CHECK(r == ERROR_SUCCESS && type == REG_MULTI_SZ && got == cb, "%s Help read: r=%ld got=%lu", label, r, got);
        size_t n = got / sizeof(WCHAR);
        CHECK(n >= 4 && wbuf[n - 1] == 0 && wbuf[n - 2] == 0 && wbuf[n - 3] != 0, "%s Help double-NUL", label);

        const WCHAR *p = wbuf;
        unsigned prev = 0;
        while (*p) {
            unsigned idx = (unsigned)wcstoul(p, NULL, 10);
            CHECK(idx > prev && (idx & 1u) == 1u, "%s Help bad index %u (prev %u)", label, idx, prev);
            prev = idx;
            p += wcslen(p) + 1;
            CHECK(*p != 0, "%s Help missing value for %u", label, idx);
            p += wcslen(p) + 1;
        }
        const WCHAR *v;
        v = find_multi_sz_pair_w(wbuf, L"3");    CHECK(v && wcslen(v) > 10, "%s Help 3 (System)", label);
        v = find_multi_sz_pair_w(wbuf, L"5");    CHECK(v && wcslen(v) > 10, "%s Help 5 (Memory)", label);
        v = find_multi_sz_pair_w(wbuf, L"231");  CHECK(v && wcslen(v) > 10, "%s Help 231 (Process)", label);
        v = find_multi_sz_pair_w(wbuf, L"239");  CHECK(v && wcslen(v) > 10, "%s Help 239 (Processor)", label);
        v = find_multi_sz_pair_w(wbuf, L"785");  CHECK(v && wcslen(v) > 10, "%s Help 785 (ID Process)", label);
        v = find_multi_sz_pair_w(wbuf, L"1847"); CHECK(v && wcscmp(v, L"End Marker") == 0, "%s Help 1847", label);
        free(wbuf);
    }
}

int main(void)
{
    test_global_block();
    test_targeted_queries();
    check_perf_text_key(HKEY_PERFORMANCE_TEXT, "HKEY_PERFORMANCE_TEXT");
    check_perf_text_key(HKEY_PERFORMANCE_NLSTEXT, "HKEY_PERFORMANCE_NLSTEXT");
    check_perf_text_key(HKEY_PERFORMANCE_DATA, "HKEY_PERFORMANCE_DATA");

    if (g_fails) {
        fprintf(stderr, "WAVE_1288_REG_PERFDATA FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("WAVE_1288_REG_PERFDATA OK\n");
    return 0;
}

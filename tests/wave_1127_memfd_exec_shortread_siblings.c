/* wave_1127_memfd_exec_shortread_siblings:
 * Regression test for Class 1 (executable memfd MFD_EXEC flags under vm.memfd_noexec=1)
 * and Class 2 (PE-image & regular-file pread/pwrite full-transfer loops):
 * 1. Executable pagefile mapping (PAGE_EXECUTE_READWRITE + FILE_MAP_EXECUTE) executes stub;
 *    non-exec pagefile mapping (PAGE_READWRITE) rejects FILE_MAP_EXECUTE.
 * 2. SEC_IMAGE mapping of our own PE executable preserves full headers and every section's bytes.
 * 3. BackupRead reads a multi-100 KiB regular file completely in one request without truncation.
 * 4. AtlThunk executable thunk allocate/init/call/free via atlthunk.dll. */
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)

/* ---- 1. Executable & non-exec pagefile section mappings */
static void test_pagefile_exec_mapping(void)
{
    HANDLE hExec = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_EXECUTE_READWRITE, 0, 4096, NULL);
    CHECK(hExec != NULL);
    if (hExec) {
        BYTE *view = (BYTE *)MapViewOfFile(hExec, FILE_MAP_ALL_ACCESS | FILE_MAP_EXECUTE, 0, 0, 4096);
        CHECK(view != NULL);
        if (view) {
            /* mov eax, 0x1337 ; ret — valid on both x86_64 and i386 */
            static const BYTE stub[6] = { 0xB8, 0x37, 0x13, 0x00, 0x00, 0xC3 };
            memcpy(view, stub, sizeof stub);
            FlushInstructionCache(GetCurrentProcess(), view, sizeof stub);
            DWORD (WINAPI *fn)(void) = (DWORD (WINAPI *)(void))(void *)view;
            CHECK(fn() == 0x1337u);
            CHECK(UnmapViewOfFile(view));
        }
        CloseHandle(hExec);
    }

    HANDLE hRw = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 4096, NULL);
    CHECK(hRw != NULL);
    if (hRw) {
        SetLastError(0);
        void *bad = MapViewOfFile(hRw, FILE_MAP_READ | FILE_MAP_EXECUTE, 0, 0, 4096);
        CHECK(bad == NULL && GetLastError() == ERROR_ACCESS_DENIED);
        if (bad) UnmapViewOfFile(bad);
        BYTE *rw = (BYTE *)MapViewOfFile(hRw, FILE_MAP_WRITE, 0, 0, 4096);
        CHECK(rw != NULL);
        if (rw) {
            rw[0] = 0x5A;
            rw[4095] = 0xA5;
            CHECK(rw[0] == 0x5A && rw[4095] == 0xA5);
            CHECK(UnmapViewOfFile(rw));
        }
        CloseHandle(hRw);
    }
}

/* ---- 2. SEC_IMAGE mapping preserves PE headers and all section raw bytes */
static void test_sec_image_mapping(void)
{
    WCHAR self_path[MAX_PATH];
    DWORD plen = GetModuleFileNameW(NULL, self_path, MAX_PATH);
    CHECK(plen > 0 && plen < MAX_PATH);
    if (plen == 0 || plen >= MAX_PATH) return;

    HANDLE hf = CreateFileW(self_path, GENERIC_READ | GENERIC_EXECUTE,
                            FILE_SHARE_READ | FILE_SHARE_DELETE, NULL,
                            OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE);
    if (hf == INVALID_HANDLE_VALUE) return;

    LARGE_INTEGER fsz;
    CHECK(GetFileSizeEx(hf, &fsz) && fsz.QuadPart >= 0x200 && fsz.QuadPart < (64LL << 20));
    BYTE *raw = NULL;
    if (fsz.QuadPart > 0 && fsz.QuadPart < (64LL << 20)) {
        raw = (BYTE *)malloc((size_t)fsz.QuadPart);
        CHECK(raw != NULL);
        if (raw) {
            DWORD off = 0, got = 0;
            while (off < (DWORD)fsz.QuadPart) {
                if (!ReadFile(hf, raw + off, (DWORD)fsz.QuadPart - off, &got, NULL) || got == 0) break;
                off += got;
            }
            CHECK(off == (DWORD)fsz.QuadPart);
        }
    }

    HANDLE hImg = CreateFileMappingW(hf, NULL, PAGE_READONLY | SEC_IMAGE, 0, 0, NULL);
    CHECK(hImg != NULL);
    if (hImg) {
        const BYTE *img = (const BYTE *)MapViewOfFile(hImg, FILE_MAP_READ, 0, 0, 0);
        CHECK(img != NULL);
        if (img && raw) {
            CHECK(img[0] == 'M' && img[1] == 'Z');
            const IMAGE_DOS_HEADER *dos = (const IMAGE_DOS_HEADER *)raw;
            const IMAGE_NT_HEADERS *nt = (const IMAGE_NT_HEADERS *)(raw + dos->e_lfanew);
            CHECK(nt->Signature == IMAGE_NT_SIGNATURE);
            DWORD hdr_sz = nt->OptionalHeader.SizeOfHeaders;
            CHECK(hdr_sz > 0 && hdr_sz <= (DWORD)fsz.QuadPart);
            CHECK(memcmp(img, raw, hdr_sz) == 0);

            const IMAGE_SECTION_HEADER *sec = IMAGE_FIRST_SECTION(nt);
            WORD nsec = nt->FileHeader.NumberOfSections;
            CHECK(nsec > 0);
            for (WORD i = 0; i < nsec; i++) {
                DWORD va = sec[i].VirtualAddress;
                DWORD vsize = sec[i].Misc.VirtualSize;
                DWORD rptr = sec[i].PointerToRawData;
                DWORD rsize = sec[i].SizeOfRawData;
                DWORD n = vsize ? (vsize < rsize ? vsize : rsize) : rsize;
                if (!rptr || !n) continue;
                if ((ULONGLONG)rptr + n > (ULONGLONG)fsz.QuadPart)
                    n = rptr < (DWORD)fsz.QuadPart ? (DWORD)fsz.QuadPart - rptr : 0;
                if (n) CHECK(memcmp(img + va, raw + rptr, n) == 0);
            }
        }
        if (img) CHECK(UnmapViewOfFile(img));
        CloseHandle(hImg);
    }

    free(raw);
    CloseHandle(hf);
}

/* ---- 3. BackupRead reads a multi-100 KiB regular file completely */
static void test_backup_read_large(void)
{
    WCHAR tmpdir[MAX_PATH], path[MAX_PATH];
    DWORD dlen = GetTempPathW(MAX_PATH, tmpdir);
    CHECK(dlen > 0 && dlen < MAX_PATH);
    if (!dlen || dlen >= MAX_PATH) return;
    CHECK(GetTempFileNameW(tmpdir, L"w1127", 0, path) != 0);

    const DWORD data_len = 384u * 1024u + 137u;
    BYTE *pat = (BYTE *)malloc(data_len);
    CHECK(pat != NULL);
    if (!pat) { DeleteFileW(path); return; }
    for (DWORD i = 0; i < data_len; i++)
        pat[i] = (BYTE)(((i * 31u + 17u) ^ (i >> 8)) & 0xFFu);

    HANDLE hw = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hw != INVALID_HANDLE_VALUE);
    if (hw != INVALID_HANDLE_VALUE) {
        DWORD off = 0, wr = 0;
        while (off < data_len) {
            if (!WriteFile(hw, pat + off, data_len - off, &wr, NULL) || wr == 0) break;
            off += wr;
        }
        CHECK(off == data_len);
        CloseHandle(hw);
    }

    HANDLE hr = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING,
                            FILE_FLAG_BACKUP_SEMANTICS, NULL);
    CHECK(hr != INVALID_HANDLE_VALUE);
    if (hr != INVALID_HANDLE_VALUE) {
        const DWORD want = 20u + data_len;
        BYTE *buf = (BYTE *)calloc(1, want + 64u);
        CHECK(buf != NULL);
        if (buf) {
            void *ctx = NULL;
            DWORD got = 0;
            BOOL ok = BackupRead(hr, buf, want, &got, FALSE, FALSE, &ctx);
            CHECK(ok && got == want);
            if (ok && got == want) {
                DWORD stream_id = 0, name_sz = 0;
                uint64_t stream_sz = 0;
                memcpy(&stream_id, buf, 4);
                memcpy(&stream_sz, buf + 8, 8);
                memcpy(&name_sz, buf + 16, 4);
                CHECK(stream_id == BACKUP_DATA);
                CHECK(stream_sz == (uint64_t)data_len);
                CHECK(name_sz == 0u);
                CHECK(memcmp(buf + 20, pat, data_len) == 0);
            }
            DWORD eof_got = 999;
            CHECK(BackupRead(hr, buf, 64, &eof_got, FALSE, FALSE, &ctx) && eof_got == 0);
            if (ctx) CHECK(BackupRead(hr, NULL, 0, &got, TRUE, FALSE, &ctx));
            free(buf);
        }
        CloseHandle(hr);
    }

    free(pat);
    DeleteFileW(path);
}

/* ---- 4. AtlThunk executable thunk via atlthunk.dll */
static void *g_atl_seen_p1;
static UINT g_atl_seen_msg;
static WPARAM g_atl_seen_wp;
static LPARAM g_atl_seen_lp;

static LRESULT WINAPI atl_target_wndproc(void *p1, UINT msg, WPARAM wp, LPARAM lp)
{
    g_atl_seen_p1 = p1;
    g_atl_seen_msg = msg;
    g_atl_seen_wp = wp;
    g_atl_seen_lp = lp;
    return (LRESULT)0x11270042;
}

static void test_atlthunk_exec(void)
{
    HMODULE mod = LoadLibraryA("atlthunk.dll");
    CHECK(mod != NULL);
    if (!mod) return;
    void *(WINAPI *pAlloc)(void) = (void *(WINAPI *)(void))(void *)GetProcAddress(mod, "AtlThunk_AllocateData");
    void (WINAPI *pInit)(void *, void *, SIZE_T) = (void (WINAPI *)(void *, void *, SIZE_T))(void *)GetProcAddress(mod, "AtlThunk_InitData");
    WNDPROC (WINAPI *pCode)(void *) = (WNDPROC (WINAPI *)(void *))(void *)GetProcAddress(mod, "AtlThunk_DataToCode");
    void (WINAPI *pFree)(void *) = (void (WINAPI *)(void *))(void *)GetProcAddress(mod, "AtlThunk_FreeData");
    CHECK(pAlloc && pInit && pCode && pFree);
    if (pAlloc && pInit && pCode && pFree) {
        void *thunk = pAlloc();
        CHECK(thunk != NULL);
        if (thunk) {
            SIZE_T magic = (SIZE_T)0x1127CAFEu;
            pInit(thunk, (void *)atl_target_wndproc, magic);
            WNDPROC fn = pCode(thunk);
            CHECK(fn != NULL);
            if (fn) {
                g_atl_seen_p1 = NULL;
                g_atl_seen_msg = 0;
                g_atl_seen_wp = 0;
                g_atl_seen_lp = 0;
                LRESULT r = fn((HWND)(uintptr_t)0xDEAD, 0x0401u, (WPARAM)0x100u, (LPARAM)0x200u);
                CHECK(r == (LRESULT)0x11270042);
                CHECK(g_atl_seen_p1 == (void *)(uintptr_t)magic);
                CHECK(g_atl_seen_msg == 0x0401u);
                CHECK(g_atl_seen_wp == (WPARAM)0x100u);
                CHECK(g_atl_seen_lp == (LPARAM)0x200u);
            }
            pFree(thunk);
        }
    }
    FreeLibrary(mod);
}

int main(void)
{
    test_pagefile_exec_mapping();
    test_sec_image_mapping();
    test_backup_read_large();
    test_atlthunk_exec();
    if (fails) {
        printf("WAVE_1127 FAIL (%d failures)\n", fails);
        return 1;
    }
    printf("WAVE_1127 OK\n");
    return 0;
}

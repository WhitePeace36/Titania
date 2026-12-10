/* Wave 623 regression test: ntdll:virtual (cross-process SEC_IMAGE + offset + zero_bits + ReadProcessMemory probes),
 * kernel32:actctx + sxs:sxs (eager resolution, windowClass/DLL sections, CLR class/surrogate + AssemblyMetadata,
 * QueryActCtxW classes 2 & 3, UTF-16BE manifests), kernel32:debugger (EXCEPTION_NESTED_CALL + AeDebug JIT launch),
 * xmllite:reader (PI / QName colon & root-end-tag validation). */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>

static int g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

typedef LONG (WINAPI *pNtMapViewOfSection_t)(HANDLE, HANDLE, PVOID *, ULONG_PTR, SIZE_T,
                                             PLARGE_INTEGER, PSIZE_T, ULONG, ULONG, ULONG);
typedef LONG (WINAPI *pNtUnmapViewOfSection_t)(HANDLE, PVOID);

/* ---- Area 1: ntdll:virtual ---- */
static void test_ntdll_virtual(const char *self_exe)
{
    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    pNtMapViewOfSection_t pMap = (pNtMapViewOfSection_t)(void *)GetProcAddress(ntdll, "NtMapViewOfSection");
    pNtUnmapViewOfSection_t pUnmap = (pNtUnmapViewOfSection_t)(void *)GetProcAddress(ntdll, "NtUnmapViewOfSection");
    CHECK(pMap && pUnmap, "missing NtMapViewOfSection/NtUnmapViewOfSection");
    if (!pMap || !pUnmap) return;

    char sysdir[MAX_PATH] = {0}, path[MAX_PATH] = {0};
    GetSystemDirectoryA(sysdir, sizeof(sysdir));
    snprintf(path, sizeof(path), "%s\\ntdll.dll", sysdir);

    HANDLE hf = CreateFileA(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_DELETE, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "CreateFile(%s) failed: %lu", path, GetLastError());
    if (hf == INVALID_HANDLE_VALUE) return;

    HANDLE hsec = CreateFileMappingA(hf, NULL, PAGE_READONLY | SEC_IMAGE, 0, 0, NULL);
    CloseHandle(hf);
    CHECK(hsec != NULL, "CreateFileMapping(SEC_IMAGE) failed: %lu", GetLastError());
    if (!hsec) return;

    char cmd[MAX_PATH + 32];
    snprintf(cmd, sizeof(cmd), "\"%s\" --child-sleep", self_exe);
    STARTUPINFOA si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof(si));
    memset(&pi, 0, sizeof(pi));
    si.cb = sizeof(si);
    BOOL ok = CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);
    CHECK(ok, "CreateProcess(--child-sleep) failed: %lu", GetLastError());
    if (!ok) { CloseHandle(hsec); return; }

    void *base1 = NULL, *base2 = NULL;
    SIZE_T sz1 = 0, sz2 = 0;
    ULONG_PTR zbits = (sizeof(void *) == 8) ? (ULONG_PTR)0x7fffffff : 0;
    LONG st1 = pMap(hsec, pi.hProcess, &base1, zbits, 0, NULL, &sz1, 1 /* ViewShare */, 0, PAGE_READONLY);
    CHECK((st1 == 0 || st1 == 0x40000003L) && base1 != NULL && sz1 > 0x10000,
          "NtMapViewOfSection(off=0) st=0x%lx base=%p sz=%zu", (unsigned long)st1, base1, (size_t)sz1);
    if (sizeof(void *) == 8 && base1) {
        CHECK(((uintptr_t)base1 + sz1 - 1) <= 0x7fffffffULL,
              "zero_bits=0x7fffffff not honored: base=%p sz=%zu", base1, (size_t)sz1);
    }

    LARGE_INTEGER off;
    off.QuadPart = 0x10000;
    LONG st2 = pMap(hsec, pi.hProcess, &base2, 0, 0, &off, &sz2, 1, 0, PAGE_READONLY);
    CHECK((st2 == 0 || st2 == 0x40000003L) && base2 != NULL && sz2 == sz1 - 0x10000,
          "NtMapViewOfSection(off=0x10000) st=0x%lx base=%p sz2=%zu expected=%zu",
          (unsigned long)st2, base2, (size_t)sz2, (size_t)(sz1 - 0x10000));

    if (base1 && base2 && sz2 >= 0x1000) {
        BYTE b1[4096], b2[4096];
        SIZE_T r1 = 0, r2 = 0;
        CHECK(ReadProcessMemory(pi.hProcess, (const char *)base1 + 0x10000, b1, sizeof(b1), &r1) && r1 == sizeof(b1),
              "ReadProcessMemory(base1+0x10000) failed: %lu r=%zu", GetLastError(), (size_t)r1);
        CHECK(ReadProcessMemory(pi.hProcess, base2, b2, sizeof(b2), &r2) && r2 == sizeof(b2),
              "ReadProcessMemory(base2) failed: %lu r=%zu", GetLastError(), (size_t)r2);
        CHECK(memcmp(b1, b2, sizeof(b1)) == 0, "SEC_IMAGE offset=0x10000 view bytes mismatch");

        /* Probe bad out-buffer / bad done-pointer without faulting */
        SIZE_T dummy = 0;
        CHECK(!ReadProcessMemory(pi.hProcess, base1, (void *)(uintptr_t)0xdead, 16, &dummy),
              "ReadProcessMemory(bad buf) should fail");
        CHECK(!ReadProcessMemory(pi.hProcess, base1, b1, 16, (SIZE_T *)(uintptr_t)0xdead),
              "ReadProcessMemory(bad done) should fail");
    }

    if (base2) CHECK(pUnmap(pi.hProcess, base2) == 0, "NtUnmapViewOfSection(base2) failed");
    if (base1) CHECK(pUnmap(pi.hProcess, base1) == 0, "NtUnmapViewOfSection(base1) failed");

    TerminateProcess(pi.hProcess, 0);
    WaitForSingleObject(pi.hProcess, 5000);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    CloseHandle(hsec);
}

/* ---- Area 2: kernel32:actctx + sxs:sxs ---- */
struct strsec_hdr_t {
    DWORD magic;
    ULONG size;
    DWORD unk1[3];
    ULONG count;
    ULONG index_offset;
    DWORD unk2[2];
    ULONG global_offset;
    ULONG global_len;
};
struct wc_redir_t {
    ULONG size, res, name_len, name_offset, module_len, module_offset;
};
struct clr_surr_t {
    ULONG size, res;
    GUID clsid;
    ULONG ver_offset, ver_len, name_offset, name_len;
};

static BOOL write_all(const char *path, const void *buf, DWORD len)
{
    HANDLE h = CreateFileA(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) return FALSE;
    DWORD wr = 0;
    BOOL ok = WriteFile(h, buf, len, &wr, NULL) && wr == len;
    CloseHandle(h);
    return ok;
}

static void test_actctx_sxs(void)
{
    char tmp[MAX_PATH] = {0}, dir[MAX_PATH] = {0};
    GetTempPathA(sizeof(tmp), tmp);
    snprintf(dir, sizeof(dir), "%ssec623_actctx_%lu", tmp, (unsigned long)GetCurrentProcessId());
    CreateDirectoryA(dir, NULL);

    char p_dep1[MAX_PATH], p_dep2[MAX_PATH], p_main[MAX_PATH], p_u16[MAX_PATH];
    snprintf(p_dep1, sizeof(p_dep1), "%s\\testdep1.manifest", dir);
    snprintf(p_dep2, sizeof(p_dep2), "%s\\testdep2.manifest", dir);
    snprintf(p_main, sizeof(p_main), "%s\\main_wndcls.manifest", dir);
    snprintf(p_u16, sizeof(p_u16), "%s\\utf16be.manifest", dir);

    static const char m_dep1[] =
        "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\n"
        "<assembly xmlns=\"urn:schemas-microsoft-com:asm.v1\" manifestVersion=\"1.0\">\n"
        "  <assemblyIdentity type=\"win32\" name=\"testdep1\" version=\"1.2.3.4\"/>\n"
        "  <file name=\"testlib1.dll\">\n"
        "    <windowClass>wndClass1</windowClass>\n"
        "    <windowClass versioned=\"yes\">wndClass2</windowClass>\n"
        "  </file>\n"
        "  <file name=\"testlib1b.dll\"/>\n"
        "</assembly>\n";
    static const char m_dep2[] =
        "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\n"
        "<assembly xmlns=\"urn:schemas-microsoft-com:asm.v1\" manifestVersion=\"1.0\">\n"
        "  <assemblyIdentity type=\"win32\" name=\"testdep2\" version=\"2.3.4.5\"/>\n"
        "  <file name=\"testlib2.dll\">\n"
        "    <windowClass versioned=\"no\">wndClass3</windowClass>\n"
        "    <windowClass>wndClass4</windowClass>\n"
        "  </file>\n"
        "  <file name=\"testlib2b.dll\"/>\n"
        "</assembly>\n";
    static const char m_main[] =
        "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\n"
        "<assembly xmlns=\"urn:schemas-microsoft-com:asm.v1\" manifestVersion=\"1.0\">\n"
        "  <assemblyIdentity type=\"win32\" name=\"comtest\" version=\"1.0.0.0\"/>\n"
        "  <dependency><dependentAssembly>\n"
        "    <assemblyIdentity type=\"win32\" name=\"testdep1\" version=\"1.2.3.4\"/>\n"
        "  </dependentAssembly></dependency>\n"
        "  <dependency><dependentAssembly>\n"
        "    <assemblyIdentity type=\"win32\" name=\"testdep2\" version=\"2.3.4.5\"/>\n"
        "  </dependentAssembly></dependency>\n"
        "  <clrClass clsid=\"{11111111-2222-3333-4444-555555555555}\" name=\"DLL.Test\" runtimeVersion=\"v4.0.0.0\"/>\n"
        "  <clrSurrogate clsid=\"{66666666-7777-8888-9999-aaaaaaaaaaaa}\" name=\"Surrogate.Test\" runtimeVersion=\"v4.0.0.1\"/>\n"
        "</assembly>\n";

    CHECK(write_all(p_dep1, m_dep1, (DWORD)strlen(m_dep1)), "write dep1");
    CHECK(write_all(p_dep2, m_dep2, (DWORD)strlen(m_dep2)), "write dep2");
    CHECK(write_all(p_main, m_main, (DWORD)strlen(m_main)), "write main");

    ACTCTXA ac;
    memset(&ac, 0, sizeof(ac));
    ac.cbSize = sizeof(ac);
    ac.lpSource = p_main;
    HANDLE hctx = CreateActCtxA(&ac);
    CHECK(hctx != INVALID_HANDLE_VALUE, "CreateActCtxA failed: %lu", GetLastError());

    /* Delete files immediately (mirrors kernel32:actctx test_wndclass_section) */
    DeleteFileA(p_dep1);
    DeleteFileA(p_dep2);
    DeleteFileA(p_main);

    if (hctx != INVALID_HANDLE_VALUE) {
        ULONG_PTR cookie = 0;
        CHECK(ActivateActCtx(hctx, &cookie), "ActivateActCtx failed");

        ACTCTX_SECTION_KEYED_DATA d1, d2;
        memset(&d1, 0, sizeof(d1)); d1.cbSize = sizeof(d1);
        memset(&d2, 0, sizeof(d2)); d2.cbSize = sizeof(d2);
        CHECK(FindActCtxSectionStringW(0, NULL, ACTIVATION_CONTEXT_SECTION_WINDOW_CLASS_REDIRECTION, L"wndClass1", &d1),
              "FindActCtxSectionStringW(wndClass1) failed: %lu", GetLastError());
        CHECK(FindActCtxSectionStringW(0, NULL, ACTIVATION_CONTEXT_SECTION_WINDOW_CLASS_REDIRECTION, L"wndClass3", &d2),
              "FindActCtxSectionStringW(wndClass3) failed: %lu", GetLastError());
        if (d1.lpSectionBase && d1.lpData && d2.lpData) {
            const struct strsec_hdr_t *sh = (const struct strsec_hdr_t *)d1.lpSectionBase;
            CHECK(sh->magic == 0x64487353u && sh->count == 4 && sh->size == 44,
                  "wndclass section header magic=0x%lx count=%lu size=%lu", sh->magic, sh->count, sh->size);
            CHECK(d1.lpSectionBase == d2.lpSectionBase && d1.ulSectionTotalLength == d2.ulSectionTotalLength,
                  "wndclass section base mismatch");
            const struct wc_redir_t *w1 = (const struct wc_redir_t *)d1.lpData;
            const struct wc_redir_t *w2 = (const struct wc_redir_t *)d2.lpData;
            const WCHAR *n1 = (const WCHAR *)((const BYTE *)w1 + w1->name_offset);
            const WCHAR *n2 = (const WCHAR *)((const BYTE *)w2 + w2->name_offset);
            CHECK(lstrcmpW(n1, L"1.2.3.4!wndClass1") == 0, "wndClass1 redirected mismatch");
            CHECK(lstrcmpW(n2, L"wndClass3") == 0, "wndClass3 unversioned mismatch");
            const WCHAR *m_inline = (const WCHAR *)((const BYTE *)w1 + w1->size + w1->name_len + sizeof(WCHAR));
            const WCHAR *m_sec = (const WCHAR *)((const BYTE *)d1.lpSectionBase + w1->module_offset);
            CHECK(m_inline == m_sec && lstrcmpW(m_sec, L"testlib1.dll") == 0, "wndClass1 module_offset mismatch");
        }

        /* DLL redirection section */
        memset(&d1, 0, sizeof(d1)); d1.cbSize = sizeof(d1);
        memset(&d2, 0, sizeof(d2)); d2.cbSize = sizeof(d2);
        CHECK(FindActCtxSectionStringW(0, NULL, ACTIVATION_CONTEXT_SECTION_DLL_REDIRECTION, L"testlib1.dll", &d1),
              "FindActCtxSectionStringW(testlib1.dll) failed");
        CHECK(FindActCtxSectionStringW(0, NULL, ACTIVATION_CONTEXT_SECTION_DLL_REDIRECTION, L"testlib2.dll", &d2),
              "FindActCtxSectionStringW(testlib2.dll) failed");
        if (d1.lpSectionBase && d2.lpSectionBase) {
            const struct strsec_hdr_t *sh = (const struct strsec_hdr_t *)d1.lpSectionBase;
            CHECK(sh->magic == 0x64487353u && sh->count == 4 && d1.lpSectionBase == d2.lpSectionBase,
                  "dll redirect section mismatch count=%lu", sh->count);
        }

        /* CLR class + AssemblyMetadata */
        static const GUID clsid_clr = {0x11111111,0x2222,0x3333,{0x44,0x44,0x55,0x55,0x55,0x55,0x55,0x55}};
        memset(&d1, 0, sizeof(d1)); d1.cbSize = sizeof(d1);
        CHECK(FindActCtxSectionGuid(FIND_ACTCTX_SECTION_KEY_RETURN_ASSEMBLY_METADATA, NULL,
                                    ACTIVATION_CONTEXT_SECTION_COM_SERVER_REDIRECTION, &clsid_clr, &d1),
              "FindActCtxSectionGuid(clrClass) failed: %lu", GetLastError());
        if (d1.lpData && d1.ulLength >= 120 && d1.lpSectionBase) {
            const BYTE *b = (const BYTE *)d1.lpData;
            ULONG name_len = 0, name_off = 0, clr_len = 0, clr_off = 0;
            memcpy(&name_len, b + 76, 4);
            memcpy(&name_off, b + 80, 4);
            memcpy(&clr_len, b + 92, 4);
            memcpy(&clr_off, b + 96, 4);
            const WCHAR *com_mod = (const WCHAR *)((const BYTE *)d1.lpSectionBase + name_off);
            CHECK(name_len == 22 && lstrcmpW(com_mod, L"MSCOREE.DLL") == 0,
                  "clrClass comclass module mismatch len=%lu", name_len);
            CHECK(clr_off == 120 && clr_len >= 44 && clr_off + clr_len <= d1.ulLength,
                  "clrClass sub-record invalid len=%lu off=%lu", clr_len, clr_off);
            if (clr_off == 120 && clr_len >= 44) {
                const BYTE *cd = b + clr_off;
                ULONG csz = 0, cres1 = 0, cmlen = 0, cmoff = 0;
                memcpy(&csz, cd + 0, 4);
                memcpy(&cres1, cd + 8, 4);
                memcpy(&cmlen, cd + 12, 4);
                memcpy(&cmoff, cd + 16, 4);
                const WCHAR *clr_mod = (const WCHAR *)((const BYTE *)d1.lpSectionBase + cmoff);
                CHECK(csz == 44 && cres1 == 2 && cmlen == 22 && lstrcmpW(clr_mod, L"mscoree.dll") == 0,
                      "clrclass_data ABI mismatch sz=%lu res1=%lu mlen=%lu", csz, cres1, cmlen);
            }
            CHECK(d1.AssemblyMetadata.lpInformation != NULL && d1.AssemblyMetadata.lpSectionBase != NULL,
                  "clrClass AssemblyMetadata missing");
            if (d1.AssemblyMetadata.lpInformation && d1.AssemblyMetadata.lpSectionBase) {
                const struct strsec_hdr_t *ash = (const struct strsec_hdr_t *)d1.AssemblyMetadata.lpSectionBase;
                CHECK(ash->magic == 0x64487353u && ash->size == 44,
                      "AssemblyMetadata section header magic=0x%lx size=%lu", ash->magic, ash->size);
                const BYTE *ai = (const BYTE *)d1.AssemblyMetadata.lpInformation;
                ULONG id_len = 0, id_off = 0, ai_sz = 0, ai_flags = 0;
                memcpy(&ai_sz, ai + 0, 4);
                memcpy(&ai_flags, ai + 4, 4);
                memcpy(&id_len, ai + 8, 4);
                memcpy(&id_off, ai + 12, 4);
                const WCHAR *idw = (const WCHAR *)((const BYTE *)d1.AssemblyMetadata.lpSectionBase + id_off);
                CHECK(ai_sz == 112 && (ai_flags & 1u) != 0 && id_len > 0 &&
                      lstrcmpW(idw, L"comtest,type=\"win32\",version=\"1.0.0.0\"") == 0,
                      "AssemblyMetadata encoded_id/hdr mismatch sz=%lu flags=%lu", ai_sz, ai_flags);
            }
        }

        /* CLR surrogate (section 9) */
        static const GUID clsid_surr = {0x66666666,0x7777,0x8888,{0x99,0x99,0xaa,0xaa,0xaa,0xaa,0xaa,0xaa}};
        memset(&d2, 0, sizeof(d2)); d2.cbSize = sizeof(d2);
        CHECK(FindActCtxSectionGuid(FIND_ACTCTX_SECTION_KEY_RETURN_ASSEMBLY_METADATA, NULL,
                                    ACTIVATION_CONTEXT_SECTION_CLR_SURROGATES, &clsid_surr, &d2),
              "FindActCtxSectionGuid(clrSurrogate) failed: %lu", GetLastError());
        if (d2.lpData && d2.ulLength >= sizeof(struct clr_surr_t)) {
            const struct clr_surr_t *s = (const struct clr_surr_t *)d2.lpData;
            const WCHAR *vw = (const WCHAR *)((const BYTE *)s + s->ver_offset);
            const WCHAR *nw = (const WCHAR *)((const BYTE *)s + s->name_offset);
            CHECK(s->size == 40 && lstrcmpW(vw, L"v4.0.0.1") == 0 && lstrcmpW(nw, L"Surrogate.Test") == 0,
                  "clrSurrogate data mismatch");
        }

        /* QueryActCtxW class 2 & class 3 */
        BYTE qbuf[2048];
        SIZE_T written = 0;
        CHECK(QueryActCtxW(0, hctx, NULL, ActivationContextDetailedInformation, qbuf, sizeof(qbuf), &written),
              "QueryActCtxW(class 2) failed: %lu", GetLastError());
        const ACTIVATION_CONTEXT_DETAILED_INFORMATION *di = (const ACTIVATION_CONTEXT_DETAILED_INFORMATION *)qbuf;
        CHECK(di->ulFormatVersion == 1 && di->ulAssemblyCount == 3 && di->ulRootManifestPathChars > 0,
              "QueryActCtxW(class 2) fmt=%lu cnt=%lu rchars=%lu",
              di->ulFormatVersion, di->ulAssemblyCount, di->ulRootManifestPathChars);

        DWORD idx = 1;
        CHECK(QueryActCtxW(0, hctx, &idx, AssemblyDetailedInformationInActivationContext, qbuf, sizeof(qbuf), &written),
              "QueryActCtxW(class 3, idx=1) failed: %lu", GetLastError());
        const ACTIVATION_CONTEXT_ASSEMBLY_DETAILED_INFORMATION *ai = (const ACTIVATION_CONTEXT_ASSEMBLY_DETAILED_INFORMATION *)qbuf;
        CHECK(ai->lpAssemblyEncodedAssemblyIdentity &&
              lstrcmpW(ai->lpAssemblyEncodedAssemblyIdentity, L"comtest,type=\"win32\",version=\"1.0.0.0\"") == 0,
              "QueryActCtxW(class 3, idx=1) identity mismatch");

        idx = 2;
        CHECK(QueryActCtxW(0, hctx, &idx, AssemblyDetailedInformationInActivationContext, qbuf, sizeof(qbuf), &written),
              "QueryActCtxW(class 3, idx=2) failed: %lu", GetLastError());
        ai = (const ACTIVATION_CONTEXT_ASSEMBLY_DETAILED_INFORMATION *)qbuf;
        CHECK(ai->ulFileCount == 2, "QueryActCtxW(class 3, idx=2) fileCount=%lu", ai->ulFileCount);

        DeactivateActCtx(0, cookie);
        ReleaseActCtx(hctx);
    }

    /* UTF-16BE manifest test */
    static const char u16_src[] =
        "<?xml version=\"1.0\" encoding=\"UTF-16\" standalone=\"yes\"?>\n"
        "<assembly xmlns=\"urn:schemas-microsoft-com:asm.v1\" manifestVersion=\"1.0\">\n"
        "  <assemblyIdentity type=\"win32\" name=\"u16test\" version=\"1.0.0.0\"/>\n"
        "  <file name=\"u16.dll\">\n"
        "    <windowClass>U16Class</windowClass>\n"
        "  </file>\n"
        "</assembly>\n";
    size_t slen = strlen(u16_src);
    BYTE *be = (BYTE *)malloc(2 + slen * 2);
    if (be) {
        be[0] = 0xFE; be[1] = 0xFF;
        for (size_t i = 0; i < slen; i++) { be[2 + i * 2] = 0; be[2 + i * 2 + 1] = (BYTE)u16_src[i]; }
        CHECK(write_all(p_u16, be, (DWORD)(2 + slen * 2)), "write utf16be");
        free(be);
        memset(&ac, 0, sizeof(ac));
        ac.cbSize = sizeof(ac);
        ac.lpSource = p_u16;
        HANDLE hu = CreateActCtxA(&ac);
        DeleteFileA(p_u16);
        CHECK(hu != INVALID_HANDLE_VALUE, "CreateActCtxA(UTF-16BE) failed: %lu", GetLastError());
        if (hu != INVALID_HANDLE_VALUE) {
            ULONG_PTR ck = 0;
            ActivateActCtx(hu, &ck);
            ACTCTX_SECTION_KEYED_DATA d;
            memset(&d, 0, sizeof(d)); d.cbSize = sizeof(d);
            CHECK(FindActCtxSectionStringW(0, NULL, ACTIVATION_CONTEXT_SECTION_WINDOW_CLASS_REDIRECTION, L"U16Class", &d),
                  "UTF-16BE windowClass lookup failed: %lu", GetLastError());
            DeactivateActCtx(0, ck);
            ReleaseActCtx(hu);
        }
    }
    RemoveDirectoryA(dir);
}

/* ---- Area 3: kernel32:debugger (EXCEPTION_NESTED_CALL + AeDebug) ---- */
static LONG WINAPI dummy_uef(EXCEPTION_POINTERS *ep)
{
    (void)ep;
    return EXCEPTION_EXECUTE_HANDLER;
}

static int run_aedebug_debugger(DWORD pid, HANDLE ev)
{
    if (!DebugActiveProcess(pid)) return 10;
    SetEvent(ev);
    CloseHandle(ev);
    int saw_av = 0;
    for (int i = 0; i < 200; i++) {
        DEBUG_EVENT de;
        if (!WaitForDebugEvent(&de, 3000)) break;
        DWORD cont = DBG_CONTINUE;
        if (de.dwDebugEventCode == EXCEPTION_DEBUG_EVENT) {
            DWORD code = de.u.Exception.ExceptionRecord.ExceptionCode;
            if (code == EXCEPTION_ACCESS_VIOLATION) {
                saw_av = 1;
                cont = DBG_EXCEPTION_NOT_HANDLED;
            } else if (code != EXCEPTION_BREAKPOINT) {
                cont = DBG_EXCEPTION_NOT_HANDLED;
            }
        }
        ContinueDebugEvent(de.dwProcessId, de.dwThreadId, cont);
        if (de.dwDebugEventCode == EXIT_PROCESS_DEBUG_EVENT) break;
    }
    DebugActiveProcessStop(pid);
    return saw_av ? 0 : 11;
}

static void test_debugger_aedebug(const char *self_exe)
{
    /* 1. EXCEPTION_NESTED_CALL -> EXCEPTION_CONTINUE_SEARCH without calling top-level filter */
    LPTOP_LEVEL_EXCEPTION_FILTER prev = SetUnhandledExceptionFilter(dummy_uef);
    EXCEPTION_RECORD er;
    CONTEXT ctx;
    memset(&er, 0, sizeof(er));
    memset(&ctx, 0, sizeof(ctx));
    er.ExceptionCode = EXCEPTION_ACCESS_VIOLATION;
    er.ExceptionFlags = 0x10 /* EXCEPTION_NESTED_CALL */;
    EXCEPTION_POINTERS ep = { &er, &ctx };
    LONG r = UnhandledExceptionFilter(&ep);
    SetUnhandledExceptionFilter(prev);
    CHECK(r == EXCEPTION_CONTINUE_SEARCH, "UEF(EXCEPTION_NESTED_CALL) returned %ld, expected 0", r);

    /* 2. AeDebug JIT launch */
    HKEY hk = NULL;
    DWORD disp = 0;
    LONG rc = RegCreateKeyExA(HKEY_LOCAL_MACHINE, "Software\\Microsoft\\Windows NT\\CurrentVersion\\AeDebug",
                              0, NULL, 0, KEY_READ | KEY_WRITE, NULL, &hk, &disp);
    CHECK(rc == ERROR_SUCCESS && hk != NULL, "RegCreateKeyEx(AeDebug) failed: %ld", rc);
    if (rc != ERROR_SUCCESS || !hk) return;

    char old_auto[64] = {0}, old_dbg[512] = {0};
    DWORD old_auto_t = 0, old_auto_sz = sizeof(old_auto), old_dbg_t = 0, old_dbg_sz = sizeof(old_dbg);
    BOOL had_auto = (RegQueryValueExA(hk, "Auto", NULL, &old_auto_t, (BYTE *)old_auto, &old_auto_sz) == ERROR_SUCCESS);
    BOOL had_dbg = (RegQueryValueExA(hk, "Debugger", NULL, &old_dbg_t, (BYTE *)old_dbg, &old_dbg_sz) == ERROR_SUCCESS);

    char marker_name[64];
    snprintf(marker_name, sizeof(marker_name), "Local\\Sec623AeDbg_%lu", (unsigned long)GetCurrentProcessId());
    HANDLE hmark = CreateEventA(NULL, TRUE, FALSE, marker_name);

    char dbg_cmd[MAX_PATH + 128];
    snprintf(dbg_cmd, sizeof(dbg_cmd), "\"%s\" --aedbg %%ld %%ld %s", self_exe, marker_name);
    RegSetValueExA(hk, "Auto", 0, REG_SZ, (const BYTE *)"1", 2);
    RegSetValueExA(hk, "Debugger", 0, REG_SZ, (const BYTE *)dbg_cmd, (DWORD)strlen(dbg_cmd) + 1);

    char child_cmd[MAX_PATH + 32];
    snprintf(child_cmd, sizeof(child_cmd), "\"%s\" --aecrash", self_exe);
    STARTUPINFOA si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof(si));
    memset(&pi, 0, sizeof(pi));
    si.cb = sizeof(si);
    BOOL ok = CreateProcessA(NULL, child_cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);
    CHECK(ok, "CreateProcess(--aecrash) failed: %lu", GetLastError());
    if (ok) {
        DWORD wr = WaitForSingleObject(pi.hProcess, 10000);
        DWORD ec = 0;
        GetExitCodeProcess(pi.hProcess, &ec);
        CHECK(wr == WAIT_OBJECT_0, "AeDebug child timed out (wr=%lu)", wr);
        CHECK(ec == EXCEPTION_ACCESS_VIOLATION, "AeDebug child exit=0x%lx expected 0x%lx",
              (unsigned long)ec, (unsigned long)EXCEPTION_ACCESS_VIOLATION);
        CHECK(WaitForSingleObject(hmark, 2000) == WAIT_OBJECT_0, "AeDebug debugger did not run/see AV");
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    }

    if (had_auto) RegSetValueExA(hk, "Auto", 0, old_auto_t, (const BYTE *)old_auto, old_auto_sz);
    else RegDeleteValueA(hk, "Auto");
    if (had_dbg) RegSetValueExA(hk, "Debugger", 0, old_dbg_t, (const BYTE *)old_dbg, old_dbg_sz);
    else RegDeleteValueA(hk, "Debugger");
    RegCloseKey(hk);
    if (hmark) CloseHandle(hmark);
}

/* ---- Area 4: xmllite:reader ---- */
typedef struct IXmlReaderVtbl_ {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(void *, REFIID, void **);
    ULONG (STDMETHODCALLTYPE *AddRef)(void *);
    ULONG (STDMETHODCALLTYPE *Release)(void *);
    HRESULT (STDMETHODCALLTYPE *SetInput)(void *, IUnknown *);
    HRESULT (STDMETHODCALLTYPE *GetProperty)(void *, UINT, LONG_PTR *);
    HRESULT (STDMETHODCALLTYPE *SetProperty)(void *, UINT, LONG_PTR);
    HRESULT (STDMETHODCALLTYPE *Read)(void *, int *);
    HRESULT (STDMETHODCALLTYPE *GetNodeType)(void *, int *);
    HRESULT (STDMETHODCALLTYPE *MoveToFirstAttribute)(void *);
    HRESULT (STDMETHODCALLTYPE *MoveToNextAttribute)(void *);
    HRESULT (STDMETHODCALLTYPE *MoveToElement)(void *);
    HRESULT (STDMETHODCALLTYPE *GetQualifiedName)(void *, LPCWSTR *, UINT *);
    HRESULT (STDMETHODCALLTYPE *GetNamespaceUri)(void *, LPCWSTR *, UINT *);
    HRESULT (STDMETHODCALLTYPE *GetLocalName)(void *, LPCWSTR *, UINT *);
    HRESULT (STDMETHODCALLTYPE *GetPrefix)(void *, LPCWSTR *, UINT *);
    HRESULT (STDMETHODCALLTYPE *GetValue)(void *, LPCWSTR *, UINT *);
} IXmlReaderVtbl_;
typedef struct IXmlReader_ { const IXmlReaderVtbl_ *lpVtbl; } IXmlReader_;

static HRESULT xml_read_first(HRESULT (WINAPI *pCreate)(REFIID, void **, void *), const char *xml, int *out_type)
{
    static const GUID iid_reader = {0x7279fc81,0x709d,0x4095,{0xb6,0x3d,0x69,0xfe,0x4b,0x0d,0x90,0x30}};
    IXmlReader_ *rdr = NULL;
    HRESULT hr = pCreate(&iid_reader, (void **)&rdr, NULL);
    if (FAILED(hr) || !rdr) return hr;
    IStream *stm = NULL;
    hr = CreateStreamOnHGlobal(NULL, TRUE, &stm);
    if (SUCCEEDED(hr) && stm) {
        ULONG wr = 0;
        IStream_Write(stm, xml, (ULONG)strlen(xml), &wr);
        LARGE_INTEGER z = {{0, 0}};
        IStream_Seek(stm, z, STREAM_SEEK_SET, NULL);
        rdr->lpVtbl->SetInput(rdr, (IUnknown *)stm);
        int nt = 0;
        hr = rdr->lpVtbl->Read(rdr, &nt);
        if (out_type) *out_type = nt;
        IStream_Release(stm);
    }
    rdr->lpVtbl->Release(rdr);
    return hr;
}

static void test_xmllite_reader(void)
{
    HMODULE hm = LoadLibraryA("xmllite.dll");
    CHECK(hm != NULL, "LoadLibrary(xmllite.dll) failed: %lu", GetLastError());
    if (!hm) return;
    HRESULT (WINAPI *pCreate)(REFIID, void **, void *) =
        (HRESULT (WINAPI *)(REFIID, void **, void *))(void *)GetProcAddress(hm, "CreateXmlReader");
    CHECK(pCreate != NULL, "GetProcAddress(CreateXmlReader) failed");
    if (!pCreate) { FreeLibrary(hm); return; }

    int nt = -1;
    CHECK(xml_read_first(pCreate, "<?pi:pi?>", &nt) == (HRESULT)0xC00CEE63L, "<?pi:pi?> expected NC_E_NAMECOLON");
    CHECK(xml_read_first(pCreate, "<?:pi ?>", &nt) == (HRESULT)0xC00CEE4AL, "<?:pi ?> expected WC_E_PI");
    CHECK(xml_read_first(pCreate, "<?-pi ?>", &nt) == (HRESULT)0xC00CEE4AL, "<?-pi ?> expected WC_E_PI");
    CHECK(xml_read_first(pCreate, "<?pi data?>", &nt) == S_OK && nt == 7 /* ProcessingInstruction */,
          "<?pi data?> expected S_OK + PI (nt=%d)", nt);
    CHECK(xml_read_first(pCreate, "<:a/>", &nt) == (HRESULT)0xC00CEE61L, "<:a/> expected NC_E_QNAMECHARACTER");
    CHECK(xml_read_first(pCreate, "<a:1/>", &nt) == (HRESULT)0xC00CEE61L, "<a:1/> expected NC_E_QNAMECHARACTER");
    CHECK(xml_read_first(pCreate, "<a:b:c/>", &nt) == (HRESULT)0xC00CEE62L, "<a:b:c/> expected NC_E_QNAMECOLON");
    CHECK(xml_read_first(pCreate, "</a>", &nt) == (HRESULT)0xC00CEE61L, "</a> expected NC_E_QNAMECHARACTER");
    FreeLibrary(hm);
}

int main(int argc, char **argv)
{
    if (argc >= 2 && strcmp(argv[1], "--child-sleep") == 0) {
        Sleep(15000);
        return 0;
    }
    if (argc >= 2 && strcmp(argv[1], "--aecrash") == 0) {
        SetErrorMode(0);
        SetUnhandledExceptionFilter(NULL);
        *(volatile int *)(uintptr_t)0 = 1;
        return 0;
    }
    if (argc >= 5 && strcmp(argv[1], "--aedbg") == 0) {
        DWORD pid = (DWORD)strtoul(argv[2], NULL, 10);
        HANDLE ev = (HANDLE)(uintptr_t)strtoull(argv[3], NULL, 10);
        int rc = run_aedebug_debugger(pid, ev);
        if (rc == 0) {
            HANDLE hm = OpenEventA(EVENT_MODIFY_STATE, FALSE, argv[4]);
            if (hm) { SetEvent(hm); CloseHandle(hm); }
        }
        return rc;
    }

    char self_exe[MAX_PATH] = {0};
    GetModuleFileNameA(NULL, self_exe, sizeof(self_exe));

    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    test_ntdll_virtual(self_exe);
    test_actctx_sxs();
    test_debugger_aedebug(self_exe);
    test_xmllite_reader();
    CoUninitialize();

    if (g_fail) {
        fprintf(stderr, "SEC_CRASH_623 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("SEC_CRASH_623 OK\n");
    return 0;
}

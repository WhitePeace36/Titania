/* Wave AY 1439 regression test:
 * 1. WinVerifyTrust WTD_STATEACTION_VERIFY: pd->pWintrustData == &wd (not dangling &dsnap) and
 *    WTD_CHOICE_CERT keeps an owned refcounted leaf CERT_CONTEXT (not dangling &cert_snap).
 * 2. CREATE_SUSPENDED child: EXE IAT stays unresolved while suspended (including after a suspended
 *    CreateRemoteThread) and snaps on ResumeThread (either remote thread or main thread).
 * 3. Job object exit notifications (JOB_OBJECT_MSG_EXIT_PROCESS / ACTIVE_PROCESS_ZERO) are queued
 *    to the associated IOCP before WaitForSingleObject(hProcess) returns (0-ms GQCS never races).
 * 4. Builtin iexplore.exe stubs in Program Files & Program Files (x86) exist, stay alive for
 *    TerminateProcess, and report Win11 IsWow64Process2 machine/nativeMachine parity. */
#include <windows.h>
#include <wincrypt.h>
#include <wintrust.h>
#include <softpub.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "crypt32_trust_fixtures.h"

static int fails;
#define CHECK(c, ...) do { \
    if (!(c)) { \
        printf("FAIL %s:%d: ", __FILE__, __LINE__); \
        printf(__VA_ARGS__); \
        printf(" (gle=%lu)\n", GetLastError()); \
        fails++; \
    } \
} while (0)

typedef LONG (WINAPI *pWinVerifyTrust_t)(HWND, GUID *, LPVOID);
typedef CRYPT_PROVIDER_DATA *(WINAPI *pWTHelperProvDataFromStateData_t)(HANDLE);
typedef CRYPT_PROVIDER_SGNR *(WINAPI *pWTHelperGetProvSignerFromChain_t)(CRYPT_PROVIDER_DATA *, DWORD, BOOL, DWORD);
typedef CRYPT_PROVIDER_CERT *(WINAPI *pWTHelperGetProvCertFromChain_t)(CRYPT_PROVIDER_SGNR *, DWORD);
typedef PCCERT_CONTEXT (WINAPI *pCertCreateCertificateContext_t)(DWORD, const BYTE *, DWORD);
typedef BOOL (WINAPI *pCertFreeCertificateContext_t)(PCCERT_CONTEXT);
typedef BOOL (WINAPI *pIsWow64Process2_t)(HANDLE, USHORT *, USHORT *);

static volatile unsigned char g_clobber_sink;
__attribute__((noinline))
static void clobber_stack(void)
{
    unsigned char buf[8192];
    memset(buf, 0xCC, sizeof(buf));
    g_clobber_sink = buf[0] ^ buf[sizeof(buf) - 1];
}

static void test_wintrust_state_pointers(void)
{
    HMODULE hwt = LoadLibraryA("wintrust.dll");
    HMODULE hcr = LoadLibraryA("crypt32.dll");
    CHECK(hwt != NULL && hcr != NULL, "load wintrust/crypt32");
    if (!hwt || !hcr) return;

    pWinVerifyTrust_t fnWVT = (pWinVerifyTrust_t)GetProcAddress(hwt, "WinVerifyTrust");
    pWTHelperProvDataFromStateData_t fnPD = (pWTHelperProvDataFromStateData_t)GetProcAddress(hwt, "WTHelperProvDataFromStateData");
    pWTHelperGetProvSignerFromChain_t fnSG = (pWTHelperGetProvSignerFromChain_t)GetProcAddress(hwt, "WTHelperGetProvSignerFromChain");
    pWTHelperGetProvCertFromChain_t fnPC = (pWTHelperGetProvCertFromChain_t)GetProcAddress(hwt, "WTHelperGetProvCertFromChain");
    pCertCreateCertificateContext_t fnCC = (pCertCreateCertificateContext_t)GetProcAddress(hcr, "CertCreateCertificateContext");
    pCertFreeCertificateContext_t fnFC = (pCertFreeCertificateContext_t)GetProcAddress(hcr, "CertFreeCertificateContext");
    CHECK(fnWVT && fnPD && fnSG && fnPC && fnCC && fnFC, "resolve wintrust/crypt32 procs");
    if (!fnWVT || !fnPD || !fnSG || !fnPC || !fnCC || !fnFC) return;

    /* 1a. WTD_CHOICE_FILE state pointer identity */
    WCHAR selfw[MAX_PATH];
    DWORD n = GetModuleFileNameW(NULL, selfw, MAX_PATH);
    CHECK(n > 0 && n < MAX_PATH, "GetModuleFileNameW");
    WINTRUST_FILE_INFO fi;
    memset(&fi, 0, sizeof(fi));
    fi.cbStruct = sizeof(fi);
    fi.pcwszFilePath = selfw;
    GUID action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    WINTRUST_DATA wd;
    memset(&wd, 0, sizeof(wd));
    wd.cbStruct = sizeof(wd);
    wd.dwUIChoice = WTD_UI_NONE;
    wd.fdwRevocationChecks = WTD_REVOKE_NONE;
    wd.dwUnionChoice = WTD_CHOICE_FILE;
    wd.pFile = &fi;
    wd.dwStateAction = WTD_STATEACTION_VERIFY;
    fnWVT(NULL, &action, &wd);
    clobber_stack();
    CHECK(wd.hWVTStateData != NULL, "WTD_CHOICE_FILE hWVTStateData");
    CRYPT_PROVIDER_DATA *pd = fnPD(wd.hWVTStateData);
    CHECK(pd != NULL && pd->pWintrustData == &wd,
          "WTD_CHOICE_FILE pd->pWintrustData=%p want=%p", pd ? pd->pWintrustData : NULL, (void *)&wd);
    wd.dwStateAction = WTD_STATEACTION_CLOSE;
    fnWVT(NULL, &action, &wd);
    CHECK(wd.hWVTStateData == NULL, "WTD_CHOICE_FILE state closed");

    /* 1b. WTD_CHOICE_CERT: both pd->pWintrustData and leaf pCert must survive stack clobber */
    PCCERT_CONTEXT cert = fnCC(X509_ASN_ENCODING, tr_fetch3_root, sizeof(tr_fetch3_root));
    CHECK(cert != NULL, "CertCreateCertificateContext");
    if (cert) {
        WINTRUST_CERT_INFO ci;
        memset(&ci, 0, sizeof(ci));
        ci.cbStruct = sizeof(ci);
        ci.pcwszDisplayName = L"test-cert";
        ci.psCertContext = (CERT_CONTEXT *)cert;
        memset(&wd, 0, sizeof(wd));
        wd.cbStruct = sizeof(wd);
        wd.dwUIChoice = WTD_UI_NONE;
        wd.fdwRevocationChecks = WTD_REVOKE_NONE;
        wd.dwUnionChoice = WTD_CHOICE_CERT;
        wd.pCert = &ci;
        wd.dwStateAction = WTD_STATEACTION_VERIFY;
        fnWVT(NULL, &action, &wd);
        clobber_stack();
        CHECK(wd.hWVTStateData != NULL, "WTD_CHOICE_CERT hWVTStateData");
        pd = fnPD(wd.hWVTStateData);
        CHECK(pd != NULL && pd->pWintrustData == &wd,
              "WTD_CHOICE_CERT pd->pWintrustData=%p want=%p", pd ? pd->pWintrustData : NULL, (void *)&wd);
        CRYPT_PROVIDER_SGNR *sg = pd ? fnSG(pd, 0, FALSE, 0) : NULL;
        CHECK(sg != NULL && sg->csCertChain >= 1 && sg->pChainContext != NULL, "WTD_CHOICE_CERT signer/chain");
        CRYPT_PROVIDER_CERT *pc = sg ? fnPC(sg, 0) : NULL;
        CHECK(pc != NULL && pc->pCert != NULL &&
              pc->pCert->cbCertEncoded == sizeof(tr_fetch3_root) &&
              memcmp(pc->pCert->pbCertEncoded, tr_fetch3_root, sizeof(tr_fetch3_root)) == 0,
              "WTD_CHOICE_CERT leaf pCert intact after stack clobber (cb=%lu)",
              (pc && pc->pCert) ? pc->pCert->cbCertEncoded : 0ul);
        if (sg && sg->pChainContext && sg->pChainContext->cChain >= 1 && sg->pChainContext->rgpChain[0]->cElement >= 1) {
            PCCERT_CONTEXT cc0 = sg->pChainContext->rgpChain[0]->rgpElement[0]->pCertContext;
            CHECK(cc0 != NULL && cc0->cbCertEncoded == sizeof(tr_fetch3_root) &&
                  memcmp(cc0->pbCertEncoded, tr_fetch3_root, sizeof(tr_fetch3_root)) == 0,
                  "WTD_CHOICE_CERT chain element 0 cert intact");
        }
        wd.dwStateAction = WTD_STATEACTION_CLOSE;
        fnWVT(NULL, &action, &wd);
        CHECK(wd.hWVTStateData == NULL, "WTD_CHOICE_CERT state closed");
        fnFC(cert);
    }
}

static PVOID find_remote_exe(HANDLE hproc, IMAGE_NT_HEADERS *nt_out)
{
    MEMORY_BASIC_INFORMATION mbi;
    char *addr = NULL;
    while (VirtualQueryEx(hproc, addr, &mbi, sizeof(mbi))) {
        if (mbi.Type == MEM_IMAGE && mbi.BaseAddress == mbi.AllocationBase) {
            IMAGE_DOS_HEADER dos;
            if (ReadProcessMemory(hproc, mbi.BaseAddress, &dos, sizeof(dos), NULL) &&
                dos.e_magic == IMAGE_DOS_SIGNATURE &&
                ReadProcessMemory(hproc, (char *)mbi.BaseAddress + dos.e_lfanew, nt_out, sizeof(*nt_out), NULL) &&
                nt_out->Signature == IMAGE_NT_SIGNATURE &&
                !(nt_out->FileHeader.Characteristics & IMAGE_FILE_DLL)) {
                return mbi.BaseAddress;
            }
        }
        char *next = (char *)mbi.BaseAddress + mbi.RegionSize;
        if (next <= addr) break;
        addr = next;
    }
    return NULL;
}

static BOOL remote_iat_resolved(HANDLE hproc, PVOID base, const IMAGE_NT_HEADERS *nt)
{
    DWORD imp_rva = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].VirtualAddress;
    DWORD imp_sz = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].Size;
    CHECK(imp_rva && imp_sz, "remote import dir present");
    if (!imp_rva || !imp_sz) return FALSE;
    IMAGE_IMPORT_DESCRIPTOR iid;
    CHECK(ReadProcessMemory(hproc, (char *)base + imp_rva, &iid, sizeof(iid), NULL), "read remote IID");
    CHECK(iid.OriginalFirstThunk && iid.FirstThunk, "remote IID thunks");
    if (!iid.OriginalFirstThunk || !iid.FirstThunk) return FALSE;
    ULONG_PTR ft = 0, oft = 0;
    CHECK(ReadProcessMemory(hproc, (char *)base + iid.FirstThunk, &ft, sizeof(ft), NULL), "read remote FT");
    CHECK(ReadProcessMemory(hproc, (char *)base + iid.OriginalFirstThunk, &oft, sizeof(oft), NULL), "read remote OFT");
    CHECK(ft != 0 && oft != 0, "remote thunk non-zero");
    return ft != oft;
}

static void test_suspended_iat_defer(const char *self)
{
    char cmd[MAX_PATH + 128];
    STARTUPINFOA si;
    PROCESS_INFORMATION pi;
    IMAGE_NT_HEADERS nt;

    /* 2a. Suspended child + suspended remote thread -> IAT unresolved until remote thread resumes */
    snprintf(cmd, sizeof(cmd), "\"%s\" --child-exit", self);
    memset(&si, 0, sizeof(si)); si.cb = sizeof(si);
    memset(&pi, 0, sizeof(pi));
    CHECK(CreateProcessA(NULL, cmd, NULL, NULL, FALSE, CREATE_SUSPENDED, NULL, NULL, &si, &pi),
          "CreateProcessA CREATE_SUSPENDED (remote thread)");
    if (pi.hProcess) {
        PVOID base = find_remote_exe(pi.hProcess, &nt);
        CHECK(base != NULL, "find_remote_exe (1)");
        if (base) {
            CHECK(!remote_iat_resolved(pi.hProcess, base, &nt), "IAT must not be resolved while suspended");
            void *exit_thread = (void *)GetProcAddress(GetModuleHandleA("kernel32.dll"), "ExitThread");
            HANDLE rt = CreateRemoteThread(pi.hProcess, NULL, 0, (LPTHREAD_START_ROUTINE)exit_thread,
                                           (PVOID)(ULONG_PTR)0x1234, CREATE_SUSPENDED, NULL);
            CHECK(rt != NULL, "CreateRemoteThread CREATE_SUSPENDED");
            if (rt) {
                CHECK(!remote_iat_resolved(pi.hProcess, base, &nt),
                      "IAT must stay unresolved while remote thread is suspended");
                /* Wait until initial thread reaches suspended start (after protect_sections), then patch
                 * FirstThunk[0] before resume to verify parent-modified slots stay intact while adjacent
                 * unmodified slots snap on resume. */
                CONTEXT ctx;
                memset(&ctx, 0, sizeof(ctx));
                ctx.ContextFlags = CONTEXT_CONTROL;
                CHECK(GetThreadContext(pi.hThread, &ctx), "GetThreadContext(2a)");
                DWORD imp_rva = nt.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].VirtualAddress;
                IMAGE_IMPORT_DESCRIPTOR iid;
                ULONG_PTR ft0 = 0, ft1 = 0, oft1 = 0, sentinel = (ULONG_PTR)0x12345678u;
                BOOL patched = FALSE;
                if (imp_rva && ReadProcessMemory(pi.hProcess, (char *)base + imp_rva, &iid, sizeof(iid), NULL) &&
                    iid.FirstThunk && iid.OriginalFirstThunk &&
                    ReadProcessMemory(pi.hProcess, (char *)base + iid.OriginalFirstThunk + sizeof(ULONG_PTR), &oft1, sizeof(oft1), NULL) &&
                    oft1 != 0) {
                    DWORD oldp = 0;
                    PVOID pg = (PVOID)((ULONG_PTR)((char *)base + iid.FirstThunk) & ~(ULONG_PTR)0xFFF);
                    if (VirtualProtectEx(pi.hProcess, pg, 4096, PAGE_READWRITE, &oldp) &&
                        WriteProcessMemory(pi.hProcess, (char *)base + iid.FirstThunk, &sentinel, sizeof(sentinel), NULL))
                        patched = TRUE;
                }
                CHECK(patched, "patch FirstThunk[0] sentinel before resume");
                CHECK(ResumeThread(rt) == 1, "ResumeThread(rt)");
                CHECK(WaitForSingleObject(rt, 15000) == WAIT_OBJECT_0, "wait remote thread");
                DWORD rc = 0;
                CHECK(GetExitCodeThread(rt, &rc) && rc == 0x1234, "remote thread exit code %#lx", rc);
                if (patched) {
                    CHECK(ReadProcessMemory(pi.hProcess, (char *)base + iid.FirstThunk, &ft0, sizeof(ft0), NULL) &&
                          ft0 == sentinel, "parent-patched FirstThunk[0] preserved (%#Ix)", ft0);
                    CHECK(ReadProcessMemory(pi.hProcess, (char *)base + iid.FirstThunk + sizeof(ULONG_PTR), &ft1, sizeof(ft1), NULL) &&
                          ft1 != 0 && ft1 != oft1, "unmodified FirstThunk[1] snapped (%#Ix vs %#Ix)", ft1, oft1);
                }
                CloseHandle(rt);
            }
        }
        TerminateProcess(pi.hProcess, 0);
        WaitForSingleObject(pi.hProcess, 10000);
        CloseHandle(pi.hProcess);
        CloseHandle(pi.hThread);
    }

    /* 2b. Suspended child resumed via main thread -> IAT unresolved before resume, child runs & exits 42;
     * also verify core KnownDlls (ntdll, kernel32, kernelbase) share identical bases across parent & child. */
    snprintf(cmd, sizeof(cmd), "\"%s\" --child-exit %#Ix %#Ix %#Ix", self,
             (ULONG_PTR)GetModuleHandleA("ntdll.dll"),
             (ULONG_PTR)GetModuleHandleA("kernel32.dll"),
             (ULONG_PTR)GetModuleHandleA("kernelbase.dll"));
    memset(&si, 0, sizeof(si)); si.cb = sizeof(si);
    memset(&pi, 0, sizeof(pi));
    CHECK(CreateProcessA(NULL, cmd, NULL, NULL, FALSE, CREATE_SUSPENDED, NULL, NULL, &si, &pi),
          "CreateProcessA CREATE_SUSPENDED (main thread)");
    if (pi.hProcess) {
        PVOID base = find_remote_exe(pi.hProcess, &nt);
        CHECK(base != NULL, "find_remote_exe (2)");
        if (base)
            CHECK(!remote_iat_resolved(pi.hProcess, base, &nt), "IAT unresolved before main resume");
        CHECK(ResumeThread(pi.hThread) == 1, "ResumeThread(main)");
        CHECK(WaitForSingleObject(pi.hProcess, 15000) == WAIT_OBJECT_0, "wait resumed main child");
        DWORD ec = 0;
        CHECK(GetExitCodeProcess(pi.hProcess, &ec) && ec == 42, "resumed child exit code %lu (want 42)", ec);
        CloseHandle(pi.hProcess);
        CloseHandle(pi.hThread);
    }

    /* 2c. Review finding #2: VirtualProtectEx(PAGE_EXECUTE_READWRITE) on IAT page before ResumeThread must
     * not be clobbered back to load-time PROT_READ by commit_deferred_iat_slots. Place a 0xC3 (ret) in
     * zero padding at the end of the IAT page; child verifies live protection, executes the ret (proving
     * PROT_EXEC was preserved), writes to the page without AV, and verifies unmodified IAT slots snapped. */
    snprintf(cmd, sizeof(cmd), "\"%s\" --child-rw-iat", self);
    memset(&si, 0, sizeof(si)); si.cb = sizeof(si);
    memset(&pi, 0, sizeof(pi));
    CHECK(CreateProcessA(NULL, cmd, NULL, NULL, FALSE, CREATE_SUSPENDED, NULL, NULL, &si, &pi),
          "CreateProcessA CREATE_SUSPENDED (rw-iat)");
    if (pi.hProcess) {
        CONTEXT ctx;
        memset(&ctx, 0, sizeof(ctx));
        ctx.ContextFlags = CONTEXT_CONTROL;
        CHECK(GetThreadContext(pi.hThread, &ctx), "GetThreadContext(2c)");
        PVOID base = find_remote_exe(pi.hProcess, &nt);
        CHECK(base != NULL, "find_remote_exe (2c)");
        if (base) {
            DWORD imp_rva = nt.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].VirtualAddress;
            IMAGE_IMPORT_DESCRIPTOR iid;
            CHECK(imp_rva && ReadProcessMemory(pi.hProcess, (char *)base + imp_rva, &iid, sizeof(iid), NULL),
                  "read IID (2c)");
            PVOID iat_page = (PVOID)((ULONG_PTR)((char *)base + iid.FirstThunk) & ~(ULONG_PTR)0xFFF);
            DWORD old_prot = 0;
            BYTE b_end = 0xFF, ret_op = 0xC3;
            CHECK(VirtualProtectEx(pi.hProcess, iat_page, 4096, PAGE_EXECUTE_READWRITE, &old_prot),
                  "VirtualProtectEx(PAGE_EXECUTE_READWRITE) on IAT page");
            CHECK(old_prot == PAGE_READONLY || old_prot == PAGE_WRITECOPY,
                  "IAT page old_prot=%#lx before VirtualProtectEx", old_prot);
            CHECK(ReadProcessMemory(pi.hProcess, (char *)iat_page + 4095, &b_end, 1, NULL) && b_end == 0 &&
                  WriteProcessMemory(pi.hProcess, (char *)iat_page + 4095, &ret_op, 1, NULL),
                  "write ret opcode to IAT page tail padding (was %#x)", b_end);
        }
        CHECK(ResumeThread(pi.hThread) == 1, "ResumeThread(2c)");
        CHECK(WaitForSingleObject(pi.hProcess, 15000) == WAIT_OBJECT_0, "wait child-rw-iat");
        DWORD ec = 0;
        CHECK(GetExitCodeProcess(pi.hProcess, &ec) && ec == 43,
              "child-rw-iat exit code %lu (want 43; AV means VirtualProtectEx was clobbered)", ec);
        CloseHandle(pi.hProcess);
        CloseHandle(pi.hThread);
    }

    /* 2d. Review finding #1: immediate non-suspended CreateRemoteThread racing tt_load_exe vs
     * tt_suspended_peb_restore must never race deferred_exe_iat or leave the EXE IAT unsnapped. */
    {
        void *exit_thread = (void *)GetProcAddress(GetModuleHandleA("kernel32.dll"), "ExitThread");
        snprintf(cmd, sizeof(cmd), "\"%s\" --child-exit", self);
        for (int iter = 0; iter < 10; iter++) {
            memset(&si, 0, sizeof(si)); si.cb = sizeof(si);
            memset(&pi, 0, sizeof(pi));
            CHECK(CreateProcessA(NULL, cmd, NULL, NULL, FALSE, CREATE_SUSPENDED, NULL, NULL, &si, &pi),
                  "iter %d CreateProcessA CREATE_SUSPENDED (early-rt)", iter);
            if (!pi.hProcess) break;
            HANDLE rt = CreateRemoteThread(pi.hProcess, NULL, 0, (LPTHREAD_START_ROUTINE)exit_thread,
                                           (PVOID)(ULONG_PTR)0x5678, 0, NULL);
            CHECK(rt != NULL, "iter %d early non-suspended CreateRemoteThread", iter);
            if (rt) {
                CHECK(WaitForSingleObject(rt, 15000) == WAIT_OBJECT_0, "iter %d wait early rt", iter);
                DWORD rc = 0;
                CHECK(GetExitCodeThread(rt, &rc) && rc == 0x5678, "iter %d early rt code %#lx", iter, rc);
                CloseHandle(rt);
            }
            CHECK(ResumeThread(pi.hThread) == 1, "iter %d ResumeThread(main after early rt)", iter);
            CHECK(WaitForSingleObject(pi.hProcess, 15000) == WAIT_OBJECT_0, "iter %d wait main after early rt", iter);
            DWORD ec = 0;
            CHECK(GetExitCodeProcess(pi.hProcess, &ec) && ec == 42,
                  "iter %d main exit code %lu after early rt (want 42)", iter, ec);
            CloseHandle(pi.hProcess);
            CloseHandle(pi.hThread);
        }
    }
}

static void test_job_exit_order(const char *self)
{
    char cmd[MAX_PATH + 64];
    snprintf(cmd, sizeof(cmd), "\"%s\" --child-exit", self);
    for (int iter = 0; iter < 15; iter++) {
        HANDLE job = CreateJobObjectA(NULL, NULL);
        HANDLE port = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 1);
        CHECK(job != NULL && port != NULL, "iter %d create job/iocp", iter);
        if (!job || !port) { if (job) CloseHandle(job); if (port) CloseHandle(port); return; }

        JOBOBJECT_ASSOCIATE_COMPLETION_PORT assoc;
        assoc.CompletionKey = job;
        assoc.CompletionPort = port;
        CHECK(SetInformationJobObject(job, JobObjectAssociateCompletionPortInformation, &assoc, sizeof(assoc)),
              "iter %d associate iocp", iter);

        STARTUPINFOA si;
        PROCESS_INFORMATION pi;
        memset(&si, 0, sizeof(si)); si.cb = sizeof(si);
        memset(&pi, 0, sizeof(pi));
        CHECK(CreateProcessA(NULL, cmd, NULL, NULL, FALSE, CREATE_SUSPENDED, NULL, NULL, &si, &pi),
              "iter %d CreateProcess", iter);
        if (pi.hProcess) {
            CHECK(AssignProcessToJobObject(job, pi.hProcess), "iter %d AssignProcessToJobObject", iter);
            ResumeThread(pi.hThread);
            /* Review finding #3: wait on BOTH hProcess and hThread to catch any lost main_thread handoff */
            CHECK(WaitForSingleObject(pi.hProcess, 15000) == WAIT_OBJECT_0, "iter %d wait child process", iter);
            CHECK(WaitForSingleObject(pi.hThread, 15000) == WAIT_OBJECT_0, "iter %d wait child thread", iter);

            /* Immediately drain IOCP with 0-ms timeout: NEW_PROCESS, EXIT_PROCESS, ACTIVE_PROCESS_ZERO must all be queued */
            BOOL saw_new = FALSE, saw_exit = FALSE, saw_zero = FALSE;
            for (int k = 0; k < 8; k++) {
                DWORD msg = 0;
                ULONG_PTR key = 0;
                LPOVERLAPPED ov = NULL;
                if (!GetQueuedCompletionStatus(port, &msg, &key, &ov, 0)) break;
                if ((HANDLE)key == job) {
                    if (msg == JOB_OBJECT_MSG_NEW_PROCESS && (DWORD)(ULONG_PTR)ov == pi.dwProcessId) saw_new = TRUE;
                    else if (msg == JOB_OBJECT_MSG_EXIT_PROCESS && (DWORD)(ULONG_PTR)ov == pi.dwProcessId) saw_exit = TRUE;
                    else if (msg == JOB_OBJECT_MSG_ACTIVE_PROCESS_ZERO && ov == NULL) saw_zero = TRUE;
                }
            }
            CHECK(saw_new && saw_exit && saw_zero,
                  "iter %d 0ms IOCP drain: new=%d exit=%d zero=%d", iter, saw_new, saw_exit, saw_zero);
            /* Review finding #4: AssignProcessToJobObject on an exited child must fail */
            HANDLE job2 = CreateJobObjectA(NULL, NULL);
            if (job2) {
                SetLastError(0);
                CHECK(!AssignProcessToJobObject(job2, pi.hProcess) && GetLastError() == ERROR_ACCESS_DENIED,
                      "iter %d AssignProcessToJobObject on exited child must fail ACCESS_DENIED", iter);
                CloseHandle(job2);
            }
            CloseHandle(pi.hProcess);
            CloseHandle(pi.hThread);
        }
        CloseHandle(port);
        CloseHandle(job);
    }
}

static void test_iexplore_stubs(void)
{
    static const char ie64[] = "C:\\Program Files\\Internet Explorer\\iexplore.exe";
    static const char ie32[] = "C:\\Program Files (x86)\\Internet Explorer\\iexplore.exe";
    CHECK(GetFileAttributesA(ie64) != INVALID_FILE_ATTRIBUTES, "ie64 exists");
    CHECK(GetFileAttributesA(ie32) != INVALID_FILE_ATTRIBUTES, "ie32 exists");

    pIsWow64Process2_t fnW2 = (pIsWow64Process2_t)GetProcAddress(GetModuleHandleA("kernel32.dll"), "IsWow64Process2");

    /* Spawn 64-bit iexplore.exe suspended, check IsWow64Process2, terminate */
    STARTUPINFOA si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof(si)); si.cb = sizeof(si);
    memset(&pi, 0, sizeof(pi));
    if (CreateProcessA(ie64, NULL, NULL, NULL, FALSE, CREATE_SUSPENDED, NULL, NULL, &si, &pi)) {
        if (fnW2) {
            USHORT pm = 0xdead, nm = 0xdead;
            CHECK(fnW2(pi.hProcess, &pm, &nm), "IsWow64Process2(ie64)");
            CHECK(pm == IMAGE_FILE_MACHINE_UNKNOWN && nm == IMAGE_FILE_MACHINE_AMD64,
                  "ie64 machines pm=%#x nm=%#x", pm, nm);
        }
        CHECK(TerminateProcess(pi.hProcess, 0), "TerminateProcess(ie64 suspended)");
        WaitForSingleObject(pi.hProcess, 10000);
        CloseHandle(pi.hProcess);
        CloseHandle(pi.hThread);
    } else {
        /* On native x64, spawning ie64 must always succeed */
#ifdef __x86_64__
        CHECK(FALSE, "CreateProcessA(ie64, CREATE_SUSPENDED) failed");
#endif
    }

    /* Spawn 64-bit iexplore.exe unsuspended (matching test_IsWow64Process) and terminate reliably */
    memset(&si, 0, sizeof(si)); si.cb = sizeof(si);
    si.dwFlags = STARTF_USESHOWWINDOW; si.wShowWindow = SW_HIDE;
    memset(&pi, 0, sizeof(pi));
    char cmd64[128];
    strcpy(cmd64, ie64);
    if (CreateProcessA(NULL, cmd64, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) {
        BOOL wow = TRUE;
        CHECK(IsWow64Process(pi.hProcess, &wow) && !wow, "IsWow64Process(ie64)=%d", wow);
        CHECK(TerminateProcess(pi.hProcess, 0), "TerminateProcess(ie64 running)");
        WaitForSingleObject(pi.hProcess, 10000);
        CloseHandle(pi.hProcess);
        CloseHandle(pi.hThread);
    } else {
#ifdef __x86_64__
        CHECK(FALSE, "CreateProcessA(ie64, running) failed");
#endif
    }

    /* Spawn 32-bit iexplore.exe suspended if WOW64 runtime is present */
    memset(&si, 0, sizeof(si)); si.cb = sizeof(si);
    memset(&pi, 0, sizeof(pi));
    if (CreateProcessA(ie32, NULL, NULL, NULL, FALSE, CREATE_SUSPENDED, NULL, NULL, &si, &pi)) {
        if (fnW2) {
            USHORT pm = 0xdead, nm = 0xdead;
            CHECK(fnW2(pi.hProcess, &pm, &nm), "IsWow64Process2(ie32)");
            CHECK(pm == IMAGE_FILE_MACHINE_I386 && nm == IMAGE_FILE_MACHINE_AMD64,
                  "ie32 machines pm=%#x nm=%#x", pm, nm);
        }
        CHECK(TerminateProcess(pi.hProcess, 0), "TerminateProcess(ie32 suspended)");
        WaitForSingleObject(pi.hProcess, 10000);
        CloseHandle(pi.hProcess);
        CloseHandle(pi.hThread);
    } else {
#ifdef __i386__
        CHECK(FALSE, "CreateProcessA(ie32, CREATE_SUSPENDED) failed on i386");
#endif
    }
}

int main(int argc, char **argv)
{
    if (argc >= 2 && !strcmp(argv[1], "--child-exit")) {
        if (argc >= 5) {
            ULONG_PTR p_nt = (ULONG_PTR)strtoull(argv[2], NULL, 0);
            ULONG_PTR p_k32 = (ULONG_PTR)strtoull(argv[3], NULL, 0);
            ULONG_PTR p_kb = (ULONG_PTR)strtoull(argv[4], NULL, 0);
            if ((ULONG_PTR)GetModuleHandleA("ntdll.dll") != p_nt) return 81;
            if ((ULONG_PTR)GetModuleHandleA("kernel32.dll") != p_k32) return 82;
            if ((ULONG_PTR)GetModuleHandleA("kernelbase.dll") != p_kb) return 83;
        }
        return 42;
    }
    if (argc >= 2 && !strcmp(argv[1], "--child-rw-iat")) {
        HMODULE selfm = GetModuleHandleA(NULL);
        IMAGE_DOS_HEADER *dos = (IMAGE_DOS_HEADER *)selfm;
        IMAGE_NT_HEADERS *nt = (IMAGE_NT_HEADERS *)((char *)selfm + dos->e_lfanew);
        DWORD imp_rva = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].VirtualAddress;
        IMAGE_IMPORT_DESCRIPTOR *iid = (IMAGE_IMPORT_DESCRIPTOR *)((char *)selfm + imp_rva);
        volatile ULONG_PTR *ft = (volatile ULONG_PTR *)((char *)selfm + iid->FirstThunk);
        ULONG_PTR *oft = (ULONG_PTR *)((char *)selfm + iid->OriginalFirstThunk);
        MEMORY_BASIC_INFORMATION mbi;
        if (!VirtualQuery((const void *)ft, &mbi, sizeof(mbi)) ||
            (mbi.Protect != PAGE_EXECUTE_WRITECOPY && mbi.Protect != PAGE_EXECUTE_READWRITE)) {
            printf("child-rw-iat: ft=%p mbi.Protect=%#lx\n", (const void *)ft, mbi.Protect);
            return 91;
        }
        if (*ft == *oft) {
            printf("child-rw-iat: ft still unresolved\n");
            return 92;
        }
        /* Execute ret at page tail: faults with NX AV if commit_deferred_iat_slots clobbered PROT_EXEC */
        void (*ret_fn)(void) = (void (*)(void))((char *)((ULONG_PTR)ft & ~(ULONG_PTR)0xFFF) + 4095);
        ret_fn();
        /* In-place write to IAT page: faults with AV if write permission was lost */
        ULONG_PTR v = *ft;
        *ft = v;
        return 43;
    }

    char self[MAX_PATH];
    DWORD n = GetModuleFileNameA(NULL, self, sizeof(self));
    CHECK(n > 0 && n < sizeof(self), "GetModuleFileNameA");

    test_wintrust_state_pointers();
    test_suspended_iat_defer(self);
    test_job_exit_order(self);
    test_iexplore_stubs();

    if (!fails) printf("TEST_WAVE_AY_AUTH_PROC_1439 OK\n");
    else printf("TEST_WAVE_AY_AUTH_PROC_1439 FAILED (%d)\n", fails);
    return fails != 0;
}

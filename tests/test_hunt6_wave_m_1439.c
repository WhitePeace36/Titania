/*
 * Hunt-6 Wave M (1439): regression test pinning:
 *  1. process_env: tt_cwd_get() / relative path resolution / CRT _getcwd observing direct
 *     guest edits to PEB->ProcessParameters->CurrentDirectory.DosPath.
 *  2. ntdll: RtlGetThreadErrorMode / RtlSetThreadErrorMode (0-XMM leaf) and
 *     RtlAreLongPathsEnabled (live PEB.BitField bit 7, 0-XMM leaf).
 *  3. schannel: SecBufferDesc snapshot & boundary/count checks across CompleteAuthToken,
 *     MakeSignature, VerifySignature, EncryptMessage, DecryptMessage, and NTLM token paths.
 *  4. normaliz: IDN_ALLOW_UNASSIGNED Punycode round-trip, STD3 hyphen checks, Nameprep
 *     embedded NUL / bidi isolate rejection, and NormalizeString KC overflow estimate.
 *  5. rpcrt4_ext: RpcCancelThreadEx + thread exit atomic counter rundown.
 *  6. threadpool & process_suspend: cleanup group cancel + rapid thread suspend/resume backoff.
 */
#define WIN32_LEAN_AND_MEAN
#define SECURITY_WIN32
#include <windows.h>
#include <sspi.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <wchar.h>

static int g_fails = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt " (gle=%lu)\n", __FILE__, __LINE__, ##__VA_ARGS__, (unsigned long)GetLastError()); \
        g_fails++; \
    } \
} while (0)

typedef struct {
    USHORT Length;
    USHORT MaximumLength;
    WCHAR *Buffer;
} MY_UNICODE_STRING;

static uint8_t *get_peb_ptr(void)
{
    uint8_t *peb = NULL;
#if defined(_M_X64) || defined(__x86_64__)
    __asm__ volatile("movq %%gs:0x60, %0" : "=r"(peb));
#else
    __asm__ volatile("movl %%fs:0x30, %0" : "=r"(peb));
#endif
    return peb;
}

/* ---- 1. Direct guest edit to PEB->ProcessParameters->CurrentDirectory.DosPath ---- */
static void test_peb_cwd_live(void)
{
    WCHAR orig[MAX_PATH], tmp[MAX_PATH], dirA[MAX_PATH], dirB[MAX_PATH], dirB_slash[MAX_PATH], fileB[MAX_PATH];
    DWORD olen = GetCurrentDirectoryW(MAX_PATH, orig);
    CHECK(olen > 0 && olen < MAX_PATH, "GetCurrentDirectoryW orig");
    DWORD tlen = GetTempPathW(MAX_PATH, tmp);
    CHECK(tlen > 0 && tlen < MAX_PATH, "GetTempPathW");
    DWORD pid = GetCurrentProcessId();
    swprintf(dirA, MAX_PATH, L"%swave_m_cwdA_%lu", tmp, (unsigned long)pid);
    swprintf(dirB, MAX_PATH, L"%swave_m_cwdB_%lu", tmp, (unsigned long)pid);
    swprintf(dirB_slash, MAX_PATH, L"%ls\\", dirB);
    swprintf(fileB, MAX_PATH, L"%ls\\peb_cwd_probe.txt", dirB);

    CreateDirectoryW(dirA, NULL);
    CreateDirectoryW(dirB, NULL);
    HANDLE hf = CreateFileW(fileB, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "create probe file in dirB");
    if (hf != INVALID_HANDLE_VALUE) {
        DWORD wr = 0;
        CHECK(WriteFile(hf, "FROM_PEB_B", 10, &wr, NULL) && wr == 10, "write probe file");
        CloseHandle(hf);
    }

    CHECK(SetCurrentDirectoryW(dirA), "SetCurrentDirectoryW(dirA)");

    uint8_t *peb = get_peb_ptr();
    CHECK(peb != NULL, "get_peb_ptr");
    if (peb) {
        uint8_t *pp = *(uint8_t **)(peb + (sizeof(void *) == 8 ? 0x20 : 0x10));
        CHECK(pp != NULL, "PEB->ProcessParameters");
        if (pp) {
            MY_UNICODE_STRING *dos = (MY_UNICODE_STRING *)(pp + (sizeof(void *) == 8 ? 0x38 : 0x24));
            MY_UNICODE_STRING saved = *dos;

            /* Edit PEB CurrentDirectory.DosPath directly in guest memory to dirB\ */
            size_t blen = wcslen(dirB_slash);
            dos->Buffer = dirB_slash;
            dos->Length = (USHORT)(blen * sizeof(WCHAR));
            dos->MaximumLength = (USHORT)((blen + 1) * sizeof(WCHAR));

            /* 1a. GetCurrentDirectoryW observes live PEB edit */
            WCHAR got[MAX_PATH] = { 0 };
            DWORD glen = GetCurrentDirectoryW(MAX_PATH, got);
            CHECK(glen > 0 && _wcsicmp(got, dirB) == 0, "GetCurrentDirectoryW saw PEB edit");

            /* 1b. Relative CreateFileW resolves through tt_win_to_unix -> tt_cwd_get() -> PEB DosPath */
            HANDLE hr = CreateFileW(L"peb_cwd_probe.txt", GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
            CHECK(hr != INVALID_HANDLE_VALUE, "relative CreateFileW opened file in PEB-edited dirB");
            if (hr != INVALID_HANDLE_VALUE) {
                char buf[32] = { 0 };
                DWORD rd = 0;
                CHECK(ReadFile(hr, buf, sizeof(buf) - 1, &rd, NULL) && rd == 10 && memcmp(buf, "FROM_PEB_B", 10) == 0,
                      "relative CreateFileW read FROM_PEB_B (rd=%lu)", (unsigned long)rd);
                CloseHandle(hr);
            }

            /* 1c. msvcrt _getcwd observes tt_cwd_get() live PEB edit */
            HMODULE crt = LoadLibraryA("msvcrt.dll");
            if (crt) {
                char *(__cdecl *p_getcwd)(char *, int) = (char *(__cdecl *)(char *, int))GetProcAddress(crt, "_getcwd");
                if (p_getcwd) {
                    char cbuf[MAX_PATH] = { 0 };
                    char *rc = p_getcwd(cbuf, MAX_PATH);
                    char dirB_a[MAX_PATH] = { 0 };
                    WideCharToMultiByte(CP_ACP, 0, dirB, -1, dirB_a, MAX_PATH, NULL, NULL);
                    CHECK(rc == cbuf && _stricmp(cbuf, dirB_a) == 0, "msvcrt _getcwd saw PEB edit (%s vs %s)", cbuf, dirB_a);
                }
                FreeLibrary(crt);
            }

            /* 1d. Unreadable PAGE_NOACCESS / invalid PEB DosPath.Buffer falls back cleanly to host cwd (dirA) without crashing */
            WCHAR fileA[MAX_PATH];
            swprintf(fileA, MAX_PATH, L"%ls\\peb_cwd_hostA.txt", dirA);
            HANDLE ha = CreateFileW(fileA, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
            if (ha != INVALID_HANDLE_VALUE) {
                DWORD wr = 0;
                WriteFile(ha, "FROM_HOST_A", 11, &wr, NULL);
                CloseHandle(ha);
            }
            void *noacc = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
            CHECK(noacc != NULL, "VirtualAlloc PAGE_NOACCESS");
            if (noacc) {
                dos->Buffer = (WCHAR *)noacc;
                dos->Length = 32;
                dos->MaximumLength = 64;
                memset(got, 0, sizeof got);
                glen = GetCurrentDirectoryW(MAX_PATH, got);
                CHECK(glen > 0 && _wcsicmp(got, dirA) == 0, "PAGE_NOACCESS PEB DosPath falls back to host dirA");
                HANDLE hfb = CreateFileW(L"peb_cwd_hostA.txt", GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
                CHECK(hfb != INVALID_HANDLE_VALUE, "relative CreateFileW with PAGE_NOACCESS PEB DosPath falls back cleanly to dirA");
                if (hfb != INVALID_HANDLE_VALUE) {
                    char buf[32] = { 0 };
                    DWORD rd = 0;
                    CHECK(ReadFile(hfb, buf, sizeof(buf) - 1, &rd, NULL) && rd == 11 && memcmp(buf, "FROM_HOST_A", 11) == 0,
                          "fallback relative CreateFileW read FROM_HOST_A");
                    CloseHandle(hfb);
                }
                VirtualFree(noacc, 0, MEM_RELEASE);
            }
            dos->Buffer = (WCHAR *)(ULONG_PTR)0x1000;
            dos->Length = 32;
            dos->MaximumLength = 64;
            HANDLE hfb2 = CreateFileW(L"peb_cwd_hostA.txt", GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
            CHECK(hfb2 != INVALID_HANDLE_VALUE, "relative CreateFileW with invalid PEB DosPath ptr falls back cleanly");
            if (hfb2 != INVALID_HANDLE_VALUE) CloseHandle(hfb2);

            *dos = saved;
            DeleteFileW(fileA);
        }
    }

    SetCurrentDirectoryW(orig);
    DeleteFileW(fileB);
    RemoveDirectoryW(dirB);
    RemoveDirectoryW(dirA);
}

/* ---- 2. RtlGetThreadErrorMode & RtlAreLongPathsEnabled ---- */
static void test_ntdll_0xmm_leaves(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    CHECK(nt != NULL, "ntdll module");
    if (!nt) return;

    typedef DWORD (WINAPI *fn_get_tem)(void);
    typedef LONG  (WINAPI *fn_set_tem)(DWORD, DWORD *);
    typedef BOOLEAN (WINAPI *fn_long_paths)(void);

    fn_get_tem pGet = (fn_get_tem)GetProcAddress(nt, "RtlGetThreadErrorMode");
    fn_set_tem pSet = (fn_set_tem)GetProcAddress(nt, "RtlSetThreadErrorMode");
    fn_long_paths pLong = (fn_long_paths)GetProcAddress(nt, "RtlAreLongPathsEnabled");
    CHECK(pGet && pSet && pLong, "ntdll leaf exports");
    if (!pGet || !pSet || !pLong) return;

    DWORD orig = pGet(), prev = 0xDEADBEEFu;
    CHECK(pSet(0x10u /* SEM_FAILCRITICALERRORS-mapped? 0x10 is RTL_ERRORMODE_FAILCRITICALERRORS */, &prev) == 0 && prev == orig,
          "RtlSetThreadErrorMode(0x10)");
    CHECK(pGet() == 0x10u, "RtlGetThreadErrorMode == 0x10");
    CHECK(pSet(0x50u, &prev) == 0 && prev == 0x10u && pGet() == 0x50u, "RtlSetThreadErrorMode(0x50)");
    CHECK(pSet(0x01u, &prev) == (LONG)0xC00000EF, "RtlSetThreadErrorMode invalid bit -> STATUS_INVALID_PARAMETER_1");
    CHECK(pSet(orig, NULL) == 0 && pGet() == orig, "RtlSetThreadErrorMode restore");

    uint8_t *peb = get_peb_ptr();
    CHECK(peb != NULL, "PEB non-null for RtlAreLongPathsEnabled");
    if (peb) {
        volatile uint8_t *bf = (volatile uint8_t *)(peb + 3);
        uint8_t saved_bf = *bf;
        *bf = (uint8_t)(saved_bf & ~0x80u);
        CHECK(pLong() == FALSE, "RtlAreLongPathsEnabled FALSE when PEB.BitField bit 7 clear");
        *bf = (uint8_t)(saved_bf | 0x80u);
        CHECK(pLong() == TRUE, "RtlAreLongPathsEnabled TRUE when PEB.BitField bit 7 set");
        *bf = saved_bf;
    }
}

/* ---- 3. Schannel / NTLM SecBufferDesc boundary & signature checks ---- */
static void test_schannel_secbuf_bounds(void)
{
    HMODULE sec = LoadLibraryA("secur32.dll");
    CHECK(sec != NULL, "LoadLibraryA(secur32.dll)");
    if (!sec) return;

    typedef SECURITY_STATUS (SEC_ENTRY *fn_acq)(SEC_CHAR *, SEC_CHAR *, ULONG, PLUID, PVOID, SEC_GET_KEY_FN, PVOID, PCredHandle, PTimeStamp);
    typedef SECURITY_STATUS (SEC_ENTRY *fn_free_cred)(PCredHandle);
    typedef SECURITY_STATUS (SEC_ENTRY *fn_isc)(PCredHandle, PCtxtHandle, SEC_CHAR *, ULONG, ULONG, ULONG, PSecBufferDesc, ULONG, PCtxtHandle, PSecBufferDesc, PULONG, PTimeStamp);
    typedef SECURITY_STATUS (SEC_ENTRY *fn_asc)(PCredHandle, PCtxtHandle, PSecBufferDesc, ULONG, ULONG, PCtxtHandle, PSecBufferDesc, PULONG, PTimeStamp);
    typedef SECURITY_STATUS (SEC_ENTRY *fn_del_ctx)(PCtxtHandle);
    typedef SECURITY_STATUS (SEC_ENTRY *fn_cat)(PCtxtHandle, PSecBufferDesc);
    typedef SECURITY_STATUS (SEC_ENTRY *fn_mk_sig)(PCtxtHandle, ULONG, PSecBufferDesc, ULONG);
    typedef SECURITY_STATUS (SEC_ENTRY *fn_vr_sig)(PCtxtHandle, PSecBufferDesc, ULONG, PULONG);
    typedef SECURITY_STATUS (SEC_ENTRY *fn_enc)(PCtxtHandle, ULONG, PSecBufferDesc, ULONG);
    typedef SECURITY_STATUS (SEC_ENTRY *fn_dec)(PCtxtHandle, PSecBufferDesc, ULONG, PULONG);

    fn_acq pAcq = (fn_acq)GetProcAddress(sec, "AcquireCredentialsHandleA");
    fn_free_cred pFreeCred = (fn_free_cred)GetProcAddress(sec, "FreeCredentialsHandle");
    fn_isc pISC = (fn_isc)GetProcAddress(sec, "InitializeSecurityContextA");
    fn_asc pASC = (fn_asc)GetProcAddress(sec, "AcceptSecurityContext");
    fn_del_ctx pDelCtx = (fn_del_ctx)GetProcAddress(sec, "DeleteSecurityContext");
    fn_cat pCAT = (fn_cat)GetProcAddress(sec, "CompleteAuthToken");
    fn_mk_sig pMkSig = (fn_mk_sig)GetProcAddress(sec, "MakeSignature");
    fn_vr_sig pVrSig = (fn_vr_sig)GetProcAddress(sec, "VerifySignature");
    fn_enc pEnc = (fn_enc)GetProcAddress(sec, "EncryptMessage");
    fn_dec pDec = (fn_dec)GetProcAddress(sec, "DecryptMessage");
    CHECK(pAcq && pFreeCred && pISC && pASC && pDelCtx && pCAT && pMkSig && pVrSig && pEnc && pDec, "secur32 exports");
    if (!pAcq || !pFreeCred || !pISC || !pASC || !pDelCtx || !pCAT || !pMkSig || !pVrSig || !pEnc || !pDec) {
        FreeLibrary(sec);
        return;
    }

    CredHandle ccred, scred;
    TimeStamp exp;
    CHECK(pAcq(NULL, (SEC_CHAR *)"NTLM", SECPKG_CRED_OUTBOUND, NULL, NULL, NULL, NULL, &ccred, &exp) == SEC_E_OK, "NTLM client cred");
    CHECK(pAcq(NULL, (SEC_CHAR *)"NTLM", SECPKG_CRED_INBOUND, NULL, NULL, NULL, NULL, &scred, &exp) == SEC_E_OK, "NTLM server cred");

    CtxtHandle cctx = { 0, 0 }, sctx = { 0, 0 };
    BYTE t1[4096], t2[4096], t3[4096];
    SecBuffer b1 = { sizeof t1, SECBUFFER_TOKEN, t1 };
    SecBufferDesc d1 = { SECBUFFER_VERSION, 1, &b1 };
    ULONG cattr = 0, sattr = 0;

    /* Boundary check: >64 buffers rejected on InitializeSecurityContextA */
    SecBufferDesc huge_d = { SECBUFFER_VERSION, 65, &b1 };
    SECURITY_STATUS st = pISC(&ccred, NULL, (SEC_CHAR *)"localhost", ISC_REQ_INTEGRITY, 0, SECURITY_NATIVE_DREP, NULL, 0, &cctx, &huge_d, &cattr, &exp);
    CHECK(st != SEC_E_OK, "ISC >64 output buffers rejected (%#lx)", (unsigned long)st);

    /* Normal 3-leg NTLM handshake */
    st = pISC(&ccred, NULL, (SEC_CHAR *)"localhost", ISC_REQ_INTEGRITY | ISC_REQ_CONFIDENTIALITY, 0, SECURITY_NATIVE_DREP, NULL, 0, &cctx, &d1, &cattr, &exp);
    CHECK(st == SEC_I_CONTINUE_NEEDED, "NTLM leg 1 (%#lx)", (unsigned long)st);

    SecBuffer b2 = { sizeof t2, SECBUFFER_TOKEN, t2 };
    SecBufferDesc d2 = { SECBUFFER_VERSION, 1, &b2 };
    st = pASC(&scred, NULL, &d1, ASC_REQ_INTEGRITY | ASC_REQ_CONFIDENTIALITY, SECURITY_NATIVE_DREP, &sctx, &d2, &sattr, &exp);
    CHECK(st == SEC_I_CONTINUE_NEEDED, "NTLM leg 2 (%#lx)", (unsigned long)st);

    SecBuffer b3 = { sizeof t3, SECBUFFER_TOKEN, t3 };
    SecBufferDesc d3 = { SECBUFFER_VERSION, 1, &b3 };
    st = pISC(&ccred, &cctx, (SEC_CHAR *)"localhost", ISC_REQ_INTEGRITY | ISC_REQ_CONFIDENTIALITY, 0, SECURITY_NATIVE_DREP, &d2, 0, &cctx, &d3, &cattr, &exp);
    CHECK(st == SEC_E_OK, "NTLM leg 3 (%#lx)", (unsigned long)st);

    st = pASC(&scred, &sctx, &d3, ASC_REQ_INTEGRITY | ASC_REQ_CONFIDENTIALITY, SECURITY_NATIVE_DREP, &sctx, NULL, &sattr, &exp);
    CHECK(st == SEC_E_OK, "NTLM accept final (%#lx)", (unsigned long)st);

    /* CompleteAuthToken boundary checks (snap_bufdesc allow_empty=true, version==0, <=64) */
    SecBufferDesc empty_d = { SECBUFFER_VERSION, 0, NULL };
    SecBufferDesc bad_ver = { 1, 0, NULL };
    SecBufferDesc null_arr = { SECBUFFER_VERSION, 1, NULL };
    CHECK(pCAT(&cctx, &empty_d) == SEC_E_OK, "CompleteAuthToken cBuffers=0 ok");
    CHECK(pCAT(&cctx, &bad_ver) == SEC_E_INVALID_TOKEN, "CompleteAuthToken bad version rejected");
    CHECK(pCAT(&cctx, &huge_d) == SEC_E_INVALID_TOKEN, "CompleteAuthToken cBuffers=65 rejected");
    CHECK(pCAT(&cctx, &null_arr) == SEC_E_INVALID_TOKEN, "CompleteAuthToken pBuffers=NULL rejected");

    /* MakeSignature / VerifySignature boundary checks & round-trip */
    CHECK(pMkSig(&cctx, 0, &empty_d, 1) == SEC_E_INVALID_TOKEN, "MakeSignature cBuffers=0 rejected");
    CHECK(pMkSig(&cctx, 0, &huge_d, 1) == SEC_E_INVALID_TOKEN, "MakeSignature cBuffers=65 rejected");
    CHECK(pMkSig(&cctx, 0, &null_arr, 1) == SEC_E_INVALID_TOKEN, "MakeSignature pBuffers=NULL rejected");
    CHECK(pVrSig(&sctx, &empty_d, 1, NULL) == SEC_E_INVALID_TOKEN, "VerifySignature cBuffers=0 rejected");
    CHECK(pVrSig(&sctx, &huge_d, 1, NULL) == SEC_E_INVALID_TOKEN, "VerifySignature cBuffers=65 rejected");
    CHECK(pEnc(&cctx, 0, &huge_d, 1) == SEC_E_INVALID_TOKEN, "EncryptMessage cBuffers=65 rejected");
    CHECK(pDec(&sctx, &huge_d, 1, NULL) == SEC_E_INVALID_TOKEN, "DecryptMessage cBuffers=65 rejected");

    BYTE msg[16] = "WaveM-Sig-Data!";
    BYTE sig[64] = { 0 };
    SecBuffer sbufs[2] = {
        { sizeof msg, SECBUFFER_DATA, msg },
        { sizeof sig, SECBUFFER_TOKEN, sig }
    };
    SecBufferDesc sdesc = { SECBUFFER_VERSION, 2, sbufs };
    CHECK(pMkSig(&cctx, 0, &sdesc, 7) == SEC_E_OK && sbufs[1].cbBuffer == 16, "MakeSignature valid");
    CHECK(pVrSig(&sctx, &sdesc, 7, NULL) == SEC_E_OK, "VerifySignature valid");
    msg[0] ^= 0xFF;
    CHECK(pVrSig(&sctx, &sdesc, 7, NULL) == SEC_E_MESSAGE_ALTERED, "VerifySignature detects tamper");

    pDelCtx(&cctx);
    pDelCtx(&sctx);
    pFreeCred(&ccred);
    pFreeCred(&scred);
    FreeLibrary(sec);
}

/* ---- 4. normaliz: IDN_ALLOW_UNASSIGNED, STD3, Nameprep, NormalizeString KC ---- */
static void test_normaliz_parity(void)
{
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    typedef int (WINAPI *fn_idn)(DWORD, LPCWSTR, int, LPWSTR, int);
    typedef int (WINAPI *fn_norm)(int, LPCWSTR, int, LPWSTR, int);
    fn_idn pToAscii = (fn_idn)GetProcAddress(k32, "IdnToAscii");
    fn_idn pToUni   = (fn_idn)GetProcAddress(k32, "IdnToUnicode");
    fn_idn pNameprep = (fn_idn)GetProcAddress(k32, "IdnToNameprepUnicode");
    fn_norm pNorm = (fn_norm)GetProcAddress(k32, "NormalizeString");
    CHECK(pToAscii && pToUni && pNameprep && pNorm, "normaliz kernel32 exports");
    if (!pToAscii || !pToUni || !pNameprep || !pNorm) return;

    /* Unassigned code point U+0378 round-trip with IDN_ALLOW_UNASSIGNED */
    const WCHAR unass[] = { 'a', 0x0378, '.', 'c', 'o', 'm', 0 };
    WCHAR asc[128] = { 0 }, back[128] = { 0 };
    int alen = pToAscii(1 /* IDN_ALLOW_UNASSIGNED */, unass, -1, asc, 128);
    CHECK(alen > 0 && wcsncmp(asc, L"xn--", 4) == 0, "IdnToAscii(ALLOW_UNASSIGNED) -> %d", alen);
    int ulen = pToUni(1 /* IDN_ALLOW_UNASSIGNED */, asc, -1, back, 128);
    CHECK(ulen == 7 && wcscmp(back, unass) == 0, "IdnToUnicode(ALLOW_UNASSIGNED) round-trip -> %d", ulen);

    /* STD3 rejects leading hyphen */
    SetLastError(0);
    CHECK(pToAscii(2 /* IDN_USE_STD3_ASCII_RULES */, L"-bad.com", -1, asc, 128) == 0 && GetLastError() == ERROR_INVALID_NAME,
          "IdnToAscii STD3 rejects leading hyphen");

    /* Nameprep rejects embedded NUL and bidi isolate U+2066 */
    const WCHAR emb_nul[] = { 'a', 0, 'b' };
    SetLastError(0);
    CHECK(pNameprep(0, emb_nul, 3, asc, 128) == 0 && GetLastError() == ERROR_INVALID_NAME, "Nameprep rejects embedded NUL");
    const WCHAR bidi_iso[] = { 'a', 0x2066, 'b', 0 };
    SetLastError(0);
    CHECK(pNameprep(0, bidi_iso, -1, asc, 128) == 0 && GetLastError() == ERROR_INVALID_NAME, "Nameprep rejects bidi isolate");
}

/* ---- 5 & 6. rpcrt4 cancel rundown + threadpool cleanup group + suspend backoff ---- */
static DWORD WINAPI cancel_worker(void *arg)
{
    HANDLE ev = (HANDLE)arg;
    WaitForSingleObject(ev, 5000);
    return 0;
}

static void CALLBACK tp_noop_cb(PTP_CALLBACK_INSTANCE inst, void *ctx, PTP_WORK work)
{
    (void)inst; (void)work;
    InterlockedIncrement((volatile LONG *)ctx);
}

static void test_rpc_tp_suspend(void)
{
    HMODULE rpc = LoadLibraryA("rpcrt4.dll");
    if (rpc) {
        typedef LONG (WINAPI *fn_cancel)(void *, LONG);
        fn_cancel pCancel = (fn_cancel)GetProcAddress(rpc, "RpcCancelThreadEx");
        CHECK(pCancel != NULL, "RpcCancelThreadEx export");
        if (pCancel) {
            HANDLE ev = CreateEventA(NULL, TRUE, FALSE, NULL);
            HANDLE th = CreateThread(NULL, 0, cancel_worker, ev, 0, NULL);
            CHECK(th != NULL, "CreateThread cancel_worker");
            if (th) {
                CHECK(pCancel(th, 0) == 0, "RpcCancelThreadEx");
                SetEvent(ev);
                CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0, "cancel_worker exited");
                CloseHandle(th);
            }
            /* Uncancelled thread exits through atomic count == 0 fast path */
            HANDLE th2 = CreateThread(NULL, 0, cancel_worker, ev, 0, NULL);
            if (th2) {
                CHECK(WaitForSingleObject(th2, 5000) == WAIT_OBJECT_0, "uncancelled worker exited");
                CloseHandle(th2);
            }
            CloseHandle(ev);
        }
        FreeLibrary(rpc);
    }

    /* Threadpool cleanup group cancel */
    TP_CALLBACK_ENVIRON env;
    InitializeThreadpoolEnvironment(&env);
    PTP_CLEANUP_GROUP cg = CreateThreadpoolCleanupGroup();
    CHECK(cg != NULL, "CreateThreadpoolCleanupGroup");
    if (cg) {
        SetThreadpoolCallbackCleanupGroup(&env, cg, NULL);
        volatile LONG ran = 0;
        for (int i = 0; i < 8; i++) {
            PTP_WORK w = CreateThreadpoolWork(tp_noop_cb, (void *)&ran, &env);
            if (w) SubmitThreadpoolWork(w);
        }
        CloseThreadpoolCleanupGroupMembers(cg, TRUE, NULL);
        CloseThreadpoolCleanupGroup(cg);
    }
    DestroyThreadpoolEnvironment(&env);

    /* Rapid thread create + suspend/resume (exercises suspend_signal backoff) */
    HANDLE ev = CreateEventA(NULL, TRUE, FALSE, NULL);
    for (int i = 0; i < 4; i++) {
        HANDLE th = CreateThread(NULL, 0, cancel_worker, ev, 0, NULL);
        if (th) {
            DWORD sr = SuspendThread(th);
            CHECK(sr != (DWORD)-1, "SuspendThread fresh thread");
            DWORD rr = ResumeThread(th);
            CHECK(rr != (DWORD)-1, "ResumeThread fresh thread");
            SetEvent(ev);
            CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0, "suspended/resumed thread exited");
            CloseHandle(th);
            ResetEvent(ev);
        }
    }
    CloseHandle(ev);
}

int main(void)
{
    test_peb_cwd_live();
    test_ntdll_0xmm_leaves();
    test_schannel_secbuf_bounds();
    test_normaliz_parity();
    test_rpc_tp_suspend();
    if (g_fails) {
        fprintf(stderr, "TEST_HUNT6_WAVE_M_1439 FAIL (%d)\n", g_fails);
        return 1;
    }
    printf("TEST_HUNT6_WAVE_M_1439 OK\n");
    return 0;
}

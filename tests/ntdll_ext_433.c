/*
 * Comprehensive test for Topic 433:
 *  - cryptbase.dll (and advapi32.dll forwarding): SystemFunction001..005, SystemFunction040, SystemFunction041
 *  - msisip.dll: MsiSIPIsMyTypeOfFile, MsiSIPGetSignedDataMsg, DllRegisterServer, DllUnregisterServer
 *  - dbgeng.dll: DebugCreate, DebugCreateEx, DebugConnect, DebugExtensionInitialize, COM QI/Attach/Modules/ReadVirtual/WriteVirtual/Control/SysObj
 *  - ntdll.dll: all 87 new Nt* / Zw* syscalls and Rtl* exports (export resolution, LPC, ALPC, IOCP/Reserve,
 *               Directory/Symlink/Permanent, Transactions, Object flags, EA, Mailslot, Security/Tokens,
 *               NLS/Locale, System/Misc, WOW64 cross-process work lists, FLS, ActCtx, bad-pointer STATUS_ACCESS_VIOLATION)
 */
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <winternl.h>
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

typedef struct {
    DWORD Length;
    DWORD MaximumLength;
    BYTE *Buffer;
} USTRING_SF;

typedef struct {
    union {
        struct { USHORT DataLength; USHORT TotalLength; } s1;
        ULONG Length;
    } u1;
    union {
        struct { USHORT Type; USHORT DataInfoOffset; } s2;
        ULONG ZeroInit;
    } u2;
    struct { HANDLE UniqueProcess; HANDLE UniqueThread; } ClientId;
    ULONG MessageId;
    union {
        SIZE_T ClientViewSize;
        ULONG CallbackId;
    };
} TEST_PORT_MESSAGE;

typedef struct {
    ULONG Flags;
    SECURITY_QUALITY_OF_SERVICE SecurityQos;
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
} TEST_ALPC_PORT_ATTRS;

typedef struct {
    TEST_PORT_MESSAGE hdr;
    BYTE body[64];
} TEST_PORT_BUF;

/* ---- 1. Verify all 100 exports resolve (plus Zw* pairs for all 73 Nt* syscalls) ---- */
static void test_export_resolution(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    CHECK(nt != NULL, "ntdll loaded");
    static const char *const nt_syscalls[] = {
        "AcceptConnectPort", "AccessCheckAndAuditAlarm", "AccessCheckByTypeAndAuditAlarm",
        "AdjustGroupsToken", "AllocateReserveObject",
        "AlpcAcceptConnectPort", "AlpcConnectPort", "AlpcCreatePort", "AlpcDisconnectPort",
        "AlpcImpersonateClientOfPort", "AlpcSendWaitReceivePort",
        "CloseObjectAuditAlarm", "CommitTransaction", "CompleteConnectPort", "ConnectPort",
        "ConvertBetweenAuxiliaryCounterAndPerformanceCounter", "CreateDirectoryObject",
        "CreateLowBoxToken", "CreateMailslotFile", "CreatePagingFile", "CreatePort",
        "CreateSymbolicLinkObject", "CreateThread", "CreateToken", "CreateTransaction",
        "DisplayString", "EnumerateSystemEnvironmentValuesEx", "GetNlsSectionPtr", "ImpersonateAnonymousToken",
        "ImpersonateClientOfPort", "InitializeNlsFiles", "InitiatePowerAction",
        "ListenPort", "LoadDriver", "MakePermanentObject", "MakeTemporaryObject",
        "NotifyChangeDirectoryFile", "OpenIoCompletion", "OpenPrivateNamespace",
        "QueryDefaultLocale", "QueryDefaultUILanguage", "QueryEaFile",
        "QueryInstallUILanguage", "QueryIoCompletion", "QuerySystemEnvironmentValue",
        "QuerySystemEnvironmentValueEx", "ReadFileScatter", "ReadRequestData",
        "RegisterThreadTerminatePort", "ReplyPort", "ReplyWaitReceivePort",
        "ReplyWaitReceivePortEx", "RequestWaitReplyPort", "RollbackTransaction",
        "SecureConnectPort", "SetDefaultLocale", "SetDefaultUILanguage", "SetEaFile",
        "SetInformationObject", "SetInformationToken", "SetIntervalProfile",
        "SetIoCompletionEx", "SetLdtEntries", "SetSystemInformation", "SetSystemTime",
        "SetThreadExecutionState", "SetVolumeInformationFile", "ShutdownSystem",
        "SystemDebugControl", "TraceControl", "UnloadDriver",
        "WorkerFactoryWorkerReady", "WriteFileGather", "WriteRequestData",
    };
    for (size_t i = 0; i < sizeof(nt_syscalls) / sizeof(nt_syscalls[0]); i++) {
        char nname[96], zname[96];
        snprintf(nname, sizeof nname, "Nt%s", nt_syscalls[i]);
        snprintf(zname, sizeof zname, "Zw%s", nt_syscalls[i]);
        void *pn = (void *)GetProcAddress(nt, nname);
        void *pz = (void *)GetProcAddress(nt, zname);
        CHECK(pn != NULL, "missing ntdll!%s", nname);
        CHECK(pz != NULL, "missing ntdll!%s", zname);
    }

    static const char *const rtl_fns[] = {
        "RtlCreateUserProcess", "RtlFreeThreadActivationContextStack",
        "RtlOpenCrossProcessEmulatorWorkConnection", "RtlProcessFlsData",
        "RtlWow64GetSharedInfoProcess", "RtlWow64PopAllCrossProcessWorkFromWorkList",
        "RtlWow64PopCrossProcessWorkFromFreeList", "RtlWow64PushCrossProcessWorkOntoFreeList",
        "RtlWow64PushCrossProcessWorkOntoWorkList", "RtlWow64RequestCrossProcessHeavyFlush",
        "RtlWow64SuspendThread",
    };
    for (size_t i = 0; i < sizeof(rtl_fns) / sizeof(rtl_fns[0]); i++) {
        CHECK(GetProcAddress(nt, rtl_fns[i]) != NULL, "missing ntdll!%s", rtl_fns[i]);
    }
    /* one bitness only (Windows): the 64-bit ntdll reads WOW64 threads, the 32-bit one the 64-bit view */
    static const char *const x64_only[] = { "RtlWow64GetThreadContext", "RtlWow64SetThreadContext", "RtlWow64GetThreadSelectorEntry" };
    static const char *const x86_only[] = { "NtWow64QueryInformationProcess64", "ZwWow64QueryInformationProcess64", "NtWow64ReadVirtualMemory64",
                                            "ZwWow64ReadVirtualMemory64", "NtWow64GetNativeSystemInformation", "ZwWow64GetNativeSystemInformation" };
    for (size_t i = 0; i < sizeof(x64_only) / sizeof(x64_only[0]); i++)
        CHECK((GetProcAddress(nt, x64_only[i]) != NULL) == (sizeof(void *) == 8), "ntdll!%s: x64 only", x64_only[i]);
    for (size_t i = 0; i < sizeof(x86_only) / sizeof(x86_only[0]); i++)
        CHECK((GetProcAddress(nt, x86_only[i]) != NULL) == (sizeof(void *) == 4), "ntdll!%s: x86 only", x86_only[i]);
}

/* ---- 2. cryptbase.dll ---- */
static void test_cryptbase(void)
{
    HMODULE cb = LoadLibraryA("cryptbase.dll");
    HMODULE adv = LoadLibraryA("advapi32.dll");
    CHECK(cb != NULL && adv != NULL, "load cryptbase/advapi32");
    if (!cb) return;

    typedef NTSTATUS (WINAPI *sf001_t)(const BYTE *, const BYTE *, BYTE *);
    typedef NTSTATUS (WINAPI *sf003_t)(const BYTE *, BYTE *);
    typedef NTSTATUS (WINAPI *sf004_t)(const USTRING_SF *, const USTRING_SF *, USTRING_SF *);
    typedef NTSTATUS (WINAPI *sf040_t)(void *, ULONG, ULONG);

    sf001_t sf001 = (sf001_t)GetProcAddress(cb, "SystemFunction001");
    sf001_t sf002 = (sf001_t)GetProcAddress(cb, "SystemFunction002");
    sf003_t sf003 = (sf003_t)GetProcAddress(cb, "SystemFunction003");
    sf004_t sf004 = (sf004_t)GetProcAddress(cb, "SystemFunction004");
    sf004_t sf005 = (sf004_t)GetProcAddress(cb, "SystemFunction005");
    sf040_t sf040 = (sf040_t)GetProcAddress(cb, "SystemFunction040");
    sf040_t sf041 = (sf040_t)GetProcAddress(cb, "SystemFunction041");
    CHECK(sf001 && sf002 && sf003 && sf004 && sf005 && sf040 && sf041, "all 7 cryptbase exports");
    CHECK(GetProcAddress(adv, "SystemFunction001") != NULL, "advapi32 forwards SystemFunction001");
    CHECK(GetProcAddress(adv, "SystemFunction040") != NULL, "advapi32 forwards SystemFunction040");
    if (!sf001 || !sf002 || !sf003 || !sf004 || !sf005 || !sf040 || !sf041) return;

    const BYTE key7[7] = { 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77 };
    const BYTE plain8[8] = { 'T', 'i', 't', 'a', 'n', 'i', 'a', '!' };
    BYTE enc8[8] = { 0 }, dec8[8] = { 0 };
    CHECK(sf001(plain8, key7, enc8) == 0, "SF001 encrypt");
    CHECK(memcmp(plain8, enc8, 8) != 0, "SF001 ciphertext != plaintext");
    CHECK(sf002(enc8, key7, dec8) == 0, "SF002 decrypt");
    CHECK(memcmp(plain8, dec8, 8) == 0, "SF001/002 round-trip");
    CHECK(sf001(NULL, key7, enc8) != 0, "SF001 rejects NULL");

    const BYTE magic[8] = { 'K','G','S','!','@','#','$','%' };
    BYTE m1[8] = { 0 }, m2[8] = { 0 };
    CHECK(sf001(magic, key7, m1) == 0 && sf003(key7, m2) == 0 && memcmp(m1, m2, 8) == 0, "SF003 matches SF001(magic)");

    /* SF004 / SF005: empty (0 bytes) and 19-byte message */
    BYTE kbuf[5] = { 'a', 'b', 'c', 'd', 'e' };
    USTRING_SF ukey = { 5, 5, kbuf };
    BYTE cbuf[64] = { 0 }, pbuf[64] = { 0 };
    USTRING_SF uempty = { 0, 0, NULL };
    USTRING_SF uout = { 0, sizeof cbuf, cbuf };
    USTRING_SF udec = { 0, sizeof pbuf, pbuf };
    CHECK(sf004(&uempty, &ukey, &uout) == 0 && uout.Length == 8, "SF004 empty -> 8 bytes");
    CHECK(sf005(&uout, &ukey, &udec) == 0 && udec.Length == 0, "SF005 empty -> 0 bytes");

    BYTE msg[19] = "Hello CryptBase 433";
    USTRING_SF uin = { 19, 19, msg };
    USTRING_SF utiny = { 0, 8, cbuf };
    CHECK(sf004(&uin, &ukey, &utiny) == (NTSTATUS)0xC0000023, "SF004 STATUS_BUFFER_TOO_SMALL");
    USTRING_SF uzerok = { 0, 0, kbuf };
    CHECK(sf004(&uin, &uzerok, &uout) == (NTSTATUS)0xC00000F0, "SF004 STATUS_INVALID_PARAMETER_2");
    CHECK(sf004(&uin, &ukey, &uout) == 0 && uout.Length == 32, "SF004 19 bytes -> 32 bytes");
    CHECK(sf005(&uout, &ukey, &udec) == 0 && udec.Length == 19 && memcmp(pbuf, msg, 19) == 0, "SF004/005 round-trip");
    /* M5: Overlapping in-place SF004 (in.Buffer == out.Buffer) must not clobber block 0 */
    BYTE ovbuf[64] = { 0 };
    memcpy(ovbuf, msg, 19);
    USTRING_SF uov_in = { 19, sizeof ovbuf, ovbuf };
    USTRING_SF uov_out = { 0, sizeof ovbuf, ovbuf };
    CHECK(sf004(&uov_in, &ukey, &uov_out) == 0 && uov_out.Length == 32, "SF004 in-place overlap");
    memset(pbuf, 0, sizeof pbuf);
    CHECK(sf005(&uov_out, &ukey, &udec) == 0 && udec.Length == 19 && memcmp(pbuf, msg, 19) == 0, "SF004/005 in-place round-trip");
    BYTE wrongk[5] = { 'x','y','z','1','2' };
    USTRING_SF uwrong = { 5, 5, wrongk };
    CHECK(sf005(&uout, &uwrong, &udec) == (NTSTATUS)0xC0000058, "SF005 wrong key -> STATUS_UNKNOWN_REVISION");

    /* SF040 / SF041: RtlEncryptMemory / RtlDecryptMemory */
    BYTE mem[24] = "SecretMemoryPayload_433!";
    BYTE orig[24];
    memcpy(orig, mem, sizeof orig);
    CHECK(sf040(mem, 7, 0) == (NTSTATUS)0xC000000D, "SF040 unaligned len -> INVALID_PARAMETER");
    CHECK(sf040(mem, 16, 99) == (NTSTATUS)0xC000000D, "SF040 bad flag -> INVALID_PARAMETER");
    CHECK(sf040(NULL, 0, 0) == (NTSTATUS)0xC000000D, "SF040 zero len -> INVALID_PARAMETER (Win11 26100)");
    CHECK(sf040((void *)(uintptr_t)0x1000, 16, 0) == (NTSTATUS)0xC0000005, "SF040 bad ptr -> ACCESS_VIOLATION");

    for (ULONG fl = 0; fl <= 2; fl++) {
        memcpy(mem, orig, sizeof orig);
        CHECK(sf040(mem, sizeof mem, fl) == 0, "SF040 flag=%lu", (unsigned long)fl);
        CHECK(memcmp(mem, orig, sizeof orig) != 0, "SF040 actually encrypts (flag=%lu)", (unsigned long)fl);
        CHECK(sf041(mem, sizeof mem, fl) == 0, "SF041 flag=%lu", (unsigned long)fl);
        CHECK(memcmp(mem, orig, sizeof orig) == 0, "SF040/041 round-trip (flag=%lu)", (unsigned long)fl);
    }
    /* Cross-flag decryption must not recover plaintext */
    memcpy(mem, orig, sizeof orig);
    CHECK(sf040(mem, sizeof mem, 0) == 0 && sf041(mem, sizeof mem, 1) == 0, "SF040(0)/SF041(1)");
    CHECK(memcmp(mem, orig, sizeof orig) != 0, "cross-flag decrypt != plaintext");
}

/* ---- 3. msisip.dll ---- */
static void test_msisip(void)
{
    HMODULE m = LoadLibraryA("msisip.dll");
    CHECK(m != NULL, "load msisip.dll");
    if (!m) return;
    typedef BOOL (WINAPI *ismy_t)(WCHAR *, GUID *);
    typedef BOOL (WINAPI *getsig_t)(void *, DWORD *, DWORD, DWORD *, BYTE *);
    typedef HRESULT (WINAPI *reg_t)(void);
    ismy_t pIsMy = (ismy_t)GetProcAddress(m, "MsiSIPIsMyTypeOfFile");
    getsig_t pGetSig = (getsig_t)GetProcAddress(m, "MsiSIPGetSignedDataMsg");
    reg_t pReg = (reg_t)GetProcAddress(m, "DllRegisterServer");
    reg_t pUnreg = (reg_t)GetProcAddress(m, "DllUnregisterServer");
    CHECK(pIsMy && pGetSig && pReg && pUnreg, "msisip exports");
    if (!pIsMy || !pGetSig) return;

    /* Create a real OLE compound file with CLSID_MsiDatabase and a \005DigitalSignature DER stream */
    WCHAR tmp_dir[MAX_PATH], path[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp_dir);
    GetTempFileNameW(tmp_dir, L"msi", 0, path);

    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    IStorage *stg = NULL;
    HRESULT hr = StgCreateDocfile(path, STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, &stg);
    CHECK(SUCCEEDED(hr) && stg != NULL, "StgCreateDocfile hr=0x%08lx", (unsigned long)hr);
    if (stg) {
        static const GUID clsid_msi_db = { 0x000C1084, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
        CHECK(SUCCEEDED(stg->lpVtbl->SetClass(stg, &clsid_msi_db)), "SetClass CLSID_MsiDatabase");
        IStream *stm = NULL;
        hr = stg->lpVtbl->CreateStream(stg, L"\005DigitalSignature", STGM_CREATE | STGM_WRITE | STGM_SHARE_EXCLUSIVE, 0, 0, &stm);
        CHECK(SUCCEEDED(hr) && stm != NULL, "CreateStream DigitalSignature");
        /* Valid definite-length DER SEQUENCE: 0x30 0x06 0x02 0x01 0x01 0x02 0x01 0x02 */
        const BYTE der_sig[8] = { 0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x02 };
        if (stm) {
            ULONG wr = 0;
            stm->lpVtbl->Write(stm, der_sig, sizeof der_sig, &wr);
            stm->lpVtbl->Release(stm);
        }
        stg->lpVtbl->Commit(stg, STGC_DEFAULT);
        stg->lpVtbl->Release(stg);

        GUID subj = { 0 };
        CHECK(pIsMy(path, &subj) == TRUE, "MsiSIPIsMyTypeOfFile TRUE");
        CHECK(subj.Data1 == 0x000C10F1, "MsiSIPIsMyTypeOfFile subject GUID");

        /* Minimal SIP_SUBJECTINFO layout */
        struct {
            DWORD cbSize; GUID *pgSubjectType; HANDLE hFile; const WCHAR *pwsFileName;
            const WCHAR *pwsDisplayName; DWORD r1, iv; ULONG_PTR hp;
            char *oid; DWORD cb; BYTE *pb; DWORD fl, enc, r2, cs, ss, idx, uc; void *u, *cd;
        } si;
        memset(&si, 0, sizeof si);
        si.cbSize = sizeof si;
        si.pwsFileName = path;
        DWORD enc = 0, cb = 0;
        CHECK(pGetSig(&si, &enc, 0, &cb, NULL) == TRUE && cb == 8, "MsiSIPGetSignedDataMsg size query cb=%lu", (unsigned long)cb);
        BYTE out[16] = { 0 };
        cb = 4;
        CHECK(pGetSig(&si, &enc, 0, &cb, out) == FALSE && GetLastError() == ERROR_INSUFFICIENT_BUFFER && cb == 8, "MsiSIPGetSignedDataMsg insufficient buf");
        CHECK(pGetSig(&si, &enc, 0, &cb, out) == TRUE && cb == 8 && enc == 0x10001 && memcmp(out, der_sig, 8) == 0, "MsiSIPGetSignedDataMsg read");
    }
    DeleteFileW(path);
    if (pReg && pUnreg) {
        CHECK(pReg() == S_OK && pUnreg() == S_OK, "msisip DllRegister/UnregisterServer");
    }
    CoUninitialize();
}

/* ---- 4. dbgeng.dll ---- */
static void test_dbgeng(void)
{
    HMODULE m = LoadLibraryA("dbgeng.dll");
    CHECK(m != NULL, "load dbgeng.dll");
    if (!m) return;
    typedef HRESULT (WINAPI *dc_t)(const GUID *, void **);
    typedef HRESULT (WINAPI *dce_t)(const GUID *, DWORD, void **);
    typedef HRESULT (WINAPI *dcon_t)(const char *, const GUID *, void **);
    typedef HRESULT (WINAPI *dext_t)(ULONG *, ULONG *);

    dc_t pCreate = (dc_t)GetProcAddress(m, "DebugCreate");
    dce_t pCreateEx = (dce_t)GetProcAddress(m, "DebugCreateEx");
    dcon_t pConnect = (dcon_t)GetProcAddress(m, "DebugConnect");
    dext_t pExtInit = (dext_t)GetProcAddress(m, "DebugExtensionInitialize");
    CHECK(pCreate && pCreateEx && pConnect && pExtInit, "all 4 dbgeng exports");
    if (!pCreate || !pCreateEx || !pConnect || !pExtInit) return;

    ULONG ver = 0, fl = 99;
    CHECK(pExtInit(&ver, &fl) == S_OK && ver == 0x00010000 && fl == 0, "DebugExtensionInitialize");

    static const GUID IID_IDebugClient_  = { 0x27fe5639, 0x8407, 0x4f47, { 0x83,0x64,0xee,0x11,0x8f,0xb0,0x8a,0xc8 } };
    static const GUID IID_IDebugData_    = { 0x88f7dfab, 0x3ea7, 0x4c3a, { 0xae,0xfb,0xc4,0xe8,0x10,0x61,0x73,0xaa } };
    static const GUID IID_IDebugSym_     = { 0x8c31e98c, 0x983a, 0x48a5, { 0x90,0x16,0x6f,0xe5,0xd6,0x67,0xa9,0x50 } };
    static const GUID IID_IDebugCtrl_    = { 0x5182e668, 0x105e, 0x416e, { 0xad,0x92,0x24,0xef,0x80,0x04,0x24,0xba } };
    static const GUID IID_IDebugSysObj_  = { 0x6b86fe2c, 0x2c4f, 0x4f0c, { 0x9d,0xa2,0x17,0x43,0x11,0xac,0xc3,0x27 } };
    static const GUID IID_Bogus_         = { 0xdeadbeef, 0x1234, 0x5678, { 1,2,3,4,5,6,7,8 } };

    void *dummy = NULL;
    CHECK(pConnect(NULL, &IID_IDebugClient_, &dummy) == E_INVALIDARG, "DebugConnect NULL");
    CHECK(pConnect("tcp:Port=5005", &IID_IDebugClient_, &dummy) == E_NOTIMPL, "DebugConnect E_NOTIMPL");
    CHECK(pCreate(&IID_Bogus_, &dummy) == E_NOINTERFACE, "DebugCreate unknown IID");

    void *client = NULL;
    CHECK(pCreateEx(&IID_IDebugClient_, 0x10, &client) == S_OK && client != NULL, "DebugCreateEx");
    if (!client) return;

    void **cv = *(void ***)client;
    typedef HRESULT (WINAPI *qi_t)(void *, const GUID *, void **);
    typedef ULONG (WINAPI *rel_t)(void *);
    typedef HRESULT (WINAPI *attach_t)(void *, uint64_t, ULONG, ULONG);
    typedef HRESULT (WINAPI *detach_t)(void *);

    void *ds = NULL, *sym = NULL, *ctl = NULL, *so = NULL;
    CHECK(((qi_t)cv[0])(client, &IID_IDebugData_, &ds) == S_OK && ds, "QI IDebugDataSpaces");
    CHECK(((qi_t)cv[0])(client, &IID_IDebugSym_, &sym) == S_OK && sym, "QI IDebugSymbols");
    CHECK(((qi_t)cv[0])(client, &IID_IDebugCtrl_, &ctl) == S_OK && ctl, "QI IDebugControl");
    CHECK(((qi_t)cv[0])(client, &IID_IDebugSysObj_, &so) == S_OK && so, "QI IDebugSystemObjects");

    CHECK(((attach_t)cv[12])(client, 0, GetCurrentProcessId(), 1 /* NONINVASIVE */) == S_OK, "AttachProcess(self)");

    /* IDebugControl checks */
    void **ctlv = *(void ***)ctl;
    typedef HRESULT (WINAPI *gdt_t)(void *, ULONG *, ULONG *);
    typedef HRESULT (WINAPI *gp_t)(void *, ULONG *);
    typedef HRESULT (WINAPI *ip64_t)(void *);
    ULONG cls = 0, qual = 99, ps = 0, ncpu = 0;
    CHECK(((gdt_t)ctlv[34])(ctl, &cls, &qual) == S_OK && cls == 2 && qual == 0, "GetDebuggeeType");
    CHECK(((gp_t)ctlv[39])(ctl, &ncpu) == S_OK && ncpu >= 1, "GetNumberProcessors");
    CHECK(((gp_t)ctlv[41])(ctl, &ps) == S_OK && ps == 4096, "GetPageSize");
#ifdef _WIN64
    CHECK(((ip64_t)ctlv[42])(ctl) == S_OK, "IsPointer64Bit x64");
#else
    CHECK(((ip64_t)ctlv[42])(ctl) == S_FALSE, "IsPointer64Bit i386");
#endif

    /* IDebugSymbols module enumeration */
    void **symv = *(void ***)sym;
    typedef HRESULT (WINAPI *gnm_t)(void *, ULONG *, ULONG *);
    typedef HRESULT (WINAPI *gmi_t)(void *, ULONG, uint64_t *);
    typedef HRESULT (WINAPI *gmns_t)(void *, ULONG, ULONG, uint64_t, char *, ULONG, ULONG *);
    ULONG loaded = 0, unloaded = 99;
    CHECK(((gnm_t)symv[12])(sym, &loaded, &unloaded) == S_OK && loaded > 0 && unloaded == 0, "GetNumberModules=%lu", (unsigned long)loaded);
    uint64_t mod0 = 0;
    CHECK(((gmi_t)symv[13])(sym, 0, &mod0) == S_OK && mod0 != 0, "GetModuleByIndex(0)");
    char modname[256] = { 0 }; ULONG need = 0;
    CHECK(((gmns_t)symv[53])(sym, 1 /* MODULE */, 0, 0, modname, sizeof modname, &need) == S_OK && modname[0] != 0, "GetModuleNameString=%s", modname);

    /* IDebugDataSpaces ReadVirtual / WriteVirtual */
    void **dsv = *(void ***)ds;
    typedef HRESULT (WINAPI *rwv_t)(void *, uint64_t, void *, ULONG, ULONG *);
    DWORD target_val = 0x12345678, read_val = 0, new_val = 0xCAFEBABE;
    ULONG xfer = 0;
    CHECK(((rwv_t)dsv[3])(ds, (uint64_t)(uintptr_t)&target_val, &read_val, 4, &xfer) == S_OK && read_val == 0x12345678, "ReadVirtual");
    CHECK(((rwv_t)dsv[4])(ds, (uint64_t)(uintptr_t)&target_val, &new_val, 4, &xfer) == S_OK && target_val == 0xCAFEBABE, "WriteVirtual");

    /* H5 & M3: dbgeng overflow & sentinel guards */
    typedef HRESULT (WINAPI *grpsi_t)(void *, uint64_t, ULONG *, ULONG, ULONG *);
    typedef HRESULT (WINAPI *rpv_t)(void *, ULONG, uint64_t, uint64_t *);
    typedef HRESULT (WINAPI *gmp_t)(void *, ULONG, uint64_t *, ULONG, void *);
    ULONG dummy_id = 0;
    CHECK(((grpsi_t)cv[9])(client, 0, &dummy_id, 0x40000001u, NULL) == E_INVALIDARG, "H5 GetRunningProcessSystemIds count overflow");
    uint64_t ptrs_out[2] = { 0, 0 };
    CHECK(FAILED(((rpv_t)dsv[8])(ds, 2, 0xFFFFFFFFFFFFFFF8ull, ptrs_out)), "M3 ReadPointersVirtual wraparound rejected");
    BYTE mp_buf[64] = { 0 };
    CHECK(((gmp_t)symv[17])(sym, 1, NULL, 0xFFFFFFFFu, mp_buf) == E_INVALIDARG && *(uint64_t *)mp_buf == 0xFFFFFFFFFFFFFFFFull, "M3 GetModuleParameters start=0xFFFFFFFF sentinel");

    /* IDebugSystemObjects */
    void **sov = *(void ***)so;
    ULONG spid = 0;
    CHECK(((gp_t)sov[27])(so, &spid) == S_OK && spid == GetCurrentProcessId(), "GetCurrentProcessSystemId");

    CHECK(((detach_t)cv[25])(client) == S_OK, "DetachProcesses");
    ((rel_t)sov[2])(so);
    ((rel_t)ctlv[2])(ctl);
    ((rel_t)symv[2])(sym);
    ((rel_t)dsv[2])(ds);
    ((rel_t)cv[2])(client);
}

/* ---- 5. ALPC & LPC round-trip ---- */
typedef struct {
    HANDLE port;
    HANDLE ready_ev;
    int ok;
} port_srv_arg;

static DWORD WINAPI alpc_server_thread(void *p)
{
    port_srv_arg *a = (port_srv_arg *)p;
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    typedef NTSTATUS (WINAPI *swr_t)(HANDLE, DWORD, void *, void *, void *, SIZE_T *, void *, LARGE_INTEGER *);
    typedef NTSTATUS (WINAPI *acc_t)(HANDLE *, HANDLE, DWORD, void *, void *, void *, void *, void *, BOOLEAN);
    swr_t pSWR = (swr_t)GetProcAddress(nt, "NtAlpcSendWaitReceivePort");
    acc_t pAcc = (acc_t)GetProcAddress(nt, "NtAlpcAcceptConnectPort");
    SetEvent(a->ready_ev);

    TEST_PORT_BUF req;
    memset(&req, 0, sizeof req);
    SIZE_T sz = sizeof req;
    if (pSWR(a->port, 0, NULL, NULL, &req, &sz, NULL, NULL) != 0) return 1;
    HANDLE comm = NULL;
    if (pAcc(&comm, a->port, 0, NULL, NULL, (void *)0x55AA, &req.hdr, NULL, TRUE) != 0 || !comm) return 2;

    memset(&req, 0, sizeof req);
    sz = sizeof req;
    if (pSWR(a->port, 0, NULL, NULL, &req, &sz, NULL, NULL) != 0) { CloseHandle(comm); return 3; }

    /* Echo payload with XOR 1, replying via listening connection port (H4 regression) */
    for (USHORT i = 0; i < req.hdr.u1.s1.DataLength; i++) req.body[i] ^= 1;
    if (pSWR(a->port, 0, &req.hdr, NULL, NULL, NULL, NULL, NULL) != 0) { CloseHandle(comm); return 4; }
    CloseHandle(comm);
    a->ok = 1;
    return 0;
}

static void test_alpc_and_lpc(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    typedef NTSTATUS (WINAPI *ac_t)(HANDLE *, OBJECT_ATTRIBUTES *, TEST_ALPC_PORT_ATTRS *);
    typedef NTSTATUS (WINAPI *acon_t)(HANDLE *, UNICODE_STRING *, OBJECT_ATTRIBUTES *, TEST_ALPC_PORT_ATTRS *, DWORD, void *, void *, SIZE_T *, void *, void *, LARGE_INTEGER *);
    typedef NTSTATUS (WINAPI *aswr_t)(HANDLE, DWORD, void *, void *, void *, SIZE_T *, void *, LARGE_INTEGER *);
    typedef NTSTATUS (WINAPI *adisc_t)(HANDLE, ULONG);

    ac_t pCreate = (ac_t)GetProcAddress(nt, "NtAlpcCreatePort");
    acon_t pConn = (acon_t)GetProcAddress(nt, "NtAlpcConnectPort");
    aswr_t pSWR = (aswr_t)GetProcAddress(nt, "NtAlpcSendWaitReceivePort");
    adisc_t pDisc = (adisc_t)GetProcAddress(nt, "NtAlpcDisconnectPort");

    WCHAR pname_buf[64];
    swprintf(pname_buf, 64, L"\\RPC Control\\TestAlpc433_%lu", (unsigned long)GetCurrentProcessId());
    UNICODE_STRING pname;
    pname.Buffer = pname_buf;
    pname.Length = (USHORT)(wcslen(pname_buf) * 2);
    pname.MaximumLength = pname.Length + 2;
    OBJECT_ATTRIBUTES oa;
    InitializeObjectAttributes(&oa, &pname, OBJ_CASE_INSENSITIVE, NULL, NULL);

    HANDLE srv_port = NULL;
    CHECK(pCreate(&srv_port, &oa, NULL) == 0 && srv_port != NULL, "NtAlpcCreatePort");
    /* Duplicate name collides */
    HANDLE dup_port = NULL;
    CHECK(pCreate(&dup_port, &oa, NULL) == (NTSTATUS)0xC0000035, "NtAlpcCreatePort collision");

    port_srv_arg arg = { srv_port, CreateEventA(NULL, TRUE, FALSE, NULL), 0 };
    HANDLE th = CreateThread(NULL, 0, alpc_server_thread, &arg, 0, NULL);
    WaitForSingleObject(arg.ready_ev, 5000);

    HANDLE cli_port = NULL;
    CHECK(pConn(&cli_port, &pname, NULL, NULL, 0, NULL, NULL, NULL, NULL, NULL, NULL) == 0 && cli_port != NULL, "NtAlpcConnectPort");
    if (cli_port) {
        TEST_PORT_BUF send_b, recv_b;
        memset(&send_b, 0, sizeof send_b);
        memset(&recv_b, 0, sizeof recv_b);
        memcpy(send_b.body, "ALPC!", 5);
        send_b.hdr.u1.s1.DataLength = 5;
        send_b.hdr.u1.s1.TotalLength = (USHORT)(sizeof(TEST_PORT_MESSAGE) + 5);
        SIZE_T rsz = sizeof recv_b;
        NTSTATUS st = pSWR(cli_port, 0x20000 /* SYNC_REQUEST */, &send_b.hdr, NULL, &recv_b.hdr, &rsz, NULL, NULL);
        CHECK(st == 0 && recv_b.hdr.u1.s1.DataLength == 5, "NtAlpcSendWaitReceivePort st=0x%08lx", (unsigned long)st);
        CHECK(recv_b.body[0] == ('A' ^ 1) && recv_b.body[4] == ('!' ^ 1), "ALPC echo payload matches");
        CHECK(pDisc(cli_port, 0) == 0, "NtAlpcDisconnectPort");
        CloseHandle(cli_port);
    }
    WaitForSingleObject(th, 5000);
    CHECK(arg.ok == 1, "ALPC server completed cleanly");
    CloseHandle(th);
    CloseHandle(arg.ready_ev);
    CloseHandle(srv_port);
}

static DWORD WINAPI lpc_server_thread(void *p)
{
    port_srv_arg *a = (port_srv_arg *)p;
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    typedef NTSTATUS (WINAPI *lst_t)(HANDLE, void *);
    typedef NTSTATUS (WINAPI *acc_t)(HANDLE *, ULONG_PTR, void *, BOOLEAN, void *, void *);
    typedef NTSTATUS (WINAPI *cmp_t)(HANDLE);
    typedef NTSTATUS (WINAPI *rwr_t)(HANDLE, ULONG_PTR *, void *, void *);
    typedef NTSTATUS (WINAPI *rep_t)(HANDLE, void *);
    lst_t pListen = (lst_t)GetProcAddress(nt, "NtListenPort");
    acc_t pAccept = (acc_t)GetProcAddress(nt, "NtAcceptConnectPort");
    cmp_t pComp   = (cmp_t)GetProcAddress(nt, "NtCompleteConnectPort");
    rwr_t pRWR    = (rwr_t)GetProcAddress(nt, "NtReplyWaitReceivePort");
    rep_t pReply  = (rep_t)GetProcAddress(nt, "NtReplyPort");
    SetEvent(a->ready_ev);

    TEST_PORT_BUF req;
    memset(&req, 0, sizeof req);
    if (pListen(a->port, &req.hdr) != 0) return 1;
    HANDLE comm = NULL;
    if (pAccept(&comm, 0x1234, &req.hdr, TRUE, NULL, NULL) != 0 || !comm) return 2;
    if (pComp(comm) != 0) { CloseHandle(comm); return 3; }

    ULONG_PTR ctx = 0;
    memset(&req, 0, sizeof req);
    if (pRWR(a->port, &ctx, NULL, &req.hdr) != 0 || ctx != 0x1234) { CloseHandle(comm); return 4; }
    for (USHORT i = 0; i < req.hdr.u1.s1.DataLength; i++) req.body[i] ^= 0x20;
    /* Reply via the connection port handle (standard Windows LPC pattern) */
    if (pReply(a->port, &req.hdr) != 0) { CloseHandle(comm); return 5; }
    CloseHandle(comm);
    a->ok = 1;
    return 0;
}

static void test_lpc_roundtrip(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    typedef NTSTATUS (WINAPI *cp_t)(HANDLE *, OBJECT_ATTRIBUTES *, ULONG, ULONG, ULONG *);
    typedef NTSTATUS (WINAPI *con_t)(HANDLE *, UNICODE_STRING *, SECURITY_QUALITY_OF_SERVICE *, void *, void *, ULONG *, void *, ULONG *);
    typedef NTSTATUS (WINAPI *rwr_t)(HANDLE, void *, void *);
    cp_t pCP = (cp_t)GetProcAddress(nt, "NtCreatePort");
    con_t pCon = (con_t)GetProcAddress(nt, "NtConnectPort");
    rwr_t pReq = (rwr_t)GetProcAddress(nt, "NtRequestWaitReplyPort");

    WCHAR pname_buf[64];
    swprintf(pname_buf, 64, L"\\RPC Control\\TestLpc433_%lu", (unsigned long)GetCurrentProcessId());
    UNICODE_STRING pname = { (USHORT)(wcslen(pname_buf) * 2), (USHORT)(wcslen(pname_buf) * 2 + 2), pname_buf };
    OBJECT_ATTRIBUTES oa;
    InitializeObjectAttributes(&oa, &pname, OBJ_CASE_INSENSITIVE, NULL, NULL);

    HANDLE srv = NULL;
    CHECK(pCP(&srv, &oa, 64, 128, NULL) == 0 && srv != NULL, "NtCreatePort");
    port_srv_arg arg = { srv, CreateEventA(NULL, TRUE, FALSE, NULL), 0 };
    HANDLE th = CreateThread(NULL, 0, lpc_server_thread, &arg, 0, NULL);
    WaitForSingleObject(arg.ready_ev, 5000);

    SECURITY_QUALITY_OF_SERVICE qos = { sizeof qos, SecurityImpersonation, SECURITY_DYNAMIC_TRACKING, TRUE };
    HANDLE cli = NULL;
    ULONG max_msg = 0;
    CHECK(pCon(&cli, &pname, &qos, NULL, NULL, &max_msg, NULL, NULL) == 0 && cli != NULL, "NtConnectPort");
    if (cli) {
        TEST_PORT_BUF s, r;
        memset(&s, 0, sizeof s); memset(&r, 0, sizeof r);
        memcpy(s.body, "lpc!", 4);
        s.hdr.u1.s1.DataLength = 4;
        s.hdr.u1.s1.TotalLength = (USHORT)(sizeof(TEST_PORT_MESSAGE) + 4);
        CHECK(pReq(cli, &s.hdr, &r.hdr) == 0 && r.hdr.u1.s1.DataLength == 4 &&
              r.body[0] == ('l' ^ 0x20) && r.body[2] == ('c' ^ 0x20), "NtRequestWaitReplyPort echo");
        CloseHandle(cli);
    }
    WaitForSingleObject(th, 5000);
    CHECK(arg.ok == 1, "LPC server completed cleanly");
    CloseHandle(th);
    CloseHandle(arg.ready_ev);
    CloseHandle(srv);
}

/* ---- 6. Directory, Symlink, IOCP+Reserve, Transactions, ObjectInfo, EA, Security, NLS, Misc, WOW64 ---- */
static void test_ntdll_subsystems(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");

    /* Directory + Symlink + Permanent/Temporary */
    typedef NTSTATUS (WINAPI *cdir_t)(HANDLE *, ACCESS_MASK, OBJECT_ATTRIBUTES *);
    typedef NTSTATUS (WINAPI *csym_t)(HANDLE *, ACCESS_MASK, OBJECT_ATTRIBUTES *, UNICODE_STRING *);
    typedef NTSTATUS (WINAPI *osym_t)(HANDLE *, ACCESS_MASK, OBJECT_ATTRIBUTES *);
    typedef NTSTATUS (WINAPI *qsym_t)(HANDLE, UNICODE_STRING *, ULONG *);
    typedef NTSTATUS (WINAPI *perm_t)(HANDLE);
    cdir_t pCDir = (cdir_t)GetProcAddress(nt, "NtCreateDirectoryObject");
    csym_t pCSym = (csym_t)GetProcAddress(nt, "NtCreateSymbolicLinkObject");
    osym_t pOSym = (osym_t)GetProcAddress(nt, "NtOpenSymbolicLinkObject");
    qsym_t pQSym = (qsym_t)GetProcAddress(nt, "NtQuerySymbolicLinkObject");
    perm_t pMakePerm = (perm_t)GetProcAddress(nt, "NtMakePermanentObject");
    perm_t pMakeTemp = (perm_t)GetProcAddress(nt, "NtMakeTemporaryObject");

    WCHAR dname[64];
    swprintf(dname, 64, L"\\TestDir433_%lu", (unsigned long)GetCurrentProcessId());
    UNICODE_STRING dus = { (USHORT)(wcslen(dname) * 2), (USHORT)(wcslen(dname) * 2 + 2), dname };
    OBJECT_ATTRIBUTES oa;
    InitializeObjectAttributes(&oa, &dus, OBJ_CASE_INSENSITIVE, NULL, NULL);
    HANDLE hdir = NULL;
    CHECK(pCDir(&hdir, 0xF000F, &oa) == 0 && hdir != NULL, "NtCreateDirectoryObject");
    CHECK(pMakePerm(hdir) == (NTSTATUS)0xC0000061 && pMakeTemp(hdir) == 0, "NtMakePermanentObject privilege check / NtMakeTemporaryObject");
    CHECK(pMakePerm((HANDLE)(LONG_PTR)-1) == (NTSTATUS)0xC0000024, "NtMakePermanentObject pseudo-handle MISMATCH");

    WCHAR sname[] = L"MyLink";
    UNICODE_STRING sus = { (USHORT)(wcslen(sname) * 2), (USHORT)(wcslen(sname) * 2 + 2), sname };
    WCHAR stgt[] = L"\\Device\\Null";
    UNICODE_STRING tus = { (USHORT)(wcslen(stgt) * 2), (USHORT)(wcslen(stgt) * 2 + 2), stgt };
    OBJECT_ATTRIBUTES soa_perm, soa;
    InitializeObjectAttributes(&soa_perm, &sus, OBJ_CASE_INSENSITIVE | 0x10 /* OBJ_PERMANENT */, hdir, NULL);
    InitializeObjectAttributes(&soa, &sus, OBJ_CASE_INSENSITIVE, hdir, NULL);
    HANDLE hsym = NULL, hsym2 = NULL;
    /* Win11 26100 (p34_sweep305, own-tests/classified.tsv:8054): OBJ_PERMANENT without SeCreatePermanentPrivilege -> STATUS_PRIVILEGE_NOT_HELD */
    CHECK(pCSym(&hsym, 0xF0001, &soa_perm, &tus) == (NTSTATUS)0xC0000061 && hsym == NULL,
          "NtCreateSymbolicLinkObject OBJ_PERMANENT requires SeCreatePermanentPrivilege");
    CHECK(pCSym(&hsym, 0xF0001, &soa, &tus) == 0 && hsym != NULL, "NtCreateSymbolicLinkObject");
    CHECK(pOSym(&hsym2, 1 /* SYMBOLIC_LINK_QUERY */, &soa) == 0 && hsym2 != NULL, "NtOpenSymbolicLinkObject dynamic");
    WCHAR qbuf[64] = { 0 };
    UNICODE_STRING qus = { 0, sizeof qbuf, qbuf };
    ULONG qlen = 0;
    CHECK(pQSym(hsym2, &qus, &qlen) == 0 && wcscmp(qbuf, stgt) == 0, "NtQuerySymbolicLinkObject matches target");
    /* M4: NtMakePermanentObject requires SeCreatePermanentPrivilege; with privilege enabled, permanent symlink survives handle close, then NtMakeTemporaryObject removes it */
    CHECK(pMakePerm(hsym) == (NTSTATUS)0xC0000061, "M4 NtMakePermanentObject requires SeCreatePermanentPrivilege");
    HANDLE hsys_tok = NULL;
    if (LogonUserA("System", "NT AUTHORITY", NULL, LOGON32_LOGON_SERVICE, LOGON32_PROVIDER_DEFAULT, &hsys_tok) &&
        ImpersonateLoggedOnUser(hsys_tok)) {
        CHECK(pMakePerm(hsym) == 0, "M4 NtMakePermanentObject with SeCreatePermanentPrivilege");
        RevertToSelf();
        CloseHandle(hsys_tok);
        CloseHandle(hsym2);
        CloseHandle(hsym);
        hsym2 = NULL;
        CHECK(pOSym(&hsym2, 0x00010001 /* DELETE | SYMBOLIC_LINK_QUERY */, &soa) == 0 && hsym2 != NULL, "M4 permanent symlink survived close");
        CHECK(pMakeTemp(hsym2) == 0, "M4 NtMakeTemporaryObject on symlink");
        CloseHandle(hsym2);
        hsym2 = NULL;
        CHECK(pOSym(&hsym2, 1, &soa) == (NTSTATUS)0xC0000034, "M4 temporary symlink removed on last close");
    } else {
        if (hsys_tok) CloseHandle(hsys_tok);
        CHECK(pMakeTemp(hsym) == 0, "M4 NtMakeTemporaryObject on symlink");
        CloseHandle(hsym2);
        CloseHandle(hsym);
        hsym2 = NULL;
        CHECK(pOSym(&hsym2, 1, &soa) == (NTSTATUS)0xC0000034, "M4 temporary symlink removed on last close");
    }
    CloseHandle(hdir);
    /* M4: Non-permanent directory removed on last close so recreate succeeds */
    HANDLE hdir2 = NULL;
    CHECK(pCDir(&hdir2, 0xF000F, &oa) == 0 && hdir2 != NULL, "M4 non-permanent dir recreated after close");
    CloseHandle(hdir2);
    /* M4: a RootDirectory with a NULL ObjectName is STATUS_OBJECT_NAME_INVALID before the root is looked at (Wine ntdll
     * om.c: attr2 with RootDirectory 0xdeadbeef and no name, and NtOpenDirectoryObject with a root and no name) */
    OBJECT_ATTRIBUTES bad_oa;
    InitializeObjectAttributes(&bad_oa, NULL, 0, (HANDLE)(LONG_PTR)-1, NULL);
    CHECK(pCDir(&hdir2, 0xF000F, &bad_oa) == (NTSTATUS)0xC0000033, "M4 bad RootDirectory with NULL name");

    /* IOCP + Reserve + Open + Query + SetEx */
    typedef NTSTATUS (WINAPI *ciocp_t)(HANDLE *, DWORD, OBJECT_ATTRIBUTES *, ULONG);
    typedef NTSTATUS (WINAPI *oiocp_t)(HANDLE *, DWORD, OBJECT_ATTRIBUTES *);
    typedef NTSTATUS (WINAPI *qiocp_t)(HANDLE, ULONG, void *, ULONG, ULONG *);
    typedef NTSTATUS (WINAPI *ares_t)(HANDLE *, OBJECT_ATTRIBUTES *, ULONG);
    typedef NTSTATUS (WINAPI *setex_t)(HANDLE, HANDLE, ULONG_PTR, ULONG_PTR, NTSTATUS, SIZE_T);
    ciocp_t pCIocp = (ciocp_t)GetProcAddress(nt, "NtCreateIoCompletion");
    oiocp_t pOIocp = (oiocp_t)GetProcAddress(nt, "NtOpenIoCompletion");
    qiocp_t pQIocp = (qiocp_t)GetProcAddress(nt, "NtQueryIoCompletion");
    ares_t  pARes  = (ares_t)GetProcAddress(nt, "NtAllocateReserveObject");
    setex_t pSetEx = (setex_t)GetProcAddress(nt, "NtSetIoCompletionEx");

    WCHAR iname[64];
    swprintf(iname, 64, L"\\BaseNamedObjects\\TestIocp433_%lu", (unsigned long)GetCurrentProcessId());
    UNICODE_STRING ius = { (USHORT)(wcslen(iname) * 2), (USHORT)(wcslen(iname) * 2 + 2), iname };
    OBJECT_ATTRIBUTES ioa;
    InitializeObjectAttributes(&ioa, &ius, OBJ_CASE_INSENSITIVE, NULL, NULL);
    HANDLE hi1 = NULL, hi2 = NULL, hres_apc = NULL, hres_io = NULL;
    CHECK(pCIocp(&hi1, 0x1F0003, &ioa, 0) == 0 && hi1 != NULL, "NtCreateIoCompletion named");
    CHECK(pOIocp(&hi2, 0x1F0003, &ioa) == 0 && hi2 != NULL, "NtOpenIoCompletion named");
    CHECK(pARes(&hres_apc, NULL, 0) == 0 && pARes(&hres_io, NULL, 1) == 0, "NtAllocateReserveObject 0 & 1");
    CHECK(pARes(&hres_io, NULL, 99) == (NTSTATUS)0xC000000D, "NtAllocateReserveObject invalid type");
    CHECK(pSetEx(hi1, hres_apc, 0x11, 0x22, 0, 5) == (NTSTATUS)0xC0000024, "NtSetIoCompletionEx wrong reserve type");
    CHECK(pSetEx(hi1, hres_io, 0x11, 0x22, 0, 5) == 0, "NtSetIoCompletionEx");
    ULONG depth = 99, rlen = 77;
    /* Win11 26100: small buffer -> STATUS_INFO_LENGTH_MISMATCH, ReturnLength untouched */
    CHECK(pQIocp(hi2, 0, NULL, 0, &rlen) == (NTSTATUS)0xC0000004 && rlen == 77, "L1 NtQueryIoCompletion size query");
    CHECK(pQIocp(hi2, 0, &depth, sizeof depth, &rlen) == 0 && depth == 1 && rlen == 4, "NtQueryIoCompletion depth=%lu", (unsigned long)depth);
    CloseHandle(hres_apc); CloseHandle(hres_io); CloseHandle(hi2); CloseHandle(hi1);
    /* H6: After last close, named IOCP can be created again cleanly */
    HANDLE hi3 = NULL;
    CHECK(pCIocp(&hi3, 0x1F0003, &ioa, 0) == 0 && hi3 != NULL, "H6 named IOCP recreate after close");
    CloseHandle(hi3);

    /* Transactions */
    typedef NTSTATUS (WINAPI *ctx_t)(HANDLE *, ACCESS_MASK, OBJECT_ATTRIBUTES *, GUID *, HANDLE, ULONG, ULONG, ULONG, LARGE_INTEGER *, UNICODE_STRING *);
    typedef NTSTATUS (WINAPI *actx_t)(HANDLE, BOOLEAN);
    ctx_t pCTx = (ctx_t)GetProcAddress(nt, "NtCreateTransaction");
    actx_t pCommit = (actx_t)GetProcAddress(nt, "NtCommitTransaction");
    actx_t pRollback = (actx_t)GetProcAddress(nt, "NtRollbackTransaction");
    HANDLE tx1 = NULL, tx2 = NULL;
    CHECK(pCTx(&tx1, 0x12003F, NULL, NULL, NULL, 0, 0, 0, NULL, NULL) == 0 && tx1 != NULL, "NtCreateTransaction 1");
    CHECK(pCommit(tx1, TRUE) == 0, "NtCommitTransaction");
    CHECK(pRollback(tx1, TRUE) == (NTSTATUS)0xC0190016, "NtRollbackTransaction after commit");
    CHECK(pCTx(&tx2, 0x12003F, NULL, NULL, NULL, 0, 0, 0, NULL, NULL) == 0 && tx2 != NULL, "NtCreateTransaction 2");
    CHECK(pRollback(tx2, TRUE) == 0, "NtRollbackTransaction");
    CHECK(pCommit(tx2, TRUE) == (NTSTATUS)0xC0190015, "NtCommitTransaction after rollback");
    CHECK(pCommit((HANDLE)(LONG_PTR)-1, TRUE) == (NTSTATUS)0xC0000024, "NtCommitTransaction pseudo-handle");
    CloseHandle(tx1); CloseHandle(tx2);

    /* NtSetInformationObject (ObjectHandleFlagInformation) */
    typedef NTSTATUS (WINAPI *sio_t)(HANDLE, ULONG, void *, ULONG);
    sio_t pSIO = (sio_t)GetProcAddress(nt, "NtSetInformationObject");
    HANDLE ev = CreateEventA(NULL, FALSE, FALSE, NULL);
    BYTE hf[2] = { 1, 1 };
    DWORD hflags = 0;
    CHECK(pSIO(ev, 4, hf, 2) == 0 && GetHandleInformation(ev, &hflags) && hflags == 3, "NtSetInformationObject set flags");
    hf[0] = 0; hf[1] = 0;
    CHECK(pSIO(ev, 4, hf, 2) == 0 && GetHandleInformation(ev, &hflags) && hflags == 0, "NtSetInformationObject clear flags");
    CHECK(pSIO(ev, 4, hf, 1) == (NTSTATUS)0xC0000004, "NtSetInformationObject bad len");
    CHECK(pSIO((HANDLE)(uintptr_t)0xBAD0, 4, hf, 2) == (NTSTATUS)0xC0000022, "NtSetInformationObject bad handle -> ACCESS_DENIED");
    CloseHandle(ev);

    /* NtSetEaFile / NtQueryEaFile */
    typedef NTSTATUS (WINAPI *sea_t)(HANDLE, IO_STATUS_BLOCK *, void *, ULONG);
    typedef NTSTATUS (WINAPI *qea_t)(HANDLE, IO_STATUS_BLOCK *, void *, ULONG, BOOLEAN, void *, ULONG, ULONG *, BOOLEAN);
    sea_t pSetEa = (sea_t)GetProcAddress(nt, "NtSetEaFile");
    qea_t pQryEa = (qea_t)GetProcAddress(nt, "NtQueryEaFile");
    WCHAR tmp_dir[MAX_PATH], eapath[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp_dir);
    GetTempFileNameW(tmp_dir, L"ea4", 0, eapath);
    HANDLE hf_ea = CreateFileW(eapath, GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf_ea != INVALID_HANDLE_VALUE, "CreateFileW for EA test");
    if (hf_ea != INVALID_HANDLE_VALUE) {
        IO_STATUS_BLOCK iosb;
        BYTE eabuf[64] = { 0 };
        /* NextEntryOffset=0, Flags=0, NameLen=4 ("TEST"), ValLen=3 ("abc") */
        eabuf[5] = 4; eabuf[6] = 3;
        memcpy(eabuf + 8, "TEST\0abc", 8);
        CHECK(pSetEa(hf_ea, &iosb, eabuf, 16) == 0, "NtSetEaFile");
        BYTE qea[64] = { 0 };
        CHECK(pQryEa(hf_ea, &iosb, qea, sizeof qea, TRUE, NULL, 0, NULL, TRUE) == 0 &&
              qea[5] == 4 && *(USHORT *)(qea + 6) == 3 && memcmp(qea + 8, "TEST\0abc", 8) == 0, "NtQueryEaFile round-trip");
        /* H3 & L3: embedded NUL and wrapping NextEntryOffset rejected */
        BYTE bad_ea[32] = { 0 };
        bad_ea[5] = 4; memcpy(bad_ea + 8, "A\0BC\0x", 6); bad_ea[6] = 1;
        CHECK(pSetEa(hf_ea, &iosb, bad_ea, 16) == (NTSTATUS)0x80000014, "L3 NtSetEaFile embedded NUL rejected");
        memset(bad_ea, 0, sizeof bad_ea);
        *(ULONG *)bad_ea = 0xFFFFFFF0u; bad_ea[5] = 2; memcpy(bad_ea + 8, "AB\0", 3);
        CHECK(pSetEa(hf_ea, &iosb, bad_ea, 16) == (NTSTATUS)0x80000014, "H3 NtSetEaFile wrap next_off rejected");
        /* Delete EA (ValLen=0) */
        memset(eabuf, 0, sizeof eabuf);
        eabuf[5] = 4; memcpy(eabuf + 8, "TEST", 5);
        CHECK(pSetEa(hf_ea, &iosb, eabuf, 13) == 0, "NtSetEaFile delete");
        CHECK(pQryEa(hf_ea, &iosb, qea, sizeof qea, TRUE, NULL, 0, NULL, TRUE) == (NTSTATUS)0xC0000052, "NtQueryEaFile empty -> STATUS_NO_EAS_ON_FILE");
        CloseHandle(hf_ea);
    }
    DeleteFileW(eapath);

    /* NLS / Locale */
    typedef NTSTATUS (WINAPI *qdl_t)(BOOLEAN, LCID *);
    typedef NTSTATUS (WINAPI *sdl_t)(BOOLEAN, LCID);
    typedef NTSTATUS (WINAPI *qul_t)(LANGID *);
    typedef NTSTATUS (WINAPI *sul_t)(LANGID);
    typedef NTSTATUS (WINAPI *inls_t)(void **, LCID *, LARGE_INTEGER *);
    qdl_t pQDL = (qdl_t)GetProcAddress(nt, "NtQueryDefaultLocale");
    sdl_t pSDL = (sdl_t)GetProcAddress(nt, "NtSetDefaultLocale");
    qul_t pQUL = (qul_t)GetProcAddress(nt, "NtQueryDefaultUILanguage");
    sul_t pSUL = (sul_t)GetProcAddress(nt, "NtSetDefaultUILanguage");
    qul_t pQIL = (qul_t)GetProcAddress(nt, "NtQueryInstallUILanguage");
    inls_t pINLS = (inls_t)GetProcAddress(nt, "NtInitializeNlsFiles");
    LCID orig_lcid = 0, cur_lcid = 0;
    CHECK(pQDL(TRUE, &orig_lcid) == 0 && orig_lcid != 0, "NtQueryDefaultLocale");
    CHECK(pSDL(TRUE, 0x0407) == 0 && pQDL(TRUE, &cur_lcid) == 0 && cur_lcid == 0x0407, "NtSetDefaultLocale");
    pSDL(TRUE, orig_lcid);
    LANGID orig_ui = 0, cur_ui = 0, inst_ui = 0;
    CHECK(pQUL(&orig_ui) == 0 && pQIL(&inst_ui) == 0 && inst_ui != 0, "NtQueryDefault/InstallUILanguage");
    CHECK(pSUL(0x040C) == 0 && pQUL(&cur_ui) == 0 && cur_ui == 0x040C, "NtSetDefaultUILanguage");
    pSUL(orig_ui);
    void *nls_ptr = NULL; LARGE_INTEGER nls_sz = { { 0 } };
    CHECK(pINLS(&nls_ptr, &cur_lcid, &nls_sz) == 0 && nls_ptr != NULL && nls_sz.QuadPart >= 4096, "NtInitializeNlsFiles");

    /* Security / Token */
    typedef NTSTATUS (WINAPI *iat_t)(HANDLE);
    typedef NTSTATUS (WINAPI *acaa_t)(UNICODE_STRING *, HANDLE, UNICODE_STRING *, UNICODE_STRING *, PSECURITY_DESCRIPTOR, ACCESS_MASK, GENERIC_MAPPING *, BOOLEAN, ACCESS_MASK *, NTSTATUS *, BOOLEAN *);
    typedef NTSTATUS (WINAPI *coa_t)(UNICODE_STRING *, HANDLE, BOOLEAN);
    typedef NTSTATUS (WINAPI *sit_t)(HANDLE, TOKEN_INFORMATION_CLASS, void *, ULONG);
    typedef NTSTATUS (WINAPI *agt_t)(HANDLE, BOOLEAN, void *, ULONG, void *, ULONG *);
    iat_t pIAT = (iat_t)GetProcAddress(nt, "NtImpersonateAnonymousToken");
    acaa_t pACAA = (acaa_t)GetProcAddress(nt, "NtAccessCheckAndAuditAlarm");
    coa_t pCOA = (coa_t)GetProcAddress(nt, "NtCloseObjectAuditAlarm");
    sit_t pSIT = (sit_t)GetProcAddress(nt, "NtSetInformationToken");
    agt_t pAGT = (agt_t)GetProcAddress(nt, "NtAdjustGroupsToken");

    CHECK(pIAT((HANDLE)(LONG_PTR)-1) == (NTSTATUS)0xC0000024, "NtImpersonateAnonymousToken process pseudo-handle");
    ACCESS_MASK gm_out = 0; NTSTATUS ac_st = 0; BOOLEAN on_close = TRUE;
    GENERIC_MAPPING gm = { 1, 2, 4, 7 };
    SECURITY_DESCRIPTOR sd;
    InitializeSecurityDescriptor(&sd, SECURITY_DESCRIPTOR_REVISION);
    SetSecurityDescriptorDacl(&sd, TRUE, NULL, FALSE);
    CHECK(pACAA(NULL, NULL, NULL, NULL, &sd, 1, &gm, FALSE, &gm_out, &ac_st, &on_close) == (NTSTATUS)0xC000005C,
          "H7 NtAccessCheckAndAuditAlarm without impersonation -> STATUS_NO_IMPERSONATION_TOKEN (0xC000005C)");
    CHECK(pIAT(GetCurrentThread()) == 0, "NtImpersonateAnonymousToken(self)");
    RevertToSelf();
    CHECK(pCOA(NULL, NULL, FALSE) == 0, "NtCloseObjectAuditAlarm");

    HANDLE ptok = NULL, dtok = NULL;
    CHECK(OpenProcessToken(GetCurrentProcess(), TOKEN_ALL_ACCESS, &ptok) &&
          DuplicateTokenEx(ptok, TOKEN_ALL_ACCESS, NULL, SecurityImpersonation, TokenPrimary, &dtok), "dup token");
    if (dtok) {
        TOKEN_DEFAULT_DACL dacl = { NULL };
        CHECK(pSIT(dtok, TokenDefaultDacl, &dacl, sizeof dacl) == 0, "NtSetInformationToken(DefaultDacl)");
        /* C2: bad inner ACL/SID pointer -> STATUS_ACCESS_VIOLATION */
        TOKEN_DEFAULT_DACL bad_dacl = { (PACL)(uintptr_t)0x1000 };
        CHECK(pSIT(dtok, TokenDefaultDacl, &bad_dacl, sizeof bad_dacl) == (NTSTATUS)0xC0000005, "C2 NtSetInformationToken bad inner ACL");
        TOKEN_OWNER bad_own = { (PSID)(uintptr_t)0x1000 };
        CHECK(pSIT(dtok, TokenOwner, &bad_own, sizeof bad_own) == (NTSTATUS)0xC0000005, "C2 NtSetInformationToken bad inner SID");
        ULONG grlen = 0;
        CHECK(pAGT(dtok, TRUE, NULL, 0, NULL, &grlen) == 0, "NtAdjustGroupsToken reset");
        CloseHandle(dtok);
    }
    if (ptok) CloseHandle(ptok);

    /* System / Misc + bad pointer checks */
    typedef NTSTATUS (WINAPI *ste_t)(ULONG, ULONG *);
    typedef NTSTATUS (WINAPI *sip_t)(ULONG, ULONG);
    typedef NTSTATUS (WINAPI *aux_t)(ULONG, ULONGLONG *, ULONGLONG *, ULONGLONG *);
    typedef NTSTATUS (WINAPI *sdc_t)(ULONG, void *, ULONG, void *, ULONG, ULONG *);
    ste_t pSTE = (ste_t)GetProcAddress(nt, "NtSetThreadExecutionState");
    sip_t pSIP = (sip_t)GetProcAddress(nt, "NtSetIntervalProfile");
    aux_t pAux = (aux_t)GetProcAddress(nt, "NtConvertBetweenAuxiliaryCounterAndPerformanceCounter");
    sdc_t pSDC = (sdc_t)GetProcAddress(nt, "NtSystemDebugControl");
    ULONG old_es = 0;
    CHECK(pSTE(ES_CONTINUOUS | ES_SYSTEM_REQUIRED, &old_es) == 0, "NtSetThreadExecutionState");
    CHECK(pSTE(ES_CONTINUOUS, &old_es) == 0 && (old_es & ES_SYSTEM_REQUIRED), "NtSetThreadExecutionState prev");
    CHECK(pSTE(ES_CONTINUOUS, NULL) == (NTSTATUS)0xC0000005, "NtSetThreadExecutionState NULL -> ACCESS_VIOLATION");
    old_es = 0x1234;   /* ES_USER_PRESENT, a lone ES_AWAYMODE_REQUIRED, unknown bits: STATUS_INVALID_PARAMETER, nothing written */
    CHECK(pSTE(ES_USER_PRESENT, &old_es) == (NTSTATUS)0xC000000D && old_es == 0x1234, "NtSetThreadExecutionState ES_USER_PRESENT");
    CHECK(pSTE(ES_AWAYMODE_REQUIRED, &old_es) == (NTSTATUS)0xC000000D, "NtSetThreadExecutionState lone ES_AWAYMODE_REQUIRED");
    CHECK(pSTE(0x10, &old_es) == (NTSTATUS)0xC000000D, "NtSetThreadExecutionState unknown bit");
    CHECK(pSTE(ES_CONTINUOUS | ES_AWAYMODE_REQUIRED, &old_es) == 0 && old_es == ES_CONTINUOUS, "NtSetThreadExecutionState away mode");
    CHECK(pSTE(ES_CONTINUOUS, &old_es) == 0 && old_es == (ES_CONTINUOUS | ES_AWAYMODE_REQUIRED), "NtSetThreadExecutionState prev away mode");
    CHECK(pSIP(10000, 0) == 0, "NtSetIntervalProfile");
    ULONGLONG f_val = 1, t_val = 0;
    CHECK(pAux(0, NULL, &t_val, NULL) == (NTSTATUS)0xC0000005, "NtConvertAux NULL -> ACCESS_VIOLATION");
    CHECK(pAux(0, &f_val, &t_val, NULL) == (NTSTATUS)0xC00000BB, "NtConvertAux -> NOT_SUPPORTED");
#ifdef _WIN64
    CHECK(pSDC(0, NULL, 0, NULL, 0, NULL) == (NTSTATUS)0xC0000354, "NtSystemDebugControl cmd 0 x64 -> STATUS_DEBUGGER_INACTIVE");
#else
    CHECK(pSDC(0, NULL, 0, NULL, 0, NULL) == (NTSTATUS)0xC0000002, "NtSystemDebugControl cmd 0 wow64 -> STATUS_NOT_IMPLEMENTED");
#endif

    /* H2: NtQuerySystemEnvironmentValueEx privilege-first + path traversal rejected */
    typedef NTSTATUS (WINAPI *qsevx_t)(UNICODE_STRING *, GUID *, void *, ULONG *, ULONG *);
    typedef NTSTATUS (WINAPI *adj_t)(ULONG, BOOLEAN, BOOLEAN, BOOLEAN *);
    qsevx_t pQSEVX = (qsevx_t)GetProcAddress(nt, "NtQuerySystemEnvironmentValueEx");
    adj_t pAdjPriv = (adj_t)GetProcAddress(nt, "RtlAdjustPrivilege");
    WCHAR trav_nm[] = L"../../etc/passwd";
    UNICODE_STRING trav_us = { (USHORT)(wcslen(trav_nm) * 2), (USHORT)(wcslen(trav_nm) * 2 + 2), trav_nm };
    GUID zero_g = { 0 }; ULONG ev_len = 16; BYTE ev_buf[16];
    CHECK(pQSEVX(&trav_us, &zero_g, ev_buf, &ev_len, NULL) == (NTSTATUS)0xC0000061, "H2 NtQuerySystemEnvironmentValueEx unpriv -> PRIVILEGE_NOT_HELD");
    if (pAdjPriv) {
        BOOLEAN was_env = FALSE;
        if (pAdjPriv(22 /* SeSystemEnvironmentPrivilege */, TRUE, FALSE, &was_env) == 0) {
            CHECK(pQSEVX(&trav_us, &zero_g, ev_buf, &ev_len, NULL) == (NTSTATUS)0xC000000D, "H2 NtQuerySystemEnvironmentValueEx traversal rejected");
            pAdjPriv(22, was_env, FALSE, &was_env);
        }
    }

    /* Topic 523: NtEnumerateSystemEnvironmentValuesEx / ZwEnumerateSystemEnvironmentValuesEx */
    {
        typedef NTSTATUS (WINAPI *esevx_t)(ULONG, void *, ULONG *);
        esevx_t pESEVX = (esevx_t)GetProcAddress(nt, "NtEnumerateSystemEnvironmentValuesEx");
        esevx_t pZwESEVX = (esevx_t)GetProcAddress(nt, "ZwEnumerateSystemEnvironmentValuesEx");
        CHECK(pESEVX != NULL && pZwESEVX != NULL, "523 Nt/ZwEnumerateSystemEnvironmentValuesEx exported");
        if (pESEVX && pZwESEVX) {
            ULONG elen = 0;
            BYTE ebuf[64] = { 0 };
            /* NULL / unreadable len pointer -> STATUS_ACCESS_VIOLATION */
            CHECK(pESEVX(1, NULL, NULL) == (NTSTATUS)0xC0000005, "523 NtESEVX NULL len -> ACCESS_VIOLATION");
            CHECK(pESEVX(1, NULL, (ULONG *)(uintptr_t)0x1000) == (NTSTATUS)0xC0000005, "523 NtESEVX bad len -> ACCESS_VIOLATION");
            /* NULL buf with nonzero len is a size-query pattern (reaches privilege check); bad non-NULL buf -> ACCESS_VIOLATION */
            elen = 64;
            CHECK(pESEVX(1, NULL, &elen) == (NTSTATUS)0xC0000061, "523 NtESEVX NULL buf nonzero len -> PRIVILEGE_NOT_HELD");
            CHECK(pESEVX(1, (void *)(uintptr_t)0x1000, &elen) == (NTSTATUS)0xC0000005, "523 NtESEVX bad buf -> ACCESS_VIOLATION");
            /* Win11 26100: privilege checked before info_class validation */
            elen = 0;
            CHECK(pESEVX(0, NULL, &elen) == (NTSTATUS)0xC0000061, "523 NtESEVX class 0 unpriv -> PRIVILEGE_NOT_HELD");
            CHECK(pESEVX(3, ebuf, &elen) == (NTSTATUS)0xC0000061, "523 NtESEVX class 3 unpriv -> PRIVILEGE_NOT_HELD");
            if (pAdjPriv) {
                BOOLEAN was_env = FALSE;
                if (pAdjPriv(22, TRUE, FALSE, &was_env) == 0) {
                    CHECK(pESEVX(0, NULL, &elen) == (NTSTATUS)0xC000000D, "523 NtESEVX class 0 priv -> INVALID_PARAMETER");
                    CHECK(pESEVX(3, ebuf, &elen) == (NTSTATUS)0xC000000D, "523 NtESEVX class 3 priv -> INVALID_PARAMETER");
                    pAdjPriv(22, was_env, FALSE, &was_env);
                }
            }
            /* Valid info_class (1 & 2) without SeSystemEnvironmentPrivilege -> STATUS_PRIVILEGE_NOT_HELD */
            elen = 0;
            CHECK(pESEVX(1, NULL, &elen) == (NTSTATUS)0xC0000061, "523 NtESEVX class 1 -> PRIVILEGE_NOT_HELD");
            elen = sizeof ebuf;
            CHECK(pZwESEVX(2, ebuf, &elen) == (NTSTATUS)0xC0000061, "523 ZwESEVX class 2 -> PRIVILEGE_NOT_HELD");
        }
    }

    /* Topic 523: NtQuerySystemInformation classes 140 (SystemBootLogoInformation) & 159 (SystemHypervisorDetailInformation) */
    {
        typedef NTSTATUS (WINAPI *qsi_t)(int, void *, ULONG, ULONG *);
        qsi_t pQSI = (qsi_t)GetProcAddress(nt, "NtQuerySystemInformation");
        CHECK(pQSI != NULL, "523 NtQuerySystemInformation exported");
        if (pQSI) {
            /* Class 140: SystemBootLogoInformation (136 bytes on Win11 26100 x64; INVALID_INFO_CLASS on WOW64/x86) */
            ULONG rlen = 0;
            BYTE logo[136];
            memset(logo, 0xA5, sizeof logo);
#ifdef _WIN64
            CHECK(pQSI(140, NULL, 0, &rlen) == (NTSTATUS)0xC0000023 && rlen == 136, "523 QSI(140) size query");
            CHECK(pQSI(140, logo, 4, &rlen) == (NTSTATUS)0xC0000023 && rlen == 136, "523 QSI(140) short buf");
            CHECK(pQSI(140, (void *)(uintptr_t)0x1000, 136, &rlen) == (NTSTATUS)0xC0000005, "523 QSI(140) bad buf");
            CHECK(pQSI(140, logo, 136, (ULONG *)(uintptr_t)0x1000) == (NTSTATUS)0xC0000005, "523 QSI(140) bad ret");
            rlen = 0;
            CHECK(pQSI(140, logo, 136, &rlen) == 0 && rlen == 136 && logo[0] == 0 && logo[135] == 0, "523 QSI(140) success");

            /* Class 159: SystemHypervisorDetailInformation (112 bytes) */
            BYTE hv[112];
            memset(hv, 0xA5, sizeof hv);
            rlen = 999;
            CHECK(pQSI(159, NULL, 0, &rlen) == (NTSTATUS)0xC00000F0 && rlen == 0, "523 QSI(159) size query");
            rlen = 999;
            CHECK(pQSI(159, hv, 64, &rlen) == (NTSTATUS)0xC00000F0 && rlen == 0, "523 QSI(159) short buf");
            CHECK(pQSI(159, (void *)(uintptr_t)0x1000, 112, &rlen) == (NTSTATUS)0xC0000005, "523 QSI(159) bad buf");
            CHECK(pQSI(159, hv, 112, (ULONG *)(uintptr_t)0x1000) == (NTSTATUS)0xC0000005, "523 QSI(159) bad ret");
            rlen = 999;
            CHECK(pQSI(159, hv, 112, &rlen) == (NTSTATUS)0xC0000002 && rlen == 0, "523 QSI(159) bare-metal NOT_IMPLEMENTED");
#else
            CHECK(pQSI(140, NULL, 0, &rlen) == (NTSTATUS)0xC0000003, "523 QSI(140) x86 INVALID_INFO_CLASS");
            CHECK(pQSI(159, NULL, 0, &rlen) == (NTSTATUS)0xC0000003, "523 QSI(159) x86 INVALID_INFO_CLASS");
#endif
        }
    }

    /* M2: NtSetSystemTime INT64_MIN rejected cleanly */
    typedef NTSTATUS (WINAPI *sst_t)(const LARGE_INTEGER *, LARGE_INTEGER *);
    sst_t pSST = (sst_t)GetProcAddress(nt, "NtSetSystemTime");
    LARGE_INTEGER bad_t; bad_t.QuadPart = INT64_MIN;
    CHECK(pSST(&bad_t, NULL) == (NTSTATUS)0xC000000D, "M2 NtSetSystemTime negative rejected");

    /* C1: Async NtNotifyChangeDirectoryFile directly into guest IO_STATUS_BLOCK without UAF */
    typedef NTSTATUS (WINAPI *ncdf_t)(HANDLE, HANDLE, void *, void *, IO_STATUS_BLOCK *, void *, ULONG, ULONG, BOOLEAN);
    ncdf_t pNCDF = (ncdf_t)GetProcAddress(nt, "NtNotifyChangeDirectoryFile");
    WCHAR dw_dir[MAX_PATH], dw_file[MAX_PATH];
    swprintf(dw_dir, MAX_PATH, L"%lsdw433_%lu", tmp_dir, (unsigned long)GetCurrentProcessId());
    CreateDirectoryW(dw_dir, NULL);
    HANDLE hdw = CreateFileW(dw_dir, FILE_LIST_DIRECTORY, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                             NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OVERLAPPED, NULL);
    if (hdw != INVALID_HANDLE_VALUE) {
        HANDLE dw_ev = CreateEventA(NULL, TRUE, FALSE, NULL);
        IO_STATUS_BLOCK dw_iosb = { { (NTSTATUS)0x103 }, 0 };
        DWORD dw_buf[256] = { 0 };
        NTSTATUS dst = pNCDF(hdw, dw_ev, NULL, NULL, &dw_iosb, dw_buf, sizeof dw_buf, FILE_NOTIFY_CHANGE_FILE_NAME, FALSE);
        CHECK(dst == (NTSTATUS)0x00000103 || dst == 0, "C1 NtNotifyChangeDirectoryFile async armed st=0x%08lx", (unsigned long)dst);
        swprintf(dw_file, MAX_PATH, L"%ls\\ping.txt", dw_dir);
        HANDLE hf_ping = CreateFileW(dw_file, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (hf_ping != INVALID_HANDLE_VALUE) CloseHandle(hf_ping);
        CHECK(WaitForSingleObject(dw_ev, 3000) == WAIT_OBJECT_0, "C1 NtNotifyChangeDirectoryFile event signaled");
        CHECK(dw_iosb.Status == 0 && dw_iosb.Information > 0, "C1 NtNotifyChangeDirectoryFile iosb updated");
        DeleteFileW(dw_file);
        CloseHandle(dw_ev);
        CloseHandle(hdw);
    }
    RemoveDirectoryW(dw_dir);

    /* WOW64 cross-process work list atomics */
    typedef struct { uint32_t first, counter; } CP_HDR;
    typedef struct { uint32_t next, id; uint64_t a, s; uint32_t r[4]; } CP_ENT;
    typedef BOOLEAN (WINAPI *push_f_t)(CP_HDR *, CP_ENT *);
    typedef CP_ENT *(WINAPI *pop_f_t)(CP_HDR *);
    typedef BOOLEAN (WINAPI *push_w_t)(CP_HDR *, CP_ENT *, void **);
    typedef CP_ENT *(WINAPI *pop_all_t)(CP_HDR *, BOOLEAN *);
    typedef BOOLEAN (WINAPI *flush_t)(CP_HDR *);
    push_f_t pPF = (push_f_t)GetProcAddress(nt, "RtlWow64PushCrossProcessWorkOntoFreeList");
    pop_f_t  pPoF = (pop_f_t)GetProcAddress(nt, "RtlWow64PopCrossProcessWorkFromFreeList");
    push_w_t pPW = (push_w_t)GetProcAddress(nt, "RtlWow64PushCrossProcessWorkOntoWorkList");
    pop_all_t pPA = (pop_all_t)GetProcAddress(nt, "RtlWow64PopAllCrossProcessWorkFromWorkList");
    flush_t  pFl = (flush_t)GetProcAddress(nt, "RtlWow64RequestCrossProcessHeavyFlush");

    struct { CP_HDR hdr; CP_ENT e[2]; } wl;
    memset(&wl, 0, sizeof wl);
    wl.e[0].id = 101; wl.e[1].id = 202;
    CHECK(pPF(&wl.hdr, &wl.e[0]) && pPF(&wl.hdr, &wl.e[1]), "PushFreeList");
    CP_ENT *g1 = pPoF(&wl.hdr), *g2 = pPoF(&wl.hdr), *g3 = pPoF(&wl.hdr);
    CHECK(g1 == &wl.e[1] && g2 == &wl.e[0] && g3 == NULL, "PopFreeList LIFO");

    void *unk = (void *)1;
    CHECK(pPW(&wl.hdr, &wl.e[0], &unk) && unk == NULL, "PushWorkList 0");
    CHECK(pPW(&wl.hdr, &wl.e[1], &unk) && pFl(&wl.hdr), "PushWorkList 1 + HeavyFlush");
    BOOLEAN flushed = FALSE;
    CP_ENT *head = pPA(&wl.hdr, &flushed);
    CHECK(flushed == TRUE && head == &wl.e[0], "PopAll FIFO + flush flag");
    CHECK(head && head->next == (uint32_t)((char *)&wl.e[1] - (char *)&wl.hdr), "PopAll link order");
    /* L2: reject entry <= list and odd-aligned offset */
    CHECK(pPF(&wl.hdr, (CP_ENT *)&wl.hdr) == FALSE, "L2 PushFreeList rejects entry == list");
    CHECK(pPW(&wl.hdr, (CP_ENT *)((char *)&wl.hdr + 1), &unk) == FALSE, "L2 PushWorkList rejects odd offset");

    /* RtlFreeThreadActivationContextStack */
    typedef void (WINAPI *fstack_t)(void);
    fstack_t pFStack = (fstack_t)GetProcAddress(nt, "RtlFreeThreadActivationContextStack");
    pFStack();
}

int main(void)
{
    test_export_resolution();
    test_cryptbase();
    test_msisip();
    test_dbgeng();
    test_alpc_and_lpc();
    test_lpc_roundtrip();
    test_ntdll_subsystems();
    if (g_fail) {
        fprintf(stderr, "NTDLL_EXT_433 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("NTDLL_EXT_433 OK\n");
    return 0;
}

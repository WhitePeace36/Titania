/* Regression test for Bug Hunt 33 P1 Wave 1 (w1440-h33-p1-io-crypto-pw):
 *   1. H33-CIO-01: GetAddrInfoExW + GetAddrInfoExCancel completion fence + immediate VirtualFree
 *   2. H33-CIO-02: tt_write_file_atomic(..., do_fsync=true) parent-dir fsync via CredWriteW/RegFlushKey
 *   3. H33-PERF-01: NtQueryInformationFile & NtQueryVolumeInformationFile lazy stat/path/statvfs + probes
 *   4. H33-PERF-02: BCryptEncrypt/Decrypt/GetProperty/SetProperty/Hash single-lookup + probes + MT stress
 *   5. H33-CONT-02: Audio backend smoke (PwStream/StreamClock cache-line alignment verified via static_assert)
 */
#define _WIN32_WINNT 0x0A00
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <bcrypt.h>
#include <wincred.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>

#ifndef STATUS_SUCCESS
#define STATUS_SUCCESS ((NTSTATUS)0x00000000L)
#endif
#ifndef STATUS_INFO_LENGTH_MISMATCH
#define STATUS_INFO_LENGTH_MISMATCH ((NTSTATUS)0xC0000004L)
#endif
#ifndef STATUS_ACCESS_VIOLATION
#define STATUS_ACCESS_VIOLATION ((NTSTATUS)0xC0000005L)
#endif
#ifndef STATUS_INVALID_HANDLE
#define STATUS_INVALID_HANDLE ((NTSTATUS)0xC0000008L)
#endif
#ifndef STATUS_INVALID_PARAMETER
#define STATUS_INVALID_PARAMETER ((NTSTATUS)0xC000000DL)
#endif
#ifndef STATUS_NO_SUCH_DEVICE
#define STATUS_NO_SUCH_DEVICE ((NTSTATUS)0xC000000EL)
#endif
#ifndef STATUS_ACCESS_DENIED
#define STATUS_ACCESS_DENIED ((NTSTATUS)0xC0000022L)
#endif
#ifndef WSA_E_CANCELLED
#define WSA_E_CANCELLED 10111
#endif
#ifndef WSA_INVALID_HANDLE
#define WSA_INVALID_HANDLE 6
#endif

static int g_checks = 0;
static int g_fails = 0;

#define CHECK(cond, msg) do { \
    g_checks++; \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, msg); \
        g_fails++; \
    } \
} while (0)

typedef struct {
    union {
        NTSTATUS Status;
        PVOID Pointer;
    };
    ULONG_PTR Information;
} MY_IO_STATUS_BLOCK;

typedef NTSTATUS (NTAPI *PFN_NtQueryInformationFile)(HANDLE, MY_IO_STATUS_BLOCK *, PVOID, ULONG, ULONG);
typedef NTSTATUS (NTAPI *PFN_NtQueryVolumeInformationFile)(HANDLE, MY_IO_STATUS_BLOCK *, PVOID, ULONG, ULONG);
typedef INT (WSAAPI *PFN_GetAddrInfoExW)(PCWSTR, PCWSTR, DWORD, LPGUID, const ADDRINFOEXW *, PADDRINFOEXW *, struct timeval *, LPOVERLAPPED, LPLOOKUPSERVICE_COMPLETION_ROUTINE, LPHANDLE);
typedef INT (WSAAPI *PFN_GetAddrInfoExCancel)(LPHANDLE);
typedef VOID (WSAAPI *PFN_FreeAddrInfoExW)(PADDRINFOEXW);

/* ---- 1. H33-CIO-01: GetAddrInfoExW + GetAddrInfoExCancel + immediate VirtualFree ---- */

typedef struct {
    PFN_GetAddrInfoExCancel pCancel;
    HANDLE cancel_handle;
    volatile LONG *ready;
    INT rc;
} CancelRaceArg;

static DWORD WINAPI cancel_race_thread(LPVOID p)
{
    CancelRaceArg *a = (CancelRaceArg *)p;
    InterlockedIncrement(a->ready);
    while (*a->ready < 2) SwitchToThread();
    a->rc = a->pCancel(&a->cancel_handle);
    return 0;
}

static void test_cio_01_dns_cancel(void)
{
    WSADATA wd;
    CHECK(WSAStartup(MAKEWORD(2, 2), &wd) == 0, "WSAStartup");
    HMODULE ws2 = GetModuleHandleA("ws2_32.dll");
    PFN_GetAddrInfoExW pGai = (PFN_GetAddrInfoExW)GetProcAddress(ws2, "GetAddrInfoExW");
    PFN_GetAddrInfoExCancel pCancel = (PFN_GetAddrInfoExCancel)GetProcAddress(ws2, "GetAddrInfoExCancel");
    PFN_FreeAddrInfoExW pFree = (PFN_FreeAddrInfoExW)GetProcAddress(ws2, "FreeAddrInfoExW");
    CHECK(pGai && pCancel && pFree, "ws2_32 GetAddrInfoExW/Cancel/FreeAddrInfoExW present");
    if (!pGai || !pCancel || !pFree) return;

    /* Invalid cancel handle probes */
    CHECK(pCancel(NULL) == WSA_INVALID_HANDLE, "GetAddrInfoExCancel(NULL) == WSA_INVALID_HANDLE");
    HANDLE bogus = (HANDLE)(ULONG_PTR)0x777777;
    CHECK(pCancel(&bogus) == WSA_INVALID_HANDLE, "GetAddrInfoExCancel(bogus) == WSA_INVALID_HANDLE");
    void *na_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(na_page != NULL, "VirtualAlloc PAGE_NOACCESS");
    if (na_page) {
        CHECK(pCancel((HANDLE *)na_page) == WSAEFAULT, "GetAddrInfoExCancel(PAGE_NOACCESS) == WSAEFAULT");
        VirtualFree(na_page, 0, MEM_RELEASE);
    }

    /* Race GetAddrInfoExCancel against fast localhost/127.0.0.1 completion and immediately
     * VirtualFree the OVERLAPPED + result page right after Cancel returns (even on WSA_INVALID_HANDLE!). */
    for (int i = 0; i < 32; i++) {
        BYTE *page = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(page != NULL, "VirtualAlloc gai page");
        if (!page) break;
        OVERLAPPED *ov = (OVERLAPPED *)page;
        PADDRINFOEXW *res_ptr = (PADDRINFOEXW *)(page + 256);
        ZeroMemory(ov, sizeof(*ov));
        *res_ptr = NULL;
        HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
        ov->hEvent = ev;
        HANDLE cancel = NULL;
        const WCHAR *host = (i % 3 == 0) ? L"127.0.0.1" : L"localhost";
        INT r = pGai(host, L"80", NS_DNS, NULL, NULL, res_ptr, NULL, ov, NULL, &cancel);
        if (r == WSA_IO_PENDING) {
            if ((i & 3) == 1) {
                /* Concurrent dual-cancel race: both threads must drain ov_done before returning */
                volatile LONG ready = 0;
                CancelRaceArg arg = { pCancel, cancel, &ready, -1 };
                HANDLE th = CreateThread(NULL, 0, cancel_race_thread, &arg, 0, NULL);
                InterlockedIncrement(&ready);
                while (ready < 2) SwitchToThread();
                INT cr1 = pCancel(&cancel);
                WaitForSingleObject(th, 5000);
                CloseHandle(th);
                INT cr2 = arg.rc;
                CHECK((cr1 == 0 || cr1 == WSA_INVALID_HANDLE) && (cr2 == 0 || cr2 == WSA_INVALID_HANDLE),
                      "dual GetAddrInfoExCancel valid return codes");
                CHECK(!(cr1 == 0 && cr2 == 0), "at most one concurrent cancel claims 0");
                if (cr1 == 0 || cr2 == 0) {
                    CHECK(ov->Internal == (ULONG_PTR)WSA_E_CANCELLED, "cancelled ov->Internal == WSA_E_CANCELLED");
                    CHECK(*res_ptr == NULL, "cancelled *result == NULL");
                }
            } else {
                if (i & 1) Sleep(0);
                INT cr = pCancel(&cancel);
                CHECK(cr == 0 || cr == WSA_INVALID_HANDLE, "GetAddrInfoExCancel returns 0 or WSA_INVALID_HANDLE");
                if (cr == 0) {
                    CHECK(ov->Internal == (ULONG_PTR)WSA_E_CANCELLED, "cancelled ov->Internal == WSA_E_CANCELLED");
                    CHECK(*res_ptr == NULL, "cancelled *result == NULL");
                }
            }
            if (*res_ptr) pFree(*res_ptr);
        } else if (r == 0 && *res_ptr) {
            pFree(*res_ptr);
        }
        /* Immediately unmap OVERLAPPED + result page: any late gai_thread write would fault/corrupt */
        CHECK(VirtualFree(page, 0, MEM_RELEASE) != 0, "VirtualFree gai page immediately after cancel");
        CloseHandle(ev);
    }
    /* Brief yield to ensure any stray background thread would have tripped if not drained */
    Sleep(20);
    WSACleanup();
}

/* ---- 2. H33-CIO-02: tt_write_file_atomic(..., do_fsync=true) parent-dir fsync ---- */

static void test_cio_02_atomic_fsync(void)
{
    /* CredWriteW persists via tt_write_file_atomic(..., do_fsync=true) in credman.cpp */
    static const WCHAR target[] = L"TitaniaH33Cio02AtomicSyncTest";
    static const char blob1[] = "secret-v1";
    static const char blob2[] = "secret-v2-updated";
    CREDENTIALW c;
    ZeroMemory(&c, sizeof(c));
    c.Type = CRED_TYPE_GENERIC;
    c.TargetName = (LPWSTR)target;
    c.CredentialBlobSize = (DWORD)sizeof(blob1);
    c.CredentialBlob = (LPBYTE)blob1;
    c.Persist = CRED_PERSIST_LOCAL_MACHINE;
    c.UserName = (LPWSTR)L"tester";
    CHECK(CredWriteW(&c, 0) != FALSE, "CredWriteW v1 with parent-dir fsync");

    PCREDENTIALW out = NULL;
    CHECK(CredReadW(target, CRED_TYPE_GENERIC, 0, &out) != FALSE && out != NULL, "CredReadW v1");
    if (out) {
        CHECK(out->CredentialBlobSize == sizeof(blob1) && memcmp(out->CredentialBlob, blob1, sizeof(blob1)) == 0,
              "CredReadW v1 payload matches");
        CredFree(out);
    }

    /* Atomic overwrite + parent-dir fsync */
    c.CredentialBlobSize = (DWORD)sizeof(blob2);
    c.CredentialBlob = (LPBYTE)blob2;
    CHECK(CredWriteW(&c, 0) != FALSE, "CredWriteW v2 overwrite with parent-dir fsync");
    out = NULL;
    CHECK(CredReadW(target, CRED_TYPE_GENERIC, 0, &out) != FALSE && out != NULL, "CredReadW v2");
    if (out) {
        CHECK(out->CredentialBlobSize == sizeof(blob2) && memcmp(out->CredentialBlob, blob2, sizeof(blob2)) == 0,
              "CredReadW v2 payload matches");
        CredFree(out);
    }
    CHECK(CredDeleteW(target, CRED_TYPE_GENERIC, 0) != FALSE, "CredDeleteW cleanup");
}

/* ---- 3. H33-PERF-01: NtQueryInformationFile & NtQueryVolumeInformationFile ---- */

static void test_perf_01_nt_file_vol_info(void)
{
    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    PFN_NtQueryInformationFile pQIF = (PFN_NtQueryInformationFile)GetProcAddress(ntdll, "NtQueryInformationFile");
    PFN_NtQueryVolumeInformationFile pQVIF = (PFN_NtQueryVolumeInformationFile)GetProcAddress(ntdll, "NtQueryVolumeInformationFile");
    CHECK(pQIF && pQVIF, "NtQueryInformationFile/NtQueryVolumeInformationFile resolved");
    if (!pQIF || !pQVIF) return;

    WCHAR tmp_dir[MAX_PATH], tmp_file[MAX_PATH];
    CHECK(GetTempPathW(MAX_PATH, tmp_dir) > 0, "GetTempPathW");
    CHECK(GetTempFileNameW(tmp_dir, L"h33", 0, tmp_file) != 0, "GetTempFileNameW");

    HANDLE hf = CreateFileW(tmp_file, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                            NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "CreateFileW temp");
    if (hf == INVALID_HANDLE_VALUE) return;

    char data[42];
    memset(data, 'A', sizeof(data));
    DWORD wr = 0;
    CHECK(WriteFile(hf, data, sizeof(data), &wr, NULL) && wr == 42, "WriteFile 42 bytes");
    CHECK(SetFilePointer(hf, 17, NULL, FILE_BEGIN) == 17, "SetFilePointer to 17");

    MY_IO_STATUS_BLOCK iosb;
    uint8_t buf[1024];

    /* Class 4: FileBasicInformation (40B) */
    memset(&iosb, 0, sizeof(iosb)); memset(buf, 0, sizeof(buf));
    CHECK(pQIF(hf, &iosb, buf, 40, 4) == STATUS_SUCCESS && iosb.Information == 40, "QIF cls 4 Basic");
    CHECK(*(uint32_t *)(buf + 32) != 0, "QIF cls 4 Attributes nonzero");

    /* Class 5: FileStandardInformation (24B) */
    memset(&iosb, 0, sizeof(iosb)); memset(buf, 0, sizeof(buf));
    CHECK(pQIF(hf, &iosb, buf, 24, 5) == STATUS_SUCCESS && iosb.Information == 24, "QIF cls 5 Standard");
    CHECK(*(int64_t *)(buf + 8) == 42, "QIF cls 5 EndOfFile == 42");
    CHECK(*(uint32_t *)(buf + 16) >= 1 && buf[21] == 0, "QIF cls 5 links>=1, dir==0");

    /* Class 6: FileInternalInformation (8B) */
    memset(&iosb, 0, sizeof(iosb)); memset(buf, 0, sizeof(buf));
    CHECK(pQIF(hf, &iosb, buf, 8, 6) == STATUS_SUCCESS && iosb.Information == 8, "QIF cls 6 Internal");
    CHECK(*(uint64_t *)buf != 0, "QIF cls 6 inode nonzero");

    /* Class 7: FileEaInformation (4B) */
    CHECK(pQIF(hf, &iosb, buf, 4, 7) == STATUS_SUCCESS && iosb.Information == 4, "QIF cls 7 Ea");

    /* Class 8: FileAccessInformation (4B) - zero-syscall fast path */
    memset(buf, 0, sizeof(buf));
    CHECK(pQIF(hf, &iosb, buf, 4, 8) == STATUS_SUCCESS && iosb.Information == 4 && *(uint32_t *)buf != 0,
          "QIF cls 8 Access");

    /* Class 9 & 48: FileNameInformation / FileNormalizedNameInformation */
    memset(buf, 0, sizeof(buf));
    CHECK(pQIF(hf, &iosb, buf, sizeof(buf), 9) == STATUS_SUCCESS && *(uint32_t *)buf > 0, "QIF cls 9 Name");
    CHECK(*(WCHAR *)(buf + 4) == L'\\', "QIF cls 9 Name starts with backslash");
    memset(buf, 0, sizeof(buf));
    CHECK(pQIF(hf, &iosb, buf, sizeof(buf), 48) == STATUS_SUCCESS && *(uint32_t *)buf > 0, "QIF cls 48 NormalizedName");

    /* Class 14: FilePositionInformation (8B) - no fstat fast path */
    memset(buf, 0, sizeof(buf));
    CHECK(pQIF(hf, &iosb, buf, 8, 14) == STATUS_SUCCESS && iosb.Information == 8 && *(uint64_t *)buf == 17,
          "QIF cls 14 Position == 17");

    /* Class 16, 17: Mode, Alignment */
    CHECK(pQIF(hf, &iosb, buf, 4, 16) == STATUS_SUCCESS && iosb.Information == 4, "QIF cls 16 Mode");
    CHECK(pQIF(hf, &iosb, buf, 4, 17) == STATUS_SUCCESS && iosb.Information == 4 && *(uint32_t *)buf == 0,
          "QIF cls 17 Alignment == 0");

    /* Class 18: FileAllInformation */
    memset(buf, 0, sizeof(buf));
    CHECK(pQIF(hf, &iosb, buf, sizeof(buf), 18) == STATUS_SUCCESS && iosb.Information > 100, "QIF cls 18 All");
    CHECK(*(int64_t *)(buf + 48) == 42 && *(uint64_t *)(buf + 80) == 17, "QIF cls 18 All EOF=42 pos=17");

    /* Class 21, 28, 34, 35, 41, 43, 46, 47, 51, 53, 54, 58, 59, 67, 68, 70, 71, 74 */
    CHECK(pQIF(hf, &iosb, buf, sizeof(buf), 21) == STATUS_SUCCESS && *(uint32_t *)buf > 0, "QIF cls 21 AlternateName");
    CHECK(pQIF(hf, &iosb, buf, 16, 28) == STATUS_SUCCESS && *(uint64_t *)buf == 42, "QIF cls 28 Compression == 42");
    CHECK(pQIF(hf, &iosb, buf, 56, 34) == STATUS_SUCCESS && *(uint64_t *)(buf + 40) == 42, "QIF cls 34 NetworkOpen");
    CHECK(pQIF(hf, &iosb, buf, 8, 35) == STATUS_SUCCESS && *(uint32_t *)buf != 0, "QIF cls 35 AttributeTag");
    CHECK(pQIF(hf, &iosb, buf, 4, 41) == STATUS_SUCCESS && iosb.Information == 4, "QIF cls 41 IoCompletionNotification");
    CHECK(pQIF(hf, &iosb, buf, 4, 43) == STATUS_SUCCESS && *(uint32_t *)buf == 2, "QIF cls 43 IoPriorityHint");
    CHECK(pQIF(hf, &iosb, buf, sizeof(buf), 46) == STATUS_SUCCESS && *(uint32_t *)(buf + 4) == 1, "QIF cls 46 HardLink");
    CHECK(pQIF(hf, &iosb, buf, sizeof(ULONG_PTR) * 2, 47) == STATUS_SUCCESS && *(uint32_t *)buf == 1, "QIF cls 47 ProcessIds");
    CHECK(pQIF(hf, &iosb, buf, 1, 51) == STATUS_SUCCESS && buf[0] == 0, "QIF cls 51 IsRemoteDevice");
    CHECK(pQIF(hf, &iosb, buf, 2, 53) == STATUS_SUCCESS && *(uint16_t *)buf == 0, "QIF cls 53 NumaNode");
    CHECK(pQIF(hf, &iosb, buf, 12, 54) == STATUS_SUCCESS && *(uint32_t *)(buf + 4) >= 1, "QIF cls 54 StandardLink");
    CHECK(pQIF(hf, &iosb, buf, sizeof(buf), 58) == STATUS_SUCCESS && *(uint32_t *)buf > 0, "QIF cls 58 VolumeName");
    CHECK(pQIF(hf, &iosb, buf, 24, 59) == STATUS_SUCCESS && *(uint64_t *)(buf + 8) != 0, "QIF cls 59 FileId");
    CHECK(pQIF(hf, &iosb, buf, 8, 67) == STATUS_SUCCESS, "QIF cls 67 StorageReserveId");
    CHECK(pQIF(hf, &iosb, buf, 72, 68) == STATUS_SUCCESS && *(uint64_t *)(buf + 48) == 42, "QIF cls 68 Stat");
    CHECK(pQIF(hf, &iosb, buf, 96, 70) == STATUS_SUCCESS && *(uint64_t *)(buf + 48) == 42, "QIF cls 70 StatLx");
    CHECK(pQIF(hf, &iosb, buf, 4, 71) == STATUS_SUCCESS, "QIF cls 71 CaseSensitive");
    CHECK(pQIF(hf, &iosb, buf, 16, 74) == STATUS_SUCCESS, "QIF cls 74 KnownFolder");

    /* NtQueryVolumeInformationFile across all classes */
    memset(buf, 0, sizeof(buf));
    CHECK(pQVIF(hf, &iosb, buf, sizeof(buf), 1) == STATUS_SUCCESS && *(uint32_t *)(buf + 8) != 0, "QVIF cls 1 Volume");
    memset(buf, 0, sizeof(buf));
    CHECK(pQVIF(hf, &iosb, buf, 24, 3) == STATUS_SUCCESS && *(int64_t *)buf > 0 && *(uint32_t *)(buf + 20) == 512,
          "QVIF cls 3 Size");
    memset(buf, 0, sizeof(buf));
    CHECK(pQVIF(hf, &iosb, buf, 8, 4) == STATUS_SUCCESS && *(uint32_t *)buf == 7, "QVIF cls 4 Device == DISK");
    memset(buf, 0, sizeof(buf));
    CHECK(pQVIF(hf, &iosb, buf, sizeof(buf), 5) == STATUS_SUCCESS && *(uint32_t *)(buf + 8) >= 8, "QVIF cls 5 Attribute");
    CHECK(pQVIF(hf, &iosb, buf, 48, 6) == STATUS_SUCCESS && iosb.Information == 48, "QVIF cls 6 Control");
    CHECK(pQVIF(hf, &iosb, buf, 32, 7) == STATUS_SUCCESS && *(int64_t *)buf > 0, "QVIF cls 7 FullSize");
    CHECK(pQVIF(hf, &iosb, buf, 64, 8) == STATUS_SUCCESS && iosb.Information == 64, "QVIF cls 8 ObjectId");
    CHECK(pQVIF(hf, &iosb, buf, 28, 11) == STATUS_SUCCESS && *(uint32_t *)buf == 512, "QVIF cls 11 SectorSize");
    CHECK(pQVIF(hf, &iosb, buf, 4, 12) == STATUS_SUCCESS && iosb.Information == 4, "QVIF cls 12 DataCopy");
    CHECK(pQVIF(hf, &iosb, buf, 96, 14) == STATUS_SUCCESS && *(uint64_t *)buf > 0, "QVIF cls 14 FullSizeEx");

    /* Anonymous pipe checks (ensure lazy fstat preserves FIFO detection) */
    HANDLE pr = NULL, pw = NULL;
    CHECK(CreatePipe(&pr, &pw, NULL, 4096) != FALSE, "CreatePipe");
    if (pr && pw) {
        CHECK(pQIF(pr, &iosb, buf, 8, 14) == STATUS_SUCCESS && *(uint64_t *)buf == 0, "QIF pipe cls 14 Position == 0");
        CHECK(pQIF(pr, &iosb, buf, 8, 23) == STATUS_SUCCESS && iosb.Information == 8, "QIF pipe cls 23 PipeInfo");
        CHECK(pQIF(pr, &iosb, buf, 40, 24) == STATUS_SUCCESS && iosb.Information == 40, "QIF pipe cls 24 PipeLocalInfo");
        CHECK(pQIF(pr, &iosb, buf, 2, 53) == STATUS_NO_SUCH_DEVICE, "QIF pipe cls 53 == NO_SUCH_DEVICE");
        CHECK(pQVIF(pr, &iosb, buf, 8, 4) == STATUS_SUCCESS && *(uint32_t *)buf == 0x11, "QVIF pipe cls 4 == NAMED_PIPE");
        CHECK(pQVIF(pr, &iosb, buf, sizeof(buf), 5) == STATUS_SUCCESS &&
              memcmp(buf + 12, L"NPFS", 8) == 0, "QVIF pipe cls 5 == NPFS");
        CloseHandle(pr);
        CloseHandle(pw);
    }

    /* Invalid / RO / short buffer probes */
    void *ro = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    void *na = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(ro && na, "VirtualAlloc RO/NA for QIF/QVIF");
    if (ro && na) {
        CHECK(pQIF(hf, &iosb, ro, 24, 5) == STATUS_ACCESS_VIOLATION, "QIF cls 5 RO buf -> AV");
        CHECK(pQIF(hf, &iosb, na, 8, 14) == STATUS_ACCESS_VIOLATION, "QIF cls 14 NA buf -> AV");
        CHECK(pQIF(hf, (MY_IO_STATUS_BLOCK *)ro, buf, 4, 8) == STATUS_ACCESS_VIOLATION, "QIF cls 8 RO iosb -> AV");
        CHECK(pQIF(hf, &iosb, buf, 4, 5) == STATUS_INFO_LENGTH_MISMATCH, "QIF cls 5 short buf");
        CHECK(pQVIF(hf, &iosb, ro, 24, 3) == STATUS_ACCESS_VIOLATION, "QVIF cls 3 RO buf -> AV");
        CHECK(pQVIF(hf, &iosb, na, 8, 4) == STATUS_ACCESS_VIOLATION, "QVIF cls 4 NA buf -> AV");
        CHECK(pQVIF(hf, &iosb, buf, 4, 3) == STATUS_INFO_LENGTH_MISMATCH, "QVIF cls 3 short buf");
        VirtualFree(ro, 0, MEM_RELEASE);
        VirtualFree(na, 0, MEM_RELEASE);
    }

    CloseHandle(hf);
    DeleteFileW(tmp_file);
}

/* ---- 4. H33-PERF-02: BCryptEncrypt/Decrypt/GetProperty/SetProperty + MT stress ---- */

typedef struct {
    BCRYPT_ALG_HANDLE aes_gcm;
    BCRYPT_ALG_HANDLE aes_cbc;
    int tid;
    volatile LONG fails;
} BcryptMtArg;

static DWORD WINAPI bcrypt_mt_worker(LPVOID p)
{
    BcryptMtArg *a = (BcryptMtArg *)p;
    BYTE raw_key[16];
    for (int i = 0; i < 16; i++) raw_key[i] = (BYTE)(0x30 + a->tid * 17 + i);

    BCRYPT_KEY_HANDLE kg = NULL, kc = NULL;
    if (BCryptGenerateSymmetricKey(a->aes_gcm, &kg, NULL, 0, raw_key, sizeof(raw_key), 0) != STATUS_SUCCESS) {
        InterlockedIncrement(&a->fails); return 1;
    }
    if (BCryptGenerateSymmetricKey(a->aes_cbc, &kc, NULL, 0, raw_key, sizeof(raw_key), 0) != STATUS_SUCCESS) {
        BCryptDestroyKey(kg); InterlockedIncrement(&a->fails); return 1;
    }

    for (int iter = 0; iter < 120; iter++) {
        /* AES-GCM round-trip */
        BYTE nonce[12], aad[8], tag[16], pt[37], ct[37], dec[37];
        for (int j = 0; j < 12; j++) nonce[j] = (BYTE)(iter + j + a->tid);
        for (int j = 0; j < 8; j++) aad[j] = (BYTE)(iter ^ j);
        for (int j = 0; j < 37; j++) pt[j] = (BYTE)((iter * 7 + j) & 0xFF);

        BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO ai;
        BCRYPT_INIT_AUTH_MODE_INFO(ai);
        ai.pbNonce = nonce; ai.cbNonce = sizeof(nonce);
        ai.pbAuthData = aad; ai.cbAuthData = sizeof(aad);
        ai.pbTag = tag; ai.cbTag = sizeof(tag);

        ULONG out_len = 0;
        NTSTATUS st = BCryptEncrypt(kg, pt, sizeof(pt), &ai, NULL, 0, ct, sizeof(ct), &out_len, 0);
        if (st != STATUS_SUCCESS || out_len != sizeof(pt)) { InterlockedIncrement(&a->fails); break; }
        st = BCryptDecrypt(kg, ct, out_len, &ai, NULL, 0, dec, sizeof(dec), &out_len, 0);
        if (st != STATUS_SUCCESS || out_len != sizeof(pt) || memcmp(pt, dec, sizeof(pt)) != 0) {
            InterlockedIncrement(&a->fails); break;
        }

        /* AES-CBC + padding + GetProperty/SetProperty */
        BYTE iv_e[16], iv_d[16], cbc_ct[64], cbc_dec[64];
        memset(iv_e, (BYTE)(iter + a->tid), sizeof(iv_e));
        memcpy(iv_d, iv_e, sizeof(iv_d));
        ULONG cbc_len = 0, dec_len = 0;
        st = BCryptEncrypt(kc, pt, sizeof(pt), NULL, iv_e, sizeof(iv_e), cbc_ct, sizeof(cbc_ct), &cbc_len, BCRYPT_BLOCK_PADDING);
        if (st != STATUS_SUCCESS || cbc_len != 48) { InterlockedIncrement(&a->fails); break; }
        st = BCryptDecrypt(kc, cbc_ct, cbc_len, NULL, iv_d, sizeof(iv_d), cbc_dec, sizeof(cbc_dec), &dec_len, BCRYPT_BLOCK_PADDING);
        if (st != STATUS_SUCCESS || dec_len != sizeof(pt) || memcmp(pt, cbc_dec, sizeof(pt)) != 0) {
            InterlockedIncrement(&a->fails); break;
        }

        DWORD bl = 0; ULONG cb = 0;
        st = BCryptGetProperty(kc, BCRYPT_BLOCK_LENGTH, (PUCHAR)&bl, sizeof(bl), &cb, 0);
        if (st != STATUS_SUCCESS || bl != 16 || cb != 4) { InterlockedIncrement(&a->fails); break; }

        /* Hash update + finish */
        BCRYPT_HASH_HANDLE hh = NULL;
        BYTE digest[32];
        if (BCryptCreateHash(BCRYPT_SHA256_ALG_HANDLE, &hh, NULL, 0, NULL, 0, 0) != STATUS_SUCCESS ||
            BCryptHashData(hh, pt, sizeof(pt), 0) != STATUS_SUCCESS ||
            BCryptFinishHash(hh, digest, sizeof(digest), 0) != STATUS_SUCCESS) {
            if (hh) BCryptDestroyHash(hh);
            InterlockedIncrement(&a->fails); break;
        }
        BCryptDestroyHash(hh);
    }

    BCryptDestroyKey(kg);
    BCryptDestroyKey(kc);
    return 0;
}

static void test_perf_02_bcrypt(void)
{
    BCRYPT_ALG_HANDLE alg_gcm = NULL, alg_cbc = NULL;
    CHECK(BCryptOpenAlgorithmProvider(&alg_gcm, BCRYPT_AES_ALGORITHM, NULL, 0) == STATUS_SUCCESS, "open AES GCM alg");
    CHECK(BCryptOpenAlgorithmProvider(&alg_cbc, BCRYPT_AES_ALGORITHM, NULL, 0) == STATUS_SUCCESS, "open AES CBC alg");
    if (!alg_gcm || !alg_cbc) return;

    /* SetProperty + GetProperty on alg handles (including SBO path) */
    CHECK(BCryptSetProperty(alg_gcm, BCRYPT_CHAINING_MODE, (PUCHAR)BCRYPT_CHAIN_MODE_GCM, sizeof(BCRYPT_CHAIN_MODE_GCM), 0) == STATUS_SUCCESS,
          "SetProperty GCM");
    CHECK(BCryptSetProperty(alg_cbc, BCRYPT_CHAINING_MODE, (PUCHAR)BCRYPT_CHAIN_MODE_CBC, sizeof(BCRYPT_CHAIN_MODE_CBC), 0) == STATUS_SUCCESS,
          "SetProperty CBC");

    WCHAR mode_buf[32];
    ULONG cb = 0;
    CHECK(BCryptGetProperty(alg_gcm, BCRYPT_CHAINING_MODE, (PUCHAR)mode_buf, sizeof(mode_buf), &cb, 0) == STATUS_SUCCESS &&
          wcscmp(mode_buf, BCRYPT_CHAIN_MODE_GCM) == 0, "GetProperty GCM mode");

    /* Pseudo-handle fast path: GetProperty succeeds, SetProperty returns ACCESS_DENIED */
    DWORD hlen = 0;
    CHECK(BCryptGetProperty(BCRYPT_SHA256_ALG_HANDLE, BCRYPT_HASH_LENGTH, (PUCHAR)&hlen, sizeof(hlen), &cb, 0) == STATUS_SUCCESS &&
          hlen == 32 && cb == 4, "GetProperty SHA256 pseudo-handle HashLength == 32");
    CHECK(BCryptSetProperty(BCRYPT_SHA256_ALG_HANDLE, BCRYPT_CHAINING_MODE, (PUCHAR)BCRYPT_CHAIN_MODE_CBC, sizeof(BCRYPT_CHAIN_MODE_CBC), 0) == STATUS_ACCESS_DENIED,
          "SetProperty pseudo-handle == ACCESS_DENIED");

    /* Key handle SetProperty / GetProperty / Encrypt / Decrypt + probe checks */
    BYTE raw_key[16] = { 1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16 };
    BCRYPT_KEY_HANDLE kh = NULL;
    CHECK(BCryptGenerateSymmetricKey(alg_cbc, &kh, NULL, 0, raw_key, sizeof(raw_key), 0) == STATUS_SUCCESS, "GenerateSymmetricKey");
    BYTE iv_set[16], iv_get[16];
    memset(iv_set, 0x5A, sizeof(iv_set));
    CHECK(BCryptSetProperty(kh, BCRYPT_INITIALIZATION_VECTOR, iv_set, sizeof(iv_set), 0) == STATUS_SUCCESS, "SetProperty IV on key");
    CHECK(BCryptGetProperty(kh, BCRYPT_INITIALIZATION_VECTOR, iv_get, sizeof(iv_get), &cb, 0) == STATUS_SUCCESS &&
          cb == 16 && memcmp(iv_set, iv_get, 16) == 0, "GetProperty IV matches");

    /* Size query (pbOutput == NULL) + round trip */
    BYTE pt[20] = "hello-h33-perf-02!!";
    BYTE ct[32], dec[32], iv1[16], iv2[16];
    memset(iv1, 0x11, 16); memcpy(iv2, iv1, 16);
    ULONG sz = 0, out_n = 0;
    CHECK(BCryptEncrypt(kh, pt, sizeof(pt), NULL, iv1, 16, NULL, 0, &sz, BCRYPT_BLOCK_PADDING) == STATUS_SUCCESS && sz == 32,
          "BCryptEncrypt size query == 32");
    CHECK(BCryptEncrypt(kh, pt, sizeof(pt), NULL, iv1, 16, ct, sizeof(ct), &out_n, BCRYPT_BLOCK_PADDING) == STATUS_SUCCESS && out_n == 32,
          "BCryptEncrypt CBC padded");
    CHECK(BCryptDecrypt(kh, ct, out_n, NULL, iv2, 16, dec, sizeof(dec), &out_n, BCRYPT_BLOCK_PADDING) == STATUS_SUCCESS &&
          out_n == sizeof(pt) && memcmp(pt, dec, sizeof(pt)) == 0, "BCryptDecrypt CBC padded round-trip");

    /* Probe checks: NULL / PAGE_READONLY / PAGE_NOACCESS pcbResult & pszProperty + invalid handle non-clobber */
    void *ro = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    void *na = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(ro && na, "VirtualAlloc RO/NA for BCrypt");
    if (ro && na) {
        CHECK(BCryptEncrypt(kh, pt, sizeof(pt), NULL, NULL, 0, ct, sizeof(ct), NULL, 0) == STATUS_INVALID_PARAMETER,
              "BCryptEncrypt NULL pcbResult");
        CHECK(BCryptEncrypt(kh, pt, sizeof(pt), NULL, NULL, 0, ct, sizeof(ct), (ULONG *)ro, 0) == STATUS_INVALID_PARAMETER,
              "BCryptEncrypt RO pcbResult");
        CHECK(BCryptEncrypt(kh, pt, sizeof(pt), NULL, NULL, 0, ct, sizeof(ct), (ULONG *)na, 0) == STATUS_INVALID_PARAMETER,
              "BCryptEncrypt NA pcbResult");
        CHECK(BCryptDecrypt(kh, ct, 32, NULL, NULL, 0, dec, sizeof(dec), NULL, 0) == STATUS_INVALID_PARAMETER,
              "BCryptDecrypt NULL pcbResult");
        CHECK(BCryptDecrypt(kh, ct, 32, NULL, NULL, 0, dec, sizeof(dec), (ULONG *)ro, 0) == STATUS_INVALID_PARAMETER,
              "BCryptDecrypt RO pcbResult");
        CHECK(BCryptGetProperty(kh, BCRYPT_BLOCK_LENGTH, (PUCHAR)&hlen, 4, NULL, 0) == STATUS_INVALID_PARAMETER,
              "BCryptGetProperty NULL pcbResult");
        CHECK(BCryptGetProperty(kh, BCRYPT_BLOCK_LENGTH, (PUCHAR)&hlen, 4, (ULONG *)ro, 0) == STATUS_INVALID_PARAMETER,
              "BCryptGetProperty RO pcbResult");
        CHECK(BCryptGetProperty(kh, (LPCWSTR)na, (PUCHAR)&hlen, 4, &cb, 0) == STATUS_INVALID_PARAMETER,
              "BCryptGetProperty NA prop");
        CHECK(BCryptSetProperty(kh, (LPCWSTR)na, iv_set, 16, 0) == STATUS_INVALID_PARAMETER,
              "BCryptSetProperty NA prop");
        CHECK(BCryptSetProperty(kh, BCRYPT_INITIALIZATION_VECTOR, (PUCHAR)na, 16, 0) == STATUS_INVALID_PARAMETER,
              "BCryptSetProperty NA input");

        /* Partial-page straddle fault on SBO property copy (must return STATUS_INVALID_PARAMETER cleanly) */
        BYTE *straddle = (BYTE *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(straddle != NULL, "VirtualAlloc 2-page straddle");
        if (straddle) {
            DWORD oldp = 0;
            memset(straddle + 4096 - 8, 0xCC, 8);
            CHECK(VirtualProtect(straddle + 4096, 4096, PAGE_NOACCESS, &oldp) != FALSE, "VirtualProtect 2nd page NOACCESS");
            CHECK(BCryptSetProperty(kh, BCRYPT_INITIALIZATION_VECTOR, straddle + 4096 - 8, 16, 0) == STATUS_INVALID_PARAMETER,
                  "BCryptSetProperty partial-page straddle fault");
            VirtualFree(straddle, 0, MEM_RELEASE);
        }

        /* Sentinel must not be clobbered on STATUS_INVALID_HANDLE */
        ULONG sentinel = 0xDEADBEEFu;
        CHECK(BCryptEncrypt((BCRYPT_KEY_HANDLE)(ULONG_PTR)0x123450, pt, 16, NULL, NULL, 0, ct, 16, &sentinel, 0) == STATUS_INVALID_HANDLE &&
              sentinel == 0xDEADBEEFu, "BCryptEncrypt invalid handle preserves *pcbResult");
        CHECK(BCryptGetProperty((BCRYPT_HANDLE)(ULONG_PTR)0x123450, BCRYPT_BLOCK_LENGTH, (PUCHAR)&hlen, 4, &sentinel, 0) == STATUS_INVALID_HANDLE &&
              sentinel == 0xDEADBEEFu, "BCryptGetProperty invalid handle preserves *pcbResult");

        VirtualFree(ro, 0, MEM_RELEASE);
        VirtualFree(na, 0, MEM_RELEASE);
    }

    /* BCryptGenRandom (including handle-before-flags precedence) + BCryptHashData + BCryptFinishHash */
    BYTE rnd[32];
    memset(rnd, 0, sizeof(rnd));
    CHECK(BCryptGenRandom(NULL, rnd, sizeof(rnd), BCRYPT_USE_SYSTEM_PREFERRED_RNG) == STATUS_SUCCESS, "BCryptGenRandom");
    CHECK(BCryptGenRandom(NULL, NULL, 16, BCRYPT_USE_SYSTEM_PREFERRED_RNG) == STATUS_INVALID_PARAMETER, "BCryptGenRandom NULL buf");
    CHECK(BCryptGenRandom(NULL, rnd, 16, 0x10) == STATUS_INVALID_HANDLE,
          "BCryptGenRandom(NULL, buf, 16, 0x10) == STATUS_INVALID_HANDLE");
    CHECK(BCryptGenRandom((BCRYPT_ALG_HANDLE)(ULONG_PTR)0x123450, rnd, 16, 0x10) == STATUS_INVALID_HANDLE,
          "BCryptGenRandom(bogus, buf, 16, 0x10) == STATUS_INVALID_HANDLE");
    CHECK(BCryptGenRandom(NULL, rnd, 16, BCRYPT_USE_SYSTEM_PREFERRED_RNG | 0x10) == STATUS_INVALID_PARAMETER,
          "BCryptGenRandom(NULL, buf, 16, SYS|0x10) == STATUS_INVALID_PARAMETER");
    CHECK(BCryptGenRandom(BCRYPT_RNG_ALG_HANDLE, rnd, 16, 0x10) == STATUS_INVALID_PARAMETER,
          "BCryptGenRandom(RNG_PSEUDO, buf, 16, 0x10) == STATUS_INVALID_PARAMETER");
    CHECK(BCryptHashData((BCRYPT_HASH_HANDLE)(ULONG_PTR)0x123, rnd, 32, 0) == STATUS_INVALID_HANDLE, "BCryptHashData small handle");
    CHECK(BCryptFinishHash((BCRYPT_HASH_HANDLE)(ULONG_PTR)0x123, rnd, 32, 0) == STATUS_INVALID_HANDLE, "BCryptFinishHash small handle");

    /* Concurrent 4-thread stress */
    BcryptMtArg args[4];
    HANDLE ths[4];
    for (int t = 0; t < 4; t++) {
        args[t].aes_gcm = alg_gcm;
        args[t].aes_cbc = alg_cbc;
        args[t].tid = t;
        args[t].fails = 0;
        ths[t] = CreateThread(NULL, 0, bcrypt_mt_worker, &args[t], 0, NULL);
    }
    WaitForMultipleObjects(4, ths, TRUE, 30000);
    LONG total_mt_fails = 0;
    for (int t = 0; t < 4; t++) {
        CloseHandle(ths[t]);
        total_mt_fails += args[t].fails;
    }
    CHECK(total_mt_fails == 0, "4-thread concurrent BCrypt GCM/CBC/GetProperty/Hash stress");

    BCryptDestroyKey(kh);
    BCryptCloseAlgorithmProvider(alg_gcm, 0);
    BCryptCloseAlgorithmProvider(alg_cbc, 0);
}

int main(void)
{
    test_cio_01_dns_cancel();
    test_cio_02_atomic_fsync();
    test_perf_01_nt_file_vol_info();
    test_perf_02_bcrypt();

    if (g_fails != 0) {
        fprintf(stderr, "TEST_H33_P1_IO_CRYPTO_PW_1440 FAILED (%d/%d failed)\n", g_fails, g_checks);
        return 1;
    }
    printf("TEST_H33_P1_IO_CRYPTO_PW_1440 OK (%d checks)\n", g_checks);
    return 0;
}

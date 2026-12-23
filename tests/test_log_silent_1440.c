/* Wave 1440 (LOGC-19, 31, 33): with every logging switch unset, a program that tries the same thing again and again must not
 * fill stderr: a DLL that is no image for this process, a TLS record that cannot be decrypted, a sound format that FFmpeg cannot
 * decode. This program does each of them three times and checks the error codes; tests/run_tests.sh counts the lines, without
 * logging (none; the format once) and with TITANIA_DEBUG=1 (every time, as before). */
#define COBJMACROS
#define SECURITY_WIN32
#include <windows.h>
#include <security.h>
#include <schannel.h>
#include <xaudio2.h>
#include <stdio.h>
#include <string.h>

static int fails;
#define CHECK(c, ...) do { if (!(c)) { printf("FAIL line %d: ", __LINE__); printf(__VA_ARGS__); printf("\n"); fails++; } } while (0)

/* this program's own file, with the machine of another processor, or with a section laid out over its headers */
static void load_broken(BOOL machine)
{
    WCHAR self[MAX_PATH], dir[MAX_PATH], path[MAX_PATH];
    GetModuleFileNameW(NULL, self, MAX_PATH);
    GetTempPathW(MAX_PATH, dir);
    swprintf(path, MAX_PATH, L"%slogsilent%d.dll", dir, machine);
    CHECK(CopyFileW(self, path, FALSE), "CopyFile %lu", GetLastError());
    HANDLE f = CreateFileW(path, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
    IMAGE_DOS_HEADER dos = { 0 };
    IMAGE_NT_HEADERS nt = { 0 };
    DWORD n = 0;
    CHECK(ReadFile(f, &dos, sizeof dos, &n, NULL) && n == sizeof dos, "ReadFile %lu", GetLastError());
    SetFilePointer(f, dos.e_lfanew, NULL, FILE_BEGIN);
    CHECK(ReadFile(f, &nt, sizeof nt, &n, NULL) && n == sizeof nt && nt.Signature == IMAGE_NT_SIGNATURE, "ReadFile %lu", GetLastError());
    if (machine) {
        nt.FileHeader.Machine = IMAGE_FILE_MACHINE_ARM64;
        SetFilePointer(f, dos.e_lfanew, NULL, FILE_BEGIN);
        CHECK(WriteFile(f, &nt, sizeof nt, &n, NULL), "WriteFile %lu", GetLastError());
    } else {
        DWORD va = 0;   /* VirtualAddress of the first section */
        SetFilePointer(f, dos.e_lfanew + 24 + nt.FileHeader.SizeOfOptionalHeader + 12, NULL, FILE_BEGIN);
        CHECK(WriteFile(f, &va, sizeof va, &n, NULL), "WriteFile %lu", GetLastError());
    }
    CloseHandle(f);
    for (int i = 0; i < 3; i++) {
        SetLastError(0);
        HMODULE h = LoadLibraryW(path);
        CHECK(!h && GetLastError() == ERROR_BAD_EXE_FORMAT, "LoadLibrary(%s) %p, error %lu", machine ? "ARM64" : "section", (void *)h, GetLastError());
    }
    DeleteFileW(path);
}

static void decrypt_garbage(void)
{
    SCHANNEL_CRED cred = { .dwVersion = SCHANNEL_CRED_VERSION, .dwFlags = SCH_CRED_MANUAL_CRED_VALIDATION | SCH_CRED_NO_DEFAULT_CREDS };
    CredHandle c;
    CtxtHandle ctx;
    TimeStamp ttl;
    ULONG attr;
    static BYTE hello[16384];
    SECURITY_STATUS st = AcquireCredentialsHandleW(NULL, (WCHAR *)UNISP_NAME_W, SECPKG_CRED_OUTBOUND, NULL, &cred, NULL, NULL, &c, &ttl);
    CHECK(st == SEC_E_OK, "AcquireCredentialsHandle %#lx", (unsigned long)st);
    SecBuffer o = { sizeof hello, SECBUFFER_TOKEN, hello };
    SecBufferDesc od = { SECBUFFER_VERSION, 1, &o };
    st = InitializeSecurityContextW(&c, NULL, (WCHAR *)L"t1440.local", ISC_REQ_STREAM | ISC_REQ_CONFIDENTIALITY, 0, 0, NULL, 0, &ctx, &od, &attr, &ttl);
    CHECK(st == SEC_I_CONTINUE_NEEDED, "InitializeSecurityContext %#lx", (unsigned long)st);
    for (int i = 0; i < 3; i++) {
        BYTE rec[5 + 32] = { 23 /* application data */, 3, 3, 0, 32 };
        SecBuffer b[4] = { { sizeof rec, SECBUFFER_DATA, rec }, { 0, SECBUFFER_EMPTY, NULL }, { 0, SECBUFFER_EMPTY, NULL }, { 0, SECBUFFER_EMPTY, NULL } };
        SecBufferDesc d = { SECBUFFER_VERSION, 4, b };
        st = DecryptMessage(&ctx, &d, 0, NULL);
        CHECK(FAILED(st), "DecryptMessage %#lx", (unsigned long)st);
    }
    DeleteSecurityContext(&ctx);
    FreeCredentialsHandle(&c);
}

static void unknown_sound(void)
{
    typedef HRESULT (WINAPI *create_t)(IXAudio2 **, UINT32, XAUDIO2_PROCESSOR);
    HMODULE m = LoadLibraryW(L"xaudio2_9.dll");
    create_t create = (create_t)(void *)GetProcAddress(m, "XAudio2Create");
    IXAudio2 *xa = NULL;
    IXAudio2MasteringVoice *master = NULL;
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(create && create(&xa, 0, XAUDIO2_DEFAULT_PROCESSOR) == S_OK && xa, "XAudio2Create");
    if (!xa) return;
    CHECK(IXAudio2_CreateMasteringVoice(xa, &master, 2, 44100, 0, NULL, NULL, AudioCategory_GameEffects) == S_OK, "CreateMasteringVoice");
    WAVEFORMATEX wma = { WAVE_FORMAT_WMAUDIO2, 6, 44100, 16000, 2230, 16, 0 };   /* WMA 2 has two channels at most */
    for (int i = 0; i < 3; i++) {
        IXAudio2SourceVoice *src = NULL;
        HRESULT hr = IXAudio2_CreateSourceVoice(xa, &src, &wma, 0, 2.0f, NULL, NULL, NULL);
        CHECK(FAILED(hr) && !src, "CreateSourceVoice %#lx", (unsigned long)hr);
    }
    IXAudio2_Release(xa);
}

int main(void)
{
    load_broken(TRUE);
    load_broken(FALSE);
    decrypt_garbage();
    unknown_sound();
    if (!fails) printf("TRIES OK\n");
    return fails != 0;
}

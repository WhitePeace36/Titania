/* Wave 1440 (LOGC-19, 31, 33): with every logging switch unset, a program that tries the same thing again and again must not
 * fill stderr: a DLL that is no image for this process, a TLS record that cannot be decrypted, a sound format that FFmpeg cannot
 * decode. This program does each of them three times and checks the error codes; tests/run_tests.sh counts the lines, without
 * logging (none; the format once) and with TITANIA_DEBUG=1 (every time, as before). */
#define COBJMACROS
#define SECURITY_WIN32
#include <windows.h>
#include <wincrypt.h>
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
    /* Win11 26100 (run16/p8_sweep174 L66/L68): DecryptMessage on an unfinished TLS context returns
     * SEC_E_INVALID_HANDLE without attempting decryption; complete an in-memory TLS 1.2 handshake
     * so DecryptMessage exercises OpenSSL SSL_read / trace_ssl_error on bad ciphertext records. */
    BYTE name[256];
    DWORD nlen = sizeof name;
    WCHAR cont[64];
    HCRYPTPROV prov = 0;
    HCRYPTKEY key = 0;
    swprintf(cont, 64, L"tt_logsilent_%lu", (unsigned long)GetCurrentProcessId());
    CHECK(CertStrToNameW(X509_ASN_ENCODING, L"CN=t1440.local", CERT_X500_NAME_STR, NULL, name, &nlen, NULL), "CertStrToNameW");
    CryptAcquireContextW(&prov, cont, MS_ENH_RSA_AES_PROV_W, PROV_RSA_AES, CRYPT_DELETEKEYSET);
    CHECK(CryptAcquireContextW(&prov, cont, MS_ENH_RSA_AES_PROV_W, PROV_RSA_AES, CRYPT_NEWKEYSET), "CryptAcquireContextW");
    CHECK(CryptGenKey(prov, AT_KEYEXCHANGE, (2048u << 16) | CRYPT_EXPORTABLE, &key), "CryptGenKey");
    if (key) CryptDestroyKey(key);
    CERT_NAME_BLOB subj = { nlen, name };
    CRYPT_KEY_PROV_INFO kpi;
    memset(&kpi, 0, sizeof kpi);
    kpi.pwszContainerName = cont;
    kpi.pwszProvName = (WCHAR *)MS_ENH_RSA_AES_PROV_W;
    kpi.dwProvType = PROV_RSA_AES;
    kpi.dwKeySpec = AT_KEYEXCHANGE;
    PCCERT_CONTEXT cert = CertCreateSelfSignCertificate(prov, &subj, 0, &kpi, NULL, NULL, NULL, NULL);
    if (prov) CryptReleaseContext(prov, 0);
    CHECK(cert != NULL, "CertCreateSelfSignCertificate");
    if (!cert) return;

    SCHANNEL_CRED ccred = { .dwVersion = SCHANNEL_CRED_VERSION, .grbitEnabledProtocols = SP_PROT_TLS1_2_CLIENT,
                            .dwFlags = SCH_CRED_MANUAL_CRED_VALIDATION | SCH_CRED_NO_DEFAULT_CREDS };
    SCHANNEL_CRED scred = { .dwVersion = SCHANNEL_CRED_VERSION, .cCreds = 1, .paCred = &cert,
                            .grbitEnabledProtocols = SP_PROT_TLS1_2_SERVER };
    CredHandle cc, sc;
    CtxtHandle cctx, sctx;
    TimeStamp ttl;
    ULONG attr = 0;
    SECURITY_STATUS st = AcquireCredentialsHandleW(NULL, (WCHAR *)UNISP_NAME_W, SECPKG_CRED_OUTBOUND, NULL, &ccred, NULL, NULL, &cc, &ttl);
    CHECK(st == SEC_E_OK, "AcquireCredentialsHandle client %#lx", (unsigned long)st);
    st = AcquireCredentialsHandleW(NULL, (WCHAR *)UNISP_NAME_W, SECPKG_CRED_INBOUND, NULL, &scred, NULL, NULL, &sc, &ttl);
    CHECK(st == SEC_E_OK, "AcquireCredentialsHandle server %#lx", (unsigned long)st);

    static BYTE a[16384], b[16384];
    ULONG al = 0, bl = 0;
    BOOL hc = FALSE, hs = FALSE;
    SECURITY_STATUS cs = SEC_I_CONTINUE_NEEDED, ss = SEC_I_CONTINUE_NEEDED;
    for (int step = 0; step < 12 && (cs == SEC_I_CONTINUE_NEEDED || ss == SEC_I_CONTINUE_NEEDED); step++) {
        if (cs == SEC_I_CONTINUE_NEEDED) {
            SecBuffer in[2] = { { bl, SECBUFFER_TOKEN, b }, { 0, SECBUFFER_EMPTY, NULL } };
            SecBuffer out = { sizeof a, SECBUFFER_TOKEN, a };
            SecBufferDesc di = { SECBUFFER_VERSION, 2, in }, dn = { SECBUFFER_VERSION, 1, &out };
            cs = InitializeSecurityContextW(&cc, hc ? &cctx : NULL, (WCHAR *)L"t1440.local",
                                            ISC_REQ_STREAM | ISC_REQ_CONFIDENTIALITY | ISC_REQ_MANUAL_CRED_VALIDATION,
                                            0, SECURITY_NATIVE_DREP, hc ? &di : NULL, 0, &cctx, &dn, &attr, &ttl);
            if (FAILED(cs)) break;
            hc = TRUE;
            al = out.cbBuffer;
        }
        if (ss == SEC_I_CONTINUE_NEEDED) {
            SecBuffer in[2] = { { al, SECBUFFER_TOKEN, a }, { 0, SECBUFFER_EMPTY, NULL } };
            SecBuffer out = { sizeof b, SECBUFFER_TOKEN, b };
            SecBufferDesc di = { SECBUFFER_VERSION, 2, in }, dn = { SECBUFFER_VERSION, 1, &out };
            ss = AcceptSecurityContext(&sc, hs ? &sctx : NULL, &di, ASC_REQ_STREAM, SECURITY_NATIVE_DREP,
                                       &sctx, &dn, &attr, &ttl);
            if (FAILED(ss)) break;
            hs = TRUE;
            bl = out.cbBuffer;
        }
    }
    CHECK(cs == SEC_E_OK && ss == SEC_E_OK, "TLS handshake cs=%#lx ss=%#lx", (unsigned long)cs, (unsigned long)ss);
    for (int i = 0; i < 3; i++) {
        BYTE rec[5 + 32] = { 23 /* application data */, 3, 3, 0, 32 };
        SecBuffer buf[4] = { { sizeof rec, SECBUFFER_DATA, rec }, { 0, SECBUFFER_EMPTY, NULL }, { 0, SECBUFFER_EMPTY, NULL }, { 0, SECBUFFER_EMPTY, NULL } };
        SecBufferDesc d = { SECBUFFER_VERSION, 4, buf };
        st = DecryptMessage(&cctx, &d, 0, NULL);
        CHECK(st == SEC_E_DECRYPT_FAILURE, "DecryptMessage %#lx", (unsigned long)st);
    }
    if (hc) DeleteSecurityContext(&cctx);
    if (hs) DeleteSecurityContext(&sctx);
    FreeCredentialsHandle(&cc);
    FreeCredentialsHandle(&sc);
    CertFreeCertificateContext(cert);
    CryptAcquireContextW(&prov, cont, MS_ENH_RSA_AES_PROV_W, PROV_RSA_AES, CRYPT_DELETEKEYSET);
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

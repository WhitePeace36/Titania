/* Authenticode as WinVerifyTrust reads it (src/crypt_msg.cpp verify_pe), up to the certificate chain:
 * the embedded signature of a PE image (the security directory), a Windows Installer package
 * (\5DigitalSignature and the \5MsiDigitalSignatureEx metadata hash) or a cabinet (the header
 * reserve), the file's image hash over the signed ranges (SHA-1 and SHA-256), then the PKCS #7: the
 * signed content, SpcIndirectDataContent's digest and the signer's attributes and signature. The
 * input is the whole file. The timestamp and chain checks need the certificate stores: not here. */
#define FUZZ_NO_EXPORTS
#include "fuzz_common.h"
#include "../../src/crypt_msg.cpp"

/* the certificate stores, referenced from code the harness does not reach */
namespace cr {
X509 *cert_x509(const CERT_CONTEXT *) { abort(); }
void *system_store_open(const char *) { return nullptr; }
std::vector<const CERT_CONTEXT *> store_certs(void *) { return {}; }
void cert_free(const CERT_CONTEXT *) {}
void store_close(void *) {}
}

extern "C" int LLVMFuzzerInitialize(int *, char ***) { fuzz_init(); return 0; }

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    std::vector<unsigned char> f(data, data + size), sig, h1, h2;
    file_image_hash(f, EVP_sha1(), h1);
    file_image_hash(f, EVP_sha256(), h2);
    if (!file_signature(f, &sig)) return 0;
    p7msg *m = msg_from_der(sig.data(), sig.size());
    if (!m) return 0;
    std::vector<unsigned char> content, want, have;
    const EVP_MD *md = nullptr;
    bool whole = true;
    if (signed_content(m->p7, content, &whole)) {
        if (indirect_digest(content, &md, want)) file_image_hash(f, md, have);
        X509 *signer = nullptr;
        verify_signer(m->p7, content, whole, &signer);
    }
    PKCS7_free(m->p7);
    delete m;
    return 0;
}

/* Embedded OpenType (EOT) / TrueType Collection (TTC) / SFNT font binary parser
 * (src/t2embed.cpp): exercises is_valid_sfnt, sfnt_embed_type, extract_ttc_face,
 * and extract_sfnt_payload on exact-sized fuzz buffers. */
#define FUZZ_NO_EXPORTS
#include "fuzz_common.h"
#include "t2embed.cpp"
#include <stdlib.h>

extern "C" int LLVMFuzzerInitialize(int *, char ***) { fuzz_init(); return 0; }

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    fuzz_input in{ data, size };
    uint16_t face_idx = (uint16_t)in.byte();
    if (in.n > 65536) in.n = 65536;
    std::vector<uint8_t> raw(in.p, in.p + in.n);

    is_valid_sfnt(raw.data(), raw.size());
    sfnt_embed_type(raw.data(), raw.size());

    std::vector<uint8_t> face;
    if (extract_ttc_face(raw.data(), raw.size(), face_idx, face)) {
        sfnt_embed_type(face.data(), face.size());
    }

    const uint8_t *sfnt_ptr = nullptr;
    size_t sfnt_len = 0;
    if (extract_sfnt_payload(raw, &sfnt_ptr, &sfnt_len) && sfnt_ptr && sfnt_len) {
        volatile uint8_t x = sfnt_ptr[0] ^ sfnt_ptr[sfnt_len - 1];
        (void)x;
        sfnt_embed_type(sfnt_ptr, sfnt_len);
    }
    return 0;
}

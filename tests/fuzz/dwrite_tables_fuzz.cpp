/* DirectWrite OpenType / TrueType font table parser (src/dwrite_tables.cpp):
 * exercises Gsub::read (raw OpenType GSUB feature 'vert' table parser directly on fuzzed
 * bytes) and full FreeType SFNT memory face loading into dwrite_unicode_ranges (cmap fmt 4/12),
 * dwrite_metrics1, dwrite_caret_metrics, dwrite_panose, dwrite_is_monospaced, dwrite_kerning,
 * dwrite_vertical_glyphs, dwrite_recommended_mode, dwrite_palette_size, dwrite_palette_entries,
 * dwrite_face_style_props, dwrite_face_font_signature, and sfnt_names_locked. */
#define FUZZ_NO_EXPORTS
#include "fuzz_common.h"
#include "dwrite_tables.cpp"

FaceData::~FaceData()
{
    if (face) FT_Done_Face(face);
    free(memory);
    pthread_mutex_destroy(&lock);
}

static FT_Library g_ft_lib = nullptr;

extern "C" int LLVMFuzzerInitialize(int *, char ***)
{
    fuzz_init();
    FT_Init_FreeType(&g_ft_lib);
    return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    fuzz_input in{ data, size };
    uint8_t mode = in.byte();
    if (in.n > 65536) in.n = 65536;

    /* 1. Direct GSUB binary table parser on raw fuzzed bytes */
    {
        std::unordered_map<UINT16, UINT16> vert;
        Gsub g{ std::vector<uint8_t>(in.p, in.p + in.n), vert };
        g.read();
    }

    /* 2. Full OpenType/TrueType SFNT binary via FreeType -> all DirectWrite table parsers */
    if (g_ft_lib && in.n >= 12) {
        FT_Face face = nullptr;
        if (FT_New_Memory_Face(g_ft_lib, in.p, (FT_Long)in.n, 0, &face) == 0 && face) {
            FaceData fd;
            fd.lib = g_ft_lib;
            fd.face = face;

            DWRITE_FONT_METRICS1_ m1{};
            dwrite_metrics1(&fd, &m1);
            DWRITE_CARET_METRICS_ cm{};
            dwrite_caret_metrics(&fd, mode & 3, &cm);
            DWRITE_PANOSE_ pan{};
            dwrite_panose(&fd, &pan);
            dwrite_is_monospaced(&fd);

            DWRITE_UNICODE_RANGE_ ranges[32]{};
            UINT32 rcnt = 0;
            dwrite_unicode_ranges(&fd, 32, ranges, &rcnt);

            UINT16 glyphs[8] = { 0, 1, 2, 3, 4, 5, 6, 7 };
            INT32 kerns[8]{};
            dwrite_kerning(&fd, glyphs, 8, kerns);

            UINT16 vglyphs[8]{};
            dwrite_vertical_glyphs(&fd, glyphs, 8, vglyphs);

            int rmode = 0, gfit = 0;
            dwrite_recommended_mode(&fd, 16.0, (mode & 4) != 0, mode & 3, &rmode, &gfit);

            UINT32 pals = 0, ents = 0;
            dwrite_palette_size(&fd, &pals, &ents);
            if (pals && ents) {
                DWRITE_COLOR_F_ cols[16]{};
                dwrite_palette_entries(&fd, 0, 0, std::min<UINT32>(ents, 16), cols);
            }

            int wt = 0, st = 0, sy = 0;
            dwrite_face_style_props(&fd, &wt, &st, &sy);
            FONTSIGNATURE_ sig{};
            dwrite_face_font_signature(&fd, &sig);

            sfnt_names_locked(face, 1);
            sfnt_names_locked(face, 4);
            dwrite_face_family_names(&fd);
            dwrite_face_face_names(&fd);
        }
    }
    return 0;
}

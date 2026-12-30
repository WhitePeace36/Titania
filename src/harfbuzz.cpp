/* HarfBuzz, loaded once for DirectWrite and Uniscribe (src/harfbuzz.h) */
#include "titania.h"
#include "harfbuzz.h"
#ifdef TT_HAVE_HARFBUZZ
#include <dlfcn.h>
#include <pthread.h>

namespace {
tt_hb_api api;
bool api_ok;
pthread_once_t api_once = PTHREAD_ONCE_INIT;
void load()
{
    void *h = dlopen("libharfbuzz.so.0", RTLD_NOW | RTLD_LOCAL);
    if (!h) return;
    /* hb_font_create has working OpenType font functions from HarfBuzz 2.0 on */
    typedef hb_bool_t (*version_atleast_t)(unsigned, unsigned, unsigned);
    version_atleast_t atleast = (version_atleast_t)dlsym(h, "hb_version_atleast");
    if (!atleast || !atleast(2, 0, 0)) { dlclose(h); return; }
#define HBF(f) if (!(*(void **)&api.f = dlsym(h, "hb_" #f))) { dlclose(h); return; }
    HBF(blob_create) HBF(face_create_for_tables) HBF(face_destroy) HBF(face_set_upem) HBF(font_create) HBF(font_destroy)
    HBF(font_set_scale) HBF(font_get_face) HBF(font_get_glyph_h_advance) HBF(font_get_glyph_v_advance) HBF(font_get_glyph_v_origin)
    HBF(buffer_create) HBF(buffer_destroy) HBF(buffer_reset)
    HBF(buffer_add_utf16) HBF(buffer_set_direction) HBF(buffer_set_script) HBF(buffer_set_language) HBF(buffer_set_cluster_level)
    HBF(buffer_set_flags) HBF(buffer_guess_segment_properties) HBF(buffer_get_glyph_infos) HBF(buffer_get_glyph_positions) HBF(shape)
    HBF(language_from_string) HBF(script_from_iso15924_tag) HBF(ot_tag_to_script) HBF(ot_tag_to_language)
    HBF(ot_tags_from_script_and_language)
    HBF(ot_layout_get_glyph_class) HBF(ot_layout_has_glyph_classes)
#undef HBF
    api_ok = true;
}
}

const tt_hb_api *tt_harfbuzz()
{
    pthread_once(&api_once, load);
    return api_ok ? &api : nullptr;
}
#endif

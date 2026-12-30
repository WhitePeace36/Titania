/*
 * HarfBuzz for DirectWrite (src/dwrite_text.cpp) and Uniscribe (src/usp10.cpp): one dlopen of
 * libharfbuzz.so.0 per process, one version gate (2.0: working OpenType font functions), one symbol
 * table. The headers are used when the Makefile found HarfBuzz with pkg-config (TT_HAVE_HARFBUZZ, with
 * pkg-config's include directory); without them both DLLs build with their cmap shapers only.
 */
#pragma once
#ifdef TT_HAVE_HARFBUZZ
#include <hb.h>
#include <hb-ot.h>

struct tt_hb_api {
    decltype(&hb_blob_create) blob_create;
    decltype(&hb_face_create_for_tables) face_create_for_tables;
    decltype(&hb_face_destroy) face_destroy;
    decltype(&hb_face_set_upem) face_set_upem;
    decltype(&hb_font_create) font_create;
    decltype(&hb_font_destroy) font_destroy;
    decltype(&hb_font_set_scale) font_set_scale;
    decltype(&hb_font_get_face) font_get_face;
    decltype(&hb_font_get_glyph_h_advance) font_get_glyph_h_advance;
    decltype(&hb_font_get_glyph_v_advance) font_get_glyph_v_advance;
    decltype(&hb_font_get_glyph_v_origin) font_get_glyph_v_origin;
    decltype(&hb_buffer_create) buffer_create;
    decltype(&hb_buffer_destroy) buffer_destroy;
    decltype(&hb_buffer_reset) buffer_reset;
    decltype(&hb_buffer_add_utf16) buffer_add_utf16;
    decltype(&hb_buffer_set_direction) buffer_set_direction;
    decltype(&hb_buffer_set_script) buffer_set_script;
    decltype(&hb_buffer_set_language) buffer_set_language;
    decltype(&hb_buffer_set_cluster_level) buffer_set_cluster_level;
    decltype(&hb_buffer_set_flags) buffer_set_flags;
    decltype(&hb_buffer_guess_segment_properties) buffer_guess_segment_properties;
    decltype(&hb_buffer_get_glyph_infos) buffer_get_glyph_infos;
    decltype(&hb_buffer_get_glyph_positions) buffer_get_glyph_positions;
    decltype(&hb_shape) shape;
    decltype(&hb_language_from_string) language_from_string;
    decltype(&hb_script_from_iso15924_tag) script_from_iso15924_tag;
    decltype(&hb_ot_tag_to_script) ot_tag_to_script;
    decltype(&hb_ot_tag_to_language) ot_tag_to_language;
    decltype(&hb_ot_tags_from_script_and_language) ot_tags_from_script_and_language;
    decltype(&hb_ot_layout_get_glyph_class) ot_layout_get_glyph_class;
    decltype(&hb_ot_layout_has_glyph_classes) ot_layout_has_glyph_classes;
};
/* the table when the host has a usable HarfBuzz for this architecture, else nullptr (loaded once) */
const tt_hb_api *tt_harfbuzz();
#endif

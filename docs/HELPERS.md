# Canonical Shared Helpers (`src/util/`)

All reusable internal helpers live under `src/util/` (included from `src/*.cpp` via `#include "util/<name>.h"`). Always check this table and reuse these headers instead of duplicating parsers, converters, or probing logic. Keep them out of `include/titania.h` so edits only rebuild the TUs that include them.

| Header | Purpose | Key Symbols |
|---|---|---|
| `src/util/file_url.h` | Canonical `file:` URL and local Windows path normalization/opening (implemented in `src/p2_web_ifaces.cpp`) | `tt_file_url_to_win_path`, `tt_file_url_to_win_path_u8`, `tt_open_local_url_file` |
| `src/util/guest_probe.h` | Fault-safe guest memory, COM interface, GUID, and string probing (distinguishes user-clamped `tt_probe_*` from non-clamped host-stack-safe `tt_read_guest_*`) | `tt_raise_av`, `tt_probe_read`, `tt_probe_write`, `tt_probe_read_val`, `tt_probe_write_val`, `tt_probe_user_strnlen`, `tt_probe_copy_wstr`, `tt_probe_copy_astr`, `tt_probe_copy_wstr_err`, `tt_probe_copy_astr_err`, `tt_read_guest_wstr`, `tt_read_guest_astr`, `tt_read_guest_wstr_n`, `tt_probe_read_array`, `tt_probe_write_array`, `tt_probe_out_ptr`, `tt_probe_read_obj`, `tt_probe_write_obj`, `tt_probe_read_guid`, `tt_probe_guid_ref`, `tt_probe_com_iface` |
| `src/util/str_conv.h` | UTF-16 <-> UTF-8 / ASCII / Windows ACP conversions backed by Titania's core codecs (surrogate-pair and U+FFFD safe) | `tt_u16_to_utf8`, `tt_utf8_to_u16`, `tt_ascii_to_u16`, `tt_u16_to_ascii`, `tt_acp_to_u16`, `tt_u16_to_acp` |
| `src/util/filetime.h` | Overflow-safe Unix `time_t`/`timespec` <-> Windows FILETIME (100 ns ticks since 1601-01-01 UTC) | `TT_FT_EPOCH_SEC`, `TT_FT_TICKS_PER_SEC`, `TT_FT_EPOCH_100NS`, `TT_FT_MAX_UNIX_SEC`, `tt_unix_sec_to_ft100`, `tt_unix_timespec_to_ft100`, `tt_now_ft100`, `tt_ft100_to_unix_sec`, `tt_ft100_to_unix_timespec`, `tt_ft100_to_filetime`, `tt_ft100_store`, `tt_filetime_to_ft100` |
| `src/util/crc32.h` | Single compile-time IEEE 802.3 (`0xEDB88320`) CRC32 table with `RtlComputeCrc32` (`~crc`) semantics | `tt_crc32_table`, `tt_crc32_update`, `tt_crc32` |
| `src/util/pe_view.h` | Bounds-checked PE32/PE32+ buffer parser (`tt_pe_view`) and fault-safe live guest PE header/directory/section probers | `TT_PE_NO_OFF`, `tt_pe_view`, `tt_pe_rd16`, `tt_pe_rd32`, `tt_pe_rd64`, `tt_pe_parse`, `tt_pe_dir`, `tt_pe_rva_to_off`, `tt_pe_probe_nt`, `tt_pe_probe_dir`, `tt_pe_probe_sections`, `tt_pe_probe_rva_section` |
| `src/util/guid.h` | Hex nibble decoding, 16-byte GUID equality (works with any 16-byte GUID struct), strict/optional-brace GUID parsing (`A`/`W`), and upper/lower braced/bare formatting | `tt_guid_brace` (`TT_GUID_BRACED_ONLY`, `TT_GUID_BARE_ONLY`, `TT_GUID_BRACES_OPT`), `tt_hex_val`, `tt_guid_eq`, `tt_guid_parse_hex`, `tt_guid_parse_a`, `tt_guid_parse_w`, `tt_guid_format_a`, `tt_guid_format_w` |
| `src/util/base64.h` | RFC 4648 standard Base64 encode (`std::string` / `std::u16string`) and decode with configurable strict/whitespace/lenient flags | `TT_BASE64_TABLE`, `tt_base64_flags` (`TT_B64_STRICT`, `TT_B64_SKIP_WS`, `TT_B64_IGNORE_BAD`, `TT_B64_ALLOW_TRUNC`), `tt_base64_val`, `tt_base64_encode`, `tt_base64_encode_u16`, `tt_base64_decode`, `tt_base64_decode_u16` |

## Adding New Helpers
- Keep headers self-contained, header-only (`static inline` / `inline constexpr`), and `-fno-exceptions -fno-rtti` clean.
- Avoid putting non-global helpers in `include/titania.h` (rebuilds 600+ TUs).
- Add a row here and map the new header in `tests/affected.map` to a focused dual-arch regression test.

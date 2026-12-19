#pragma once
/*
 * Canonical file: URL / local path normalization helpers (implemented in src/p2_web_ifaces.cpp).
 */
#include "titania.h"
#include <string>

bool tt_file_url_to_win_path(const std::u16string &url, std::u16string *decoded_out,
                             std::u16string *raw_out = nullptr, bool *is_file_url_out = nullptr);
bool tt_file_url_to_win_path_u8(const std::string &url, std::string *decoded_out,
                                std::string *raw_out = nullptr, bool *is_file_url_out = nullptr);
HANDLE tt_open_local_url_file(const std::u16string &url, bool require_file_scheme = false,
                              std::u16string *opened_path = nullptr);

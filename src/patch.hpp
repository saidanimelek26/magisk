#pragma once

#include "common.hpp"

#include <filesystem>
#include <string_view>

namespace magisk {

size_t patch_verity(MutByteSpan buf);
size_t patch_encryption(MutByteSpan buf);
std::vector<size_t> hexpatch_buffer(MutByteSpan buf, ByteSpan pattern, ByteSpan replacement);
bool hexpatch_file(const std::filesystem::path &file, std::string_view from_hex, std::string_view to_hex);

}

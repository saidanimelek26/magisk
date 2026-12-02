#pragma once

#include "common.hpp"

#include <filesystem>
#include <optional>

namespace magisk {

std::optional<size_t> find_dtb_offset(ByteSpan buf);
bool dtb_print(const std::filesystem::path &file, bool fstab_only);
bool dtb_test(const std::filesystem::path &file);
bool dtb_patch(const std::filesystem::path &file, bool keep_verity);

}

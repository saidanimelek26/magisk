#pragma once

#include "common.hpp"

#include <filesystem>
#include <optional>
#include <string_view>

namespace magisk {

std::optional<Bytes> extract_zip_entry(const std::filesystem::path &zip_path, std::string_view entry_name);

}

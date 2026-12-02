#pragma once

#include "common.hpp"
#include "format.hpp"

#include <filesystem>
#include <optional>

namespace magisk {

std::optional<Bytes> compress_bytes(FileFormat format, ByteSpan in, bool enable_bcj = true);
std::optional<Bytes> decompress_bytes(FileFormat format, ByteSpan in);
bool compress_file(FileFormat format, const std::filesystem::path &infile, const std::optional<std::filesystem::path> &outfile);
bool decompress_file(const std::filesystem::path &infile, const std::optional<std::filesystem::path> &outfile);

}

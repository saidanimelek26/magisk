#pragma once

#include "common.hpp"

#include <optional>
#include <string>
#include <string_view>

namespace magisk {

enum class FileFormat : uint8_t {
    UNKNOWN,
    CHROMEOS,
    AOSP,
    AOSP_VENDOR,
    DHTB,
    BLOB,
    GZIP,
    ZOPFLI,
    XZ,
    LZMA,
    BZIP2,
    LZ4,
    LZ4_LEGACY,
    LZ4_LG,
    LZOP,
    MTK,
    DTB,
    ZIMAGE
};

enum class BcjFilter : uint8_t {
    NONE,
    X86,
    ARM,
    ARMTHUMB,
    ARM64,
    RISCV
};

uint32_t crc32_ieee(ByteSpan buf);
FileFormat check_fmt(ByteSpan buf);
FileFormat check_fmt_lg(ByteSpan buf);
const char *fmt2name(FileFormat fmt);
std::optional<FileFormat> name2fmt(std::string_view name);
const char *fmt_ext(FileFormat fmt);
bool fmt_compressed(FileFormat fmt);
bool fmt_compressed_any(FileFormat fmt);
std::string supported_formats_str();
BcjFilter detect_bcj_filter(ByteSpan buf);

}

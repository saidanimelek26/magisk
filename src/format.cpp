#include "format.hpp"

#include <algorithm>
#include <cstring>

namespace magisk {

uint32_t crc32_ieee(ByteSpan buf) {
    uint32_t crc = 0xffffffffu;
    for (uint8_t byte : buf) {
        crc ^= static_cast<uint32_t>(byte);
        for (int i = 0; i < 8; ++i) {
            if (crc & 1u) {
                crc = (crc >> 1) ^ 0xedb88320u;
            } else {
                crc >>= 1;
            }
        }
    }
    return ~crc;
}

static bool check_xz(ByteSpan buf) {
    static constexpr uint8_t magic[6] = { 0xfd, '7', 'z', 'X', 'Z', 0x00 };
    if (buf.size() < 12 || !starts_with(buf, magic)) {
        return false;
    }
    if (buf[6] != 0x00 || (buf[7] & 0xf0) != 0) {
        return false;
    }
    uint8_t check_id = buf[7] & 0x0f;
    if (check_id != 0 && check_id != 1 && check_id != 4 && check_id != 10) {
        return false;
    }
    return crc32_ieee(buf.subspan(6, 2)) == read_le32(buf, 8);
}

static bool check_gzip(ByteSpan buf) {
    if (buf.size() >= 10 && buf[0] == 0x1f && buf[1] == 0x8b && buf[2] == 8 && (buf[3] & 0xe0) == 0) {
        return true;
    }
    static constexpr uint8_t gz2[2] = { 0x1f, 0x9e };
    return starts_with(buf, gz2);
}

static bool check_bzip2(ByteSpan buf) {
    static constexpr uint8_t blk[6] = { 0x31, 0x41, 0x59, 0x26, 0x53, 0x59 };
    return buf.size() >= 10 &&
           starts_with_str(buf, "BZh") &&
           buf[3] >= '1' && buf[3] <= '9' &&
           std::memcmp(buf.data() + 4, blk, 6) == 0;
}

static bool guess_lzma(ByteSpan buf) {
    if (buf.size() <= 13 || buf[0] != 0x5d) {
        return false;
    }
    uint32_t dict_sz = read_le32(buf, 1);
    if (dict_sz == 0 || (dict_sz & (dict_sz - 1)) != 0) {
        return false;
    }
    for (size_t i = 5; i < 13; ++i) {
        if (buf[i] != 0xff) {
            return false;
        }
    }
    return true;
}

FileFormat check_fmt(ByteSpan buf) {
    static constexpr uint8_t lzop_magic[9] = { 0x89, 'L', 'Z', 'O', 0x00, 0x0d, 0x0a, 0x1a, 0x0a };
    static constexpr uint8_t lz41_magic[4] = { 0x03, 0x21, 0x4c, 0x18 };
    static constexpr uint8_t lz42_magic[4] = { 0x04, 0x22, 0x4d, 0x18 };
    static constexpr uint8_t lz4_leg_magic[4] = { 0x02, 0x21, 0x4c, 0x18 };
    static constexpr uint8_t mtk_magic[4] = { 0x88, 0x16, 0x88, 0x58 };
    static constexpr uint8_t dtb_magic[4] = { 0xd0, 0x0d, 0xfe, 0xed };
    static constexpr uint8_t dhtb_magic[8] = { 0x44, 0x48, 0x54, 0x42, 0x01, 0x00, 0x00, 0x00 };
    static constexpr uint8_t zimage_magic[4] = { 0x18, 0x28, 0x6f, 0x01 };

    if (starts_with_str(buf, "CHROMEOS")) return FileFormat::CHROMEOS;
    if (starts_with_str(buf, "ANDROID!")) return FileFormat::AOSP;
    if (starts_with_str(buf, "VNDRBOOT")) return FileFormat::AOSP_VENDOR;
    if (check_gzip(buf)) return FileFormat::GZIP;
    if (starts_with(buf, lzop_magic)) return FileFormat::LZOP;
    if (check_xz(buf)) return FileFormat::XZ;
    if (guess_lzma(buf)) return FileFormat::LZMA;
    if (check_bzip2(buf)) return FileFormat::BZIP2;
    if (starts_with(buf, lz41_magic) || starts_with(buf, lz42_magic)) return FileFormat::LZ4;
    if (starts_with(buf, lz4_leg_magic)) return FileFormat::LZ4_LEGACY;
    if (starts_with(buf, mtk_magic)) return FileFormat::MTK;
    if (starts_with(buf, dtb_magic)) return FileFormat::DTB;
    if (starts_with(buf, dhtb_magic)) return FileFormat::DHTB;
    if (starts_with_str(buf, "-SIGNED-BY-SIGNBLOB-")) return FileFormat::BLOB;
    if (buf.size() >= 0x28 && std::memcmp(buf.data() + 0x24, zimage_magic, 4) == 0) return FileFormat::ZIMAGE;
    return FileFormat::UNKNOWN;
}

FileFormat check_fmt_lg(ByteSpan buf) {
    FileFormat fmt = check_fmt(buf);
    if (fmt == FileFormat::LZ4_LEGACY) {
        size_t off = 4;
        while (off + 4 <= buf.size()) {
            uint32_t block_sz = read_le32(buf, off);
            off += 4;
            if (off + block_sz > buf.size()) {
                return FileFormat::LZ4_LG;
            }
            off += block_sz;
        }
    }
    return fmt;
}

const char *fmt2name(FileFormat fmt) {
    switch (fmt) {
    case FileFormat::GZIP: return "gzip";
    case FileFormat::LZOP: return "lzop";
    case FileFormat::XZ: return "xz";
    case FileFormat::LZMA: return "lzma";
    case FileFormat::BZIP2: return "bzip2";
    case FileFormat::LZ4: return "lz4";
    case FileFormat::LZ4_LEGACY: return "lz4_legacy";
    case FileFormat::LZ4_LG: return "lz4_lg";
    case FileFormat::DTB: return "dtb";
    case FileFormat::ZIMAGE: return "zimage";
    default: return "raw";
    }
}

std::optional<FileFormat> name2fmt(std::string_view name) {
    if (name == "gzip") return FileFormat::GZIP;
    if (name == "xz") return FileFormat::XZ;
    if (name == "lzma") return FileFormat::LZMA;
    if (name == "bzip2") return FileFormat::BZIP2;
    if (name == "lz4") return FileFormat::LZ4;
    if (name == "lz4_legacy") return FileFormat::LZ4_LEGACY;
    if (name == "lz4_lg") return FileFormat::LZ4_LG;
    return std::nullopt;
}

const char *fmt_ext(FileFormat fmt) {
    switch (fmt) {
    case FileFormat::GZIP: return "gz";
    case FileFormat::LZOP: return "lzo";
    case FileFormat::XZ: return "xz";
    case FileFormat::LZMA: return "lzma";
    case FileFormat::BZIP2: return "bz2";
    case FileFormat::LZ4:
    case FileFormat::LZ4_LEGACY:
    case FileFormat::LZ4_LG: return "lz4";
    default: return "";
    }
}

bool fmt_compressed(FileFormat fmt) {
    switch (fmt) {
    case FileFormat::GZIP:
    case FileFormat::XZ:
    case FileFormat::LZMA:
    case FileFormat::BZIP2:
    case FileFormat::LZ4:
    case FileFormat::LZ4_LEGACY:
    case FileFormat::LZ4_LG:
        return true;
    default:
        return false;
    }
}

bool fmt_compressed_any(FileFormat fmt) {
    return fmt_compressed(fmt) || fmt == FileFormat::LZOP;
}

std::string supported_formats_str() {
    return "gzip xz lzma bzip2 lz4 lz4_legacy lz4_lg";
}

static bool is_raw_arm32(ByteSpan buf) {
    size_t len = std::min<size_t>(buf.size(), 256);
    if (len < 64) {
        return false;
    }
    size_t count = len / 4;
    size_t arm_cond_count = 0;
    for (size_t i = 0; i < count; ++i) {
        uint8_t top_nibble = buf[i * 4 + 3] >> 4;
        if (top_nibble == 0x0e || top_nibble == 0x0f) {
            ++arm_cond_count;
        }
    }
    return arm_cond_count * 100 / count >= 75;
}

BcjFilter detect_bcj_filter(ByteSpan buf) {
    static constexpr uint8_t elf_magic[4] = { 0x7f, 'E', 'L', 'F' };
    if (buf.size() >= 20 && starts_with(buf, elf_magic)) {
        uint16_t e_machine = 0;
        if (buf[5] == 1) {
            e_machine = read_le16(buf, 18);
        } else if (buf[5] == 2) {
            e_machine = read_be16(buf, 18);
        } else {
            return BcjFilter::NONE;
        }
        switch (e_machine) {
        case 0x03:
        case 0x3e:
            return BcjFilter::X86;
        case 0x28:
            return BcjFilter::ARMTHUMB;
        case 0xb7:
            return BcjFilter::ARM64;
        case 0xf3:
            return BcjFilter::RISCV;
        default:
            return BcjFilter::NONE;
        }
    }
    static constexpr uint8_t arm64_magic[4] = { 'A', 'R', 'M', 0x64 };
    if (buf.size() >= 0x3c && std::memcmp(buf.data() + 0x38, arm64_magic, 4) == 0) {
        return BcjFilter::ARM64;
    }
    static constexpr uint8_t riscv_magic[4] = { 'R', 'S', 'C', 0x05 };
    if (buf.size() >= 0x34 && std::memcmp(buf.data() + 0x30, riscv_magic, 4) == 0) {
        return BcjFilter::RISCV;
    }
    if (is_raw_arm32(buf)) {
        return BcjFilter::ARM;
    }
    return BcjFilter::NONE;
}

}

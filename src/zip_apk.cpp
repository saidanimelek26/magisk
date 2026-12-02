#include "zip_apk.hpp"

#include <zlib.h>

#include <algorithm>
#include <cstring>

namespace magisk {

static std::optional<Bytes> inflate_raw(ByteSpan src, size_t expected_size) {
    z_stream zs{};
    if (inflateInit2(&zs, -MAX_WBITS) != Z_OK) {
        return std::nullopt;
    }
    Bytes out(expected_size);
    zs.next_in = const_cast<Bytef *>(src.data());
    zs.avail_in = static_cast<uInt>(src.size());
    zs.next_out = out.data();
    zs.avail_out = static_cast<uInt>(out.size());
    int ret = inflate(&zs, Z_FINISH);
    size_t produced = zs.total_out;
    inflateEnd(&zs);
    if (ret != Z_STREAM_END) {
        return std::nullopt;
    }
    out.resize(produced);
    return out;
}

std::optional<Bytes> extract_zip_entry(const std::filesystem::path &zip_path, std::string_view entry_name) {
    auto data_opt = read_file(zip_path);
    if (!data_opt || data_opt->size() < 22) {
        return std::nullopt;
    }
    ByteSpan data(*data_opt);
    size_t max_scan = std::min<size_t>(data.size(), 65557);
    size_t eocd_off = 0;
    bool found_eocd = false;
    for (size_t back = 22; back <= max_scan; ++back) {
        size_t pos = data.size() - back;
        if (read_le32(data, pos) == 0x06054b50u) {
            uint16_t comment_len = read_le16(data, pos + 20);
            if (pos + 22 + comment_len == data.size()) {
                eocd_off = pos;
                found_eocd = true;
                break;
            }
        }
    }
    if (!found_eocd) {
        return std::nullopt;
    }

    uint16_t entry_count = read_le16(data, eocd_off + 10);
    uint32_t cd_size = read_le32(data, eocd_off + 12);
    uint32_t cd_off = read_le32(data, eocd_off + 16);
    if (static_cast<uint64_t>(cd_off) + cd_size > data.size()) {
        return std::nullopt;
    }

    size_t pos = cd_off;
    size_t cd_end = static_cast<size_t>(cd_off) + cd_size;
    for (uint16_t i = 0; i < entry_count && pos + 46 <= cd_end; ++i) {
        if (read_le32(data, pos) != 0x02014b50u) {
            break;
        }
        uint16_t method = read_le16(data, pos + 10);
        uint32_t comp_size = read_le32(data, pos + 20);
        uint32_t uncomp_size = read_le32(data, pos + 24);
        uint16_t name_len = read_le16(data, pos + 28);
        uint16_t extra_len = read_le16(data, pos + 30);
        uint16_t comment_len = read_le16(data, pos + 32);
        uint32_t lfh_off = read_le32(data, pos + 42);
        if (pos + 46 + name_len + extra_len + comment_len > cd_end) {
            break;
        }
        std::string_view name(reinterpret_cast<const char *>(data.data() + pos + 46), name_len);
        if (name == entry_name) {
            if (lfh_off + 30 > data.size() || read_le32(data, lfh_off) != 0x04034b50u) {
                return std::nullopt;
            }
            uint16_t l_name = read_le16(data, lfh_off + 26);
            uint16_t l_extra = read_le16(data, lfh_off + 28);
            size_t payload_off = static_cast<size_t>(lfh_off) + 30 + l_name + l_extra;
            if (payload_off + comp_size > data.size()) {
                return std::nullopt;
            }
            ByteSpan compressed = data.subspan(payload_off, comp_size);
            if (method == 0) {
                return Bytes(compressed.begin(), compressed.end());
            }
            if (method == 8) {
                return inflate_raw(compressed, uncomp_size);
            }
            return std::nullopt;
        }
        pos += 46 + name_len + extra_len + comment_len;
    }
    return std::nullopt;
}

}

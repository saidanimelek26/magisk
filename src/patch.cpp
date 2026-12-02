#include "patch.hpp"

#include <array>
#include <cstdio>
#include <cstring>

namespace magisk {

static std::optional<size_t> match_any_pattern(ByteSpan buf, std::span<const std::string_view> patterns) {
    if (buf.empty()) {
        return std::nullopt;
    }
    size_t len = (buf[0] == ',') ? 1 : 0;
    ByteSpan rest = buf.subspan(len);
    if (rest.empty()) {
        return std::nullopt;
    }
    bool found = false;
    for (std::string_view pat : patterns) {
        if (starts_with_str(rest, pat)) {
            len += pat.size();
            found = true;
            break;
        }
    }
    if (!found) {
        return std::nullopt;
    }
    ByteSpan tail = buf.subspan(len);
    if (!tail.empty() && tail[0] == '=') {
        for (uint8_t c : tail) {
            if (c == ' ' || c == '\n' || c == ',' || c == '\0') {
                break;
            }
            ++len;
        }
    }
    return len;
}

static size_t remove_patterns(MutByteSpan buf, std::span<const std::string_view> patterns) {
    size_t write = 0;
    size_t read = 0;
    size_t sz = buf.size();
    while (read < buf.size()) {
        auto matched = match_any_pattern(buf.subspan(read), patterns);
        if (matched) {
            size_t len = *matched;
            std::fprintf(stderr, "Remove pattern [%.*s]\n", static_cast<int>(len), reinterpret_cast<const char *>(buf.data() + read));
            sz -= len;
            read += len;
        } else {
            buf[write++] = buf[read++];
        }
    }
    if (write < buf.size()) {
        std::memset(buf.data() + write, 0, buf.size() - write);
    }
    return sz;
}

size_t patch_verity(MutByteSpan buf) {
    static constexpr std::array<std::string_view, 6> pats = {
        "verifyatboot",
        "verify",
        "avb_keys",
        "avb",
        "support_scfs",
        "fsverity"
    };
    return remove_patterns(buf, pats);
}

size_t patch_encryption(MutByteSpan buf) {
    static constexpr std::array<std::string_view, 3> pats = {
        "forceencrypt",
        "forcefdeorfbe",
        "fileencryption"
    };
    return remove_patterns(buf, pats);
}

std::vector<size_t> hexpatch_buffer(MutByteSpan buf, ByteSpan pattern, ByteSpan replacement) {
    std::vector<size_t> offsets;
    if (pattern.empty() || replacement.empty() || pattern.size() > buf.size()) {
        return offsets;
    }
    size_t pos = 0;
    while (pos + pattern.size() <= buf.size()) {
        auto rel = find_bytes(buf.subspan(pos), pattern);
        if (!rel) {
            break;
        }
        size_t off = pos + *rel;
        if (off + replacement.size() > buf.size()) {
            break;
        }
        std::memcpy(buf.data() + off, replacement.data(), replacement.size());
        if (replacement.size() < pattern.size()) {
            std::memset(buf.data() + off + replacement.size(), 0, pattern.size() - replacement.size());
        }
        offsets.push_back(off);
        pos = off + pattern.size();
    }
    return offsets;
}

bool hexpatch_file(const std::filesystem::path &file, std::string_view from_hex, std::string_view to_hex) {
    auto pattern = hex_to_bytes(from_hex);
    auto replacement = hex_to_bytes(to_hex);
    if (!pattern || !replacement || pattern->empty()) {
        return false;
    }
    auto data = read_file(file);
    if (!data) {
        return false;
    }
    auto offsets = hexpatch_buffer(*data, *pattern, *replacement);
    if (offsets.empty()) {
        return false;
    }
    for (size_t off : offsets) {
        std::fprintf(stderr, "Patch @ 0x%08zX [%.*s] -> [%.*s]\n",
            off,
            static_cast<int>(from_hex.size()), from_hex.data(),
            static_cast<int>(to_hex.size()), to_hex.data());
    }
    return write_file(file, *data);
}

}

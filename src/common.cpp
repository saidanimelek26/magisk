#include "common.hpp"

#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>

#include <algorithm>
#include <chrono>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <random>

namespace magisk {

std::optional<Bytes> read_file(const std::filesystem::path &path) {
    std::ifstream ifs(path, std::ios::binary | std::ios::ate);
    if (!ifs) {
        return std::nullopt;
    }
    auto size = ifs.tellg();
    if (size < 0) {
        return std::nullopt;
    }
    Bytes buf(static_cast<size_t>(size));
    ifs.seekg(0, std::ios::beg);
    if (!buf.empty() && !ifs.read(reinterpret_cast<char *>(buf.data()), size)) {
        return std::nullopt;
    }
    return buf;
}

bool write_file(const std::filesystem::path &path, ByteSpan data) {
    if (path.has_parent_path()) {
        std::error_code ec;
        std::filesystem::create_directories(path.parent_path(), ec);
    }
    std::ofstream ofs(path, std::ios::binary | std::ios::trunc);
    if (!ofs) {
        return false;
    }
    if (!data.empty()) {
        ofs.write(reinterpret_cast<const char *>(data.data()), static_cast<std::streamsize>(data.size()));
    }
    return ofs.good();
}

bool file_exists(const std::filesystem::path &path) {
    std::error_code ec;
    return std::filesystem::exists(path, ec);
}

bool remove_file(const std::filesystem::path &path) {
    std::error_code ec;
    return std::filesystem::remove(path, ec);
}

bool remove_all_paths(const std::filesystem::path &path) {
    std::error_code ec;
    std::filesystem::remove_all(path, ec);
    return !ec;
}

bool create_dirs(const std::filesystem::path &path) {
    std::error_code ec;
    std::filesystem::create_directories(path, ec);
    return !ec;
}

std::optional<Bytes> load_embedded_resource(int resource_id) {
    HMODULE mod = GetModuleHandleA(nullptr);
    HRSRC res = FindResourceA(mod, MAKEINTRESOURCEA(resource_id), RT_RCDATA);
    if (!res) {
        return std::nullopt;
    }
    HGLOBAL loaded = LoadResource(mod, res);
    if (!loaded) {
        return std::nullopt;
    }
    DWORD sz = SizeofResource(mod, res);
    const void *ptr = LockResource(loaded);
    if (!ptr || sz == 0) {
        return std::nullopt;
    }
    const auto *bytes = static_cast<const uint8_t *>(ptr);
    return Bytes(bytes, bytes + sz);
}

bool check_env(const char *name) {
    char *val = nullptr;
    size_t len = 0;
    if (_dupenv_s(&val, &len, name) != 0 || !val) {
        return false;
    }
    bool res = std::string_view(val) == "true";
    std::free(val);
    return res;
}

uint32_t bswap32(uint32_t v) {
    return _byteswap_ulong(v);
}

uint64_t bswap64(uint64_t v) {
    return _byteswap_uint64(v);
}

uint16_t read_le16(ByteSpan buf, size_t off) {
    if (off + 2 > buf.size()) {
        return 0;
    }
    uint16_t v = 0;
    std::memcpy(&v, buf.data() + off, 2);
    return v;
}

uint32_t read_le32(ByteSpan buf, size_t off) {
    if (off + 4 > buf.size()) {
        return 0;
    }
    uint32_t v = 0;
    std::memcpy(&v, buf.data() + off, 4);
    return v;
}

uint64_t read_le64(ByteSpan buf, size_t off) {
    if (off + 8 > buf.size()) {
        return 0;
    }
    uint64_t v = 0;
    std::memcpy(&v, buf.data() + off, 8);
    return v;
}

uint16_t read_be16(ByteSpan buf, size_t off) {
    if (off + 2 > buf.size()) {
        return 0;
    }
    return static_cast<uint16_t>((static_cast<uint16_t>(buf[off]) << 8) | buf[off + 1]);
}

uint32_t read_be32(ByteSpan buf, size_t off) {
    return bswap32(read_le32(buf, off));
}

uint64_t read_be64(ByteSpan buf, size_t off) {
    return bswap64(read_le64(buf, off));
}

void write_le32(MutByteSpan buf, size_t off, uint32_t v) {
    if (off + 4 <= buf.size()) {
        std::memcpy(buf.data() + off, &v, 4);
    }
}

void write_le64(MutByteSpan buf, size_t off, uint64_t v) {
    if (off + 8 <= buf.size()) {
        std::memcpy(buf.data() + off, &v, 8);
    }
}

void write_be32(MutByteSpan buf, size_t off, uint32_t v) {
    write_le32(buf, off, bswap32(v));
}

void write_be64(MutByteSpan buf, size_t off, uint64_t v) {
    write_le64(buf, off, bswap64(v));
}

std::optional<size_t> find_bytes(ByteSpan haystack, ByteSpan needle) {
    if (needle.empty() || needle.size() > haystack.size()) {
        return std::nullopt;
    }
    auto it = std::search(haystack.begin(), haystack.end(), needle.begin(), needle.end());
    if (it == haystack.end()) {
        return std::nullopt;
    }
    return static_cast<size_t>(it - haystack.begin());
}

static int hex_nibble(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

std::optional<Bytes> hex_to_bytes(std::string_view hex) {
    if (hex.size() % 2 != 0) {
        return std::nullopt;
    }
    Bytes out;
    out.reserve(hex.size() / 2);
    for (size_t i = 0; i < hex.size(); i += 2) {
        int hi = hex_nibble(hex[i]);
        int lo = hex_nibble(hex[i + 1]);
        if (hi < 0 || lo < 0) {
            return std::nullopt;
        }
        out.push_back(static_cast<uint8_t>((hi << 4) | lo));
    }
    return out;
}

std::string bytes_to_hex(ByteSpan data) {
    static constexpr char lut[] = "0123456789abcdef";
    std::string out;
    out.reserve(data.size() * 2);
    for (uint8_t b : data) {
        out.push_back(lut[b >> 4]);
        out.push_back(lut[b & 0x0f]);
    }
    return out;
}

bool starts_with(ByteSpan data, ByteSpan prefix) {
    return data.size() >= prefix.size() && std::memcmp(data.data(), prefix.data(), prefix.size()) == 0;
}

bool starts_with_str(ByteSpan data, std::string_view prefix) {
    return data.size() >= prefix.size() && std::memcmp(data.data(), prefix.data(), prefix.size()) == 0;
}

ScopedWorkDir::ScopedWorkDir(const std::filesystem::path &prefix_dir) {
    std::error_code ec;
    orig_ = std::filesystem::current_path(ec);
    if (ec) {
        return;
    }
    auto base = prefix_dir.empty() ? std::filesystem::temp_directory_path(ec) : prefix_dir;
    if (ec) {
        return;
    }
    std::random_device rd;
    auto tick = std::chrono::steady_clock::now().time_since_epoch().count();
    uint64_t r = (static_cast<uint64_t>(rd()) << 32) ^ static_cast<uint64_t>(tick);
    dir_ = base / ("magiskpatch_" + std::to_string(GetCurrentProcessId()) + "_" + std::to_string(r));
    std::filesystem::create_directories(dir_, ec);
    if (ec) {
        return;
    }
    std::filesystem::current_path(dir_, ec);
    valid_ = !ec;
}

ScopedWorkDir::~ScopedWorkDir() {
    std::error_code ec;
    if (!orig_.empty()) {
        std::filesystem::current_path(orig_, ec);
    }
    if (!dir_.empty()) {
        std::filesystem::remove_all(dir_, ec);
    }
}

}

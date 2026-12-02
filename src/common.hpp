#pragma once

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace magisk {

inline constexpr const char *MAGISK_VERSION = "31.1";
inline constexpr int MAGISK_VER_CODE = 31100;

using Bytes = std::vector<uint8_t>;
using ByteSpan = std::span<const uint8_t>;
using MutByteSpan = std::span<uint8_t>;

std::optional<Bytes> read_file(const std::filesystem::path &path);
bool write_file(const std::filesystem::path &path, ByteSpan data);
bool file_exists(const std::filesystem::path &path);
bool remove_file(const std::filesystem::path &path);
bool remove_all_paths(const std::filesystem::path &path);
bool create_dirs(const std::filesystem::path &path);
std::optional<Bytes> load_embedded_resource(int resource_id);
bool check_env(const char *name);

uint32_t bswap32(uint32_t v);
uint64_t bswap64(uint64_t v);

uint16_t read_le16(ByteSpan buf, size_t off);
uint32_t read_le32(ByteSpan buf, size_t off);
uint64_t read_le64(ByteSpan buf, size_t off);
uint16_t read_be16(ByteSpan buf, size_t off);
uint32_t read_be32(ByteSpan buf, size_t off);
uint64_t read_be64(ByteSpan buf, size_t off);

void write_le32(MutByteSpan buf, size_t off, uint32_t v);
void write_le64(MutByteSpan buf, size_t off, uint64_t v);
void write_be32(MutByteSpan buf, size_t off, uint32_t v);
void write_be64(MutByteSpan buf, size_t off, uint64_t v);

template <typename T>
constexpr T align_to(T v, T a) {
    return (v + a - 1) / a * a;
}

template <typename T>
constexpr T align_padding(T v, T a) {
    return align_to(v, a) - v;
}

std::optional<size_t> find_bytes(ByteSpan haystack, ByteSpan needle);
std::optional<Bytes> hex_to_bytes(std::string_view hex);
std::string bytes_to_hex(ByteSpan data);
bool starts_with(ByteSpan data, ByteSpan prefix);
bool starts_with_str(ByteSpan data, std::string_view prefix);

class ScopedWorkDir {
public:
    explicit ScopedWorkDir(const std::filesystem::path &prefix_dir = {});
    ~ScopedWorkDir();
    ScopedWorkDir(const ScopedWorkDir &) = delete;
    ScopedWorkDir &operator=(const ScopedWorkDir &) = delete;

    const std::filesystem::path &path() const { return dir_; }
    bool valid() const { return valid_; }

private:
    std::filesystem::path orig_;
    std::filesystem::path dir_;
    bool valid_ = false;
};

}

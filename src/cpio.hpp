#pragma once

#include "common.hpp"

#include <cstdint>
#include <filesystem>
#include <map>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace magisk {

inline constexpr uint32_t CPIO_IFMT  = 0170000u;
inline constexpr uint32_t CPIO_IFDIR = 0040000u;
inline constexpr uint32_t CPIO_IFCHR = 0020000u;
inline constexpr uint32_t CPIO_IFBLK = 0060000u;
inline constexpr uint32_t CPIO_IFREG = 0100000u;
inline constexpr uint32_t CPIO_IFLNK = 0120000u;

struct CpioEntry {
    uint32_t mode = 0;
    uint32_t uid = 0;
    uint32_t gid = 0;
    uint32_t rdevmajor = 0;
    uint32_t rdevminor = 0;
    Bytes data;

    bool compress_xz();
    bool decompress_xz();
};

class Cpio {
public:
    static std::optional<Cpio> load_from_data(ByteSpan data);
    static std::optional<Cpio> load_from_file(const std::filesystem::path &path);
    bool dump(const std::filesystem::path &path) const;

    bool exists(std::string_view path) const;
    const CpioEntry *get(std::string_view path) const;
    const std::map<std::string, CpioEntry> &entries() const { return entries_; }

    void rm(std::string_view path, bool recursive);
    bool extract_entry(std::string_view path, const std::filesystem::path &out) const;
    bool extract_all() const;
    bool add_file(uint32_t mode, std::string_view path, const std::filesystem::path &infile);
    bool add_bytes(uint32_t mode, std::string_view path, ByteSpan content);
    void mkdir(uint32_t mode, std::string_view dir);
    void ln(std::string_view target, std::string_view link_path);
    bool mv(std::string_view from, std::string_view to);
    void ls(std::string_view path, bool recursive) const;

    int test() const;
    void patch(bool keep_verity, bool keep_force_encrypt);
    bool restore();
    bool backup(const std::filesystem::path &orig_file, bool skip_compress = false);
    bool backup_from(const Cpio &orig, bool skip_compress = false);

private:
    std::map<std::string, CpioEntry> entries_;
};

int run_cpio_commands(const std::filesystem::path &file, const std::vector<std::string> &cmds);

}

#include "cpio.hpp"
#include "compress.hpp"
#include "patch.hpp"

#include <algorithm>
#include <cstdio>
#include <cstring>
#include <sstream>

namespace magisk {

static constexpr size_t CPIO_HDR_SIZE = 110;

static std::string norm_path(std::string_view path) {
    size_t start = 0;
    while (start < path.size() && path[start] == '/') {
        ++start;
    }
    size_t end = path.size();
    while (end > start && path[end - 1] == '/') {
        --end;
    }
    return std::string(path.substr(start, end - start));
}

static std::optional<uint32_t> parse_hex8(ByteSpan buf, size_t off) {
    if (off + 8 > buf.size()) {
        return std::nullopt;
    }
    uint32_t v = 0;
    for (size_t i = 0; i < 8; ++i) {
        uint8_t c = buf[off + i];
        uint32_t d = 0;
        if (c >= '0' && c <= '9') d = c - '0';
        else if (c >= 'a' && c <= 'f') d = c - 'a' + 10;
        else if (c >= 'A' && c <= 'F') d = c - 'A' + 10;
        else return std::nullopt;
        v = (v << 4) | d;
    }
    return v;
}

static std::optional<uint32_t> parse_octal_mode(std::string_view s) {
    if (s.empty()) {
        return std::nullopt;
    }
    uint32_t v = 0;
    for (char c : s) {
        if (c < '0' || c > '7') {
            return std::nullopt;
        }
        v = (v << 3) | static_cast<uint32_t>(c - '0');
    }
    return v;
}

bool CpioEntry::compress_xz() {
    if ((mode & CPIO_IFMT) != CPIO_IFREG) {
        return false;
    }
    auto comp = compress_bytes(FileFormat::XZ, data, true);
    if (!comp) {
        std::fprintf(stderr, "xz compression failed\n");
        return false;
    }
    data = std::move(*comp);
    return true;
}

bool CpioEntry::decompress_xz() {
    if ((mode & CPIO_IFMT) != CPIO_IFREG) {
        return false;
    }
    auto dec = decompress_bytes(FileFormat::XZ, data);
    if (!dec) {
        std::fprintf(stderr, "xz decompression failed\n");
        return false;
    }
    data = std::move(*dec);
    return true;
}

std::optional<Cpio> Cpio::load_from_data(ByteSpan data) {
    static constexpr uint8_t cpio_magic[6] = { '0', '7', '0', '7', '0', '1' };
    Cpio cpio;
    size_t pos = 0;
    while (pos < data.size()) {
        if (pos + CPIO_HDR_SIZE > data.size()) {
            return std::nullopt;
        }
        if (std::memcmp(data.data() + pos, cpio_magic, 6) != 0) {
            return std::nullopt;
        }
        auto mode = parse_hex8(data, pos + 14);
        auto uid = parse_hex8(data, pos + 22);
        auto gid = parse_hex8(data, pos + 30);
        auto filesize = parse_hex8(data, pos + 54);
        auto rdevmajor = parse_hex8(data, pos + 78);
        auto rdevminor = parse_hex8(data, pos + 86);
        auto namesize = parse_hex8(data, pos + 94);
        if (!mode || !uid || !gid || !filesize || !rdevmajor || !rdevminor || !namesize) {
            return std::nullopt;
        }
        pos += CPIO_HDR_SIZE;
        if (*namesize == 0 || pos + *namesize > data.size()) {
            return std::nullopt;
        }
        size_t slen = *namesize;
        while (slen > 0 && data[pos + slen - 1] == 0) {
            --slen;
        }
        std::string name(reinterpret_cast<const char *>(data.data() + pos), slen);
        pos = align_to<size_t>(pos + *namesize, 4);
        if (name == "." || name == "..") {
            continue;
        }
        if (name == "TRAILER!!!") {
            auto next = find_bytes(data.subspan(pos), cpio_magic);
            if (!next) {
                break;
            }
            pos += *next;
            continue;
        }
        if (pos + *filesize > data.size()) {
            return std::nullopt;
        }
        CpioEntry entry;
        entry.mode = *mode;
        entry.uid = *uid;
        entry.gid = *gid;
        entry.rdevmajor = *rdevmajor;
        entry.rdevminor = *rdevminor;
        entry.data.assign(data.begin() + static_cast<ptrdiff_t>(pos), data.begin() + static_cast<ptrdiff_t>(pos + *filesize));
        pos = align_to<size_t>(pos + *filesize, 4);
        cpio.entries_[std::move(name)] = std::move(entry);
    }
    return cpio;
}

std::optional<Cpio> Cpio::load_from_file(const std::filesystem::path &path) {
    std::fprintf(stderr, "Loading cpio: [%s]\n", path.string().c_str());
    auto data = read_file(path);
    if (!data) {
        return std::nullopt;
    }
    return load_from_data(*data);
}

bool Cpio::dump(const std::filesystem::path &path) const {
    std::fprintf(stderr, "Dumping cpio: [%s]\n", path.string().c_str());
    Bytes out;
    uint32_t inode = 300000;
    auto write_entry = [&](const std::string &name, uint32_t mode, uint32_t uid, uint32_t gid,
                           uint32_t rdevmaj, uint32_t rdevmin, ByteSpan data) {
        char hdr[111];
        std::snprintf(
            hdr,
            sizeof(hdr),
            "070701%08x%08x%08x%08x%08x%08x%08x%08x%08x%08x%08x%08x%08x",
            inode,
            mode,
            uid,
            gid,
            1u,
            0u,
            static_cast<uint32_t>(data.size()),
            0u,
            0u,
            rdevmaj,
            rdevmin,
            static_cast<uint32_t>(name.size() + 1),
            0u);
        out.insert(out.end(), hdr, hdr + CPIO_HDR_SIZE);
        out.insert(out.end(), name.begin(), name.end());
        out.push_back(0);
        out.resize(align_to<size_t>(out.size(), 4), 0);
        if (!data.empty()) {
            out.insert(out.end(), data.begin(), data.end());
            out.resize(align_to<size_t>(out.size(), 4), 0);
        }
        ++inode;
    };

    for (const auto &[name, entry] : entries_) {
        write_entry(name, entry.mode, entry.uid, entry.gid, entry.rdevmajor, entry.rdevminor, entry.data);
    }
    write_entry("TRAILER!!!", 0755u, 0u, 0u, 0u, 0u, {});
    return write_file(path, out);
}

bool Cpio::exists(std::string_view path) const {
    return entries_.contains(norm_path(path));
}

const CpioEntry *Cpio::get(std::string_view path) const {
    auto it = entries_.find(norm_path(path));
    return it == entries_.end() ? nullptr : &it->second;
}

void Cpio::rm(std::string_view path, bool recursive) {
    std::string p = norm_path(path);
    if (entries_.erase(p) > 0) {
        std::fprintf(stderr, "Removed entry [%s]\n", p.c_str());
    }
    if (recursive) {
        std::string prefix = p + "/";
        for (auto it = entries_.begin(); it != entries_.end();) {
            if (it->first.starts_with(prefix)) {
                std::fprintf(stderr, "Removed entry [%s]\n", it->first.c_str());
                it = entries_.erase(it);
            } else {
                ++it;
            }
        }
    }
}

bool Cpio::extract_entry(std::string_view path, const std::filesystem::path &out) const {
    std::string p = norm_path(path);
    auto it = entries_.find(p);
    if (it == entries_.end()) {
        return false;
    }
    std::fprintf(stderr, "Extracting entry [%s] to [%s]\n", p.c_str(), out.string().c_str());
    const auto &entry = it->second;
    uint32_t ftype = entry.mode & CPIO_IFMT;
    if (ftype == CPIO_IFDIR) {
        return create_dirs(out);
    }
    if (ftype == CPIO_IFREG || ftype == CPIO_IFLNK) {
        return write_file(out, entry.data);
    }
    return true;
}

bool Cpio::extract_all() const {
    for (const auto &[name, _] : entries_) {
        if (name == "." || name == "..") {
            continue;
        }
        if (!extract_entry(name, name)) {
            return false;
        }
    }
    return true;
}

bool Cpio::add_file(uint32_t mode, std::string_view path, const std::filesystem::path &infile) {
    if (path.ends_with('/')) {
        return false;
    }
    auto data = read_file(infile);
    if (!data) {
        return false;
    }
    return add_bytes(mode, path, *data);
}

bool Cpio::add_bytes(uint32_t mode, std::string_view path, ByteSpan content) {
    if (path.ends_with('/')) {
        return false;
    }
    CpioEntry entry;
    entry.mode = mode | CPIO_IFREG;
    entry.data.assign(content.begin(), content.end());
    std::string p = norm_path(path);
    entries_[p] = std::move(entry);
    std::fprintf(stderr, "Add file [%s] (%04o)\n", p.c_str(), entry.mode);
    return true;
}

void Cpio::mkdir(uint32_t mode, std::string_view dir) {
    CpioEntry entry;
    entry.mode = mode | CPIO_IFDIR;
    std::string p = norm_path(dir);
    entries_[p] = std::move(entry);
    std::fprintf(stderr, "Create directory [%s] (%04o)\n", p.c_str(), mode);
}

void Cpio::ln(std::string_view target, std::string_view link_path) {
    CpioEntry entry;
    entry.mode = CPIO_IFLNK;
    std::string t = norm_path(target);
    entry.data.assign(t.begin(), t.end());
    std::string d = norm_path(link_path);
    entries_[d] = std::move(entry);
    std::fprintf(stderr, "Create symlink [%s] -> [%s]\n", d.c_str(), t.c_str());
}

bool Cpio::mv(std::string_view from, std::string_view to) {
    std::string f = norm_path(from);
    auto it = entries_.find(f);
    if (it == entries_.end()) {
        return false;
    }
    std::string t = norm_path(to);
    CpioEntry entry = std::move(it->second);
    entries_.erase(it);
    entries_[t] = std::move(entry);
    std::fprintf(stderr, "Move [%s] -> [%s]\n", f.c_str(), t.c_str());
    return true;
}

void Cpio::ls(std::string_view path, bool recursive) const {
    std::string norm = norm_path(path);
    std::string prefix = norm.empty() ? "" : "/" + norm;
    for (const auto &[name, entry] : entries_) {
        std::string full = "/" + name;
        if (!full.starts_with(prefix)) {
            continue;
        }
        std::string_view rest = std::string_view(full).substr(prefix.size());
        if (!rest.empty() && rest[0] != '/') {
            continue;
        }
        if (!recursive && !rest.empty() && std::count(rest.begin(), rest.end(), '/') > 1) {
            continue;
        }
        char t = '?';
        switch (entry.mode & CPIO_IFMT) {
        case CPIO_IFDIR: t = 'd'; break;
        case CPIO_IFREG: t = '-'; break;
        case CPIO_IFLNK: t = 'l'; break;
        case CPIO_IFBLK: t = 'b'; break;
        case CPIO_IFCHR: t = 'c'; break;
        default: break;
        }
        std::printf("%c%c%c%c%c%c%c%c%c%c\t%u\t%u\t%zu\t%u:%u\t%s\n",
            t,
            (entry.mode & 0400u) ? 'r' : '-',
            (entry.mode & 0200u) ? 'w' : '-',
            (entry.mode & 0100u) ? 'x' : '-',
            (entry.mode & 0040u) ? 'r' : '-',
            (entry.mode & 0020u) ? 'w' : '-',
            (entry.mode & 0010u) ? 'x' : '-',
            (entry.mode & 0004u) ? 'r' : '-',
            (entry.mode & 0002u) ? 'w' : '-',
            (entry.mode & 0001u) ? 'x' : '-',
            entry.uid,
            entry.gid,
            entry.data.size(),
            entry.rdevmajor,
            entry.rdevminor,
            name.c_str());
    }
}

int Cpio::test() const {
    static constexpr const char *unsupported[] = {
        "sbin/launch_daemonsu.sh",
        "sbin/su",
        "init.xposed.rc",
        "boot/sbin/launch_daemonsu.sh"
    };
    for (const char *f : unsupported) {
        if (exists(f)) {
            return 2;
        }
    }
    static constexpr const char *patched[] = {
        ".backup/.magisk",
        "init.magisk.rc",
        "overlay/init.magisk.rc"
    };
    for (const char *f : patched) {
        if (exists(f)) {
            return 1;
        }
    }
    return 0;
}

void Cpio::patch(bool keep_verity, bool keep_force_encrypt) {
    std::fprintf(stderr, "Patch with flag KEEPVERITY=[%s] KEEPFORCEENCRYPT=[%s]\n",
        keep_verity ? "true" : "false",
        keep_force_encrypt ? "true" : "false");
    for (auto it = entries_.begin(); it != entries_.end();) {
        const std::string &name = it->first;
        CpioEntry &entry = it->second;
        bool fstab = (!keep_verity || !keep_force_encrypt) &&
                     (entry.mode & CPIO_IFMT) == CPIO_IFREG &&
                     !name.starts_with(".backup") &&
                     !name.starts_with("twrp") &&
                     !name.starts_with("recovery") &&
                     name.starts_with("fstab");
        if (!keep_verity) {
            if (fstab) {
                std::fprintf(stderr, "Found fstab file [%s]\n", name.c_str());
                size_t new_len = patch_verity(entry.data);
                if (new_len != entry.data.size()) {
                    entry.data.resize(new_len);
                }
            } else if (name == "verity_key") {
                it = entries_.erase(it);
                continue;
            }
        }
        if (!keep_force_encrypt && fstab) {
            size_t new_len = patch_encryption(entry.data);
            if (new_len != entry.data.size()) {
                entry.data.resize(new_len);
            }
        }
        ++it;
    }
}

bool Cpio::restore() {
    std::map<std::string, CpioEntry> backups;
    std::string rm_list;
    for (auto it = entries_.begin(); it != entries_.end();) {
        if (it->first.starts_with(".backup/")) {
            std::string name = it->first;
            CpioEntry entry = std::move(it->second);
            it = entries_.erase(it);
            if (name == ".backup/.rmlist") {
                rm_list.append(reinterpret_cast<const char *>(entry.data.data()), entry.data.size());
            } else if (name != ".backup/.magisk") {
                std::string new_name;
                if (name.ends_with(".xz") && entry.decompress_xz()) {
                    new_name = name.substr(8, name.size() - 11);
                } else {
                    new_name = name.substr(8);
                }
                std::fprintf(stderr, "Restore [%s] -> [%s]\n", name.c_str(), new_name.c_str());
                backups[new_name] = std::move(entry);
            }
        } else {
            ++it;
        }
    }
    rm(".backup", false);
    if (rm_list.empty() && backups.empty()) {
        entries_.clear();
        return true;
    }
    size_t pos = 0;
    while (pos < rm_list.size()) {
        size_t next = rm_list.find('\0', pos);
        if (next == std::string::npos) {
            next = rm_list.size();
        }
        std::string_view item(rm_list.data() + pos, next - pos);
        if (!item.empty()) {
            rm(item, false);
        }
        pos = next + 1;
    }
    for (auto &[k, v] : backups) {
        entries_[k] = std::move(v);
    }
    return true;
}

bool Cpio::backup(const std::filesystem::path &orig_file, bool skip_compress) {
    auto orig = load_from_file(orig_file);
    if (!orig) {
        return false;
    }
    return backup_from(*orig, skip_compress);
}

bool Cpio::backup_from(const Cpio &orig_in, bool skip_compress) {
    Cpio orig = orig_in;
    orig.rm(".backup", true);
    rm(".backup", true);

    std::map<std::string, CpioEntry> backups;
    std::string rm_list;
    CpioEntry bdir;
    bdir.mode = CPIO_IFDIR;
    backups[".backup"] = std::move(bdir);

    auto lit = orig.entries_.begin();
    auto rit = entries_.begin();
    while (lit != orig.entries_.end() || rit != entries_.end()) {
        if (lit != orig.entries_.end() && (rit == entries_.end() || lit->first < rit->first)) {
            CpioEntry copy = lit->second;
            std::string bname = (!skip_compress && copy.compress_xz())
                ? ".backup/" + lit->first + ".xz"
                : ".backup/" + lit->first;
            std::fprintf(stderr, "Backup [%s] -> [%s]\n", lit->first.c_str(), bname.c_str());
            backups[bname] = std::move(copy);
            ++lit;
        } else if (rit != entries_.end() && (lit == orig.entries_.end() || rit->first < lit->first)) {
            std::fprintf(stderr, "Record new entry: [%s] -> [.backup/.rmlist]\n", rit->first.c_str());
            rm_list.append(rit->first);
            rm_list.push_back('\0');
            ++rit;
        } else {
            if (rit->second.data != lit->second.data) {
                CpioEntry copy = lit->second;
                std::string bname = (!skip_compress && copy.compress_xz())
                    ? ".backup/" + lit->first + ".xz"
                    : ".backup/" + lit->first;
                std::fprintf(stderr, "Backup [%s] -> [%s]\n", lit->first.c_str(), bname.c_str());
                backups[bname] = std::move(copy);
            }
            ++lit;
            ++rit;
        }
    }

    if (!rm_list.empty()) {
        CpioEntry rme;
        rme.mode = CPIO_IFREG;
        rme.data.assign(rm_list.begin(), rm_list.end());
        backups[".backup/.rmlist"] = std::move(rme);
    }

    for (auto &[k, v] : backups) {
        entries_[k] = std::move(v);
    }
    return true;
}

static std::vector<std::string> split_tokens(const std::string &cmd) {
    std::vector<std::string> toks;
    std::istringstream iss(cmd);
    std::string tok;
    while (iss >> tok) {
        toks.push_back(tok);
    }
    return toks;
}

int run_cpio_commands(const std::filesystem::path &file, const std::vector<std::string> &cmds) {
    Cpio cpio;
    if (file_exists(file)) {
        auto loaded = Cpio::load_from_file(file);
        if (!loaded) {
            return 1;
        }
        cpio = std::move(*loaded);
    }

    bool modified = false;
    for (const std::string &raw_cmd : cmds) {
        if (raw_cmd.empty() || raw_cmd[0] == '#') {
            continue;
        }
        auto toks = split_tokens(raw_cmd);
        if (toks.empty()) {
            continue;
        }
        const std::string &op = toks[0];
        if (op == "test") {
            return cpio.test();
        } else if (op == "exists") {
            if (toks.size() < 2) return 1;
            return cpio.exists(toks[1]) ? 0 : 1;
        } else if (op == "ls") {
            bool rec = false;
            std::string p = "/";
            for (size_t i = 1; i < toks.size(); ++i) {
                if (toks[i] == "-r") rec = true;
                else p = toks[i];
            }
            cpio.ls(p, rec);
            return 0;
        } else if (op == "rm") {
            bool rec = false;
            std::string p;
            for (size_t i = 1; i < toks.size(); ++i) {
                if (toks[i] == "-r") rec = true;
                else p = toks[i];
            }
            if (p.empty()) return 1;
            cpio.rm(p, rec);
            modified = true;
        } else if (op == "mkdir") {
            if (toks.size() < 3) return 1;
            auto m = parse_octal_mode(toks[1]);
            if (!m) return 1;
            cpio.mkdir(*m, toks[2]);
            modified = true;
        } else if (op == "ln") {
            if (toks.size() < 3) return 1;
            cpio.ln(toks[1], toks[2]);
            modified = true;
        } else if (op == "mv") {
            if (toks.size() < 3) return 1;
            if (!cpio.mv(toks[1], toks[2])) return 1;
            modified = true;
        } else if (op == "add") {
            if (toks.size() < 4) return 1;
            auto m = parse_octal_mode(toks[1]);
            if (!m) return 1;
            if (!cpio.add_file(*m, toks[2], toks[3])) return 1;
            modified = true;
        } else if (op == "extract") {
            if (toks.size() >= 3) {
                if (!cpio.extract_entry(toks[1], toks[2])) return 1;
            } else {
                if (!cpio.extract_all()) return 1;
            }
            if (cmds.size() == 1) return 0;
        } else if (op == "patch") {
            cpio.patch(check_env("KEEPVERITY"), check_env("KEEPFORCEENCRYPT"));
            modified = true;
        } else if (op == "restore") {
            if (!cpio.restore()) return 1;
            modified = true;
        } else if (op == "backup") {
            bool skip_comp = false;
            std::string orig;
            for (size_t i = 1; i < toks.size(); ++i) {
                if (toks[i] == "-n") skip_comp = true;
                else orig = toks[i];
            }
            if (orig.empty() || !cpio.backup(orig, skip_comp)) return 1;
            modified = true;
        } else {
            return 1;
        }
    }

    if (modified) {
        if (!cpio.dump(file)) {
            return 1;
        }
    }
    return 0;
}

}

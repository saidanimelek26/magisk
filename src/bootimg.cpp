#include "bootimg.hpp"
#include "compress.hpp"
#include "crypto.hpp"
#include "dtb.hpp"

#include <algorithm>
#include <cstdio>
#include <cstring>
#include <fstream>

namespace magisk {

static constexpr int LOG_PAD = 15;
static constexpr size_t SHA_DIGEST_SIZE = 20;
static constexpr size_t SHA256_DIGEST_SIZE = 32;

static constexpr int RETURN_OK = 0;
static constexpr int RETURN_ERROR = 1;
static constexpr int RETURN_VENDOR = 3;

template <size_t N>
static bool buf_match(const void *buf, const char (&lit)[N]) {
    return std::memcmp(buf, lit, N - 1) == 0;
}

template <typename HdrT>
struct DynHdrBase : DynImgHdr {
    HdrT h{};

    explicit DynHdrBase(const void *p, ptrdiff_t sz = -1) {
        size_t copy_sz = sz < 0 ? sizeof(HdrT) : std::min(static_cast<size_t>(sz), sizeof(HdrT));
        std::memcpy(&h, p, copy_sz);
    }

    size_t hdr_size() const override { return sizeof(HdrT); }
    const void *raw_hdr() const override { return &h; }
};

struct DynImgV0 : DynHdrBase<boot_img_hdr_v0> {
    using DynHdrBase::DynHdrBase;
    bool is_vendor() const override { return false; }
    uint32_t &kernel_size() override { return h.kernel_size; }
    uint32_t kernel_size() const override { return h.kernel_size; }
    uint32_t &ramdisk_size() override { return h.ramdisk_size; }
    uint32_t ramdisk_size() const override { return h.ramdisk_size; }
    uint32_t &second_size() override { return h.second_size; }
    uint32_t second_size() const override { return h.second_size; }
    uint32_t page_size() const override { return h.page_size; }
    uint32_t &extra_size() override { return h.extra_size; }
    uint32_t extra_size() const override { return h.extra_size; }
    uint32_t &os_version() override { return h.os_version; }
    uint32_t os_version() const override { return h.os_version; }
    char *name() override { return h.name; }
    const char *name() const override { return h.name; }
    char *cmdline() override { return h.cmdline; }
    const char *cmdline() const override { return h.cmdline; }
    char *id() override { return h.id; }
    const char *id() const override { return h.id; }
    char *extra_cmdline() override { return h.extra_cmdline; }
    const char *extra_cmdline() const override { return h.extra_cmdline; }
    std::unique_ptr<DynImgHdr> clone() const override { return std::make_unique<DynImgV0>(&h); }
};

struct DynImgV1 : DynHdrBase<boot_img_hdr_v1> {
    using DynHdrBase::DynHdrBase;
    bool is_vendor() const override { return false; }
    uint32_t &kernel_size() override { return h.kernel_size; }
    uint32_t kernel_size() const override { return h.kernel_size; }
    uint32_t &ramdisk_size() override { return h.ramdisk_size; }
    uint32_t ramdisk_size() const override { return h.ramdisk_size; }
    uint32_t &second_size() override { return h.second_size; }
    uint32_t second_size() const override { return h.second_size; }
    uint32_t page_size() const override { return h.page_size; }
    uint32_t header_version() const override { return h.header_version; }
    uint32_t &os_version() override { return h.os_version; }
    uint32_t os_version() const override { return h.os_version; }
    char *name() override { return h.name; }
    const char *name() const override { return h.name; }
    char *cmdline() override { return h.cmdline; }
    const char *cmdline() const override { return h.cmdline; }
    char *id() override { return h.id; }
    const char *id() const override { return h.id; }
    char *extra_cmdline() override { return h.extra_cmdline; }
    const char *extra_cmdline() const override { return h.extra_cmdline; }
    uint32_t &recovery_dtbo_size() override { return h.recovery_dtbo_size; }
    uint32_t recovery_dtbo_size() const override { return h.recovery_dtbo_size; }
    uint64_t &recovery_dtbo_offset() override { return h.recovery_dtbo_offset; }
    uint64_t recovery_dtbo_offset() const override { return h.recovery_dtbo_offset; }
    uint32_t &header_size() override { return h.header_size; }
    uint32_t header_size() const override { return h.header_size; }
    std::unique_ptr<DynImgHdr> clone() const override { return std::make_unique<DynImgV1>(&h); }
};

struct DynImgV2 : DynHdrBase<boot_img_hdr_v2> {
    using DynHdrBase::DynHdrBase;
    bool is_vendor() const override { return false; }
    uint32_t &kernel_size() override { return h.kernel_size; }
    uint32_t kernel_size() const override { return h.kernel_size; }
    uint32_t &ramdisk_size() override { return h.ramdisk_size; }
    uint32_t ramdisk_size() const override { return h.ramdisk_size; }
    uint32_t &second_size() override { return h.second_size; }
    uint32_t second_size() const override { return h.second_size; }
    uint32_t page_size() const override { return h.page_size; }
    uint32_t header_version() const override { return h.header_version; }
    uint32_t &os_version() override { return h.os_version; }
    uint32_t os_version() const override { return h.os_version; }
    char *name() override { return h.name; }
    const char *name() const override { return h.name; }
    char *cmdline() override { return h.cmdline; }
    const char *cmdline() const override { return h.cmdline; }
    char *id() override { return h.id; }
    const char *id() const override { return h.id; }
    char *extra_cmdline() override { return h.extra_cmdline; }
    const char *extra_cmdline() const override { return h.extra_cmdline; }
    uint32_t &recovery_dtbo_size() override { return h.recovery_dtbo_size; }
    uint32_t recovery_dtbo_size() const override { return h.recovery_dtbo_size; }
    uint64_t &recovery_dtbo_offset() override { return h.recovery_dtbo_offset; }
    uint64_t recovery_dtbo_offset() const override { return h.recovery_dtbo_offset; }
    uint32_t &header_size() override { return h.header_size; }
    uint32_t header_size() const override { return h.header_size; }
    uint32_t &dtb_size() override { return h.dtb_size; }
    uint32_t dtb_size() const override { return h.dtb_size; }
    std::unique_ptr<DynImgHdr> clone() const override { return std::make_unique<DynImgV2>(&h); }
};

struct DynImgPxa : DynHdrBase<boot_img_hdr_pxa> {
    using DynHdrBase::DynHdrBase;
    bool is_vendor() const override { return false; }
    uint32_t &kernel_size() override { return h.kernel_size; }
    uint32_t kernel_size() const override { return h.kernel_size; }
    uint32_t &ramdisk_size() override { return h.ramdisk_size; }
    uint32_t ramdisk_size() const override { return h.ramdisk_size; }
    uint32_t &second_size() override { return h.second_size; }
    uint32_t second_size() const override { return h.second_size; }
    uint32_t &extra_size() override { return h.extra_size; }
    uint32_t extra_size() const override { return h.extra_size; }
    uint32_t page_size() const override { return h.page_size; }
    char *name() override { return h.name; }
    const char *name() const override { return h.name; }
    char *cmdline() override { return h.cmdline; }
    const char *cmdline() const override { return h.cmdline; }
    char *id() override { return h.id; }
    const char *id() const override { return h.id; }
    char *extra_cmdline() override { return h.extra_cmdline; }
    const char *extra_cmdline() const override { return h.extra_cmdline; }
    std::unique_ptr<DynImgHdr> clone() const override { return std::make_unique<DynImgPxa>(&h); }
};

struct DynImgV3 : DynHdrBase<boot_img_hdr_v3> {
    using DynHdrBase::DynHdrBase;
    bool is_vendor() const override { return false; }
    uint32_t &kernel_size() override { return h.kernel_size; }
    uint32_t kernel_size() const override { return h.kernel_size; }
    uint32_t &ramdisk_size() override { return h.ramdisk_size; }
    uint32_t ramdisk_size() const override { return h.ramdisk_size; }
    uint32_t &os_version() override { return h.os_version; }
    uint32_t os_version() const override { return h.os_version; }
    uint32_t &header_size() override { return h.header_size; }
    uint32_t header_size() const override { return h.header_size; }
    uint32_t header_version() const override { return h.header_version; }
    uint32_t page_size() const override { return 4096; }
    char *cmdline() override { return h.cmdline; }
    const char *cmdline() const override { return h.cmdline; }
    char *extra_cmdline() override { return &h.cmdline[BOOT_ARGS_SIZE]; }
    const char *extra_cmdline() const override { return &h.cmdline[BOOT_ARGS_SIZE]; }
    std::unique_ptr<DynImgHdr> clone() const override { return std::make_unique<DynImgV3>(&h); }
};

struct DynImgV4 : DynHdrBase<boot_img_hdr_v4> {
    using DynHdrBase::DynHdrBase;
    bool is_vendor() const override { return false; }
    uint32_t &kernel_size() override { return h.kernel_size; }
    uint32_t kernel_size() const override { return h.kernel_size; }
    uint32_t &ramdisk_size() override { return h.ramdisk_size; }
    uint32_t ramdisk_size() const override { return h.ramdisk_size; }
    uint32_t &os_version() override { return h.os_version; }
    uint32_t os_version() const override { return h.os_version; }
    uint32_t &header_size() override { return h.header_size; }
    uint32_t header_size() const override { return h.header_size; }
    uint32_t header_version() const override { return h.header_version; }
    uint32_t page_size() const override { return 4096; }
    uint32_t signature_size() const override { return h.signature_size; }
    char *cmdline() override { return h.cmdline; }
    const char *cmdline() const override { return h.cmdline; }
    char *extra_cmdline() override { return &h.cmdline[BOOT_ARGS_SIZE]; }
    const char *extra_cmdline() const override { return &h.cmdline[BOOT_ARGS_SIZE]; }
    std::unique_ptr<DynImgHdr> clone() const override { return std::make_unique<DynImgV4>(&h); }
};

struct DynImgVndV3 : DynHdrBase<boot_img_hdr_vnd_v3> {
    using DynHdrBase::DynHdrBase;
    bool is_vendor() const override { return true; }
    uint32_t header_version() const override { return h.header_version; }
    uint32_t page_size() const override { return h.page_size; }
    uint32_t &ramdisk_size() override { return h.ramdisk_size; }
    uint32_t ramdisk_size() const override { return h.ramdisk_size; }
    char *cmdline() override { return h.cmdline; }
    const char *cmdline() const override { return h.cmdline; }
    char *extra_cmdline() override { return &h.cmdline[BOOT_ARGS_SIZE]; }
    const char *extra_cmdline() const override { return &h.cmdline[BOOT_ARGS_SIZE]; }
    char *name() override { return h.name; }
    const char *name() const override { return h.name; }
    uint32_t &header_size() override { return h.header_size; }
    uint32_t header_size() const override { return h.header_size; }
    uint32_t &dtb_size() override { return h.dtb_size; }
    uint32_t dtb_size() const override { return h.dtb_size; }
    size_t hdr_space() const override { return align_to<size_t>(hdr_size(), page_size()); }
    std::unique_ptr<DynImgHdr> clone() const override { return std::make_unique<DynImgVndV3>(&h); }
};

struct DynImgVndV4 : DynHdrBase<boot_img_hdr_vnd_v4> {
    using DynHdrBase::DynHdrBase;
    bool is_vendor() const override { return true; }
    uint32_t header_version() const override { return h.header_version; }
    uint32_t page_size() const override { return h.page_size; }
    uint32_t &ramdisk_size() override { return h.ramdisk_size; }
    uint32_t ramdisk_size() const override { return h.ramdisk_size; }
    char *cmdline() override { return h.cmdline; }
    const char *cmdline() const override { return h.cmdline; }
    char *extra_cmdline() override { return &h.cmdline[BOOT_ARGS_SIZE]; }
    const char *extra_cmdline() const override { return &h.cmdline[BOOT_ARGS_SIZE]; }
    char *name() override { return h.name; }
    const char *name() const override { return h.name; }
    uint32_t &header_size() override { return h.header_size; }
    uint32_t header_size() const override { return h.header_size; }
    uint32_t &dtb_size() override { return h.dtb_size; }
    uint32_t dtb_size() const override { return h.dtb_size; }
    uint32_t vendor_ramdisk_table_size() const override { return h.vendor_ramdisk_table_size; }
    uint32_t vendor_ramdisk_table_entry_num() const override { return h.vendor_ramdisk_table_entry_num; }
    uint32_t vendor_ramdisk_table_entry_size() const override { return h.vendor_ramdisk_table_entry_size; }
    uint32_t &bootconfig_size() override { return h.bootconfig_size; }
    uint32_t bootconfig_size() const override { return h.bootconfig_size; }
    size_t hdr_space() const override { return align_to<size_t>(hdr_size(), page_size()); }
    std::unique_ptr<DynImgHdr> clone() const override { return std::make_unique<DynImgVndV4>(&h); }
};

void DynImgHdr::print() const {
    uint32_t ver = header_version();
    std::fprintf(stderr, "%-*s [%u]\n", LOG_PAD, "HEADER_VER", ver);
    if (!is_vendor()) {
        std::fprintf(stderr, "%-*s [%u]\n", LOG_PAD, "KERNEL_SZ", kernel_size());
    }
    std::fprintf(stderr, "%-*s [%u]\n", LOG_PAD, "RAMDISK_SZ", ramdisk_size());
    if (ver < 3) {
        std::fprintf(stderr, "%-*s [%u]\n", LOG_PAD, "SECOND_SZ", second_size());
    }
    if (ver == 0) {
        std::fprintf(stderr, "%-*s [%u]\n", LOG_PAD, "EXTRA_SZ", extra_size());
    }
    if (ver == 1 || ver == 2) {
        std::fprintf(stderr, "%-*s [%u]\n", LOG_PAD, "RECOV_DTBO_SZ", recovery_dtbo_size());
    }
    if (ver == 2 || is_vendor()) {
        std::fprintf(stderr, "%-*s [%u]\n", LOG_PAD, "DTB_SZ", dtb_size());
    }
    if (ver == 4 && is_vendor()) {
        std::fprintf(stderr, "%-*s [%u]\n", LOG_PAD, "BOOTCONFIG_SZ", bootconfig_size());
    }
    if (uint32_t os_ver = os_version()) {
        int version = static_cast<int>(os_ver >> 11);
        int patch_level = static_cast<int>(os_ver & 0x7ff);
        int a = (version >> 14) & 0x7f;
        int b = (version >> 7) & 0x7f;
        int c = version & 0x7f;
        std::fprintf(stderr, "%-*s [%d.%d.%d]\n", LOG_PAD, "OS_VERSION", a, b, c);
        int y = (patch_level >> 4) + 2000;
        int m = patch_level & 0xf;
        std::fprintf(stderr, "%-*s [%d-%02d]\n", LOG_PAD, "OS_PATCH_LEVEL", y, m);
    }
    std::fprintf(stderr, "%-*s [%u]\n", LOG_PAD, "PAGESIZE", page_size());
    if (const char *n = name()) {
        std::fprintf(stderr, "%-*s [%.*s]\n", LOG_PAD, "NAME", static_cast<int>(BOOT_NAME_SIZE), n);
    }
    std::fprintf(stderr, "%-*s [%.*s%.*s]\n", LOG_PAD, "CMDLINE",
        static_cast<int>(BOOT_ARGS_SIZE), cmdline(),
        static_cast<int>(BOOT_EXTRA_ARGS_SIZE), extra_cmdline());
    if (const char *checksum = id()) {
        std::fprintf(stderr, "%-*s [", LOG_PAD, "CHECKSUM");
        for (size_t i = 0; i < SHA256_DIGEST_SIZE; ++i) {
            std::fprintf(stderr, "%02hhx", checksum[i]);
        }
        std::fprintf(stderr, "]\n");
    }
}

void DynImgHdr::dump_hdr_file() const {
    std::ofstream ofs(HEADER_FILE, std::ios::binary | std::ios::trunc);
    if (!ofs) return;
    if (const char *n = name()) {
        ofs << "name=" << std::string(n, strnlen(n, BOOT_NAME_SIZE)) << "\n";
    }
    std::string cmd(cmdline(), strnlen(cmdline(), BOOT_ARGS_SIZE));
    cmd.append(extra_cmdline(), strnlen(extra_cmdline(), BOOT_EXTRA_ARGS_SIZE));
    ofs << "cmdline=" << cmd << "\n";
    if (uint32_t ver = os_version()) {
        int version = static_cast<int>(ver >> 11);
        int patch_level = static_cast<int>(ver & 0x7ff);
        int a = (version >> 14) & 0x7f;
        int b = (version >> 7) & 0x7f;
        int c = version & 0x7f;
        int y = (patch_level >> 4) + 2000;
        int m = patch_level & 0xf;
        char buf[64];
        std::snprintf(buf, sizeof(buf), "os_version=%d.%d.%d\nos_patch_level=%d-%02d\n", a, b, c, y, m);
        ofs << buf;
    }
}

void DynImgHdr::load_hdr_file() {
    std::ifstream ifs(HEADER_FILE);
    if (!ifs) return;
    std::string line;
    while (std::getline(ifs, line)) {
        if (!line.empty() && line.back() == '\r') {
            line.pop_back();
        }
        auto eq = line.find('=');
        if (eq == std::string::npos) continue;
        std::string key = line.substr(0, eq);
        std::string val = line.substr(eq + 1);
        if (key == "name" && name()) {
            std::memset(name(), 0, BOOT_NAME_SIZE);
            std::memcpy(name(), val.data(), std::min<size_t>(val.size(), BOOT_NAME_SIZE - 1));
        } else if (key == "cmdline") {
            std::memset(cmdline(), 0, BOOT_ARGS_SIZE);
            std::memset(extra_cmdline(), 0, BOOT_EXTRA_ARGS_SIZE);
            if (val.size() > BOOT_ARGS_SIZE) {
                std::memcpy(cmdline(), val.data(), BOOT_ARGS_SIZE);
                std::memcpy(extra_cmdline(), val.data() + BOOT_ARGS_SIZE, std::min<size_t>(val.size() - BOOT_ARGS_SIZE, BOOT_EXTRA_ARGS_SIZE));
            } else {
                std::memcpy(cmdline(), val.data(), val.size());
            }
        } else if (key == "os_version") {
            uint32_t patch_level = os_version() & 0x7ffu;
            int a = 0, b = 0, c = 0;
            if (std::sscanf(val.c_str(), "%d.%d.%d", &a, &b, &c) == 3) {
                os_version() = (static_cast<uint32_t>(((a << 14) | (b << 7) | c)) << 11) | patch_level;
            }
        } else if (key == "os_patch_level") {
            uint32_t os_ver = os_version() >> 11;
            int y = 0, m = 0;
            if (std::sscanf(val.c_str(), "%d-%d", &y, &m) == 2) {
                y -= 2000;
                os_version() = (os_ver << 11) | (static_cast<uint32_t>(y) << 4) | static_cast<uint32_t>(m & 0xf);
            }
        }
    }
}

static const char *vendor_ramdisk_type(uint32_t type) {
    switch (type) {
    case VENDOR_RAMDISK_TYPE_PLATFORM: return "platform";
    case VENDOR_RAMDISK_TYPE_RECOVERY: return "recovery";
    case VENDOR_RAMDISK_TYPE_DLKM: return "dlkm";
    default: return "none";
    }
}

static std::unique_ptr<DynImgHdr> make_aosp_hdr(const uint8_t *ptr, size_t avail, ptrdiff_t forced_sz = -1) {
    if (avail < sizeof(boot_img_hdr_v0) || !buf_match(ptr, "ANDROID!")) {
        return nullptr;
    }
    auto *h = reinterpret_cast<const boot_img_hdr_v0 *>(ptr);
    switch (h->header_version) {
    case 1:
        if (avail < sizeof(boot_img_hdr_v1)) return nullptr;
        return std::make_unique<DynImgV1>(ptr, forced_sz);
    case 2:
        if (avail < sizeof(boot_img_hdr_v2)) return nullptr;
        return std::make_unique<DynImgV2>(ptr, forced_sz);
    case 3:
        if (avail < sizeof(boot_img_hdr_v3)) return nullptr;
        return std::make_unique<DynImgV3>(ptr, forced_sz);
    case 4:
        if (avail < sizeof(boot_img_hdr_v4)) return nullptr;
        return std::make_unique<DynImgV4>(ptr, forced_sz);
    default:
        return std::make_unique<DynImgV0>(ptr, forced_sz);
    }
}

BootImg::BootImg(const std::filesystem::path &image_path) {
    std::fprintf(stderr, "Parsing boot image: [%s]\n", image_path.string().c_str());
    auto loaded = read_file(image_path);
    if (!loaded || loaded->empty()) {
        return;
    }
    orig_size = loaded->size();
    raw = std::move(*loaded);
    size_t padded = align_to<size_t>(orig_size, 4096);
    if (raw.size() < padded) {
        raw.resize(padded, 0);
    }

    const uint8_t *base = raw.data();
    const uint8_t *eof = base + orig_size;
    for (const uint8_t *addr = base; addr < eof; ++addr) {
        FileFormat fmt = check_fmt(ByteSpan(addr, static_cast<size_t>(eof - addr)));
        switch (fmt) {
        case FileFormat::CHROMEOS:
            flags[CHROMEOS_FLAG] = true;
            std::fprintf(stderr, "CHROMEOS\n");
            addr += std::min<size_t>(chromeos_vblock_size(), static_cast<size_t>(eof - addr)) - 1;
            break;
        case FileFormat::DHTB:
            flags[DHTB_FLAG] = true;
            flags[SEANDROID_FLAG] = true;
            std::fprintf(stderr, "DHTB_HDR\n");
            addr += std::min<size_t>(sizeof(dhtb_hdr), static_cast<size_t>(eof - addr)) - 1;
            break;
        case FileFormat::BLOB:
            flags[BLOB_FLAG] = true;
            std::fprintf(stderr, "TEGRA_BLOB\n");
            addr += std::min<size_t>(sizeof(blob_hdr), static_cast<size_t>(eof - addr)) - 1;
            break;
        case FileFormat::AOSP:
        case FileFormat::AOSP_VENDOR:
            if (parse_image(addr, fmt)) {
                valid = true;
                return;
            }
            break;
        default:
            break;
        }
    }
}

const uint8_t *BootImg::parse_hdr(const uint8_t *addr, FileFormat type) {
    size_t avail = static_cast<size_t>((raw.data() + raw.size()) - addr);
    if (type == FileFormat::AOSP_VENDOR) {
        std::fprintf(stderr, "VENDOR_BOOT_HDR\n");
        if (avail < sizeof(boot_img_hdr_vnd_v3)) return nullptr;
        auto *h = reinterpret_cast<const boot_img_hdr_vnd_v3 *>(addr);
        if (h->header_version == 4) {
            if (avail < sizeof(boot_img_hdr_vnd_v4)) return nullptr;
            hdr = std::make_unique<DynImgVndV4>(addr);
        } else {
            hdr = std::make_unique<DynImgVndV3>(addr);
        }
        return addr;
    }

    if (avail < sizeof(boot_img_hdr_v0)) return nullptr;
    auto *h = reinterpret_cast<const boot_img_hdr_v0 *>(addr);
    if (h->page_size >= 0x02000000u) {
        std::fprintf(stderr, "PXA_BOOT_HDR\n");
        if (avail < sizeof(boot_img_hdr_pxa)) return nullptr;
        hdr = std::make_unique<DynImgPxa>(addr);
        return addr;
    }

    static constexpr uint8_t amonet_magic[11] = { 'm','i','c','r','o','l','o','a','d','e','r' };
    if (avail >= AMONET_MICROLOADER_SZ + sizeof(boot_img_hdr_v0) &&
        find_bytes(ByteSpan(addr, AMONET_MICROLOADER_SZ), amonet_magic).has_value() &&
        buf_match(addr + AMONET_MICROLOADER_SZ, "ANDROID!")) {
        flags[AMONET_FLAG] = true;
        std::fprintf(stderr, "AMONET_MICROLOADER\n");
        h = reinterpret_cast<const boot_img_hdr_v0 *>(addr + AMONET_MICROLOADER_SZ);
        ptrdiff_t real_hdr_sz = static_cast<ptrdiff_t>(h->page_size - AMONET_MICROLOADER_SZ);
        hdr = make_aosp_hdr(addr + AMONET_MICROLOADER_SZ, avail - AMONET_MICROLOADER_SZ, real_hdr_sz);
        return addr;
    }

    auto cmd_match = [&](const char *s) {
        return std::memcmp(h->cmdline, s, std::strlen(s)) == 0;
    };
    if (cmd_match("Red Loader") || cmd_match("Green Loader") || cmd_match("Green Recovery") ||
        cmd_match("eMMC boot.img+secondloader") || cmd_match("eMMC recovery.img+secondloader")) {
        flags[NOOKHD_FLAG] = true;
        std::fprintf(stderr, "NOOKHD_LOADER\n");
        if (avail <= NOOKHD_PRE_HEADER_SZ) return nullptr;
        addr += NOOKHD_PRE_HEADER_SZ;
        avail -= NOOKHD_PRE_HEADER_SZ;
    } else if (buf_match(h->name, "BauwksBoot")) {
        flags[ACCLAIM_FLAG] = true;
        std::fprintf(stderr, "ACCLAIM_LOADER\n");
        if (avail <= ACCLAIM_PRE_HEADER_SZ) return nullptr;
        addr += ACCLAIM_PRE_HEADER_SZ;
        avail -= ACCLAIM_PRE_HEADER_SZ;
    }

    hdr = make_aosp_hdr(addr, avail);
    return addr;
}

std::span<const vendor_ramdisk_table_entry_v4> BootImg::vendor_ramdisk_tbl() const {
    if (!hdr || hdr->vendor_ramdisk_table_size() == 0 || !vendor_ramdisk_table) {
        return {};
    }
    if (hdr->vendor_ramdisk_table_entry_size() != sizeof(vendor_ramdisk_table_entry_v4)) {
        std::fprintf(stderr, "! Invalid vendor image: vendor_ramdisk_table_entry_size != %zu\n", sizeof(vendor_ramdisk_table_entry_v4));
        return {};
    }
    return std::span<const vendor_ramdisk_table_entry_v4>(
        reinterpret_cast<const vendor_ramdisk_table_entry_v4 *>(vendor_ramdisk_table),
        hdr->vendor_ramdisk_table_entry_num());
}

bool BootImg::parse_image(const uint8_t *addr, FileFormat type) {
    addr = parse_hdr(addr, type);
    if (!addr || !hdr || hdr->page_size() == 0) {
        std::fprintf(stderr, "Invalid boot image header!\n");
        return false;
    }

    if (const char *id = hdr->id()) {
        for (size_t i = SHA_DIGEST_SIZE + 4; i < SHA256_DIGEST_SIZE; ++i) {
            if (id[i] != 0) {
                flags[SHA256_FLAG] = true;
                break;
            }
        }
    }

    hdr->print();

    size_t map_end = raw.size();
    const uint8_t *end_ptr = raw.data() + map_end;
    size_t off = hdr->hdr_space();
    auto grab_block = [&](const uint8_t *&ptr, uint32_t sz) -> bool {
        if (addr + off > end_ptr) {
            std::fprintf(stderr, "Corrupted boot image!\n");
            return false;
        }
        ptr = addr + off;
        off += sz;
        off = align_to<size_t>(off, hdr->page_size());
        if (addr + off > end_ptr) {
            std::fprintf(stderr, "Corrupted boot image!\n");
            return false;
        }
        return true;
    };

    if (!grab_block(kernel, hdr->kernel_size())) return false;
    if (!grab_block(ramdisk, hdr->ramdisk_size())) return false;
    if (!grab_block(second, hdr->second_size())) return false;
    if (!grab_block(extra, hdr->extra_size())) return false;
    if (!grab_block(recovery_dtbo, hdr->recovery_dtbo_size())) return false;
    if (!grab_block(dtb, hdr->dtb_size())) return false;
    if (!grab_block(signature, hdr->signature_size())) return false;
    if (!grab_block(vendor_ramdisk_table, hdr->vendor_ramdisk_table_size())) return false;
    if (!grab_block(bootconfig, hdr->bootconfig_size())) return false;

    payload = ByteSpan(addr, off);
    const uint8_t *tail_addr = addr + off;
    const uint8_t *real_eof = raw.data() + orig_size;
    if (tail_addr < real_eof) {
        tail = ByteSpan(tail_addr, static_cast<size_t>(real_eof - tail_addr));
    } else {
        tail = {};
    }

    if (uint32_t size = hdr->kernel_size()) {
        if (auto dtb_off = find_dtb_offset(ByteSpan(kernel, size))) {
            if (*dtb_off > 0) {
                kernel_dtb = ByteSpan(kernel + *dtb_off, size - *dtb_off);
                hdr->kernel_size() = static_cast<uint32_t>(*dtb_off);
                std::fprintf(stderr, "%-*s [%zu]\n", LOG_PAD, "KERNEL_DTB_SZ", kernel_dtb.size());
            }
        }
        k_fmt = check_fmt_lg(ByteSpan(kernel, hdr->kernel_size()));
        if (k_fmt == FileFormat::MTK && hdr->kernel_size() >= sizeof(mtk_hdr)) {
            std::fprintf(stderr, "MTK_KERNEL_HDR\n");
            flags[MTK_KERNEL] = true;
            k_hdr = reinterpret_cast<const mtk_hdr *>(kernel);
            std::fprintf(stderr, "%-*s [%u]\n", LOG_PAD, "SIZE", k_hdr->size);
            std::fprintf(stderr, "%-*s [%.*s]\n", LOG_PAD, "NAME", 32, k_hdr->name);
            kernel += sizeof(mtk_hdr);
            hdr->kernel_size() -= sizeof(mtk_hdr);
            k_fmt = check_fmt_lg(ByteSpan(kernel, hdr->kernel_size()));
        }
        if (k_fmt == FileFormat::ZIMAGE) {
            z_info = ZImage::parse(ByteSpan(kernel, hdr->kernel_size()));
            if (z_info) {
                std::fprintf(stderr, "ZIMAGE_KERNEL\n");
                flags[ZIMAGE_KERNEL] = true;
                kernel = z_info->piggy.data();
                if (z_info->fmt != FileFormat::GZIP) {
                    hdr->kernel_size() = static_cast<uint32_t>(z_info->piggy.size() - sizeof(uint32_t));
                } else {
                    hdr->kernel_size() = static_cast<uint32_t>(z_info->piggy.size());
                }
                k_fmt = z_info->fmt;
            }
        }
        std::fprintf(stderr, "%-*s [%s]\n", LOG_PAD, "KERNEL_FMT", fmt2name(k_fmt));
    }

    if (uint32_t size = hdr->ramdisk_size()) {
        if (hdr->vendor_ramdisk_table_size()) {
            for (const auto &it : vendor_ramdisk_tbl()) {
                if (static_cast<uint64_t>(it.ramdisk_offset) + it.ramdisk_size <= size) {
                    FileFormat fmt = check_fmt_lg(ByteSpan(ramdisk + it.ramdisk_offset, it.ramdisk_size));
                    std::fprintf(stderr, "%-*s name=[%.*s] type=[%s] size=[%u] fmt=[%s]\n",
                        LOG_PAD, "VND_RAMDISK",
                        static_cast<int>(VENDOR_RAMDISK_NAME_SIZE), it.ramdisk_name,
                        vendor_ramdisk_type(it.ramdisk_type),
                        it.ramdisk_size, fmt2name(fmt));
                }
            }
        } else {
            r_fmt = check_fmt_lg(ByteSpan(ramdisk, size));
            if (r_fmt == FileFormat::MTK && size >= sizeof(mtk_hdr)) {
                std::fprintf(stderr, "MTK_RAMDISK_HDR\n");
                flags[MTK_RAMDISK] = true;
                r_hdr = reinterpret_cast<const mtk_hdr *>(ramdisk);
                std::fprintf(stderr, "%-*s [%u]\n", LOG_PAD, "SIZE", r_hdr->size);
                std::fprintf(stderr, "%-*s [%.*s]\n", LOG_PAD, "NAME", 32, r_hdr->name);
                ramdisk += sizeof(mtk_hdr);
                hdr->ramdisk_size() -= sizeof(mtk_hdr);
                r_fmt = check_fmt_lg(ByteSpan(ramdisk, hdr->ramdisk_size()));
            }
            std::fprintf(stderr, "%-*s [%s]\n", LOG_PAD, "RAMDISK_FMT", fmt2name(r_fmt));
        }
    }

    if (uint32_t size = hdr->extra_size()) {
        e_fmt = check_fmt_lg(ByteSpan(extra, size));
        std::fprintf(stderr, "%-*s [%s]\n", LOG_PAD, "EXTRA_FMT", fmt2name(e_fmt));
    }

    if (!tail.empty()) {
        static constexpr uint8_t lg_bump[16] = {
            0x41,0xa9,0xe4,0x67,0x74,0x4d,0x1d,0x1b,0xa4,0x29,0xf2,0xec,0xea,0x65,0x52,0x79
        };
        if (tail.size() >= 16 && buf_match(tail.data(), "SEANDROIDENFORCE")) {
            std::fprintf(stderr, "SAMSUNG_SEANDROID\n");
            flags[SEANDROID_FLAG] = true;
            if (tail.size() >= 16 + SIGNER_VER02_SZ && buf_match(tail.data() + 16, "SignerVer02")) {
                std::fprintf(stderr, "SIGNER_VER02\n");
                flags[SIGNER_VER02_FLAG] = true;
            }
        } else if (tail.size() >= 16 && std::memcmp(tail.data(), lg_bump, 16) == 0) {
            std::fprintf(stderr, "LG_BUMP_IMAGE\n");
            flags[LG_BUMP_FLAG] = true;
        } else if (verify()) {
            std::fprintf(stderr, "AVB1_SIGNED\n");
            flags[AVB1_SIGNED_FLAG] = true;
        }

        if (tail.size() >= sizeof(AvbFooter)) {
            const uint8_t *footer_ptr = tail.data() + tail.size() - sizeof(AvbFooter);
            if (buf_match(footer_ptr, "AVBf")) {
                avb_footer = reinterpret_cast<const AvbFooter *>(footer_ptr);
                uint64_t vb_off = bswap64(avb_footer->vbmeta_offset);
                uint64_t vb_sz = bswap64(avb_footer->vbmeta_size);
                size_t addr_off = static_cast<size_t>(addr - raw.data());
                if (addr_off + vb_off + sizeof(AvbVBMetaImageHeader) <= orig_size &&
                    addr_off + vb_off + vb_sz <= orig_size) {
                    const uint8_t *meta = addr + vb_off;
                    if (buf_match(meta, "AVB0")) {
                        std::fprintf(stderr, "VBMETA\n");
                        flags[AVB_FLAG] = true;
                        vbmeta = reinterpret_cast<const AvbVBMetaImageHeader *>(meta);
                    }
                }
            }
        }
    }

    return true;
}

bool BootImg::verify(const std::optional<std::filesystem::path> &cert_path) const {
    return verify_avb1_signature(payload, tail, cert_path);
}

size_t BootImg::tail_off() const {
    if (tail.empty()) {
        return static_cast<size_t>((payload.data() - raw.data()) + payload.size());
    }
    return static_cast<size_t>(tail.data() - raw.data());
}

static bool dump_block(const uint8_t *ptr, size_t size, const std::filesystem::path &filename) {
    if (size == 0) {
        return true;
    }
    return write_file(filename, ByteSpan(ptr, size));
}

int boot_split_image_dtb(const std::filesystem::path &filename, bool skip_decomp) {
    auto img = read_file(filename);
    if (!img) {
        return 1;
    }
    auto offset = find_dtb_offset(*img);
    if (!offset || *offset == 0) {
        std::fprintf(stderr, "Cannot find DTB in %s\n", filename.string().c_str());
        return 1;
    }
    FileFormat fmt = check_fmt_lg(*img);
    if (!skip_decomp && fmt_compressed(fmt)) {
        auto dec = decompress_bytes(fmt, ByteSpan(img->data(), *offset));
        if (!dec || !write_file(KERNEL_FILE, *dec)) {
            remove_file(KERNEL_FILE);
            return 1;
        }
    } else {
        if (!write_file(KERNEL_FILE, ByteSpan(img->data(), *offset))) {
            return 1;
        }
    }
    if (!write_file(KER_DTB_FILE, ByteSpan(img->data() + *offset, img->size() - *offset))) {
        return 1;
    }
    return 0;
}

int boot_unpack(const std::filesystem::path &image, bool skip_decomp, bool dump_hdr) {
    BootImg boot(image);
    if (!boot.valid) {
        return RETURN_ERROR;
    }
    if (dump_hdr) {
        boot.hdr->dump_hdr_file();
    }

    if (!skip_decomp && fmt_compressed(boot.k_fmt)) {
        if (boot.hdr->kernel_size() != 0) {
            auto dec = decompress_bytes(boot.k_fmt, ByteSpan(boot.kernel, boot.hdr->kernel_size()));
            if (!dec || !write_file(KERNEL_FILE, *dec)) {
                remove_file(KERNEL_FILE);
                return RETURN_ERROR;
            }
        }
    } else {
        if (!dump_block(boot.kernel, boot.hdr->kernel_size(), KERNEL_FILE)) {
            return RETURN_ERROR;
        }
    }

    if (!dump_block(boot.kernel_dtb.data(), boot.kernel_dtb.size(), KER_DTB_FILE)) {
        return RETURN_ERROR;
    }

    if (boot.hdr->vendor_ramdisk_table_size()) {
        create_dirs(VND_RAMDISK_DIR);
        for (const auto &it : boot.vendor_ramdisk_tbl()) {
            std::string fname = it.ramdisk_name[0] == '\0'
                ? std::string(RAMDISK_FILE)
                : std::string(it.ramdisk_name, strnlen(it.ramdisk_name, VENDOR_RAMDISK_NAME_SIZE)) + ".cpio";
            std::filesystem::path dst = std::filesystem::path(VND_RAMDISK_DIR) / fname;
            ByteSpan slice(boot.ramdisk + it.ramdisk_offset, it.ramdisk_size);
            FileFormat fmt = check_fmt_lg(slice);
            if (!skip_decomp && fmt_compressed(fmt)) {
                auto dec = decompress_bytes(fmt, slice);
                if (!dec || !write_file(dst, *dec)) {
                    remove_file(dst);
                    return RETURN_ERROR;
                }
            } else {
                if (!write_file(dst, slice)) {
                    return RETURN_ERROR;
                }
            }
        }
    } else if (!skip_decomp && fmt_compressed(boot.r_fmt)) {
        if (boot.hdr->ramdisk_size() != 0) {
            auto dec = decompress_bytes(boot.r_fmt, ByteSpan(boot.ramdisk, boot.hdr->ramdisk_size()));
            if (!dec || !write_file(RAMDISK_FILE, *dec)) {
                remove_file(RAMDISK_FILE);
                return RETURN_ERROR;
            }
        }
    } else {
        if (!dump_block(boot.ramdisk, boot.hdr->ramdisk_size(), RAMDISK_FILE)) {
            return RETURN_ERROR;
        }
    }

    if (!dump_block(boot.second, boot.hdr->second_size(), SECOND_FILE)) return RETURN_ERROR;

    if (!skip_decomp && fmt_compressed(boot.e_fmt)) {
        if (boot.hdr->extra_size() != 0) {
            auto dec = decompress_bytes(boot.e_fmt, ByteSpan(boot.extra, boot.hdr->extra_size()));
            if (!dec || !write_file(EXTRA_FILE, *dec)) {
                remove_file(EXTRA_FILE);
                return RETURN_ERROR;
            }
        }
    } else {
        if (!dump_block(boot.extra, boot.hdr->extra_size(), EXTRA_FILE)) return RETURN_ERROR;
    }

    if (!dump_block(boot.recovery_dtbo, boot.hdr->recovery_dtbo_size(), RECV_DTBO_FILE)) return RETURN_ERROR;
    if (!dump_block(boot.dtb, boot.hdr->dtb_size(), DTB_FILE)) return RETURN_ERROR;
    if (!dump_block(boot.bootconfig, boot.hdr->bootconfig_size(), BOOTCONFIG_FILE)) return RETURN_ERROR;

    return boot.hdr->is_vendor() ? RETURN_VENDOR : RETURN_OK;
}

bool boot_repack(const std::filesystem::path &src_img, const std::filesystem::path &out_img, bool skip_comp, bool patch_vbmeta) {
    BootImg boot(src_img);
    if (!boot.valid) {
        return false;
    }
    std::fprintf(stderr, "Repack to boot image: [%s]\n", out_img.string().c_str());

    struct {
        size_t header = 0;
        size_t kernel = 0;
        size_t ramdisk = 0;
        size_t second = 0;
        size_t extra = 0;
        size_t dtb = 0;
        size_t tail = 0;
        size_t eof = 0;
        size_t vbmeta = 0;
    } off;

    auto hdr = boot.hdr->clone();
    hdr->kernel_size() = 0;
    hdr->ramdisk_size() = 0;
    hdr->second_size() = 0;
    hdr->dtb_size() = 0;
    hdr->bootconfig_size() = 0;

    if (file_exists(HEADER_FILE)) {
        hdr->load_hdr_file();
    }

    Bytes out;
    out.reserve(boot.orig_size + 1024 * 1024);

    auto append_bytes = [&](const void *p, size_t n) {
        if (n == 0) return;
        const auto *b = static_cast<const uint8_t *>(p);
        out.insert(out.end(), b, b + n);
    };
    auto append_zeros = [&](size_t n) {
        if (n == 0) return;
        out.resize(out.size() + n, 0);
    };
    auto align_out_with = [&](size_t page_sz) {
        size_t pad = align_padding<size_t>(out.size() - off.header, page_sz);
        append_zeros(pad);
    };
    auto align_out = [&]() {
        align_out_with(boot.hdr->page_size());
    };
    auto restore_file = [&](const std::filesystem::path &fname) -> uint32_t {
        auto d = read_file(fname);
        if (!d) return 0;
        append_bytes(d->data(), d->size());
        return static_cast<uint32_t>(d->size());
    };

    if (boot.flags[CHROMEOS_FLAG]) {
        append_zeros(chromeos_vblock_size());
    } else if (boot.flags[DHTB_FLAG]) {
        append_bytes(boot.raw.data(), sizeof(dhtb_hdr));
    } else if (boot.flags[BLOB_FLAG]) {
        append_bytes(boot.raw.data(), sizeof(blob_hdr));
    } else if (boot.flags[NOOKHD_FLAG]) {
        append_bytes(boot.raw.data(), NOOKHD_PRE_HEADER_SZ);
    } else if (boot.flags[ACCLAIM_FLAG]) {
        append_bytes(boot.raw.data(), ACCLAIM_PRE_HEADER_SZ);
    }

    off.header = out.size();
    append_bytes(boot.payload.data(), hdr->hdr_space());

    off.kernel = out.size();
    if (boot.flags[MTK_KERNEL]) {
        append_bytes(boot.k_hdr, sizeof(mtk_hdr));
    }
    if (boot.flags[ZIMAGE_KERNEL]) {
        append_bytes(boot.z_info->head.data(), boot.z_info->head.size());
    }
    size_t z_payload_sz = 0;
    if (file_exists(KERNEL_FILE)) {
        auto m = read_file(KERNEL_FILE);
        if (!m) return false;
        size_t payload_sz = 0;
        if (!skip_comp && !fmt_compressed_any(check_fmt(*m)) && fmt_compressed(boot.k_fmt)) {
            auto comp = compress_bytes(boot.k_fmt, *m, true);
            if (!comp) return false;
            append_bytes(comp->data(), comp->size());
            payload_sz = comp->size();
            if (boot.flags[ZIMAGE_KERNEL] && boot.k_fmt != FileFormat::GZIP) {
                uint32_t sz = static_cast<uint32_t>(m->size());
                append_bytes(&sz, sizeof(sz));
                payload_sz += sizeof(sz);
            }
            hdr->kernel_size() = static_cast<uint32_t>(payload_sz);
        } else {
            append_bytes(m->data(), m->size());
            payload_sz = m->size();
            hdr->kernel_size() = static_cast<uint32_t>(payload_sz);
        }
        if (boot.flags[ZIMAGE_KERNEL]) {
            z_payload_sz = payload_sz;
            Bytes tail_buf = boot.z_info->new_tail(payload_sz);
            append_bytes(tail_buf.data(), tail_buf.size());
            hdr->kernel_size() = static_cast<uint32_t>(boot.z_info->head.size() + payload_sz + tail_buf.size());
        }
    } else if (boot.hdr->kernel_size() != 0) {
        if (boot.flags[ZIMAGE_KERNEL]) {
            append_bytes(boot.z_info->piggy.data(), boot.z_info->piggy.size());
            append_bytes(boot.z_info->tail.data(), boot.z_info->tail.size());
            hdr->kernel_size() = static_cast<uint32_t>(boot.z_info->head.size() + boot.z_info->piggy.size() + boot.z_info->tail.size());
        } else {
            append_bytes(boot.kernel, boot.hdr->kernel_size());
            hdr->kernel_size() = boot.hdr->kernel_size();
        }
    }

    if (file_exists(KER_DTB_FILE)) {
        hdr->kernel_size() += restore_file(KER_DTB_FILE);
    }
    align_out();

    off.ramdisk = out.size();
    if (boot.flags[MTK_RAMDISK]) {
        append_bytes(boot.r_hdr, sizeof(mtk_hdr));
    }

    std::vector<vendor_ramdisk_table_entry_v4> ramdisk_table;
    if (boot.hdr->vendor_ramdisk_table_size()) {
        auto orig_tbl = boot.vendor_ramdisk_tbl();
        ramdisk_table.assign(orig_tbl.begin(), orig_tbl.end());
        uint32_t ramdisk_offset = 0;
        for (size_t i = 0; i < ramdisk_table.size(); ++i) {
            auto &it = ramdisk_table[i];
            std::string fname = it.ramdisk_name[0] == '\0'
                ? std::string(RAMDISK_FILE)
                : std::string(it.ramdisk_name, strnlen(it.ramdisk_name, VENDOR_RAMDISK_NAME_SIZE)) + ".cpio";
            auto m = read_file(std::filesystem::path(VND_RAMDISK_DIR) / fname);
            if (!m) return false;
            FileFormat fmt = check_fmt_lg(ByteSpan(boot.ramdisk + orig_tbl[i].ramdisk_offset, orig_tbl[i].ramdisk_size));
            it.ramdisk_offset = ramdisk_offset;
            if (!skip_comp && !fmt_compressed_any(check_fmt(*m)) && fmt_compressed(fmt)) {
                auto comp = compress_bytes(fmt, *m, true);
                if (!comp) return false;
                append_bytes(comp->data(), comp->size());
                it.ramdisk_size = static_cast<uint32_t>(comp->size());
            } else {
                append_bytes(m->data(), m->size());
                it.ramdisk_size = static_cast<uint32_t>(m->size());
            }
            ramdisk_offset += it.ramdisk_size;
        }
        hdr->ramdisk_size() = ramdisk_offset;
        align_out();
    } else if (file_exists(RAMDISK_FILE)) {
        auto m = read_file(RAMDISK_FILE);
        if (!m) return false;
        FileFormat r_fmt = boot.r_fmt;
        if (!skip_comp && !hdr->is_vendor() && hdr->header_version() == 4 && r_fmt != FileFormat::LZ4_LEGACY) {
            std::fprintf(stderr, "RAMDISK_FMT: [%s] -> [%s]\n", fmt2name(r_fmt), fmt2name(FileFormat::LZ4_LEGACY));
            r_fmt = FileFormat::LZ4_LEGACY;
        }
        if (!skip_comp && !fmt_compressed_any(check_fmt(*m)) && fmt_compressed(r_fmt)) {
            auto comp = compress_bytes(r_fmt, *m, true);
            if (!comp) return false;
            append_bytes(comp->data(), comp->size());
            hdr->ramdisk_size() = static_cast<uint32_t>(comp->size());
        } else {
            append_bytes(m->data(), m->size());
            hdr->ramdisk_size() = static_cast<uint32_t>(m->size());
        }
        align_out();
    }

    off.second = out.size();
    if (file_exists(SECOND_FILE)) {
        hdr->second_size() = restore_file(SECOND_FILE);
        align_out();
    }

    off.extra = out.size();
    if (file_exists(EXTRA_FILE)) {
        auto m = read_file(EXTRA_FILE);
        if (!m) return false;
        if (!skip_comp && !fmt_compressed_any(check_fmt(*m)) && fmt_compressed(boot.e_fmt)) {
            auto comp = compress_bytes(boot.e_fmt, *m, true);
            if (!comp) return false;
            append_bytes(comp->data(), comp->size());
            hdr->extra_size() = static_cast<uint32_t>(comp->size());
        } else {
            append_bytes(m->data(), m->size());
            hdr->extra_size() = static_cast<uint32_t>(m->size());
        }
        align_out();
    }

    if (file_exists(RECV_DTBO_FILE)) {
        hdr->recovery_dtbo_offset() = static_cast<uint64_t>(out.size());
        hdr->recovery_dtbo_size() = restore_file(RECV_DTBO_FILE);
        align_out();
    }

    off.dtb = out.size();
    if (file_exists(DTB_FILE)) {
        hdr->dtb_size() = restore_file(DTB_FILE);
        align_out();
    }

    if (boot.hdr->signature_size()) {
        append_bytes(boot.signature, boot.hdr->signature_size());
        align_out();
    }

    if (!ramdisk_table.empty()) {
        append_bytes(ramdisk_table.data(), sizeof(vendor_ramdisk_table_entry_v4) * ramdisk_table.size());
        align_out();
    }

    if (file_exists(BOOTCONFIG_FILE)) {
        hdr->bootconfig_size() = restore_file(BOOTCONFIG_FILE);
        align_out();
    }

    off.tail = out.size();

    if (boot.flags[SEANDROID_FLAG]) {
        append_bytes("SEANDROIDENFORCE", 16);
        if (boot.flags[DHTB_FLAG]) {
            static constexpr uint8_t ffff[4] = { 0xff, 0xff, 0xff, 0xff };
            append_bytes(ffff, 4);
        }
        if (boot.flags[SIGNER_VER02_FLAG]) {
            append_bytes(boot.tail.data() + 16, SIGNER_VER02_SZ);
        }
    } else if (boot.flags[LG_BUMP_FLAG]) {
        static constexpr uint8_t lg_bump[16] = {
            0x41,0xa9,0xe4,0x67,0x74,0x4d,0x1d,0x1b,0xa4,0x29,0xf2,0xec,0xea,0x65,0x52,0x79
        };
        append_bytes(lg_bump, 16);
    }

    off.eof = out.size();

    if (boot.flags[AVB_FLAG]) {
        align_out_with(4096);
        off.vbmeta = out.size();
        uint64_t vbmeta_size = bswap64(boot.avb_footer->vbmeta_size);
        append_bytes(boot.vbmeta, static_cast<size_t>(vbmeta_size));
    }

    if (boot.flags[CHROMEOS_FLAG]) {
        align_out_with(4096);
        Bytes trailer = chromeos_blob_trailer();
        append_bytes(trailer.data(), trailer.size());
    }

    if (out.size() < boot.orig_size) {
        append_zeros(boot.orig_size - out.size());
    }

    uint32_t aosp_img_size = static_cast<uint32_t>(off.tail - off.header);
    uint32_t orig_img_size = static_cast<uint32_t>(off.eof - off.header);

    if (boot.flags[MTK_KERNEL]) {
        auto *m_hdr = reinterpret_cast<mtk_hdr *>(out.data() + off.kernel);
        m_hdr->size = hdr->kernel_size();
        hdr->kernel_size() += sizeof(mtk_hdr);
    }
    if (boot.flags[MTK_RAMDISK]) {
        auto *m_hdr = reinterpret_cast<mtk_hdr *>(out.data() + off.ramdisk);
        m_hdr->size = hdr->ramdisk_size();
        hdr->ramdisk_size() += sizeof(mtk_hdr);
    }

    if (boot.flags[ZIMAGE_KERNEL] && z_payload_sz) {
        Bytes head_stub = boot.z_info->new_head(z_payload_sz);
        size_t head_off = off.kernel + (boot.flags[MTK_KERNEL] ? sizeof(mtk_hdr) : 0);
        std::memcpy(out.data() + head_off, head_stub.data(), head_stub.size());
    }

    hdr->header_size() = static_cast<uint32_t>(hdr->hdr_size());

    if (char *id = hdr->id()) {
        Hasher ctx(boot.flags[SHA256_FLAG] ? HashAlg::SHA256 : HashAlg::SHA1);
        auto feed_block = [&](size_t blk_off, uint32_t sz) {
            ctx.update(ByteSpan(out.data() + blk_off, sz));
            ctx.update(ByteSpan(reinterpret_cast<const uint8_t *>(&sz), sizeof(sz)));
        };
        feed_block(off.kernel, hdr->kernel_size());
        feed_block(off.ramdisk, hdr->ramdisk_size());
        feed_block(off.second, hdr->second_size());
        if (hdr->extra_size()) {
            feed_block(off.extra, hdr->extra_size());
        }
        uint32_t ver = hdr->header_version();
        if (ver == 1 || ver == 2) {
            feed_block(static_cast<size_t>(hdr->recovery_dtbo_offset()), hdr->recovery_dtbo_size());
        }
        if (ver == 2) {
            feed_block(off.dtb, hdr->dtb_size());
        }
        std::memset(id, 0, BOOT_ID_SIZE);
        Bytes digest = ctx.finalize();
        std::memcpy(id, digest.data(), std::min(digest.size(), BOOT_ID_SIZE));
    }

    hdr->print();

    if (boot.flags[AMONET_FLAG]) {
        size_t real_hdr_sz = std::min(hdr->hdr_space() - AMONET_MICROLOADER_SZ, hdr->hdr_size());
        std::memcpy(out.data() + off.header + AMONET_MICROLOADER_SZ, hdr->raw_hdr(), real_hdr_sz);
    } else {
        std::memcpy(out.data() + off.header, hdr->raw_hdr(), hdr->hdr_size());
    }

    if (boot.flags[AVB_FLAG]) {
        if (out.size() < off.vbmeta + bswap64(boot.avb_footer->vbmeta_size) + sizeof(AvbFooter)) {
            out.resize(align_to<size_t>(out.size() + sizeof(AvbFooter), 4096), 0);
        }
        auto *footer = reinterpret_cast<AvbFooter *>(out.data() + out.size() - sizeof(AvbFooter));
        std::memcpy(footer, boot.avb_footer, sizeof(AvbFooter));
        footer->original_image_size = bswap64(orig_img_size);
        footer->vbmeta_offset = bswap64(off.vbmeta - off.header);
        if (patch_vbmeta || check_env("PATCHVBMETAFLAG")) {
            auto *vm = reinterpret_cast<AvbVBMetaImageHeader *>(out.data() + off.vbmeta);
            vm->flags = bswap32(3);
        }
    }

    if (boot.flags[DHTB_FLAG]) {
        auto *d_hdr = reinterpret_cast<dhtb_hdr *>(out.data());
        d_hdr->size = orig_img_size;
        auto h256 = sha256_hash(ByteSpan(out.data() + off.header, orig_img_size));
        std::memcpy(d_hdr->checksum, h256.data(), h256.size());
    } else if (boot.flags[BLOB_FLAG]) {
        auto *b_hdr = reinterpret_cast<blob_hdr *>(out.data());
        b_hdr->size = aosp_img_size;
    }

    if (boot.flags[AVB1_SIGNED_FLAG]) {
        ByteSpan signed_payload(out.data() + off.header, aosp_img_size);
        if (auto sig = sign_avb1_payload(signed_payload, "/boot")) {
            if (off.tail + sig->size() > out.size()) {
                out.resize(off.tail + sig->size(), 0);
            }
            std::memcpy(out.data() + off.tail, sig->data(), sig->size());
        }
    }

    if (boot.flags[CHROMEOS_FLAG]) {
        ByteSpan signed_payload(out.data() + off.header, aosp_img_size);
        auto vblock = sign_chromeos(signed_payload);
        if (!vblock) {
            std::fprintf(stderr, "Failed to sign ChromeOS boot image\n");
            return false;
        }
        std::memcpy(out.data(), vblock->data(), vblock->size());
    }

    return write_file(out_img, out);
}

bool boot_sign_avb1(
    const std::filesystem::path &image,
    const std::string &name,
    const std::optional<std::filesystem::path> &cert,
    const std::optional<std::filesystem::path> &key) {
    BootImg boot(image);
    if (!boot.valid) {
        return false;
    }
    auto sig = sign_avb1_payload(boot.payload, name, cert, key);
    if (!sig) {
        return false;
    }
    size_t toff = boot.tail_off();
    Bytes data = std::move(boot.raw);
    data.resize(std::max(boot.orig_size, toff + sig->size()), 0);
    std::memcpy(data.data() + toff, sig->data(), sig->size());
    if (toff + sig->size() < data.size()) {
        std::memset(data.data() + toff + sig->size(), 0, data.size() - (toff + sig->size()));
    }
    return write_file(image, data);
}

bool boot_sign_chromeos(const std::filesystem::path &image, const std::optional<std::filesystem::path> &out_path) {
    auto kernel = read_file(image);
    if (!kernel) {
        return false;
    }
    auto vblock = sign_chromeos(*kernel);
    if (!vblock) {
        return false;
    }
    Bytes out;
    size_t pad = align_padding<size_t>(kernel->size(), 4096);
    Bytes trailer = chromeos_blob_trailer();
    out.reserve(vblock->size() + kernel->size() + pad + trailer.size());
    out.insert(out.end(), vblock->begin(), vblock->end());
    out.insert(out.end(), kernel->begin(), kernel->end());
    out.resize(out.size() + pad, 0);
    out.insert(out.end(), trailer.begin(), trailer.end());
    return write_file(out_path.value_or(image), out);
}

void boot_cleanup() {
    remove_file(HEADER_FILE);
    remove_file(KERNEL_FILE);
    remove_file(RAMDISK_FILE);
    remove_file(SECOND_FILE);
    remove_file(KER_DTB_FILE);
    remove_file(EXTRA_FILE);
    remove_file(RECV_DTBO_FILE);
    remove_file(DTB_FILE);
    remove_file(BOOTCONFIG_FILE);
    remove_all_paths(VND_RAMDISK_DIR);
}

}

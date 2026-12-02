#include "patcher.hpp"
#include "bootimg.hpp"
#include "common.hpp"
#include "compress.hpp"
#include "cpio.hpp"
#include "crypto.hpp"
#include "dtb.hpp"
#include "patch.hpp"
#include "resource.h"
#include "zip_apk.hpp"

#include <algorithm>
#include <cstdio>
#include <cstring>
#include <sstream>

namespace magisk {

std::optional<TargetArch> parse_arch(std::string_view s) {
    if (s == "auto") return TargetArch::AUTO;
    if (s == "arm64" || s == "arm64-v8a" || s == "aarch64") return TargetArch::ARM64;
    if (s == "arm" || s == "arm32" || s == "armeabi-v7a") return TargetArch::ARM32;
    if (s == "x86_64" || s == "x64" || s == "amd64") return TargetArch::X86_64;
    if (s == "x86" || s == "i686") return TargetArch::X86;
    return std::nullopt;
}

const char *arch_to_abi(TargetArch arch) {
    switch (arch) {
    case TargetArch::ARM64: return "arm64-v8a";
    case TargetArch::ARM32: return "armeabi-v7a";
    case TargetArch::X86_64: return "x86_64";
    case TargetArch::X86: return "x86";
    default: return "arm64-v8a";
    }
}

static std::optional<TargetArch> detect_arch_from_elf(ByteSpan buf) {
    static constexpr uint8_t elf_magic[4] = { 0x7f, 'E', 'L', 'F' };
    if (buf.size() < 20 || !starts_with(buf, elf_magic)) {
        return std::nullopt;
    }
    uint16_t e_machine = 0;
    if (buf[5] == 1) e_machine = read_le16(buf, 18);
    else if (buf[5] == 2) e_machine = read_be16(buf, 18);
    else return std::nullopt;
    switch (e_machine) {
    case 0xb7: return TargetArch::ARM64;
    case 0x28: return TargetArch::ARM32;
    case 0x3e: return TargetArch::X86_64;
    case 0x03: return TargetArch::X86;
    default: return std::nullopt;
    }
}

static std::optional<TargetArch> detect_arch_from_kernel(ByteSpan buf) {
    if (auto a = detect_arch_from_elf(buf)) {
        return a;
    }
    static constexpr uint8_t arm64_magic[4] = { 'A', 'R', 'M', 0x64 };
    if (buf.size() >= 0x3c && std::memcmp(buf.data() + 0x38, arm64_magic, 4) == 0) {
        return TargetArch::ARM64;
    }
    if (buf.size() >= 0x238 && std::memcmp(buf.data() + 0x202, "HdrS", 4) == 0) {
        uint16_t xloadflags = read_le16(buf, 0x236);
        return (xloadflags & 1u) ? TargetArch::X86_64 : TargetArch::X86;
    }
    static constexpr uint8_t zimage_magic[4] = { 0x18, 0x28, 0x6f, 0x01 };
    if (buf.size() >= 0x28 && std::memcmp(buf.data() + 0x24, zimage_magic, 4) == 0) {
        return TargetArch::ARM32;
    }
    if (detect_bcj_filter(buf) == BcjFilter::ARM) {
        return TargetArch::ARM32;
    }
    return std::nullopt;
}

static TargetArch detect_target_arch(const Cpio &cpio) {
    if (file_exists(KERNEL_FILE)) {
        if (auto k = read_file(KERNEL_FILE)) {
            if (auto a = detect_arch_from_kernel(*k)) {
                return *a;
            }
        }
    }
    static constexpr const char *priority_elfs[] = {
        "init",
        "system/bin/init",
        "sbin/recovery",
        "system/bin/recovery"
    };
    for (const char *p : priority_elfs) {
        if (const auto *e = cpio.get(p)) {
            if (auto a = detect_arch_from_elf(e->data)) {
                return *a;
            }
        }
    }
    for (const auto &[_, entry] : cpio.entries()) {
        if ((entry.mode & CPIO_IFMT) == CPIO_IFREG) {
            if (auto a = detect_arch_from_elf(entry.data)) {
                return *a;
            }
        }
    }
    return TargetArch::ARM64;
}

struct MagiskPayloads {
    Bytes magiskinit;
    Bytes magisk;
    Bytes init_ld;
};

static std::optional<MagiskPayloads> load_payloads(TargetArch arch, const std::optional<std::filesystem::path> &apk_path) {
    MagiskPayloads out;
    const char *abi = arch_to_abi(arch);
    if (apk_path) {
        auto mi = extract_zip_entry(*apk_path, std::string("lib/") + abi + "/libmagiskinit.so");
        auto mg = extract_zip_entry(*apk_path, std::string("lib/") + abi + "/libmagisk.so");
        auto il = extract_zip_entry(*apk_path, std::string("lib/") + abi + "/libinit-ld.so");
        if (!mi || !mg || !il) {
            std::fprintf(stderr, "! Failed to extract Magisk binaries for %s from APK\n", abi);
            return std::nullopt;
        }
        out.magiskinit = std::move(*mi);
        out.magisk = std::move(*mg);
        out.init_ld = std::move(*il);
        return out;
    }

    int id_init = IDR_ARM64_MAGISKINIT;
    int id_magisk = IDR_ARM64_MAGISK;
    int id_ld = IDR_ARM64_INIT_LD;
    switch (arch) {
    case TargetArch::ARM64:
        id_init = IDR_ARM64_MAGISKINIT;
        id_magisk = IDR_ARM64_MAGISK;
        id_ld = IDR_ARM64_INIT_LD;
        break;
    case TargetArch::ARM32:
        id_init = IDR_ARM32_MAGISKINIT;
        id_magisk = IDR_ARM32_MAGISK;
        id_ld = IDR_ARM32_INIT_LD;
        break;
    case TargetArch::X86_64:
        id_init = IDR_X86_64_MAGISKINIT;
        id_magisk = IDR_X86_64_MAGISK;
        id_ld = IDR_X86_64_INIT_LD;
        break;
    case TargetArch::X86:
        id_init = IDR_X86_MAGISKINIT;
        id_magisk = IDR_X86_MAGISK;
        id_ld = IDR_X86_INIT_LD;
        break;
    default:
        break;
    }

    auto mi = load_embedded_resource(id_init);
    auto mg = load_embedded_resource(id_magisk);
    auto il = load_embedded_resource(id_ld);
    if (!mi || !mg || !il) {
        std::fprintf(stderr, "! Failed to load embedded Magisk v%s binaries for %s\n", MAGISK_VERSION, abi);
        return std::nullopt;
    }
    out.magiskinit = std::move(*mi);
    out.magisk = std::move(*mg);
    out.init_ld = std::move(*il);
    return out;
}

static std::string grep_prop_from_bytes(ByteSpan data, std::string_view key) {
    std::string text(reinterpret_cast<const char *>(data.data()), data.size());
    std::istringstream iss(text);
    std::string line;
    std::string prefix = std::string(key) + "=";
    while (std::getline(iss, line)) {
        if (!line.empty() && line.back() == '\r') {
            line.pop_back();
        }
        if (line.starts_with(prefix)) {
            return line.substr(prefix.size());
        }
    }
    return {};
}

bool run_boot_patch(const PatchOptions &opts) {
    std::error_code ec;
    auto input_abs = std::filesystem::absolute(opts.input_image, ec);
    if (ec || !file_exists(input_abs)) {
        std::fprintf(stderr, "! %s does not exist!\n", opts.input_image.string().c_str());
        return false;
    }

    std::filesystem::path output_abs;
    if (opts.output_image.empty()) {
        std::string default_name = "magisk_patched-" + std::to_string(MAGISK_VER_CODE) + ".img";
        output_abs = std::filesystem::absolute(input_abs.parent_path() / default_name, ec);
    } else {
        output_abs = std::filesystem::absolute(opts.output_image, ec);
    }

    std::optional<std::filesystem::path> apk_abs;
    if (opts.apk_path) {
        apk_abs = std::filesystem::absolute(*opts.apk_path, ec);
        if (ec || !file_exists(*apk_abs)) {
            std::fprintf(stderr, "! APK does not exist: %s\n", opts.apk_path->string().c_str());
            return false;
        }
    }

    auto input_raw = read_file(input_abs);
    if (!input_raw) {
        std::fprintf(stderr, "! Failed to read %s\n", input_abs.string().c_str());
        return false;
    }

    ScopedWorkDir workdir;
    if (!workdir.valid()) {
        std::fprintf(stderr, "! Failed to create temporary working directory\n");
        return false;
    }

    std::fprintf(stderr, "- Magisk v%s (%d) Boot Image Patcher\n", MAGISK_VERSION, MAGISK_VER_CODE);

    std::filesystem::path work_input = input_abs;
    std::string stock_sha1;
    FileFormat outer_fmt = check_fmt(*input_raw);
    if (fmt_compressed(outer_fmt)) {
        std::fprintf(stderr, "- Detected compressed image [%s], decompressing\n", fmt2name(outer_fmt));
        auto decompressed = decompress_bytes(outer_fmt, *input_raw);
        if (!decompressed || decompressed->empty()) {
            std::fprintf(stderr, "! Unable to decompress input image\n");
            return false;
        }
        stock_sha1 = bytes_to_hex(sha1_hash(*decompressed));
        work_input = workdir.path() / "stock_input.img";
        if (!write_file(work_input, *decompressed)) {
            std::fprintf(stderr, "! Unable to write decompressed image\n");
            return false;
        }
    } else {
        stock_sha1 = bytes_to_hex(sha1_hash(*input_raw));
    }
    input_raw.reset();

    std::fprintf(stderr, "- Unpacking boot image\n");

    bool vendor_boot = false;
    int unpack_rc = boot_unpack(work_input, false, false);
    if (unpack_rc == 3) {
        std::fprintf(stderr, "- Vendor boot image detected\n");
        vendor_boot = true;
    } else if (unpack_rc != 0) {
        std::fprintf(stderr, "! Unable to unpack boot image\n");
        return false;
    }

    std::filesystem::path ramdisk_path;
    static constexpr const char *ramdisk_candidates[] = {
        "ramdisk.cpio",
        "vendor_ramdisk/init_boot.cpio",
        "vendor_ramdisk/ramdisk.cpio"
    };
    for (const char *cand : ramdisk_candidates) {
        if (file_exists(cand)) {
            ramdisk_path = cand;
            break;
        }
    }

    std::fprintf(stderr, "- Checking ramdisk status\n");
    Cpio cpio;
    bool skip_backup = false;
    int status = 0;
    if (!ramdisk_path.empty()) {
        auto loaded = Cpio::load_from_file(ramdisk_path);
        if (!loaded) {
            std::fprintf(stderr, "! Unable to load ramdisk cpio\n");
            return false;
        }
        cpio = std::move(*loaded);
        status = cpio.test();
        skip_backup = false;
    } else {
        ramdisk_path = RAMDISK_FILE;
        status = 0;
        skip_backup = true;
    }

    std::string sha1 = stock_sha1;
    std::string preinit_device = opts.preinit_device;
    Cpio orig_cpio;

    if (status == 0) {
        std::fprintf(stderr, "- Stock boot image detected\n");
        orig_cpio = cpio;
    } else if (status == 1) {
        std::fprintf(stderr, "- Magisk patched boot image detected\n");
        if (const auto *cfg = cpio.get(".backup/.magisk")) {
            std::string prev_sha1 = grep_prop_from_bytes(cfg->data, "SHA1");
            if (!prev_sha1.empty()) {
                sha1 = prev_sha1;
            }
            if (preinit_device.empty()) {
                preinit_device = grep_prop_from_bytes(cfg->data, "PREINITDEVICE");
            }
        }
        if (!cpio.restore()) {
            std::fprintf(stderr, "! Failed to restore ramdisk backup\n");
            return false;
        }
        orig_cpio = cpio;
    } else {
        std::fprintf(stderr, "! Boot image patched by unsupported programs\n");
        std::fprintf(stderr, "! Please restore back to stock boot image\n");
        return false;
    }

    TargetArch resolved_arch = (opts.arch == TargetArch::AUTO) ? detect_target_arch(cpio) : opts.arch;
    std::fprintf(stderr, "- Target architecture: %s\n", arch_to_abi(resolved_arch));

    auto payloads = load_payloads(resolved_arch, apk_abs);
    if (!payloads) {
        return false;
    }

    std::fprintf(stderr, "- Patching ramdisk\n");

    auto magisk_xz = compress_bytes(FileFormat::XZ, payloads->magisk, true);
    auto init_ld_xz = compress_bytes(FileFormat::XZ, payloads->init_ld, true);
    if (!magisk_xz || !init_ld_xz) {
        std::fprintf(stderr, "! Unable to compress Magisk payloads\n");
        return false;
    }

    std::ostringstream cfg;
    cfg << "KEEPVERITY=" << (opts.keep_verity ? "true" : "false") << "\n";
    cfg << "KEEPFORCEENCRYPT=" << (opts.keep_force_encrypt ? "true" : "false") << "\n";
    cfg << "RECOVERYMODE=" << (opts.recovery_mode ? "true" : "false") << "\n";
    cfg << "VENDORBOOT=" << (vendor_boot ? "true" : "false") << "\n";
    if (!preinit_device.empty()) {
        std::fprintf(stderr, "- Pre-init storage partition: %s\n", preinit_device.c_str());
        cfg << "PREINITDEVICE=" << preinit_device << "\n";
    }
    if (!sha1.empty()) {
        cfg << "SHA1=" << sha1 << "\n";
    }
    std::string cfg_str = cfg.str();
    Bytes cfg_bytes(cfg_str.begin(), cfg_str.end());

    if (!cpio.add_bytes(0750u, "init", payloads->magiskinit)) return false;
    cpio.mkdir(0750u, "overlay.d");
    cpio.mkdir(0750u, "overlay.d/sbin");
    if (!cpio.add_bytes(0644u, "overlay.d/sbin/magisk.xz", *magisk_xz)) return false;
    if (!cpio.add_bytes(0644u, "overlay.d/sbin/init-ld.xz", *init_ld_xz)) return false;
    cpio.patch(opts.keep_verity, opts.keep_force_encrypt);
    if (!skip_backup) {
        if (!cpio.backup_from(orig_cpio, false)) {
            std::fprintf(stderr, "! Unable to create ramdisk backup\n");
            return false;
        }
    }
    cpio.mkdir(0000u, ".backup");
    if (!cpio.add_bytes(0000u, ".backup/.magisk", cfg_bytes)) return false;
    if (!cpio.dump(ramdisk_path)) {
        std::fprintf(stderr, "! Unable to dump patched ramdisk\n");
        return false;
    }

    static constexpr const char *dt_files[] = { DTB_FILE, KER_DTB_FILE, EXTRA_FILE };
    for (const char *dt : dt_files) {
        if (file_exists(dt)) {
            if (!dtb_test(dt)) {
                std::fprintf(stderr, "! Boot image %s was patched by old (unsupported) Magisk\n", dt);
                std::fprintf(stderr, "! Please try again with *unpatched* boot image\n");
                return false;
            }
            if (dtb_patch(dt, opts.keep_verity)) {
                std::fprintf(stderr, "- Patch fstab in boot image %s\n", dt);
            }
        }
    }

    if (file_exists(KERNEL_FILE)) {
        bool patched_kernel = false;
        if (hexpatch_file(
                KERNEL_FILE,
                "49010054011440B93FA00F71E9000054010840B93FA00F7189000054001840B91FA00F7188010054",
                "A1020054011440B93FA00F7140020054010840B93FA00F71E0010054001840B91FA00F7181010054")) {
            patched_kernel = true;
        }
        if (hexpatch_file(KERNEL_FILE, "821B8012", "E2FF8F12")) {
            patched_kernel = true;
        }
        if (hexpatch_file(KERNEL_FILE, "70726F63615F636F6E66696700", "70726F63615F6D616769736B00")) {
            patched_kernel = true;
        }
        if (opts.legacy_sar && hexpatch_file(
                KERNEL_FILE,
                "736B69705F696E697472616D667300",
                "77616E745F696E697472616D667300")) {
            patched_kernel = true;
        }
        if (!patched_kernel) {
            remove_file(KERNEL_FILE);
        }
    }

    std::fprintf(stderr, "- Repacking boot image\n");
    std::string out_ext = output_abs.extension().string();
    std::transform(out_ext.begin(), out_ext.end(), out_ext.begin(), [](unsigned char c) {
        return static_cast<char>(std::tolower(c));
    });
    if (out_ext == ".lz4") {
        std::filesystem::path raw_out = workdir.path() / "new-boot.img";
        if (!boot_repack(work_input, raw_out, false, opts.patch_vbmeta)) {
            std::fprintf(stderr, "! Unable to repack boot image\n");
            return false;
        }
        auto raw_bytes = read_file(raw_out);
        if (!raw_bytes) {
            std::fprintf(stderr, "! Unable to read repacked boot image\n");
            return false;
        }
        std::fprintf(stderr, "- Compressing output image [lz4]\n");
        auto comp = compress_bytes(FileFormat::LZ4, *raw_bytes, false);
        if (!comp || !write_file(output_abs, *comp)) {
            std::fprintf(stderr, "! Unable to compress output image\n");
            return false;
        }
    } else {
        if (!boot_repack(work_input, output_abs, false, opts.patch_vbmeta)) {
            std::fprintf(stderr, "! Unable to repack boot image\n");
            return false;
        }
    }

    std::fprintf(stderr, "- Output written to: %s\n", output_abs.string().c_str());
    return true;
}

}

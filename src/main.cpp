#include "bootimg.hpp"
#include "common.hpp"
#include "compress.hpp"
#include "cpio.hpp"
#include "crypto.hpp"
#include "dtb.hpp"
#include "format.hpp"
#include "patch.hpp"
#include "patcher.hpp"

#include <cstdio>
#include <string>
#include <string_view>
#include <vector>

using namespace magisk;

static void print_usage(const char *prog) {
    std::fprintf(stderr,
        "MagiskBoot Windows Patcher (Magisk v%s / %d)\n\n"
        "Usage: %s <action> [args...]\n\n"
        "High-level boot image patching:\n"
        "  patch <boot.img> [options]\n"
        "    -o, --out <file>         Output image path (default: magisk_patched-%d.img)\n"
        "    -a, --arch <abi>         auto | arm64 | arm | x86_64 | x86 (default: auto)\n"
        "    --apk <Magisk.apk>       Use payloads from external Magisk APK\n"
        "    --keep-verity            KEEPVERITY=true (default)\n"
        "    --no-keep-verity         KEEPVERITY=false\n"
        "    --keep-forceencrypt      KEEPFORCEENCRYPT=true (default)\n"
        "    --no-keep-forceencrypt   KEEPFORCEENCRYPT=false\n"
        "    --patch-vbmeta           PATCHVBMETAFLAG=true\n"
        "    --recovery               RECOVERYMODE=true\n"
        "    --legacy-sar             LEGACYSAR=true\n"
        "    --preinit-device <dev>   PREINITDEVICE=<dev>\n\n"
        "Low-level magiskboot actions:\n"
        "  unpack [-n] [-h] <bootimg>\n"
        "  repack [-n] <origbootimg> [outbootimg]\n"
        "  verify <bootimg> [x509.pem]\n"
        "  sign-avb1 <bootimg> [name] [x509.pem pk8]\n"
        "  sign-chromeos <bootimg> [outbootimg]\n"
        "  hexpatch <file> <hexpattern1> <hexpattern2>\n"
        "  cpio <incpio> [commands...]\n"
        "  dtb <file> <print [-f] | patch | test>\n"
        "  split [-n] <file>\n"
        "  sha1 <file>\n"
        "  compress[=format] <infile> [outfile]   (%s)\n"
        "  decompress <infile> [outfile]\n"
        "  cleanup\n"
        "  version\n",
        MAGISK_VERSION, MAGISK_VER_CODE, prog, MAGISK_VER_CODE, supported_formats_str().c_str());
}

static int cmd_patch(int argc, char *argv[]) {
    PatchOptions opts;
    for (int i = 2; i < argc; ++i) {
        std::string_view arg = argv[i];
        if ((arg == "-o" || arg == "--out") && i + 1 < argc) {
            opts.output_image = argv[++i];
        } else if ((arg == "-a" || arg == "--arch") && i + 1 < argc) {
            auto a = parse_arch(argv[++i]);
            if (!a) {
                std::fprintf(stderr, "! Unknown architecture: %s\n", argv[i]);
                return 1;
            }
            opts.arch = *a;
        } else if (arg == "--apk" && i + 1 < argc) {
            opts.apk_path = argv[++i];
        } else if (arg == "--keep-verity") {
            opts.keep_verity = true;
        } else if (arg == "--no-keep-verity") {
            opts.keep_verity = false;
        } else if (arg == "--keep-forceencrypt") {
            opts.keep_force_encrypt = true;
        } else if (arg == "--no-keep-forceencrypt") {
            opts.keep_force_encrypt = false;
        } else if (arg == "--patch-vbmeta") {
            opts.patch_vbmeta = true;
        } else if (arg == "--recovery") {
            opts.recovery_mode = true;
        } else if (arg == "--legacy-sar") {
            opts.legacy_sar = true;
        } else if (arg == "--preinit-device" && i + 1 < argc) {
            opts.preinit_device = argv[++i];
        } else if (arg == "-h" || arg == "--help") {
            print_usage(argv[0]);
            return 0;
        } else if (arg.starts_with("-")) {
            std::fprintf(stderr, "! Unknown option: %.*s\n", static_cast<int>(arg.size()), arg.data());
            return 1;
        } else if (opts.input_image.empty()) {
            opts.input_image = arg;
        } else if (opts.output_image.empty()) {
            opts.output_image = arg;
        } else {
            std::fprintf(stderr, "! Unexpected argument: %.*s\n", static_cast<int>(arg.size()), arg.data());
            return 1;
        }
    }
    if (opts.input_image.empty()) {
        print_usage(argv[0]);
        return 1;
    }
    return run_boot_patch(opts) ? 0 : 1;
}

int main(int argc, char *argv[]) {
    if (argc < 2) {
        print_usage(argc > 0 ? argv[0] : "magiskpatch");
        return 1;
    }

    std::string_view action = argv[1];
    if (action.starts_with("--")) {
        action.remove_prefix(2);
    }

    if (action == "help" || action == "-h") {
        print_usage(argv[0]);
        return 0;
    }
    if (action == "version" || action == "-v") {
        std::printf("Magisk %s (%d)\n", MAGISK_VERSION, MAGISK_VER_CODE);
        return 0;
    }
    if (action == "patch") {
        return cmd_patch(argc, argv);
    }
    if (action == "unpack") {
        bool no_decomp = false;
        bool dump_hdr = false;
        std::string img;
        for (int i = 2; i < argc; ++i) {
            std::string_view a = argv[i];
            if (a == "-n") no_decomp = true;
            else if (a == "-h") dump_hdr = true;
            else if (img.empty()) img = a;
        }
        if (img.empty()) {
            print_usage(argv[0]);
            return 1;
        }
        return boot_unpack(img, no_decomp, dump_hdr);
    }
    if (action == "repack") {
        bool no_comp = false;
        std::string img;
        std::string out = "new-boot.img";
        for (int i = 2; i < argc; ++i) {
            std::string_view a = argv[i];
            if (a == "-n") no_comp = true;
            else if (img.empty()) img = a;
            else out = a;
        }
        if (img.empty()) {
            print_usage(argv[0]);
            return 1;
        }
        return boot_repack(img, out, no_comp, check_env("PATCHVBMETAFLAG")) ? 0 : 1;
    }
    if (action == "verify") {
        if (argc < 3) return 1;
        BootImg boot(argv[2]);
        if (!boot.valid) return 1;
        if (argc >= 4) {
            return boot.verify(std::filesystem::path(argv[3])) ? 0 : 1;
        }
        return boot.flags[AVB1_SIGNED_FLAG] ? 0 : 1;
    }
    if (action == "sign-avb1") {
        if (argc < 3) return 1;
        std::string name = argc >= 4 ? argv[3] : "/boot";
        std::optional<std::filesystem::path> cert;
        std::optional<std::filesystem::path> key;
        if (argc >= 6) {
            cert = argv[4];
            key = argv[5];
        }
        return boot_sign_avb1(argv[2], name, cert, key) ? 0 : 1;
    }
    if (action == "sign-chromeos") {
        if (argc < 3) return 1;
        std::optional<std::filesystem::path> out;
        if (argc >= 4) out = argv[3];
        return boot_sign_chromeos(argv[2], out) ? 0 : 1;
    }
    if (action == "hexpatch") {
        if (argc < 5) return 1;
        return hexpatch_file(argv[2], argv[3], argv[4]) ? 0 : 1;
    }
    if (action == "cpio") {
        if (argc < 3) return 1;
        std::vector<std::string> cmds;
        for (int i = 3; i < argc; ++i) {
            cmds.emplace_back(argv[i]);
        }
        return run_cpio_commands(argv[2], cmds);
    }
    if (action == "dtb") {
        if (argc < 4) return 1;
        std::filesystem::path file = argv[2];
        std::string_view sub = argv[3];
        if (sub == "print") {
            bool fstab_only = (argc >= 5 && std::string_view(argv[4]) == "-f");
            return dtb_print(file, fstab_only) ? 0 : 1;
        }
        if (sub == "test") {
            return dtb_test(file) ? 0 : 1;
        }
        if (sub == "patch") {
            return dtb_patch(file, check_env("KEEPVERITY")) ? 0 : 1;
        }
        return 1;
    }
    if (action == "split") {
        bool no_decomp = false;
        std::string file;
        for (int i = 2; i < argc; ++i) {
            std::string_view a = argv[i];
            if (a == "-n") no_decomp = true;
            else if (file.empty()) file = a;
        }
        if (file.empty()) return 1;
        return boot_split_image_dtb(file, no_decomp);
    }
    if (action == "sha1") {
        if (argc < 3) return 1;
        auto data = read_file(argv[2]);
        if (!data) return 1;
        std::printf("%s\n", bytes_to_hex(sha1_hash(*data)).c_str());
        return 0;
    }
    if (action == "cleanup") {
        std::fprintf(stderr, "Cleaning up...\n");
        boot_cleanup();
        return 0;
    }
    if (action == "compress" || action.starts_with("compress=")) {
        if (argc < 3) return 1;
        std::string_view fmt_str = action.starts_with("compress=") ? action.substr(9) : "gzip";
        auto fmt = name2fmt(fmt_str);
        if (!fmt) {
            std::fprintf(stderr, "Unsupported compression format: %.*s\n", static_cast<int>(fmt_str.size()), fmt_str.data());
            return 1;
        }
        std::optional<std::filesystem::path> out;
        if (argc >= 4) out = argv[3];
        return compress_file(*fmt, argv[2], out) ? 0 : 1;
    }
    if (action == "decompress") {
        if (argc < 3) return 1;
        std::optional<std::filesystem::path> out;
        if (argc >= 4) out = argv[3];
        return decompress_file(argv[2], out) ? 0 : 1;
    }

    print_usage(argv[0]);
    return 1;
}

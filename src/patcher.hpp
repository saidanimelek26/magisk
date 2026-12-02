#pragma once

#include <filesystem>
#include <optional>
#include <string>

namespace magisk {

enum class TargetArch {
    AUTO,
    ARM64,
    ARM32,
    X86_64,
    X86
};

struct PatchOptions {
    std::filesystem::path input_image;
    std::filesystem::path output_image;
    std::optional<std::filesystem::path> apk_path;
    TargetArch arch = TargetArch::AUTO;
    bool keep_verity = true;
    bool keep_force_encrypt = true;
    bool patch_vbmeta = false;
    bool recovery_mode = false;
    bool legacy_sar = false;
    std::string preinit_device;
};

std::optional<TargetArch> parse_arch(std::string_view s);
const char *arch_to_abi(TargetArch arch);
bool run_boot_patch(const PatchOptions &opts);

}

#pragma once

#include "common.hpp"
#include "format.hpp"
#include "zimage.hpp"

#include <bitset>
#include <cstdint>
#include <filesystem>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <vector>

namespace magisk {

inline constexpr const char *HEADER_FILE = "header";
inline constexpr const char *KERNEL_FILE = "kernel";
inline constexpr const char *RAMDISK_FILE = "ramdisk.cpio";
inline constexpr const char *VND_RAMDISK_DIR = "vendor_ramdisk";
inline constexpr const char *SECOND_FILE = "second";
inline constexpr const char *EXTRA_FILE = "extra";
inline constexpr const char *KER_DTB_FILE = "kernel_dtb";
inline constexpr const char *RECV_DTBO_FILE = "recovery_dtbo";
inline constexpr const char *DTB_FILE = "dtb";
inline constexpr const char *BOOTCONFIG_FILE = "bootconfig";

inline constexpr size_t BOOT_MAGIC_SIZE = 8;
inline constexpr size_t BOOT_NAME_SIZE = 16;
inline constexpr size_t BOOT_ID_SIZE = 32;
inline constexpr size_t BOOT_ARGS_SIZE = 512;
inline constexpr size_t BOOT_EXTRA_ARGS_SIZE = 1024;
inline constexpr size_t VENDOR_BOOT_ARGS_SIZE = 2048;
inline constexpr size_t VENDOR_RAMDISK_NAME_SIZE = 32;
inline constexpr size_t VENDOR_RAMDISK_TABLE_ENTRY_BOARD_ID_SIZE = 16;

inline constexpr uint32_t VENDOR_RAMDISK_TYPE_NONE = 0;
inline constexpr uint32_t VENDOR_RAMDISK_TYPE_PLATFORM = 1;
inline constexpr uint32_t VENDOR_RAMDISK_TYPE_RECOVERY = 2;
inline constexpr uint32_t VENDOR_RAMDISK_TYPE_DLKM = 3;

inline constexpr size_t SIGNER_VER02_SZ = 512;
inline constexpr size_t NOOKHD_PRE_HEADER_SZ = 1048576;
inline constexpr size_t ACCLAIM_PRE_HEADER_SZ = 262144;
inline constexpr size_t AMONET_MICROLOADER_SZ = 1024;

#pragma pack(push, 1)

struct mtk_hdr {
    uint32_t magic;
    uint32_t size;
    char name[32];
    char padding[472];
};

struct dhtb_hdr {
    char magic[8];
    uint8_t checksum[40];
    uint32_t size;
    char padding[460];
};

struct blob_hdr {
    char secure_magic[20];
    uint32_t datalen;
    uint32_t signature;
    char magic[16];
    uint32_t hdr_version;
    uint32_t hdr_size;
    uint32_t part_offset;
    uint32_t num_parts;
    uint32_t unknown[7];
    char name[4];
    uint32_t offset;
    uint32_t size;
    uint32_t version;
};

struct AvbFooter {
    uint8_t magic[4];
    uint32_t version_major;
    uint32_t version_minor;
    uint64_t original_image_size;
    uint64_t vbmeta_offset;
    uint64_t vbmeta_size;
    uint8_t reserved[28];
};

struct AvbVBMetaImageHeader {
    uint8_t magic[4];
    uint32_t required_libavb_version_major;
    uint32_t required_libavb_version_minor;
    uint64_t authentication_data_block_size;
    uint64_t auxiliary_data_block_size;
    uint32_t algorithm_type;
    uint64_t hash_offset;
    uint64_t hash_size;
    uint64_t signature_offset;
    uint64_t signature_size;
    uint64_t public_key_offset;
    uint64_t public_key_size;
    uint64_t public_key_metadata_offset;
    uint64_t public_key_metadata_size;
    uint64_t descriptors_offset;
    uint64_t descriptors_size;
    uint64_t rollback_index;
    uint32_t flags;
    uint32_t rollback_index_location;
    uint8_t release_string[48];
    uint8_t reserved[80];
};

struct boot_img_hdr_v0_common {
    char magic[BOOT_MAGIC_SIZE];
    uint32_t kernel_size;
    uint32_t kernel_addr;
    uint32_t ramdisk_size;
    uint32_t ramdisk_addr;
    uint32_t second_size;
    uint32_t second_addr;
};

struct boot_img_hdr_v0 : boot_img_hdr_v0_common {
    uint32_t tags_addr;
    union {
        uint32_t unknown;
        uint32_t page_size;
    };
    union {
        uint32_t header_version;
        uint32_t extra_size;
    };
    uint32_t os_version;
    char name[BOOT_NAME_SIZE];
    char cmdline[BOOT_ARGS_SIZE];
    char id[BOOT_ID_SIZE];
    char extra_cmdline[BOOT_EXTRA_ARGS_SIZE];
};

struct boot_img_hdr_v1 : boot_img_hdr_v0 {
    uint32_t recovery_dtbo_size;
    uint64_t recovery_dtbo_offset;
    uint32_t header_size;
};

struct boot_img_hdr_v2 : boot_img_hdr_v1 {
    uint32_t dtb_size;
    uint64_t dtb_addr;
};

struct boot_img_hdr_pxa : boot_img_hdr_v0_common {
    uint32_t extra_size;
    uint32_t unknown;
    uint32_t tags_addr;
    uint32_t page_size;
    char name[24];
    char cmdline[BOOT_ARGS_SIZE];
    char id[BOOT_ID_SIZE];
    char extra_cmdline[BOOT_EXTRA_ARGS_SIZE];
};

struct boot_img_hdr_v3 {
    uint8_t magic[BOOT_MAGIC_SIZE];
    uint32_t kernel_size;
    uint32_t ramdisk_size;
    uint32_t os_version;
    uint32_t header_size;
    uint32_t reserved[4];
    uint32_t header_version;
    char cmdline[BOOT_ARGS_SIZE + BOOT_EXTRA_ARGS_SIZE];
};

struct boot_img_hdr_v4 : boot_img_hdr_v3 {
    uint32_t signature_size;
};

struct boot_img_hdr_vnd_v3 {
    uint8_t magic[BOOT_MAGIC_SIZE];
    uint32_t header_version;
    uint32_t page_size;
    uint32_t kernel_addr;
    uint32_t ramdisk_addr;
    uint32_t ramdisk_size;
    char cmdline[VENDOR_BOOT_ARGS_SIZE];
    uint32_t tags_addr;
    char name[BOOT_NAME_SIZE];
    uint32_t header_size;
    uint32_t dtb_size;
    uint64_t dtb_addr;
};

struct boot_img_hdr_vnd_v4 : boot_img_hdr_vnd_v3 {
    uint32_t vendor_ramdisk_table_size;
    uint32_t vendor_ramdisk_table_entry_num;
    uint32_t vendor_ramdisk_table_entry_size;
    uint32_t bootconfig_size;
};

struct vendor_ramdisk_table_entry_v4 {
    uint32_t ramdisk_size;
    uint32_t ramdisk_offset;
    uint32_t ramdisk_type;
    char ramdisk_name[VENDOR_RAMDISK_NAME_SIZE];
    uint32_t board_id[VENDOR_RAMDISK_TABLE_ENTRY_BOARD_ID_SIZE];
};

#pragma pack(pop)

static_assert(sizeof(mtk_hdr) == 512);
static_assert(sizeof(dhtb_hdr) == 512);
static_assert(sizeof(AvbFooter) == 64);
static_assert(sizeof(AvbVBMetaImageHeader) == 256);
static_assert(sizeof(vendor_ramdisk_table_entry_v4) == 108);

enum BootFlag {
    MTK_KERNEL,
    MTK_RAMDISK,
    CHROMEOS_FLAG,
    DHTB_FLAG,
    SEANDROID_FLAG,
    SIGNER_VER02_FLAG,
    LG_BUMP_FLAG,
    SHA256_FLAG,
    BLOB_FLAG,
    NOOKHD_FLAG,
    ACCLAIM_FLAG,
    AMONET_FLAG,
    AVB1_SIGNED_FLAG,
    AVB_FLAG,
    ZIMAGE_KERNEL,
    BOOT_FLAGS_MAX
};

struct DynImgHdr {
    virtual ~DynImgHdr() = default;
    virtual bool is_vendor() const = 0;

    virtual uint32_t &kernel_size() { return j32(); }
    virtual uint32_t kernel_size() const { return 0; }
    virtual uint32_t &ramdisk_size() { return j32(); }
    virtual uint32_t ramdisk_size() const { return 0; }
    virtual uint32_t &second_size() { return j32(); }
    virtual uint32_t second_size() const { return 0; }
    virtual uint32_t page_size() const { return 0; }
    virtual uint32_t header_version() const { return 0; }
    virtual uint32_t &extra_size() { return j32(); }
    virtual uint32_t extra_size() const { return 0; }
    virtual uint32_t &os_version() { return j32(); }
    virtual uint32_t os_version() const { return 0; }
    virtual char *name() { return nullptr; }
    virtual const char *name() const { return nullptr; }
    virtual char *cmdline() { return nullptr; }
    virtual const char *cmdline() const { return nullptr; }
    virtual char *id() { return nullptr; }
    virtual const char *id() const { return nullptr; }
    virtual char *extra_cmdline() { return nullptr; }
    virtual const char *extra_cmdline() const { return nullptr; }

    virtual uint32_t &recovery_dtbo_size() { return j32(); }
    virtual uint32_t recovery_dtbo_size() const { return 0; }
    virtual uint64_t &recovery_dtbo_offset() { return j64(); }
    virtual uint64_t recovery_dtbo_offset() const { return 0; }
    virtual uint32_t &header_size() { return j32(); }
    virtual uint32_t header_size() const { return 0; }
    virtual uint32_t &dtb_size() { return j32(); }
    virtual uint32_t dtb_size() const { return 0; }

    virtual uint32_t signature_size() const { return 0; }

    virtual uint32_t vendor_ramdisk_table_size() const { return 0; }
    virtual uint32_t vendor_ramdisk_table_entry_num() const { return 0; }
    virtual uint32_t vendor_ramdisk_table_entry_size() const { return 0; }
    virtual uint32_t &bootconfig_size() { return j32(); }
    virtual uint32_t bootconfig_size() const { return 0; }

    virtual size_t hdr_size() const = 0;
    virtual size_t hdr_space() const { return page_size(); }
    virtual std::unique_ptr<DynImgHdr> clone() const = 0;
    virtual const void *raw_hdr() const = 0;

    void print() const;
    void dump_hdr_file() const;
    void load_hdr_file();

protected:
    static uint32_t &j32() { _j32 = 0; return _j32; }
    static uint64_t &j64() { _j64 = 0; return _j64; }

private:
    inline static uint32_t _j32 = 0;
    inline static uint64_t _j64 = 0;
};

struct BootImg {
    Bytes raw;
    size_t orig_size = 0;
    std::unique_ptr<DynImgHdr> hdr;
    std::bitset<BOOT_FLAGS_MAX> flags;

    FileFormat k_fmt = FileFormat::UNKNOWN;
    FileFormat r_fmt = FileFormat::UNKNOWN;
    FileFormat e_fmt = FileFormat::UNKNOWN;

    ByteSpan payload;
    ByteSpan tail;

    const mtk_hdr *k_hdr = nullptr;
    const mtk_hdr *r_hdr = nullptr;
    std::unique_ptr<ZImage> z_info;

    const AvbFooter *avb_footer = nullptr;
    const AvbVBMetaImageHeader *vbmeta = nullptr;

    const uint8_t *kernel = nullptr;
    const uint8_t *ramdisk = nullptr;
    const uint8_t *second = nullptr;
    const uint8_t *extra = nullptr;
    const uint8_t *recovery_dtbo = nullptr;
    const uint8_t *dtb = nullptr;
    const uint8_t *signature = nullptr;
    const uint8_t *vendor_ramdisk_table = nullptr;
    const uint8_t *bootconfig = nullptr;
    ByteSpan kernel_dtb;

    bool valid = false;

    explicit BootImg(const std::filesystem::path &image_path);
    std::span<const vendor_ramdisk_table_entry_v4> vendor_ramdisk_tbl() const;
    bool verify(const std::optional<std::filesystem::path> &cert_path = std::nullopt) const;
    size_t tail_off() const;

private:
    bool parse_image(const uint8_t *addr, FileFormat type);
    const uint8_t *parse_hdr(const uint8_t *addr, FileFormat type);
};

int boot_unpack(const std::filesystem::path &image, bool skip_decomp = false, bool dump_hdr = false);
bool boot_repack(const std::filesystem::path &src_img, const std::filesystem::path &out_img, bool skip_comp = false, bool patch_vbmeta = false);
int boot_split_image_dtb(const std::filesystem::path &filename, bool skip_decomp = false);
bool boot_sign_avb1(const std::filesystem::path &image, const std::string &name, const std::optional<std::filesystem::path> &cert, const std::optional<std::filesystem::path> &key);
bool boot_sign_chromeos(const std::filesystem::path &image, const std::optional<std::filesystem::path> &out);
void boot_cleanup();

}

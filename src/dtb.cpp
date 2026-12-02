#include "dtb.hpp"
#include "patch.hpp"

#include <algorithm>
#include <cstdio>
#include <cstring>
#include <functional>
#include <string>
#include <vector>

namespace magisk {

static constexpr uint32_t FDT_MAGIC = 0xd00dfeed;
static constexpr uint32_t FDT_BEGIN_NODE = 1;
static constexpr uint32_t FDT_END_NODE = 2;
static constexpr uint32_t FDT_PROP = 3;
static constexpr uint32_t FDT_NOP = 4;
static constexpr uint32_t FDT_END = 9;
static constexpr size_t FDT_HEADER_SIZE = 40;
static constexpr size_t MIN_NON_EMPTY_DTB_SIZE = 0x84;

struct FdtHeaderInfo {
    uint32_t totalsize;
    uint32_t off_dt_struct;
    uint32_t off_dt_strings;
    uint32_t off_mem_rsvmap;
    uint32_t version;
    uint32_t last_comp_version;
    uint32_t size_dt_strings;
    uint32_t size_dt_struct;
};

struct FdtProp {
    std::string name;
    size_t val_offset;
    size_t val_len;
};

struct FdtNode {
    std::string name;
    std::vector<FdtProp> props;
    std::vector<FdtNode> children;
};

static std::optional<FdtHeaderInfo> parse_fdt_header(ByteSpan buf) {
    if (buf.size() < FDT_HEADER_SIZE) {
        return std::nullopt;
    }
    if (read_be32(buf, 0) != FDT_MAGIC) {
        return std::nullopt;
    }
    FdtHeaderInfo h{};
    h.totalsize = read_be32(buf, 4);
    h.off_dt_struct = read_be32(buf, 8);
    h.off_dt_strings = read_be32(buf, 12);
    h.off_mem_rsvmap = read_be32(buf, 16);
    h.version = read_be32(buf, 20);
    h.last_comp_version = read_be32(buf, 24);
    h.size_dt_strings = read_be32(buf, 32);
    h.size_dt_struct = read_be32(buf, 36);
    if (h.totalsize < FDT_HEADER_SIZE || h.totalsize > buf.size()) {
        return std::nullopt;
    }
    if (h.last_comp_version > 17) {
        return std::nullopt;
    }
    if (static_cast<uint64_t>(h.off_dt_struct) + h.size_dt_struct > h.totalsize) {
        return std::nullopt;
    }
    if (static_cast<uint64_t>(h.off_dt_strings) + h.size_dt_strings > h.totalsize) {
        return std::nullopt;
    }
    return h;
}

static std::optional<FdtNode> parse_fdt_tree(ByteSpan dtb, const FdtHeaderInfo &h, size_t base_off) {
    size_t pos = h.off_dt_struct;
    size_t end = static_cast<size_t>(h.off_dt_struct) + h.size_dt_struct;
    size_t str_base = h.off_dt_strings;
    size_t str_end = static_cast<size_t>(h.off_dt_strings) + h.size_dt_strings;

    std::vector<FdtNode> stack;
    std::optional<FdtNode> root;

    while (pos + 4 <= end) {
        uint32_t token = read_be32(dtb, pos);
        pos += 4;
        if (token == FDT_NOP) {
            continue;
        }
        if (token == FDT_END) {
            break;
        }
        if (token == FDT_BEGIN_NODE) {
            size_t name_start = pos;
            while (pos < end && dtb[pos] != 0) {
                ++pos;
            }
            if (pos >= end) {
                return std::nullopt;
            }
            FdtNode node;
            node.name.assign(reinterpret_cast<const char *>(dtb.data() + name_start), pos - name_start);
            pos = align_to<size_t>(pos + 1, 4);
            stack.push_back(std::move(node));
        } else if (token == FDT_END_NODE) {
            if (stack.empty()) {
                return std::nullopt;
            }
            FdtNode finished = std::move(stack.back());
            stack.pop_back();
            if (stack.empty()) {
                root = std::move(finished);
            } else {
                stack.back().children.push_back(std::move(finished));
            }
        } else if (token == FDT_PROP) {
            if (stack.empty() || pos + 8 > end) {
                return std::nullopt;
            }
            uint32_t len = read_be32(dtb, pos);
            uint32_t nameoff = read_be32(dtb, pos + 4);
            pos += 8;
            if (pos + len > end) {
                return std::nullopt;
            }
            if (str_base + nameoff >= str_end) {
                return std::nullopt;
            }
            size_t ns = str_base + nameoff;
            size_t ne = ns;
            while (ne < str_end && dtb[ne] != 0) {
                ++ne;
            }
            FdtProp prop;
            prop.name.assign(reinterpret_cast<const char *>(dtb.data() + ns), ne - ns);
            prop.val_offset = base_off + pos;
            prop.val_len = len;
            stack.back().props.push_back(std::move(prop));
            pos = align_to<size_t>(pos + len, 4);
        } else {
            return std::nullopt;
        }
    }
    return root;
}

std::optional<size_t> find_dtb_offset(ByteSpan buf) {
    static constexpr uint8_t dtb_magic[4] = { 0xd0, 0x0d, 0xfe, 0xed };
    size_t pos = 0;
    while (pos + FDT_HEADER_SIZE <= buf.size()) {
        auto rel = find_bytes(buf.subspan(pos), dtb_magic);
        if (!rel) {
            return std::nullopt;
        }
        size_t curr = pos + *rel;
        auto h = parse_fdt_header(buf.subspan(curr));
        if (!h || h->totalsize <= MIN_NON_EMPTY_DTB_SIZE) {
            pos = curr + 4;
            continue;
        }
        size_t s_pos = h->off_dt_struct;
        size_t s_end = static_cast<size_t>(h->off_dt_struct) + h->size_dt_struct;
        bool has_root = false;
        ByteSpan sub = buf.subspan(curr, h->totalsize);
        while (s_pos + 4 <= s_end) {
            uint32_t tok = read_be32(sub, s_pos);
            if (tok == FDT_NOP) {
                s_pos += 4;
                continue;
            }
            if (tok == FDT_BEGIN_NODE && s_pos + 5 <= s_end && sub[s_pos + 4] == 0) {
                has_root = true;
            }
            break;
        }
        if (!has_root) {
            pos = curr + 4;
            continue;
        }
        return curr;
    }
    return std::nullopt;
}

static const FdtNode *find_node_by_name(const FdtNode &node, std::string_view target) {
    if (node.name == target) {
        return &node;
    }
    for (const auto &c : node.children) {
        if (auto *r = find_node_by_name(c, target)) {
            return r;
        }
    }
    return nullptr;
}

static void walk_nodes(const FdtNode &node, const std::function<void(const FdtNode &)> &fn) {
    fn(node);
    for (const auto &c : node.children) {
        walk_nodes(c, fn);
    }
}

static void print_prefix_node(const std::vector<bool> &depth_set) {
    for (size_t i = 0; i < depth_set.size(); ++i) {
        bool last = (i + 1 == depth_set.size());
        if (depth_set[i]) {
            std::fputs(last ? "|-- " : "|   ", stdout);
        } else {
            std::fputs(last ? "`-- " : "    ", stdout);
        }
    }
}

static void print_prefix_prop(const std::vector<bool> &depth_set) {
    for (size_t i = 0; i < depth_set.size(); ++i) {
        bool last = (i + 1 == depth_set.size());
        if (depth_set[i]) {
            std::fputs(last ? "|  " : "|   ", stdout);
        } else {
            std::fputs(last ? "`- " : "    ", stdout);
        }
    }
}

static void print_fdt_node(ByteSpan file_data, const FdtNode &node, std::vector<bool> &depth_set) {
    print_prefix_node(depth_set);
    size_t depth = depth_set.size();
    depth_set.push_back(true);
    std::printf("%s\n", node.name.c_str());

    for (size_t i = 0; i < node.props.size(); ++i) {
        const auto &prop = node.props[i];
        ByteSpan val = file_data.subspan(prop.val_offset, prop.val_len);
        bool is_str = !(val.size() > 1 && val[0] == 0) &&
                      (val.empty() || val.back() == 0);
        if (is_str) {
            for (uint8_t c : val) {
                if (c != 0 && (c < 32 || c >= 127)) {
                    is_str = false;
                    break;
                }
            }
        }
        if (depth_set[depth] && i + 1 == node.props.size() && node.children.empty()) {
            depth_set[depth] = false;
        }
        print_prefix_prop(depth_set);
        if (is_str) {
            const char *s = val.empty() ? "" : reinterpret_cast<const char *>(val.data());
            std::printf("[%s]: [\"%s\"]\n", prop.name.c_str(), s);
        } else if (val.size() > 32) {
            std::printf("[%s]: <bytes>(%zu)\n", prop.name.c_str(), val.size());
        } else {
            std::printf("[%s]: [", prop.name.c_str());
            for (size_t j = 0; j < val.size(); ++j) {
                if (j > 0) std::fputs(", ", stdout);
                std::printf("%02x", val[j]);
            }
            std::fputs("]\n", stdout);
        }
    }

    for (size_t i = 0; i < node.children.size(); ++i) {
        if (depth_set[depth] && i + 1 == node.children.size()) {
            depth_set[depth] = false;
        }
        print_fdt_node(file_data, node.children[i], depth_set);
    }
    depth_set.pop_back();
}

static bool for_each_dtb(ByteSpan data, const std::function<void(size_t, const FdtNode &)> &cb) {
    size_t pos = 0;
    size_t dtb_num = 0;
    while (pos < data.size()) {
        auto rel = find_dtb_offset(data.subspan(pos));
        if (!rel) {
            break;
        }
        size_t off = pos + *rel;
        auto h = parse_fdt_header(data.subspan(off));
        if (!h) {
            break;
        }
        auto root = parse_fdt_tree(data.subspan(off, h->totalsize), *h, off);
        if (!root) {
            std::fprintf(stderr, "dtb.%04zu is truncated\n", dtb_num);
            break;
        }
        cb(dtb_num, *root);
        ++dtb_num;
        pos = off + h->totalsize;
    }
    return true;
}

bool dtb_print(const std::filesystem::path &file, bool fstab_only) {
    std::fprintf(stderr, "Loading dtbs from [%s]\n", file.string().c_str());
    auto data = read_file(file);
    if (!data) {
        return false;
    }
    for_each_dtb(*data, [&](size_t n, const FdtNode &root) {
        std::vector<bool> depth_set;
        if (fstab_only) {
            if (auto *fstab = find_node_by_name(root, "fstab")) {
                std::fprintf(stderr, "Found fstab in dtb.%04zu\n", n);
                print_fdt_node(*data, *fstab, depth_set);
            }
        } else {
            std::fprintf(stderr, "Printing dtb.%04zu\n", n);
            print_fdt_node(*data, root, depth_set);
        }
    });
    return true;
}

bool dtb_test(const std::filesystem::path &file) {
    std::fprintf(stderr, "Loading dtbs from [%s]\n", file.string().c_str());
    auto data = read_file(file);
    if (!data) {
        return false;
    }
    bool valid = true;
    for_each_dtb(*data, [&](size_t, const FdtNode &root) {
        if (auto *fstab = find_node_by_name(root, "fstab")) {
            for (const auto &child : fstab->children) {
                if (child.name != "system") {
                    continue;
                }
                for (const auto &prop : child.props) {
                    if (prop.name == "mnt_point" && prop.val_len == 13 &&
                        std::memcmp(data->data() + prop.val_offset, "/system_root\0", 13) == 0) {
                        valid = false;
                        break;
                    }
                }
            }
        }
    });
    return valid;
}

bool dtb_patch(const std::filesystem::path &file, bool keep_verity) {
    std::fprintf(stderr, "Loading dtbs from [%s]\n", file.string().c_str());
    auto data = read_file(file);
    if (!data) {
        return false;
    }
    bool patched = false;
    for_each_dtb(*data, [&](size_t n, const FdtNode &root) {
        walk_nodes(root, [&](const FdtNode &node) {
            if (node.name != "chosen") {
                return;
            }
            for (const auto &prop : node.props) {
                if (prop.name != "bootargs") {
                    continue;
                }
                static constexpr char needle[] = "skip_initramfs";
                MutByteSpan val(data->data() + prop.val_offset, prop.val_len);
                size_t p = 0;
                while (p + 14 <= val.size()) {
                    if (std::memcmp(val.data() + p, needle, 14) == 0) {
                        std::memcpy(val.data() + p, "want", 4);
                        std::fprintf(stderr, "Patch [skip_initramfs] -> [want_initramfs] in dtb.%04zu\n", n);
                        patched = true;
                        p += 14;
                    } else {
                        ++p;
                    }
                }
            }
        });
        if (keep_verity) {
            return;
        }
        if (auto *fstab = find_node_by_name(root, "fstab")) {
            for (const auto &child : fstab->children) {
                for (const auto &prop : child.props) {
                    if (prop.name == "fsmgr_flags") {
                        MutByteSpan flags(data->data() + prop.val_offset, prop.val_len);
                        if (patch_verity(flags) != flags.size()) {
                            patched = true;
                        }
                    }
                }
            }
        }
    });
    if (patched) {
        write_file(file, *data);
    }
    return patched;
}

}

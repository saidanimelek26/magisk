#include "zimage.hpp"

#include <algorithm>
#include <cstdio>

namespace magisk {

static bool is_valid_piggy_end(ByteSpan kernel, size_t hdr_sz, size_t candidate_end, size_t got_start) {
    if (candidate_end <= hdr_sz + 4 || candidate_end > kernel.size()) {
        return false;
    }
    if (got_start != 0 && ((candidate_end + 3) & ~size_t(3)) != got_start) {
        return false;
    }
    return true;
}

std::unique_ptr<ZImage> ZImage::parse(ByteSpan zimg) {
    if (zimg.size() < 0x28) {
        return nullptr;
    }
    if (read_le32(zimg, 0x24) != 0x016f2818u) {
        return nullptr;
    }

    uint32_t start = read_le32(zimg, 0x28);
    uint32_t end = read_le32(zimg, 0x2c);
    uint32_t table_magic = read_le32(zimg, 0x34);
    uint32_t table_offset = read_le32(zimg, 0x38);

    std::optional<std::pair<size_t, FileFormat>> piggy_ptr;
    for (size_t curr = 0x28; curr < zimg.size(); curr += 4) {
        FileFormat fmt = check_fmt(zimg.subspan(curr));
        if (fmt_compressed(fmt)) {
            piggy_ptr = { curr, fmt };
            break;
        }
    }
    if (!piggy_ptr) {
        for (size_t curr = 0x28; curr < zimg.size(); ++curr) {
            FileFormat fmt = check_fmt(zimg.subspan(curr));
            if (fmt_compressed(fmt)) {
                piggy_ptr = { curr, fmt };
                break;
            }
        }
    }
    if (!piggy_ptr) {
        std::fprintf(stderr, "! Could not find zImage piggy, keeping raw kernel\n");
        return nullptr;
    }

    size_t piggy_off = piggy_ptr->first;
    FileFormat fmt = piggy_ptr->second;
    ByteSpan head = zimg.subspan(0, piggy_off);

    uint32_t off_lc0 = 0;
    size_t got_start = 0;
    size_t got_end = 0;
    if (head.size() >= 32) {
        for (size_t off = 0x20; off + 32 <= head.size(); off += 4) {
            uint32_t p0 = read_le32(head, off);
            if (p0 == static_cast<uint32_t>(off) + start) {
                uint32_t p1 = read_le32(head, off + 4);
                uint32_t p2 = read_le32(head, off + 8);
                if (p1 >= head.size() && p2 >= p1) {
                    off_lc0 = static_cast<uint32_t>(off);
                    uint32_t lc0_1 = read_le32(head, off + 4);
                    uint32_t lc0_4 = read_le32(head, off + 16);
                    uint32_t lc0_5 = read_le32(head, off + 20);
                    uint32_t lc0_6 = read_le32(head, off + 24);
                    if (lc0_5 <= lc0_6 && lc0_6 <= lc0_1 && lc0_5 > start) {
                        got_start = static_cast<size_t>(lc0_5 - start);
                        got_end = static_cast<size_t>(lc0_6 - start);
                    } else if (lc0_4 <= lc0_5 && lc0_5 <= lc0_1 && lc0_4 > start) {
                        got_start = static_cast<size_t>(lc0_4 - start);
                        got_end = static_cast<size_t>(lc0_5 - start);
                    }
                    break;
                }
            }
        }
    }

    size_t total_zimage_sz = (end > start && static_cast<size_t>(end - start) <= zimg.size())
        ? static_cast<size_t>(end - start)
        : zimg.size();

    size_t piggy_end = zimg.size();
    uint32_t off_table = 0;

    if ((table_magic == 0x45454545u || table_magic == 0x45455358u || table_magic == 0x20425444u) &&
        table_offset > 0 && table_offset < head.size()) {
        size_t tbl_off = table_offset;
        while (tbl_off + 8 <= head.size()) {
            size_t num_words = read_le32(head, tbl_off);
            if (num_words == 0) {
                break;
            }
            uint32_t tag = read_le32(head, tbl_off + 4);
            size_t step = num_words * 4;
            if (tag == 0x5a534c4bu && num_words >= 3 && step <= head.size() - tbl_off) {
                uint32_t piggy_size_addr = read_le32(head, tbl_off + 8);
                size_t candidate_end = static_cast<size_t>(static_cast<uint32_t>(piggy_size_addr - start + 4));
                if (is_valid_piggy_end(zimg, head.size(), candidate_end, got_start)) {
                    piggy_end = candidate_end;
                    off_table = static_cast<uint32_t>(tbl_off + 8);
                    break;
                }
            }
            if (step > head.size() - tbl_off) {
                break;
            }
            tbl_off += step;
        }
    }

    if (piggy_end == zimg.size()) {
        size_t min_piggy_end = total_zimage_sz > 0x200 ? total_zimage_sz - 0x200 : head.size();
        if (got_start >= head.size() && got_end <= total_zimage_sz && got_start <= got_end) {
            size_t limit = std::min(got_end, total_zimage_sz >= 4 ? total_zimage_sz - 4 : size_t(0));
            for (size_t off = got_start; off <= limit; off += 4) {
                size_t val = static_cast<size_t>(static_cast<uint32_t>(read_le32(zimg, off) - start));
                if (val > min_piggy_end && val < total_zimage_sz) {
                    piggy_end = val;
                    break;
                }
            }
        }
        if (piggy_end == zimg.size() && total_zimage_sz > 64) {
            size_t min_tail_end = total_zimage_sz > 0xff ? total_zimage_sz - 0xff : head.size();
            for (size_t i = 1; i <= 16; ++i) {
                if (total_zimage_sz < i * 4) break;
                size_t off = total_zimage_sz - i * 4;
                size_t val = static_cast<size_t>(static_cast<uint32_t>(read_le32(zimg, off) - start));
                if (val > min_tail_end && val < total_zimage_sz) {
                    piggy_end = val;
                    break;
                }
            }
        }
    }

    uint32_t off_inflated_size = 0;
    if (piggy_end != zimg.size() && head.size() >= 4) {
        for (size_t off = 0x20; off + 4 <= head.size(); off += 4) {
            uint32_t val = read_le32(head, off);
            if (static_cast<uint32_t>(off) + val + 4u == static_cast<uint32_t>(piggy_end)) {
                off_inflated_size = static_cast<uint32_t>(off);
                break;
            }
        }
    }

    if (piggy_end == zimg.size() || piggy_end <= head.size()) {
        std::fprintf(stderr, "! Could not find end of zImage piggy, keeping raw kernel\n");
        return nullptr;
    }

    ByteSpan piggy = zimg.subspan(head.size(), piggy_end - head.size());

    uint32_t off_lc1 = 0;
    if (head.size() >= 8) {
        for (size_t off = 0x20; off + 8 <= head.size(); off += 4) {
            uint32_t p1 = read_le32(head, off + 4);
            if (p1 + static_cast<uint32_t>(off) + start == end) {
                off_lc1 = static_cast<uint32_t>(off);
                break;
            }
        }
    }

    ByteSpan tail = zimg.subspan(piggy_end);
    if (piggy.empty() || (fmt != FileFormat::GZIP && piggy.size() < 4)) {
        return nullptr;
    }

    auto z = std::make_unique<ZImage>();
    z->head = head;
    z->piggy = piggy;
    z->tail = tail;
    z->fmt = fmt;
    z->off_inflated_size = off_inflated_size;
    z->off_lc0 = off_lc0;
    z->off_lc1 = off_lc1;
    z->off_table = off_table;
    return z;
}

Bytes ZImage::new_head(size_t payload_sz) const {
    Bytes head_stub(head.begin(), head.end());
    if (head_stub.empty() || payload_sz == 0 || payload_sz == piggy.size()) {
        return head_stub;
    }

    uint32_t start = read_le32(head, 0x28);
    uint32_t orig_piggy_end = static_cast<uint32_t>(head.size()) + static_cast<uint32_t>(piggy.size()) + start;
    uint32_t orig_got_start = (orig_piggy_end + 3u) & ~3u;
    uint32_t new_piggy_end = static_cast<uint32_t>(head.size()) + static_cast<uint32_t>(payload_sz) + start;
    uint32_t new_got_start = (new_piggy_end + 3u) & ~3u;
    uint32_t delta_got = new_got_start - orig_got_start;

    write_le32(head_stub, 0x2c, read_le32(head_stub, 0x2c) + delta_got);

    if (off_inflated_size != 0) {
        write_le32(head_stub, off_inflated_size, read_le32(head_stub, off_inflated_size) + delta_got);
    }

    if (off_lc0 != 0) {
        for (size_t i = 1; i < 8; ++i) {
            size_t entry_off = static_cast<size_t>(off_lc0) + i * 4;
            uint32_t val = read_le32(head_stub, entry_off);
            if (val == orig_piggy_end - 4u) {
                write_le32(head_stub, entry_off, new_piggy_end - 4u);
            } else if (val >= static_cast<uint32_t>(head.size()) + start) {
                write_le32(head_stub, entry_off, val + delta_got);
            }
        }
    }

    if (off_lc1 != 0) {
        write_le32(head_stub, off_lc1, read_le32(head_stub, off_lc1) + delta_got);
        write_le32(head_stub, off_lc1 + 4, read_le32(head_stub, off_lc1 + 4) + delta_got);
    }

    if (off_table != 0) {
        write_le32(head_stub, off_table, read_le32(head_stub, off_table) + delta_got);
    }

    uint32_t got_start = 0;
    uint32_t got_end = 0;
    if (off_lc0 != 0) {
        size_t off = off_lc0;
        uint32_t lc0_1 = read_le32(head, off + 4);
        uint32_t lc0_4 = read_le32(head, off + 16);
        uint32_t lc0_5 = read_le32(head, off + 20);
        uint32_t lc0_6 = read_le32(head, off + 24);
        if (lc0_5 <= lc0_6 && lc0_6 <= lc0_1 && lc0_5 > start) {
            got_start = lc0_5;
            got_end = lc0_6;
        } else if (lc0_4 <= lc0_5 && lc0_5 <= lc0_1 && lc0_4 > start) {
            got_start = lc0_4;
            got_end = lc0_5;
        }
    }

    if (got_start != 0 && got_end != 0 && head_stub.size() >= 4) {
        for (size_t off = 0; off + 4 <= head_stub.size(); off += 4) {
            uint32_t insn = read_le32(head_stub, off);
            if ((insn & 0x0fe00000u) == 0x00800000u && ((insn >> 16) & 0xfu) == 0xfu) {
                uint32_t rm = insn & 0xfu;
                size_t lookback = off > 128 ? off - 128 : 0;
                for (size_t prev_off = lookback; prev_off < off; prev_off += 4) {
                    uint32_t prev_insn = read_le32(head_stub, prev_off);
                    if ((prev_insn & 0x0f7f0000u) == 0x051f0000u) {
                        uint32_t rt = (prev_insn >> 12) & 0xfu;
                        if (rt == rm) {
                            bool u = ((prev_insn >> 23) & 1u) != 0;
                            size_t imm = prev_insn & 0xfffu;
                            bool valid = true;
                            size_t lit_addr = 0;
                            if (u) {
                                lit_addr = prev_off + 8 + imm;
                            } else if (prev_off + 8 >= imm) {
                                lit_addr = prev_off + 8 - imm;
                            } else {
                                valid = false;
                            }
                            if (valid && lit_addr + 4 <= head_stub.size()) {
                                uint32_t val = read_le32(head_stub, lit_addr);
                                uint32_t target = static_cast<uint32_t>(off) + 8u + val + start;
                                uint32_t lo = got_start > 0x20u ? got_start - 0x20u : 0u;
                                uint32_t hi = got_end + 0x20u;
                                if (target >= lo && target <= hi) {
                                    write_le32(head_stub, lit_addr, val + delta_got);
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    return head_stub;
}

Bytes ZImage::new_tail(size_t payload_sz) const {
    if (tail.empty() || payload_sz == 0 || payload_sz == piggy.size()) {
        return Bytes(tail.begin(), tail.end());
    }

    uint32_t start = read_le32(head, 0x28);
    uint32_t orig_piggy_end = static_cast<uint32_t>(head.size()) + static_cast<uint32_t>(piggy.size()) + start;
    uint32_t orig_got_start = (orig_piggy_end + 3u) & ~3u;
    size_t orig_pad_sz = static_cast<size_t>(orig_got_start - orig_piggy_end);

    uint32_t new_piggy_end = static_cast<uint32_t>(head.size()) + static_cast<uint32_t>(payload_sz) + start;
    uint32_t new_got_start = (new_piggy_end + 3u) & ~3u;
    size_t new_pad_sz = static_cast<size_t>(new_got_start - new_piggy_end);
    uint32_t delta_got = new_got_start - orig_got_start;

    Bytes result(new_pad_sz, 0);
    if (orig_pad_sz < tail.size()) {
        result.insert(result.end(), tail.begin() + static_cast<ptrdiff_t>(orig_pad_sz), tail.end());
    }

    if (off_lc0 != 0 && result.size() >= new_pad_sz + 4) {
        uint32_t threshold = orig_got_start >= 4u ? orig_got_start - 4u : 0u;
        for (size_t i = new_pad_sz; i + 4 <= result.size(); i += 4) {
            uint32_t val = read_le32(result, i);
            if (val == orig_piggy_end) {
                write_le32(result, i, new_piggy_end);
            } else if (val >= threshold) {
                write_le32(result, i, val + delta_got);
            }
        }
    }

    return result;
}

}

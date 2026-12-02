#pragma once

#include "common.hpp"
#include "format.hpp"

#include <memory>

namespace magisk {

struct ZImage {
    ByteSpan head;
    ByteSpan piggy;
    ByteSpan tail;
    FileFormat fmt = FileFormat::UNKNOWN;
    uint32_t off_inflated_size = 0;
    uint32_t off_lc0 = 0;
    uint32_t off_lc1 = 0;
    uint32_t off_table = 0;

    static std::unique_ptr<ZImage> parse(ByteSpan zimg);
    Bytes new_head(size_t payload_sz) const;
    Bytes new_tail(size_t payload_sz) const;
};

}

#include "compress.hpp"

#include <bzlib.h>
#include <lz4.h>
#include <lz4frame.h>
#include <lz4hc.h>
#include <lzma.h>
#include <zlib.h>

#include <algorithm>
#include <cstdio>
#include <cstring>

namespace magisk {

static constexpr size_t LZ4_LEGACY_BLOCK_SIZE = 0x800000;
static constexpr uint32_t LZ4_LEGACY_MAGIC = 0x184c2102u;

static std::optional<Bytes> compress_gzip(ByteSpan in) {
    z_stream zs{};
    if (deflateInit2(&zs, Z_BEST_COMPRESSION, Z_DEFLATED, 15 + 16, 8, Z_DEFAULT_STRATEGY) != Z_OK) {
        return std::nullopt;
    }
    Bytes out;
    out.resize(deflateBound(&zs, static_cast<uLong>(in.size())) + 64);
    zs.next_in = const_cast<Bytef *>(in.data());
    zs.avail_in = static_cast<uInt>(in.size());
    size_t pos = 0;
    int ret = Z_OK;
    while (ret == Z_OK) {
        if (pos == out.size()) {
            out.resize(out.size() * 2 + 4096);
        }
        zs.next_out = out.data() + pos;
        zs.avail_out = static_cast<uInt>(std::min<size_t>(out.size() - pos, 0x40000000u));
        size_t before = zs.total_out;
        ret = deflate(&zs, Z_FINISH);
        pos += zs.total_out - before;
    }
    deflateEnd(&zs);
    if (ret != Z_STREAM_END) {
        return std::nullopt;
    }
    out.resize(pos);
    return out;
}

static std::optional<Bytes> decompress_gzip(ByteSpan in) {
    z_stream zs{};
    if (inflateInit2(&zs, 15 + 32) != Z_OK) {
        return std::nullopt;
    }
    Bytes out;
    Bytes chunk(65536);
    size_t in_off = 0;
    while (in_off < in.size()) {
        zs.next_in = const_cast<Bytef *>(in.data() + in_off);
        zs.avail_in = static_cast<uInt>(std::min<size_t>(in.size() - in_off, 0x40000000u));
        uInt start_avail = zs.avail_in;
        int ret = Z_OK;
        while (ret == Z_OK) {
            zs.next_out = chunk.data();
            zs.avail_out = static_cast<uInt>(chunk.size());
            ret = inflate(&zs, Z_NO_FLUSH);
            size_t produced = chunk.size() - zs.avail_out;
            if (produced > 0) {
                out.insert(out.end(), chunk.begin(), chunk.begin() + static_cast<ptrdiff_t>(produced));
            }
            if (ret == Z_BUF_ERROR && zs.avail_in == 0) {
                ret = Z_OK;
                break;
            }
        }
        in_off += static_cast<size_t>(start_avail - zs.avail_in);
        if (ret == Z_STREAM_END) {
            if (in_off + 2 <= in.size() && in[in_off] == 0x1f && in[in_off + 1] == 0x8b) {
                if (inflateReset(&zs) != Z_OK) {
                    inflateEnd(&zs);
                    return std::nullopt;
                }
                continue;
            }
            break;
        }
        if (ret != Z_OK) {
            inflateEnd(&zs);
            return std::nullopt;
        }
    }
    inflateEnd(&zs);
    return out;
}

static std::optional<Bytes> run_lzma_stream(lzma_stream &strm, ByteSpan in) {
    Bytes out;
    Bytes chunk(65536);
    strm.next_in = in.data();
    strm.avail_in = in.size();
    lzma_ret ret = LZMA_OK;
    while (ret == LZMA_OK) {
        strm.next_out = chunk.data();
        strm.avail_out = chunk.size();
        ret = lzma_code(&strm, LZMA_FINISH);
        size_t produced = chunk.size() - strm.avail_out;
        if (produced > 0) {
            out.insert(out.end(), chunk.begin(), chunk.begin() + static_cast<ptrdiff_t>(produced));
        }
    }
    if (ret != LZMA_STREAM_END) {
        return std::nullopt;
    }
    return out;
}

static std::optional<Bytes> compress_xz(ByteSpan in, bool enable_bcj) {
    lzma_options_lzma opt{};
    if (lzma_lzma_preset(&opt, 6)) {
        return std::nullopt;
    }
    lzma_filter filters[3]{};
    size_t idx = 0;
    if (enable_bcj) {
        BcjFilter bcj = detect_bcj_filter(in);
        lzma_vli bcj_id = LZMA_VLI_UNKNOWN;
        switch (bcj) {
        case BcjFilter::X86: bcj_id = LZMA_FILTER_X86; break;
        case BcjFilter::ARM: bcj_id = LZMA_FILTER_ARM; break;
        case BcjFilter::ARMTHUMB: bcj_id = LZMA_FILTER_ARMTHUMB; break;
        case BcjFilter::ARM64: bcj_id = LZMA_FILTER_ARM64; break;
        case BcjFilter::RISCV: bcj_id = LZMA_FILTER_RISCV; break;
        default: break;
        }
        if (bcj_id != LZMA_VLI_UNKNOWN) {
            filters[idx++] = { bcj_id, nullptr };
        }
    }
    filters[idx++] = { LZMA_FILTER_LZMA2, &opt };
    filters[idx] = { LZMA_VLI_UNKNOWN, nullptr };

    lzma_stream strm = LZMA_STREAM_INIT;
    if (lzma_stream_encoder(&strm, filters, LZMA_CHECK_CRC32) != LZMA_OK) {
        return std::nullopt;
    }
    auto res = run_lzma_stream(strm, in);
    lzma_end(&strm);
    return res;
}

static std::optional<Bytes> decompress_xz(ByteSpan in) {
    lzma_stream strm = LZMA_STREAM_INIT;
    if (lzma_stream_decoder(&strm, UINT64_MAX, LZMA_CONCATENATED) != LZMA_OK) {
        return std::nullopt;
    }
    auto res = run_lzma_stream(strm, in);
    lzma_end(&strm);
    return res;
}

static std::optional<Bytes> compress_lzma(ByteSpan in) {
    lzma_options_lzma opt{};
    if (lzma_lzma_preset(&opt, 6)) {
        return std::nullopt;
    }
    lzma_stream strm = LZMA_STREAM_INIT;
    if (lzma_alone_encoder(&strm, &opt) != LZMA_OK) {
        return std::nullopt;
    }
    auto res = run_lzma_stream(strm, in);
    lzma_end(&strm);
    return res;
}

static std::optional<Bytes> decompress_lzma(ByteSpan in) {
    lzma_stream strm = LZMA_STREAM_INIT;
    if (lzma_alone_decoder(&strm, UINT64_MAX) != LZMA_OK) {
        return std::nullopt;
    }
    auto res = run_lzma_stream(strm, in);
    lzma_end(&strm);
    return res;
}

static std::optional<Bytes> compress_bzip2(ByteSpan in) {
    bz_stream bz{};
    if (BZ2_bzCompressInit(&bz, 9, 0, 0) != BZ_OK) {
        return std::nullopt;
    }
    Bytes out;
    Bytes chunk(65536);
    size_t in_off = 0;
    int ret = BZ_RUN_OK;
    while (in_off < in.size()) {
        bz.next_in = reinterpret_cast<char *>(const_cast<uint8_t *>(in.data() + in_off));
        unsigned int take = static_cast<unsigned int>(std::min<size_t>(in.size() - in_off, 0x40000000u));
        bz.avail_in = take;
        while (bz.avail_in > 0) {
            bz.next_out = reinterpret_cast<char *>(chunk.data());
            bz.avail_out = static_cast<unsigned int>(chunk.size());
            ret = BZ2_bzCompress(&bz, BZ_RUN);
            if (ret != BZ_RUN_OK) {
                BZ2_bzCompressEnd(&bz);
                return std::nullopt;
            }
            size_t produced = chunk.size() - bz.avail_out;
            out.insert(out.end(), chunk.begin(), chunk.begin() + static_cast<ptrdiff_t>(produced));
        }
        in_off += take;
    }
    ret = BZ_FINISH_OK;
    while (ret == BZ_FINISH_OK) {
        bz.next_out = reinterpret_cast<char *>(chunk.data());
        bz.avail_out = static_cast<unsigned int>(chunk.size());
        ret = BZ2_bzCompress(&bz, BZ_FINISH);
        size_t produced = chunk.size() - bz.avail_out;
        out.insert(out.end(), chunk.begin(), chunk.begin() + static_cast<ptrdiff_t>(produced));
    }
    BZ2_bzCompressEnd(&bz);
    if (ret != BZ_STREAM_END) {
        return std::nullopt;
    }
    return out;
}

static std::optional<Bytes> decompress_bzip2(ByteSpan in) {
    Bytes out;
    Bytes chunk(65536);
    size_t in_off = 0;
    while (in_off < in.size()) {
        bz_stream bz{};
        if (BZ2_bzDecompressInit(&bz, 0, 0) != BZ_OK) {
            return std::nullopt;
        }
        int ret = BZ_OK;
        while (ret == BZ_OK && in_off <= in.size()) {
            unsigned int take = static_cast<unsigned int>(std::min<size_t>(in.size() - in_off, 0x40000000u));
            bz.next_in = reinterpret_cast<char *>(const_cast<uint8_t *>(in.data() + in_off));
            bz.avail_in = take;
            while (ret == BZ_OK) {
                bz.next_out = reinterpret_cast<char *>(chunk.data());
                bz.avail_out = static_cast<unsigned int>(chunk.size());
                ret = BZ2_bzDecompress(&bz);
                size_t produced = chunk.size() - bz.avail_out;
                if (produced > 0) {
                    out.insert(out.end(), chunk.begin(), chunk.begin() + static_cast<ptrdiff_t>(produced));
                }
                if (bz.avail_in == 0 && ret == BZ_OK) {
                    break;
                }
            }
            in_off += static_cast<size_t>(take - bz.avail_in);
            if (in_off >= in.size() && ret == BZ_OK) {
                break;
            }
        }
        BZ2_bzDecompressEnd(&bz);
        if (ret != BZ_STREAM_END) {
            return std::nullopt;
        }
        if (in_off + 3 > in.size() || !starts_with_str(in.subspan(in_off), "BZh")) {
            break;
        }
    }
    return out;
}

static std::optional<Bytes> compress_lz4_frame(ByteSpan in) {
    LZ4F_preferences_t prefs{};
    prefs.frameInfo.blockSizeID = LZ4F_max4MB;
    prefs.frameInfo.blockMode = LZ4F_blockIndependent;
    prefs.frameInfo.contentChecksumFlag = LZ4F_contentChecksumEnabled;
    prefs.frameInfo.blockChecksumFlag = LZ4F_blockChecksumEnabled;
    prefs.compressionLevel = 9;
    prefs.autoFlush = 1;
    size_t bound = LZ4F_compressFrameBound(in.size(), &prefs);
    Bytes out(bound);
    size_t written = LZ4F_compressFrame(out.data(), out.size(), in.data(), in.size(), &prefs);
    if (LZ4F_isError(written)) {
        return std::nullopt;
    }
    out.resize(written);
    return out;
}

static std::optional<Bytes> decompress_lz4_frame(ByteSpan in) {
    LZ4F_dctx *dctx = nullptr;
    if (LZ4F_isError(LZ4F_createDecompressionContext(&dctx, LZ4F_VERSION))) {
        return std::nullopt;
    }
    Bytes out;
    Bytes chunk(65536);
    size_t in_off = 0;
    while (in_off < in.size()) {
        size_t src_sz = in.size() - in_off;
        size_t dst_sz = chunk.size();
        size_t hint = LZ4F_decompress(dctx, chunk.data(), &dst_sz, in.data() + in_off, &src_sz, nullptr);
        if (LZ4F_isError(hint)) {
            LZ4F_freeDecompressionContext(dctx);
            return std::nullopt;
        }
        if (dst_sz > 0) {
            out.insert(out.end(), chunk.begin(), chunk.begin() + static_cast<ptrdiff_t>(dst_sz));
        }
        in_off += src_sz;
        if (src_sz == 0 && dst_sz == 0) {
            break;
        }
    }
    LZ4F_freeDecompressionContext(dctx);
    return out;
}

static std::optional<Bytes> compress_lz4_legacy(ByteSpan in, bool is_lg) {
    Bytes out;
    int bound = LZ4_compressBound(static_cast<int>(LZ4_LEGACY_BLOCK_SIZE));
    Bytes block_buf(static_cast<size_t>(bound));
    auto append_u32 = [&](uint32_t v) {
        size_t off = out.size();
        out.resize(off + 4);
        write_le32(out, off, v);
    };
    append_u32(LZ4_LEGACY_MAGIC);
    size_t pos = 0;
    while (pos < in.size()) {
        size_t chunk_sz = std::min<size_t>(in.size() - pos, LZ4_LEGACY_BLOCK_SIZE);
        int comp_sz = LZ4_compress_HC(
            reinterpret_cast<const char *>(in.data() + pos),
            reinterpret_cast<char *>(block_buf.data()),
            static_cast<int>(chunk_sz),
            bound,
            LZ4HC_CLEVEL_MAX);
        if (comp_sz <= 0) {
            return std::nullopt;
        }
        append_u32(static_cast<uint32_t>(comp_sz));
        out.insert(out.end(), block_buf.begin(), block_buf.begin() + comp_sz);
        pos += chunk_sz;
    }
    if (is_lg) {
        append_u32(static_cast<uint32_t>(in.size()));
    }
    return out;
}

static std::optional<Bytes> decompress_lz4_legacy(ByteSpan in) {
    Bytes out;
    Bytes dec_buf(LZ4_LEGACY_BLOCK_SIZE);
    size_t max_comp = static_cast<size_t>(LZ4_compressBound(static_cast<int>(LZ4_LEGACY_BLOCK_SIZE)));
    size_t pos = 0;
    while (pos + 4 <= in.size()) {
        uint32_t block_sz = read_le32(in, pos);
        pos += 4;
        if (block_sz == LZ4_LEGACY_MAGIC) {
            if (pos + 4 > in.size()) {
                break;
            }
            block_sz = read_le32(in, pos);
            pos += 4;
        }
        if (block_sz == 0 || block_sz > max_comp || pos + block_sz > in.size()) {
            break;
        }
        int dec_sz = LZ4_decompress_safe(
            reinterpret_cast<const char *>(in.data() + pos),
            reinterpret_cast<char *>(dec_buf.data()),
            static_cast<int>(block_sz),
            static_cast<int>(LZ4_LEGACY_BLOCK_SIZE));
        if (dec_sz < 0) {
            return std::nullopt;
        }
        out.insert(out.end(), dec_buf.begin(), dec_buf.begin() + dec_sz);
        pos += block_sz;
    }
    return out;
}

std::optional<Bytes> compress_bytes(FileFormat format, ByteSpan in, bool enable_bcj) {
    switch (format) {
    case FileFormat::GZIP: return compress_gzip(in);
    case FileFormat::XZ: return compress_xz(in, enable_bcj);
    case FileFormat::LZMA: return compress_lzma(in);
    case FileFormat::BZIP2: return compress_bzip2(in);
    case FileFormat::LZ4: return compress_lz4_frame(in);
    case FileFormat::LZ4_LEGACY: return compress_lz4_legacy(in, false);
    case FileFormat::LZ4_LG: return compress_lz4_legacy(in, true);
    default: return std::nullopt;
    }
}

std::optional<Bytes> decompress_bytes(FileFormat format, ByteSpan in) {
    switch (format) {
    case FileFormat::GZIP: return decompress_gzip(in);
    case FileFormat::XZ: return decompress_xz(in);
    case FileFormat::LZMA: return decompress_lzma(in);
    case FileFormat::BZIP2: return decompress_bzip2(in);
    case FileFormat::LZ4: return decompress_lz4_frame(in);
    case FileFormat::LZ4_LEGACY:
    case FileFormat::LZ4_LG: return decompress_lz4_legacy(in);
    default: return std::nullopt;
    }
}

bool compress_file(FileFormat format, const std::filesystem::path &infile, const std::optional<std::filesystem::path> &outfile) {
    auto data = read_file(infile);
    if (!data) {
        std::fprintf(stderr, "Cannot open input file: %s\n", infile.string().c_str());
        return false;
    }
    auto comp = compress_bytes(format, *data, true);
    if (!comp) {
        std::fprintf(stderr, "Compression failed\n");
        return false;
    }
    std::filesystem::path target;
    bool remove_in = false;
    if (outfile) {
        target = *outfile;
    } else {
        target = infile.string() + "." + fmt_ext(format);
        std::fprintf(stderr, "Compressing to [%s]\n", target.string().c_str());
        remove_in = true;
    }
    if (!write_file(target, *comp)) {
        return false;
    }
    if (remove_in) {
        remove_file(infile);
    }
    return true;
}

bool decompress_file(const std::filesystem::path &infile, const std::optional<std::filesystem::path> &outfile) {
    auto data = read_file(infile);
    if (!data) {
        std::fprintf(stderr, "Cannot open input file: %s\n", infile.string().c_str());
        return false;
    }
    FileFormat fmt = check_fmt(*data);
    std::fprintf(stderr, "Detected format: %s\n", fmt2name(fmt));
    if (!fmt_compressed(fmt)) {
        std::fprintf(stderr, "Input file is not a supported type!\n");
        return false;
    }
    std::filesystem::path target;
    bool remove_in = false;
    if (outfile) {
        target = *outfile;
    } else {
        std::string s = infile.string();
        std::string ext = std::string(".") + fmt_ext(fmt);
        if (s.size() <= ext.size() || s.substr(s.size() - ext.size()) != ext) {
            std::fprintf(stderr, "Input file is not a supported type!\n");
            return false;
        }
        target = s.substr(0, s.size() - ext.size());
        std::fprintf(stderr, "Decompressing to [%s]\n", target.string().c_str());
        remove_in = true;
    }
    auto dec = decompress_bytes(fmt, *data);
    if (!dec) {
        std::fprintf(stderr, "Decompression failed\n");
        return false;
    }
    if (!write_file(target, *dec)) {
        return false;
    }
    if (remove_in) {
        remove_file(infile);
    }
    return true;
}

}

#pragma once

#include "common.hpp"

#include <array>
#include <filesystem>
#include <optional>
#include <string_view>

namespace magisk {

enum class HashAlg {
    SHA1,
    SHA256,
    SHA384,
    SHA512
};

class Hasher {
public:
    explicit Hasher(HashAlg alg);
    ~Hasher();
    Hasher(const Hasher &) = delete;
    Hasher &operator=(const Hasher &) = delete;

    bool valid() const;
    void update(ByteSpan data);
    Bytes finalize();
    size_t output_size() const;

private:
    void *alg_ = nullptr;
    void *hash_ = nullptr;
    size_t digest_len_ = 0;
};

std::array<uint8_t, 20> sha1_hash(ByteSpan data);
std::array<uint8_t, 32> sha256_hash(ByteSpan data);

bool verify_avb1_signature(ByteSpan payload, ByteSpan tail, const std::optional<std::filesystem::path> &cert_path = std::nullopt);
std::optional<Bytes> sign_avb1_payload(
    ByteSpan payload,
    std::string_view target_name = "/boot",
    const std::optional<std::filesystem::path> &cert_path = std::nullopt,
    const std::optional<std::filesystem::path> &key_path = std::nullopt);

size_t chromeos_vblock_size();
Bytes chromeos_blob_trailer();
std::optional<Bytes> sign_chromeos(ByteSpan kernel);

}

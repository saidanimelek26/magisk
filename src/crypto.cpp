#include "crypto.hpp"
#include "resource.h"

#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <bcrypt.h>
#include <wincrypt.h>

#include <algorithm>
#include <cstddef>
#include <cstring>

namespace magisk {

static const wchar_t *bcrypt_alg_name(HashAlg alg) {
    switch (alg) {
    case HashAlg::SHA1: return BCRYPT_SHA1_ALGORITHM;
    case HashAlg::SHA256: return BCRYPT_SHA256_ALGORITHM;
    case HashAlg::SHA384: return BCRYPT_SHA384_ALGORITHM;
    case HashAlg::SHA512: return BCRYPT_SHA512_ALGORITHM;
    }
    return BCRYPT_SHA256_ALGORITHM;
}

Hasher::Hasher(HashAlg alg) {
    BCRYPT_ALG_HANDLE hAlg = nullptr;
    if (!BCRYPT_SUCCESS(BCryptOpenAlgorithmProvider(&hAlg, bcrypt_alg_name(alg), nullptr, 0))) {
        return;
    }
    DWORD hash_len = 0;
    DWORD cb = 0;
    if (!BCRYPT_SUCCESS(BCryptGetProperty(hAlg, BCRYPT_HASH_LENGTH, reinterpret_cast<PUCHAR>(&hash_len), sizeof(hash_len), &cb, 0))) {
        BCryptCloseAlgorithmProvider(hAlg, 0);
        return;
    }
    BCRYPT_HASH_HANDLE hHash = nullptr;
    if (!BCRYPT_SUCCESS(BCryptCreateHash(hAlg, &hHash, nullptr, 0, nullptr, 0, 0))) {
        BCryptCloseAlgorithmProvider(hAlg, 0);
        return;
    }
    alg_ = hAlg;
    hash_ = hHash;
    digest_len_ = hash_len;
}

Hasher::~Hasher() {
    if (hash_) {
        BCryptDestroyHash(static_cast<BCRYPT_HASH_HANDLE>(hash_));
    }
    if (alg_) {
        BCryptCloseAlgorithmProvider(static_cast<BCRYPT_ALG_HANDLE>(alg_), 0);
    }
}

bool Hasher::valid() const {
    return alg_ != nullptr && hash_ != nullptr;
}

void Hasher::update(ByteSpan data) {
    if (!valid() || data.empty()) {
        return;
    }
    BCryptHashData(
        static_cast<BCRYPT_HASH_HANDLE>(hash_),
        const_cast<PUCHAR>(data.data()),
        static_cast<ULONG>(data.size()),
        0);
}

Bytes Hasher::finalize() {
    Bytes out(digest_len_);
    if (valid()) {
        BCryptFinishHash(
            static_cast<BCRYPT_HASH_HANDLE>(hash_),
            out.data(),
            static_cast<ULONG>(out.size()),
            0);
    }
    return out;
}

size_t Hasher::output_size() const {
    return digest_len_;
}

std::array<uint8_t, 20> sha1_hash(ByteSpan data) {
    Hasher h(HashAlg::SHA1);
    h.update(data);
    Bytes d = h.finalize();
    std::array<uint8_t, 20> out{};
    if (d.size() == 20) {
        std::memcpy(out.data(), d.data(), 20);
    }
    return out;
}

std::array<uint8_t, 32> sha256_hash(ByteSpan data) {
    Hasher h(HashAlg::SHA256);
    h.update(data);
    Bytes d = h.finalize();
    std::array<uint8_t, 32> out{};
    if (d.size() == 32) {
        std::memcpy(out.data(), d.data(), 32);
    }
    return out;
}

struct DerElem {
    uint8_t tag = 0;
    ByteSpan raw;
    ByteSpan value;
};

static bool read_der_elem(ByteSpan buf, size_t &pos, DerElem &out) {
    if (pos >= buf.size()) {
        return false;
    }
    size_t start = pos;
    uint8_t tag = buf[pos++];
    if (pos >= buf.size()) {
        return false;
    }
    uint8_t len_byte = buf[pos++];
    size_t len = 0;
    if ((len_byte & 0x80) == 0) {
        len = len_byte;
    } else {
        size_t num_octets = len_byte & 0x7f;
        if (num_octets == 0 || num_octets > 4 || pos + num_octets > buf.size()) {
            return false;
        }
        for (size_t i = 0; i < num_octets; ++i) {
            len = (len << 8) | buf[pos++];
        }
    }
    if (pos + len > buf.size()) {
        return false;
    }
    out.tag = tag;
    out.value = buf.subspan(pos, len);
    pos += len;
    out.raw = buf.subspan(start, pos - start);
    return true;
}

static bool parse_der_uint64(ByteSpan val, uint64_t &out) {
    if (val.empty() || val.size() > 9) {
        return false;
    }
    if (val[0] & 0x80) {
        return false;
    }
    size_t start = 0;
    if (val.size() > 1 && val[0] == 0x00) {
        start = 1;
    }
    if (val.size() - start > 8) {
        return false;
    }
    uint64_t v = 0;
    for (size_t i = start; i < val.size(); ++i) {
        v = (v << 8) | val[i];
    }
    out = v;
    return true;
}

static Bytes make_der_tlv(uint8_t tag, ByteSpan content) {
    Bytes out;
    out.push_back(tag);
    size_t len = content.size();
    if (len < 0x80) {
        out.push_back(static_cast<uint8_t>(len));
    } else if (len <= 0xff) {
        out.push_back(0x81);
        out.push_back(static_cast<uint8_t>(len));
    } else if (len <= 0xffff) {
        out.push_back(0x82);
        out.push_back(static_cast<uint8_t>((len >> 8) & 0xff));
        out.push_back(static_cast<uint8_t>(len & 0xff));
    } else if (len <= 0xffffff) {
        out.push_back(0x83);
        out.push_back(static_cast<uint8_t>((len >> 16) & 0xff));
        out.push_back(static_cast<uint8_t>((len >> 8) & 0xff));
        out.push_back(static_cast<uint8_t>(len & 0xff));
    } else {
        out.push_back(0x84);
        out.push_back(static_cast<uint8_t>((len >> 24) & 0xff));
        out.push_back(static_cast<uint8_t>((len >> 16) & 0xff));
        out.push_back(static_cast<uint8_t>((len >> 8) & 0xff));
        out.push_back(static_cast<uint8_t>(len & 0xff));
    }
    out.insert(out.end(), content.begin(), content.end());
    return out;
}

static Bytes make_der_uint(uint64_t v) {
    Bytes body;
    if (v == 0) {
        body.push_back(0);
    } else {
        while (v > 0) {
            body.push_back(static_cast<uint8_t>(v & 0xff));
            v >>= 8;
        }
        std::reverse(body.begin(), body.end());
        if (body[0] & 0x80) {
            body.insert(body.begin(), 0x00);
        }
    }
    return make_der_tlv(0x02, body);
}

static Bytes make_der_integer_bytes(ByteSpan be_unsigned) {
    size_t off = 0;
    while (off + 1 < be_unsigned.size() && be_unsigned[off] == 0) {
        ++off;
    }
    Bytes body(be_unsigned.begin() + static_cast<ptrdiff_t>(off), be_unsigned.end());
    if (body.empty()) {
        body.push_back(0);
    } else if (body[0] & 0x80) {
        body.insert(body.begin(), 0x00);
    }
    return make_der_tlv(0x02, body);
}

static std::optional<Bytes> pem_to_der(ByteSpan pem) {
    DWORD der_len = 0;
    if (!CryptStringToBinaryA(
            reinterpret_cast<LPCSTR>(pem.data()),
            static_cast<DWORD>(pem.size()),
            CRYPT_STRING_BASE64HEADER,
            nullptr,
            &der_len,
            nullptr,
            nullptr)) {
        return std::nullopt;
    }
    Bytes der(der_len);
    if (!CryptStringToBinaryA(
            reinterpret_cast<LPCSTR>(pem.data()),
            static_cast<DWORD>(pem.size()),
            CRYPT_STRING_BASE64HEADER,
            der.data(),
            &der_len,
            nullptr,
            nullptr)) {
        return std::nullopt;
    }
    der.resize(der_len);
    return der;
}

static std::optional<Bytes> ecdsa_der_to_raw(ByteSpan der_sig, size_t coord_len) {
    size_t pos = 0;
    DerElem seq{};
    if (!read_der_elem(der_sig, pos, seq) || seq.tag != 0x30) {
        return std::nullopt;
    }
    size_t spos = 0;
    DerElem r{}, s{};
    if (!read_der_elem(seq.value, spos, r) || r.tag != 0x02) {
        return std::nullopt;
    }
    if (!read_der_elem(seq.value, spos, s) || s.tag != 0x02) {
        return std::nullopt;
    }
    Bytes out(coord_len * 2, 0);
    auto copy_int = [&](ByteSpan src, size_t dst_off) -> bool {
        size_t off = 0;
        while (off < src.size() && src[off] == 0) {
            ++off;
        }
        size_t len = src.size() - off;
        if (len > coord_len) {
            return false;
        }
        if (len > 0) {
            std::memcpy(out.data() + dst_off + (coord_len - len), src.data() + off, len);
        }
        return true;
    };
    if (!copy_int(r.value, 0) || !copy_int(s.value, coord_len)) {
        return std::nullopt;
    }
    return out;
}

static Bytes ecdsa_raw_to_der(ByteSpan raw_sig) {
    size_t half = raw_sig.size() / 2;
    Bytes r = make_der_integer_bytes(raw_sig.subspan(0, half));
    Bytes s = make_der_integer_bytes(raw_sig.subspan(half, half));
    Bytes body;
    body.reserve(r.size() + s.size());
    body.insert(body.end(), r.begin(), r.end());
    body.insert(body.end(), s.begin(), s.end());
    return make_der_tlv(0x30, body);
}

static std::optional<Bytes> extract_cert_sig_alg_der(ByteSpan cert_der) {
    size_t pos = 0;
    DerElem cert_seq{};
    if (!read_der_elem(cert_der, pos, cert_seq) || cert_seq.tag != 0x30) {
        return std::nullopt;
    }
    size_t cpos = 0;
    DerElem tbs{}, sig_alg{};
    if (!read_der_elem(cert_seq.value, cpos, tbs)) {
        return std::nullopt;
    }
    if (!read_der_elem(cert_seq.value, cpos, sig_alg) || sig_alg.tag != 0x30) {
        return std::nullopt;
    }
    return Bytes(sig_alg.raw.begin(), sig_alg.raw.end());
}

bool verify_avb1_signature(ByteSpan payload, ByteSpan tail, const std::optional<std::filesystem::path> &cert_path) {
    if (starts_with_str(tail, "AVB0")) {
        return false;
    }
    size_t pos = 0;
    DerElem boot_sig{};
    if (!read_der_elem(tail, pos, boot_sig) || boot_sig.tag != 0x30) {
        return false;
    }
    size_t bpos = 0;
    DerElem fmt_ver{}, cert_el{}, alg_el{}, attr_el{}, sig_el{};
    if (!read_der_elem(boot_sig.value, bpos, fmt_ver) || fmt_ver.tag != 0x02) return false;
    if (!read_der_elem(boot_sig.value, bpos, cert_el) || cert_el.tag != 0x30) return false;
    if (!read_der_elem(boot_sig.value, bpos, alg_el) || alg_el.tag != 0x30) return false;
    if (!read_der_elem(boot_sig.value, bpos, attr_el) || attr_el.tag != 0x30) return false;
    if (!read_der_elem(boot_sig.value, bpos, sig_el) || sig_el.tag != 0x04) return false;

    size_t apos = 0;
    DerElem target_el{}, len_el{};
    if (!read_der_elem(attr_el.value, apos, target_el) || target_el.tag != 0x13) return false;
    if (!read_der_elem(attr_el.value, apos, len_el) || len_el.tag != 0x02) return false;
    uint64_t signed_len = 0;
    if (!parse_der_uint64(len_el.value, signed_len) || signed_len != payload.size()) {
        return false;
    }

    Bytes custom_cert_der;
    ByteSpan active_cert_der = cert_el.raw;
    if (cert_path) {
        auto pem = read_file(*cert_path);
        if (!pem) return false;
        auto der = pem_to_der(*pem);
        if (!der) return false;
        custom_cert_der = std::move(*der);
        active_cert_der = custom_cert_der;
    }

    PCCERT_CONTEXT cert_ctx = CertCreateCertificateContext(
        X509_ASN_ENCODING,
        active_cert_der.data(),
        static_cast<DWORD>(active_cert_der.size()));
    if (!cert_ctx) {
        return false;
    }

    BCRYPT_KEY_HANDLE hKey = nullptr;
    BOOL imported = CryptImportPublicKeyInfoEx2(
        X509_ASN_ENCODING,
        &cert_ctx->pCertInfo->SubjectPublicKeyInfo,
        0,
        nullptr,
        &hKey);
    std::string key_oid = cert_ctx->pCertInfo->SubjectPublicKeyInfo.Algorithm.pszObjId
        ? cert_ctx->pCertInfo->SubjectPublicKeyInfo.Algorithm.pszObjId
        : "";
    CertFreeCertificateContext(cert_ctx);
    if (!imported || !hKey) {
        return false;
    }

    bool ok = false;
    if (key_oid == szOID_RSA_RSA) {
        Hasher hasher(HashAlg::SHA256);
        hasher.update(payload);
        hasher.update(attr_el.raw);
        Bytes digest = hasher.finalize();
        BCRYPT_PKCS1_PADDING_INFO pad{ BCRYPT_SHA256_ALGORITHM };
        NTSTATUS st = BCryptVerifySignature(
            hKey,
            &pad,
            digest.data(),
            static_cast<ULONG>(digest.size()),
            const_cast<PUCHAR>(sig_el.value.data()),
            static_cast<ULONG>(sig_el.value.size()),
            BCRYPT_PAD_PKCS1);
        ok = BCRYPT_SUCCESS(st);
    } else if (key_oid == szOID_ECC_PUBLIC_KEY) {
        DWORD bits = 0;
        DWORD cb = 0;
        if (BCRYPT_SUCCESS(BCryptGetProperty(hKey, BCRYPT_KEY_STRENGTH, reinterpret_cast<PUCHAR>(&bits), sizeof(bits), &cb, 0))) {
            HashAlg halg = HashAlg::SHA256;
            size_t coord_len = 32;
            if (bits == 384) {
                halg = HashAlg::SHA384;
                coord_len = 48;
            } else if (bits == 521) {
                halg = HashAlg::SHA512;
                coord_len = 66;
            }
            if (auto raw_sig = ecdsa_der_to_raw(sig_el.value, coord_len)) {
                Hasher hasher(halg);
                hasher.update(payload);
                hasher.update(attr_el.raw);
                Bytes digest = hasher.finalize();
                NTSTATUS st = BCryptVerifySignature(
                    hKey,
                    nullptr,
                    digest.data(),
                    static_cast<ULONG>(digest.size()),
                    raw_sig->data(),
                    static_cast<ULONG>(raw_sig->size()),
                    0);
                ok = BCRYPT_SUCCESS(st);
            }
        }
    }
    BCryptDestroyKey(hKey);
    return ok;
}

static std::optional<Bytes> rsa_pkcs1_sign_sha256_der_privkey(ByteSpan rsa_pkcs1_der, ByteSpan digest) {
    DWORD blob_sz = 0;
    if (!CryptDecodeObjectEx(
            X509_ASN_ENCODING | PKCS_7_ASN_ENCODING,
            CNG_RSA_PRIVATE_KEY_BLOB,
            rsa_pkcs1_der.data(),
            static_cast<DWORD>(rsa_pkcs1_der.size()),
            0,
            nullptr,
            nullptr,
            &blob_sz)) {
        return std::nullopt;
    }
    Bytes blob(blob_sz);
    if (!CryptDecodeObjectEx(
            X509_ASN_ENCODING | PKCS_7_ASN_ENCODING,
            CNG_RSA_PRIVATE_KEY_BLOB,
            rsa_pkcs1_der.data(),
            static_cast<DWORD>(rsa_pkcs1_der.size()),
            0,
            nullptr,
            blob.data(),
            &blob_sz)) {
        return std::nullopt;
    }
    BCRYPT_ALG_HANDLE hAlg = nullptr;
    if (!BCRYPT_SUCCESS(BCryptOpenAlgorithmProvider(&hAlg, BCRYPT_RSA_ALGORITHM, nullptr, 0))) {
        return std::nullopt;
    }
    BCRYPT_KEY_HANDLE hKey = nullptr;
    if (!BCRYPT_SUCCESS(BCryptImportKeyPair(hAlg, nullptr, BCRYPT_RSAPRIVATE_BLOB, &hKey, blob.data(), blob_sz, 0))) {
        BCryptCloseAlgorithmProvider(hAlg, 0);
        return std::nullopt;
    }
    BCRYPT_PKCS1_PADDING_INFO pad{ BCRYPT_SHA256_ALGORITHM };
    DWORD sig_len = 0;
    NTSTATUS st = BCryptSignHash(
        hKey,
        &pad,
        const_cast<PUCHAR>(digest.data()),
        static_cast<ULONG>(digest.size()),
        nullptr,
        0,
        &sig_len,
        BCRYPT_PAD_PKCS1);
    std::optional<Bytes> result;
    if (BCRYPT_SUCCESS(st) && sig_len > 0) {
        Bytes sig(sig_len);
        st = BCryptSignHash(
            hKey,
            &pad,
            const_cast<PUCHAR>(digest.data()),
            static_cast<ULONG>(digest.size()),
            sig.data(),
            sig_len,
            &sig_len,
            BCRYPT_PAD_PKCS1);
        if (BCRYPT_SUCCESS(st)) {
            sig.resize(sig_len);
            result = std::move(sig);
        }
    }
    BCryptDestroyKey(hKey);
    BCryptCloseAlgorithmProvider(hAlg, 0);
    return result;
}

static std::optional<Bytes> ecdsa_sign_pkcs8(
    ByteSpan sec1_priv_der,
    PCCERT_CONTEXT cert_ctx,
    ByteSpan payload,
    ByteSpan attr_der) {
    size_t pos = 0;
    DerElem seq{};
    if (!read_der_elem(sec1_priv_der, pos, seq) || seq.tag != 0x30) {
        return std::nullopt;
    }
    size_t spos = 0;
    DerElem ver{}, priv_oct{};
    if (!read_der_elem(seq.value, spos, ver) || ver.tag != 0x02) return std::nullopt;
    if (!read_der_elem(seq.value, spos, priv_oct) || priv_oct.tag != 0x04) return std::nullopt;

    const auto &spki = cert_ctx->pCertInfo->SubjectPublicKeyInfo;
    if (spki.PublicKey.cbData < 3 || spki.PublicKey.pbData[0] != 0x04) {
        return std::nullopt;
    }
    size_t coord_len = (spki.PublicKey.cbData - 1) / 2;
    const wchar_t *alg_name = nullptr;
    ULONG magic = 0;
    HashAlg halg = HashAlg::SHA256;
    if (coord_len == 32) {
        alg_name = BCRYPT_ECDSA_P256_ALGORITHM;
        magic = BCRYPT_ECDSA_PRIVATE_P256_MAGIC;
        halg = HashAlg::SHA256;
    } else if (coord_len == 48) {
        alg_name = BCRYPT_ECDSA_P384_ALGORITHM;
        magic = BCRYPT_ECDSA_PRIVATE_P384_MAGIC;
        halg = HashAlg::SHA384;
    } else if (coord_len == 66) {
        alg_name = BCRYPT_ECDSA_P521_ALGORITHM;
        magic = BCRYPT_ECDSA_PRIVATE_P521_MAGIC;
        halg = HashAlg::SHA512;
    } else {
        return std::nullopt;
    }

    Bytes blob(sizeof(BCRYPT_ECCKEY_BLOB) + coord_len * 3, 0);
    auto *hdr = reinterpret_cast<BCRYPT_ECCKEY_BLOB *>(blob.data());
    hdr->dwMagic = magic;
    hdr->cbKey = static_cast<ULONG>(coord_len);
    std::memcpy(blob.data() + sizeof(BCRYPT_ECCKEY_BLOB), spki.PublicKey.pbData + 1, coord_len * 2);
    size_t d_len = std::min(priv_oct.value.size(), coord_len);
    std::memcpy(
        blob.data() + sizeof(BCRYPT_ECCKEY_BLOB) + coord_len * 2 + (coord_len - d_len),
        priv_oct.value.data() + (priv_oct.value.size() - d_len),
        d_len);

    BCRYPT_ALG_HANDLE hAlg = nullptr;
    if (!BCRYPT_SUCCESS(BCryptOpenAlgorithmProvider(&hAlg, alg_name, nullptr, 0))) {
        return std::nullopt;
    }
    BCRYPT_KEY_HANDLE hKey = nullptr;
    if (!BCRYPT_SUCCESS(BCryptImportKeyPair(hAlg, nullptr, BCRYPT_ECCPRIVATE_BLOB, &hKey, blob.data(), static_cast<ULONG>(blob.size()), 0))) {
        BCryptCloseAlgorithmProvider(hAlg, 0);
        return std::nullopt;
    }

    Hasher hasher(halg);
    hasher.update(payload);
    hasher.update(attr_der);
    Bytes digest = hasher.finalize();

    DWORD sig_len = 0;
    NTSTATUS st = BCryptSignHash(hKey, nullptr, digest.data(), static_cast<ULONG>(digest.size()), nullptr, 0, &sig_len, 0);
    std::optional<Bytes> result;
    if (BCRYPT_SUCCESS(st) && sig_len > 0) {
        Bytes raw_sig(sig_len);
        st = BCryptSignHash(hKey, nullptr, digest.data(), static_cast<ULONG>(digest.size()), raw_sig.data(), sig_len, &sig_len, 0);
        if (BCRYPT_SUCCESS(st)) {
            raw_sig.resize(sig_len);
            result = ecdsa_raw_to_der(raw_sig);
        }
    }
    BCryptDestroyKey(hKey);
    BCryptCloseAlgorithmProvider(hAlg, 0);
    return result;
}

std::optional<Bytes> sign_avb1_payload(
    ByteSpan payload,
    std::string_view target_name,
    const std::optional<std::filesystem::path> &cert_path,
    const std::optional<std::filesystem::path> &key_path) {
    auto cert_pem = cert_path ? read_file(*cert_path) : load_embedded_resource(IDR_KEY_VERITY_PEM);
    auto key_pk8 = key_path ? read_file(*key_path) : load_embedded_resource(IDR_KEY_VERITY_PK8);
    if (!cert_pem || !key_pk8) {
        return std::nullopt;
    }
    auto cert_der = pem_to_der(*cert_pem);
    if (!cert_der) {
        return std::nullopt;
    }
    auto alg_id_der = extract_cert_sig_alg_der(*cert_der);
    if (!alg_id_der) {
        return std::nullopt;
    }

    Bytes target_tlv = make_der_tlv(0x13, ByteSpan(reinterpret_cast<const uint8_t *>(target_name.data()), target_name.size()));
    Bytes len_tlv = make_der_uint(payload.size());
    Bytes attr_body;
    attr_body.insert(attr_body.end(), target_tlv.begin(), target_tlv.end());
    attr_body.insert(attr_body.end(), len_tlv.begin(), len_tlv.end());
    Bytes attr_der = make_der_tlv(0x30, attr_body);

    DWORD pk8_info_sz = 0;
    if (!CryptDecodeObjectEx(
            X509_ASN_ENCODING | PKCS_7_ASN_ENCODING,
            PKCS_PRIVATE_KEY_INFO,
            key_pk8->data(),
            static_cast<DWORD>(key_pk8->size()),
            0,
            nullptr,
            nullptr,
            &pk8_info_sz)) {
        return std::nullopt;
    }
    Bytes pk8_buf(pk8_info_sz);
    if (!CryptDecodeObjectEx(
            X509_ASN_ENCODING | PKCS_7_ASN_ENCODING,
            PKCS_PRIVATE_KEY_INFO,
            key_pk8->data(),
            static_cast<DWORD>(key_pk8->size()),
            0,
            nullptr,
            pk8_buf.data(),
            &pk8_info_sz)) {
        return std::nullopt;
    }
    auto *pk8_info = reinterpret_cast<CRYPT_PRIVATE_KEY_INFO *>(pk8_buf.data());
    std::string key_oid = pk8_info->Algorithm.pszObjId ? pk8_info->Algorithm.pszObjId : "";
    ByteSpan inner_priv(pk8_info->PrivateKey.pbData, pk8_info->PrivateKey.cbData);

    std::optional<Bytes> sig;
    if (key_oid == szOID_RSA_RSA) {
        Hasher hasher(HashAlg::SHA256);
        hasher.update(payload);
        hasher.update(attr_der);
        Bytes digest = hasher.finalize();
        sig = rsa_pkcs1_sign_sha256_der_privkey(inner_priv, digest);
    } else if (key_oid == szOID_ECC_PUBLIC_KEY) {
        PCCERT_CONTEXT cert_ctx = CertCreateCertificateContext(
            X509_ASN_ENCODING,
            cert_der->data(),
            static_cast<DWORD>(cert_der->size()));
        if (cert_ctx) {
            sig = ecdsa_sign_pkcs8(inner_priv, cert_ctx, payload, attr_der);
            CertFreeCertificateContext(cert_ctx);
        }
    }
    if (!sig) {
        return std::nullopt;
    }

    Bytes ver_tlv = make_der_uint(1);
    Bytes sig_tlv = make_der_tlv(0x04, *sig);
    Bytes outer_body;
    outer_body.insert(outer_body.end(), ver_tlv.begin(), ver_tlv.end());
    outer_body.insert(outer_body.end(), cert_der->begin(), cert_der->end());
    outer_body.insert(outer_body.end(), alg_id_der->begin(), alg_id_der->end());
    outer_body.insert(outer_body.end(), attr_der.begin(), attr_der.end());
    outer_body.insert(outer_body.end(), sig_tlv.begin(), sig_tlv.end());
    return make_der_tlv(0x30, outer_body);
}

static constexpr size_t CROS_ALIGN = 4096;
static constexpr size_t CROS_CONFIG_SIZE = 4096;
static constexpr size_t CROS_PARAMS_SIZE = 4096;
static constexpr uint64_t CROS_BODY_LOAD_ADDR = 0x100000;
static constexpr size_t CROS_VBLOCK_SIZE = 65536;
static constexpr uint32_t CROS_KERNEL_VERSION = 1;
static constexpr uint32_t CROS_KERNEL_FLAGS = 1;
static constexpr size_t CROS_BOOTLOADER_SIZE = 4096;
static constexpr size_t CROS_BOOTLOADER_OFF = CROS_CONFIG_SIZE + CROS_PARAMS_SIZE;
static constexpr size_t CROS_BLOB_TRAILER_SIZE = CROS_BOOTLOADER_OFF + CROS_BOOTLOADER_SIZE;
static constexpr size_t RSA2048_SIG_SIZE = 256;
static constexpr size_t PRIVKEY_HDR_SIZE = 8;

#pragma pack(push, 1)
struct VbSignature {
    uint32_t sig_offset;
    uint32_t reserved0;
    uint32_t sig_size;
    uint32_t reserved1;
    uint32_t data_size;
    uint32_t reserved2;
};

struct VbKernelPreamble {
    uint32_t preamble_size;
    uint32_t reserved0;
    VbSignature preamble_signature;
    uint32_t header_version_major;
    uint32_t header_version_minor;
    uint32_t kernel_version;
    uint32_t reserved1;
    uint64_t body_load_address;
    uint64_t bootloader_address;
    uint32_t bootloader_size;
    uint32_t reserved2;
    VbSignature body_signature;
    uint64_t vmlinuz_header_address;
    uint32_t vmlinuz_header_size;
    uint32_t reserved3;
    uint32_t flags;
};
#pragma pack(pop)

static_assert(sizeof(VbKernelPreamble) == 116);

size_t chromeos_vblock_size() {
    return CROS_VBLOCK_SIZE;
}

Bytes chromeos_blob_trailer() {
    Bytes trailer(CROS_BLOB_TRAILER_SIZE, 0);
    trailer[CROS_BOOTLOADER_OFF] = '\n';
    return trailer;
}

std::optional<Bytes> sign_chromeos(ByteSpan kernel) {
    if (kernel.empty()) {
        return std::nullopt;
    }
    auto keyblock = load_embedded_resource(IDR_KEY_CROS_KEYBLOCK);
    auto privkey = load_embedded_resource(IDR_KEY_CROS_PRIVKEY);
    if (!keyblock || !privkey || privkey->size() <= PRIVKEY_HDR_SIZE || (*privkey)[0] != 4) {
        return std::nullopt;
    }
    constexpr size_t preamble_hdr_size = sizeof(VbKernelPreamble);
    constexpr size_t preamble_signed_size = preamble_hdr_size + RSA2048_SIG_SIZE;
    if (keyblock->size() + preamble_signed_size + RSA2048_SIG_SIZE > CROS_VBLOCK_SIZE) {
        return std::nullopt;
    }
    size_t preamble_size = CROS_VBLOCK_SIZE - keyblock->size();
    size_t kernel_end = align_to<size_t>(kernel.size(), CROS_ALIGN);
    size_t bootloader_off = kernel_end + CROS_BOOTLOADER_OFF;
    size_t blob_size = kernel_end + CROS_BLOB_TRAILER_SIZE;
    if (blob_size > UINT32_MAX) {
        return std::nullopt;
    }

    Bytes zero_pad(kernel_end - kernel.size(), 0);
    Bytes trailer = chromeos_blob_trailer();
    Hasher body_sha(HashAlg::SHA256);
    body_sha.update(kernel);
    body_sha.update(zero_pad);
    body_sha.update(trailer);
    Bytes body_digest = body_sha.finalize();

    ByteSpan rsa_der(privkey->data() + PRIVKEY_HDR_SIZE, privkey->size() - PRIVKEY_HDR_SIZE);
    auto body_sig = rsa_pkcs1_sign_sha256_der_privkey(rsa_der, body_digest);
    if (!body_sig || body_sig->size() != RSA2048_SIG_SIZE) {
        return std::nullopt;
    }

    Bytes vblock(CROS_VBLOCK_SIZE, 0);
    std::memcpy(vblock.data(), keyblock->data(), keyblock->size());
    uint8_t *preamble = vblock.data() + keyblock->size();

    VbKernelPreamble hdr{};
    hdr.preamble_size = static_cast<uint32_t>(preamble_size);
    hdr.preamble_signature.sig_offset = static_cast<uint32_t>(preamble_signed_size - offsetof(VbKernelPreamble, preamble_signature));
    hdr.preamble_signature.sig_size = static_cast<uint32_t>(RSA2048_SIG_SIZE);
    hdr.preamble_signature.data_size = static_cast<uint32_t>(preamble_signed_size);
    hdr.header_version_major = 2;
    hdr.header_version_minor = 2;
    hdr.kernel_version = CROS_KERNEL_VERSION;
    hdr.body_load_address = CROS_BODY_LOAD_ADDR;
    hdr.bootloader_address = CROS_BODY_LOAD_ADDR + static_cast<uint64_t>(bootloader_off);
    hdr.bootloader_size = static_cast<uint32_t>(CROS_BOOTLOADER_SIZE);
    hdr.body_signature.sig_offset = static_cast<uint32_t>(preamble_hdr_size - offsetof(VbKernelPreamble, body_signature));
    hdr.body_signature.sig_size = static_cast<uint32_t>(RSA2048_SIG_SIZE);
    hdr.body_signature.data_size = static_cast<uint32_t>(blob_size);
    hdr.flags = CROS_KERNEL_FLAGS;

    std::memcpy(preamble, &hdr, preamble_hdr_size);
    std::memcpy(preamble + preamble_hdr_size, body_sig->data(), RSA2048_SIG_SIZE);

    auto preamble_digest = sha256_hash(ByteSpan(preamble, preamble_signed_size));
    auto preamble_sig = rsa_pkcs1_sign_sha256_der_privkey(rsa_der, preamble_digest);
    if (!preamble_sig || preamble_sig->size() != RSA2048_SIG_SIZE) {
        return std::nullopt;
    }
    std::memcpy(preamble + preamble_signed_size, preamble_sig->data(), RSA2048_SIG_SIZE);
    return vblock;
}

}

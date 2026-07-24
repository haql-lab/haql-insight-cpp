#include "haql_insight/vault.h"
#include <nlohmann/json.hpp>
#include <openssl/evp.h>
#include <openssl/bio.h>
#include <openssl/buffer.h>
#include <openssl/rand.h>
#include <openssl/hmac.h>
#include <fstream>
#include <sstream>
#include <filesystem>
#include <cstring>

namespace haql_insight {

namespace fs = std::filesystem;

// ---------------------------------------------------------------------------
// Base64 helpers (OpenSSL BIO)
// ---------------------------------------------------------------------------
static std::string base64_encode(const unsigned char* data, size_t len) {
    BIO* bio   = BIO_new(BIO_s_mem());
    BIO* b64   = BIO_new(BIO_f_base64());
    bio = BIO_push(b64, bio);
    BIO_set_flags(bio, BIO_FLAGS_BASE64_NO_NL);
    BIO_write(bio, data, static_cast<int>(len));
    BIO_flush(bio);
    BUF_MEM* buf = nullptr;
    BIO_get_mem_ptr(bio, &buf);
    std::string out(buf->data, buf->length);
    BIO_free_all(bio);
    return out;
}

static std::vector<unsigned char> base64_decode(const std::string& in) {
    BIO* bio   = BIO_new_mem_buf(in.data(), static_cast<int>(in.size()));
    BIO* b64   = BIO_new(BIO_f_base64());
    bio = BIO_push(b64, bio);
    BIO_set_flags(bio, BIO_FLAGS_BASE64_NO_NL);
    std::vector<unsigned char> out(in.size(), 0);
    int len = BIO_read(bio, out.data(), static_cast<int>(out.size()));
    BIO_free_all(bio);
    if (len > 0) out.resize(static_cast<size_t>(len));
    return out;
}

// ---------------------------------------------------------------------------
// KeyVault
// ---------------------------------------------------------------------------
KeyVault::KeyVault(const std::string& master_key) {
    const char* home = std::getenv("HOME");
    vault_dir_ = home ? std::string(home) + "/.config/haql-insight/" : ".haql-insight/";
    vault_file_ = vault_dir_ + "vault.enc";
    key_file_  = vault_dir_ + "vault.key";

    ensure_dir();

    if (!master_key.empty()) {
        std::string dk = derive_key(master_key);
        key_.assign(dk.begin(), dk.end());
    } else if (fs::exists(key_file_)) {
        std::ifstream kf(key_file_);
        std::string encoded((std::istreambuf_iterator<char>(kf)),
                             std::istreambuf_iterator<char>());
        while (!encoded.empty() && (encoded.back() == '\n' ||
               encoded.back() == '\r' || encoded.back() == ' '))
            encoded.pop_back();
        auto raw = base64_decode(encoded);
        key_.assign(raw.begin(), raw.end());
    } else {
        unsigned char raw[32];
        RAND_bytes(raw, sizeof(raw));
        key_.assign(raw, raw + 32);
        std::string encoded = base64_encode(raw, 32);
        std::ofstream kf(key_file_);
        kf << encoded;
    }
}

KeyVault::~KeyVault() = default;

// ---------------------------------------------------------------------------
// Private helpers
// ---------------------------------------------------------------------------
void KeyVault::ensure_dir() const {
    fs::create_directories(vault_dir_);
}

std::string KeyVault::derive_key(const std::string& master) const {
    unsigned char derived[32];
    PKCS5_PBKDF2_HMAC(master.c_str(), static_cast<int>(master.size()),
                      reinterpret_cast<const unsigned char*>("haql-insight-vault-salt-2024"),
                      27, 600000, EVP_sha256(), 32, derived);
    return std::string(reinterpret_cast<char*>(derived), 32);
}

// ---------------------------------------------------------------------------
// Fernet-compatible AES-256-CBC + HMAC-SHA256
// Binary layout:  IV(16) || ciphertext || HMAC-SHA256(32)
// Then everything base64-encoded.
// ---------------------------------------------------------------------------
std::string KeyVault::encrypt(const std::string& plaintext) const {
    // 1. Random IV
    unsigned char iv[16];
    RAND_bytes(iv, sizeof(iv));

    // 2. AES-256-CBC encrypt
    EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
    EVP_EncryptInit_ex(ctx, EVP_aes_256_cbc(), nullptr, key_.data(), iv);

    std::vector<unsigned char> ciphertext(plaintext.size() + 32);
    int outlen = 0, tmplen = 0;
    EVP_EncryptUpdate(ctx, ciphertext.data(), &outlen,
                      reinterpret_cast<const unsigned char*>(plaintext.data()),
                      static_cast<int>(plaintext.size()));
    tmplen = outlen;
    EVP_EncryptFinal_ex(ctx, ciphertext.data() + tmplen, &outlen);
    tmplen += outlen;
    ciphertext.resize(static_cast<size_t>(tmplen));
    EVP_CIPHER_CTX_free(ctx);

    // 3. Assemble IV || ciphertext
    std::vector<unsigned char> payload(iv, iv + 16);
    payload.insert(payload.end(), ciphertext.begin(), ciphertext.end());

    // 4. HMAC-SHA256 over payload
    unsigned char hmac[32];
    unsigned int hmac_len = 0;
    HMAC(EVP_sha256(), key_.data(), static_cast<int>(key_.size()),
         payload.data(), payload.size(), hmac, &hmac_len);

    // 5. Append HMAC
    payload.insert(payload.end(), hmac, hmac + 32);

    // 6. Base64
    return base64_encode(payload.data(), payload.size());
}

std::string KeyVault::decrypt(const std::string& ciphertext) const {
    // 1. Base64 decode
    auto raw = base64_decode(ciphertext);
    if (raw.size() < 48) return {};   // 16 IV + 32 HMAC minimum

    // 2. Split: IV (first 16), HMAC (last 32), ciphertext (middle)
    const unsigned char* iv        = raw.data();
    size_t payload_len = raw.size() - 32;
    const unsigned char* stored_hmac = raw.data() + payload_len;

    // 3. Verify HMAC
    unsigned char computed_hmac[32];
    unsigned int hmac_len = 0;
    HMAC(EVP_sha256(), key_.data(), static_cast<int>(key_.size()),
         raw.data(), payload_len, computed_hmac, &hmac_len);

    if (std::memcmp(computed_hmac, stored_hmac, 32) != 0)
        return {};   // tampered

    // 4. AES-256-CBC decrypt (skip IV = first 16 bytes)
    EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
    EVP_DecryptInit_ex(ctx, EVP_aes_256_cbc(), nullptr, key_.data(), iv);

    size_t ct_len = payload_len - 16;
    std::vector<unsigned char> plaintext(ct_len + 16);
    int outlen = 0, tmplen = 0;
    EVP_DecryptUpdate(ctx, plaintext.data(), &outlen,
                      raw.data() + 16, static_cast<int>(ct_len));
    tmplen = outlen;
    EVP_DecryptFinal_ex(ctx, plaintext.data() + tmplen, &outlen);
    tmplen += outlen;
    plaintext.resize(static_cast<size_t>(tmplen));
    EVP_CIPHER_CTX_free(ctx);

    return std::string(reinterpret_cast<char*>(plaintext.data()), plaintext.size());
}

// ---------------------------------------------------------------------------
// File I/O
// ---------------------------------------------------------------------------
std::string KeyVault::load_encrypted() const {
    if (!fs::exists(vault_file_))
        return "{}";
    std::ifstream f(vault_file_);
    std::string enc((std::istreambuf_iterator<char>(f)),
                     std::istreambuf_iterator<char>());
    return decrypt(enc);
}

void KeyVault::save_encrypted(const std::string& data) const {
    std::string enc = encrypt(data);
    std::ofstream f(vault_file_);
    f << enc;
}

// ---------------------------------------------------------------------------
// Public API
// ---------------------------------------------------------------------------
void KeyVault::set(const std::string& key, const std::string& value) {
    auto j = nlohmann::json::parse(load_encrypted());
    j[key] = value;
    save_encrypted(j.dump());
}

std::optional<std::string> KeyVault::get(const std::string& key) const {
    auto j = nlohmann::json::parse(load_encrypted());
    auto it = j.find(key);
    if (it == j.end() || it->is_null())
        return std::nullopt;
    return it->get<std::string>();
}

void KeyVault::delete_key(const std::string& key) {
    auto j = nlohmann::json::parse(load_encrypted());
    j.erase(key);
    save_encrypted(j.dump());
}

std::vector<std::string> KeyVault::list_keys() const {
    auto j = nlohmann::json::parse(load_encrypted());
    std::vector<std::string> keys;
    keys.reserve(j.size());
    for (auto it = j.begin(); it != j.end(); ++it)
        keys.push_back(it.key());
    return keys;
}

} // namespace haql_insight

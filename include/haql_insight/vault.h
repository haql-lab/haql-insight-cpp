#pragma once

#include <string>
#include <vector>
#include <optional>

namespace haql_insight {

class KeyVault {
public:
    explicit KeyVault(const std::string& master_key = "");
    ~KeyVault();

    void set(const std::string& key, const std::string& value);
    std::optional<std::string> get(const std::string& key) const;
    void delete_key(const std::string& key);
    std::vector<std::string> list_keys() const;

private:
    std::string vault_dir_;
    std::string vault_file_;
    std::string key_file_;
    mutable std::vector<unsigned char> key_;

    void ensure_dir() const;
    std::string derive_key(const std::string& master) const;
    std::string load_encrypted() const;
    void save_encrypted(const std::string& data) const;
    std::string encrypt(const std::string& plaintext) const;
    std::string decrypt(const std::string& ciphertext) const;
};

} // namespace haql_insight

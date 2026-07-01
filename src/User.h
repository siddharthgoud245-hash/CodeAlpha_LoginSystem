#ifndef USER_H
#define USER_H

#include <string>

class User {
private:
    std::string username;
    std::string email;
    std::string hashedPassword;
    std::string salt;
    std::string createdAt;
    std::string resetToken;

    static std::string sha256(const std::string& str);
    static std::string generateSalt();

public:
    User();
    User(std::string username, std::string email, const std::string& rawPassword);

    // Getters
    [[nodiscard]] std::string getUsername() const { return username; }
    [[nodiscard]] std::string getEmail() const { return email; }
    [[nodiscard]] std::string getHashedPassword() const { return hashedPassword; }
    [[nodiscard]] std::string getSalt() const { return salt; }
    [[nodiscard]] std::string getCreatedAt() const { return createdAt; }
    [[nodiscard]] std::string getResetToken() const { return resetToken; }

    // Setters
    void setResetToken(std::string token) { resetToken = std::move(token); }

    // Operations
    void changePassword(const std::string& rawPassword);
    bool verifyPassword(const std::string& rawPassword);

    // Serialization
    [[nodiscard]] std::string serialize() const;
    void deserialize(const std::string& csvLine);
};

#endif // USER_H

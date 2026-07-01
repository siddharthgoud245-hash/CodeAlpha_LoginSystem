#ifndef SESSION_H
#define SESSION_H

#include <string>

class Session {
private:
    std::string sessionToken;
    std::string username;
    time_t expiresAt;

    static std::string generateToken();

public:
    Session();
    Session(std::string username, int durationSeconds);

    // Getters
    [[nodiscard]] std::string getSessionToken() const { return sessionToken; }
    [[nodiscard]] std::string getUsername() const { return username; }
    [[nodiscard]] time_t getExpiresAt() const { return expiresAt; }

    [[nodiscard]] bool isExpired() const;

    // Serialization
    [[nodiscard]] std::string serialize() const;
    void deserialize(const std::string& csvLine);
};

#endif // SESSION_H

#include "User.h"
#include <sstream>
#include <iomanip>
#include <random>
#include <chrono>
#include <vector>

std::string User::sha256(const std::string& str) {
    static const uint32_t K[64] = {
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
        0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
        0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
        0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
        0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
        0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
        0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
    };

    auto rotr = [](uint32_t x, uint32_t n) { return (x >> n) | (x << (32 - n)); };
    auto sig0 = [&](uint32_t x) { return rotr(x, 7) ^ rotr(x, 18) ^ (x >> 3); };
    auto sig1 = [&](uint32_t x) { return rotr(x, 17) ^ rotr(x, 19) ^ (x >> 10); };
    auto SIG0 = [&](uint32_t x) { return rotr(x, 2) ^ rotr(x, 13) ^ rotr(x, 22); };
    auto SIG1 = [&](uint32_t x) { return rotr(x, 6) ^ rotr(x, 11) ^ rotr(x, 25); };
    auto ch = [](uint32_t x, uint32_t y, uint32_t z) { return (x & y) ^ (~x & z); };
    auto maj = [](uint32_t x, uint32_t y, uint32_t z) { return (x & y) ^ (x & z) ^ (y & z); };

    uint32_t H[8] = {
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19
    };

    std::vector<uint8_t> msg(str.begin(), str.end());
    uint64_t bit_len = msg.size() * 8;
    msg.push_back(0x80);
    while ((msg.size() * 8 + 64) % 512 != 0) {
        msg.push_back(0x00);
    }
    for (int i = 7; i >= 0; --i) {
        msg.push_back((bit_len >> (i * 8)) & 0xFF);
    }

    for (size_t chunk = 0; chunk < msg.size() / 64; ++chunk) {
        uint32_t W[64];
        for (int t = 0; t < 16; ++t) {
            W[t] = (msg[chunk * 64 + t * 4] << 24) |
                   (msg[chunk * 64 + t * 4 + 1] << 16) |
                   (msg[chunk * 64 + t * 4 + 2] << 8) |
                   (msg[chunk * 64 + t * 4 + 3]);
        }
        for (int t = 16; t < 64; ++t) {
            W[t] = sig1(W[t - 2]) + W[t - 7] + sig0(W[t - 15]) + W[t - 16];
        }

        uint32_t a = H[0], b = H[1], c = H[2], d = H[3], e = H[4], f = H[5], g = H[6], h = H[7];

        for (int t = 0; t < 64; ++t) {
            uint32_t T1 = h + SIG1(e) + ch(e, f, g) + K[t] + W[t];
            uint32_t T2 = SIG0(a) + maj(a, b, c);
            h = g;
            g = f;
            f = e;
            e = d + T1;
            d = c;
            c = b;
            b = a;
            a = T1 + T2;
        }

        H[0] += a; H[1] += b; H[2] += c; H[3] += d;
        H[4] += e; H[5] += f; H[6] += g; H[7] += h;
    }

    std::stringstream ss;
    for (unsigned int i : H) {
        ss << std::hex << std::setw(8) << std::setfill('0') << i;
    }
    return ss.str();
}

std::string User::generateSalt() {
    std::random_device rd;
    std::mt19937 gen(rd());
    std::uniform_int_distribution<> dis(0, 15);
    const char hex_chars[] = "0123456789abcdef";
    
    std::stringstream ss;
    for (int i = 0; i < 16; ++i) {
        ss << hex_chars[dis(gen)];
    }
    return ss.str();
}

User::User() = default;

User::User(std::string uname, std::string mail, const std::string& rawPassword)
    : username(std::move(uname)), email(std::move(mail)), resetToken("") {
    salt = generateSalt();
    hashedPassword = sha256(rawPassword + salt);
    
    // Set timestamp
    auto now = std::chrono::system_clock::now();
    auto in_time_t = std::chrono::system_clock::to_time_t(now);
    std::stringstream ss;
    struct tm timeInfo{};
#if defined(_MSC_VER) || defined(__MINGW32__)
    localtime_s(&timeInfo, &in_time_t);
#else
    timeInfo = *std::localtime(&in_time_t);
#endif
    ss << std::put_time(&timeInfo, "%Y-%m-%d %H:%M:%S");
    createdAt = ss.str();
}

void User::changePassword(const std::string& rawPassword) {
    salt = generateSalt();
    hashedPassword = sha256(rawPassword + salt);
    resetToken = ""; // Clear reset token
}

bool User::verifyPassword(const std::string& rawPassword) {
    return sha256(rawPassword + salt) == hashedPassword;
}

std::string User::serialize() const {
    std::stringstream ss;
    ss << username << "," << email << "," << hashedPassword << "," << salt << "," << createdAt << "," << (resetToken.empty() ? "NONE" : resetToken);
    return ss.str();
}

void User::deserialize(const std::string& csvLine) {
    std::stringstream ss(csvLine);
    std::string token;
    std::vector<std::string> tokens;
    
    while (std::getline(ss, token, ',')) {
        tokens.push_back(token);
    }
    
    if (tokens.size() >= 6) {
        username = tokens[0];
        email = tokens[1];
        hashedPassword = tokens[2];
        salt = tokens[3];
        createdAt = tokens[4];
        resetToken = tokens[5];
        if (resetToken == "NONE") {
            resetToken = "";
        }
    }
}

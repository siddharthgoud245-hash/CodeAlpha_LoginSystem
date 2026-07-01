#include "Session.h"
#include <sstream>
#include <iomanip>
#include <random>
#include <chrono>
#include <vector>

std::string Session::generateToken() {
    std::random_device rd;
    std::mt19937 gen(rd());
    std::uniform_int_distribution<> dis(0, 15);
    const char hex_chars[] = "0123456789abcdef";
    
    std::stringstream ss;
    for (int i = 0; i < 32; ++i) {
        ss << hex_chars[dis(gen)];
    }
    return ss.str();
}

Session::Session() : expiresAt(0) {}

Session::Session(std::string uname, int durationSeconds)
    : username(std::move(uname)) {
    sessionToken = generateToken();
    expiresAt = std::time(nullptr) + durationSeconds;
}

bool Session::isExpired() const {
    return std::time(nullptr) > expiresAt;
}

std::string Session::serialize() const {
    std::stringstream ss;
    ss << sessionToken << "," << username << "," << expiresAt;
    return ss.str();
}

void Session::deserialize(const std::string& csvLine) {
    std::stringstream ss(csvLine);
    std::string token;
    std::vector<std::string> tokens;
    
    while (std::getline(ss, token, ',')) {
        tokens.push_back(token);
    }
    
    if (tokens.size() >= 3) {
        sessionToken = tokens[0];
        username = tokens[1];
        expiresAt = std::stoll(tokens[2]);
    }
}

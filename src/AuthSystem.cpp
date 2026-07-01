#include "AuthSystem.h"
#include "Config.h"
#include "Exceptions.h"
#include "Logger.h"
#include <fstream>
#include <sstream>
#include <regex>
#include <random>
#include <algorithm>
#include <iostream>

AuthSystem::AuthSystem(std::string uDb, std::string sDb)
    : usersDbPath(std::move(uDb)), sessionsDbPath(std::move(sDb)) {
    if (usersDbPath.empty()) usersDbPath = USERS_DB_PATH;
    if (sessionsDbPath.empty()) sessionsDbPath = SESSIONS_DB_PATH;
    loadUsers();
    loadSessions();
}

void AuthSystem::loadUsers() {
    users.clear();
    std::ifstream file(usersDbPath);
    if (!file.is_open()) {
        Logger::getInstance().info("User database " + usersDbPath + " not found. Creating new repository.");
        return;
    }
    std::string line;
    while (std::getline(file, line)) {
        if (line.empty()) continue;
        User u;
        u.deserialize(line);
        users.push_back(u);
    }
    file.close();
}

void AuthSystem::saveUsers() {
    std::ofstream file(usersDbPath, std::ios::out | std::ios::trunc);
    if (!file.is_open()) {
        Logger::getInstance().critical("Failed to save users database " + usersDbPath);
        throw AuthException("Save failed: user database write permission denied.");
    }
    for (const auto& u : users) {
        file << u.serialize() << "\n";
    }
    file.close();
}

void AuthSystem::loadSessions() {
    sessions.clear();
    std::ifstream file(sessionsDbPath);
    if (!file.is_open()) {
        return;
    }
    std::string line;
    while (std::getline(file, line)) {
        if (line.empty()) continue;
        Session s;
        s.deserialize(line);
        sessions.push_back(s);
    }
    file.close();
}

void AuthSystem::saveSessions() {
    std::ofstream file(sessionsDbPath, std::ios::out | std::ios::trunc);
    if (!file.is_open()) {
        Logger::getInstance().error("Failed to save sessions database " + sessionsDbPath);
        return;
    }
    for (const auto& s : sessions) {
        file << s.serialize() << "\n";
    }
    file.close();
}

User* AuthSystem::findUser(const std::string& usernameOrEmail) {
    for (auto& u : users) {
        if (u.getUsername() == usernameOrEmail || u.getEmail() == usernameOrEmail) {
            return &u;
        }
    }
    return nullptr;
}

bool AuthSystem::isValidUsername(const std::string& username) {
    if (username.length() < 3 || username.length() > 20) return false;
    return std::all_of(username.begin(), username.end(), [](unsigned char c) {
        return std::isalnum(c);
    });
}

bool AuthSystem::isValidEmail(const std::string& email) {
    if (email.length() > 100) return false;
    // Simple email validation matching standard formats
    const std::regex pattern(R"(^[\w\.\+-]+@[\w\.-]+\.\w+$)");
    return std::regex_match(email, pattern);
}

std::vector<std::string> AuthSystem::validatePasswordStrength(const std::string& password) {
    std::vector<std::string> reasons;
    
    if (static_cast<int>(password.length()) < PASSWORD_MIN_LENGTH) {
        reasons.push_back("Password must be at least " + std::to_string(PASSWORD_MIN_LENGTH) + " characters long.");
    }
    if (PASSWORD_REQ_UPPERCASE) {
        bool hasUpper = std::any_of(password.begin(), password.end(), [](unsigned char c) { return std::isupper(c); });
        if (!hasUpper) reasons.push_back("Password must contain at least one uppercase letter.");
    }
    if (PASSWORD_REQ_LOWERCASE) {
        bool hasLower = std::any_of(password.begin(), password.end(), [](unsigned char c) { return std::islower(c); });
        if (!hasLower) reasons.push_back("Password must contain at least one lowercase letter.");
    }
    if (PASSWORD_REQ_DIGIT) {
        bool hasDigit = std::any_of(password.begin(), password.end(), [](unsigned char c) { return std::isdigit(c); });
        if (!hasDigit) reasons.push_back("Password must contain at least one digit.");
    }
    if (PASSWORD_REQ_SPECIAL) {
        bool hasSpecial = std::any_of(password.begin(), password.end(), [](char c) {
            return PASSWORD_SPECIAL_CHARS.find(c) != std::string::npos;
        });
        if (!hasSpecial) reasons.push_back("Password must contain at least one special character.");
    }
    
    return reasons;
}

User* AuthSystem::registerUser(const std::string& username, const std::string& email, const std::string& password) {
    if (!isValidUsername(username)) {
        throw ValidationException("Username must be alphanumeric and between 3 and 20 characters.");
    }
    if (!isValidEmail(email)) {
        throw ValidationException("Invalid email format.");
    }
    
    auto pw_reasons = validatePasswordStrength(password);
    if (!pw_reasons.empty()) {
        std::stringstream ss;
        for (size_t i = 0; i < pw_reasons.size(); ++i) {
            ss << pw_reasons[i] << (i + 1 < pw_reasons.size() ? " " : "");
        }
        throw ValidationException(ss.str());
    }

    // Check duplicate
    for (const auto& u : users) {
        if (u.getUsername() == username) {
            throw DuplicateUserException("Username '" + username + "' is already registered.");
        }
        if (u.getEmail() == email) {
            throw DuplicateUserException("Email '" + email + "' is already registered.");
        }
    }

    User new_user(username, email, password);
    users.push_back(new_user);
    saveUsers();
    
    Logger::getInstance().info("User registered successfully: Username=" + username);
    return findUser(username);
}

std::string AuthSystem::loginUser(const std::string& usernameOrEmail, const std::string& password) {
    User* user = findUser(usernameOrEmail);
    if (!user) {
        Logger::getInstance().warning("Failed login attempt: user not found: " + usernameOrEmail);
        throw AuthenticationException("Invalid username, email, or password.");
    }

    if (!user->verifyPassword(password)) {
        Logger::getInstance().warning("Failed login attempt: incorrect password for " + user->getUsername());
        throw AuthenticationException("Invalid username, email, or password.");
    }

    // Create session
    Session s(user->getUsername(), SESSION_DURATION_SECONDS);
    sessions.push_back(s);
    saveSessions();

    Logger::getInstance().info("User logged in: Username=" + user->getUsername() + ", Token=" + s.getSessionToken().substr(0, 8) + "...");
    return s.getSessionToken();
}

void AuthSystem::logoutUser(const std::string& sessionToken) {
    auto it = std::remove_if(sessions.begin(), sessions.end(), [&](const Session& s) {
        return s.getSessionToken() == sessionToken;
    });
    if (it != sessions.end()) {
        sessions.erase(it, sessions.end());
        saveSessions();
        Logger::getInstance().info("Session logged out successfully.");
    }
}

std::string AuthSystem::verifySession(const std::string& sessionToken) {
    // Purge expired sessions
    auto it = std::remove_if(sessions.begin(), sessions.end(), [](const Session& s) {
        if (s.isExpired()) {
            Logger::getInstance().info("Swept expired session token for user: " + s.getUsername());
            return true;
        }
        return false;
    });
    if (it != sessions.end()) {
        sessions.erase(it, sessions.end());
        saveSessions();
    }

    for (const auto& s : sessions) {
        if (s.getSessionToken() == sessionToken) {
            return s.getUsername();
        }
    }
    return "";
}

std::string AuthSystem::generateForgotPasswordToken(const std::string& usernameOrEmail) {
    User* user = findUser(usernameOrEmail);
    if (!user) {
        throw AuthenticationException("User details not found.");
    }

    // Generate random 16-digit hex token
    std::random_device rd;
    std::mt19937 gen(rd());
    std::uniform_int_distribution<> dis(0, 15);
    const char hex_chars[] = "0123456789abcdef";
    std::stringstream ss;
    for (int i = 0; i < 16; ++i) {
        ss << hex_chars[dis(gen)];
    }
    std::string token = ss.str();
    user->setResetToken(token);
    saveUsers();
    
    Logger::getInstance().info("Password reset token generated for user: " + user->getUsername());
    return token;
}

void AuthSystem::resetPassword(const std::string& usernameOrEmail, const std::string& token, const std::string& newPassword) {
    User* user = findUser(usernameOrEmail);
    if (!user || user->getResetToken().empty() || user->getResetToken() != token) {
        throw AuthenticationException("Invalid username or password reset token.");
    }

    auto pw_reasons = validatePasswordStrength(newPassword);
    if (!pw_reasons.empty()) {
        std::stringstream ss;
        for (size_t i = 0; i < pw_reasons.size(); ++i) {
            ss << pw_reasons[i] << (i + 1 < pw_reasons.size() ? " " : "");
        }
        throw ValidationException(ss.str());
    }

    user->changePassword(newPassword);
    saveUsers();
    Logger::getInstance().info("Password reset successfully completed for user: " + user->getUsername());
}

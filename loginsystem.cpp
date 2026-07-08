#include <iostream>
#include <fstream>
#include <sstream>
#include <string>
#include <vector>
#include <exception>
#include <chrono>
#include <iomanip>
#include <random>
#include <algorithm>
#include <regex>
#include <limits>
#include <cstdlib>
#include <cctype>
#include <cstdint>

#if defined(__MINGW32__) && !defined(_GLIBCXX_HAS_GTHREADS)
#define LOGGER_USE_DUMMY_MUTEX 1
#else
#include <mutex>
#endif

// ==========================================
// System Configurations & Security Rules
// ==========================================
const std::string USERS_DB_PATH = "users.dat";
const std::string SESSIONS_DB_PATH = "sessions.dat";
const std::string AUTH_LOG_PATH = "auth_system.log";

const int PASSWORD_MIN_LENGTH = 8;
const bool PASSWORD_REQ_UPPERCASE = true;
const bool PASSWORD_REQ_LOWERCASE = true;
const bool PASSWORD_REQ_DIGIT = true;
const bool PASSWORD_REQ_SPECIAL = true;
const std::string PASSWORD_SPECIAL_CHARS = "!@#$%^&*()-_=+[]{}|;:',.<>?/~`";

const int SESSION_DURATION_SECONDS = 300; // 5 minutes

// ==========================================
// Custom Exceptions
// ==========================================
class AuthException : public std::exception {
protected:
    std::string message;
public:
    explicit AuthException(std::string msg) : message(std::move(msg)) {}
    [[nodiscard]] const char* what() const noexcept override {
        return message.c_str();
    }
};

class ValidationException : public AuthException {
public:
    explicit ValidationException(const std::string& msg) : AuthException("Validation Error: " + msg) {}
};

class DuplicateUserException : public AuthException {
public:
    explicit DuplicateUserException(const std::string& msg) : AuthException("Duplicate User: " + msg) {}
};

class AuthenticationException : public AuthException {
public:
    explicit AuthenticationException(const std::string& msg) : AuthException("Authentication Error: " + msg) {}
};

class SessionExpiredException : public AuthException {
public:
    explicit SessionExpiredException(const std::string& msg) : AuthException("Session Error: " + msg) {}
};

// ==========================================
// Logger Class
// ==========================================
enum class LogLevel {
    INFO,
    WARNING,
    ERROR,
    CRITICAL
};

class Logger {
private:
    std::ofstream logFile;
#ifndef LOGGER_USE_DUMMY_MUTEX
    std::mutex logMutex;
#endif
    std::string getTimestamp();
    std::string levelToString(LogLevel level);

    Logger();

public:
    ~Logger();
    Logger(const Logger&) = delete;
    Logger& operator=(const Logger&) = delete;

    static Logger& getInstance();
    void log(LogLevel level, const std::string& message);
    void info(const std::string& message) { log(LogLevel::INFO, message); }
    void warning(const std::string& message) { log(LogLevel::WARNING, message); }
    void error(const std::string& message) { log(LogLevel::ERROR, message); }
    void critical(const std::string& message) { log(LogLevel::CRITICAL, message); }
};

// ==========================================
// User Class
// ==========================================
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

// ==========================================
// Session Class
// ==========================================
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

// ==========================================
// AuthSystem Class
// ==========================================
class AuthSystem {
private:
    std::vector<User> users;
    std::vector<Session> sessions;
    
    std::string usersDbPath;
    std::string sessionsDbPath;

    void loadUsers();
    void saveUsers();
    
    void loadSessions();
    void saveSessions();

public:
    explicit AuthSystem(std::string uDb = "", std::string sDb = "");

    // User CRUD and Lookup
    User* findUser(const std::string& usernameOrEmail);

    // Validations
    static bool isValidUsername(const std::string& username);
    static bool isValidEmail(const std::string& email);
    static std::vector<std::string> validatePasswordStrength(const std::string& password);

    // Business Logic API
    User* registerUser(const std::string& username, const std::string& email, const std::string& password);
    std::string loginUser(const std::string& usernameOrEmail, const std::string& password);
    void logoutUser(const std::string& sessionToken);
    std::string verifySession(const std::string& sessionToken);

    // Password Reset
    std::string generateForgotPasswordToken(const std::string& usernameOrEmail);
    void resetPassword(const std::string& usernameOrEmail, const std::string& token, const std::string& newPassword);
};

// ==========================================
// Logger Implementation
// ==========================================
Logger::Logger() {
    logFile.open(AUTH_LOG_PATH, std::ios::out | std::ios::app);
    if (!logFile.is_open()) {
        std::cerr << "[CRITICAL] Failed to open log file " << AUTH_LOG_PATH << std::endl;
    }
}

Logger::~Logger() {
    if (logFile.is_open()) {
        logFile.close();
    }
}

Logger& Logger::getInstance() {
    static Logger instance;
    return instance;
}

std::string Logger::getTimestamp() {
    auto now = std::chrono::system_clock::now();
    auto in_time_t = std::chrono::system_clock::to_time_t(now);
    std::stringstream ss;
    struct tm timeInfo{};
    struct tm* timePtr = std::localtime(&in_time_t);
    if (timePtr) {
        timeInfo = *timePtr;
    }
    ss << std::put_time(&timeInfo, "%Y-%m-%d %H:%M:%S");
    return ss.str();
}

std::string Logger::levelToString(LogLevel level) {
    switch (level) {
        case LogLevel::INFO: return "INFO";
        case LogLevel::WARNING: return "WARNING";
        case LogLevel::ERROR: return "ERROR";
        case LogLevel::CRITICAL: return "CRITICAL";
    }
    return "UNKNOWN";
}

void Logger::log(LogLevel level, const std::string& message) {
#ifndef LOGGER_USE_DUMMY_MUTEX
    std::lock_guard<std::mutex> lock(logMutex);
#endif
    std::string ts = getTimestamp();
    std::string levelStr = levelToString(level);
    
    if (logFile.is_open()) {
        logFile << "[" << ts << "] [" << levelStr << "] " << message << std::endl;
    }
    
    if (level == LogLevel::WARNING || level == LogLevel::ERROR || level == LogLevel::CRITICAL) {
        std::cerr << "\n[ALERT] [" << levelStr << "] " << message << std::endl;
    }
}

// ==========================================
// User Implementation
// ==========================================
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
            W[t] = (static_cast<uint32_t>(msg[chunk * 64 + t * 4]) << 24) |
                   (static_cast<uint32_t>(msg[chunk * 64 + t * 4 + 1]) << 16) |
                   (static_cast<uint32_t>(msg[chunk * 64 + t * 4 + 2]) << 8) |
                   (static_cast<uint32_t>(msg[chunk * 64 + t * 4 + 3]));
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
    static std::mt19937 gen(std::random_device{}() ^ 
                            static_cast<unsigned int>(std::chrono::high_resolution_clock::now().time_since_epoch().count()));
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
    
    auto now = std::chrono::system_clock::now();
    auto in_time_t = std::chrono::system_clock::to_time_t(now);
    std::stringstream ss;
    struct tm timeInfo{};
    struct tm* timePtr = std::localtime(&in_time_t);
    if (timePtr) {
        timeInfo = *timePtr;
    }
    ss << std::put_time(&timeInfo, "%Y-%m-%d %H:%M:%S");
    createdAt = ss.str();
}

void User::changePassword(const std::string& rawPassword) {
    salt = generateSalt();
    hashedPassword = sha256(rawPassword + salt);
    resetToken = "";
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

// ==========================================
// Session Implementation
// ==========================================
std::string Session::generateToken() {
    static std::mt19937 gen(std::random_device{}() ^ 
                            static_cast<unsigned int>(std::chrono::high_resolution_clock::now().time_since_epoch().count()));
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

// ==========================================
// AuthSystem Implementation
// ==========================================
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
        try {
            Session s;
            s.deserialize(line);
            sessions.push_back(s);
        } catch (const std::exception& e) {
            Logger::getInstance().error("Failed to deserialize session record (corrupted line skipped): " + std::string(e.what()));
        }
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

    static std::mt19937 gen(std::random_device{}() ^ 
                            static_cast<unsigned int>(std::chrono::high_resolution_clock::now().time_since_epoch().count()));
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

// ==========================================
// Console UI & Main Application logic
// ==========================================
const std::string ANSI_RESET = "\033[0m";
const std::string ANSI_BOLD = "\033[1m";
const std::string ANSI_RED = "\033[31m";
const std::string ANSI_GREEN = "\033[32m";
const std::string ANSI_YELLOW = "\033[33m";
const std::string ANSI_BLUE = "\033[34m";
const std::string ANSI_CYAN = "\033[36m";
const std::string ANSI_MAGENTA = "\033[35m";

void printBanner() {
    std::cout << ANSI_CYAN << ANSI_BOLD
              << "\n╔═══════════════════════════════════════════════════════════════╗"
              << "\n║                                                               ║"
              << "\n║   " << ANSI_MAGENTA << "██████╗ ███████╗ ██████╗  ██████╗ ███╗   ██╗███████╗████████╗" << ANSI_CYAN << "   ║"
              << "\n║   " << ANSI_MAGENTA << "██╔══██╗██╔════╝██╔════╝ ██╔═══██╗████╗  ██║██╔════╝╚══██╔══╝" << ANSI_CYAN << "   ║"
              << "\n║   " << ANSI_MAGENTA << "██████╔╝█████╗  ██║  ███╗██║   ██║██╔██╗ ██║█████╗     ██║   " << ANSI_CYAN << "   ║"
              << "\n║   " << ANSI_MAGENTA << "██╔══██╗██╔══╝  ██║   ██║██║   ██║██║╚██╗██║██╔══╝     ██║   " << ANSI_CYAN << "   ║"
              << "\n║   " << ANSI_MAGENTA << "██║  ██║███████╗╚██████╔╝╚██████╔╝██║ ╚████║███████╗   ██║   " << ANSI_CYAN << "   ║"
              << "\n║   " << ANSI_MAGENTA << "╚═╝  ╚═╝╚══════╝ ╚═════╝  ╚═════╝ ╚═╝  ╚═══╝╚══════╝   ╚═╝   " << ANSI_CYAN << "   ║"
              << "\n║                                                               ║"
              << "\n║                " << ANSI_YELLOW << "Secure Access Control Protocol" << ANSI_CYAN << "                 ║"
              << "\n╚═══════════════════════════════════════════════════════════════╝" << ANSI_RESET << std::endl;
}

void clearScreen() {
#ifdef _WIN32
    std::system("cls");
#else
    std::system("clear");
#endif
}

void pauseConsole() {
    std::cout << "\nPress [Enter] to continue...";
    std::cin.ignore(std::numeric_limits<std::streamsize>::max(), '\n');
    std::cin.get();
}

std::string getStringInput(const std::string& prompt) {
    std::string val;
    std::cout << ANSI_BLUE << ANSI_BOLD << prompt << ANSI_RESET;
    std::cin >> val;
    std::cin.ignore(std::numeric_limits<std::streamsize>::max(), '\n');
    return val;
}

class ConsoleApp {
private:
    AuthSystem sys;
    std::string sessionToken;
    std::string activeUser;

    void handleRegister() {
        std::cout << "\n" << ANSI_BOLD << "--- REGISTER NEW ACCOUNT ---" << ANSI_RESET << std::endl;
        std::string username = getStringInput("Enter username (3-20 chars, alphanumeric): ");
        std::string email = getStringInput("Enter email address: ");
        
        std::cout << ANSI_YELLOW << "Password criteria: min " << PASSWORD_MIN_LENGTH << " chars, 1 uppercase, 1 lowercase, 1 digit, 1 special char." << ANSI_RESET << std::endl;
        std::cout << ANSI_BLUE << ANSI_BOLD << "Enter password: " << ANSI_RESET;
        std::string password;
        std::cin >> password;
        std::cin.ignore(std::numeric_limits<std::streamsize>::max(), '\n');
        
        std::cout << ANSI_BLUE << ANSI_BOLD << "Confirm password: " << ANSI_RESET;
        std::string confirm;
        std::cin >> confirm;
        std::cin.ignore(std::numeric_limits<std::streamsize>::max(), '\n');

        if (password != confirm) {
            std::cout << ANSI_RED << "\n[ERROR] Passwords do not match!" << ANSI_RESET << std::endl;
            return;
        }

        try {
            sys.registerUser(username, email, password);
            std::cout << ANSI_GREEN << "\n[SUCCESS] Registration complete! You can now log in." << ANSI_RESET << std::endl;
        } catch (const AuthException& e) {
            std::cerr << ANSI_RED << "\n[REGISTRATION FAILED] " << e.what() << ANSI_RESET << std::endl;
        }
    }

    void handleLogin() {
        std::cout << "\n" << ANSI_BOLD << "--- SECURE LOGIN ---" << ANSI_RESET << std::endl;
        std::string cred = getStringInput("Enter Username or Email: ");
        
        std::cout << ANSI_BLUE << ANSI_BOLD << "Enter Password: " << ANSI_RESET;
        std::string password;
        std::cin >> password;
        std::cin.ignore(std::numeric_limits<std::streamsize>::max(), '\n');

        try {
            sessionToken = sys.loginUser(cred, password);
            activeUser = sys.verifySession(sessionToken);
            std::cout << ANSI_GREEN << "\n[SUCCESS] Login successful! Welcome back, " << activeUser << "." << ANSI_RESET << std::endl;
            pauseConsole();
            runAuthenticatedMenu();
        } catch (const AuthException& e) {
            std::cerr << ANSI_RED << "\n[LOGIN FAILED] " << e.what() << ANSI_RESET << std::endl;
        }
    }

    void handleForgotPassword() {
        std::cout << "\n" << ANSI_BOLD << "--- FORGOT PASSWORD / PASSWORD RESET ---" << ANSI_RESET << std::endl;
        std::string cred = getStringInput("Enter Username or Email: ");

        try {
            std::string token = sys.generateForgotPasswordToken(cred);
            std::cout << ANSI_YELLOW << "\n[INFO] Reset token generated: " << ANSI_RESET << ANSI_BOLD << token << ANSI_RESET << std::endl;
            std::cout << "In production, this would be emailed to the registered address." << std::endl;

            std::string enteredToken = getStringInput("Enter the reset token displayed above: ");
            if (enteredToken != token) {
                std::cout << ANSI_RED << "\n[ERROR] Invalid reset token!" << ANSI_RESET << std::endl;
                return;
            }

            std::cout << ANSI_BLUE << ANSI_BOLD << "Enter new password: " << ANSI_RESET;
            std::string newPw;
            std::cin >> newPw;
            std::cin.ignore(std::numeric_limits<std::streamsize>::max(), '\n');

            std::cout << ANSI_BLUE << ANSI_BOLD << "Confirm new password: " << ANSI_RESET;
            std::string confirm;
            std::cin >> confirm;
            std::cin.ignore(std::numeric_limits<std::streamsize>::max(), '\n');

            if (newPw != confirm) {
                std::cout << ANSI_RED << "\n[ERROR] Passwords do not match!" << ANSI_RESET << std::endl;
                return;
            }

            sys.resetPassword(cred, enteredToken, newPw);
            std::cout << ANSI_GREEN << "\n[SUCCESS] Password has been reset successfully!" << ANSI_RESET << std::endl;
        } catch (const AuthException& e) {
            std::cerr << ANSI_RED << "\n[RESET FAILED] " << e.what() << ANSI_RESET << std::endl;
        }
    }

    void runAuthenticatedMenu() {
        while (!sessionToken.empty()) {
            activeUser = sys.verifySession(sessionToken);
            if (activeUser.empty()) {
                std::cout << ANSI_RED << "\n[!] Active session expired. Returning to main entrance." << ANSI_RESET << std::endl;
                sessionToken = "";
                pauseConsole();
                break;
            }

            clearScreen();
            printBanner();
            std::cout << ANSI_GREEN << "● Connected Session: " << activeUser << ANSI_RESET << std::endl;

            std::cout << "\n" << ANSI_BOLD << "--- CONTROL PANEL ---" << ANSI_RESET << std::endl;
            std::cout << ANSI_GREEN << "1." << ANSI_RESET << " View Profile Details" << std::endl;
            std::cout << ANSI_GREEN << "2." << ANSI_RESET << " Change Password" << std::endl;
            std::cout << ANSI_RED << "3." << ANSI_RESET << " Secure Logout" << std::endl;

            std::string choice = getStringInput("\nSelect operation (1-3): ");

            if (choice == "1") {
                User* u = sys.findUser(activeUser);
                std::cout << "\n" << ANSI_BOLD << "--- PROFILE DETAILS ---" << ANSI_RESET << std::endl;
                if (u) {
                    std::cout << "Username:   " << ANSI_CYAN << u->getUsername() << ANSI_RESET << std::endl;
                    std::cout << "Email:      " << ANSI_CYAN << u->getEmail() << ANSI_RESET << std::endl;
                    std::cout << "Registered: " << ANSI_CYAN << u->getCreatedAt() << ANSI_RESET << std::endl;
                } else {
                    std::cout << ANSI_RED << "[ERROR] Profile record missing!" << ANSI_RESET << std::endl;
                }
                pauseConsole();
            } else if (choice == "2") {
                std::cout << "\n" << ANSI_BOLD << "--- CHANGE PASSWORD ---" << ANSI_RESET << std::endl;
                std::cout << ANSI_BLUE << ANSI_BOLD << "Enter current password: " << ANSI_RESET;
                std::string current;
                std::cin >> current;
                std::cin.ignore(std::numeric_limits<std::streamsize>::max(), '\n');

                User* u = sys.findUser(activeUser);
                if (u && !u->verifyPassword(current)) {
                    std::cout << ANSI_RED << "\n[ERROR] Incorrect current password!" << ANSI_RESET << std::endl;
                    pauseConsole();
                    continue;
                }

                std::cout << ANSI_BLUE << ANSI_BOLD << "Enter new password: " << ANSI_RESET;
                std::string newPw;
                std::cin >> newPw;
                std::cin.ignore(std::numeric_limits<std::streamsize>::max(), '\n');

                std::cout << ANSI_BLUE << ANSI_BOLD << "Confirm new password: " << ANSI_RESET;
                std::string confirm;
                std::cin >> confirm;
                std::cin.ignore(std::numeric_limits<std::streamsize>::max(), '\n');

                if (newPw != confirm) {
                    std::cout << ANSI_RED << "\n[ERROR] Passwords do not match!" << ANSI_RESET << std::endl;
                    pauseConsole();
                    continue;
                }

                try {
                    std::string token = sys.generateForgotPasswordToken(activeUser);
                    sys.resetPassword(activeUser, token, newPw);
                    std::cout << ANSI_GREEN << "\n[SUCCESS] Password changed successfully!" << ANSI_RESET << std::endl;
                } catch (const AuthException& e) {
                    std::cerr << ANSI_RED << "\n[FAILED] " << e.what() << ANSI_RESET << std::endl;
                }
                pauseConsole();
            } else if (choice == "3") {
                sys.logoutUser(sessionToken);
                sessionToken = "";
                activeUser = "";
                std::cout << ANSI_GREEN << "\nLogged out securely." << ANSI_RESET << std::endl;
                pauseConsole();
            }
        }
    }

public:
    void run() {
        while (true) {
            clearScreen();
            printBanner();
            std::cout << "\n" << ANSI_BOLD << "--- PORTAL ENTRANCE ---" << ANSI_RESET << std::endl;
            std::cout << ANSI_GREEN << "1." << ANSI_RESET << " Create Account (Register)" << std::endl;
            std::cout << ANSI_GREEN << "2." << ANSI_RESET << " Secure Access Control (Login)" << std::endl;
            std::cout << ANSI_GREEN << "3." << ANSI_RESET << " Recover Account Password" << std::endl;
            std::cout << ANSI_RED << "4." << ANSI_RESET << " Shutdown Connection" << std::endl;

            std::string choice = getStringInput("\nSelect operation (1-4): ");

            if (choice == "1") {
                handleRegister();
                pauseConsole();
            } else if (choice == "2") {
                handleLogin();
            } else if (choice == "3") {
                handleForgotPassword();
                pauseConsole();
            } else if (choice == "4") {
                std::cout << ANSI_GREEN << "\nAccess control offline. Safe exit." << ANSI_RESET << std::endl;
                break;
            } else {
                std::cout << ANSI_RED << "[ERROR] Invalid option." << ANSI_RESET << std::endl;
                pauseConsole();
            }
        }
    }
};

int main() {
    ConsoleApp app;
    app.run();
    return 0;
}

#ifndef CONFIG_H
#define CONFIG_H

#include <string>

// System configurations
const std::string USERS_DB_PATH = "users.dat";
const std::string SESSIONS_DB_PATH = "sessions.dat";
const std::string AUTH_LOG_PATH = "auth_system.log";

// Security Rules
const int PASSWORD_MIN_LENGTH = 8;
const bool PASSWORD_REQ_UPPERCASE = true;
const bool PASSWORD_REQ_LOWERCASE = true;
const bool PASSWORD_REQ_DIGIT = true;
const bool PASSWORD_REQ_SPECIAL = true;
const std::string PASSWORD_SPECIAL_CHARS = "!@#$%^&*()-_=+[]{}|;:',.<>?/~`";

// Session Rules
const int SESSION_DURATION_SECONDS = 300; // 5 minutes

#endif // CONFIG_H

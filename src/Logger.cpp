#include "Logger.h"
#include "Config.h"
#include <chrono>
#include <iomanip>
#include <sstream>
#include <iostream>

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
#if defined(_MSC_VER) || defined(__MINGW32__)
    localtime_s(&timeInfo, &in_time_t);
#else
    timeInfo = *std::localtime(&in_time_t);
#endif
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
    std::lock_guard<std::mutex> lock(logMutex);
    std::string ts = getTimestamp();
    std::string levelStr = levelToString(level);
    
    if (logFile.is_open()) {
        logFile << "[" << ts << "] [" << levelStr << "] " << message << std::endl;
    }
    
    // Warn/critical items output to console
    if (level == LogLevel::WARNING || level == LogLevel::ERROR || level == LogLevel::CRITICAL) {
        std::cerr << "\n[ALERT] [" << levelStr << "] " << message << std::endl;
    }
}

#ifndef EXCEPTIONS_H
#define EXCEPTIONS_H

#include <exception>
#include <string>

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

#endif // EXCEPTIONS_H

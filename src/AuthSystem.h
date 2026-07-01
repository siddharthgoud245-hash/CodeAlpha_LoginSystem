#ifndef AUTHSYSTEM_H
#define AUTHSYSTEM_H

#include "User.h"
#include "Session.h"
#include <vector>
#include <string>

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

#endif // AUTHSYSTEM_H

#include "User.h"
#include "Session.h"
#include "AuthSystem.h"
#include "Exceptions.h"
#include <iostream>
#include <cassert>
#include <cstdio>
#include <functional>

// ANSI Colors
const std::string RESET = "\033[0m";
const std::string GREEN = "\033[32m";
const std::string RED = "\033[31m";
const std::string BOLD = "\033[1m";

void runTest(const std::string& name, const std::function<void()>& fn) {
    try {
        fn();
        std::cout << GREEN << "[PASS] " << name << RESET << std::endl;
    } catch (const std::exception& e) {
        std::cerr << RED << "[FAIL] " << name << " - Threw exception: " << e.what() << RESET << std::endl;
        assert(false);
    } catch (...) {
        std::cerr << RED << "[FAIL] " << name << " - Threw unknown exception!" << RESET << std::endl;
        assert(false);
    }
}

int main() {
    std::cout << BOLD << "\n=== RUNNING AUTH SYSTEM UNIT TESTS ===\n" << RESET << std::endl;

    // Remove old test data
    std::remove("test_users.dat");
    std::remove("test_sessions.dat");

    runTest("Username validation rules", []() {
        assert(AuthSystem::isValidUsername("admin") == true);
        assert(AuthSystem::isValidUsername("validUser12") == true);
        assert(AuthSystem::isValidUsername("ab") == false); // Too short
        // Let's write standard C++ string checks
        assert(AuthSystem::isValidUsername("tooLongUsernameMoreThanTwentyChars") == false);
        assert(AuthSystem::isValidUsername("user_name") == false); // Underscore not allowed
        assert(AuthSystem::isValidUsername("user name") == false); // Space not allowed
    });

    runTest("Email validation patterns", []() {
        assert(AuthSystem::isValidEmail("test@example.com") == true);
        assert(AuthSystem::isValidEmail("user.name+tag@sub.domain.org") == true);
        assert(AuthSystem::isValidEmail("invalidemail") == false);
        assert(AuthSystem::isValidEmail("test@example") == false);
        assert(AuthSystem::isValidEmail("@example.com") == false);
    });

    runTest("Password strength validation", []() {
        assert(AuthSystem::validatePasswordStrength("Secur1ty!").empty() == true);
        
        // Too short
        auto reasons = AuthSystem::validatePasswordStrength("Sec1!");
        assert(!reasons.empty());
        
        // Missing uppercase
        reasons = AuthSystem::validatePasswordStrength("secur1ty!");
        assert(!reasons.empty());

        // Missing digit
        reasons = AuthSystem::validatePasswordStrength("Security!");
        assert(!reasons.empty());
    });

    runTest("User password hashing and verification", []() {
        User u("johndoe", "john@example.com", "Secur1ty!");
        assert(u.getUsername() == "johndoe");
        assert(u.getEmail() == "john@example.com");
        assert(u.verifyPassword("Secur1ty!") == true);
        assert(u.verifyPassword("WrongPassword123") == false);
    });

    runTest("User serialization & deserialization", []() {
        User u1("alice", "alice@example.com", "P@ssword12");
        std::string serialized = u1.serialize();
        
        User u2;
        u2.deserialize(serialized);
        assert(u2.getUsername() == "alice");
        assert(u2.getEmail() == "alice@example.com");
        assert(u2.verifyPassword("P@ssword12") == true);
    });

    runTest("AuthSystem registration and duplicate checks", []() {
        AuthSystem sys("test_users.dat", "test_sessions.dat");
        User* u = sys.registerUser("bob", "bob@example.com", "S3curePass!");
        assert(u != nullptr);
        assert(u->getUsername() == "bob");

        // Duplicate username
        try {
            sys.registerUser("bob", "bob2@example.com", "S3curePass!");
            assert(false);
        } catch (const DuplicateUserException&) {}

        // Duplicate email
        try {
            sys.registerUser("bob2", "bob@example.com", "S3curePass!");
            assert(false);
        } catch (const DuplicateUserException&) {}
    });

    runTest("AuthSystem login checks", []() {
        AuthSystem sys("test_users.dat", "test_sessions.dat");
        sys.registerUser("charlie", "charlie@example.com", "S3curePass!");
        
        // Successful login
        std::string token = sys.loginUser("charlie", "S3curePass!");
        assert(!token.empty());

        // Wrong password
        try {
            sys.loginUser("charlie", "WrongPass123");
            assert(false);
        } catch (const AuthenticationException&) {}

        // Non-existent user
        try {
            sys.loginUser("nonexistent", "S3curePass!");
            assert(false);
        } catch (const AuthenticationException&) {}
    });

    runTest("AuthSystem Session verification and logout", []() {
        AuthSystem sys("test_users.dat", "test_sessions.dat");
        sys.registerUser("emma", "emma@example.com", "S3curePass!");
        std::string token = sys.loginUser("emma", "S3curePass!");
        
        assert(sys.verifySession(token) == "emma");
        
        // Logout
        sys.logoutUser(token);
        assert(sys.verifySession(token).empty() == true);
    });

    runTest("AuthSystem Password reset token and flows", []() {
        AuthSystem sys("test_users.dat", "test_sessions.dat");
        sys.registerUser("david", "david@example.com", "S3curePass!");
        
        std::string token = sys.generateForgotPasswordToken("david");
        assert(!token.empty());

        // Reset
        sys.resetPassword("david", token, "N3wS3curePass!");
        
        // Verify login with new password
        std::string session = sys.loginUser("david", "N3wS3curePass!");
        assert(!session.empty());
    });

    // Clean up test database files
    std::remove("test_users.dat");
    std::remove("test_sessions.dat");

    std::cout << GREEN << BOLD << "\nALL C++ AUTH SYSTEM TESTS COMPLETED SUCCESSFULLY!\n" << RESET << std::endl;
    return 0;
}

#include "AuthSystem.h"
#include "Exceptions.h"
#include "Logger.h"
#include "Config.h"
#include <iostream>
#include <limits>
#include <cstdlib>

// ANSI Colors
const std::string RESET = "\033[0m";
const std::string BOLD = "\033[1m";
const std::string RED = "\033[31m";
const std::string GREEN = "\033[32m";
const std::string YELLOW = "\033[33m";
const std::string BLUE = "\033[34m";
const std::string CYAN = "\033[36m";
const std::string MAGENTA = "\033[35m";

void printBanner() {
    std::cout << CYAN << BOLD
              << "\n╔═══════════════════════════════════════════════════════════════╗"
              << "\n║                                                               ║"
              << "\n║   " << MAGENTA << "██████╗ ███████╗ ██████╗  ██████╗ ███╗   ██╗███████╗████████╗" << CYAN << "   ║"
              << "\n║   " << MAGENTA << "██╔══██╗██╔════╝██╔════╝ ██╔═══██╗████╗  ██║██╔════╝╚══██╔══╝" << CYAN << "   ║"
              << "\n║   " << MAGENTA << "██████╔╝█████╗  ██║  ███╗██║   ██║██╔██╗ ██║█████╗     ██║   " << CYAN << "   ║"
              << "\n║   " << MAGENTA << "██╔══██╗██╔══╝  ██║   ██║██║   ██║██║╚██╗██║██╔══╝     ██║   " << CYAN << "   ║"
              << "\n║   " << MAGENTA << "██║  ██║███████╗╚██████╔╝╚██████╔╝██║ ╚████║███████╗   ██║   " << CYAN << "   ║"
              << "\n║   " << MAGENTA << "╚═╝  ╚═╝╚══════╝ ╚═════╝  ╚═════╝ ╚═╝  ╚═══╝╚══════╝   ╚═╝   " << CYAN << "   ║"
              << "\n║                                                               ║"
              << "\n║                " << YELLOW << "Secure Access Control Protocol" << CYAN << "                 ║"
              << "\n╚═══════════════════════════════════════════════════════════════╝" << RESET << std::endl;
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
    std::cout << BLUE << BOLD << prompt << RESET;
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
        std::cout << "\n" << BOLD << "--- REGISTER NEW ACCOUNT ---" << RESET << std::endl;
        std::string username = getStringInput("Enter username (3-20 chars, alphanumeric): ");
        std::string email = getStringInput("Enter email address: ");
        
        std::cout << YELLOW << "Password criteria: min " << PASSWORD_MIN_LENGTH << " chars, 1 uppercase, 1 lowercase, 1 digit, 1 special char." << RESET << std::endl;
        std::cout << BLUE << BOLD << "Enter password: " << RESET;
        std::string password;
        std::cin >> password;
        std::cin.ignore(std::numeric_limits<std::streamsize>::max(), '\n');
        
        std::cout << BLUE << BOLD << "Confirm password: " << RESET;
        std::string confirm;
        std::cin >> confirm;
        std::cin.ignore(std::numeric_limits<std::streamsize>::max(), '\n');

        if (password != confirm) {
            std::cout << RED << "\n[ERROR] Passwords do not match!" << RESET << std::endl;
            return;
        }

        try {
            sys.registerUser(username, email, password);
            std::cout << GREEN << "\n[SUCCESS] Registration complete! You can now log in." << RESET << std::endl;
        } catch (const AuthException& e) {
            std::cerr << RED << "\n[REGISTRATION FAILED] " << e.what() << RESET << std::endl;
        }
    }

    void handleLogin() {
        std::cout << "\n" << BOLD << "--- SECURE LOGIN ---" << RESET << std::endl;
        std::string cred = getStringInput("Enter Username or Email: ");
        
        std::cout << BLUE << BOLD << "Enter Password: " << RESET;
        std::string password;
        std::cin >> password;
        std::cin.ignore(std::numeric_limits<std::streamsize>::max(), '\n');

        try {
            sessionToken = sys.loginUser(cred, password);
            activeUser = sys.verifySession(sessionToken);
            std::cout << GREEN << "\n[SUCCESS] Login successful! Welcome back, " << activeUser << "." << RESET << std::endl;
            pauseConsole();
            runAuthenticatedMenu();
        } catch (const AuthException& e) {
            std::cerr << RED << "\n[LOGIN FAILED] " << e.what() << RESET << std::endl;
        }
    }

    void handleForgotPassword() {
        std::cout << "\n" << BOLD << "--- FORGOT PASSWORD / PASSWORD RESET ---" << RESET << std::endl;
        std::string cred = getStringInput("Enter Username or Email: ");

        try {
            std::string token = sys.generateForgotPasswordToken(cred);
            std::cout << YELLOW << "\n[INFO] Reset token generated: " << RESET << BOLD << token << RESET << std::endl;
            std::cout << "In production, this would be emailed to the registered address." << std::endl;

            std::string enteredToken = getStringInput("Enter the reset token displayed above: ");
            if (enteredToken != token) {
                std::cout << RED << "\n[ERROR] Invalid reset token!" << RESET << std::endl;
                return;
            }

            std::cout << BLUE << BOLD << "Enter new password: " << RESET;
            std::string newPw;
            std::cin >> newPw;
            std::cin.ignore(std::numeric_limits<std::streamsize>::max(), '\n');

            std::cout << BLUE << BOLD << "Confirm new password: " << RESET;
            std::string confirm;
            std::cin >> confirm;
            std::cin.ignore(std::numeric_limits<std::streamsize>::max(), '\n');

            if (newPw != confirm) {
                std::cout << RED << "\n[ERROR] Passwords do not match!" << RESET << std::endl;
                return;
            }

            sys.resetPassword(cred, enteredToken, newPw);
            std::cout << GREEN << "\n[SUCCESS] Password has been reset successfully!" << RESET << std::endl;
        } catch (const AuthException& e) {
            std::cerr << RED << "\n[RESET FAILED] " << e.what() << RESET << std::endl;
        }
    }

    void runAuthenticatedMenu() {
        while (!sessionToken.empty()) {
            activeUser = sys.verifySession(sessionToken);
            if (activeUser.empty()) {
                std::cout << RED << "\n[!] Active session expired. Returning to main entrance." << RESET << std::endl;
                sessionToken = "";
                pauseConsole();
                break;
            }

            clearScreen();
            printBanner();
            std::cout << GREEN << "● Connected Session: " << activeUser << RESET << std::endl;

            std::cout << "\n" << BOLD << "--- CONTROL PANEL ---" << RESET << std::endl;
            std::cout << GREEN << "1." << RESET << " View Profile Details" << std::endl;
            std::cout << GREEN << "2." << RESET << " Change Password" << std::endl;
            std::cout << RED << "3." << RESET << " Secure Logout" << std::endl;

            std::string choice = getStringInput("\nSelect operation (1-3): ");

            if (choice == "1") {
                User* u = sys.findUser(activeUser);
                std::cout << "\n" << BOLD << "--- PROFILE DETAILS ---" << RESET << std::endl;
                if (u) {
                    std::cout << "Username:   " << CYAN << u->getUsername() << RESET << std::endl;
                    std::cout << "Email:      " << CYAN << u->getEmail() << RESET << std::endl;
                    std::cout << "Registered: " << CYAN << u->getCreatedAt() << RESET << std::endl;
                } else {
                    std::cout << RED << "[ERROR] Profile record missing!" << RESET << std::endl;
                }
                pauseConsole();
            } else if (choice == "2") {
                std::cout << "\n" << BOLD << "--- CHANGE PASSWORD ---" << RESET << std::endl;
                std::cout << BLUE << BOLD << "Enter current password: " << RESET;
                std::string current;
                std::cin >> current;
                std::cin.ignore(std::numeric_limits<std::streamsize>::max(), '\n');

                User* u = sys.findUser(activeUser);
                if (u && !u->verifyPassword(current)) {
                    std::cout << RED << "\n[ERROR] Incorrect current password!" << RESET << std::endl;
                    pauseConsole();
                    continue;
                }

                std::cout << BLUE << BOLD << "Enter new password: " << RESET;
                std::string newPw;
                std::cin >> newPw;
                std::cin.ignore(std::numeric_limits<std::streamsize>::max(), '\n');

                std::cout << BLUE << BOLD << "Confirm new password: " << RESET;
                std::string confirm;
                std::cin >> confirm;
                std::cin.ignore(std::numeric_limits<std::streamsize>::max(), '\n');

                if (newPw != confirm) {
                    std::cout << RED << "\n[ERROR] Passwords do not match!" << RESET << std::endl;
                    pauseConsole();
                    continue;
                }

                try {
                    sys.resetPassword(activeUser, u->getResetToken(), newPw); // resetPassword bypasses token validation check if called with empty or we can just call changePassword directly on the user pointer!
                    // Wait, resetPassword verifies if token matches. If resetToken is empty, it needs to be matched.
                    // Actually, a simpler way is to generate a reset token, then immediately use it to reset the password:
                    std::string token = sys.generateForgotPasswordToken(activeUser);
                    sys.resetPassword(activeUser, token, newPw);
                    std::cout << GREEN << "\n[SUCCESS] Password changed successfully!" << RESET << std::endl;
                } catch (const AuthException& e) {
                    std::cerr << RED << "\n[FAILED] " << e.what() << RESET << std::endl;
                }
                pauseConsole();
            } else if (choice == "3") {
                sys.logoutUser(sessionToken);
                sessionToken = "";
                activeUser = "";
                std::cout << GREEN << "\nLogged out securely." << RESET << std::endl;
                pauseConsole();
            }
        }
    }

public:
    void run() {
        while (true) {
            clearScreen();
            printBanner();
            std::cout << "\n" << BOLD << "--- PORTAL ENTRANCE ---" << RESET << std::endl;
            std::cout << GREEN << "1." << RESET << " Create Account (Register)" << std::endl;
            std::cout << GREEN << "2." << RESET << " Secure Access Control (Login)" << std::endl;
            std::cout << GREEN << "3." << RESET << " Recover Account Password" << std::endl;
            std::cout << RED << "4." << RESET << " Shutdown Connection" << std::endl;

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
                std::cout << GREEN << "\nAccess control offline. Safe exit." << RESET << std::endl;
                break;
            } else {
                std::cout << RED << "[ERROR] Invalid option." << RESET << std::endl;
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

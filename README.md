# Task 2 - Login and Registration System in C++

A production-ready, secure CLI Login and Registration system developed in C++17. It features salted SHA-256 password hashing, validation criteria, session expiration control, forgot-password helper token flows, flat-file database persistence, and structured logging.

---

## Folder Structure

```
Task-2-Login-Registration-System/
├── src/
│   ├── main.cpp          # Main interactive CLI client portal
│   ├── Config.h          # Security rules and database configurations
│   ├── Exceptions.h      # Custom authentication exceptions hierarchy
│   ├── Logger.h          # Logging configuration declaration
│   ├── Logger.cpp        # Log writer class implementation
│   ├── User.h            # User model and SHA-256 hash declaration
│   ├── User.cpp          # User operations and serialization
│   ├── Session.h         # Session model and duration limits declaration
│   ├── Session.cpp       # Session serialization and hex token generator
│   ├── AuthSystem.h      # AuthSystem coordinator engine declaration
│   └── AuthSystem.cpp    # DB file loading, duplicate detection, and resets
├── tests/
│   └── test_auth.cpp     # Unit test suite verifying registration & login flows
├── Makefile              # Portable build file for project compilation
└── README.md             # This documentation file
```

---

## Dependencies

- **Compiler**: `g++` supporting C++17 (e.g. MinGW-w64 on Windows).
- **Make**: `mingw32-make` or standard `make`.
- **Runtimes**: C++ standard libraries (`iostream`, `fstream`, `sstream`, `chrono`, `random`, `algorithm`, `vector`, `iomanip`, `mutex`, `regex`).

---

## Installation & Build Instructions

1. **Verify Developer Tools**:
   Ensure `g++` and `make` (or `mingw32-make`) are available in PATH.
   ```powershell
   g++ --version
   mingw32-make --version
   ```

2. **Build the Main Application**:
   Compile the source files to produce the `auth_system.exe` binary:
   ```powershell
   mingw32-make
   ```

3. **Build the Unit Tests**:
   Compile the test harness to produce the `test_auth.exe` binary:
   ```powershell
   mingw32-make test
   ```

---

## Execution Instructions

1. **Run the Portal Entrance**:
   Launch the secure entrance application:
   ```powershell
   .\auth_system.exe
   ```

2. **Run the Test Suite**:
   Run the unit assertions:
   ```powershell
   .\test_auth.exe
   ```

---

## Security & Architectural Design

1. **Salting & Hashing**: Password records are protected via a unique, randomized 16-character salt concatenated with the password, then hashed via a custom implementation of the standard **SHA-256** hash algorithm. Plaintext passwords are never persisted.
2. **Persistence**: Users and active sessions are stored in local flat-file databases (`users.dat` and `sessions.dat`) with custom serialization.
3. **Session Management**: Session tokens are 128-bit random hex strings. Expired sessions (older than 300 seconds) are automatically swept on verification sweeps.
4. **Resiliency**: Custom exception structures handle input errors gracefully without crash states. Failed attempts are audited in `auth_system.log`.

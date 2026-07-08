# Login and Registration System in C++

An optimized, single-file CLI Login and Registration system developed in C++17. It features salted SHA-256 password hashing, validation criteria, session expiration control, forgot-password helper token flows, flat-file database persistence, and structured logging.

---

## File Structure

```
CodeAlpha_LoginSystem/
├── loginsystem.cpp    # Main single-file interactive login system portal
├── Makefile           # Portable build file for project compilation
└── README.md          # Project documentation
```

---

## Dependencies

- **Compiler**: `g++` supporting C++17 (e.g. MinGW-w64 on Windows or GCC on Linux/macOS).
- **Runtimes**: C++ standard libraries (`iostream`, `fstream`, `sstream`, `string`, `vector`, `exception`, `chrono`, `iomanip`, `random`, `algorithm`, `regex`, `limits`, `cstdlib`, `cctype`, `cstdint`).

---

## Installation & Build Instructions

1. **Verify Developer Tools**:
   Ensure `g++` is available in your PATH:
   ```powershell
   g++ --version
   ```

2. **Build the Application**:
   - **Using Make**:
     ```powershell
     mingw32-make
     ```
   - **Direct Compilation (Windows)**:
     ```powershell
     g++ -std=c++17 -Wall -Wextra loginsystem.cpp -o loginsystem.exe
     ```
   - **Direct Compilation (Linux/macOS)**:
     ```bash
     g++ -std=c++17 -Wall -Wextra loginsystem.cpp -o loginsystem
     ```

---

## Execution Instructions

1. **Run the Portal**:
   Launch the command line interactive portal:
   - **Windows**:
     ```powershell
     .\loginsystem.exe
     ```
   - **Linux/macOS**:
     ```bash
     ./loginsystem
     ```

---

## Security & Architectural Design

1. **Salting & Hashing**: Password records are protected via a unique, randomized 16-character salt concatenated with the password, then hashed via a custom implementation of the standard **SHA-256** hash algorithm. Plaintext passwords are never persisted.
2. **Persistence**: Users and active sessions are stored in local flat-file databases (`users.dat` and `sessions.dat`) with custom serialization.
3. **Session Management**: Session tokens are 128-bit random hex strings. Expired sessions (older than 300 seconds) are automatically swept on verification sweeps.
4. **Resiliency**: Custom exception structures handle input errors gracefully without crash states. Failed attempts are audited in `auth_system.log`.

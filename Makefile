CXX = g++
CXXFLAGS = -std=c++17 -Wall -Wextra -Isrc

SRCS = src/User.cpp src/Session.cpp src/AuthSystem.cpp src/Logger.cpp
MAIN = src/main.cpp
TEST = tests/test_auth.cpp

all: auth_system

auth_system:
	$(CXX) $(CXXFLAGS) $(SRCS) $(MAIN) -o auth_system.exe

test:
	$(CXX) $(CXXFLAGS) $(SRCS) $(TEST) -o test_auth.exe

clean:
	@del /Q auth_system.exe test_auth.exe *.log *.dat 2>nul || rm -f auth_system.exe test_auth.exe *.log *.dat

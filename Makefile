CXX = g++
CXXFLAGS = -std=c++17 -Wall -Wextra

all: loginsystem

loginsystem:
	$(CXX) $(CXXFLAGS) loginsystem.cpp -o loginsystem.exe

clean:
	@del /Q loginsystem.exe *.log *.dat 2>nul || rm -f loginsystem.exe *.log *.dat

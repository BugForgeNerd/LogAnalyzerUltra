CXX ?= g++
CXXFLAGS ?= -std=c++17 -O2 -Wall -Wextra -pedantic
LDFLAGS ?=

TARGET := loganalyzer-ultra
TARGET_WIN := $(TARGET).exe
SRCS := loganalyzer_ultra.cpp cache_storage.cpp
OBJS := $(SRCS:.cpp=.o)

ifeq ($(OS),Windows_NT)
    EXE := $(TARGET_WIN)
else
    EXE := $(TARGET)
endif

.PHONY: all clean

all: $(EXE)

$(TARGET): $(OBJS)
	$(CXX) $(OBJS) -o $@ $(LDFLAGS)

$(TARGET_WIN): $(OBJS)
	$(CXX) $(OBJS) -o $@ $(LDFLAGS)

%.o: %.cpp cache_storage.h
	$(CXX) $(CXXFLAGS) -c $< -o $@

clean:
	rm -f $(OBJS) $(TARGET) $(TARGET_WIN)

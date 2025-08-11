# Makefile for atcah_mac example
CC = gcc
CFLAGS = -Wall -Wextra -std=c99 -g
LDFLAGS = -lcryptoauth -lssl -lcrypto

# Adjust these paths based on your cryptoauthlib installation
CRYPTOAUTH_SOURCE = ../cryptoauthlib/lib
CRYPTOAUTH_BUILD = ../cryptoauthlib/build
CRYPTOAUTH_LIB = $(CRYPTOAUTH_BUILD)/lib

# If you installed cryptoauthlib system-wide, use these instead:
# CRYPTOAUTH_INCLUDE = /usr/local/include
# CRYPTOAUTH_LIB = /usr/local/lib

# Need both the source lib directory AND the build directory for generated headers
INCLUDES = -I$(CRYPTOAUTH_SOURCE) -I$(CRYPTOAUTH_BUILD)
LIBPATH = -L$(CRYPTOAUTH_LIB)

TARGET = atcah_mac_example
SOURCE = atcah_mac_example.c

.PHONY: all clean

all: $(TARGET)

$(TARGET): $(SOURCE)
	$(CC) $(CFLAGS) $(INCLUDES) -o $@ $< $(LIBPATH) $(LDFLAGS)

run: $(TARGET)
	LD_LIBRARY_PATH=$(CRYPTOAUTH_LIB):$LD_LIBRARY_PATH ./$(TARGET)

clean:
	rm -f $(TARGET)

install-deps:
	sudo apt-get update
	sudo apt-get install libssl-dev build-essential cmake

help:
	@echo "Available targets:"
	@echo "  all          - Build the example"
	@echo "  run          - Build and run the example"
	@echo "  clean        - Remove built files"
	@echo "  install-deps - Install required dependencies"
	@echo "  help         - Show this help message"

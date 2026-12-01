CC ?= cc
CFLAGS ?= -O2 -Wall -Wextra
BIN := build

.PHONY: all demo clean
all: $(BIN)/index-server $(BIN)/peer

$(BIN):
	mkdir -p $@

$(BIN)/index-server: src/index_server.c | $(BIN)
	$(CC) $(CPPFLAGS) $(CFLAGS) -o $@ $< $(LDFLAGS) -lcjson

$(BIN)/peer: src/peer.c | $(BIN)
	$(CC) $(CPPFLAGS) $(CFLAGS) -Wno-deprecated-declarations -o $@ $< $(LDFLAGS) -lcjson -lcrypto

demo: all
	python3 examples/demo.py

clean:
	$(RM) $(BIN)/index-server $(BIN)/peer

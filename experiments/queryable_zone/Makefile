CXX ?= g++
CXXFLAGS ?= -O3 -std=c++17 -Wall -Wextra -Wpedantic
LDLIBS = -lldns -llz4 -lzstd -lcrypto -pthread

# Optional pinned parser dependency, e.g. make SIMDZONE_DIR=/path/to/simdzone.
ifneq ($(SIMDZONE_DIR),)
CXXFLAGS += -DZIMDB_USE_SIMDZONE -I$(SIMDZONE_DIR)/include -I$(SIMDZONE_DIR)/build/include
LDLIBS += $(SIMDZONE_DIR)/build/libzone.a
endif

all: native_zone

CORE_SOURCES = native_zone.cpp program_load.cpp parallel_load.cpp $(wildcard *.inc)

native_zone: $(CORE_SOURCES)
	$(CXX) $(CXXFLAGS) -o $@ $< $(LDLIBS)

check: native_zone
	./native_zone rule-fixture-selftest
	python3 ../../tests/native/test_current_publication.py
	ZIMDB_BINARY="$(CURDIR)/native_zone" python3 ../../tests/native/test_rule_loader.py
	ZIMDB_BINARY="$(CURDIR)/native_zone" python3 ../../tests/native/verify_crud.py unit

clean:
	rm -f native_zone

.PHONY: all clean check

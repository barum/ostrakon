# common/java — shared Java primitives (com.ostrakon.common).
#
# Targets:
#   make test   - compile Keccak and run the upstream known-answer tests
#                 (NIST ACVP SHAKE-256 subset in ../../tools/upstream-vectors/data/,
#                 TESS-00053)
#   make clean  - remove build output
#
# Consuming projects (ostrakon-hash/java, ostrakon-seal/java) compile
# Keccak.java themselves; this Makefile only validates common/java on its own.

JAVAC ?= javac
JAVA  ?= java

BUILD    := build
KAT_DATA ?= ../../tools/upstream-vectors/data

.PHONY: build test clean

build:
	@mkdir -p $(BUILD)
	$(JAVAC) -d $(BUILD) -implicit:none \
		com/ostrakon/common/Keccak.java \
		test/com/ostrakon/common/KeccakUpstreamKatTest.java

test: build
	$(JAVA) -cp $(BUILD) com.ostrakon.common.KeccakUpstreamKatTest $(KAT_DATA)

clean:
	rm -rf $(BUILD)

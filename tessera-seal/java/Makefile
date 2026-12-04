# TesseraSeal Java reference implementation
#
# Uses Java 24+ stdlib (javax.crypto.KEM ML-KEM-1024, AES-GCM,
# ChaCha20-Poly1305, MessageDigest SHA3-256, Mac HmacSHA3-256) plus
# com.tessera.common.Keccak (SHAKE-256) from ../../common/java/.
# No external dependencies (no BouncyCastle). Runs on JDK 24 through 27
# without JVM flags (TSEAL-00052).

JAVAC ?= javac
JAVA  ?= java

COMMON_SRC   := ../../common/java
COMMON_BUILD := build-common

SRC_MAIN := src/main/java/com/tessera/seal
SRC_TEST := src/test/java/com/tessera/seal
BUILD    := build

.PHONY: build test clean test_build

build:
	@mkdir -p $(COMMON_BUILD) $(BUILD)
	$(JAVAC) -d $(COMMON_BUILD) -implicit:none \
		$(COMMON_SRC)/com/tessera/common/Keccak.java
	$(JAVAC) -d $(BUILD) -cp $(COMMON_BUILD) -implicit:none $(SRC_MAIN)/TesseraSeal.java

test_build: build
	$(JAVAC) -d $(BUILD) -cp $(BUILD):$(COMMON_BUILD) -implicit:none $(SRC_TEST)/TesseraSealTest.java

test: test_build
	$(JAVA) -cp $(BUILD):$(COMMON_BUILD) com.tessera.seal.TesseraSealTest

clean:
	rm -rf $(BUILD) $(COMMON_BUILD)

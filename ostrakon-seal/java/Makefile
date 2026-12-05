# OstrakonSeal Java reference implementation
#
# Uses Java 24+ stdlib (javax.crypto.KEM ML-KEM-1024, AES-GCM,
# ChaCha20-Poly1305, MessageDigest SHA3-256 with HMAC written over it) plus
# com.ostrakon.common.Keccak (SHAKE-256) from ../../common/java/.
# No external dependencies (no BouncyCastle). Runs on JDK 24 through 27
# without JVM flags (TSEAL-00052).

JAVAC ?= javac
JAVA  ?= java

COMMON_SRC   := ../../common/java
COMMON_BUILD := build-common

SRC_MAIN := src/main/java/com/ostrakon/seal
SRC_TEST := src/test/java/com/ostrakon/seal
BUILD    := build

.PHONY: build test clean test_build

build:
	@mkdir -p $(COMMON_BUILD) $(BUILD)
	$(JAVAC) -d $(COMMON_BUILD) -implicit:none \
		$(COMMON_SRC)/com/ostrakon/common/Keccak.java
	$(JAVAC) -d $(BUILD) -cp $(COMMON_BUILD) -implicit:none $(SRC_MAIN)/OstrakonSeal.java

test_build: build
	$(JAVAC) -d $(BUILD) -cp $(BUILD):$(COMMON_BUILD) -implicit:none $(SRC_TEST)/OstrakonSealTest.java

test: test_build
	$(JAVA) -cp $(BUILD):$(COMMON_BUILD) com.ostrakon.seal.OstrakonSealTest

clean:
	rm -rf $(BUILD) $(COMMON_BUILD)

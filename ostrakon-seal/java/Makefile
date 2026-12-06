# OstrakonSeal Java reference implementation
#
# v1 (src/main): Java 24+ stdlib (javax.crypto.KEM ML-KEM-1024, AES-GCM,
# ChaCha20-Poly1305, MessageDigest SHA3-256 with HMAC written over it) plus
# com.ostrakon.common.Keccak (SHAKE-256) from ../../common/java/.
# No external dependencies (no BouncyCastle). Runs on JDK 24 through 27
# without JVM flags (TSEAL-00052).
#
# v2 DRAFT (src/v2, TSEAL-00096): OstrakonSealV2, profile 0x01 and (TSEAL-00116)
# profile 0x02 with the P-384 half from SunEC, needs JDK 25+
# (seed-only ML-DSA-87 PKCS#8 import; decision TSEAL-00093). Compiled with
# --release 25 so no newer API slips in. `make test` runs v1 and v2;
# `make test-v1` alone is the JDK 24 leg.

JAVAC ?= javac
JAVA  ?= java

COMMON_SRC   := ../../common/java
COMMON_BUILD := build-common

SRC_MAIN := src/main/java/com/ostrakon/seal
SRC_TEST := src/test/java/com/ostrakon/seal
SRC_V2      := src/v2/java/com/ostrakon/seal
SRC_V2_TEST := src/test-v2/java/com/ostrakon/seal
BUILD    := build
BUILD_V2 := build-v2

.PHONY: build build-v2 test test-v1 test-v2 clean test_build test_build_v2 jdk-v2

build:
	@mkdir -p $(COMMON_BUILD) $(BUILD)
	$(JAVAC) -d $(COMMON_BUILD) -implicit:none \
		$(COMMON_SRC)/com/ostrakon/common/Keccak.java
	$(JAVAC) -d $(BUILD) -cp $(COMMON_BUILD) -implicit:none $(SRC_MAIN)/OstrakonSeal.java

test_build: build
	$(JAVAC) -d $(BUILD) -cp $(BUILD):$(COMMON_BUILD) -implicit:none $(SRC_TEST)/OstrakonSealTest.java

test-v1: test_build
	$(JAVA) -cp $(BUILD):$(COMMON_BUILD) com.ostrakon.seal.OstrakonSealTest

# The v2 draft needs JDK 25+: fail loudly on an older javac rather than skip.
jdk-v2:
	@v=$$($(JAVAC) -version 2>&1 | sed -E 's/^javac ([0-9]+).*/\1/'); \
	if [ "$$v" -lt 25 ] 2>/dev/null || ! [ "$$v" -eq "$$v" ] 2>/dev/null; then \
		echo "OstrakonSeal v2 (Java) needs JDK 25+, found javac '$$v'; run 'make test-v1' on JDK 24" >&2; exit 1; \
	fi

build-v2: build jdk-v2
	@mkdir -p $(BUILD_V2)
	$(JAVAC) --release 25 -d $(BUILD_V2) -cp $(BUILD):$(COMMON_BUILD) -implicit:none \
		$(SRC_V2)/SealV2Primitives.java $(SRC_V2)/OstrakonSealV2.java

test_build_v2: build-v2
	$(JAVAC) --release 25 -d $(BUILD_V2) -cp $(BUILD_V2):$(BUILD):$(COMMON_BUILD) -implicit:none \
		$(SRC_V2_TEST)/Json.java $(SRC_V2_TEST)/OstrakonSealV2Test.java

# OSTRAKON_SEAL_V2_INTEROP=require makes the Python interop test mandatory;
# OSTRAKON_PYTHON names the interpreter (Python 3.11+, cryptography >= 51).
test-v2: test_build_v2
	$(JAVA) -cp $(BUILD_V2):$(BUILD):$(COMMON_BUILD) com.ostrakon.seal.OstrakonSealV2Test

test: test-v1 test-v2

clean:
	rm -rf $(BUILD) $(BUILD_V2) $(COMMON_BUILD)

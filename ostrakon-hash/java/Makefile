# OstrakonHash Java reference implementation
#
# Depends on com.ostrakon.common.Keccak from ../../common/java/.
#
# Targets:
#   make build  - compile common + main + test sources
#   make test   - run the test suite
#   make clean  - remove build dirs

JAVAC ?= javac
JAVA  ?= java

COMMON_SRC := ../../common/java
COMMON_BUILD := build-common

SRC_MAIN := src/main/java/com/ostrakon/hash
SRC_TEST := src/test/java/com/ostrakon/hash
BUILD    := build

.PHONY: build test clean

build:
	@mkdir -p $(COMMON_BUILD) $(BUILD)
	$(JAVAC) -d $(COMMON_BUILD) -implicit:none \
		$(COMMON_SRC)/com/ostrakon/common/Keccak.java
	$(JAVAC) -d $(BUILD) -cp $(COMMON_BUILD) -implicit:none \
		$(SRC_MAIN)/OstrakonHash.java \
		$(SRC_MAIN)/OstrakonHashCodec.java \
		$(SRC_MAIN)/OstrakonHashGenerator.java
	$(JAVAC) -d $(BUILD) -cp $(BUILD):$(COMMON_BUILD) -implicit:none \
		$(SRC_TEST)/OstrakonHashTest.java

test: build
	$(JAVA) -cp $(BUILD):$(COMMON_BUILD) com.ostrakon.hash.OstrakonHashTest

clean:
	rm -rf $(BUILD) $(COMMON_BUILD)

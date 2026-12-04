# Cross-project Java conformance runner.

JAVAC ?= javac
JAVA  ?= java

REPO_ROOT  := ../../..
COMMON_SRC := $(REPO_ROOT)/common/java
OSTRAKON_ID_SRC   := $(REPO_ROOT)/ostrakon-id/java/src/main/java/com/ostrakon/id
OSTRAKON_HASH_SRC := $(REPO_ROOT)/ostrakon-hash/java/src/main/java/com/ostrakon/hash

SRC_MAIN := src/main/java/com/ostrakon/conformance
BUILD    := build

.PHONY: build run clean

build:
	@mkdir -p $(BUILD)
	$(JAVAC) -d $(BUILD) -implicit:none \
		$(COMMON_SRC)/com/ostrakon/common/Keccak.java \
		$(OSTRAKON_ID_SRC)/OstrakonId.java \
		$(OSTRAKON_ID_SRC)/Codec.java \
		$(OSTRAKON_ID_SRC)/StandardGenerator.java \
		$(OSTRAKON_ID_SRC)/HLCGenerator.java \
		$(OSTRAKON_HASH_SRC)/OstrakonHash.java \
		$(OSTRAKON_HASH_SRC)/OstrakonHashCodec.java \
		$(SRC_MAIN)/ConformanceRunner.java

run: build
	$(JAVA) -cp $(BUILD) com.ostrakon.conformance.ConformanceRunner $(ARGS)

clean:
	rm -rf $(BUILD)

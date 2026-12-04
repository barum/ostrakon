# OstrakonID Java reference implementation
#
# Targets:
#   make build  - compile main + test sources
#   make test   - run the test suite
#   make bench  - run the benchmark harness
#   make clean  - remove build/

JAVAC ?= javac
JAVA  ?= java

SRC_MAIN := src/main/java/com/ostrakon/id
SRC_TEST := src/test/java/com/ostrakon/id
BUILD    := build

JFLAGS_BUILD := -d $(BUILD) -implicit:none

.PHONY: build test bench fuzz clean

build:
	@mkdir -p $(BUILD)
	$(JAVAC) $(JFLAGS_BUILD) \
		$(SRC_MAIN)/OstrakonId.java \
		$(SRC_MAIN)/Codec.java \
		$(SRC_MAIN)/StandardGenerator.java \
		$(SRC_MAIN)/SynchronizedStandardGenerator.java \
		$(SRC_MAIN)/HLCGenerator.java \
		$(SRC_MAIN)/Bench.java \
		$(SRC_MAIN)/FuzzDecode.java
	$(JAVAC) -d $(BUILD) -cp $(BUILD) -implicit:none \
		$(SRC_TEST)/OstrakonIdTest.java

test: build
	$(JAVA) -cp $(BUILD) com.ostrakon.id.OstrakonIdTest

bench: build
	$(JAVA) -cp $(BUILD) com.ostrakon.id.Bench

fuzz: build
	$(JAVA) -cp $(BUILD) com.ostrakon.id.FuzzDecode

clean:
	rm -rf $(BUILD)

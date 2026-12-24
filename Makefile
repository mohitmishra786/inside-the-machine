# Every target except lab and image expects the tools of docker/Dockerfile.
# "make lab CH=05" opens a shell that has them.
CH ?= 05
N ?= 1
PY = python3
STAGE = $(shell cat code/ch$(CH)/image 2>/dev/null || echo lab)
RIGHTS = $(shell cat code/ch$(CH)/rights 2>/dev/null)

.PHONY: help exercise image lab

help:
	@sed -n 's/^    make/make/p' code/README.md

# make ch05: build the targets and the programs of the chapter
ch%:
	$(PY) targets/build.py --chapter $*
	@mkdir -p build/tools
	@if [ -f code/ch$*/build.sh ]; then sh -ex code/ch$*/build.sh build/tools; fi

# make test-ch05: compare the targets with their specs, then run the tests
test-ch%: ch%
	$(PY) targets/verify.py --chapter $*
	$(PY) code/ch$*/tests/test_ch$*.py

# make results-ch05: write the output that the chapter prints
results-ch%: ch%
	$(PY) code/ch$*/capture.py

exercise:
	$(PY) code/ch$(CH)/check.py $(N)

image:
	docker build --target $(STAGE) -t inside-the-machine:$(STAGE) docker

# A normal user, no network, and only the rights listed in code/chNN/rights.
# The repository is mounted, so answers written inside are kept.
# ANCHOR: lab
lab: image
	docker run --rm -it --network none --cap-drop ALL $(RIGHTS) \
	  --security-opt no-new-privileges -e CH=$(CH) \
	  -v "$(CURDIR):/book" -w /book inside-the-machine:$(STAGE) \
	  sh -c 'make ch$(CH) && exec bash'
# ANCHOR_END: lab

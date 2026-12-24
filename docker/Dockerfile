# The pinned toolchain of the book.
#
#   build    compiles the targets
#   lab      build plus the analysis tools, runs as a normal user
#   ghidra   lab plus Ghidra (chapter 6)
#   tracing  lab plus Frida and ltrace (chapter 8)
#   disguise lab plus FLOSS and a compiler for Windows (chapter 10)
#   languages lab plus Go and Rust (chapter 11)
#   packing  lab plus UPX (chapter 12)
#   firmware lab plus a compiler for Cortex-M, QEMU and squashfs (chapter 14)
#   symbolic lab plus Unicorn and angr (chapter 15)
#   unknown  lab plus YARA (chapter 16)
#
# The base image is fixed by digest and the packages by snapshot date, so
# two builds on different days give the same compiler and the same libc.
FROM debian:trixie-20261218-slim@sha256:faa19aad47c2bab02ff384beff2e98af8a452d6a089015a639b502e123d48979 AS build
ARG SNAPSHOT=20261218T000000Z
RUN rm -f /etc/apt/sources.list.d/* \
 && s=http://snapshot.debian.org/archive \
 && echo "deb [check-valid-until=no] $s/debian/$SNAPSHOT trixie main" > /etc/apt/sources.list \
 && echo "deb [check-valid-until=no] $s/debian-security/$SNAPSHOT trixie-security main" >> /etc/apt/sources.list \
 && echo 'Acquire::Retries "10";' > /etc/apt/apt.conf.d/80retries \
 && apt-get update -qq \
 && apt-get install -y -qq --no-install-recommends \
      g++ gcc libc6-dev make python3 \
 && rm -rf /var/lib/apt/lists/*
WORKDIR /book

FROM build AS lab
ARG SNAPSHOT=20261218T000000Z
RUN apt-get update -qq \
 && apt-get install -y -qq --no-install-recommends \
      binutils-multiarch clang libclang-rt-dev file gdb graphviz less strace vim-tiny xxd \
 && rm -rf /var/lib/apt/lists/*
# Chapter 5 matches a program against the library of an older release.
COPY old-glibc.sha256 /tmp/
RUN a=$(dpkg --print-architecture) && cd /tmp \
 && f=libc6-dev_2.36-9+deb12u14_$a.deb \
 && python3 -c 'import sys, urllib.request as u; u.urlretrieve(*sys.argv[1:])' \
      "http://snapshot.debian.org/archive/debian/$SNAPSHOT/pool/main/g/glibc/$f" "$f" \
 && grep "$f" old-glibc.sha256 | sha256sum -c \
 && dpkg-deb -x "$f" old && mkdir -p /opt/glibc-2.36 \
 && mv old/usr/lib/*/libc.a /opt/glibc-2.36/ && rm -rf old "$f" old-glibc.sha256
RUN useradd --create-home --uid 1000 reader
USER reader

#   ghidra   lab plus Ghidra, for the chapters that use a decompiler
FROM lab AS ghidra-files
USER root
RUN apt-get update -qq \
 && apt-get install -y -qq --no-install-recommends bison flex g++ unzip zlib1g-dev
WORKDIR /opt
ADD --checksum=sha256:2c2cd776db3c1f6a097ba418922378ac3649cadd5e844a6f5f088ae628a7be67 \
    https://github.com/NationalSecurityAgency/ghidra/releases/download/Ghidra_12.2_build/ghidra_12.2_PUBLIC_20261016.zip \
    ghidra.zip
RUN unzip -q ghidra.zip && rm ghidra.zip && mv ghidra_12.2_PUBLIC ghidra
# The release has the decompiler for x86-64 only. Build it for Arm64.
RUN cd ghidra/Ghidra/Features/Decompiler \
 && if [ "$(uname -m)" = aarch64 ]; then \
      make -C src/decompile/cpp -j"$(nproc)" ARCH_TYPE= ghidra_opt \
   && mkdir -p os/linux_arm_64 && mv src/decompile/cpp/ghidra_opt os/linux_arm_64/decompile \
   && make -C src/decompile/cpp clean; fi

FROM lab AS ghidra
USER root
ARG SNAPSHOT=20261218T000000Z
RUN apt-get update -qq \
 && apt-get install -y -qq --no-install-recommends openjdk-25-jdk-headless \
 && rm -rf /var/lib/apt/lists/*
COPY --from=ghidra-files /opt/ghidra /opt/ghidra
ENV PATH="/opt/ghidra/support:$PATH"
USER reader
# Two first starts at the same time would both try to create this directory.
RUN mkdir -p ~/.config/ghidra/ghidra_12.2_PUBLIC

# Frida comes as a Python wheel, which is a zip file.
FROM lab AS frida-amd64
ADD --checksum=sha256:67c937509fcf962d2b2d5711f552afd1eaf5fde52b6a0c48651430853923cd64 \
    https://files.pythonhosted.org/packages/cp37/f/frida/frida-17.32.3-cp37-abi3-manylinux1_x86_64.whl \
    /tmp/frida.zip

FROM lab AS frida-arm64
ADD --checksum=sha256:febe35bdaa165b419bce56d9d61b420572d7763c92987aab34ba494589fc2801 \
    https://files.pythonhosted.org/packages/cp37/f/frida/frida-17.32.3-cp37-abi3-manylinux2014_aarch64.whl \
    /tmp/frida.zip

FROM frida-$TARGETARCH AS tracing
USER root
ARG SNAPSHOT=20261218T000000Z
RUN apt-get update -qq \
 && apt-get install -y -qq --no-install-recommends ltrace \
 && rm -rf /var/lib/apt/lists/* \
 && python3 -m zipfile -e /tmp/frida.zip /usr/local/lib/python3.13/dist-packages \
 && rm /tmp/frida.zip
USER reader

# FLOSS for Linux exists for x86-64 only. On Arm64 this stage has the
# compiler for Windows programs and no FLOSS.
FROM lab AS floss-amd64
USER root
ADD --checksum=sha256:c449366960b688769b6510662cd6db6a3bf9edada4e8a8878056becd324df52c \
    https://github.com/mandiant/flare-floss/releases/download/v3.2.0/floss-v3.2.0-linux.zip \
    /tmp/floss.zip
RUN python3 -m zipfile -e /tmp/floss.zip /usr/local/bin \
 && chmod 755 /usr/local/bin/floss && rm /tmp/floss.zip

FROM lab AS floss-arm64
USER root

FROM floss-$TARGETARCH AS disguise
ARG SNAPSHOT=20261218T000000Z
RUN apt-get update -qq \
 && apt-get install -y -qq --no-install-recommends gcc-mingw-w64-x86-64-win32 \
 && rm -rf /var/lib/apt/lists/*
USER reader

FROM lab AS languages
USER root
ARG SNAPSHOT=20261218T000000Z
RUN apt-get update -qq \
 && apt-get install -y -qq --no-install-recommends golang-go rustc \
 && rm -rf /var/lib/apt/lists/*
USER reader

FROM lab AS packing
USER root
ARG SNAPSHOT=20261218T000000Z
RUN apt-get update -qq \
 && apt-get install -y -qq --no-install-recommends upx-ucl \
 && rm -rf /var/lib/apt/lists/*
USER reader

FROM lab AS firmware
USER root
ARG SNAPSHOT=20261218T000000Z
RUN apt-get update -qq \
 && apt-get install -y -qq --no-install-recommends \
      gcc-arm-none-eabi gdb-multiarch qemu-system-arm squashfs-tools \
 && rm -rf /var/lib/apt/lists/*
USER reader

FROM lab AS symbolic
USER root
ARG SNAPSHOT=20261218T000000Z
RUN apt-get update -qq \
 && apt-get install -y -qq --no-install-recommends python3-unicorn python3-pip \
 && rm -rf /var/lib/apt/lists/*
# angr and its dependencies, pinned by hash. The two files are the same
# versions; they differ only in the wheel for each processor.
COPY angr-x86_64.txt angr-aarch64.txt /tmp/
RUN f=/tmp/angr-$(dpkg --print-architecture | sed 's/amd64/x86_64/;s/arm64/aarch64/').txt \
 && pip install --no-cache-dir --break-system-packages --require-hashes -r "$f" \
 && rm /tmp/angr-*.txt
USER reader

FROM lab AS unknown
USER root
RUN apt-get update -qq \
 && apt-get install -y -qq --no-install-recommends yara \
 && rm -rf /var/lib/apt/lists/*
USER reader

FROM mcr.microsoft.com/devcontainers/cpp:1-debian-12

USER vscode

RUN <<EOF
echo "Types: deb deb-src
URIs: http://apt.llvm.org/bookworm
Suites: llvm-toolchain-bookworm-21
Components: main
Signed-By:
$(curl -fsSL https://apt.llvm.org/llvm-snapshot.gpg.key | sed -e 's/^$/./' -e 's/^/ /')" \
| sudo tee /etc/apt/sources.list.d/llvm-21.sources > /dev/null
EOF

RUN sudo apt-get update && sudo apt-get install -y --no-install-recommends \
    clang-21 \
    clang-format-21 \
    clang-tidy-21 \
    clangd-21 \
    libelf-dev \
    libssl-dev \
    zlib1g-dev \
    && sudo rm -rf /var/lib/apt/lists/*

ENV PATH="/usr/lib/llvm-21/bin:$PATH"

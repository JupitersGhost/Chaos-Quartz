#!/usr/bin/env bash
# Tools for verify.sh in a clean Fedora container (what the GitHub workflow runs). Fedora has no
# Nim package, so Nim comes from nim-lang.org's release tarball, checked against a pinned SHA-256.
set -euo pipefail
dnf -y -q install --setopt=install_weak_deps=False \
  git gcc make tar xz openssl openssl-devel python3 perl curl cargo rust \
  glslc vulkan-headers vulkan-loader-devel spirv-tools
NIM=2.4.4
NIM_SHA=8b6b8f7c633d2dd90051dbf22ab3b7cbac24a59d33dcf9a6426dceac2ac4ecd2
curl -fsSL --max-time 300 -o /tmp/nim.tar.xz "https://nim-lang.org/download/nim-$NIM-linux_x64.tar.xz"
echo "$NIM_SHA  /tmp/nim.tar.xz" | sha256sum -c -
tar -xJf /tmp/nim.tar.xz -C /opt
rm -f /tmp/nim.tar.xz
echo "/opt/nim-$NIM/bin"   # the caller puts this on PATH

#!/usr/bin/env bash
set -euo pipefail

TAG="${1:?usage: package-unix.sh <tag> <target> <bin-name>}"
TARGET="${2:?usage: package-unix.sh <tag> <target> <bin-name>}"
BIN_NAME="${3:?usage: package-unix.sh <tag> <target> <bin-name>}"

NAME="nxtract-${TARGET}"

rm -rf "dist/nxtract"
mkdir -p "dist/nxtract/licenses"
cp "target/release/${BIN_NAME}" "dist/nxtract/"
cp "target/release/nxtract-cli" "dist/nxtract/"
cp LICENSE "dist/nxtract/"
cp licenses/* "dist/nxtract/licenses/"
tar -C dist -czf "dist/${NAME}.tar.gz" "nxtract"

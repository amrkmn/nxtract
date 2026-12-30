#!/usr/bin/env bash
set -euo pipefail

TAG="${1:?usage: package-appimage.sh <tag> <target> <bin-name>}"
TARGET="${2:?usage: package-appimage.sh <tag> <target> <bin-name>}"
BIN_NAME="${3:?usage: package-appimage.sh <tag> <target> <bin-name>}"

APPIMAGETOOL_VERSION="${APPIMAGETOOL_VERSION:-1.9.1}"
REPO="${GITHUB_REPOSITORY:-amrkmn/nxtract}"
REPO_OWNER="${REPO%%/*}"
REPO_NAME="${REPO##*/}"
NAME="nxtract-${TARGET}"
UPDATE_INFO="gh-releases-zsync|${REPO_OWNER}|${REPO_NAME}|latest|nxtract-${TARGET}.AppImage.zsync"

rm -rf AppDir
mkdir -p \
  dist \
  AppDir/usr/bin \
  AppDir/usr/lib \
  AppDir/usr/share/applications \
  AppDir/usr/share/icons/hicolor/scalable/apps \
  AppDir/usr/share/licenses/nxtract/licenses

cp "target/release/${BIN_NAME}" AppDir/usr/bin/
cp "target/release/nxtract-cli" AppDir/usr/bin/
cp LICENSE AppDir/usr/share/licenses/nxtract/
cp licenses/* AppDir/usr/share/licenses/nxtract/licenses/
cp assets/linux/nxtract.desktop AppDir/nxtract.desktop
if [[ "${TAG}" =~ ^v?[0-9]+\.[0-9]+\.[0-9]+ ]]; then
  APP_VERSION="${TAG#v}"
else
  APP_VERSION="$(sed -n 's/^version = "\([^"]*\)".*/\1/p' Cargo.toml | head -n1)"
fi
if [ -n "${APP_VERSION}" ]; then
  sed -i '/^X-AppImage-Version=/d' AppDir/nxtract.desktop
  printf 'X-AppImage-Version=%s\n' "${APP_VERSION}" >> AppDir/nxtract.desktop
fi
cp AppDir/nxtract.desktop AppDir/usr/share/applications/nxtract.desktop
cp assets/linux/nxtract.svg AppDir/nxtract.svg
cp assets/linux/nxtract.svg AppDir/usr/share/icons/hicolor/scalable/apps/nxtract.svg
ln -sf nxtract.svg AppDir/.DirIcon

for lib in libxkbcommon.so.0 libxkbcommon-x11.so.0; do
  lib_path=$(ldd "target/release/${BIN_NAME}" | awk -v l="$lib" '$1 == l { print $3 }')
  if [ -n "$lib_path" ] && [ -f "$lib_path" ]; then
    cp -L "$lib_path" AppDir/usr/lib/
  fi
done

cat << 'EOF' > AppDir/AppRun
#!/bin/sh
HERE="$(dirname "$(readlink -f "$0")")"
export LD_LIBRARY_PATH="${LD_LIBRARY_PATH:+${LD_LIBRARY_PATH}:}${HERE}/usr/lib"
exec "${HERE}/usr/bin/nxtract" "$@"
EOF
chmod +x AppDir/AppRun

if [[ "${TARGET}" == *aarch64* ]] || [[ "${TARGET}" == *arm64* ]] || [[ "$(uname -m)" == "aarch64" ]]; then
  APPIMAGE_ARCH="aarch64"
else
  APPIMAGE_ARCH="x86_64"
fi
APPIMAGETOOL="appimagetool-${APPIMAGE_ARCH}.AppImage"

if [ ! -x "${APPIMAGETOOL}" ]; then
  curl -fSL -o "${APPIMAGETOOL}" \
    "https://github.com/AppImage/appimagetool/releases/download/${APPIMAGETOOL_VERSION}/${APPIMAGETOOL}"
  chmod +x "${APPIMAGETOOL}"
fi

(
  cd dist
  ARCH="${APPIMAGE_ARCH}" APPIMAGE_EXTRACT_AND_RUN=1 "../${APPIMAGETOOL}" \
    -u "${UPDATE_INFO}" \
    ../AppDir \
    "${NAME}.AppImage"
)

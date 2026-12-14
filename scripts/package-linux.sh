#!/usr/bin/env bash
# Build native Linux packages from the same one-file executable as the direct download.
set -euo pipefail
cd "$(dirname "$0")/.."

case "$(uname -m)" in
  x86_64)  label=x64;   deb_arch=amd64; rpm_arch=x86_64 ;;
  aarch64) label=arm64; deb_arch=arm64; rpm_arch=aarch64 ;;
  *) echo "Unsupported Linux architecture" >&2; exit 1 ;;
esac

version=$(python -c 'from core import __version__; print(__version__)')
[[ "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]
name=protonwg-studio
asset="release/ProtonWG-Studio-Linux-$label"
desktop="packaging/linux/$name.desktop"
binary=dist/ProtonWG-Studio
desktop-file-validate "$desktop"
test -x "$binary"
mkdir -p release
stage=$(mktemp -d /tmp/protonwg-package.XXXXXXXX)
trap 'rm -rf -- "$stage"' EXIT
export STUDIO_PAYLOAD="$stage/payload"
install -Dm755 "$binary" "$STUDIO_PAYLOAD/usr/bin/$name"
install -Dm644 "$desktop" "$STUDIO_PAYLOAD/usr/share/applications/$name.desktop"
install -Dm644 ui/assets/icon.png "$STUDIO_PAYLOAD/usr/share/pixmaps/$name.png"
install -Dm644 LICENSE "$STUDIO_PAYLOAD/usr/share/doc/$name/copyright"

cp -a "$STUDIO_PAYLOAD" "$stage/deb"
mkdir "$stage/deb/DEBIAN"
cat > "$stage/deb/DEBIAN/control" <<EOF
Package: $name
Version: $version-1
Section: net
Priority: optional
Architecture: $deb_arch
Maintainer: PouyaRN <PouyaRN@users.noreply.github.com>
Homepage: https://github.com/PouyaRN/protonwg-studio
Installed-Size: $(du -sk "$STUDIO_PAYLOAD" | cut -f1)
Depends: libc6, zlib1g
Recommends: gir1.2-gtk-3.0, gir1.2-webkit2-4.1, iputils-ping, xdg-utils
Description: Generate WireGuard configurations for Proton VPN
 Scan servers on your Proton VPN plan and manage configurations in a
 desktop window or the local browser.
EOF
dpkg-deb --build --root-owner-group -Zgzip -z1 "$stage/deb" "$stage/$name.deb"

# Stripping a PyInstaller ELF removes its embedded archive. Keep the binary intact.
cat > "$stage/$name.spec" <<'SPEC'
%global debug_package %{nil}
%global __os_install_post %{nil}
%global _build_id_links none
Name: protonwg-studio
Version: %{studio_version}
Release: 1
Summary: Generate WireGuard configurations for Proton VPN
License: GPL-3.0-only
URL: https://github.com/PouyaRN/protonwg-studio
Requires: glibc
Recommends: gtk3
Recommends: webkit2gtk4.1
Recommends: iputils
Recommends: xdg-utils

%description
Scan servers on your Proton VPN plan and manage configurations in a
desktop window or the local browser.

%install
mkdir -p "%{buildroot}"
cp -a "$STUDIO_PAYLOAD"/. "%{buildroot}/"

%files
%defattr(-,root,root,-)
/usr/bin/%{name}
/usr/share/applications/%{name}.desktop
/usr/share/pixmaps/%{name}.png
%license /usr/share/doc/%{name}/copyright
SPEC
rpmbuild -bb --quiet --define "_topdir $stage/rpm" --define "studio_version $version" \
  --define "_binary_payload w1.gzdio" "$stage/$name.spec"
rpm_file="$stage/rpm/RPMS/$rpm_arch/$name-$version-1.$rpm_arch.rpm"

# Verify both package layouts and execute the actual payloads before publishing.
test "$(dpkg-deb -f "$stage/$name.deb" Architecture)" = "$deb_arch"
test "$(dpkg-deb -f "$stage/$name.deb" Version)" = "$version-1"
test "$(rpm -qp --qf '%{ARCH}' "$rpm_file")" = "$rpm_arch"
test "$(rpm -qp --qf '%{VERSION}-%{RELEASE}' "$rpm_file")" = "$version-1"
dpkg-deb -x "$stage/$name.deb" "$stage/check-deb"
mkdir "$stage/check-rpm"
rpm2cpio "$rpm_file" | (cd "$stage/check-rpm" && cpio -idm --quiet)
for root in "$stage/check-deb" "$stage/check-rpm"; do
  cmp "$binary" "$root/usr/bin/$name"
  cmp "$desktop" "$root/usr/share/applications/$name.desktop"
  cmp ui/assets/icon.png "$root/usr/share/pixmaps/$name.png"
  "$root/usr/bin/$name" --check
done
install -m755 "$binary" "$asset"
install -m644 "$stage/$name.deb" "$asset.deb"
install -m644 "$rpm_file" "$asset.rpm"

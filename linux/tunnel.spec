# rpmbuild -bb --define "source_app $PWD/linux" --define "version_app 1.0.1" linux/tunnel.spec
Name:           tunnel-vpn
Version:        %{version_app}
Release:        1
Summary:        Interface simple pour AirVPN en WireGuard
License:        LicenseRef-Tous-droits-reserves
URL:            https://github.com/Loucaslbp/tunnel
BuildArch:      noarch

Requires:       python3 >= 3.11
Requires:       python3-gobject
Requires:       python3-cryptography
Requires:       gtk4
Requires:       libadwaita >= 1.5
Requires:       libsecret
Requires:       NetworkManager >= 1.42
Requires:       NetworkManager-libnm
Requires:       qrencode
Requires:       iputils
Requires:       hicolor-icon-theme
Recommends:     google-noto-color-emoji-fonts

%description
Connecte le PC à AirVPN en un clic, garde les clés dans le trousseau du système et prépare
les configs WireGuard des autres machines (NAS, téléphone).

%install
%{source_app}/installer.sh %{buildroot} %{version}

%files
/usr/bin/tunnel-vpn
/usr/share/tunnel-vpn/
/usr/share/applications/com.loucaslbp.Tunnel.desktop
/usr/share/icons/hicolor/scalable/apps/com.loucaslbp.Tunnel.svg

FROM scratch AS runtime-rpms
ADD --checksum=sha256:4a83bf63354bba5c222b072f98aefcb37d217a28510df32c34920e5e72918658 https://yum.oracle.com/repo/OracleLinux/OL9/baseos/latest/x86_64/getPackage/glib2-2.68.4-29.el9_9.2.x86_64.rpm /runtime-rpms/glib2-2.68.4-29.el9_9.2.x86_64.rpm
ADD --checksum=sha256:cbf291f55a8742b6176d6ff8dc9bfe580f23612c93fe3c7407271d1a53cc3f52 https://yum.oracle.com/repo/OracleLinux/OL9/baseos/latest/x86_64/getPackage/gnupg2-2.3.3-6.el9_9.x86_64.rpm /runtime-rpms/gnupg2-2.3.3-6.el9_9.x86_64.rpm
ADD --checksum=sha256:94288bd06c95526f4ab4db902c00778dea12386fd7b0b9ec92ffd34218b247bf https://yum.oracle.com/repo/OracleLinux/OL9/baseos/latest/x86_64/getPackage/libzstd-1.5.5-1.el9_9.1.x86_64.rpm /runtime-rpms/libzstd-1.5.5-1.el9_9.1.x86_64.rpm
ADD --checksum=sha256:a43e19eabea6162c627920573aa0356a88443ea8228c07d65a631cac4e1346ec https://yum.oracle.com/repo/OracleLinux/OL9/baseos/latest/x86_64/getPackage/openssl-3.5.10-1.0.1.el9_9.x86_64.rpm /runtime-rpms/openssl-3.5.10-1.0.1.el9_9.x86_64.rpm
ADD --checksum=sha256:697a7a06d1b884a2f945645edcc749fdde017f4464fd3c14f0a5408cccaf7f17 https://yum.oracle.com/repo/OracleLinux/OL9/baseos/latest/x86_64/getPackage/openssl-libs-3.5.10-1.0.1.el9_9.x86_64.rpm /runtime-rpms/openssl-libs-3.5.10-1.0.1.el9_9.x86_64.rpm
ADD --checksum=sha256:0ad7732acc9c5d38250b79bcbcf3550a6a9f922238894673d92dbc1a2de2bc38 https://yum.oracle.com/repo/OracleLinux/OL9/baseos/latest/x86_64/getPackage/rpm-4.16.1.3-45.el9_9.x86_64.rpm /runtime-rpms/rpm-4.16.1.3-45.el9_9.x86_64.rpm
ADD --checksum=sha256:31c2c1d86a4ac901f3be9b1b97d51d639b9854af0d9c6eb7b111a98ceafd2cde https://yum.oracle.com/repo/OracleLinux/OL9/baseos/latest/x86_64/getPackage/rpm-libs-4.16.1.3-45.el9_9.x86_64.rpm /runtime-rpms/rpm-libs-4.16.1.3-45.el9_9.x86_64.rpm
ADD --checksum=sha256:b03b465e102b068b95c59be1972aad94290a84d962412bce86b4cec170a655f7 https://yum.oracle.com/repo/OracleLinux/OL9/baseos/latest/x86_64/getPackage/zstd-1.5.5-1.el9_9.1.x86_64.rpm /runtime-rpms/zstd-1.5.5-1.el9_9.1.x86_64.rpm

ADD --checksum=sha256:9fddc5529d418e538674105bd2033984ef13f4dbd176476788c5b70e05b60867 https://yum.oracle.com/repo/OracleLinux/OL9/baseos/latest/x86_64/getPackage/glibc-2.34-290.0.1.el9_9.3.x86_64.rpm /runtime-rpms/glibc-2.34-290.0.1.el9_9.3.x86_64.rpm
ADD --checksum=sha256:24a81f1809e71587c83763984644b00630c76e1662d21931a89e6f8cb2151688 https://yum.oracle.com/repo/OracleLinux/OL9/baseos/latest/x86_64/getPackage/glibc-common-2.34-290.0.1.el9_9.3.x86_64.rpm /runtime-rpms/glibc-common-2.34-290.0.1.el9_9.3.x86_64.rpm
ADD --checksum=sha256:994054559a4e9aba29993a4bb4e303ce97ddbdebb2d01d1a0f5ae61fdbed779a https://yum.oracle.com/repo/OracleLinux/OL9/baseos/latest/x86_64/getPackage/glibc-minimal-langpack-2.34-290.0.1.el9_9.3.x86_64.rpm /runtime-rpms/glibc-minimal-langpack-2.34-290.0.1.el9_9.3.x86_64.rpm
ADD --checksum=sha256:cd9273b28e6019e7e326e51e9c38417fce764e7123075952aa8a37a95eafdb42 https://yum.oracle.com/repo/OracleLinux/OL9/baseos/latest/x86_64/getPackage/libxml2-2.9.13-18.el9_9.2.x86_64.rpm /runtime-rpms/libxml2-2.9.13-18.el9_9.2.x86_64.rpm
ADD --checksum=sha256:5579ae3da5b244281b45bdadae34e90a15c37d62cd511f18f8947d7e9428e2e2 https://yum.oracle.com/repo/OracleLinux/OL9/baseos/latest/x86_64/getPackage/gnutls-3.8.10-10.el9_9.x86_64.rpm /runtime-rpms/gnutls-3.8.10-10.el9_9.x86_64.rpm

ADD --checksum=sha256:46e49c6929cef1aeef2bb18c03b5ff91a942b31b2d244d8b3bf9b273f4e96ef7 https://yum.oracle.com/repo/OracleLinux/OL9/baseos/latest/x86_64/getPackage/sqlite-libs-3.34.1-13.el9_9.x86_64.rpm /runtime-rpms/sqlite-libs-3.34.1-13.el9_9.x86_64.rpm

ADD --checksum=sha256:d84d02ea8fb14cbf44ae2b1d559930388fbae0eb1a152d860084136b90eb9010 https://yum.oracle.com/repo/OracleLinux/OL9/baseos/latest/x86_64/getPackage/shadow-utils-4.9-17.el9_9.1.x86_64.rpm /runtime-rpms/shadow-utils-4.9-17.el9_9.1.x86_64.rpm

# Official signed Gosu 1.20 and its exact corresponding public source/notices.
ADD --checksum=sha256:b1892636c281590f34bc63c1118f058cd9de66c4ea463772e3909672d8b302ac https://github.com/tianon/gosu/releases/download/1.20/gosu-amd64 /runtime-rpms/gosu-1.20-amd64
ADD --checksum=sha256:cc08c8b99953396c88ea15955b489d378ad28da511c69ec0deccf137679ef827 https://github.com/tianon/gosu/releases/download/1.20/gosu-amd64.asc /runtime-rpms/gosu-1.20-amd64.asc
ADD --checksum=sha256:1c4c20f7b2a036e7d1bd9a153342662896041d71b5c89e66fa47cef15e196a6b https://keys.openpgp.org/vks/v1/by-fingerprint/B42F6819007F00F88E364FD4036A9C25BF357DD4 /runtime-rpms/gosu-1.20-signing-key.asc
ADD --checksum=sha256:2b70da8a5480fafedc16bb1fc91b572f064d03df736cbd91a616af2f1b66ab51 https://codeload.github.com/tianon/gosu/tar.gz/29b939aa5bd4dc588af765b8248f6e39150d2565 /runtime-rpms/gosu-1.20-source.tar.gz
ADD --checksum=sha256:cfc7749b96f63bd31c3c42b5c471bf756814053e847c10f3eb003417bc523d30 https://raw.githubusercontent.com/tianon/gosu/29b939aa5bd4dc588af765b8248f6e39150d2565/LICENSE /runtime-rpms/gosu-1.20-LICENSE
ADD --checksum=sha256:acfdb68bda18ee112adacf55e0b20752a1f5633c55fb020f2a10a9b2eeaec46a https://proxy.golang.org/github.com/moby/sys/user/@v/v0.4.1.zip /runtime-rpms/gosu-moby-sys-user-0.4.1-source.zip
ADD --checksum=sha256:e7cbe58ed3745ba63d482fe82603119bd635f9a5dd914ed95a4c1826fdcf54a7 https://proxy.golang.org/golang.org/x/sys/@v/v0.1.0.zip /runtime-rpms/gosu-golang-x-sys-0.1.0-source.zip
ADD --checksum=sha256:911f8f5782931320f5b8d1160a76365b83aea6447ee6c04fa6d5591467db9dad https://raw.githubusercontent.com/golang/go/refs/tags/go1.24.6/LICENSE /runtime-rpms/gosu-go-1.24.6-LICENSE
ADD --checksum=sha256:96f408bfae65bf137fc2525d3ecb030271c50c1e90799f87abf8846d8dd505cc https://raw.githubusercontent.com/golang/go/refs/tags/go1.24.6/PATENTS /runtime-rpms/gosu-go-1.24.6-PATENTS
ADD --checksum=sha256:2d36597f7117c38b006835ae7f537487207d8ec407aa9d9980794b2030cbc067 https://raw.githubusercontent.com/golang/sys/refs/tags/v0.1.0/LICENSE /runtime-rpms/gosu-golang-x-sys-0.1.0-LICENSE
ADD --checksum=sha256:96f408bfae65bf137fc2525d3ecb030271c50c1e90799f87abf8846d8dd505cc https://raw.githubusercontent.com/golang/sys/refs/tags/v0.1.0/PATENTS /runtime-rpms/gosu-golang-x-sys-0.1.0-PATENTS

# Official supported MySQL Shell vendor update; the server and BaseOS inputs are unchanged.
ADD --checksum=sha256:cd0f77e9ea68de3055ae9a3fe0ec4d6c1ab1fc2305a7543f446c02165062ea45 https://repo.mysql.com/yum/mysql-tools-innovation-community/el/9/x86_64/mysql-shell-26.10.0.1-1.el9.x86_64.rpm /runtime-rpms/mysql-shell-vendor/mysql-shell-26.10.0.1-1.el9.x86_64.rpm
ADD --checksum=sha256:a4bcd9f16a53cc763f87b9955dbcdced33c7aa90296b157eb6ceef0f156f4327 https://repo.mysql.com/RPM-GPG-KEY-mysql-2025 /runtime-rpms/mysql-shell-vendor/mysql-shell-signing-key.asc

FROM mysql:8.4.13.1@sha256:32e5836cf9530d670b55a27114f647c7d6bca27efacb87b47f83b41e7362c378
ARG SOURCE_REVISION=unknown
LABEL org.opencontainers.image.revision=$SOURCE_REVISION
LABEL org.opencontainers.image.title="campuseats-mysql"
LABEL org.opencontainers.image.source="https://github.com/WangJinyangX/CampusEats"
# Upgrade the fixed BaseOS packages together to preserve their cross-package dependencies.
RUN --mount=from=runtime-rpms,source=/runtime-rpms,target=/runtime-rpms,ro rpm --checksig --verbose /runtime-rpms/*.rpm \
    && rpm -Uvh --test /runtime-rpms/*.rpm \
    && rpm -Uvh /runtime-rpms/*.rpm

# Replace exactly the installed MySQL Shell client/tool bundle, not Server.
# Its bundled Python is supported by the official vendor RPM, never pip-patched.
RUN --mount=from=runtime-rpms,source=/runtime-rpms,target=/runtime-rpms,ro set -eu; \
    rpmfile=/runtime-rpms/mysql-shell-vendor/mysql-shell-26.10.0.1-1.el9.x86_64.rpm; \
    keyfile=/runtime-rpms/mysql-shell-vendor/mysql-shell-signing-key.asc; \
    installed="$(rpm -q --qf '%{NAME}|%{VERSION}-%{RELEASE}|%{ARCH}\n' mysql-shell)"; \
    test "$installed" = 'mysql-shell|8.4.10-1.el9|x86_64'; \
    server_before="$(rpm -qf --qf '%{NAME}|%{VERSION}-%{RELEASE}|%{ARCH}\n' "$(command -v mysqld)" "$(command -v mysql)" "$(command -v mysqldump)")"; \
    verifydb="$(mktemp -d)"; \
    trap 'rm -rf "$verifydb"' EXIT; \
    mkdir -m 0700 "$verifydb/gpg"; \
    GNUPGHOME="$verifydb/gpg" gpg --batch --show-keys --with-colons "$keyfile" | grep -q '^fpr:::::::::BCA43417C3B485DD128EC6D4B7B3B788A8D3785C:'; \
    rpm --dbpath "$verifydb" --initdb; \
    rpm --dbpath "$verifydb" --import "$keyfile"; \
    sig="$(rpm --dbpath "$verifydb" --checksig --verbose "$rpmfile")"; \
    printf '%s\n' "$sig" | grep -Eiq 'signature[^:]*key ID a8d3785c:[[:space:]]*OK'; \
    test ! -e /etc/pki/rpm-gpg/RPM-GPG-KEY-CAMPUSEATS-MYSQL-SHELL-2025 && test ! -L /etc/pki/rpm-gpg/RPM-GPG-KEY-CAMPUSEATS-MYSQL-SHELL-2025; \
    cp "$keyfile" /etc/pki/rpm-gpg/RPM-GPG-KEY-CAMPUSEATS-MYSQL-SHELL-2025; \
    chmod 0644 /etc/pki/rpm-gpg/RPM-GPG-KEY-CAMPUSEATS-MYSQL-SHELL-2025; \
    rpm --import /etc/pki/rpm-gpg/RPM-GPG-KEY-CAMPUSEATS-MYSQL-SHELL-2025; \
    rpm -Uvh --test "$rpmfile"; \
    rpm -Uvh "$rpmfile"; \
    test "$(rpm -q --qf '%{NAME}|%{VERSION}-%{RELEASE}|%{ARCH}|%{SOURCERPM}' mysql-shell)" = 'mysql-shell|26.10.0.1-1.el9|x86_64|mysql-shell-26.10.0.1-1.el9.src.rpm'; \
    test "$(rpm -qf --qf '%{NAME}|%{VERSION}-%{RELEASE}|%{ARCH}\n' "$(command -v mysqld)" "$(command -v mysql)" "$(command -v mysqldump)")" = "$server_before"; \
    for dist in certifi-2026.10.23 cryptography-46.0.7 paramiko-5.0.0 pip-26.2.2 pyopenssl-26.2.0 urllib3-2.8.0; do \
      test "$(rpm -qf --qf '%{NAME}|%{VERSION}-%{RELEASE}' "/usr/lib/mysqlsh/lib/python3.13/site-packages/$dist.dist-info/METADATA")" = 'mysql-shell|26.10.0.1-1.el9'; \
      test -f "/usr/lib/mysqlsh/lib/python3.13/site-packages/$dist.dist-info/METADATA"; \
    done; \
    version_rc=0; \
    mysqlsh --version-with-update > "$verifydb/mysqlsh-version.out" 2> "$verifydb/mysqlsh-version.err" || version_rc=$?; \
    printf 'Official Shell version-with-update exit: %s\n' "$version_rc"; \
    if test -s "$verifydb/mysqlsh-version.err"; then \
      test "$(cat "$verifydb/mysqlsh-version.err")" = 'Cannot set LC_ALL to locale en_US.UTF-8: No such file or directory'; \
      printf '%s\n' 'Cannot set LC_ALL to locale en_US.UTF-8: No such file or directory' >&2; \
    fi; \
    test "$version_rc" -eq 0; \
    test "$(wc -l < "$verifydb/mysqlsh-version.out")" -eq 1 && test "$(wc -c < "$verifydb/mysqlsh-version.out")" -le 512; \
    cat "$verifydb/mysqlsh-version.out"; \
    grep -Eq '^(mysqlsh|/usr/bin/mysqlsh)[[:space:]]+Ver 26\.10\.0\.1 for Linux on x86_64 - for MySQL [^[:cntrl:]]+ \([^[:cntrl:]]+\)$' "$verifydb/mysqlsh-version.out"

# Replace only the upstream privilege-drop helper with its signed compatible
# release. All assets come from the same exported named input stage.
ENV GOSU_VERSION=1.20
RUN --mount=from=runtime-rpms,source=/runtime-rpms,target=/runtime-rpms,ro set -eu; \
    export GNUPGHOME="$(mktemp -d)"; \
    trap 'rm -rf "$GNUPGHOME"' EXIT; \
    gpg --batch --import /runtime-rpms/gosu-1.20-signing-key.asc; \
    gpg --batch --with-colons --fingerprint B42F6819007F00F88E364FD4036A9C25BF357DD4 | grep -q '^fpr:::::::::B42F6819007F00F88E364FD4036A9C25BF357DD4:'; \
    gpg --batch --verify /runtime-rpms/gosu-1.20-amd64.asc /runtime-rpms/gosu-1.20-amd64; \
    cp /runtime-rpms/gosu-1.20-amd64 /usr/local/bin/gosu; \
    chmod 0755 /usr/local/bin/gosu; \
    printf '%s  %s\n' b1892636c281590f34bc63c1118f058cd9de66c4ea463772e3909672d8b302ac /usr/local/bin/gosu | sha256sum -c -; \
    mkdir -p /usr/local/share/licenses/gosu; \
    cp /runtime-rpms/gosu-1.20-LICENSE /runtime-rpms/gosu-go-1.24.6-LICENSE /runtime-rpms/gosu-go-1.24.6-PATENTS /runtime-rpms/gosu-golang-x-sys-0.1.0-LICENSE /runtime-rpms/gosu-golang-x-sys-0.1.0-PATENTS /usr/local/share/licenses/gosu/; \
    cp /runtime-rpms/gosu-1.20-LICENSE /usr/local/share/licenses/gosu/moby-sys-user-0.4.1-LICENSE; \
    chmod 0644 /usr/local/share/licenses/gosu/gosu-1.20-LICENSE /usr/local/share/licenses/gosu/gosu-go-1.24.6-LICENSE /usr/local/share/licenses/gosu/gosu-go-1.24.6-PATENTS /usr/local/share/licenses/gosu/gosu-golang-x-sys-0.1.0-LICENSE /usr/local/share/licenses/gosu/gosu-golang-x-sys-0.1.0-PATENTS /usr/local/share/licenses/gosu/moby-sys-user-0.4.1-LICENSE; \
    test "$(gosu --version)" = '1.20 (go1.24.6 on linux/amd64; gc)'; \
    gosu nobody true

# A complete Alpine v3.25 test appliance, constructed from signed packages rather than an outdated release tar.
# The build has no network. The public signing key, APK index, and all package payloads were verified first.
FROM scratch AS fixture-materials
# This archive contains only the six hash-bound publisher ELFs and two exact relative links.
# No host libraries, shell, provider modules or OpenSSL configuration are copied into this initial root.
ADD bootstrap/root.tar /
ENV LD_PRELOAD="" LD_LIBRARY_PATH="" OPENSSL_CONF=/dev/null OPENSSL_MODULES=/unavailable OPENSSL_ENGINES=/unavailable
RUN --network=none ["/lib/ld-musl-x86_64.so.1","--list","/sbin/apk"]
RUN --network=none ["/sbin/apk","--version"]
COPY --chmod=0644 keys/alpine-devel@lists.alpinelinux.org-6165ee59.rsa.pub /rootfs/etc/apk/keys/alpine-devel@lists.alpinelinux.org-6165ee59.rsa.pub
COPY --chmod=0644 repositories /rootfs/etc/apk/repositories
COPY repo/ /publicrepo/
RUN --network=none ["/sbin/apk","--root","/rootfs","--arch","x86_64","--keys-dir","etc/apk/keys","--repositories-file","/publicrepo/empty","--network=no","--no-logfile","--no-progress","--repository","/publicrepo","add","--initdb","alpine-baselayout","alpine-keys","alpine-release","apk-tools","busybox","musl-utils"]

FROM scratch AS fixture-base
COPY --from=fixture-materials /rootfs/ /
ENV PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
WORKDIR /
# Upstream alpine-make-rootfs locks an empty root account. Never print account contents.
RUN --network=none set -eu; \
    rootpw="$(awk -F: '$1 == "root" {print $2}' /etc/shadow)"; \
    case "$rootpw" in '') sed -i 's/^root::/root:*:/' /etc/shadow;; '*'|'!'|'!!') :;; *) exit 1;; esac; \
    awk -F: '$1=="root"{n++; if ($2!="*" && $2!="!" && $2!="!!") exit 1} END{if (n!=1) exit 1}' /etc/shadow; \
    test "$(readlink /bin/sh)" = /bin/busybox; test "$(readlink /bin/sleep)" = /bin/busybox; \
    test -s /etc/ssl/certs/ca-certificates.crt; test -s /etc/apk/world; test "$(cat /etc/alpine-release)" = 3.25.1; \
    /bin/sh -ec '/bin/sleep 0'; /sbin/apk --version
CMD ["/bin/sh"]

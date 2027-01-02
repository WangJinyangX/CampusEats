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
# The signed BusyBox helper is the one extra read-only context member, never a persistent image input.
# The original apk install and hooks finish before the exact temporary device guard/cleanup in the same RUN.
RUN --network=none --mount=type=bind,source=bootstrap/install-busybox,target=/fixture-tools/busybox,readonly ["/fixture-tools/busybox","sh","-ec","set -eu; set -o pipefail; B=/fixture-tools/busybox; export LC_ALL=C; reject() { \"$B\" printf '%s\\n' DOT7_APK_DEVICES_REJECTED_V1; exit 1; }; [ -f \"$B\" ] && [ ! -L \"$B\" ] && [ \"$(\"$B\" stat -c '%a:%u:%g:%h' \"$B\")\" = '755:0:0:1' ] || reject; [ \"$(\"$B\" sha256sum \"$B\")\" = \"93c69241638bb5507938c9c6c60be12edfdc47aa94ed4292fb77264fb4ca140d  $B\" ] || reject; /sbin/apk --root /rootfs --arch x86_64 --keys-dir etc/apk/keys --repositories-file /publicrepo/empty --network=no --no-logfile --no-progress --repository /publicrepo add --initdb alpine-baselayout alpine-keys alpine-release apk-tools busybox musl-utils; [ -d /rootfs ] && [ ! -L /rootfs ] && [ \"$(\"$B\" stat -c '%a:%u:%g' /rootfs)\" = '755:0:0' ] || reject; [ -d /rootfs/dev ] && [ ! -L /rootfs/dev ] && [ \"$(\"$B\" stat -c '%a:%u:%g' /rootfs/dev)\" = '755:0:0' ] || reject; [ -c /rootfs/dev/null ] && [ ! -L /rootfs/dev/null ] && [ \"$(\"$B\" stat -c '%t:%T:%a:%u:%g:%h' /rootfs/dev/null)\" = '1:3:666:0:0:1' ] || reject; [ -c /rootfs/dev/zero ] && [ ! -L /rootfs/dev/zero ] && [ \"$(\"$B\" stat -c '%t:%T:%a:%u:%g:%h' /rootfs/dev/zero)\" = '1:5:666:0:0:1' ] || reject; [ -c /rootfs/dev/random ] && [ ! -L /rootfs/dev/random ] && [ \"$(\"$B\" stat -c '%t:%T:%a:%u:%g:%h' /rootfs/dev/random)\" = '1:8:666:0:0:1' ] || reject; [ -c /rootfs/dev/urandom ] && [ ! -L /rootfs/dev/urandom ] && [ \"$(\"$B\" stat -c '%t:%T:%a:%u:%g:%h' /rootfs/dev/urandom)\" = '1:9:666:0:0:1' ] || reject; [ -c /rootfs/dev/console ] && [ ! -L /rootfs/dev/console ] && [ \"$(\"$B\" stat -c '%t:%T:%a:%u:%g:%h' /rootfs/dev/console)\" = '5:1:600:0:0:1' ] || reject; [ -d /rootfs/dev/pts ] && [ ! -L /rootfs/dev/pts ] && [ \"$(\"$B\" stat -c '%a:%u:%g' /rootfs/dev/pts)\" = '755:0:0' ] || reject; [ -d /rootfs/dev/shm ] && [ ! -L /rootfs/dev/shm ] && [ \"$(\"$B\" stat -c '%a:%u:%g' /rootfs/dev/shm)\" = '755:0:0' ] || reject; devtree=$( \"$B\" find /rootfs/dev -xdev -print ) || reject; devtree=$(\"$B\" printf '%s\\n' \"$devtree\" | \"$B\" sort) || reject; devwant=$(\"$B\" printf '%s\\n' /rootfs/dev /rootfs/dev/console /rootfs/dev/null /rootfs/dev/pts /rootfs/dev/random /rootfs/dev/shm /rootfs/dev/urandom /rootfs/dev/zero); [ \"$devtree\" = \"$devwant\" ] || reject; found=$( \"$B\" find /rootfs -xdev \\( -type c -o -type b -o -type p -o -type s \\) -print ) || reject; found=$(\"$B\" printf '%s\\n' \"$found\" | \"$B\" sort) || reject; want=$(\"$B\" printf '%s\\n' /rootfs/dev/console /rootfs/dev/null /rootfs/dev/random /rootfs/dev/urandom /rootfs/dev/zero); [ \"$found\" = \"$want\" ] || reject; \"$B\" rm -- /rootfs/dev/null /rootfs/dev/zero /rootfs/dev/random /rootfs/dev/urandom /rootfs/dev/console; left=$( \"$B\" find /rootfs -xdev \\( -type c -o -type b -o -type p -o -type s \\) -print ) || reject; [ -z \"$left\" ] || reject; [ ! -e /rootfs/dev/null ] && [ ! -L /rootfs/dev/null ] || reject; [ ! -e /rootfs/dev/zero ] && [ ! -L /rootfs/dev/zero ] || reject; [ ! -e /rootfs/dev/random ] && [ ! -L /rootfs/dev/random ] || reject; [ ! -e /rootfs/dev/urandom ] && [ ! -L /rootfs/dev/urandom ] || reject; [ ! -e /rootfs/dev/console ] && [ ! -L /rootfs/dev/console ] || reject; devtree=$( \"$B\" find /rootfs/dev -xdev -print ) || reject; devtree=$(\"$B\" printf '%s\\n' \"$devtree\" | \"$B\" sort) || reject; devwant=$(\"$B\" printf '%s\\n' /rootfs/dev /rootfs/dev/pts /rootfs/dev/shm); [ \"$devtree\" = \"$devwant\" ] || reject; \"$B\" printf '%s\\n' DOT7_APK_DEVICES_VERIFIED_RETIRED_V1"]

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

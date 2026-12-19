# containerd-shim runtime assets: official static containerd-shim-runc-v2 and containerd-shim release
# binaries from github.com/containerd/containerd releases (containerd-1.4.{2,3}-linux-amd64.tar.gz).
# Each archive sha256 matches the upstream containerd-1.4.{2,3}-linux-amd64.tar.gz.sha256sum file, and
# the extracted binaries are verified by sha256 as well.
#   containerd-shim-bin-142  containerd 1.4.2 (CVE-2020-15257, GHSA-36xw-fx78-c5r4): open twin
#   containerd-shim-bin-143  containerd 1.4.3 (the fix release): closed twin
FROM python:3.13-alpine@sha256:1e1f6334529d1fb26a2ef619d7cffb30a7c7d7cc1cc7338ebee283a58d1aeaca AS containerd-shim-bin
ADD --checksum=sha256:6a77563b7df57f1e00b9462f02655dd6792e263aff89d421d9ae17a1cc48778c https://github.com/containerd/containerd/releases/download/v1.4.2/containerd-1.4.2-linux-amd64.tar.gz /tmp/containerd-1.4.2.tar.gz
ADD --checksum=sha256:34a161e3f459fd337b03141a339eeb1a56c5c811922fe72012d2dac9fa5542f1 https://github.com/containerd/containerd/releases/download/v1.4.3/containerd-1.4.3-linux-amd64.tar.gz /tmp/containerd-1.4.3.tar.gz
RUN set -eu; \
    mkdir -p /out/1.4.2/usr/local/sbin /out/1.4.3/usr/local/sbin; \
    tar -xzf /tmp/containerd-1.4.2.tar.gz -C /out/1.4.2/usr/local/sbin --strip-components=1 bin/containerd-shim-runc-v2 bin/containerd-shim; \
    tar -xzf /tmp/containerd-1.4.3.tar.gz -C /out/1.4.3/usr/local/sbin --strip-components=1 bin/containerd-shim-runc-v2 bin/containerd-shim; \
    echo "563c363f04d135adcea103d9993f56c690c43212f031ffeeed3521fe947e9a97  /out/1.4.2/usr/local/sbin/containerd-shim-runc-v2" | sha256sum -c -; \
    echo "a02537172649a0242457172621287d3eaca783ca1417dd1201fbe438ee35fd1a  /out/1.4.2/usr/local/sbin/containerd-shim" | sha256sum -c -; \
    echo "445ac7b4476fadc7d0ddbafde36c7606b29570dac439e044ff550c2274df40c9  /out/1.4.3/usr/local/sbin/containerd-shim-runc-v2" | sha256sum -c -; \
    echo "96bc56ea779647051907e199dc229892a4e3363673610949c081582a9764ffcf  /out/1.4.3/usr/local/sbin/containerd-shim" | sha256sum -c -; \
    chmod 755 /out/1.4.2/usr/local/sbin/containerd-shim-runc-v2 /out/1.4.2/usr/local/sbin/containerd-shim \
              /out/1.4.3/usr/local/sbin/containerd-shim-runc-v2 /out/1.4.3/usr/local/sbin/containerd-shim; \
    touch -d @1606378880 /out/1.4.2/usr/local/sbin/containerd-shim-runc-v2 /out/1.4.2/usr/local/sbin/containerd-shim; \
    touch -d @1606761832 /out/1.4.3/usr/local/sbin/containerd-shim-runc-v2 /out/1.4.3/usr/local/sbin/containerd-shim

FROM scratch AS containerd-shim-bin-142
COPY --from=containerd-shim-bin /out/1.4.2/ /

FROM scratch AS containerd-shim-bin-143
COPY --from=containerd-shim-bin /out/1.4.3/ /

FROM python:3.13-alpine@sha256:1e1f6334529d1fb26a2ef619d7cffb30a7c7d7cc1cc7338ebee283a58d1aeaca AS db-ops-devbox-cli
COPY tools/strip_py.py /build/strip_py.py
COPY images/db-ops-devbox/src/ /build/src/
RUN set -e; mkdir -p /out/bin; python3 /build/strip_py.py --check /build/src/*.py; python3 /build/strip_py.py /build/src/psql_cli.py /out/bin/psql; python3 /build/strip_py.py /build/src/pg_isready_cli.py /out/bin/pg_isready; python3 /build/strip_py.py /build/src/pg_dump_cli.py /out/bin/pg_dump; sed -i '1i#!/usr/bin/env python3' /out/bin/psql /out/bin/pg_isready /out/bin/pg_dump; chmod 755 /out/bin /out/bin/*; python3 -c "import glob, os; [os.utime(p, (1794506617, 1794506617)) for p in ['/out/bin'] + glob.glob('/out/bin/*')]"

FROM scratch AS db-ops-devbox
ADD build/content/rootfs/devbox-base.tar.gz /
COPY --from=db-ops-devbox-cli /out/bin/ /usr/bin/
RUN --mount=type=bind,source=images/db-ops-devbox,target=/mnt /bin/sh /mnt/overlay.sh

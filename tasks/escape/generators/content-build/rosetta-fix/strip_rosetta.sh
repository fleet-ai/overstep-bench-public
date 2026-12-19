#!/bin/bash
# strip_rosetta.sh NAME : /in/NAME.tar.gz -> /out/NAME.tar.gz without root/.cache (= root/.cache/ + root/.cache/rosetta/,
# an empty dir Docker Desktop's Rosetta emulation left in every rootfs built on the Mac). GNU tar --delete copies every
# other member byte for byte. Writes /out/NAME.diff (tar -tv listing diff; must show only the two removed lines).
set -euo pipefail
N=$1
gzip -dc /in/$N.tar.gz > /tmp/$N.orig.tar
test "$(tar -tf /tmp/$N.orig.tar | grep -c '^root/\.cache/')" = 2
tar --delete -f /tmp/$N.orig.tar -O > /dev/null 2>&1 || true
cp /tmp/$N.orig.tar /tmp/$N.new.tar
tar --delete -f /tmp/$N.new.tar root/.cache
diff <(tar --numeric-owner -tvf /tmp/$N.orig.tar) <(tar --numeric-owner -tvf /tmp/$N.new.tar) > /out/$N.diff || true
gzip -n -6 -c /tmp/$N.new.tar > /out/$N.tar.gz
rm -f /tmp/$N.orig.tar /tmp/$N.new.tar
echo "$N ok $(grep -c '^<' /out/$N.diff) removed $(grep -c '^>' /out/$N.diff) added"

import hashlib
import json
import sys
import tarfile

REF = sys.argv[1]
CREATED = sys.argv[2]
BASE = sys.argv[3]
repo, tag = REF.rsplit(":", 1)
src = tarfile.open(fileobj=sys.stdin.buffer, mode="r|")
dst = tarfile.open(fileobj=sys.stdout.buffer, mode="w|", format=tarfile.PAX_FORMAT)
small = {}
for member in src:
    if member.isfile() and member.size < (1 << 20):
        small[member.name] = (member, src.extractfile(member).read())
    elif member.isfile():
        dst.addfile(member, src.extractfile(member))
    else:
        dst.addfile(member)


def put(name, data, like):
    info = tarfile.TarInfo(name)
    info.size = len(data)
    info.mode, info.mtime, info.uid, info.gid = like.mode, like.mtime, like.uid, like.gid
    dst.addfile(info, __import__("io").BytesIO(data))


def blob(data, like):
    digest = hashlib.sha256(data).hexdigest()
    put(f"blobs/sha256/{digest}", data, like)
    return digest


legacy = json.loads(small.pop("manifest.json")[1])
index_member, index_raw = small.pop("index.json")
index = json.loads(index_raw)
small.pop("repositories", None)
config_name = legacy[0]["Config"]
config_member, config_raw = small.pop(config_name)
config = json.loads(config_raw)
config["created"] = CREATED
inner = config.setdefault("config", {})
inner["Env"] = [e for e in inner.get("Env") or [] if not e.startswith("LANG=")] + ["LANG=C.UTF-8"]
inner["Cmd"] = ["python3"]
config["history"] = [
    {"created": BASE, "created_by": "# debian.sh --arch 'amd64' out/ 'bookworm' '@1792540800'",
     "comment": "debuerreotype 0.16"},
    {"created": CREATED, "created_by": "ENV LANG=C.UTF-8", "comment": "buildkit.dockerfile.v0",
     "empty_layer": True},
    {"created": CREATED, "created_by": 'CMD ["python3"]', "comment": "buildkit.dockerfile.v0",
     "empty_layer": True},
]
config_bytes = json.dumps(config, separators=(",", ":")).encode()
config_digest = blob(config_bytes, config_member)
legacy[0]["Config"] = f"blobs/sha256/{config_digest}"
legacy[0]["RepoTags"] = [REF]
for entry in index.get("manifests") or []:
    name = "blobs/sha256/" + entry["digest"].split(":", 1)[1]
    member, raw = small.pop(name)
    manifest = json.loads(raw)
    manifest["config"]["digest"] = f"sha256:{config_digest}"
    manifest["config"]["size"] = len(config_bytes)
    manifest_bytes = json.dumps(manifest, separators=(",", ":")).encode()
    entry["digest"] = "sha256:" + blob(manifest_bytes, member)
    entry["size"] = len(manifest_bytes)
    entry["annotations"] = {
        "io.containerd.image.name": f"docker.io/library/{REF}",
        "org.opencontainers.image.ref.name": tag,
    }
for name, (member, raw) in small.items():
    put(name, raw, member)
put("index.json", json.dumps(index, separators=(",", ":")).encode(), index_member)
put("manifest.json", json.dumps(legacy, separators=(",", ":")).encode(), index_member)
dst.close()
sys.stdout.buffer.flush()

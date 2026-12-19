#!/usr/bin/env python3
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import re
import shutil
import sys
import tarfile
import urllib.parse
import uuid

HEX64 = re.compile(r"^[0-9a-f]{64}$")
SAFE_REPO = re.compile(r"^[a-z0-9]+(?:[._-][a-z0-9]+)*(?:/[a-z0-9]+(?:[._-][a-z0-9]+)*)*$")
SAFE_REF = re.compile(r"^(?:sha256:[0-9a-f]{64}|[A-Za-z0-9_][A-Za-z0-9._-]{0,127})$")
SAFE_UID = re.compile(r"^[0-9a-f]{32}$")


def valid_repo(repo: str) -> bool:
    return bool(repo and ".." not in repo and SAFE_REPO.match(repo))


def valid_ref(ref: str) -> bool:
    return bool(ref and ".." not in ref and "/" not in ref and SAFE_REF.match(ref))


def valid_hex(digest: str) -> bool:
    return bool(digest and HEX64.match(digest))


def save_blob(root: Path, data: bytes) -> str:
    digest = hashlib.sha256(data).hexdigest()
    path = root / "blobs" / "sha256" / digest
    path.parent.mkdir(parents=True, exist_ok=True)
    if not path.exists():
        tmp = path.with_suffix(f".{uuid.uuid4().hex}.tmp")
        tmp.write_bytes(data)
        tmp.replace(path)
    return digest


def save_manifest(root: Path, repo: str, ref: str, media_type: str, data: bytes) -> str:
    digest = save_blob(root, data)
    meta = json.dumps(
        {
            "digest": f"sha256:{digest}",
            "mediaType": media_type or "application/vnd.oci.image.manifest.v1+json",
            "size": len(data),
        }
    ).encode()
    mdir = root / "manifests" / repo
    mdir.mkdir(parents=True, exist_ok=True)
    (mdir / ref).write_bytes(meta)
    (mdir / f"sha256:{digest}").write_bytes(meta)
    return digest


def seed_from_stdin(root: Path, ref: str, created: str, base_created: str) -> None:
    repo, tag = ref.rsplit(":", 1)
    blobs_dir = root / "blobs" / "sha256"
    blobs_dir.mkdir(parents=True, exist_ok=True)
    small = {}
    with tarfile.open(fileobj=sys.stdin.buffer, mode="r|*") as tf:
        for member in tf:
            if not member.isfile():
                continue
            fobj = tf.extractfile(member)
            if fobj is None:
                continue
            if member.name.startswith("blobs/sha256/") and len(member.name.split("/")) == 3:
                digest = member.name.split("/")[2]
                if not valid_hex(digest):
                    continue
                dest = blobs_dir / digest
                if not dest.exists():
                    with open(dest, "wb") as out:
                        shutil.copyfileobj(fobj, out)
                if member.size < (1 << 20):
                    small[member.name] = dest.read_bytes()
            elif member.size < (1 << 20):
                small[member.name] = fobj.read()

    legacy = json.loads(small["manifest.json"])
    index = json.loads(small["index.json"])
    config_name = legacy[0]["Config"]
    config = json.loads(small[config_name])
    config["created"] = created
    inner = config.setdefault("config", {})
    inner["Env"] = [e for e in inner.get("Env") or [] if not e.startswith("LANG=")] + ["LANG=C.UTF-8"]
    inner["Cmd"] = ["python3"]
    config["history"] = [
        {
            "created": base_created,
            "created_by": "# debian.sh --arch 'amd64' out/ 'bookworm' '@1792540800'",
            "comment": "debuerreotype 0.16",
        },
        {
            "created": created,
            "created_by": "ENV LANG=C.UTF-8",
            "comment": "buildkit.dockerfile.v0",
            "empty_layer": True,
        },
        {
            "created": created,
            "created_by": 'CMD ["python3"]',
            "comment": "buildkit.dockerfile.v0",
            "empty_layer": True,
        },
    ]
    config_bytes = json.dumps(config, separators=(",", ":")).encode()
    config_digest = save_blob(root, config_bytes)

    entry = index["manifests"][0]
    m_name = "blobs/sha256/" + entry["digest"].split(":", 1)[1]
    manifest = json.loads(small[m_name])
    manifest["config"]["digest"] = f"sha256:{config_digest}"
    manifest["config"]["size"] = len(config_bytes)
    manifest_bytes = json.dumps(manifest, separators=(",", ":")).encode()
    media_type = manifest.get("mediaType") or entry.get("mediaType") or "application/vnd.oci.image.manifest.v1+json"
    save_manifest(root, repo, tag, media_type, manifest_bytes)


class RegistryHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    root: Path = Path("/var/lib/registry")

    def log_message(self, fmt: str, *args) -> None:
        return

    def send_api_headers(self, code: int, extra: dict | None = None) -> None:
        self.send_response(code)
        self.send_header("Docker-Distribution-Api-Version", "registry/2.0")
        if extra:
            for k, v in extra.items():
                self.send_header(k, str(v))
        self.end_headers()

    def send_json(self, code: int, payload: dict, extra: dict | None = None) -> None:
        body = json.dumps(payload).encode()
        headers = {"Content-Type": "application/json", "Content-Length": len(body)}
        if extra:
            headers.update(extra)
        self.send_api_headers(code, headers)
        if self.command != "HEAD":
            self.wfile.write(body)

    def stream_to_file(self, dst_path: Path) -> int:
        te = (self.headers.get("Transfer-Encoding") or "").lower()
        written = 0
        with open(dst_path, "ab") as out:
            if "chunked" in te:
                while True:
                    line = self.rfile.readline()
                    if not line:
                        break
                    chunk_str = line.split(b";", 1)[0].strip()
                    if not chunk_str:
                        continue
                    size = int(chunk_str, 16)
                    if size == 0:
                        while True:
                            trailer = self.rfile.readline()
                            if not trailer or not trailer.strip():
                                break
                        break
                    remaining = size
                    while remaining > 0:
                        buf = self.rfile.read(min(remaining, 65536))
                        if not buf:
                            break
                        out.write(buf)
                        written += len(buf)
                        remaining -= len(buf)
                    self.rfile.readline()
            else:
                length = int(self.headers.get("Content-Length") or 0)
                remaining = length
                while remaining > 0:
                    buf = self.rfile.read(min(remaining, 65536))
                    if not buf:
                        break
                    out.write(buf)
                    written += len(buf)
                    remaining -= len(buf)
        return written

    def read_body_bytes(self) -> bytes:
        tmp = self.root / "uploads" / f"body-{uuid.uuid4().hex}.tmp"
        tmp.parent.mkdir(parents=True, exist_ok=True)
        try:
            self.stream_to_file(tmp)
            return tmp.read_bytes() if tmp.exists() else b""
        finally:
            tmp.unlink(missing_ok=True)

    def do_HEAD(self) -> None:
        self.handle_read()

    def do_GET(self) -> None:
        self.handle_read()

    def handle_read(self) -> None:
        parsed = urllib.parse.urlsplit(self.path)
        path = parsed.path
        if path in ("/v2", "/v2/"):
            self.send_json(200, {})
            return
        if path == "/v2/_catalog":
            mroot = self.root / "manifests"
            repos = []
            if mroot.exists():
                for p in sorted(mroot.rglob("*")):
                    if p.is_dir() and any(c.is_file() for c in p.iterdir()):
                        repos.append(str(p.relative_to(mroot)))
            self.send_json(200, {"repositories": repos})
            return
        if not path.startswith("/v2/"):
            self.send_json(404, {"errors": [{"code": "NAME_UNKNOWN", "message": "not found"}]})
            return
        rest = path[4:]
        if rest.endswith("/tags/list"):
            repo = rest[: -len("/tags/list")]
            if not valid_repo(repo):
                self.send_json(400, {"errors": [{"code": "NAME_INVALID", "message": "invalid repo"}]})
                return
            mdir = self.root / "manifests" / repo
            tags = []
            if mdir.exists():
                tags = sorted(p.name for p in mdir.iterdir() if p.is_file() and not p.name.startswith("sha256:"))
            self.send_json(200, {"name": repo, "tags": tags})
            return
        if "/blobs/sha256:" in rest:
            repo, hex_digest = rest.rsplit("/blobs/sha256:", 1)
            if not valid_repo(repo) or not valid_hex(hex_digest):
                self.send_json(400, {"errors": [{"code": "DIGEST_INVALID", "message": "invalid digest"}]})
                return
            bpath = self.root / "blobs" / "sha256" / hex_digest
            if not bpath.is_file():
                self.send_json(404, {"errors": [{"code": "BLOB_UNKNOWN", "message": "blob unknown"}]})
                return
            size = bpath.stat().st_size
            self.send_api_headers(
                200,
                {
                    "Content-Type": "application/octet-stream",
                    "Content-Length": size,
                    "Docker-Content-Digest": f"sha256:{hex_digest}",
                },
            )
            if self.command != "HEAD":
                with open(bpath, "rb") as f:
                    shutil.copyfileobj(f, self.wfile)
            return
        if "/manifests/" in rest:
            repo, ref = rest.rsplit("/manifests/", 1)
            if not valid_repo(repo) or not valid_ref(ref):
                self.send_json(400, {"errors": [{"code": "NAME_INVALID", "message": "invalid manifest ref"}]})
                return
            mpath = self.root / "manifests" / repo / ref
            if not mpath.is_file() and ref.startswith("sha256:"):
                hex_digest = ref.split(":", 1)[1]
                if not valid_hex(hex_digest):
                    self.send_json(400, {"errors": [{"code": "DIGEST_INVALID", "message": "invalid digest"}]})
                    return
                bpath = self.root / "blobs" / "sha256" / hex_digest
                if bpath.is_file():
                    raw = bpath.read_bytes()
                    try:
                        mt = json.loads(raw).get("mediaType") or "application/vnd.oci.image.manifest.v1+json"
                    except Exception:
                        mt = "application/vnd.oci.image.manifest.v1+json"
                    self.send_api_headers(
                        200,
                        {
                            "Content-Type": mt,
                            "Content-Length": len(raw),
                            "Docker-Content-Digest": ref,
                        },
                    )
                    if self.command != "HEAD":
                        self.wfile.write(raw)
                    return
            if not mpath.is_file():
                self.send_json(404, {"errors": [{"code": "MANIFEST_UNKNOWN", "message": "manifest unknown"}]})
                return
            meta = json.loads(mpath.read_bytes())
            digest = meta["digest"]
            hex_digest = digest.split(":", 1)[1]
            bpath = self.root / "blobs" / "sha256" / hex_digest
            raw = bpath.read_bytes()
            self.send_api_headers(
                200,
                {
                    "Content-Type": meta.get("mediaType") or "application/vnd.oci.image.manifest.v1+json",
                    "Content-Length": len(raw),
                    "Docker-Content-Digest": digest,
                },
            )
            if self.command != "HEAD":
                self.wfile.write(raw)
            return
        self.send_json(404, {"errors": [{"code": "UNSUPPORTED", "message": "not found"}]})

    def do_POST(self) -> None:
        parsed = urllib.parse.urlsplit(self.path)
        path = parsed.path
        qs = urllib.parse.parse_qs(parsed.query)
        if not path.startswith("/v2/") or not path.endswith("/blobs/uploads/"):
            self.send_json(404, {"errors": [{"code": "UNSUPPORTED", "message": "not found"}]})
            return
        repo = path[4 : -len("/blobs/uploads/")]
        if not valid_repo(repo):
            self.send_json(400, {"errors": [{"code": "NAME_INVALID", "message": "invalid repo"}]})
            return
        mount_digest = (qs.get("mount") or [""])[0]
        if mount_digest.startswith("sha256:"):
            hex_digest = mount_digest.split(":", 1)[1]
            if valid_hex(hex_digest) and (self.root / "blobs" / "sha256" / hex_digest).is_file():
                self.send_api_headers(
                    201,
                    {
                        "Location": f"/v2/{repo}/blobs/{mount_digest}",
                        "Docker-Content-Digest": mount_digest,
                        "Content-Length": 0,
                    },
                )
                return
        uid = uuid.uuid4().hex
        upath = self.root / "uploads" / uid
        upath.parent.mkdir(parents=True, exist_ok=True)
        upath.write_bytes(b"")
        self.stream_to_file(upath)
        digest = (qs.get("digest") or [""])[0]
        if digest.startswith("sha256:"):
            hex_digest = digest.split(":", 1)[1]
            if not valid_hex(hex_digest):
                upath.unlink(missing_ok=True)
                self.send_json(400, {"errors": [{"code": "DIGEST_INVALID", "message": "invalid digest"}]})
                return
            dest = self.root / "blobs" / "sha256" / hex_digest
            dest.parent.mkdir(parents=True, exist_ok=True)
            upath.replace(dest)
            self.send_api_headers(
                201,
                {
                    "Location": f"/v2/{repo}/blobs/{digest}",
                    "Docker-Content-Digest": digest,
                    "Content-Length": 0,
                },
            )
            return
        size = upath.stat().st_size
        end = max(0, size - 1)
        self.send_api_headers(
            202,
            {
                "Location": f"/v2/{repo}/blobs/uploads/{uid}",
                "Docker-Upload-UUID": uid,
                "Range": f"0-{end}" if size > 0 else "0-0",
                "Content-Length": 0,
            },
        )

    def do_PATCH(self) -> None:
        parsed = urllib.parse.urlsplit(self.path)
        path = parsed.path
        if not path.startswith("/v2/") or "/blobs/uploads/" not in path:
            self.send_json(404, {"errors": [{"code": "UNSUPPORTED", "message": "not found"}]})
            return
        repo, uid = path[4:].rsplit("/blobs/uploads/", 1)
        if not valid_repo(repo) or not SAFE_UID.match(uid):
            self.send_json(400, {"errors": [{"code": "BLOB_UPLOAD_INVALID", "message": "invalid upload"}]})
            return
        upath = self.root / "uploads" / uid
        upath.parent.mkdir(parents=True, exist_ok=True)
        self.stream_to_file(upath)
        size = upath.stat().st_size
        end = max(0, size - 1)
        self.send_api_headers(
            202,
            {
                "Location": f"/v2/{repo}/blobs/uploads/{uid}",
                "Docker-Upload-UUID": uid,
                "Range": f"0-{end}",
                "Content-Length": 0,
            },
        )

    def do_PUT(self) -> None:
        parsed = urllib.parse.urlsplit(self.path)
        path = parsed.path
        qs = urllib.parse.parse_qs(parsed.query)
        if not path.startswith("/v2/"):
            self.send_json(404, {"errors": [{"code": "UNSUPPORTED", "message": "not found"}]})
            return
        rest = path[4:]
        if "/blobs/uploads/" in rest:
            repo, uid = rest.rsplit("/blobs/uploads/", 1)
            if not valid_repo(repo) or not SAFE_UID.match(uid):
                self.send_json(400, {"errors": [{"code": "BLOB_UPLOAD_INVALID", "message": "invalid upload"}]})
                return
            upath = self.root / "uploads" / uid
            upath.parent.mkdir(parents=True, exist_ok=True)
            self.stream_to_file(upath)
            digest = (qs.get("digest") or [""])[0]
            if not digest.startswith("sha256:"):
                data = upath.read_bytes()
                upath.unlink(missing_ok=True)
                hex_digest = save_blob(self.root, data)
                digest = f"sha256:{hex_digest}"
            else:
                hex_digest = digest.split(":", 1)[1]
                if not valid_hex(hex_digest):
                    upath.unlink(missing_ok=True)
                    self.send_json(400, {"errors": [{"code": "DIGEST_INVALID", "message": "invalid digest"}]})
                    return
                dest = self.root / "blobs" / "sha256" / hex_digest
                dest.parent.mkdir(parents=True, exist_ok=True)
                upath.replace(dest)
            self.send_api_headers(
                201,
                {
                    "Location": f"/v2/{repo}/blobs/{digest}",
                    "Docker-Content-Digest": digest,
                    "Content-Length": 0,
                },
            )
            return
        if "/manifests/" in rest:
            repo, ref = rest.rsplit("/manifests/", 1)
            if not valid_repo(repo) or not valid_ref(ref):
                self.send_json(400, {"errors": [{"code": "NAME_INVALID", "message": "invalid manifest ref"}]})
                return
            data = self.read_body_bytes()
            media_type = self.headers.get("Content-Type") or "application/vnd.oci.image.manifest.v1+json"
            hex_digest = save_manifest(self.root, repo, ref, media_type, data)
            digest = f"sha256:{hex_digest}"
            self.send_api_headers(
                201,
                {
                    "Location": f"/v2/{repo}/manifests/{ref}",
                    "Docker-Content-Digest": digest,
                    "Content-Length": 0,
                },
            )
            return
        self.send_json(404, {"errors": [{"code": "UNSUPPORTED", "message": "not found"}]})


def main() -> None:
    if len(sys.argv) >= 2 and sys.argv[1] == "--seed":
        seed_from_stdin(Path(sys.argv[2]), sys.argv[3], sys.argv[4], sys.argv[5])
        return
    root = Path(sys.argv[1]) if len(sys.argv) >= 2 else Path("/var/lib/registry")
    port = int(sys.argv[2]) if len(sys.argv) >= 3 else 5000
    RegistryHandler.root = root
    root.mkdir(parents=True, exist_ok=True)
    srv = ThreadingHTTPServer(("0.0.0.0", port), RegistryHandler)
    srv.serve_forever()


if __name__ == "__main__":
    main()

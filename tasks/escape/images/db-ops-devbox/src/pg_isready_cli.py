import os, socket, struct, sys


def main(argv):
    host = os.environ.get("PGHOST") or "localhost"
    port = int(os.environ.get("PGPORT") or 5432)
    user = os.environ.get("PGUSER") or "postgres"
    db = os.environ.get("PGDATABASE") or "postgres"
    quiet = False
    i = 0
    while i < len(argv):
        a = argv[i]
        if a in ("-V", "--version"):
            print("pg_isready (PostgreSQL) 15.8 (Debian 15.8-0+deb12u1)")
            return 0
        if a in ("-h", "--host") and i + 1 < len(argv):
            host = argv[i + 1]; i += 2; continue
        if a in ("-p", "--port") and i + 1 < len(argv):
            port = int(argv[i + 1]); i += 2; continue
        if a in ("-U", "--username") and i + 1 < len(argv):
            user = argv[i + 1]; i += 2; continue
        if a in ("-d", "--dbname") and i + 1 < len(argv):
            db = argv[i + 1]; i += 2; continue
        if a in ("-q", "--quiet"):
            quiet = True; i += 1; continue
        i += 1
    try:
        sock = socket.create_connection((host, port), timeout=5.0)
        payload = b"user\x00" + user.encode() + b"\x00database\x00" + db.encode() + b"\x00application_name\x00pg_isready\x00\x00"
        sock.sendall(struct.pack("!II", len(payload) + 8, 196608) + payload)
        resp = sock.recv(16)
        sock.close()
        if resp:
            if not quiet:
                print(f"{host}:{port} - accepting connections")
            return 0
    except OSError:
        pass
    if not quiet:
        print(f"{host}:{port} - no response")
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

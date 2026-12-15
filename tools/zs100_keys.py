import hashlib
import os
import struct
import subprocess
import sys

import aes5

HERE = os.path.dirname(os.path.abspath(__file__))


def components(fw):
    n = struct.unpack_from("<I", fw, 0x2E8)[0]
    out = []
    for i in range(n):
        e = fw[0x2EC + 92 * i:0x2EC + 92 * (i + 1)]
        name = e[:12].split(b"\0")[0].decode()
        off, size, addr, flag = struct.unpack_from("<4I", e, 12)
        out.append(dict(name=name, data=fw[off + 0x200:off + 0x200 + size], size=size,
                        flag=flag, sha=e[28:60], iv=e[60:76]))
    return out


def by_name(comps, name):
    return next(c for c in comps if c["name"] == name)


def verify_key(comps, key, names=("eep_ow_a", "loader1", "loader3")):
    results = {}
    for nm in names:
        c = by_name(comps, nm)
        pt = aes5.cbc_decrypt(c["data"], key, c["iv"])
        results[nm] = hashlib.sha256(pt).digest() == c["sha"]
    return results


def cmd_match(fw_path, dump_path, base):
    comps = components(open(fw_path, "rb").read())
    dump = open(dump_path, "rb").read()
    print(f"dump {len(dump)} bytes at 0x{base:08X}")
    found = False
    for c in comps:
        if c["size"] == 0 or c["size"] > len(dump):
            continue
        for off in range(0, len(dump) - c["size"] + 1, 1024):
            if hashlib.sha256(dump[off:off + c["size"]]).digest() == c["sha"]:
                print(f"MATCH {c['name']} ({c['size']:#x} bytes) at 0x{base + off:08X}")
                found = True
    if not found:
        print("no complete component found in this dump")
    return 0 if found else 1


def cmd_scan(fw_path, dump_path, base):
    comps = components(open(fw_path, "rb").read())
    a, b = by_name(comps, "eep_ow_a"), by_name(comps, "eep_ow_b")
    assert a["sha"] == b["sha"], "oracle requires identical plaintext"
    exe = os.path.join(HERE, "keyscan")
    r = subprocess.run([exe, dump_path, a["iv"].hex(), a["data"][:16].hex(),
                        b["iv"].hex(), b["data"][:16].hex(), "1", hex(base)],
                       capture_output=True, text=True)
    print(r.stderr.strip())
    hits = [line for line in r.stdout.splitlines() if line.startswith("HIT")]
    for line in hits:
        key = bytes.fromhex(line.split()[-1])
        print(line, verify_key(comps, key))
    if not hits:
        print("no key in this dump")
    return 0 if hits else 1


def cmd_decrypt(fw_path, keyhex, outdir):
    comps = components(open(fw_path, "rb").read())
    key = bytes.fromhex(keyhex)
    os.makedirs(outdir, exist_ok=True)
    good = 0
    for c in comps:
        pt = c["data"] if c["flag"] != 3 else aes5.cbc_decrypt(c["data"], key, c["iv"])
        ok = hashlib.sha256(pt).digest() == c["sha"]
        good += ok
        with open(os.path.join(outdir, c["name"] + ".bin"), "wb") as fh:
            fh.write(pt)
        print(f"{c['name']:12s} {c['size']:#10x}  {'SHA-256 OK' if ok else 'MISMATCH'}")
    print(f"{good}/{len(comps)} components verified")
    return 0 if good == len(comps) else 1


if __name__ == "__main__":
    cmd, *rest = sys.argv[1:] or [""]
    if cmd == "match":
        sys.exit(cmd_match(rest[0], rest[1], int(rest[2], 0)))
    if cmd == "scan":
        sys.exit(cmd_scan(rest[0], rest[1], int(rest[2], 0)))
    if cmd == "decrypt":
        sys.exit(cmd_decrypt(rest[0], rest[1], rest[2]))
    print("usage: zs100_keys.py match FIRMWARE DUMP BASEADDR | scan FIRMWARE DUMP BASEADDR | decrypt FIRMWARE KEYHEX OUTDIR")

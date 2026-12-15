import argparse
import math
import os
import sys
import time
from datetime import datetime, timezone

VID, PID = 0x04DA, 0x2370
TIMEOUT_MS = 1500
SETTLE_S = 0.10
PACE_S = 0.15
MAX_SCOUT = 64

OP_BLOCK_READ = 0x5C
FORBIDDEN_OPS = {0x9C: "halfword WRITE", 0x70: "program-relative read (froze ARM bodies)"}
CLASS_BLOCK = 0x01
FRAME_LEN = 1030
DATA_LEN = 1024
REPLY_OK = 0x05

BLOCKED_RANGES = [(0x40000000, 0x80000000, "froze GX8/GX9 (ARM); not CPU-mapped")]

HERE = os.path.dirname(os.path.abspath(__file__))
LOG_PATH = os.path.join(HERE, "zs100_probe_log.txt")
READS_DIR = os.path.join(HERE, "zs100_reads")


def checksum(frame):
    return sum(frame[1:-2]) & 0xFF


def addr_problem(addr):
    if addr % DATA_LEN:
        return f"0x{addr:08X} is not 1 KiB aligned"
    if not 0 <= addr <= 0xFFFFFFFF - DATA_LEN:
        return f"0x{addr:08X} is out of range"
    for lo, hi, why in BLOCKED_RANGES:
        if lo <= addr < hi or lo < addr + DATA_LEN <= hi:
            return f"0x{addr:08X} is in blocked range 0x{lo:08X}-0x{hi - 1:08X} ({why})"
    return None


def build_block_read(start, end):
    f = bytearray(FRAME_LEN)
    f[0], f[1], f[2], f[3] = CLASS_BLOCK, 0x00, 0xFF, OP_BLOCK_READ
    f[4:8] = start.to_bytes(4, "little")
    f[8:12] = end.to_bytes(4, "little")
    f[FRAME_LEN - 2] = checksum(f)
    f[FRAME_LEN - 1] = 0x00
    assert_read_only(bytes(f))
    return bytes(f)


def read_frame(addr):
    problem = addr_problem(addr)
    if problem:
        raise ValueError(problem)
    return build_block_read(addr, addr + DATA_LEN)


def ping_frame():
    return build_block_read(0, 0)


def assert_read_only(frame):
    if not isinstance(frame, (bytes, bytearray)) or len(frame) != FRAME_LEN:
        raise SystemExit("REFUSED: frame is not a 1030-byte block-read frame.")
    op = frame[3]
    if op in FORBIDDEN_OPS:
        raise SystemExit(f"REFUSED: opcode 0x{op:02X} ({FORBIDDEN_OPS[op]}) is never sent.")
    if op != OP_BLOCK_READ:
        raise SystemExit(f"REFUSED: opcode 0x{op:02X} is not the block read 0x5C.")
    if frame[0] != CLASS_BLOCK or frame[1] != 0x00 or frame[2] != 0xFF or frame[-1] != 0x00:
        raise SystemExit("REFUSED: frame header/terminator is wrong.")
    if any(frame[12:FRAME_LEN - 2]):
        raise SystemExit("REFUSED: frame has unexpected non-zero bytes.")
    start = int.from_bytes(frame[4:8], "little")
    end = int.from_bytes(frame[8:12], "little")
    if not (start == end == 0):
        if end != start + DATA_LEN:
            raise SystemExit("REFUSED: read window is not exactly 1 KiB.")
        problem = addr_problem(start)
        if problem:
            raise SystemExit(f"REFUSED: {problem}.")
    if frame[-2] != checksum(frame):
        raise SystemExit("REFUSED: checksum mismatch.")


def reply_problems(reply):
    p = []
    if len(reply) != FRAME_LEN:
        return [f"length {len(reply)} != {FRAME_LEN}"]
    if reply[0] != CLASS_BLOCK:
        p.append(f"byte[0] 0x{reply[0]:02X} != 0x01")
    if reply[1:3] != b"\x00\xff":
        p.append(f"bytes[1:3] {reply[1:3].hex()} != 00ff")
    if reply[3] != REPLY_OK:
        p.append(f"status 0x{reply[3]:02X} != 0x05")
    if reply[-2] != checksum(reply):
        p.append(f"checksum 0x{reply[-2]:02X} != 0x{checksum(reply):02X}")
    if reply[-1] != 0x00:
        p.append(f"terminator 0x{reply[-1]:02X} != 00")
    return p


def entropy(data):
    if not data:
        return 0.0
    counts = [0] * 256
    for b in data:
        counts[b] += 1
    n = len(data)
    return -sum(c / n * math.log2(c / n) for c in counts if c)


def label(data):
    if data.count(0) >= 0.95 * len(data):
        return "zeros/unused"
    if data.count(0xFF) >= 0.95 * len(data):
        return "0xFF/erased"
    e = entropy(data)
    if e >= 7.5:
        return "HIGH-ENTROPY (encrypted/compressed/tables)"
    if e >= 4.0:
        return "code or mixed data"
    return "structured data"


def arm_vectors(data):
    hits = 0
    for i in range(0, 32, 4):
        w = int.from_bytes(data[i:i + 4], "little")
        if (w & 0xFFFFF000) == 0xE59FF000 or (w & 0xFF000000) == 0xEA000000:
            hits += 1
    return hits >= 6


def hexrow(b):
    return " ".join(f"{x:02x}" for x in b)


def ascii_of(b):
    return "".join(chr(x) if 32 <= x < 127 else "." for x in b)


def log(line):
    stamp = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    with open(LOG_PATH, "a", encoding="utf-8") as fh:
        fh.write(f"{stamp} {line}\n")


def save_new(name, data):
    os.makedirs(READS_DIR, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    for i in range(1000):
        path = os.path.join(READS_DIR, f"{name}_{stamp}{'' if i == 0 else '_' + str(i)}.bin")
        try:
            with open(path, "xb") as fh:
                fh.write(data)
            return path
        except FileExistsError:
            continue
    raise RuntimeError("could not pick a new file name")


def usb_modules():
    try:
        import usb.core
        import usb.util
        import libusb_package
    except ImportError as exc:
        raise SystemExit(f"Missing package ({exc}). Run:  py -m pip install pyusb libusb-package")
    return usb.core, usb.util, libusb_package


class Camera:
    def __init__(self):
        core, util, libusb_package = usb_modules()
        self.util = util
        dev = core.find(idVendor=VID, idProduct=PID, backend=libusb_package.get_libusb1_backend())
        if dev is None:
            raise SystemExit(
                "Camera 04DA:2370 not found. Check: camera on, in test mode (yellow triangle),\n"
                "plugged in, and WinUSB bound to it with Zadig.")
        self.dev = dev
        self.ep_out = self.ep_in = None
        cfg = dev.get_active_configuration()
        for intf in cfg:
            for ep in intf:
                kind = util.endpoint_type(ep.bmAttributes)
                out = util.endpoint_direction(ep.bEndpointAddress) == util.ENDPOINT_OUT
                if kind == util.ENDPOINT_TYPE_BULK:
                    if out and self.ep_out is None:
                        self.ep_out = ep.bEndpointAddress
                    if not out and self.ep_in is None:
                        self.ep_in = ep.bEndpointAddress
        if self.ep_out is None or self.ep_in is None:
            raise SystemExit("No bulk endpoints found on 04DA:2370.")

    def describe(self):
        d = self.dev
        print(f"Found 04DA:2370  bcdUSB={d.bcdUSB:#06x}  bcdDevice={d.bcdDevice:#06x}")
        for name in ("manufacturer", "product"):
            try:
                print(f"  {name}: {getattr(d, name)}")
            except Exception:
                print(f"  {name}: (not readable)")
        for cfg in d:
            for intf in cfg:
                print(f"  config {cfg.bConfigurationValue} interface {intf.bInterfaceNumber}: "
                      f"class {intf.bInterfaceClass:02x}/{intf.bInterfaceSubClass:02x}/"
                      f"{intf.bInterfaceProtocol:02x}")
                for ep in intf:
                    print(f"    endpoint 0x{ep.bEndpointAddress:02x} attrs 0x{ep.bmAttributes:02x} "
                          f"maxpacket {ep.wMaxPacketSize}")
        print(f"  using bulk OUT 0x{self.ep_out:02x}, bulk IN 0x{self.ep_in:02x}")

    def exchange(self, frame):
        assert_read_only(frame)
        d = self.dev
        d.ctrl_transfer(0x40, 0, 0, 0, None, timeout=TIMEOUT_MS)
        n = d.write(self.ep_out, frame, timeout=TIMEOUT_MS)
        if n != len(frame):
            raise RuntimeError(f"short write: {n} of {len(frame)} bytes")
        time.sleep(SETTLE_S)
        d.ctrl_transfer(0x40, 0, 0, 1, None, timeout=TIMEOUT_MS)
        kind = bytes(d.read(self.ep_in, 1, timeout=TIMEOUT_MS))
        if kind != bytes([frame[0]]):
            raise RuntimeError(f"unexpected reply type byte: {kind.hex() or 'none'}")
        d.ctrl_transfer(0x40, 0, 0, 1, None, timeout=TIMEOUT_MS)
        return bytes(d.read(self.ep_in, FRAME_LEN, timeout=TIMEOUT_MS))

    def close(self):
        try:
            self.util.dispose_resources(self.dev)
        except Exception:
            pass


def stopped(where, exc):
    print(f"\nSTOPPED at {where}: {exc}")
    print("No write was sent. If the camera now ignores buttons, turn it off;")
    print("if it won't turn off, remove the battery for ~5 seconds.")
    log(f"STOPPED {where}: {exc}")


def cmd_check(args):
    cam = Camera()
    try:
        cam.describe()
    finally:
        cam.close()
    log("check ok")
    return 0


def cmd_ping(args):
    frame = ping_frame()
    print("Zero-length block read (start 0, end 0): reads NO memory.")
    print("Request head:", hexrow(frame[:12]), "... checksum", f"{frame[-2]:02x}")
    if not args.send:
        print("Dry run: nothing sent. Add --send to send it.")
        return 0
    cam = Camera()
    try:
        reply = cam.exchange(frame)
    except Exception as exc:
        stopped("ping", exc)
        return 1
    finally:
        cam.close()
    log(f"ping reply len={len(reply)} head={reply[:16].hex()}")
    print(f"Reply: {len(reply)} bytes, head {hexrow(reply[:16])}")
    if len(reply) >= 4 and reply[0] == CLASS_BLOCK and reply[3] == REPLY_OK:
        print("RESULT: the service dispatcher ANSWERED with a block-read success header.")
    else:
        print("RESULT: a reply came back but its shape is unexpected. Inspect the reply bytes above.")
    return 0


def report_block(addr, reply):
    problems = reply_problems(reply)
    data = reply[4:4 + DATA_LEN] if len(reply) >= 4 + DATA_LEN else b""
    status = "OK" if not problems else "BAD REPLY: " + "; ".join(problems)
    line = f"0x{addr:08X}  {status}"
    if data:
        line += f"  entropy {entropy(data):.2f}  {label(data)}"
    print(line)
    log(f"read 0x{addr:08X} {status} head={data[:16].hex() if data else reply[:16].hex()}")
    return problems, data


def cmd_peek(args):
    addr = args.addr
    try:
        frame = read_frame(addr)
    except ValueError as exc:
        print("REFUSED:", exc)
        return 1
    print(f"One 1 KiB read at 0x{addr:08X}.")
    if not args.send:
        print("Dry run: nothing sent. Add --send to send it.")
        return 0
    cam = Camera()
    try:
        reply = cam.exchange(frame)
    except Exception as exc:
        stopped(f"0x{addr:08X}", exc)
        return 1
    finally:
        cam.close()
    problems, data = report_block(addr, reply)
    if not data:
        return 1
    path = save_new(f"read_0x{addr:08X}", data)
    print(f"Saved payload: {path}")
    for off in range(0, 64, 16):
        print(f"  +{off:03x}: {hexrow(data[off:off + 16])}  {ascii_of(data[off:off + 16])}")
    if arm_vectors(data):
        print("RESULT: this looks like an ARM exception vector table, so the ZS100 is ARM-based like the GX8.")
    return 1 if problems else 0


def cmd_scout(args):
    start, step, count = args.start, args.step, args.count
    if count < 1 or count > MAX_SCOUT:
        print(f"REFUSED: count must be 1..{MAX_SCOUT}.")
        return 1
    if step <= 0 or step % DATA_LEN:
        print("REFUSED: step must be a positive multiple of 1024.")
        return 1
    addrs = [start + i * step for i in range(count)]
    for a in addrs:
        problem = addr_problem(a)
        if problem:
            print("REFUSED:", problem)
            return 1
    print(f"Scout: {count} reads, 0x{addrs[0]:08X} .. 0x{addrs[-1]:08X}, step 0x{step:X}.")
    if not args.send:
        print("Dry run: nothing sent. Add --send to send it.")
        return 0
    cam = Camera()
    samples = bytearray()
    done = 0
    try:
        for a in addrs:
            try:
                reply = cam.exchange(read_frame(a))
            except KeyboardInterrupt:
                print("\nInterrupted.")
                break
            except Exception as exc:
                stopped(f"0x{a:08X}", exc)
                break
            problems, data = report_block(a, reply)
            if problems or not data:
                print("Stopping on bad reply.")
                break
            samples += data
            done += 1
            time.sleep(PACE_S)
    finally:
        cam.close()
    if samples:
        path = save_new(f"scout_0x{start:08X}_step0x{step:X}", bytes(samples))
        print(f"Saved {done} samples: {path}")
    print(f"Completed {done}/{count} reads.")
    return 0 if done == count else 1


MAX_DUMP = 32768


def cmd_dump(args):
    start, count, out = args.start, args.count, args.out
    if count < 1 or count > MAX_DUMP:
        print(f"REFUSED: count must be 1..{MAX_DUMP}.")
        return 1
    for a in (start, start + (count - 1) * DATA_LEN):
        problem = addr_problem(a)
        if problem:
            print("REFUSED:", problem)
            return 1
    for lo, hi, why in BLOCKED_RANGES:
        if start < hi and start + count * DATA_LEN > lo:
            print(f"REFUSED: range crosses blocked 0x{lo:08X}-0x{hi - 1:08X} ({why}).")
            return 1
    if os.path.exists(out):
        print(f"REFUSED: {out} already exists and will not be overwritten.")
        return 1
    end = start + count * DATA_LEN
    secs = count * (SETTLE_S + args.pace / 1000 + 0.02)
    print(f"Dump: {count} x 1 KiB, 0x{start:08X} .. 0x{end:08X} -> {out}  (~{secs / 60:.1f} min)")
    if not args.send:
        print("Dry run: nothing sent. Add --send to send it.")
        return 0
    if count > 200:
        print("Tip: tap the camera's touchscreen every ~2 minutes so it doesn't power off.")
    cam = Camera()
    done = 0
    stop_addr = None
    t0 = time.time()
    try:
        with open(out, "xb") as fh:
            for i in range(count):
                a = start + i * DATA_LEN
                try:
                    reply = cam.exchange(read_frame(a))
                except KeyboardInterrupt:
                    print("\nInterrupted.")
                    stop_addr = a
                    break
                except Exception as exc:
                    stopped(f"0x{a:08X}", exc)
                    stop_addr = a
                    break
                problems = reply_problems(reply)
                if problems:
                    print(f"Bad reply at 0x{a:08X}: {'; '.join(problems)}")
                    log(f"dump bad reply 0x{a:08X} {'; '.join(problems)}")
                    stop_addr = a
                    break
                fh.write(reply[4:4 + DATA_LEN])
                fh.flush()
                done += 1
                if done % 256 == 0:
                    rate = done / max(time.time() - t0, 0.001)
                    left = (count - done) / rate
                    print(f"  {done}/{count} blocks (through 0x{a + DATA_LEN:08X}), ~{left / 60:.1f} min left")
                if args.pace:
                    time.sleep(args.pace / 1000)
    finally:
        cam.close()
    log(f"dump 0x{start:08X} {done}/{count} blocks -> {out}")
    print(f"Saved {done}/{count} blocks ({done * DATA_LEN} bytes) to {out}")
    if stop_addr is not None:
        left = count - (stop_addr - start) // DATA_LEN
        print("To resume after power-cycling the camera, run:")
        print(f"  py -3.12 zs100_probe.py dump 0x{stop_addr:08X} {left} <NEW_FILE.bin> --send")
        return 1
    return 0


def to_int(text):
    return int(text, 0)


def main(argv=None):
    ap = argparse.ArgumentParser(description="Read-only Lumix ZS100/TZ100 service-USB probe.")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("check", help="find the camera and list endpoints (sends no commands)")
    p = sub.add_parser("ping", help="zero-length read; touches no memory")
    p.add_argument("--send", action="store_true")
    p = sub.add_parser("peek", help="one 1 KiB read")
    p.add_argument("addr", type=to_int)
    p.add_argument("--send", action="store_true")
    p = sub.add_parser("scout", help="sparse 1 KiB samples to map RAM")
    p.add_argument("start", type=to_int)
    p.add_argument("step", type=to_int)
    p.add_argument("count", type=int)
    p.add_argument("--send", action="store_true")
    p = sub.add_parser("dump", help="contiguous 1 KiB reads into a new file")
    p.add_argument("start", type=to_int)
    p.add_argument("count", type=int)
    p.add_argument("out")
    p.add_argument("--pace", type=int, default=0, help="extra ms between reads (default 0)")
    p.add_argument("--send", action="store_true")
    args = ap.parse_args(argv)
    cmds = {"check": cmd_check, "ping": cmd_ping, "peek": cmd_peek, "scout": cmd_scout, "dump": cmd_dump}
    return cmds[args.cmd](args)


if __name__ == "__main__":
    sys.exit(main())

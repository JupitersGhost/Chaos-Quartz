#!/usr/bin/env python3
"""Read ChaosWatcher's USB serial route (see components/entropy/include/cw_serial.h).

Record on the wire:  A5 5A C3 3C | FRAME | CRC32 (BE, zlib) over FRAME
  CHVS | u32 plen | u16 meta_len | meta | conditioned bytes | u64 ns
  CHRW | u32 plen | u16 meta_len | meta | raw sample bytes  | u64 ns
  CHLG | u16 len  | text

Anything between records (ROM / bootloader text, panic output) is passed
through as text. A bad CRC or impossible length skips one byte and resyncs.

  ~/.espressif/python_env/idf5.5_py3.15_env/bin/python cwserial.py \
      --port /dev/ttyACM0 --baud 2000000 --seconds 60   (pyserial: no reset pulse)
  cwserial.py --file capture.bin                 # parse a saved capture
  cwserial.py --port /dev/ttyACM0 --raw-dir dumps/  --chvs-out chvs.bin

Raw dumps are written to <raw-dir>/cw-<dump_id>-<src>.bin, one byte per
sample, ready for ea_non_iid. Nothing is ever written to the board.
"""
import argparse, json, os, sys, time, zlib

SYNC = b"\xA5\x5A\xC3\x3C"
MAX_PLEN = 65536
BAUDS = {115200, 230400, 460800, 921600, 1000000, 1500000, 2000000, 3000000}


class Parser:
    def __init__(self, on_chvs=None, on_raw=None, on_log=None, on_text=None):
        self.buf = bytearray()
        self.on_chvs, self.on_raw, self.on_log, self.on_text = on_chvs, on_raw, on_log, on_text
        self.st = dict(chvs=0, raw=0, log=0, crc_bad=0, resync_bytes=0, text_bytes=0,
                       raw_samples=0, chvs_payload=0, seq_gaps=0)
        self.last_seq = None

    def feed(self, data):
        self.buf += data
        out = []
        while True:
            i = self.buf.find(SYNC)
            if i < 0:
                # keep a possible partial SYNC at the end
                keep = 3 if len(self.buf) >= 3 else len(self.buf)
                self._text(self.buf[:len(self.buf) - keep])
                del self.buf[:len(self.buf) - keep]
                return
            if i > 0:
                self._text(self.buf[:i])
                del self.buf[:i]
            r = self._try_record()
            if r is None:          # need more bytes
                return
            if r is False:         # not a valid record: skip one byte
                self.st["resync_bytes"] += 1
                del self.buf[:1]

    def _text(self, b):
        if b:
            self.st["text_bytes"] += len(b)
            if self.on_text:
                self.on_text(bytes(b))

    def _try_record(self):
        b = self.buf
        if len(b) < 8:
            return None
        magic = bytes(b[4:8])
        if magic in (b"CHVS", b"CHRW"):
            if len(b) < 12:
                return None
            plen = int.from_bytes(b[8:12], "big")
            if plen < 2 or plen > MAX_PLEN:
                return False
            flen = 8 + plen + 8
        elif magic == b"CHLG":
            if len(b) < 10:
                return None
            flen = 6 + int.from_bytes(b[8:10], "big")
        else:
            return False
        if len(b) < 4 + flen + 4:
            return None
        frame = bytes(b[4:4 + flen])
        crc = int.from_bytes(b[4 + flen:8 + flen], "big")
        if zlib.crc32(frame) != crc:
            self.st["crc_bad"] += 1
            return False
        del self.buf[:8 + flen]
        self._dispatch(magic, frame)
        return True

    def _dispatch(self, magic, f):
        if magic == b"CHLG":
            self.st["log"] += 1
            if self.on_log:
                self.on_log(f[6:].decode("utf-8", "replace"))
            return
        plen = int.from_bytes(f[4:8], "big")
        ml = int.from_bytes(f[8:10], "big")
        if ml > plen - 2:
            self.st["crc_bad"] += 1
            return
        meta = json.loads(f[10:10 + ml].decode("utf-8", "replace") or "{}")
        data = f[10 + ml:8 + plen]
        ts_ns = int.from_bytes(f[8 + plen:16 + plen], "big")
        if magic == b"CHVS":
            self.st["chvs"] += 1
            self.st["chvs_payload"] += len(data)
            seq = meta.get("seq")
            if isinstance(seq, int) and self.last_seq is not None and seq > self.last_seq + 1:
                self.st["seq_gaps"] += 1     # normal in split mode (odd seqs go to TCP)
            if isinstance(seq, int):
                self.last_seq = seq
            if self.on_chvs:
                self.on_chvs(meta, data, ts_ns, f)
        else:
            self.st["raw"] += 1
            self.st["raw_samples"] += len(data)
            if self.on_raw:
                self.on_raw(meta, data, ts_ns)


def open_port(path, baud):
    """Open read-only without pulsing the board's auto-reset lines.

    The CH343's DTR/RTS drive EN and IO0 through the usual two-transistor
    auto-reset circuit. pyserial (when available, e.g. in the ESP-IDF
    Python env) is told dtr=rts=False BEFORE open(), so it never asserts
    them; exclusive=True keeps a second reader off the port. Without
    pyserial, plain termios is used and DTR/RTS are cleared straight after
    open with TIOCMBIC (the kernel raises them on open, so this fallback
    can glitch them for a moment; prefer the IDF Python env).
    Returns an object with .read(n)."""
    if baud not in BAUDS:
        sys.exit(f"unsupported baud {baud}")
    try:
        import serial  # pyserial
        s = serial.Serial()
        s.port = path
        s.baudrate = baud
        s.timeout = 0.2
        s.dtr = False
        s.rts = False
        s.exclusive = True
        s.open()
        return s
    except ImportError:
        pass
    import fcntl, struct, termios
    fd = os.open(path, os.O_RDONLY | os.O_NOCTTY)
    bits = struct.pack("I", termios.TIOCM_DTR | termios.TIOCM_RTS)
    fcntl.ioctl(fd, termios.TIOCMBIC, bits)
    fcntl.ioctl(fd, termios.TIOCEXCL)
    attr = termios.tcgetattr(fd)
    attr[0] = 0                                     # iflag: raw
    attr[1] = 0                                     # oflag
    attr[2] = termios.CS8 | termios.CREAD | termios.CLOCAL   # no HUPCL
    attr[3] = 0                                     # lflag: no echo/canon
    speed = getattr(termios, f"B{baud}")
    attr[4] = attr[5] = speed
    attr[6][termios.VMIN] = 0
    attr[6][termios.VTIME] = 2                      # 0.2 s read timeout
    termios.tcsetattr(fd, termios.TCSANOW, attr)

    class _Fd:
        def read(self, n):
            return os.read(fd, n)
    return _Fd()


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    g = ap.add_mutually_exclusive_group(required=True)
    g.add_argument("--port")
    g.add_argument("--file")
    ap.add_argument("--baud", type=int, default=2000000)
    ap.add_argument("--seconds", type=float, default=0, help="stop after N s (0 = until EOF/Ctrl-C)")
    ap.add_argument("--chvs-out", help="append conditioned CHVS payload bytes here")
    ap.add_argument("--raw-dir", help="write CHRW lab dumps here")
    ap.add_argument("--logs", action="store_true", help="print CHLG log lines")
    ap.add_argument("--text", action="store_true", help="print plain text between records")
    ap.add_argument("--json", action="store_true", help="final stats as JSON")
    ap.add_argument("--save-raw", help="also write every byte read to this file (a capture)")
    a = ap.parse_args()

    chvs_f = open(a.chvs_out, "ab") if a.chvs_out else None
    raw_files = {}

    def on_chvs(meta, data, ts, frame):
        if chvs_f:
            chvs_f.write(data)

    def on_raw(meta, data, ts):
        if not a.raw_dir:
            return
        os.makedirs(a.raw_dir, exist_ok=True)
        key = (meta.get("dump_id"), meta.get("src"))
        if key not in raw_files:
            raw_files[key] = open(os.path.join(a.raw_dir, f"cw-{key[0]}-{key[1]}.bin"), "ab")
        raw_files[key].write(data)

    p = Parser(on_chvs, on_raw,
               (lambda t: print("LOG", t.rstrip())) if a.logs else None,
               (lambda b: sys.stdout.write(b.decode("latin-1"))) if a.text else None)

    save = open(a.save_raw, "wb") if a.save_raw else None
    t0 = time.monotonic()
    try:
        if a.file:
            with open(a.file, "rb") as fh:
                while chunk := fh.read(65536):
                    p.feed(chunk)
        else:
            port = open_port(a.port, a.baud)
            while not a.seconds or time.monotonic() - t0 < a.seconds:
                chunk = port.read(65536)
                if save:
                    save.write(chunk)
                p.feed(chunk)
    except KeyboardInterrupt:
        pass
    dt = max(time.monotonic() - t0, 1e-9)
    st = dict(p.st, seconds=round(dt, 2))
    if save:
        save.close()
    for f in raw_files.values():
        f.close()
    if chvs_f:
        chvs_f.close()
    if a.json:
        print(json.dumps(st))
    else:
        print(" ".join(f"{k}={v}" for k, v in st.items()))


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
import csv
import datetime
import json
import os
import re
import signal
import sqlite3
import subprocess
import sys
import tempfile
import time

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np

import freesat_huffman_tables

BASE_DIR = os.path.expanduser("~/winterhill_monitor")
STATIC_DIR = os.path.join(BASE_DIR, "static")
CHANNELS_CONF = os.path.expanduser("~/channels.conf")
DB_PATH = os.path.join(BASE_DIR, "winterhill.db")
CSV_PATH = os.path.join(BASE_DIR, "winterhill_history.csv")
LATEST_JSON = os.path.join(STATIC_DIR, "latest.json")
PSI_SI_JSON = os.path.join(STATIC_DIR, "psi_si.json")
LCN_CACHE_JSON = os.path.join(STATIC_DIR, "lcn_cache.json")
LOCK_PATH = os.path.join(BASE_DIR, ".scan.lock")

TS_PACKET = 188

DEFAULT_CAPTURE_SECONDS = 8.5
MIN_CAPTURE_SECONDS = 1.0
# The whole capture is read into memory (~5 MB/s for a 40 Mbit/s multiplex), and
# 7 multiplexes must fit in the 10-minute sweep interval.
MAX_CAPTURE_SECONDS = 60.0


def capture_seconds_from_env():
    """How long to record each multiplex, from WINTERHILL_CAPTURE_SECONDS.

    The default of 8.5 s catches the NIT, TDT/TOT and EIT now/next carousels, some of
    which repeat only every few seconds. Raise it to catch tables sent less often. Bad
    values fall back to the default, and the range is clamped so a typo can't exhaust
    memory or overrun the sweep interval.
    """
    raw = os.environ.get("WINTERHILL_CAPTURE_SECONDS", "").strip()
    if not raw:
        return DEFAULT_CAPTURE_SECONDS
    try:
        value = float(raw)
    except ValueError:
        print(f"Ignoring WINTERHILL_CAPTURE_SECONDS={raw!r}: not a number; using {DEFAULT_CAPTURE_SECONDS}s")
        return DEFAULT_CAPTURE_SECONDS
    if value != value:  # NaN
        return DEFAULT_CAPTURE_SECONDS
    clamped = min(max(value, MIN_CAPTURE_SECONDS), MAX_CAPTURE_SECONDS)
    if clamped != value:
        print(f"WINTERHILL_CAPTURE_SECONDS={raw} is outside {MIN_CAPTURE_SECONDS}-{MAX_CAPTURE_SECONDS}s; using {clamped}s")
    return clamped


CAPTURE_SECONDS = capture_seconds_from_env()

# Upper bounds on what one off-air capture may contribute to the JSON output.
# A real Winter Hill multiplex is far below all of these; they stop a hostile
# or corrupt stream from inflating psi_si.json, memory use and the dashboard.
MAX_PROGRAMS_PER_MUX = 256
MAX_STREAMS_PER_PMT = 64
MAX_SDT_ENTRIES = 512
MAX_NIT_TRANSPORTS = 512
MAX_LCN_ENTRIES = 2048
MAX_EPG_SERVICES = 512
MAX_PRIVATE_ITEMS_PER_PID = 32
MAX_PRIVATE_STRINGS = 12
MAX_TEXT_CHARS = 256
MAX_SYNOPSIS_CHARS = 1000

MUXES = [
    {"name": "COM4",  "uhf": 29, "freq": 538000000, "system": "DVB-T"},
    {"name": "COM5",  "uhf": 31, "freq": 554000000, "system": "DVB-T"},
    {"name": "BBC A", "uhf": 32, "freq": 562000000, "system": "DVB-T"},
    {"name": "D3&4",  "uhf": 34, "freq": 578000000, "system": "DVB-T"},
    {"name": "BBC B", "uhf": 35, "freq": 586000000, "system": "DVB-T2"},
    {"name": "COM6",  "uhf": 37, "freq": 602000000, "system": "DVB-T"},
    {"name": "LTV",   "uhf": 40, "freq": 626000000, "system": "DVB-T"},
]

STREAM_TYPES = {
    0x01: "MPEG-1 Video",
    0x02: "MPEG-2 Video",
    0x03: "MPEG-1 Audio",
    0x04: "MPEG-2 Audio",
    0x05: "Private Sections",
    0x06: "Private PES (Subtitles/AC-3/Teletext)",
    0x0B: "DSM-CC U-N (MHEG/Interactive)",
    0x0D: "DSM-CC Sections",
    0x0F: "AAC Audio (ADTS)",
    0x11: "HE-AAC Audio (LATM)",
    0x1B: "H.264 / AVC HD Video",
    0x24: "H.265 / HEVC Video",
    0x81: "AC-3 / Dolby Digital Audio",
}

AV_STREAM_TYPES = {0x01, 0x02, 0x03, 0x04, 0x06, 0x0F, 0x11, 0x1B, 0x24, 0x81}

SDT_SERVICE_TYPES = {
    0x01: "Digital TV (SD)",
    0x02: "Digital Radio Sound",
    0x03: "Teletext",
    0x0C: "Data Broadcast",
    0x11: "MPEG-2 HD TV",
    0x16: "H.264/AVC SD TV",
    0x19: "H.264/AVC HD TV",
    0x1F: "HEVC UHD TV",
}

RUNNING_STATES = {
    0: "Undefined",
    1: "Not Running",
    2: "Starts in Few Seconds",
    3: "Pausing",
    4: "Running",
    5: "Service Off-Air",
}

PRIVATE_TABLE_NAMES = {
    0x3B: "DSM-CC U-N Message",
    0x3C: "DSM-CC Download Data",
    0x3D: "DSM-CC Stream Descriptor / Event",
    0x74: "HbbTV / Freeview Play AIT (Application Info Table)",
    0xFC: "SCTE-35 Splice / Ad-Insertion Cue",
}


HUFFMAN_STOP = 0x00
HUFFMAN_ESCAPE = 0x01
HUFFMAN_MAX_CHARS = 4096


def _build_huffman_lookup(table):
    """Turn {prev_char: ((code, bits, next_char), ...)} into per-context lookups.

    Entries must be tried in table order, as the reference decoder scans them: most
    contexts end with two 1-bit catch-all entries that map any unknown codeword to an
    escape, and those only apply when no real codeword matched. Each context becomes an
    ordered list of (bits, {code: next_char}) groups, one per run of equal-length entries,
    which gives the same result as a linear scan without testing every entry.
    """
    lookup = {}
    for prev, entries in table.items():
        groups = []
        for code, bits, nxt in entries:
            if not groups or groups[-1][0] != bits:
                groups.append((bits, {}))
            groups[-1][1].setdefault(code, nxt)
        lookup[prev] = groups
    return lookup


UK_HUFFMAN_TABLES = {
    1: _build_huffman_lookup(freesat_huffman_tables.TABLE_1),
    2: _build_huffman_lookup(freesat_huffman_tables.TABLE_2),
}


def decode_uk_huffman(buf):
    """Decode a UK DTT / Freesat Huffman string (0x1F, table id 1 or 2, then the codewords).

    The tables are context dependent: the codeword set used for each character depends on
    the character decoded before it. Codeword 0x01 switches to raw 8-bit bytes until the
    next ASCII byte, and codeword 0x00 ends the string. Returns None if the data does not
    decode, so the caller can show a placeholder instead of garbage.
    """
    if len(buf) < 3 or buf[1] not in UK_HUFFMAN_TABLES:
        return None
    lookup = UK_HUFFMAN_TABLES[buf[1]]
    payload = bytes(buf[2:])
    total_bits = len(payload) * 8
    # Pad with zero bits so a final codeword that runs past the data can still be read,
    # as the reference decoder does.
    value = int.from_bytes(payload + b"\x00\x00\x00\x00", "big")
    padded_bits = total_bits + 32

    def peek(pos, length):
        return (value >> (padded_bits - pos - length)) & ((1 << length) - 1)

    out = bytearray()
    pos = 0
    prev = HUFFMAN_STOP
    while pos < total_bits and len(out) < HUFFMAN_MAX_CHARS:
        if prev == HUFFMAN_ESCAPE:
            ch = peek(pos, 8)
            pos += 8
            if ch & 0x80:
                out.append(ch)  # still escaped: raw byte, stay in escape mode
                continue
            prev = ch
            if ch == HUFFMAN_STOP:
                break
            if ch >= 0x20 or ch == 0x0A:
                out.append(ch)
            continue
        groups = lookup.get(prev)
        if groups is None:
            return None
        for length, codes in groups:
            nxt = codes.get(peek(pos, length))
            if nxt is not None:
                pos += length
                break
        else:
            return None  # no codeword matches: corrupt or not really Huffman data
        if nxt == HUFFMAN_STOP:
            break
        if nxt != HUFFMAN_ESCAPE:
            out.append(nxt)
        prev = nxt
    try:
        return out.decode("utf-8")
    except UnicodeDecodeError:
        return out.decode("latin-1")


def decode_dvb_text(buf):
    if not buf:
        return ""
    first = buf[0]
    if first == 0x1F:
        text = decode_uk_huffman(buf)
        if text is None:
            table_id = buf[1] if len(buf) > 1 else 0
            return f"[Undecodable Huffman text, table 0x{table_id:02X} ({max(len(buf) - 2, 0)}B)]"
        return "".join(ch for ch in text if ord(ch) >= 0x20 and not (0x80 <= ord(ch) <= 0x9F)).strip()

    offset = 0
    encoding = "latin-1"
    if first < 0x20:
        offset = 1
        if first == 0x15:
            encoding = "utf-8"
        elif first == 0x10 and len(buf) >= 3:
            offset = 3
    text = buf[offset:].decode(encoding, errors="ignore")
    return "".join(ch for ch in text if ord(ch) >= 0x20 and not (0x80 <= ord(ch) <= 0x9F)).strip()[:MAX_TEXT_CHARS]


def _build_crc32_mpeg_table():
    table = []
    for i in range(256):
        crc = i << 24
        for _ in range(8):
            crc = ((crc << 1) ^ 0x04C11DB7) if crc & 0x80000000 else (crc << 1)
            crc &= 0xFFFFFFFF
        table.append(crc)
    return table


_CRC32_MPEG_TABLE = _build_crc32_mpeg_table()


def crc32_mpeg(data):
    crc = 0xFFFFFFFF
    table = _CRC32_MPEG_TABLE
    for b in data:
        crc = ((crc << 8) & 0xFFFFFFFF) ^ table[((crc >> 24) ^ b) & 0xFF]
    return crc


def section_crc_ok(sec):
    """MPEG-2 CRC32 over a whole section (including its CRC field) is zero when intact."""
    return len(sec) >= 4 and crc32_mpeg(sec) == 0


def _atomic_replace(tmp_path, final_path):
    os.chmod(tmp_path, 0o644)
    os.replace(tmp_path, final_path)


def atomic_write_json(path, obj, indent=2):
    """Write JSON so readers only ever see a complete file; a failed write keeps the old one."""
    fd, tmp_path = tempfile.mkstemp(dir=os.path.dirname(path), prefix=".tmp-", suffix=".json")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(obj, f, indent=indent)
            f.flush()
            os.fsync(f.fileno())
        _atomic_replace(tmp_path, path)
    except BaseException:
        try:
            os.remove(tmp_path)
        except OSError:
            pass
        raise


def atomic_savefig(fig, path):
    fd, tmp_path = tempfile.mkstemp(dir=os.path.dirname(path), prefix=".tmp-", suffix=".png")
    os.close(fd)
    try:
        fig.savefig(tmp_path, format="png")
        _atomic_replace(tmp_path, path)
    except BaseException:
        try:
            os.remove(tmp_path)
        except OSError:
            pass
        raise


def init_db():
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    c.execute("""
        CREATE TABLE IF NOT EXISTS rf_scans (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            scan_time TEXT,
            mux_name TEXT,
            uhf_channel INTEGER,
            frequency_hz INTEGER,
            delivery_system TEXT,
            locked INTEGER,
            signal_dbm REAL,
            cn_db REAL,
            pre_ber TEXT,
            post_ber TEXT,
            ucb INTEGER,
            total_mbps REAL,
            null_mbps REAL,
            services_json TEXT
        )
    """)
    existing_cols = {row[1] for row in c.execute("PRAGMA table_info(rf_scans)").fetchall()}
    if "total_mbps" not in existing_cols:
        c.execute("ALTER TABLE rf_scans ADD COLUMN total_mbps REAL")
    if "null_mbps" not in existing_cols:
        c.execute("ALTER TABLE rf_scans ADD COLUMN null_mbps REAL")
    conn.commit()
    return conn


def load_lcn_cache():
    if os.path.exists(LCN_CACHE_JSON):
        try:
            with open(LCN_CACHE_JSON, "r", encoding="utf-8") as f:
                raw = json.load(f)
                return {int(k): int(v) for k, v in raw.items()}
        except Exception:
            pass
    return {}


def save_lcn_cache(lcn_cache):
    try:
        atomic_write_json(LCN_CACHE_JSON, {str(k): v for k, v in sorted(lcn_cache.items())})
    except Exception as exc:
        print(f"Warning: could not save LCN cache: {exc}", file=sys.stderr)


def map_channels_from_conf():
    freq_map = {m["freq"]: [] for m in MUXES}
    if not os.path.exists(CHANNELS_CONF):
        return freq_map

    current_name = None
    current_freq = None
    current_sid = None

    with open(CHANNELS_CONF, "r", encoding="utf-8", errors="ignore") as f:
        for raw_line in f:
            line = raw_line.strip()
            if line.startswith("[") and line.endswith("]"):
                if current_name and current_freq in freq_map:
                    freq_map[current_freq].append({"name": current_name, "sid": current_sid})
                current_name = line[1:-1]
                current_freq = None
                current_sid = None
            elif line.startswith("FREQUENCY ="):
                try:
                    current_freq = int(line.split("=", 1)[1].strip())
                except ValueError:
                    pass
            elif line.startswith("SERVICE_ID ="):
                try:
                    current_sid = int(line.split("=", 1)[1].strip())
                except ValueError:
                    pass

        if current_name and current_freq in freq_map:
            freq_map[current_freq].append({"name": current_name, "sid": current_sid})

    return freq_map


def bcd_to_int(b):
    return ((b >> 4) & 0x0F) * 10 + (b & 0x0F)


def decode_mjd_utc(mjd_bytes):
    if len(mjd_bytes) < 5:
        return ""
    mjd = (mjd_bytes[0] << 8) | mjd_bytes[1]
    if mjd == 0xFFFF or mjd == 0:
        return "Unscheduled"
    y_p = int((mjd - 15078.2) / 365.25)
    m_p = int((mjd - 14956.1 - int(y_p * 365.25)) / 30.6001)
    day = mjd - 14956 - int(y_p * 365.25) - int(m_p * 30.6001)
    k = 1 if (m_p == 14 or m_p == 15) else 0
    year = y_p + k + 1900
    month = m_p - 1 - k * 12
    hh = bcd_to_int(mjd_bytes[2])
    mm = bcd_to_int(mjd_bytes[3])
    ss = bcd_to_int(mjd_bytes[4])
    return f"{year:04d}-{month:02d}-{day:02d} {hh:02d}:{mm:02d}:{ss:02d} UTC"


def split_packets(raw, window=65536):
    """Split a capture into 188-byte packets as an (N, 188) uint8 array plus their PIDs.

    Resynchronises on 0x47 exactly as a byte-by-byte scan would, but checks
    sync bytes in bulk with numpy instead of looping in Python.
    """
    n = len(raw)
    chunks = []
    pos = raw.find(b"\x47")
    while pos != -1 and pos + TS_PACKET <= n:
        count = min((n - pos) // TS_PACKET, window)
        block = np.frombuffer(raw, dtype=np.uint8, count=count * TS_PACKET, offset=pos).reshape(count, TS_PACKET)
        bad = np.flatnonzero(block[:, 0] != 0x47)
        if bad.size == 0:
            chunks.append(block)
            pos += count * TS_PACKET
            continue
        first_bad = int(bad[0])
        if first_bad:
            chunks.append(block[:first_bad])
        pos = raw.find(b"\x47", pos + first_bad * TS_PACKET + 1)

    if chunks:
        packets = np.concatenate(chunks) if len(chunks) > 1 else chunks[0]
    else:
        packets = np.zeros((0, TS_PACKET), dtype=np.uint8)
    pids = ((packets[:, 1].astype(np.uint16) & 0x1F) << 8) | packets[:, 2]
    return packets, pids


def extract_sections(packets, pids, target_pids):
    """Reassemble PSI/SI sections for the given PIDs, touching only their packets."""
    buffers = {pid: bytearray() for pid in target_pids}
    sections = {pid: [] for pid in target_pids}
    started = {pid: False for pid in target_pids}

    if not target_pids or len(pids) == 0:
        return sections

    for row in np.flatnonzero(np.isin(pids, list(target_pids))):
        pkt = packets[row].tobytes()
        if pkt[1] & 0x80:
            # transport_error_indicator: the demodulator flagged this packet as corrupt
            continue
        pid = ((pkt[1] & 0x1F) << 8) | pkt[2]
        pusi = bool(pkt[1] & 0x40)
        afc = (pkt[3] >> 4) & 0x03
        if not afc & 0x01:
            continue
        pos = 4
        if afc == 0x03:
            pos += 1 + pkt[4]
        if pos >= TS_PACKET:
            continue
        payload = pkt[pos:]
        if pusi:
            ptr = payload[0]
            if started[pid] and ptr > 0 and 1 + ptr <= len(payload):
                buffers[pid].extend(payload[1:1 + ptr])
                _flush_sections(buffers[pid], sections[pid])
            buffers[pid] = bytearray(payload[1 + ptr:])
            started[pid] = True
            _flush_sections(buffers[pid], sections[pid])
        elif started[pid]:
            buffers[pid].extend(payload)
            _flush_sections(buffers[pid], sections[pid])
    return sections


def _flush_sections(buf, out_list):
    while len(buf) >= 3:
        if buf[0] == 0xFF:
            buf.clear()
            break
        sec_len = ((buf[1] & 0x0F) << 8) | buf[2]
        total = 3 + sec_len
        if sec_len > 4096:
            del buf[0]
            continue
        if len(buf) < total:
            break
        out_list.append(bytes(buf[:total]))
        del buf[:total]


def probe_codecs_ffprobe(ts_path):
    """Run ffprobe on the captured .ts to extract VLC-level codec details per program & PID."""
    prog_codecs = {}
    try:
        out = subprocess.check_output(
            [
                "ffprobe", "-v", "quiet",
                "-analyzeduration", "2500000",
                "-probesize", "5000000",
                "-print_format", "json",
                "-show_programs", "-show_streams",
                ts_path
            ],
            stderr=subprocess.DEVNULL,
            timeout=10
        ).decode("utf-8", errors="ignore")
        info = json.loads(out)

        # Build PID -> stream metadata lookup
        pid_meta = {}
        for st in info.get("streams", []):
            raw_id = st.get("id")
            pid_int = None
            if isinstance(raw_id, str) and raw_id.startswith("0x"):
                pid_int = int(raw_id, 16)
            elif isinstance(raw_id, int):
                pid_int = raw_id
            if pid_int is None:
                continue

            ctype = st.get("codec_type", "unknown")
            tags = st.get("tags") or {}
            lang = tags.get("language", "-")

            entry = {
                "pid": pid_int,
                "pid_hex": f"0x{pid_int:04X}",
                "type": ctype.upper(),
                "codec_name": st.get("codec_name", "unknown"),
                "codec_long": st.get("codec_long_name", st.get("codec_name", "unknown")),
                "profile": st.get("profile", "-"),
                "level": str(st.get("level", "-")),
                "language": lang,
            }

            if ctype == "video":
                w = st.get("width")
                h = st.get("height")
                res = f"{w}x{h}" if (w and h) else "-"
                dar = st.get("display_aspect_ratio", "-")
                fps_raw = st.get("r_frame_rate", "0/1")
                try:
                    num, den = map(int, fps_raw.split("/"))
                    fps = f"{num / den:.2f} fps" if den else "-"
                except Exception:
                    fps = fps_raw
                entry["details"] = {
                    "Codec": f"{entry['codec_long']} ({entry['codec_name']})",
                    "Profile / Level": f"{entry['profile']} @ L{entry['level']}",
                    "Video Resolution": res,
                    "Display Aspect Ratio": dar,
                    "Frame Rate": fps,
                    "Decoded Format": st.get("pix_fmt", "-"),
                    "Scan / Field Order": st.get("field_order", "-"),
                    "Color Space / Primaries": f"{st.get('color_space', '-')} / {st.get('color_primaries', '-')}",
                }
            elif ctype == "audio":
                sr = st.get("sample_rate", "-")
                ch = st.get("channels", "-")
                ch_lay = st.get("channel_layout", "-")
                br = st.get("bit_rate")
                br_str = f"{int(br) // 1000} kbps" if br and str(br).isdigit() else "-"
                entry["details"] = {
                    "Codec": f"{entry['codec_long']} ({entry['codec_name']})",
                    "Profile": entry["profile"],
                    "Language": lang,
                    "Channels": f"{ch} ({ch_lay})",
                    "Sample Rate": f"{sr} Hz" if sr != "-" else "-",
                    "Sample Format": st.get("sample_fmt", "-"),
                    "Stream Bitrate": br_str,
                }
            elif ctype == "subtitle":
                entry["details"] = {
                    "Codec": f"{entry['codec_long']} ({entry['codec_name']})",
                    "Language": lang,
                }
            else:
                entry["details"] = {
                    "Codec": entry["codec_long"],
                }

            pid_meta[pid_int] = entry

        for prog in info.get("programs", []):
            pnum = prog.get("program_id")
            if pnum is None:
                continue
            p_streams = []
            for st in prog.get("streams", []):
                raw_id = st.get("id")
                pid_int = int(raw_id, 16) if isinstance(raw_id, str) and raw_id.startswith("0x") else raw_id
                if pid_int in pid_meta:
                    p_streams.append(pid_meta[pid_int])
            prog_codecs[pnum] = p_streams
    except Exception:
        pass
    return prog_codecs


def decode_private_sections(secs):
    decoded_items = []
    seen_sigs = set()
    for sec in secs:
        if len(decoded_items) >= MAX_PRIVATE_ITEMS_PER_PID:
            break
        if len(sec) < 4:
            continue
        tid = sec[0]
        tname = PRIVATE_TABLE_NAMES.get(tid, f"Private Table 0x{tid:02X}")
        ascii_runs = [
            m.decode("ascii", errors="ignore")[:MAX_TEXT_CHARS]
            for m in re.findall(b"[ -~]{5,}", sec)
        ]
        clean_strings = [s for s in ascii_runs if any(c.isalnum() for c in s)]
        sig = (tid, tuple(clean_strings[:4]), len(sec))
        if sig in seen_sigs:
            continue
        seen_sigs.add(sig)
        hex_preview = " ".join(f"{b:02X}" for b in sec[:48])
        if len(sec) > 48:
            hex_preview += " ..."
        decoded_items.append({
            "table_id_hex": f"0x{tid:02X}",
            "table_name": tname,
            "length": len(sec),
            "strings": clean_strings[:MAX_PRIVATE_STRINGS],
            "hex_preview": hex_preview
        })
    return decoded_items


def parse_ts_tables(services, global_lcn_cache):
    ts_tmp = None
    sid_to_name = {s["sid"]: s["name"] for s in services if s.get("sid") is not None}
    sid_to_provider = {}

    parsed = {
        "pat": [],
        "pmt": [],
        "nit": {"network_name": "", "network_id": None, "transports": [], "lcns": []},
        "sdt": [],
        "private_sections": [],
        "pids": [],
        "epg": [],
        "tdt": None,
        "tot": None,
        "lcn_map": dict(global_lcn_cache),
        "total_mbps": 0.0,
        "null_mbps": 0.0,
        "service_bitrates": {},
        "service_info": {}
    }

    try:
        # Unique, exclusively-created (O_EXCL, mode 0600) capture file: no fixed
        # name in /tmp for another local user to pre-create or symlink.
        fd, ts_tmp = tempfile.mkstemp(prefix="winterhill-", suffix=".ts")
        t_start = time.monotonic()
        with os.fdopen(fd, "wb") as out_f:
            # The default 8.5s capture catches the full NIT Actual carousel, TDT & TOT, and
            # clean GOPs for ffprobe; WINTERHILL_CAPTURE_SECONDS changes it.
            subprocess.run(
                ["timeout", f"{CAPTURE_SECONDS:g}", "cat", "/dev/dvb/adapter0/dvr0"],
                stdout=out_f,
                stderr=subprocess.DEVNULL
            )
        elapsed = max(0.1, time.monotonic() - t_start)

        with open(ts_tmp, "rb") as f:
            raw = f.read()

        # Probe VLC-style codec details via ffprobe
        prog_codecs = probe_codecs_ffprobe(ts_tmp)

        packets, pids = split_packets(raw)
        del raw
        total_packets = int(len(pids))
        if total_packets:
            uniq, counts = np.unique(pids, return_counts=True)
            pid_counts = {int(p): int(c) for p, c in zip(uniq, counts)}
        else:
            pid_counts = {}

        total_bps = (total_packets * 188 * 8) / elapsed
        null_bps = (pid_counts.get(0x1FFF, 0) * 188 * 8) / elapsed
        parsed["total_mbps"] = round(total_bps / 1e6, 2)
        parsed["null_mbps"] = round(null_bps / 1e6, 2)

        base_secs = extract_sections(packets, pids, {0x0000, 0x0010, 0x0011, 0x0012, 0x0014})

        # 1. Parse TDT (0x70) and TOT (0x73) separately on PID 0x0014
        for sec in base_secs[0x0014]:
            tid = sec[0]
            if tid == 0x70 and len(sec) >= 8 and not parsed["tdt"]:
                parsed["tdt"] = decode_mjd_utc(sec[3:8])
            elif tid == 0x73 and len(sec) >= 12 and not parsed["tot"] and section_crc_ok(sec):
                utc_str = decode_mjd_utc(sec[3:8])
                offset_str = "UTC+00:00 (GMT)"
                desc_len = ((sec[8] & 0x0F) << 8) | sec[9]
                dp = 10
                dp_end = min(10 + desc_len, len(sec) - 4)
                while dp + 2 <= dp_end:
                    if sec[dp] == 0x58 and sec[dp + 1] >= 13 and dp + 15 <= dp_end:
                        pol = "-" if (sec[dp + 5] & 0x01) else "+"
                        off_h = bcd_to_int(sec[dp + 6])
                        off_m = bcd_to_int(sec[dp + 7])
                        offset_str = f"UTC{pol}{off_h:02d}:{off_m:02d} ({'BST' if off_h == 1 else 'GMT'})"
                    dp += 2 + sec[dp + 1]
                parsed["tot"] = f"{utc_str} [{offset_str}]"

        # 2. Parse SDT Actual (0x42) & SDT Other (0x46) on PID 0x0011
        seen_sdt = set()
        for sec in base_secs[0x0011]:
            if len(seen_sdt) >= MAX_SDT_ENTRIES:
                break
            tid = sec[0]
            if tid not in (0x42, 0x46) or len(sec) < 15 or not section_crc_ok(sec):
                continue
            ts_id = (sec[3] << 8) | sec[4]
            p = 11
            end = len(sec) - 4
            while p + 5 <= end and len(seen_sdt) < MAX_SDT_ENTRIES:
                sid = (sec[p] << 8) | sec[p + 1]
                eit_sched = bool(sec[p + 2] & 0x02)
                eit_pf = bool(sec[p + 2] & 0x01)
                run_status = (sec[p + 3] >> 5) & 0x07
                free_ca = bool(sec[p + 3] & 0x10)
                d_len = ((sec[p + 3] & 0x0F) << 8) | sec[p + 4]
                dp = p + 5
                dp_end = min(dp + d_len, end)
                prov = ""
                sname = ""
                stype = None
                while dp + 2 <= dp_end:
                    tag = sec[dp]
                    ln = sec[dp + 1]
                    if tag == 0x48 and dp + 2 + ln <= dp_end and ln >= 3:
                        desc_end = dp + 2 + ln
                        stype = sec[dp + 2]
                        prov_len = sec[dp + 3]
                        prov = decode_dvb_text(sec[dp + 4:min(dp + 4 + prov_len, desc_end)])
                        sname_pos = dp + 4 + prov_len
                        if sname_pos < desc_end:
                            sname_len = sec[sname_pos]
                            sname = decode_dvb_text(sec[sname_pos + 1:min(sname_pos + 1 + sname_len, desc_end)])
                    dp += 2 + ln

                if sname:
                    if tid == 0x42 or sid not in sid_to_name:
                        sid_to_name[sid] = sname
                    if prov:
                        sid_to_provider[sid] = prov
                    parsed["service_info"][sid] = {
                        "name": sname,
                        "provider": prov or "-",
                        "type": SDT_SERVICE_TYPES.get(stype, f"0x{stype:02X}" if stype is not None else "-")
                    }

                key = (tid, ts_id, sid)
                if key not in seen_sdt and sname:
                    seen_sdt.add(key)
                    parsed["sdt"].append({
                        "scope": "Actual TS (0x42)" if tid == 0x42 else "Other TS (0x46)",
                        "ts_id": ts_id,
                        "service_id": sid,
                        "service_name": sname,
                        "provider": prov or "-",
                        "service_type": SDT_SERVICE_TYPES.get(stype, f"0x{stype:02X}" if stype is not None else "-"),
                        "running_status": RUNNING_STATES.get(run_status, str(run_status)),
                        "eit_flags": f"P/F:{'Y' if eit_pf else 'N'} Sched:{'Y' if eit_sched else 'N'}",
                        "scrambled": "Yes" if free_ca else "FTA"
                    })
                p = dp_end
        parsed["sdt"].sort(key=lambda x: (x["scope"], x["service_id"]))

        # 3. Parse PAT (table_id 0x00)
        pat_map = {}
        for sec in base_secs[0x0000]:
            if sec[0] != 0x00 or len(sec) < 12 or not section_crc_ok(sec):
                continue
            ts_id = (sec[3] << 8) | sec[4]
            p = 8
            end = len(sec) - 4
            while p + 4 <= end:
                prog_num = (sec[p] << 8) | sec[p + 1]
                pmt_pid = ((sec[p + 2] & 0x1F) << 8) | sec[p + 3]
                if prog_num in pat_map or len(pat_map) < MAX_PROGRAMS_PER_MUX:
                    pat_map[prog_num] = {"ts_id": ts_id, "program_number": prog_num, "pmt_pid": pmt_pid}
                p += 4

        pmt_pids_to_sid = {}
        for prog_num in sorted(pat_map.keys()):
            entry = pat_map[prog_num]
            pmt_pid = entry["pmt_pid"]
            role = "Network Information Table (NIT)" if prog_num == 0 else sid_to_name.get(prog_num, f"Service {prog_num}")
            prov = "-" if prog_num == 0 else sid_to_provider.get(prog_num, "-")
            parsed["pat"].append({
                "ts_id": entry["ts_id"],
                "program_number": prog_num,
                "service_name": role,
                "provider": prov,
                "pmt_pid": pmt_pid,
                "pmt_pid_hex": f"0x{pmt_pid:04X}"
            })
            if prog_num != 0:
                pmt_pids_to_sid.setdefault(pmt_pid, []).append(prog_num)

        # 4. Parse PMTs (0x02) & Attach Codecs + Private Sections
        pid_roles = {
            0x0000: "PAT (Program Association Table)",
            0x0001: "CAT (Conditional Access Table)",
            0x0010: "NIT (Network Information Table)",
            0x0011: "SDT / BAT (Service Description)",
            0x0012: "EIT (EPG Now/Next & Schedule)",
            0x0014: "TDT / TOT (Time & Date Table)",
            0x1FFF: "Null / Stuffing Packets",
        }
        for p_pid, sids in pmt_pids_to_sid.items():
            names = [sid_to_name.get(s, f"SID {s}") for s in sids]
            pid_roles[p_pid] = f"PMT ({', '.join(names)})"

        private_pid_services = {}

        if pmt_pids_to_sid:
            pmt_secs = extract_sections(packets, pids, set(pmt_pids_to_sid.keys()))
            seen_pmt_sids = set()
            for p_pid, secs in pmt_secs.items():
                for sec in secs:
                    if sec[0] != 0x02 or len(sec) < 16:
                        continue
                    prog_num = (sec[3] << 8) | sec[4]
                    # Only accept a PMT that the PAT actually points at, once per program.
                    if prog_num in seen_pmt_sids or prog_num not in pmt_pids_to_sid.get(p_pid, ()):
                        continue
                    if not section_crc_ok(sec):
                        continue
                    seen_pmt_sids.add(prog_num)
                    pcr_pid = ((sec[8] & 0x1F) << 8) | sec[9]
                    prog_info_len = ((sec[10] & 0x0F) << 8) | sec[11]
                    p = 12 + prog_info_len
                    end = len(sec) - 4
                    streams = []
                    svc_label = sid_to_name.get(prog_num, f"Service {prog_num}")
                    svc_prov = sid_to_provider.get(prog_num, "-")
                    av_pids = set()

                    while p + 5 <= end and len(streams) < MAX_STREAMS_PER_PMT:
                        stype = sec[p]
                        es_pid = ((sec[p + 1] & 0x1F) << 8) | sec[p + 2]
                        es_info_len = ((sec[p + 3] & 0x0F) << 8) | sec[p + 4]
                        stype_desc = STREAM_TYPES.get(stype, f"Stream Type 0x{stype:02X}")

                        dp = p + 5
                        dp_end = min(dp + es_info_len, end)
                        lang = ""
                        while dp + 2 <= dp_end:
                            dtag = sec[dp]
                            dlen = sec[dp + 1]
                            if dtag == 0x0A and dlen >= 3 and dp + 5 <= dp_end:
                                lang = sec[dp + 2:dp + 5].decode("ascii", errors="ignore")
                            elif dtag == 0x59 and dlen >= 3 and dp + 5 <= dp_end:
                                lang = sec[dp + 2:dp + 5].decode("ascii", errors="ignore")
                                stype_desc = "DVB Subtitles"
                            elif dtag == 0x56:
                                stype_desc = "DVB Teletext"
                            dp += 2 + dlen

                        es_kbps = round((pid_counts.get(es_pid, 0) * 188 * 8) / elapsed / 1000.0, 1)
                        streams.append({
                            "es_pid": es_pid,
                            "es_pid_hex": f"0x{es_pid:04X}",
                            "stream_type": stype,
                            "stream_type_hex": f"0x{stype:02X}",
                            "description": stype_desc,
                            "language": lang or "-",
                            "kbps": es_kbps
                        })

                        if stype == 0x05:
                            private_pid_services.setdefault(es_pid, []).append(svc_label)

                        if stype in AV_STREAM_TYPES:
                            av_pids.add(es_pid)

                        pid_roles[es_pid] = f"{svc_label}: {stype_desc}" + (f" [{lang}]" if lang else "")
                        p = dp_end

                    svc_packets = sum(pid_counts.get(sp, 0) for sp in av_pids)
                    svc_kbps = round((svc_packets * 188 * 8) / elapsed / 1000.0, 1)
                    svc_mbps = round(svc_kbps / 1000.0, 2)
                    parsed["service_bitrates"][prog_num] = {
                        "kbps": svc_kbps,
                        "mbps": svc_mbps
                    }

                    parsed["pmt"].append({
                        "program_number": prog_num,
                        "service_name": svc_label,
                        "provider": svc_prov,
                        "pmt_pid": p_pid,
                        "pmt_pid_hex": f"0x{p_pid:04X}",
                        "pcr_pid": pcr_pid,
                        "pcr_pid_hex": f"0x{pcr_pid:04X}",
                        "total_kbps": svc_kbps,
                        "streams": streams,
                        "codecs": prog_codecs.get(prog_num, [])
                    })
            parsed["pmt"].sort(key=lambda x: x["program_number"])

        if private_pid_services:
            # Decoded once per PID and stored only here; the dashboard looks it up
            # by PID rather than every stream carrying its own copy.
            priv_secs = extract_sections(packets, pids, set(private_pid_services.keys()))
            for p_pid in sorted(private_pid_services.keys()):
                decoded_list = decode_private_sections(priv_secs.get(p_pid, []))
                kbps = round((pid_counts.get(p_pid, 0) * 188 * 8) / elapsed / 1000.0, 1)
                parsed["private_sections"].append({
                    "pid": p_pid,
                    "pid_hex": f"0x{p_pid:04X}",
                    "kbps": kbps,
                    "services": sorted(set(private_pid_services[p_pid])),
                    "tables": decoded_list
                })

        # 5. Parse NIT Actual (0x40) & NIT Other (0x41) including Guard Interval & Code Rate
        gi_map = {0: "1/32", 1: "1/16", 2: "1/8", 3: "1/4"}
        cr_map = {0: "1/2", 1: "2/3", 2: "3/4", 3: "5/6", 4: "7/8"}
        seen_ts_nit = set()
        lcn_entries = {}

        for sec in base_secs[0x0010]:
            tid = sec[0]
            if tid not in (0x40, 0x41) or len(sec) < 16 or not section_crc_ok(sec):
                continue
            net_id = (sec[3] << 8) | sec[4]
            if tid == 0x40:
                parsed["nit"]["network_id"] = net_id
            net_desc_len = ((sec[8] & 0x0F) << 8) | sec[9]
            dp = 10
            dp_end = min(10 + net_desc_len, len(sec) - 4)
            while dp + 2 <= dp_end:
                tag = sec[dp]
                ln = sec[dp + 1]
                if tag == 0x40 and dp + 2 + ln <= dp_end and tid == 0x40:
                    parsed["nit"]["network_name"] = decode_dvb_text(sec[dp + 2:dp + 2 + ln])
                dp += 2 + ln

            ts_loop_start = 10 + net_desc_len
            if ts_loop_start + 2 >= len(sec) - 4:
                continue
            ts_loop_len = ((sec[ts_loop_start] & 0x0F) << 8) | sec[ts_loop_start + 1]
            p = ts_loop_start + 2
            end = min(p + ts_loop_len, len(sec) - 4)
            while p + 6 <= end:
                ts_id = (sec[p] << 8) | sec[p + 1]
                orig_net_id = (sec[p + 2] << 8) | sec[p + 3]
                d_len = ((sec[p + 4] & 0x0F) << 8) | sec[p + 5]
                dp = p + 6
                dp_end = min(dp + d_len, end)
                freq_mhz = None
                bw_str = ""
                const_str = ""
                gi_str = ""
                cr_str = ""
                while dp + 2 <= dp_end:
                    tag = sec[dp]
                    ln = sec[dp + 1]
                    if tag == 0x5A and ln >= 11 and dp + 13 <= dp_end:
                        f_raw = (sec[dp + 2] << 24) | (sec[dp + 3] << 16) | (sec[dp + 4] << 8) | sec[dp + 5]
                        freq_mhz = f"{(f_raw * 10) / 1e6:.1f} MHz"
                        bw_code = (sec[dp + 6] >> 5) & 0x07
                        bw_str = {0: "8 MHz", 1: "7 MHz", 2: "6 MHz", 3: "5 MHz"}.get(bw_code, "")
                        c_code = (sec[dp + 7] >> 6) & 0x03
                        const_str = {0: "QPSK", 1: "16-QAM", 2: "64-QAM"}.get(c_code, "")
                        cr_hp = sec[dp + 8] & 0x07
                        cr_lp = (sec[dp + 9] >> 5) & 0x07
                        gi_code = (sec[dp + 9] >> 3) & 0x03
                        tx_mode = (sec[dp + 9] >> 1) & 0x03
                        mode_s = {0: "2K", 1: "8K", 2: "4K"}.get(tx_mode, "")
                        gi_str = f"{gi_map.get(gi_code, '-')} ({mode_s})" if mode_s else gi_map.get(gi_code, "-")
                        cr_str = f"HP {cr_map.get(cr_hp, '-')}"
                        if (sec[dp + 7] >> 3) & 0x07 != 0:
                            cr_str += f" / LP {cr_map.get(cr_lp, '-')}"
                    elif tag == 0x7F and ln >= 1 and dp + 2 + ln <= dp_end and sec[dp + 2] == 0x04:
                        # DVB-T2 delivery system descriptor (EN 300 468, extension tag 0x04):
                        # ext_tag, plp_id, T2_system_id(16), then optionally
                        # SISO/MISO(2) bandwidth(4) reserved(2), guard_interval(3)
                        # transmission_mode(3) other_frequency_flag(1) tfs_flag(1),
                        # then a cell loop. Constellation and code rate are per-PLP
                        # (L1 signalling) and are not carried in the NIT.
                        const_str = const_str or "DVB-T2 (per-PLP)"
                        cr_str = cr_str or "DVB-T2 (per-PLP)"
                        if ln >= 6:
                            bw_code = (sec[dp + 6] >> 2) & 0x0F
                            bw_str = {0: "8 MHz", 1: "7 MHz", 2: "6 MHz", 3: "5 MHz",
                                      4: "10 MHz", 5: "1.712 MHz"}.get(bw_code, "")
                            gi_code = (sec[dp + 7] >> 5) & 0x07
                            tx_mode = (sec[dp + 7] >> 2) & 0x07
                            tfs = sec[dp + 7] & 0x01
                            gi_s = {0: "1/32", 1: "1/16", 2: "1/8", 3: "1/4", 4: "1/128",
                                    5: "19/128", 6: "19/256"}.get(gi_code, "-")
                            mode_s = {0: "2K", 1: "8K", 2: "4K", 3: "1K", 4: "16K", 5: "32K"}.get(tx_mode, "")
                            gi_str = f"{gi_s} ({mode_s})" if mode_s else gi_s
                            # First cell: cell_id(16) then centre_frequency(32) when tfs_flag == 0
                            if not tfs and ln >= 12:
                                f_raw = (sec[dp + 10] << 24) | (sec[dp + 11] << 16) | (sec[dp + 12] << 8) | sec[dp + 13]
                                freq_mhz = f"{(f_raw * 10) / 1e6:.1f} MHz"
                    elif tag == 0x83 and dp + 2 + ln <= dp_end:
                        for k in range(0, ln, 4):
                            if dp + 2 + k + 4 <= dp_end:
                                sid = (sec[dp + 2 + k] << 8) | sec[dp + 3 + k]
                                vis = bool(sec[dp + 4 + k] & 0x80)
                                lcn = ((sec[dp + 4 + k] & 0x03) << 8) | sec[dp + 5 + k]
                                lcn_key = (lcn, sid)
                                if lcn_key not in lcn_entries and len(lcn_entries) >= MAX_LCN_ENTRIES:
                                    continue
                                parsed["lcn_map"][sid] = lcn
                                global_lcn_cache[sid] = lcn
                                lcn_entries[lcn_key] = {
                                    "lcn": lcn,
                                    "service_id": sid,
                                    "service_name": sid_to_name.get(sid, f"SID {sid}"),
                                    "provider": sid_to_provider.get(sid, "-"),
                                    "ts_id": ts_id,
                                    "visible": vis
                                }
                    dp += 2 + ln

                key = (tid, ts_id)
                if key not in seen_ts_nit and len(seen_ts_nit) < MAX_NIT_TRANSPORTS:
                    seen_ts_nit.add(key)
                    parsed["nit"]["transports"].append({
                        "scope": "Actual Network (0x40)" if tid == 0x40 else "Other Network (0x41)",
                        "ts_id": ts_id,
                        "orig_net_id": orig_net_id,
                        "frequency": freq_mhz or "-",
                        "bandwidth": bw_str or "-",
                        "constellation": const_str or "-",
                        "guard_interval": gi_str or "-",
                        "code_rate": cr_str or "-"
                    })
                p = dp_end

        parsed["nit"]["lcns"] = sorted(lcn_entries.values(), key=lambda x: (x["lcn"], x["service_id"]))

        # 6. Parse EIT Present/Following Actual TS (0x4E)
        epg_by_sid = {}
        for sec in base_secs[0x0012]:
            if sec[0] != 0x4E or len(sec) < 18:
                continue
            sid = (sec[3] << 8) | sec[4]
            sec_num = sec[6]
            if sec_num not in (0, 1):
                continue
            if sid not in epg_by_sid and len(epg_by_sid) >= MAX_EPG_SERVICES:
                continue
            if not section_crc_ok(sec):
                continue
            p = 14
            end = len(sec) - 4
            if p + 12 <= end:
                start_str = decode_mjd_utc(sec[p + 2:p + 7])
                dur_h = bcd_to_int(sec[p + 7])
                dur_m = bcd_to_int(sec[p + 8])
                dur_str = f"{dur_h * 60 + dur_m} min"
                d_len = ((sec[p + 10] & 0x0F) << 8) | sec[p + 11]
                dp = p + 12
                dp_end = min(dp + d_len, end)
                title = ""
                synopsis = ""
                while dp + 2 <= dp_end:
                    tag = sec[dp]
                    ln = sec[dp + 1]
                    desc_end = dp + 2 + ln
                    if tag == 0x4D and desc_end <= dp_end and ln >= 5:
                        ev_len = sec[dp + 5]
                        title = decode_dvb_text(sec[dp + 6:min(dp + 6 + ev_len, desc_end)])
                        tx_pos = dp + 6 + ev_len
                        if tx_pos < desc_end:
                            tx_len = sec[tx_pos]
                            synopsis = decode_dvb_text(sec[tx_pos + 1:min(tx_pos + 1 + tx_len, desc_end)])
                    elif tag == 0x4E and desc_end <= dp_end and ln >= 6 and len(synopsis) < MAX_SYNOPSIS_CHARS:
                        item_len = sec[dp + 6]
                        tx_pos = dp + 7 + item_len
                        if tx_pos < desc_end:
                            tx_len = sec[tx_pos]
                            extra = decode_dvb_text(sec[tx_pos + 1:min(tx_pos + 1 + tx_len, desc_end)])
                            if extra:
                                synopsis = (synopsis + " " + extra).strip()[:MAX_SYNOPSIS_CHARS]
                    dp += 2 + ln

                lcn_val = parsed["lcn_map"].get(sid, global_lcn_cache.get(sid))
                slot = epg_by_sid.setdefault(sid, {
                    "service_id": sid,
                    "lcn": lcn_val if lcn_val is not None else 9999,
                    "lcn_display": str(lcn_val) if lcn_val is not None else "-",
                    "service_name": sid_to_name.get(sid, f"Service {sid}"),
                    "now": None,
                    "next": None
                })
                ev_obj = {"title": title or "(No Title)", "start": start_str, "duration": dur_str, "synopsis": synopsis}
                if sec_num == 0:
                    slot["now"] = ev_obj
                else:
                    slot["next"] = ev_obj

        parsed["epg"] = sorted(epg_by_sid.values(), key=lambda x: (x["lcn"], x["service_name"]))

        for pid in sorted(pid_counts.keys()):
            cnt = pid_counts[pid]
            pct = (cnt / total_packets * 100.0) if total_packets > 0 else 0.0
            kbps = round((cnt * 188 * 8) / elapsed / 1000.0, 1)
            parsed["pids"].append({
                "pid": pid,
                "pid_hex": f"0x{pid:04X}",
                "packets": cnt,
                "kbps": kbps,
                "share_pct": round(pct, 2),
                "role": pid_roles.get(pid, "Other / Data / EMM / Unreferenced ES")
            })

    except Exception as e:
        parsed["error"] = str(e)
    finally:
        if ts_tmp:
            try:
                os.remove(ts_tmp)
            except OSError:
                pass

    return parsed


def measure_mux(mux, services, global_lcn_cache):
    result = {
        "mux_name": mux["name"],
        "uhf": mux["uhf"],
        "freq": mux["freq"],
        "system": mux["system"],
        "locked": False,
        "signal_dbm": None,
        "cn_db": None,
        "pre_ber": "N/A",
        "post_ber": "N/A",
        "ucb": 0,
        "total_mbps": 0.0,
        "null_mbps": 0.0,
        "tdt": None,
        "tot": None,
        "channels": []
    }
    psi_si = {
        "mux_name": mux["name"],
        "uhf": mux["uhf"],
        "freq": mux["freq"],
        "system": mux["system"],
        "locked": False,
        "total_mbps": 0.0,
        "null_mbps": 0.0,
        "pat": [],
        "pmt": [],
        "nit": {"network_name": "", "network_id": None, "transports": [], "lcns": []},
        "sdt": [],
        "private_sections": [],
        "pids": [],
        "epg": []
    }

    if not services:
        return result, psi_si

    target_channel = services[0]["name"]
    zap_proc = None

    try:
        zap_proc = subprocess.Popen(
            ["dvbv5-zap", "-c", CHANNELS_CONF, target_channel, "-P", "-r"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            start_new_session=True
        )
        time.sleep(1.5)
        femon_out = subprocess.check_output(
            ["dvb-fe-tool", "--femon", "-c", "3"],
            stderr=subprocess.STDOUT,
            timeout=6
        ).decode("utf-8", errors="ignore")

        lines = [ln for ln in femon_out.splitlines() if "Signal=" in ln]
        if lines:
            last = lines[-1]
            result["locked"] = "Lock" in last
            psi_si["locked"] = result["locked"]

            sig_m = re.search(r"Signal=\s*([-\d.]+)\s*dBm", last)
            cn_m = re.search(r"C/N=\s*([-\d.]+)\s*dB", last)
            ucb_m = re.search(r"UCB=\s*(\d+)", last)
            post_m = re.search(r"postBER=\s*([^\s]+)", last)
            pre_m = re.search(r"preBER=\s*([^\s]+)", last)

            if sig_m:
                result["signal_dbm"] = float(sig_m.group(1))
            if cn_m:
                result["cn_db"] = float(cn_m.group(1))
            if ucb_m:
                result["ucb"] = int(ucb_m.group(1))
            if post_m:
                result["post_ber"] = post_m.group(1)
            if pre_m:
                result["pre_ber"] = pre_m.group(1)

        lcn_map = {}
        svc_rates = {}
        svc_info = {}
        if result["locked"]:
            ts_tables = parse_ts_tables(services, global_lcn_cache)
            lcn_map = ts_tables.get("lcn_map", {})
            svc_rates = ts_tables.get("service_bitrates", {})
            svc_info = ts_tables.get("service_info", {})
            result["total_mbps"] = ts_tables.get("total_mbps", 0.0)
            result["null_mbps"] = ts_tables.get("null_mbps", 0.0)
            result["tdt"] = ts_tables.get("tdt")
            result["tot"] = ts_tables.get("tot")
            psi_si["total_mbps"] = result["total_mbps"]
            psi_si["null_mbps"] = result["null_mbps"]
            psi_si["pat"] = ts_tables["pat"]
            psi_si["pmt"] = ts_tables["pmt"]
            psi_si["nit"] = ts_tables["nit"]
            psi_si["sdt"] = ts_tables["sdt"]
            psi_si["private_sections"] = ts_tables["private_sections"]
            psi_si["pids"] = ts_tables["pids"]
            psi_si["epg"] = ts_tables["epg"]

        enriched = []
        for svc in services:
            sid = svc.get("sid")
            lcn = lcn_map.get(sid, global_lcn_cache.get(sid))
            rate_info = svc_rates.get(sid, {"kbps": 0.0, "mbps": 0.0})
            s_meta = svc_info.get(sid, {})
            enriched.append({
                "lcn": lcn if lcn is not None else 9999,
                "lcn_display": str(lcn) if lcn is not None else "-",
                "name": s_meta.get("name") or svc["name"],
                "provider": s_meta.get("provider", "-"),
                "service_type": s_meta.get("type", "-"),
                "sid": sid,
                "kbps": rate_info["kbps"],
                "mbps": rate_info["mbps"]
            })
        enriched.sort(key=lambda x: (x["lcn"], x["name"]))
        result["channels"] = enriched

    except Exception as exc:
        result["error"] = str(exc)
    finally:
        if zap_proc is not None:
            try:
                os.killpg(os.getpgid(zap_proc.pid), signal.SIGTERM)
                zap_proc.wait(timeout=2)
            except Exception:
                pass

    return result, psi_si


def generate_charts(results, scan_time_str):
    labels = [f"Ch {r['uhf']}\n({r['mux_name']})" for r in results]

    noise_floor = -90.0
    sig_vals = [r["signal_dbm"] if r["signal_dbm"] is not None else noise_floor for r in results]
    bar_heights = [max(0.0, val - noise_floor) for val in sig_vals]

    fig, ax = plt.subplots(figsize=(9, 4.5), dpi=130)
    colors = ["#2563eb" if r["locked"] else "#94a3b8" for r in results]
    bars = ax.bar(labels, bar_heights, bottom=noise_floor, color=colors, width=0.55, edgecolor="#1e3a8a")

    ax.set_ylim(noise_floor, -20)
    ax.set_ylabel("RF Signal Level (dBm)")
    ax.set_xlabel("UHF Channel / Multiplex")
    ax.set_title(f"Winter Hill RF Signal Level (dBm) — Last Scan: {scan_time_str}", fontsize=11, fontweight="bold")
    ax.grid(axis="y", linestyle="--", alpha=0.5)

    for bar, r in zip(bars, results):
        val = r["signal_dbm"]
        text = f"{val:.1f} dBm" if val is not None else "No Lock"
        y_pos = (val + 1.5) if val is not None else (noise_floor + 2.0)
        ax.text(bar.get_x() + bar.get_width() / 2, y_pos, text, ha="center", va="bottom", fontsize=8.5, fontweight="bold")

    plt.tight_layout()
    atomic_savefig(fig, os.path.join(STATIC_DIR, "signal_chart.png"))
    plt.close(fig)

    cn_vals = [r["cn_db"] if r["cn_db"] is not None else 0.0 for r in results]
    fig, ax = plt.subplots(figsize=(9, 4.5), dpi=130)
    cn_colors = [
        "#16a34a" if (r["cn_db"] is not None and r["cn_db"] >= 22.0)
        else ("#f59e0b" if (r["cn_db"] is not None and r["cn_db"] >= 17.0) else "#dc2626")
        for r in results
    ]
    bars2 = ax.bar(labels, cn_vals, color=cn_colors, width=0.55, edgecolor="#14532d")

    ax.set_ylim(0, 40)
    ax.set_ylabel("Carrier-to-Noise Ratio C/N (dB)")
    ax.set_xlabel("UHF Channel / Multiplex")
    ax.set_title(f"Winter Hill Carrier-to-Noise Ratio (C/N) — Last Scan: {scan_time_str}", fontsize=11, fontweight="bold")
    ax.axhline(20, color="#64748b", linestyle=":", linewidth=1.2, label="Min Reliable DVB-T2 Threshold (~20 dB)")
    ax.grid(axis="y", linestyle="--", alpha=0.5)
    ax.legend(loc="upper right", fontsize=8)

    for bar, r in zip(bars2, results):
        val = r["cn_db"]
        text = f"{val:.1f} dB" if val is not None else "No Lock"
        ax.text(bar.get_x() + bar.get_width() / 2, (val or 0) + 0.8, text, ha="center", va="bottom", fontsize=8.5, fontweight="bold")

    plt.tight_layout()
    atomic_savefig(fig, os.path.join(STATIC_DIR, "cn_chart.png"))
    plt.close(fig)


def should_log_hourly(scan_time_str):
    hour_key = scan_time_str[:13]
    marker = os.path.join(BASE_DIR, ".last_hourly_log")
    if os.path.exists(marker):
        with open(marker, "r", encoding="utf-8") as mf:
            if mf.read().strip() == hour_key:
                return False
    with open(marker, "w", encoding="utf-8") as mf:
        mf.write(hour_key)
    return True


def save_results(results, psi_si_all, tdt_str, tot_str, scan_time_str):
    atomic_write_json(LATEST_JSON, {
        "last_scan_time": scan_time_str,
        "tdt_time": tdt_str,
        "tot_time": tot_str,
        "results": results
    })

    atomic_write_json(PSI_SI_JSON, {
        "last_scan_time": scan_time_str,
        "tdt_time": tdt_str,
        "tot_time": tot_str,
        "muxes": psi_si_all
    })

    if not should_log_hourly(scan_time_str):
        print(f"[{scan_time_str}] Live dashboard updated (skipping hourly CSV/DB append).")
        return

    conn = init_db()
    c = conn.cursor()
    for r in results:
        c.execute("""
            INSERT INTO rf_scans (
                scan_time, mux_name, uhf_channel, frequency_hz, delivery_system,
                locked, signal_dbm, cn_db, pre_ber, post_ber, ucb, total_mbps, null_mbps, services_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            scan_time_str,
            r["mux_name"],
            r["uhf"],
            r["freq"],
            r["system"],
            1 if r["locked"] else 0,
            r["signal_dbm"],
            r["cn_db"],
            r["pre_ber"],
            r["post_ber"],
            r["ucb"],
            r["total_mbps"],
            r["null_mbps"],
            json.dumps(r["channels"])
        ))
    conn.commit()
    conn.close()

    file_exists = os.path.exists(CSV_PATH)
    with open(CSV_PATH, "a", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        if not file_exists:
            writer.writerow([
                "scan_time", "mux_name", "uhf_channel", "frequency_hz",
                "system", "locked", "signal_dbm", "cn_db", "pre_ber", "post_ber",
                "ucb", "total_mbps", "null_mbps", "channel_count"
            ])
        for r in results:
            writer.writerow([
                scan_time_str, r["mux_name"], r["uhf"], r["freq"],
                r["system"], r["locked"], r["signal_dbm"], r["cn_db"],
                r["pre_ber"], r["post_ber"], r["ucb"], r["total_mbps"],
                r["null_mbps"], len(r["channels"])
            ])


def acquire_scan_lock():
    """Return an open lock file if this is the only running scan, else None."""
    import fcntl
    lock_f = open(LOCK_PATH, "w")
    try:
        fcntl.flock(lock_f, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        lock_f.close()
        return None
    return lock_f


def main():
    lock_f = acquire_scan_lock()
    if lock_f is None:
        print("Another scan is still running; skipping this run.")
        return
    try:
        run_scan()
    finally:
        lock_f.close()


def run_scan():
    scan_time_str = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    print(f"[{scan_time_str}] Starting Winter Hill 7-multiplex RF + PSI/SI + Codec scan...")
    freq_map = map_channels_from_conf()
    global_lcn_cache = load_lcn_cache()

    results = []
    psi_si_all = []
    tdt_str = None
    tot_str = None

    for mux in MUXES:
        services = freq_map.get(mux["freq"], [])
        print(f"  Scanning Ch {mux['uhf']} ({mux['name']} - {mux['freq']/1e6:.0f} MHz)...")
        res, psi_si = measure_mux(mux, services, global_lcn_cache)
        results.append(res)
        psi_si_all.append(psi_si)
        if res.get("tdt"):
            tdt_str = res["tdt"]
        if res.get("tot"):
            tot_str = res["tot"]

    for res in results:
        for ch in res["channels"]:
            sid = ch.get("sid")
            if ch["lcn_display"] == "-" and sid in global_lcn_cache:
                lcn = global_lcn_cache[sid]
                ch["lcn"] = lcn
                ch["lcn_display"] = str(lcn)
        res["channels"].sort(key=lambda x: (x["lcn"], x["name"]))

    save_lcn_cache(global_lcn_cache)
    save_results(results, psi_si_all, tdt_str, tot_str, scan_time_str)
    generate_charts(results, scan_time_str)
    print(f"[{scan_time_str}] Scan complete. Data, codecs, PSI/SI tables, and charts updated.")


if __name__ == "__main__":
    main()

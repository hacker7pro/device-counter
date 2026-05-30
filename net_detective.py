#!/usr/bin/env python3
"""
╔══════════════════════════════════════════════════════════════════════╗
║          NetDetective — Network Topology Analysis Tool               ║
║  Single Host / Load Balancer / Firewall Detection via packet analysis ║
╚══════════════════════════════════════════════════════════════════════╝

SINGLE-FILE EDITION — everything in one script.

EXECUTION FLOW:
  1. Banner
  2. Global settings wizard (protocol, ports, timing, output)
  3. ── NEW ── Ask: apply common phase-settings for ALL hosts  OR per-host?
  4. Per-IP loop:
       a. Target header
       b. Protocol negotiation  → Baseline probes (live lines)
       ─────────────────────────────────────────────────────
       c. If common-mode: show shared settings  |  else: ask IP ID settings
       d. Run IP ID probes          → live probe table + phase summary
       ─────────────────────────────────────────────────────
       e. If common-mode: show shared settings  |  else: ask TTL settings
       f. Run TTL probes            → live probe table + phase summary
       ─────────────────────────────────────────────────────
       g. If common-mode: show shared settings  |  else: ask packet-size settings
       h. Run packet-size probes    → live probe table + phase summary
       ─────────────────────────────────────────────────────
       i. Analyse → classification result
  5. XML report generated
  6. Summary

IP ID PATTERN DETECTION (research-based templates):
  sequential       — 100,101,102,103 …  (diff ≈ 1, CV < 0.3)
  sequential_skip  — 100,101,103,104 …  (1-2 missing, diff ≈ 1-3, CV < 0.5)
  fixed            — 1337,1337,1337  …  (all same)
  high_jump        — 200,800,1500 …     (diff 500-5000, semi-regular)
  interleaved      — 100,5000,101,5001  (two parallel counters)
  random           — 41023,7811,52039   (no pattern, high CV)
  low_freq_random  — 1000,1002,999,1003 (near-constant with small noise)
  global_counter   — shared OS counter, large irregular diffs
"""

# ─────────────────────────────────────────────────────────────────────────────
# Standard library
# ─────────────────────────────────────────────────────────────────────────────
import sys, os, re, time, copy, random, logging, statistics, tempfile
import xml.etree.ElementTree as ET
from xml.dom import minidom
from datetime import datetime, timezone
from dataclasses import dataclass, field
from typing import List, Optional, Dict, Any, Tuple

logging.getLogger("scapy.runtime").setLevel(logging.ERROR)
os.environ.setdefault("SCAPY_USE_PCAP", "0")

# ─────────────────────────────────────────────────────────────────────────────
# Scapy  (graceful import)
# ─────────────────────────────────────────────────────────────────────────────
try:
    from scapy.config import conf as _scapy_conf
    from scapy.sendrecv import sr1
    from scapy.packet import Raw
    try:
        from scapy.layers.inet import IP, ICMP, TCP
    except Exception:
        _scapy_conf.ipv6_enabled = False
        from scapy.layers.inet import IP, ICMP, TCP
    _scapy_conf.verb = 0
    SCAPY_OK = True
except ImportError:
    SCAPY_OK = False


# ═══════════════════════════════════════════════════════════════════════
#  SECTION 1 — COLOUR / UI HELPERS
# ═══════════════════════════════════════════════════════════════════════

class C:
    RESET   = "\033[0m"; BOLD = "\033[1m"; DIM = "\033[2m"
    RED     = "\033[91m"; GREEN = "\033[92m"; YELLOW = "\033[93m"
    BLUE    = "\033[94m"; MAGENTA = "\033[95m"; CYAN = "\033[96m"
    WHITE   = "\033[97m"; ORANGE = "\033[38;5;214m"

def _color_ok() -> bool:
    if os.name == "nt":
        try: import colorama; colorama.init(); return True
        except ImportError: return False
    return hasattr(sys.stdout, "isatty") and sys.stdout.isatty()

_USE_COLOR = _color_ok()

def _c(color: str, text: str) -> str:
    return f"{color}{text}{C.RESET}" if _USE_COLOR else text

BANNER = r"""
 _   _      _   ____       _            _   _
| \ | | ___| |_|  _ \  ___| |_ ___  ___| |_(_)_   _____
|  \| |/ _ \ __| | | |/ _ \ __/ _ \/ __| __| \ \ / / _ \
| |\  |  __/ |_| |_| |  __/ ||  __/ (__| |_| |\ V /  __/
|_| \_|\___|\__|____/ \___|\__\___|\___|\__|_| \_/ \___|

   Network Topology Analysis Tool  |  Behavioral Packet Analysis
   [ Single Host  /  Load Balancer  /  Firewall Detection ]
"""


# ═══════════════════════════════════════════════════════════════════════
#  SECTION 2 — INPUT VALIDATION  (no silent defaults on bad input)
# ═══════════════════════════════════════════════════════════════════════

def _validate_int(raw: str, lo: int, hi: int, name: str) -> int:
    """Parse raw as int in [lo, hi]. Raise ValueError with helpful message."""
    raw = raw.strip()
    if not re.fullmatch(r'\d+', raw):
        raise ValueError(
            f"  ✘  '{raw}' is not a valid integer for {name}.\n"
            f"     Enter digits only, e.g. 64  (range {lo}–{hi})"
        )
    v = int(raw)
    if not (lo <= v <= hi):
        raise ValueError(
            f"  ✘  {v} is out of range for {name}.\n"
            f"     Valid range: {lo} – {hi}"
        )
    return v

def _validate_float(raw: str, lo: float, hi: float, name: str) -> float:
    """Parse raw as float in [lo, hi]. Raise ValueError with helpful message."""
    raw = raw.strip()
    if not re.fullmatch(r'\d+(\.\d+)?', raw):
        raise ValueError(
            f"  ✘  '{raw}' is not a valid decimal number for {name}.\n"
            f"     Use digits and one optional dot, e.g. 0.5  (range {lo}–{hi})"
        )
    v = float(raw)
    if not (lo <= v <= hi):
        raise ValueError(
            f"  ✘  {v} is out of range for {name}.\n"
            f"     Valid range: {lo} – {hi}"
        )
    return v

def _validate_int_list(raw: str, lo: int, hi: int, name: str) -> List[int]:
    """
    Parse a comma-separated / range string into sorted int list.
    Allowed characters: digits, commas, hyphens (only as range separator).
    Raises ValueError with explicit guidance on bad input.
    """
    raw = raw.strip()
    # Check for illegal characters first
    illegal = re.findall(r'[^\d,\-\s]', raw)
    if illegal:
        chars = "".join(sorted(set(illegal)))
        raise ValueError(
            f"  ✘  Illegal character(s) '{chars}' in '{raw}'.\n"
            f"     {name} only accepts: digits (0-9), commas (,), and hyphens (-) for ranges.\n"
            f"     Example: 64,128,255   or   100-200"
        )
    result = []
    for part in raw.split(","):
        part = part.strip()
        if not part:
            continue
        if "-" in part and not part.startswith("-"):
            parts = part.split("-", 1)
            if not parts[0].strip().isdigit() or not parts[1].strip().isdigit():
                raise ValueError(
                    f"  ✘  Invalid range '{part}' in '{raw}'.\n"
                    f"     Range format: start-end  e.g. 64-128"
                )
            lo_v, hi_v = int(parts[0]), int(parts[1])
            if lo_v > hi_v:
                raise ValueError(
                    f"  ✘  Range '{part}' has start > end.\n"
                    f"     Write lower value first, e.g. {hi_v}-{lo_v}"
                )
            for v in range(lo_v, hi_v + 1):
                if not (lo <= v <= hi):
                    raise ValueError(f"  ✘  Value {v} out of range for {name} ({lo}–{hi})")
                result.append(v)
        elif part.isdigit():
            v = int(part)
            if not (lo <= v <= hi):
                raise ValueError(f"  ✘  Value {v} out of range for {name} ({lo}–{hi})")
            result.append(v)
        else:
            raise ValueError(
                f"  ✘  '{part}' is not a valid number in '{raw}'.\n"
                f"     {name} expects integers, e.g. 64,128,255"
            )
    if not result:
        raise ValueError(f"  ✘  No valid values found in '{raw}'.")
    return sorted(set(result))

def _validate_ip(raw: str) -> str:
    """Validate a single IPv4 address or CIDR. Return stripped string."""
    import ipaddress
    raw = raw.strip()
    try:
        ipaddress.ip_network(raw, strict=False)
        return raw
    except ValueError:
        raise ValueError(
            f"  ✘  '{raw}' is not a valid IPv4 address or CIDR.\n"
            f"     Examples: 192.168.1.1   10.0.0.0/24   172.16.0.1"
        )

def _validate_filename(raw: str) -> str:
    """Validate output filename — no path separators on illegal chars."""
    raw = raw.strip()
    if not raw:
        raise ValueError("  ✘  Filename cannot be empty.")
    illegal = re.findall(r'[<>:"|?*\x00-\x1f]', raw)
    if illegal:
        chars = "".join(sorted(set(illegal)))
        raise ValueError(
            f"  ✘  Illegal character(s) '{chars}' in filename '{raw}'.\n"
            f"     Avoid: < > : \" | ? *\n"
            f"     Example: report.xml   or   scan_results.xml"
        )
    return raw


# ═══════════════════════════════════════════════════════════════════════
#  SECTION 3 — TERMINAL UI
# ═══════════════════════════════════════════════════════════════════════

class UI:

    def banner(self):
        print(_c(C.CYAN, BANNER))
        print(_c(C.DIM, "  " + "─" * 68)); print()

    def section(self, t): print(); print(_c(C.BOLD+C.BLUE, f"  ══  {t}  ══")); print()
    def step(self, m):    print(_c(C.CYAN,   f"  ▶  {m}"))
    def info(self, m):    print(_c(C.WHITE,  f"  ℹ  {m}"))
    def ok(self, m):      print(_c(C.GREEN,  f"  ✔  {m}"))
    def warn(self, m):    print(_c(C.YELLOW, f"  ⚠  {m}"))
    def err(self, m):     print(_c(C.RED,    f"  ✘  {m}"), file=sys.stderr)
    def dim(self, m):     print(_c(C.DIM,    f"     {m}"))
    def hint(self, m):    print(_c(C.DIM,    f"  ℹ  {m}"))

    def target_header(self, ip, idx, total):
        bar = "═" * 62
        print(); print(_c(C.BOLD+C.CYAN, f"  {bar}"))
        print(_c(C.BOLD+C.CYAN, f"  ▌ TARGET  {idx}/{total}   {ip}"))
        print(_c(C.BOLD+C.CYAN, f"  {bar}"))

    def phase_sep(self, label, target):
        print(); print(_c(C.DIM, "  " + "·"*55))
        print(f"  {_c(C.BOLD+C.MAGENTA, label)}  {_c(C.DIM,'►')}  {_c(C.CYAN, target)}")
        print(_c(C.DIM, "  " + "·"*55))

    def ask_header(self, label, target):
        print(); print(_c(C.BOLD, "  " + "─"*62))
        print(f"  {_c(C.BOLD+C.ORANGE, '⚙  '+label)}")
        print(f"  {_c(C.DIM,'Target:')}  {_c(C.CYAN, target)}")
        print(_c(C.DIM, "  " + "─"*62))

    def run_header(self, label, target):
        print(); print(_c(C.BOLD, "  " + "─"*62))
        print(f"  {_c(C.BOLD+C.GREEN,'▶  RUNNING: '+label)}  {_c(C.DIM,'→')}  {_c(C.CYAN, target)}")
        print(_c(C.DIM, "  " + "─"*62))
        hdr = (f"  {'#':>4}  {'type/mode':<20}  {'sent_id':>7}  "
               f"{'s_ttl':>5}  {'size':>5}  {'resp_id':>7}  "
               f"{'r_ttl':>5}  {'rtt':>7}  status")
        print(_c(C.DIM, hdr))
        print(_c(C.DIM, "  " + "─"*82))

    def live_probe(self, r, seq: int):
        ok    = r.responded
        stat  = _c(C.GREEN," OK ") if ok else _c(C.RED," ---")
        rid   = _c(C.CYAN, str(r.resp_ipid)) if r.resp_ipid is not None else _c(C.DIM,"   —  ")
        rttl  = _c(C.CYAN, str(r.resp_ttl))  if r.resp_ttl  is not None else _c(C.DIM,"  — ")
        rtt   = f"{r.rtt_ms:>6.1f}" if r.rtt_ms is not None else _c(C.DIM,"     — ")
        pt    = r.probe_type[:20]
        print(f"  {seq:>4}  {_c(C.DIM,pt):<29}  "
              f"{_c(C.YELLOW,str(r.sent_ipid)):>15}  "
              f"{str(r.sent_ttl):>5}  {str(r.sent_size):>5}  "
              f"{rid:>15}  {rttl:>13}  {rtt}ms  {stat}")

    def phase_summary(self, responses: list):
        if not responses:
            print(_c(C.DIM, "  (no probes)")); return
        resp  = [r for r in responses if r.responded]
        total = len(responses)
        rc    = len(resp)
        col   = C.GREEN if rc==total else (C.YELLOW if rc>0 else C.RED)
        print(); print(_c(C.BOLD, "  ─── Phase summary " + "─"*43))
        print(f"  Responded : {_c(col, f'{rc}/{total}')}")
        ids   = sorted(set(r.resp_ipid for r in resp if r.resp_ipid is not None))
        ttls  = sorted(set(r.resp_ttl  for r in resp if r.resp_ttl  is not None))
        wins  = sorted(set(r.resp_win  for r in resp if r.resp_win  is not None))
        def _f(lst, lim=12):
            if not lst: return _c(C.DIM,"none")
            s = str(lst[:lim]); return _c(C.CYAN, s+("…" if len(lst)>lim else ""))
        print(f"  Unique resp IP IDs : {_f(ids)}")
        print(f"  Unique resp TTLs   : {_f(ttls)}")
        if wins: print(f"  TCP windows        : {_f(wins)}")
        if len(ids)>4:   print(f"  {_c(C.YELLOW,'⚠  Many distinct IP IDs — possible multi-device or random stack')}")
        elif len(ids)==1: print(f"  {_c(C.GREEN,'✔  Single consistent IP ID — stable device')}")
        if len(ttls)>1:  print(f"  {_c(C.YELLOW,'⚠  TTL variation — possible load balancing')}")
        elif len(ttls)==1: print(f"  {_c(C.GREEN,'✔  Stable TTL in responses')}")
        print()

    def result_box(self, ip, r):
        color = {
            "single_host":             C.GREEN,
            "multiple_devices":        C.YELLOW,
            "protected_or_firewalled": C.RED,
        }.get(r.device_type, C.WHITE)
        label = r.device_type.replace("_"," ").upper()
        print(); print(_c(C.BOLD, "  ╔══ CLASSIFICATION RESULT " + "═"*36))
        print(f"  ║  {_c(C.BOLD,'Target:'):<20} {_c(C.CYAN,ip)}")
        print(f"  ║  {_c(C.BOLD,'Device type:'):<20} {_c(C.BOLD+color,label)}")
        print(f"  ║  {_c(C.BOLD,'Confidence:'):<20} {_c(C.BOLD+color,str(r.confidence)+'%')}")
        print(_c(C.BOLD, "  ╠══ SCORES " + "═"*51))
        print(f"  ║  {_c(C.GREEN,'single_host           ')}  {r._score_single:.1f}")
        print(f"  ║  {_c(C.YELLOW,'multiple_devices      ')}  {r._score_multi:.1f}")
        print(f"  ║  {_c(C.RED,'protected_firewalled  ')}  {r._score_protected:.1f}")
        print(_c(C.BOLD, "  ╠══ IP ID PATTERN DETAIL " + "═"*37))
        pi = r.ipid_analysis
        if pi:
            print(f"  ║  Pattern   : {_c(C.CYAN, pi.get('pattern','n/a'))}")
            print(f"  ║  Template  : {pi.get('template_desc','—')}")
            print(f"  ║  Mean diff : {pi.get('mean_diff','—')}   CV: {pi.get('cv','—')}   Jumps: {pi.get('large_jumps','—')}")
        print(_c(C.BOLD, "  ╠══ REASONING " + "═"*47))
        for n in r.notes: print(f"  ║  {_c(C.DIM,'•')} {n}")
        print(_c(C.BOLD, "  ╚" + "═"*61)); print()

    def summary(self, all_results):
        self.section("RUN SUMMARY")
        counts = dict(single_host=0,multiple_devices=0,
                      protected_or_firewalled=0,no_response=0,error=0)
        for e in all_results:
            s = e.get("status","error")
            if s == "no_response": counts["no_response"] += 1
            elif s == "error":     counts["error"] += 1
            elif e.get("result"):
                dt = e["result"].device_type
                if dt in counts: counts[dt] += 1
        total = len(all_results)
        print(f"  {'Total targets scanned:':<36} {total}")
        print(f"  {_c(C.GREEN,'Single host:'):<44} {counts['single_host']}")
        print(f"  {_c(C.YELLOW,'Multiple devices (LB/NAT):'):<44} {counts['multiple_devices']}")
        print(f"  {_c(C.RED,'Protected / firewalled:'):<44} {counts['protected_or_firewalled']}")
        print(f"  {_c(C.DIM,'No response:'):<44} {counts['no_response']}")
        print(f"  {_c(C.DIM,'Errors:'):<44} {counts['error']}"); print()

    def print_section(self, title: str):
        """Alias for section() — used in global settings wizard."""
        self.section(title)

    def show_config(self, cfg):
        self.section("CONFIRMED SETTINGS")
        ports_str = (", ".join(str(p) for p in cfg.ports[:8])
                     + ("…" if len(cfg.ports)>8 else ""))
        sp_str    = cfg.tcp_src_port if hasattr(cfg,"tcp_src_port") else "random"
        needs_port= [p for p in cfg.protocols if p in PROTO_NEEDS_PORT]
        td_str    = (f"{cfg.target_delay}s"
                     if cfg.target_delay > 0 else "N/A (single target)")
        rows = [
            ("Protocols",    ", ".join(cfg.protocols)),
            ("Dst ports",    ports_str if needs_port else "N/A"),
            ("TCP src port", sp_str if needs_port else "N/A"),
            ("Timeout",      f"{cfg.timeout}s  ← wait this long for each reply"),
            ("Retries",      f"{cfg.retries}  ← re-send if no reply"),
            ("Packet delay", f"{cfg.delay}s  ← pause between packets"),
            ("Target delay", td_str),
            ("Probes/phase", str(cfg.probe_count)),
            ("Output file",  cfg.output_file),
            ("Verbose",      "yes" if cfg.verbose else "no"),
        ]
        for k, v in rows:
            print(f"  {_c(C.DIM, k+':'):<30} {_c(C.WHITE, str(v))}")
        print()

    # ── prompts ──────────────────────────────────────────────────────────

    def choice(self, prompt: str, options: List[str], default: int=0) -> int:
        print(f"\n  {_c(C.BOLD+C.WHITE, prompt)}")
        for i, opt in enumerate(options):
            mk = _c(C.GREEN,"  ▶") if i==default else "   "
            print(f"{mk} {_c(C.CYAN,f'[{i}]')} {opt}")
        print()
        while True:
            raw = input(f"  Enter choice [{default}]: ").strip()
            if not raw: return default
            if re.fullmatch(r'\d+', raw) and 0 <= int(raw) < len(options):
                return int(raw)
            print(_c(C.YELLOW,
                f"  ⚠  '{raw}' is not a valid choice.\n"
                f"     Enter a number between 0 and {len(options)-1}."))

    def ask(self, prompt: str, default: str="",
            validator=None, hint_text: str="") -> str:
        """
        Prompt with optional validator. Loops until valid or Enter (uses default).
        Shows format hint before asking when hint_text is given.
        """
        if hint_text:
            print(_c(C.DIM, f"     Format: {hint_text}"))
        dflt_show = _c(C.DIM, f" [{default}]") if default else ""
        while True:
            raw = input(f"  {_c(C.WHITE,prompt)}{dflt_show}: ").strip()
            val = raw if raw else default
            if validator is None:
                return val
            try:
                return validator(val)
            except ValueError as e:
                for line in str(e).splitlines():
                    print(_c(C.YELLOW, line))


# ═══════════════════════════════════════════════════════════════════════
#  SECTION 4 — CONFIG DATACLASS
# ═══════════════════════════════════════════════════════════════════════

TOP_PORTS = {
    5:  [80,443,22,25,8080],
    10: [80,443,22,25,8080,21,3306,3389,8443,53],
    20: [80,443,22,25,8080,21,3306,3389,8443,53,
         110,143,993,995,587,23,445,135,5900,1433],
}

# ── Protocol constants ──────────────────────────────────────────────────
# Supported probe protocols and their IP protocol numbers
PROTO_MAP = {
    "icmp":    1,
    "tcp":     6,
    "udp":     17,
    "gre":     47,
    "esp":     50,
    "ah":      51,
    "ospf":    89,
    "sctp":    132,
    "icmpv6":  58,
    "igmp":    2,
    "eigrp":   88,
}
PROTO_NEEDS_PORT  = {"tcp","udp","sctp"}
PROTO_NEEDS_SRC   = {"tcp","udp","sctp"}
PROTO_DESCRIPTIONS = {
    "icmp":   "ICMP echo  (works on most hosts)",
    "tcp":    "TCP SYN    (custom dst+src port per session)",
    "udp":    "UDP probe  (no handshake; useful when TCP filtered)",
    "gre":    "GRE tunnel probe  (IP proto 47)",
    "esp":    "IPsec ESP  (IP proto 50)",
    "ah":     "IPsec AH   (IP proto 51)",
    "ospf":   "OSPF hello (IP proto 89)",
    "sctp":   "SCTP INIT  (IP proto 132)",
    "icmpv6": "ICMPv6     (IP proto 58)",
    "igmp":   "IGMP probe (IP proto  2)",
    "eigrp":  "EIGRP      (IP proto 88)",
}


@dataclass
class Config:
    # ── Protocol selection ─────────────────────────────────────────────
    protocols:    List[str]  = field(default_factory=lambda:["icmp","tcp"])
    # "auto" means try protocols in order until one responds
    # otherwise probe ONLY the listed protocols

    # ── TCP / UDP / SCTP port settings ─────────────────────────────────
    ports:        List[int]  = field(default_factory=lambda:[80,443,22,8080])
    # TCP source port — "random" = new random ephemeral per SYN (default)
    #                   integer  = fixed source port
    tcp_src_port: str        = "random"   # "random" | "1024-65535" | fixed int str

    # ── Timing ─────────────────────────────────────────────────────────
    timeout:      float      = 2.0
    retries:      int        = 2
    delay:        float      = 0.1
    target_delay: float      = 0.5
    probe_count:  int        = 10

    # ── Output ─────────────────────────────────────────────────────────
    output_file:  str        = "report.xml"
    verbose:      bool       = False
    no_shuffle:   bool       = False

    # ── Phase-specific (mutated per phase/IP) ──────────────────────────
    ipid_mode:    str        = "auto"
    ipid_start:   Optional[int] = None
    ipid_fixed:   int        = 1337
    ttl_values:   List[int]  = field(default_factory=lambda:[64])
    packet_sizes: List[int]  = field(default_factory=lambda:[64,512,1500])

    # ── Active protocol for current target (set after negotiation) ──────
    active_proto: str        = "icmp"
    active_port:  Optional[int] = None

    def get_src_port(self) -> int:
        """Return a source port number according to tcp_src_port setting."""
        if self.tcp_src_port == "random":
            return random.randint(1024, 65535)
        try:
            v = int(self.tcp_src_port)
            if 1 <= v <= 65535:
                return v
        except ValueError:
            pass
        return random.randint(1024, 65535)


# ═══════════════════════════════════════════════════════════════════════
#  SECTION 5 — PROBE ENGINE  (Scapy)
# ═══════════════════════════════════════════════════════════════════════

class ProbeResponse:
    """
    Holds all extracted fields from a single probe/response pair.

    TCP fingerprint fields (only populated when protocol==tcp):
      tcp_opt_order  tuple of TCP option Kind numbers in SYN-ACK response order
                     e.g. (2,4,8,1,3)  = MSS, SACK, TS, NOP, WScale
      tcp_opt_str    human-readable string "MSS,SACK,TS,NOP,WScale"
      tcp_mss        MSS value from SYN-ACK
      tcp_wscale     Window Scale value
      tcp_ts_val     TCP Timestamp value
      tcp_df         IP DF bit in response
      tcp_isn        ISN (seq number) from SYN-ACK
      ja4ts          JA4TS fingerprint: win_opts_mss_wscale
    """
    __slots__ = (
        "sent_ipid","sent_ttl","sent_size","resp_ipid","resp_ttl",
        "resp_win","rtt_ms","responded","probe_type","port",
        "tcp_opt_order","tcp_opt_str","tcp_mss","tcp_wscale",
        "tcp_ts_val","tcp_df","tcp_isn","ja4ts",
        "_raw_ip",   # set by PCAP extractor for deep IP layer analysis
    )
    def __init__(self, sent_ipid, sent_ttl, sent_size,
                 resp_ipid, resp_ttl, resp_win, rtt_ms,
                 responded, probe_type, port=None,
                 tcp_opt_order=None, tcp_opt_str="",
                 tcp_mss=None, tcp_wscale=None, tcp_ts_val=None,
                 tcp_df=False, tcp_isn=None, ja4ts=""):
        self.sent_ipid=sent_ipid; self.sent_ttl=sent_ttl; self.sent_size=sent_size
        self.resp_ipid=resp_ipid; self.resp_ttl=resp_ttl; self.resp_win=resp_win
        self.rtt_ms=rtt_ms; self.responded=responded
        self.probe_type=probe_type; self.port=port
        self.tcp_opt_order=tcp_opt_order or ()
        self.tcp_opt_str=tcp_opt_str
        self.tcp_mss=tcp_mss; self.tcp_wscale=tcp_wscale
        self.tcp_ts_val=tcp_ts_val; self.tcp_df=tcp_df
        self.tcp_isn=tcp_isn; self.ja4ts=ja4ts
        self._raw_ip=None   # optionally set by PCAP extractor for deep IP analysis
    def to_dict(self):
        return {k: getattr(self,k) for k in self.__slots__ if k!="_raw_ip"}


class ProbeData:
    def __init__(self, target):
        self.target=target; self.protocol=None
        self.baseline=[]; self.ipid_variation=[]
        self.ttl_variation=[]; self.size_variation=[]
        # TCP-specific extra phases (populated only when protocol==tcp)
        self.tcp_opt_probes=[]   # Phase 4: multi-SYN TCP option fingerprinting
        self.tcp_isn_probes=[]   # Phase 5: ISN sequence analysis


class ProbeEngine:
    def __init__(self, cfg: Config, ui: UI):
        self.cfg=cfg; self.ui=ui
        self._last_protocol=None; self._seq=0

    # ── protocol negotiation ─────────────────────────────────────────────
    def negotiate(self, target) -> Optional[str]:
        """
        Try each configured protocol in order until one receives a response.
        Sets cfg.active_proto and cfg.active_port on success.
        Returns protocol string or None.
        """
        if not SCAPY_OK: return None
        for proto in self.cfg.protocols:
            pkt = self._build_probe(target, proto, ttl=64,
                                    ipid=random.randint(1,65535), size=64)
            if pkt is None:
                continue
            resp = self._send(pkt)
            if resp is not None:
                self.cfg.active_proto = proto
                self.cfg.active_port  = (self.cfg.ports[0]
                                          if proto in PROTO_NEEDS_PORT else None)
                return proto
        return None

    def _build_probe(self, target, proto, ttl, ipid, size,
                     port=None, src_port=None):
        """
        Build a single probe packet for the given protocol.
        Returns a Scapy packet or None if protocol unsupported.
        """
        if proto not in PROTO_MAP:
            return None
        payload = b"X" * max(0, size - 28)

        if proto == "icmp":
            return IP(dst=target, ttl=ttl, id=ipid) / ICMP() / Raw(load=payload)

        elif proto == "tcp":
            dst = port or (self.cfg.ports[0] if self.cfg.ports else 80)
            sp  = src_port if src_port else self.cfg.get_src_port()
            tcp_payload = b"X" * max(0, size - 40)
            return (IP(dst=target, ttl=ttl, id=ipid)
                    / TCP(sport=sp, dport=dst, flags="S",
                          seq=random.randint(1000, 0xFFFFFFFF))
                    / Raw(load=tcp_payload))

        elif proto == "udp":
            from scapy.layers.inet import UDP
            dst = port or (self.cfg.ports[0] if self.cfg.ports else 53)
            sp  = src_port if src_port else self.cfg.get_src_port()
            udp_payload = b"X" * max(0, size - 28)
            return (IP(dst=target, ttl=ttl, id=ipid)
                    / UDP(sport=sp, dport=dst)
                    / Raw(load=udp_payload))

        elif proto == "sctp":
            # SCTP INIT chunk — raw IP + proto 132
            sctp_hdr = (
                (self.cfg.get_src_port()).to_bytes(2,"big") +
                (port or 80).to_bytes(2,"big") +
                b"\x00"*8 +          # verification tag + checksum
                b"\x01\x00\x00\x14" # INIT chunk type, flags, length=20
                + b"\x00"*16
            )
            return (IP(dst=target, ttl=ttl, id=ipid, proto=132)
                    / Raw(load=sctp_hdr))

        else:
            # Generic raw IP probe for GRE, ESP, AH, OSPF, EIGRP, IGMP, ICMPv6
            proto_num = PROTO_MAP[proto]
            return (IP(dst=target, ttl=ttl, id=ipid, proto=proto_num)
                    / Raw(load=payload))

    # ── phase runners ────────────────────────────────────────────────────

    def _proto_port(self, protocol):
        """Return (protocol, port) for current phase."""
        port = self.cfg.active_port if protocol in PROTO_NEEDS_PORT else None
        return protocol, port

    def baseline(self, target, protocol):
        self._seq=0
        gen = self._ipid_gen("sequential")
        proto, port = self._proto_port(protocol)
        results=[]
        for _ in range(self.cfg.probe_count):
            ipid=next(gen)
            r=self._record(target,proto,port,ipid,64,64,"baseline")
            results.append(r); self._live(r); time.sleep(self.cfg.delay)
        return results

    def phase_ipid(self, target, protocol):
        self._seq=0
        proto, port = self._proto_port(protocol)
        mode=self.cfg.ipid_mode
        modes=["sequential","fixed","random","high-jump"] if mode=="auto" else [mode]
        count=max(3, self.cfg.probe_count//len(modes))
        results=[]
        for m in modes:
            gen=self._ipid_gen(m)
            if len(modes)>1: self.ui.dim(f"→ sub-mode: {m} ({count} probes)")
            for _ in range(count):
                ipid=next(gen)
                r=self._record(target,proto,port,ipid,64,64,f"ipid_{m}")
                results.append(r); self._live(r); time.sleep(self.cfg.delay)
        return results

    def phase_ttl(self, target, protocol):
        self._seq=0
        proto, port = self._proto_port(protocol)
        gen=self._ipid_gen("sequential")
        count=max(3, self.cfg.probe_count//len(self.cfg.ttl_values))
        results=[]
        for ttl in self.cfg.ttl_values:
            self.ui.dim(f"→ TTL={ttl} ({count} probes)")
            for _ in range(count):
                ipid=next(gen)
                r=self._record(target,proto,port,ipid,ttl,64,f"ttl_{ttl}")
                results.append(r); self._live(r); time.sleep(self.cfg.delay)
        return results

    def phase_size(self, target, protocol):
        self._seq=0
        proto, port = self._proto_port(protocol)
        gen=self._ipid_gen("sequential")
        count=max(2, self.cfg.probe_count//len(self.cfg.packet_sizes))
        results=[]
        for sz in self.cfg.packet_sizes:
            self.ui.dim(f"→ size={sz}B ({count} probes)")
            for _ in range(count):
                ipid=next(gen)
                r=self._record(target,proto,port,ipid,64,sz,f"size_{sz}")
                results.append(r); self._live(r); time.sleep(self.cfg.delay)
        return results

    # ── internal helpers ─────────────────────────────────────────────────
    def _live(self, r):
        self.ui.live_probe(r, self._seq+1); self._seq+=1

    def _build(self, target, protocol, port, ttl, ipid, size):
        """Delegates to _build_probe with per-call random source port."""
        sp = self.cfg.get_src_port() if protocol in PROTO_NEEDS_SRC else None
        pkt = self._build_probe(target, protocol, ttl=ttl, ipid=ipid,
                                 size=size, port=port, src_port=sp)
        if pkt is None:
            # Fallback: plain IP+ICMP
            return IP(dst=target,ttl=ttl,id=ipid)/ICMP()/Raw(load=b"X"*36)
        return pkt

    def _send(self, pkt):
        try: return sr1(pkt, timeout=self.cfg.timeout, verbose=0)
        except: return None

    def _send_retry(self, pkt):
        for attempt in range(self.cfg.retries+1):
            try:
                t0=time.monotonic()
                resp=sr1(pkt, timeout=self.cfg.timeout, verbose=0)
                rtt=(time.monotonic()-t0)*1000
                if resp: return resp, rtt
            except: pass
            if attempt<self.cfg.retries: time.sleep(self.cfg.delay)
        return None, None

    def _record(self, target, protocol, port, ipid, ttl, size, ptype) -> ProbeResponse:
        if not SCAPY_OK:
            return ProbeResponse(ipid,ttl,size,None,None,None,None,False,ptype,port)
        pkt=self._build(target,protocol,port,ttl,ipid,size)
        resp, rtt = self._send_retry(pkt)
        if resp is None:
            return ProbeResponse(ipid,ttl,size,None,None,None,None,False,ptype,port)
        # ── IP layer ──────────────────────────────────────────────────────
        rid=rttl=None; tcp_df=False
        if resp.haslayer(IP):
            rid=resp[IP].id; rttl=resp[IP].ttl
            tcp_df=bool(resp[IP].flags & 0x2)
        # ── TCP layer ─────────────────────────────────────────────────────
        rwin=tcp_mss=tcp_wscale=tcp_ts_val=tcp_isn=None
        tcp_opt_order=(); tcp_opt_str=""; ja4ts=""
        if resp.haslayer(TCP):
            t=resp[TCP]
            rwin=t.window; tcp_isn=t.seq
            tcp_opt_order, tcp_opt_str, tcp_mss, tcp_wscale, tcp_ts_val =                 _parse_tcp_options(t.options)
            ja4ts=_build_ja4ts(rwin, tcp_opt_order, tcp_mss, tcp_wscale)
        return ProbeResponse(
            ipid,ttl,size, rid,rttl,rwin, rtt, True, ptype, port,
            tcp_opt_order=tcp_opt_order, tcp_opt_str=tcp_opt_str,
            tcp_mss=tcp_mss, tcp_wscale=tcp_wscale, tcp_ts_val=tcp_ts_val,
            tcp_df=tcp_df, tcp_isn=tcp_isn, ja4ts=ja4ts,
        )

    # ── TCP option parsing helpers ───────────────────────────────────────

    def phase_tcp_options(self, target: str, port: int):
        """
        Phase 4 (TCP only) — JA4TScan-inspired multi-SYN probing.

        Sends 6 TCP SYN packets each with a DIFFERENT set of TCP options
        (mirroring Nmap's OPS probe design), then compares the SYN-ACK
        responses for:
          - TCP option order consistency   (same order every time → single host)
          - MSS consistency                (same value → single host)
          - Window size consistency        (same value → single host)
          - JA4TS fingerprint consistency  (same hash → single host)

        Probe option sets (based on Nmap T1-T6 / JA4TScan research):
          P1: WScale(10), NOP, MSS(1460), TS, SACK
          P2: MSS(1400), WScale(0), SACK, TS, EOL
          P3: TS, NOP, NOP, WScale(5), NOP, MSS(640)
          P4: SACK, TS, WScale(10), EOL
          P5: MSS(536), SACK, TS, WScale(10)
          P6: MSS(265), SACK, TS
        """
        self._seq=0
        gen=self._ipid_gen("sequential")
        results=[]

        # 6 probe templates (option tuples for Scapy)
        probe_opts=[
            [("WScale",10),("NOP",None),("MSS",1460),
             ("Timestamp",(0xFFFFFFFF,0)),("SAckOK","")],
            [("MSS",1400),("WScale",0),("SAckOK",""),
             ("Timestamp",(0xFFFFFFFF,0)),("EOL",None)],
            [("Timestamp",(0xFFFFFFFF,0)),("NOP",None),("NOP",None),
             ("WScale",5),("NOP",None),("MSS",640)],
            [("SAckOK",""),("Timestamp",(0xFFFFFFFF,0)),
             ("WScale",10),("EOL",None)],
            [("MSS",536),("SAckOK",""),
             ("Timestamp",(0xFFFFFFFF,0)),("WScale",10)],
            [("MSS",265),("SAckOK",""),
             ("Timestamp",(0xFFFFFFFF,0))],
        ]

        if self.ui: self.ui.dim(f"  Sending {len(probe_opts)} TCP option-variation SYNs to port {port}")
        for i,opts in enumerate(probe_opts):
            ipid=next(gen)
            r=self._record_tcp_probe(target, port, ipid, opts, f"tcp_opt_P{i+1}")
            results.append(r); self._live(r); time.sleep(self.cfg.delay)

        return results

    def phase_tcp_isn(self, target: str, port: int):
        """
        Phase 5 (TCP only) — ISN sequence analysis.

        Sends probe_count TCP SYNs and collects the ISN (seq number) from each
        SYN-ACK. Analyses the ISN sequence for consistency patterns.
        Inconsistent ISN distributions → multiple backends with different RNG seeds.
        """
        self._seq=0
        gen=self._ipid_gen("sequential")
        results=[]
        if self.ui: self.ui.dim(f"  Sending {self.cfg.probe_count} ISN probes to port {port}")
        for _ in range(self.cfg.probe_count):
            ipid=next(gen)
            r=self._record_tcp_probe(target, port, ipid,
                                     [("MSS",1460),("SAckOK",""),
                                      ("Timestamp",(0xFFFFFFFF,0)),
                                      ("WScale",8)], "tcp_isn")
            results.append(r); self._live(r); time.sleep(self.cfg.delay)
        return results

    def _record_tcp_probe(self, target, port, ipid, options, ptype) -> ProbeResponse:
        """Send a custom TCP SYN with specific options; record full response."""
        if not SCAPY_OK:
            return ProbeResponse(ipid,64,64,None,None,None,None,False,ptype,port)
        try:
            pkt=(IP(dst=target,ttl=64,id=ipid)
                 /TCP(dport=port,flags="S",
                      seq=random.randint(1000,0xFFFFFFFF),
                      options=options))
        except Exception:
            return ProbeResponse(ipid,64,64,None,None,None,None,False,ptype,port)
        resp, rtt = self._send_retry(pkt)
        if resp is None:
            return ProbeResponse(ipid,64,64,None,None,None,None,False,ptype,port)
        rid=rttl=None; tcp_df=False
        if resp.haslayer(IP):
            rid=resp[IP].id; rttl=resp[IP].ttl
            tcp_df=bool(resp[IP].flags & 0x2)
        rwin=tcp_mss=tcp_wscale=tcp_ts_val=tcp_isn=None
        tcp_opt_order=(); tcp_opt_str=""; ja4ts=""
        if resp.haslayer(TCP):
            t=resp[TCP]; rwin=t.window; tcp_isn=t.seq
            tcp_opt_order,tcp_opt_str,tcp_mss,tcp_wscale,tcp_ts_val=                _parse_tcp_options(t.options)
            ja4ts=_build_ja4ts(rwin,tcp_opt_order,tcp_mss,tcp_wscale)
        return ProbeResponse(
            ipid,64,64, rid,rttl,rwin, rtt, True, ptype, port,
            tcp_opt_order=tcp_opt_order, tcp_opt_str=tcp_opt_str,
            tcp_mss=tcp_mss, tcp_wscale=tcp_wscale, tcp_ts_val=tcp_ts_val,
            tcp_df=tcp_df, tcp_isn=tcp_isn, ja4ts=ja4ts,
        )

    def _ipid_gen(self, mode: str):
        if mode=="sequential":
            start=(self.cfg.ipid_start if self.cfg.ipid_start is not None
                   else random.randint(100,1000))
            def _s():
                v=start
                while True: yield v%65536; v+=1
            return _s()
        elif mode=="fixed":
            f=self.cfg.ipid_fixed
            def _f():
                while True: yield f
            return _f()
        elif mode=="random":
            def _r():
                while True: yield random.randint(0,65535)
            return _r()
        elif mode in ("high-jump","high_jump"):
            def _j():
                v=random.randint(100,1000)
                while True: yield v%65536; v+=random.randint(500,5000)
            return _j()
        return self._ipid_gen("sequential")


# ═══════════════════════════════════════════════════════════════════════
#  SECTION 5b — TCP FINGERPRINT HELPERS + ANALYSIS
# ═══════════════════════════════════════════════════════════════════════
#
# Research basis:
#   JA4T / JA4TScan (FoxIO, John Althouse 2024) — option-order fingerprinting
#   p0f v3 (Zalewski) — passive SYN/SYN-ACK fingerprinting
#   Nmap OPS/WIN tests (Fyodor) — 6-SYN probe battery
#   Hershel+ (Shamsi & Loguinov) — probabilistic stack classification
#
# TCP OPTION KIND NUMBERS (IANA):
#   0=EOL  1=NOP  2=MSS  3=WScale  4=SACK_OK  5=SACK  8=Timestamp
#   14=AltChksum  15=AltChksumData  28=UTO  29=AO  34=TFO  254=Exp

TCP_OPT_NAMES = {
    0:"EOL", 1:"NOP", 2:"MSS", 3:"WScale", 4:"SACK_OK",
    5:"SACK", 8:"TS", 14:"AltCS", 28:"UTO", 29:"AO", 34:"TFO",
}

# Known single-host TCP option order signatures (from p0f/JA4T research)
# Format: tuple of kind numbers → (label, single_host_signal)
KNOWN_TCP_SIGNATURES = {
    (2,4,8,1,3):   ("Linux 3.x–5.x",        True),   # MSS,SACK,TS,NOP,WScale
    (2,4,8,3):     ("Linux 2.4/Android",     True),
    (2,4,8,1,3,0): ("Linux 5.x+",            True),
    (2,1,3,8,4):   ("Windows 10/Server2019", True),   # MSS,NOP,WScale,TS,SACK
    (2,1,3):        ("Windows legacy",        True),
    (2,3,4,8):     ("macOS/iOS",             True),   # MSS,WScale,SACK,TS
    (2,4,8,3,0,0): ("iOS (extra EOL pad)",   True),
    (2,3,8,4):     ("FreeBSD/OpenBSD",       True),
    (2,):           ("Minimal stack",         None),   # ambiguous
    (2,4):          ("Embedded/IoT",          None),
}

def _parse_tcp_options(raw_opts) -> tuple:
    """
    Parse Scapy TCP options list into:
      (kind_tuple, human_str, mss, wscale, ts_val)

    Scapy options are list of (name_str, value) pairs.
    We map name → kind number for consistency.
    """
    NAME_TO_KIND = {
        "EOL":0,"NOP":1,"MSS":2,"WScale":3,"SAckOK":4,"SAck":5,
        "Timestamp":8,"AltChksum":14,"UTO":28,"AO":29,"TFO":34,
    }
    kinds=[]
    mss=wscale=ts_val=None
    if not raw_opts:
        return (), "", None, None, None
    for name, val in raw_opts:
        k=NAME_TO_KIND.get(name, 255)
        kinds.append(k)
        if k==2: mss=val
        elif k==3: wscale=val
        elif k==8 and isinstance(val,(list,tuple)) and len(val)>=1:
            ts_val=val[0]
    # Build human string (skip NOPs and EOLs for readability)
    parts=[TCP_OPT_NAMES.get(k,str(k)) for k in kinds if k not in (0,1)]
    return tuple(kinds), ",".join(parts), mss, wscale, ts_val

def _build_ja4ts(win, opt_order, mss, wscale) -> str:
    """
    Build a JA4TS-style fingerprint string for the server response.
    Format: win_opts_mss_ws
    Example: 65535_2-4-8-3_1460_8
    """
    opts_str="-".join(str(k) for k in opt_order if k not in (0,1))
    mss_s=str(mss) if mss is not None else "0"
    ws_s=str(wscale) if wscale is not None else "0"
    return f"{win}_{opts_str}_{mss_s}_{ws_s}"

def analyse_tcp_options(responses: list) -> dict:
    """
    Analyse TCP option fingerprints across multiple SYN-ACK responses.

    Returns dict with:
      consistent          — bool: all responses have identical option order
      unique_opt_orders   — list of distinct option-order tuples seen
      unique_ja4ts        — list of distinct JA4TS strings seen
      unique_mss          — list of distinct MSS values
      unique_wscale       — list of distinct WScale values
      unique_windows      — list of distinct window sizes
      unique_isn_patterns — ISN sequence analysis
      known_signatures    — matched known TCP stack signatures
      multi_signal        — True if inconsistency detected
      notes               — list of observation strings
    """
    resp=[r for r in responses if r.responded and r.tcp_opt_order]
    if not resp:
        return {"consistent":True,"unique_opt_orders":[],"unique_ja4ts":[],
                "unique_mss":[],"unique_wscale":[],"unique_windows":[],
                "unique_isn_patterns":{},"known_signatures":[],
                "multi_signal":False,"notes":["No TCP responses with options"]}

    orders  = [r.tcp_opt_order for r in resp]
    ja4ts   = [r.ja4ts         for r in resp if r.ja4ts]
    msses   = [r.tcp_mss       for r in resp if r.tcp_mss is not None]
    wscales = [r.tcp_wscale    for r in resp if r.tcp_wscale is not None]
    windows = [r.resp_win      for r in resp if r.resp_win is not None]
    isns    = [r.tcp_isn       for r in resp if r.tcp_isn  is not None]

    u_orders = list(dict.fromkeys(orders))   # unique preserving first-seen order
    u_ja4ts  = list(dict.fromkeys(ja4ts))
    u_mss    = sorted(set(msses))
    u_ws     = sorted(set(wscales))
    u_win    = sorted(set(windows))
    consistent = len(u_orders) == 1

    # Match against known signatures
    known_matches = []
    for order in u_orders:
        if order in KNOWN_TCP_SIGNATURES:
            label, is_single = KNOWN_TCP_SIGNATURES[order]
            known_matches.append({"order":order,"label":label,"single_host":is_single})

    # ISN sequence analysis
    isn_analysis = _analyse_isn(isns)

    # Determine multi-device signal
    multi_signal = False
    notes = []

    if len(u_orders) > 1:
        multi_signal = True
        notes.append(
            f"TCP option ORDER varies across responses: {len(u_orders)} distinct orders — "
            f"strong multiple-backend indicator"
        )
        for o in u_orders:
            name = TCP_OPT_NAMES
            readable = ",".join(TCP_OPT_NAMES.get(k,str(k)) for k in o)
            notes.append(f"  Observed order: {readable}  (kinds={o})")
    else:
        label = ""
        if u_orders and u_orders[0] in KNOWN_TCP_SIGNATURES:
            label = KNOWN_TCP_SIGNATURES[u_orders[0]][0]
        readable = ",".join(TCP_OPT_NAMES.get(k,str(k)) for k in (u_orders[0] if u_orders else ()))
        notes.append(f"Consistent TCP option order: {readable}  {label}")

    if len(u_ja4ts) > 1:
        multi_signal = True
        notes.append(f"JA4TS fingerprints differ across responses ({len(u_ja4ts)} distinct) — "
                      "different stacks responding")
    elif u_ja4ts:
        notes.append(f"Consistent JA4TS: {u_ja4ts[0]}")

    if len(u_mss) > 1:
        multi_signal = True
        notes.append(f"MSS varies: {u_mss} — possible different NICs or OS configs")
    elif u_mss:
        notes.append(f"Consistent MSS: {u_mss[0]}")

    if len(u_ws) > 1:
        multi_signal = True
        notes.append(f"Window Scale varies: {u_ws} — possible different kernels")

    if len(u_win) > 1:
        # Window variation alone is weak — check ratio
        win_range = max(u_win)-min(u_win)
        if win_range > 10000:
            multi_signal = True
            notes.append(f"TCP window size varies widely: {u_win[:6]} (range {win_range})")
        else:
            notes.append(f"TCP window size near-consistent: {u_win}")

    if isn_analysis.get("multi_signal"):
        multi_signal = True
        notes.append(f"ISN pattern: {isn_analysis.get('pattern','unknown')} — "
                     f"{isn_analysis.get('note','')}")

    return {
        "consistent":       consistent,
        "unique_opt_orders": [list(o) for o in u_orders],
        "unique_ja4ts":     u_ja4ts,
        "unique_mss":       u_mss,
        "unique_wscale":    u_ws,
        "unique_windows":   u_win,
        "isn_analysis":     isn_analysis,
        "known_signatures": known_matches,
        "multi_signal":     multi_signal,
        "notes":            notes,
    }

def _analyse_isn(isns: list) -> dict:
    """
    Analyse ISN (Initial Sequence Number) sequence from multiple SYN-ACKs.

    Single host:  ISNs cluster in one range or increment predictably.
    Multi-device: ISN values form two or more distinct clusters
                  (e.g. backend A: 1000-5000, backend B: 2130000000-2135000000)
                  which is a strong load-balancer signal.
    """
    if len(isns) < 4:
        return {"pattern":"insufficient","multi_signal":False,"note":"too few ISNs"}

    # Wrap-around aware diffs (ISN is 32-bit)
    diffs=[]
    for i in range(len(isns)-1):
        d=isns[i+1]-isns[i]
        if d<0: d+=0x100000000
        diffs.append(d)

    if not diffs:
        return {"pattern":"insufficient","multi_signal":False,"note":""}

    mean_d  = statistics.mean(diffs)
    stdev_d = statistics.stdev(diffs) if len(diffs)>1 else 0
    cv      = stdev_d/mean_d if mean_d>0 else 0

    # ── Bimodal detection on RAW ISN VALUES ──────────────────────────────
    # Sort ISN values; if there's a massive gap in the sorted list, the
    # values come from two distinct pools (two backends).
    sorted_isns = sorted(isns)
    value_gaps  = [sorted_isns[i+1]-sorted_isns[i]
                   for i in range(len(sorted_isns)-1)]
    max_gap     = max(value_gaps) if value_gaps else 0
    span        = sorted_isns[-1] - sorted_isns[0]
    bimodal     = False

    if span > 0:
        # If the largest gap between consecutive sorted values accounts for
        # >40% of the total span, two distinct clusters exist.
        gap_ratio = max_gap / span
        if gap_ratio > 0.40 and len(isns) >= 4:
            # Verify both halves have at least 2 members
            split_point = sorted_isns[value_gaps.index(max_gap)] + max_gap//2
            low_vals  = [v for v in isns if v <= split_point]
            high_vals = [v for v in isns if v >  split_point]
            if len(low_vals) >= 2 and len(high_vals) >= 2:
                bimodal = True

    multi   = bimodal or cv > 3.0
    if mean_d < 50000:       pattern = "low_increment"
    elif mean_d < 500000:    pattern = "medium_increment"
    else:                    pattern = "random_per_connection"

    return {
        "pattern":      pattern,
        "mean_diff":    round(mean_d),
        "cv":           round(cv, 3),
        "bimodal":      bimodal,
        "multi_signal": multi,
        "note": ("Bimodal ISN values — two distinct ISN pools suggest separate backends"
                 if bimodal else
                 "High ISN diff CV suggests multiple distinct RNG states"
                 if cv > 3.0 else ""),
    }


# ═══════════════════════════════════════════════════════════════════════
#  SECTION 6 — IP ID PATTERN LIBRARY  (research-based templates)
# ═══════════════════════════════════════════════════════════════════════
#
# Sources: RFC 6864 (IP ID deprecation), Bellovin 2002, Pearce et al. 2017,
#          Ensafi et al. 2010 (idle scan), Sanfilippo 1998 (IP ID side channel),
#          Gilad & Herzberg 2013, plus common IDS/fingerprinting literature.
#
# Each template has:
#   name        — internal key
#   desc        — human-readable pattern description
#   example     — example sequence
#   signal      — what device behaviour it indicates
#   cv_lo/hi    — coefficient-of-variation range
#   mean_lo/hi  — mean diff range
#   jump_ratio  — fraction of diffs that are "large" (>500)
#   unique_ratio — fraction of unique values (high = random-like)

IPID_TEMPLATES = [
    {
        "name":         "sequential",
        "desc":         "Strict sequential counter (Linux/old Windows kernel)",
        "example":      "200, 201, 202, 203, 204 …",
        "signal":       "single_host — global per-socket counter, highly predictable",
        "cv_max":       0.30,
        "mean_max":     5,
        "jump_ratio_max":0.05,
        "unique_min":   0.80,
        "skip_ok":      False,
    },
    {
        "name":         "sequential_skip",
        "desc":         "Sequential with occasional gaps (1-3 missing values)",
        "example":      "2000, 2001, 2003, 2004, 2006 … (other traffic interleaved)",
        "signal":       "single_host — counter shared with other traffic flows",
        "cv_max":       0.50,
        "mean_max":     5,
        "jump_ratio_max":0.15,
        "unique_min":   0.75,
        "skip_ok":      True,
    },
    {
        "name":         "fixed",
        "desc":         "Constant IP ID value (zero or fixed)",
        "example":      "0, 0, 0, 0  OR  1337, 1337, 1337",
        "signal":       "protected_or_firewalled — DF-bit set, or firewall rewriting IP ID",
        "cv_max":       0.02,
        "mean_max":     1,
        "jump_ratio_max":0.0,
        "unique_min":   0.0,
        "skip_ok":      False,
    },
    {
        "name":         "high_jump",
        "desc":         "Large semi-regular jumps (500-5000 per step)",
        "example":      "2000, 2800, 3600, 4500 … (increment 500-900)",
        "signal":       "single_host — high-traffic system, many sockets sharing counter",
        "cv_max":       0.60,
        "mean_lo":      200,
        "mean_max":     6000,
        "jump_ratio_min":0.30,
        "unique_min":   0.70,
        "skip_ok":      True,
    },
    {
        "name":         "interleaved_multi",
        "desc":         "Two (or more) interleaved sequential streams",
        "example":      "100, 5000, 101, 5001, 102, 5002 … (round-robin LB)",
        "signal":       "multiple_devices — load balancer alternating between backends",
        "cv_max":       2.0,
        "mean_lo":      None,
        "interleave_min":0.45,
        "skip_ok":      True,
    },
    {
        "name":         "random",
        "desc":         "Cryptographically random IP ID (RFC 6864 compliant stacks)",
        "example":      "41023, 7811, 52039, 22187, 63401 …",
        "signal":       "protected_or_firewalled — modern Linux ≥3.18, *BSD, iOS, Android",
        "cv_min":       0.50,
        "jump_ratio_min":0.80,
        "unique_min":   0.85,
        "skip_ok":      True,
    },
    {
        "name":         "low_freq_random",
        "desc":         "Near-constant with small random noise (±1-5)",
        "example":      "1000, 1002, 999, 1003, 1001 …",
        "signal":       "single_host — per-connection counter initialised near zero",
        "cv_max":       0.30,
        "mean_max":     10,
        "jump_ratio_max":0.05,
        "unique_min":   0.30,
        "skip_ok":      True,
    },
    {
        "name":         "global_counter_shared",
        "desc":         "Shared global counter — irregular large diffs, no clear pattern",
        "example":      "2997, 2998, 3000, 3002 then 5001, 5006, 5007 (multiple flows)",
        "signal":       "single_host — busy kernel, many concurrent flows sharing one counter",
        "cv_max":       1.50,
        "mean_lo":      5,
        "mean_max":     500,
        "jump_ratio_max":0.40,
        "unique_min":   0.60,
        "skip_ok":      True,
    },
    {
        "name":         "different_combination",
        "desc":         "Multiple clustered sub-sequences (3-5 IDs per cluster, then jump)",
        "example":      "2050,2051,2052 … then 5001,5006,5007 … then 45200,45201 …",
        "signal":       "multiple_devices OR per-connection counter — each cluster from a different backend or flow",
        "cv_max":       2.5,
        "mean_lo":      None,
        "cluster_signal": True,
        "skip_ok":      True,
    },
]

def classify_ipid_pattern(ids: List[int]) -> Dict[str, Any]:
    """
    Match observed IP ID sequence against research-based templates.
    Returns dict with: pattern, template_desc, signal, cv, mean_diff,
                       large_jumps, interleaved_score, cluster_score,
                       unique_count, ids.
    """
    if len(ids) < 3:
        return {"pattern":"insufficient_data","template_desc":"Too few samples",
                "signal":"n/a","cv":0,"mean_diff":0,"large_jumps":0,
                "interleaved_score":0,"cluster_score":0,"unique_count":0,"ids":ids}

    # raw diffs with wrap-around correction
    diffs = [abs(ids[i+1]-ids[i]) for i in range(len(ids)-1)]
    diffs = [d if d<32768 else 65536-d for d in diffs]

    if not diffs:
        return {"pattern":"insufficient_data","template_desc":"No diffs","signal":"n/a",
                "cv":0,"mean_diff":0,"large_jumps":0,"interleaved_score":0,
                "cluster_score":0,"unique_count":0,"ids":ids}

    mean_d  = statistics.mean(diffs)
    stdev_d = statistics.stdev(diffs) if len(diffs)>1 else 0.0
    cv      = (stdev_d/mean_d) if mean_d>0 else 0.0
    unique  = len(set(ids))
    unique_r= unique/len(ids)
    large   = sum(1 for d in diffs if d>500)
    large_r = large/len(diffs)
    zero_d  = sum(1 for d in diffs if d==0)

    interleave_score = _interleave_score(ids)
    cluster_score    = _cluster_score(ids, diffs)

    # ── Template matching (ordered by specificity) ────────────────────────
    # Evaluation order matters:
    #   fixed → sequential/skip → low_freq → interleaved → high_jump
    #   → different_combo → global_counter → random → irregular
    #
    # random gate requires CV > 1.5 so high_jump (cv~0.10) and interleaved
    # (alternating wrapped diffs) are not misclassified.
    pattern = "unknown"
    tmpl    = None

    # 1. Fixed — all same value
    if unique == 1 or zero_d >= len(diffs) * 0.95:
        pattern = "fixed"; tmpl = _find_tmpl("fixed")

    # 2. Strict sequential — mean diff ≈1, very low cv, no large jumps
    elif mean_d <= 3 and cv < 0.25 and large_r < 0.05:
        if all(d == 1 for d in diffs):
            pattern = "sequential"; tmpl = _find_tmpl("sequential")
        else:
            pattern = "sequential_skip"; tmpl = _find_tmpl("sequential_skip")

    # 3. Sequential with skips — small mean diff, moderate cv (1-2 gaps per burst)
    elif mean_d <= 5 and cv < 0.60 and large_r < 0.10:
        pattern = "sequential_skip"; tmpl = _find_tmpl("sequential_skip")

    # 4. Low-frequency / near-constant with tiny noise (±1-10)
    elif mean_d <= 10 and cv < 0.30 and large_r < 0.05:
        pattern = "low_freq_random"; tmpl = _find_tmpl("low_freq_random")

    # 5. Interleaved multi-device — two alternating sequential streams
    #    (must come before high_jump; interleaved wrapped diffs are large but patterned)
    elif interleave_score > 0.45:
        pattern = "interleaved_multi"; tmpl = _find_tmpl("interleaved_multi")

    # 6. High-jump — semi-regular large increments, low CV (predictable steps)
    #    cv < 0.70 excludes true random; large_r > 0.30 excludes sequential
    elif large_r > 0.30 and 100 < mean_d < 10000 and cv < 0.70:
        pattern = "high_jump"; tmpl = _find_tmpl("high_jump")

    # 7. Different combination — multiple short sequential clusters with big jumps
    elif cluster_score > 0.5 and cv > 0.8:
        pattern = "different_combination"; tmpl = _find_tmpl("different_combination")

    # 8. Random — cryptographically random IP IDs (RFC 6864 compliant stacks)
    #    Wrapped diffs of true random 0-65535 values cluster around mean ~16384.
    #    Key signal: large_r > 0.70 AND mean_diff > 5000 AND unique_r high.
    #    This separates random from high_jump (mean_d 100-10000, cv low).
    elif large_r > 0.70 and mean_d > 5000 and unique_r > 0.70:
        pattern = "random"; tmpl = _find_tmpl("random")

    # 9. Global shared counter — moderate diffs, moderate cv, few big jumps
    elif 5 < mean_d < 500 and cv < 1.5 and large_r < 0.40:
        pattern = "global_counter_shared"; tmpl = _find_tmpl("global_counter_shared")

    # 10. Fallback: irregular
    else:
        pattern = "irregular"; tmpl = {"desc": "Irregular — no clear template match",
                                        "signal": "ambiguous — further analysis needed"}

    return {
        "pattern":          pattern,
        "template_desc":    tmpl.get("desc","—") if tmpl else "—",
        "signal":           tmpl.get("signal","—") if tmpl else "—",
        "ids":              ids,
        "diffs":            diffs,
        "mean_diff":        round(mean_d, 2),
        "stdev_diff":       round(stdev_d, 2),
        "cv":               round(cv, 3),
        "unique_count":     unique,
        "unique_ratio":     round(unique_r, 3),
        "large_jumps":      large,
        "large_jump_ratio": round(large_r, 3),
        "interleaved_score": round(interleave_score, 3),
        "cluster_score":    round(cluster_score, 3),
    }

def _find_tmpl(name):
    return next((t for t in IPID_TEMPLATES if t["name"]==name), {})

def _interleave_score(ids: List[int]) -> float:
    """
    Score 0-1 for two interleaved sequential streams.

    True interleaving requires ALL of:
      1. IDs visibly alternate between two distinct value ranges
         (the gap between ranges must be > 20% of the full span)
      2. Each stream, when isolated, has tight sequential diffs (< 200)
      3. Alternation rate is high (values switch clusters frequently)

    A plain sequential list like 1000..1020 fails condition 1 because
    the gap between the lower and upper halves is tiny relative to the span.
    """
    if len(ids) < 6:
        return 0.0

    span = max(ids) - min(ids)
    if span == 0:
        return 0.0

    # Split into low / high by median
    mid  = statistics.median(ids)
    low  = sorted(v for v in ids if v <= mid)
    high = sorted(v for v in ids if v > mid)

    if len(low) < 2 or len(high) < 2:
        return 0.0

    # ── Condition 1: gap between clusters must be significant ─────────────
    gap = min(high) - max(low)
    gap_ratio = gap / span if span > 0 else 0
    # Require BOTH a meaningful absolute gap AND a proportional gap.
    # For a sequential list 1000..1020, gap≈0 → fails.
    # For sequential_skip 200..210, gap=2, span=10 → gap_ratio=0.2 but abs gap tiny.
    # For true interleaved 1000..1015 / 50000..50015, gap≈49000 → passes.
    if gap < 100 or gap_ratio < 0.25:
        return 0.0

    # ── Condition 2: intra-stream diffs must be tight ─────────────────────
    def _md(seq):
        d = [seq[i+1]-seq[i] for i in range(len(seq)-1)]
        return statistics.mean(d) if d else 9999
    if _md(low) > 200 or _md(high) > 200:
        return 0.0

    # ── Condition 3: alternation rate in the ORIGINAL sequence ───────────
    # Label each ID as 'L' or 'H' based on which cluster it belongs to
    labels = ['L' if v <= mid else 'H' for v in ids]
    switches = sum(1 for i in range(len(labels)-1) if labels[i] != labels[i+1])
    alt_rate = switches / (len(ids) - 1)

    balance  = min(len(low), len(high)) / max(len(low), len(high))
    score    = balance * 0.4 + alt_rate * 0.4 + min(gap_ratio, 1.0) * 0.2
    return min(1.0, score)

def _cluster_score(ids: List[int], diffs: List[int]) -> float:
    """
    Score 0-1 for 'different_combination' pattern.
    Looks for 3-7 element runs of small diffs separated by large jumps.
    """
    if len(diffs)<6: return 0.0
    threshold=300
    runs=[]; current_run=1
    for d in diffs:
        if d<threshold: current_run+=1
        else:
            if current_run>=3: runs.append(current_run)
            current_run=1
    if current_run>=3: runs.append(current_run)
    if len(runs)<2: return 0.0
    # score based on number of distinct clusters and their size uniformity
    avg_run=statistics.mean(runs)
    run_cv=(statistics.stdev(runs)/avg_run) if len(runs)>1 and avg_run>0 else 0
    cluster_count_score=min(1.0, len(runs)/5.0)
    uniformity=max(0.0, 1.0-run_cv)
    return min(1.0, cluster_count_score*0.5 + uniformity*0.5)



# ═══════════════════════════════════════════════════════════════════════
#  SECTION 5c — IP LAYER FIELD ANALYSIS
# ═══════════════════════════════════════════════════════════════════════
#
# Research basis:
#   RFC 791 IPv4 header field definitions
#   Bellovin 2002 — IP ID side-channel / NAT counting
#   Scheitle et al. 2016 (TUM) — Carrier-grade TTL anomaly detection
#   Ensafi et al. 2010 — Idle-scan / IP ID fingerprinting
#   p0f v3 (Zalewski) — DF bit, IP options, ToS in passive fingerprinting
#   Gilad & Herzberg 2013 — Off-path TCP inference attacks via IP ID
#   USPTO 8037167 — IP ID subset counting for NAT host enumeration
#   USPTO 9577898 — TCP timestamp clock-skew NAT detection
#   USPTO 11303736 — Multiple clock-skew line detection
#
# FIELDS ANALYSED:
#   TTL          — initial TTL inference (64/128/255), hop-count, consistency
#   DF bit       — Don't-Fragment flag consistency across responses
#   MF bit       — More-Fragments flag anomalies
#   ToS/DSCP     — Type-of-Service / DSCP byte consistency
#   ECN bits     — Explicit Congestion Notification (bits 6-7 of ToS)
#   IP header len — IHL field (should be 5 for no options)
#   IP options   — presence and type of IP options (rare, very OS-specific)
#   IP ID        — already analysed in classify_ipid_pattern()
#   Protocol     — sanity check (should match probe type)
#   Checksum     — presence (some middleboxes zero it)
#   Fragment ID  — fragment offset anomalies
#
# COMMON INITIAL TTL VALUES BY OS/STACK:
#   64  — Linux ≥2.4, macOS, iOS, Android, FreeBSD, OpenBSD, Solaris
#   128 — Windows (all versions), Cisco IOS, HP-UX
#   255 — Cisco (some configs), Juniper JunOS, OpenVMS, IRIX, AIX
#   32  — Windows 95/98 (legacy)

INITIAL_TTL_MAP = {
    # TTL value seen in response → likely initial TTL (nearest power-of-2 or standard)
    range(1,  33):   32,
    range(33, 65):   64,
    range(65, 129):  128,
    range(129, 256): 255,
}

def infer_initial_ttl(observed_ttl: int) -> int:
    """Infer the initial TTL a host sent based on observed TTL."""
    for r, initial in INITIAL_TTL_MAP.items():
        if observed_ttl in r:
            return initial
    return 255

def infer_hop_count(observed_ttl: int) -> int:
    """Estimate number of hops between sender and us."""
    return infer_initial_ttl(observed_ttl) - observed_ttl


def analyse_ip_layer_fields(responses: list) -> dict:
    """
    Comprehensive IP-layer field analysis for multi-host detection.

    Research basis:
    ─────────────────────────────────────────────────────────────────────
    Field               Source / Technique
    ─────────────────────────────────────────────────────────────────────
    TTL initial value   Scheitle et al. 2016 (TUM) carrier-grade TTL anomaly;
                        p0f v3 (Zalewski); RFC 791
    TTL hop inference   Nmap OS detection; Xprobe2 (Arkin 2001)
    IP ID pattern       Bellovin 2002 IP ID side-channel; USPTO 8037167 NAT counting
                        (sequential subsets = separate hosts)
    DF bit              p0f v3; Arkin ICMP fingerprinting; RFC 791
                        Windows always DF=1; Linux/BSD may vary
    ToS / DSCP          p0f v3 origin-network detection; RFC 2474 (DSCP)
                        Different QoS policies per backend = different stacks
    ECN bits            RFC 3168; p0f v3 ECN option detection
    IP header length    p0f v3 — IP options presence is highly OS-specific
    IP options          RFC 791; Arkin ICMP scanning — rare, very stack-specific
    Fragment offset     RFC 791; p0f v3 — unexpected fragments = path MTU issue
    Checksum zero       p0f v3 auto-detection of DF-zeroing/checksum-zeroing
                        middleboxes (firewalls, NAT boxes)
    Protocol field      Sanity check — should match probe type sent
    TCP window size     p0f v3; Zalewski; Lincoln Lab passive fingerprint;
                        Window ÷ MSS ratio is OS-specific (Hershel+ Shamsi 2013)
    TCP MSS             p0f v3 media type/MTU detection; MSS-tweaking NAT
    TCP ISN entropy     Beverly & Berger 2015 sibling detection;
                        USPTO 10050731 multi-homed host clock-skew apparatus
    TCP timestamp freq  Kohno et al. 2005 remote physical device fingerprinting;
                        USPTO 11303736 multiple clock-skew line detection
    JA4TS fingerprint   FoxIO / John Althouse 2024 — win_opts_mss_wscale hash
    ─────────────────────────────────────────────────────────────────────

    SIGNAL WEIGHTS (contribution to multi_signal score 0–100):
      Different initial TTL (inferred OS mismatch)       +35  STRONG
      Different hop counts from same init TTL            +20  MODERATE
      DF bit varies across responses                     +20  MODERATE
      ToS/DSCP varies                                    +20  MODERATE
      IHL varies (IP options present in some)            +15  MODERATE
      Checksum zeroed in subset of responses             +20  MODERATE (middlebox)
      TCP window varies widely (>10000 range)            +15  MODERATE
      TCP MSS varies                                     +10  WEAK
      ECN bits vary                                      +10  WEAK
      Fragment offset non-zero in some packets           +10  WEAK
    ─────────────────────────────────────────────────────────────────────
    """
    resp = [r for r in responses if r.responded]
    if not resp:
        return {
            "multi_signal": False, "multi_score": 0,
            "notes": ["No responses to analyse"], "fields": {}
        }

    # ── Collect raw field values from _raw_ip (set by PCAP extractor)
    # or fall back to fields already in ProbeResponse ─────────────────────
    F = {k: [] for k in [
        "ttl","init_ttl","hop_count","df","mf","tos","dscp","ecn",
        "ihl","has_options","ip_id","proto","chksum_zero","frag_off",
        "tcp_win","tcp_mss","tcp_wscale","tcp_ts_val","ja4ts",
    ]}

    for r in resp:
        ip = getattr(r, "_raw_ip", None)

        # ── TTL ──────────────────────────────────────────────────────────
        ttl = getattr(ip,"ttl",None) if ip else r.resp_ttl
        if ttl is not None:
            F["ttl"].append(int(ttl))
            F["init_ttl"].append(infer_initial_ttl(int(ttl)))
            F["hop_count"].append(infer_hop_count(int(ttl)))

        # ── IP flags (DF / MF) ───────────────────────────────────────────
        if ip is not None:
            try:
                flags_int = int(getattr(ip,"flags",0) or 0)
                F["df"].append(1 if (flags_int & 0x2) else 0)
                F["mf"].append(1 if (flags_int & 0x1) else 0)
            except Exception:
                pass
        else:
            # Fallback: use tcp_df from ProbeResponse
            if r.tcp_df is not None:
                F["df"].append(1 if r.tcp_df else 0)

        # ── ToS / DSCP / ECN ─────────────────────────────────────────────
        tos = int(getattr(ip,"tos",0) or 0) if ip else 0
        F["tos"].append(tos)
        F["dscp"].append(tos >> 2)      # high 6 bits
        F["ecn"].append(tos & 0x3)      # low 2 bits

        # ── IP header length (IHL) ────────────────────────────────────────
        ihl = int(getattr(ip,"ihl",5) or 5) if ip else 5
        F["ihl"].append(ihl)
        F["has_options"].append(ihl > 5)

        # ── IP ID ────────────────────────────────────────────────────────
        ip_id = int(getattr(ip,"id",0) or 0) if ip else (r.resp_ipid or 0)
        F["ip_id"].append(ip_id)

        # ── IP Protocol ──────────────────────────────────────────────────
        proto = int(getattr(ip,"proto",0) or 0) if ip else 0
        F["proto"].append(proto)

        # ── Checksum (zeroed = middlebox rewrote header) ─────────────────
        chk = getattr(ip,"chksum",1) if ip else 1
        try:
            F["chksum_zero"].append(1 if int(chk or 0) == 0 else 0)
        except Exception:
            F["chksum_zero"].append(0)

        # ── Fragment offset ───────────────────────────────────────────────
        frag = int(getattr(ip,"frag",0) or 0) if ip else 0
        F["frag_off"].append(frag)

        # ── TCP fields ───────────────────────────────────────────────────
        if r.resp_win is not None:  F["tcp_win"].append(r.resp_win)
        if r.tcp_mss is not None:   F["tcp_mss"].append(r.tcp_mss)
        if r.tcp_wscale is not None:F["tcp_wscale"].append(r.tcp_wscale)
        if r.tcp_ts_val is not None:F["tcp_ts_val"].append(r.tcp_ts_val)
        if r.ja4ts:                 F["ja4ts"].append(r.ja4ts)

    # ── Per-field analysis ────────────────────────────────────────────────
    analysis    = {}
    multi_score = 0
    notes       = []

    # ── 1. TTL — initial TTL inference ───────────────────────────────────
    if F["ttl"]:
        u_ttl  = sorted(set(F["ttl"]))
        u_init = sorted(set(F["init_ttl"]))
        u_hops = sorted(set(F["hop_count"]))
        ttl_range = max(F["ttl"]) - min(F["ttl"])

        analysis["ttl"] = {
            "raw_values":    u_ttl,
            "initial_ttls":  u_init,
            "hop_counts":    u_hops,
            "range":         ttl_range,
            "multi_signal":  len(u_init) > 1 or (len(u_init)==1 and ttl_range > 5),
        }

        if len(u_init) > 1:
            multi_score += 35
            notes.append(
                f"[TTL STRONG] {len(u_init)} distinct initial TTLs {u_init} — "
                f"responses originate from different OS stacks "
                f"(e.g. Linux=64, Windows=128, Cisco=255). "
                f"This is a STRONG multi-host indicator."
            )
        elif ttl_range > 5:
            multi_score += 20
            notes.append(
                f"[TTL MODERATE] TTL range={ttl_range} with single initial TTL {u_init}. "
                f"Different hop counts {u_hops} suggest asymmetric routing or "
                f"multiple backends at different network distances."
            )
        else:
            notes.append(
                f"[TTL OK] Stable — raw={u_ttl}  "
                f"initial={u_init[0]}  hops≈{u_hops[0] if u_hops else '?'}"
            )

    # ── 2. DF bit ─────────────────────────────────────────────────────────
    if F["df"]:
        u_df = sorted(set(F["df"]))
        analysis["df_bit"] = {"values": u_df, "multi_signal": len(u_df) > 1}
        if len(u_df) > 1:
            multi_score += 20
            n1 = F["df"].count(1); n0 = F["df"].count(0)
            notes.append(
                f"[DF MODERATE] DF bit inconsistent: "
                f"{n1} packets DF=1 (Windows/modern Linux PMTUD), "
                f"{n0} packets DF=0. Different stacks have different defaults."
            )
        else:
            df_label = "DF=1 (PMTUD enabled)" if u_df[0] == 1 else "DF=0 (may fragment)"
            notes.append(f"[DF OK] Consistent: {df_label}")

    # ── 3. ToS / DSCP / ECN ──────────────────────────────────────────────
    if F["tos"]:
        u_tos  = sorted(set(F["tos"]))
        u_dscp = sorted(set(F["dscp"]))
        u_ecn  = sorted(set(F["ecn"]))
        analysis["tos"] = {
            "values": u_tos, "dscp_values": u_dscp, "ecn_values": u_ecn,
            "multi_signal": len(u_tos) > 1
        }
        if len(u_tos) > 1:
            multi_score += 20
            notes.append(
                f"[ToS MODERATE] {len(u_tos)} distinct ToS bytes {[hex(v) for v in u_tos]}. "
                f"DSCP={u_dscp}  ECN={u_ecn}. "
                f"Different QoS policies or packet marking per backend."
            )
        else:
            notes.append(
                f"[ToS OK] Consistent: {hex(u_tos[0])}  "
                f"DSCP={u_dscp[0]}  ECN={u_ecn[0]}"
            )
        if len(u_ecn) > 1:
            multi_score += 10
            notes.append(
                f"[ECN WEAK] ECN bits vary {u_ecn} — "
                f"different kernel/network configurations."
            )

    # ── 4. IP header length (IP options presence) ─────────────────────────
    if F["ihl"]:
        u_ihl  = sorted(set(F["ihl"]))
        has_opts = sum(F["has_options"])
        analysis["ihl"] = {"values": u_ihl, "with_options": has_opts, "multi_signal": len(u_ihl)>1}
        if len(u_ihl) > 1:
            multi_score += 15
            notes.append(
                f"[IHL MODERATE] IP header length varies {u_ihl} words. "
                f"{has_opts}/{len(F['ihl'])} responses carry IP options "
                f"(Record Route, Timestamp, SSRR etc.). "
                f"IP options presence is highly OS-specific — very rare in modern stacks."
            )
        elif has_opts > 0:
            notes.append(
                f"[IHL INFO] {has_opts} responses include IP options — "
                f"specialized or legacy stack detected."
            )

    # ── 5. Checksum anomalies ─────────────────────────────────────────────
    if F["chksum_zero"]:
        zero_count = sum(F["chksum_zero"])
        total      = len(F["chksum_zero"])
        analysis["checksum"] = {"zeroed": zero_count, "total": total}
        if 0 < zero_count < total:
            multi_score += 20
            notes.append(
                f"[CHECKSUM MODERATE] {zero_count}/{total} responses have zeroed IP checksum. "
                f"A middlebox (firewall/NAT) is rewriting SOME packets but not others — "
                f"split-path load balancing or inconsistent NAT behaviour."
            )
        elif zero_count == total and total > 0:
            notes.append(
                f"[CHECKSUM INFO] All {total} responses have zeroed checksum — "
                f"consistent middlebox checksum offload."
            )

    # ── 6. Fragment offset ────────────────────────────────────────────────
    if F["frag_off"]:
        nonzero = sum(1 for v in F["frag_off"] if v > 0)
        if nonzero > 0:
            multi_score += 10
            notes.append(
                f"[FRAG WEAK] {nonzero}/{len(F['frag_off'])} responses have "
                f"non-zero fragment offset — inconsistent MTU handling across paths."
            )

    # ── 7. TCP Window size ────────────────────────────────────────────────
    if F["tcp_win"]:
        u_win     = sorted(set(F["tcp_win"]))
        win_range = max(F["tcp_win"]) - min(F["tcp_win"])
        analysis["tcp_window"] = {
            "values": u_win[:10], "range": win_range,
            "multi_signal": win_range > 10000
        }
        if win_range > 10000:
            multi_score += 15
            notes.append(
                f"[WIN MODERATE] TCP window range={win_range:,} — "
                f"values {u_win[:6]}. "
                f"Window size encodes kernel buffer config; large variance = different OSes. "
                f"(Linux default: 65535/29200; Windows: 8192/64240; BSD: 65535)"
            )
        elif len(u_win) > 1:
            notes.append(f"[WIN OK] Minor window variation: {u_win}")
        else:
            notes.append(f"[WIN OK] Consistent window: {u_win[0]}")

    # ── 8. TCP MSS ────────────────────────────────────────────────────────
    if F["tcp_mss"]:
        u_mss = sorted(set(F["tcp_mss"]))
        analysis["tcp_mss"] = {"values": u_mss, "multi_signal": len(u_mss) > 1}
        if len(u_mss) > 1:
            multi_score += 10
            notes.append(
                f"[MSS WEAK] TCP MSS varies {u_mss} — "
                f"different NIC MTUs or MSS-tweaking NAT devices. "
                f"Common MSS: 1460 (Ethernet), 1452 (PPPoE), 536 (dialup/fallback)"
            )
        else:
            notes.append(f"[MSS OK] Consistent MSS: {u_mss[0] if u_mss else 'N/A'}")

    # ── 9. JA4TS fingerprint consistency ──────────────────────────────────
    if F["ja4ts"]:
        u_ja4ts = list(dict.fromkeys(F["ja4ts"]))
        analysis["ja4ts"] = {"fingerprints": u_ja4ts, "multi_signal": len(u_ja4ts) > 1}
        if len(u_ja4ts) > 1:
            multi_score += 25
            notes.append(
                f"[JA4TS STRONG] {len(u_ja4ts)} distinct JA4TS fingerprints. "
                f"Each represents a unique TCP stack signature (win_opts_mss_wscale). "
                f"Distinct fingerprints = distinct physical hosts."
            )
            for fp in u_ja4ts[:4]:
                notes.append(f"  JA4TS: {fp}")
        else:
            notes.append(f"[JA4TS OK] Consistent: {u_ja4ts[0] if u_ja4ts else 'N/A'}")

    # ── 10. IP ID pattern summary ─────────────────────────────────────────
    if F["ip_id"] and len(F["ip_id"]) >= 4:
        ipid_result = classify_ipid_pattern(F["ip_id"])
        pat = ipid_result.get("pattern","unknown")
        analysis["ip_id_summary"] = {
            "pattern": pat,
            "interleaved_score": ipid_result.get("interleaved_score",0),
            "multi_signal": pat in ("interleaved_multi","different_combination")
        }
        if pat == "interleaved_multi":
            multi_score += 30
            notes.append(
                f"[IPID STRONG] Interleaved IP ID sequences detected "
                f"(score={ipid_result.get('interleaved_score',0):.2f}). "
                f"USPTO 8037167: sequential subsets in IP ID = separate hosts."
            )
        elif pat == "different_combination":
            multi_score += 20
            notes.append(
                f"[IPID MODERATE] Multiple clustered IP ID sequences — "
                f"different_combination pattern. Each cluster = separate host counter."
            )
        elif pat == "sequential":
            notes.append("[IPID OK] Sequential IP ID counter — consistent single host.")
        elif pat == "random":
            notes.append("[IPID INFO] Randomised IP IDs — modern kernel (Linux ≥3.18, iOS).")
        elif pat == "high_jump":
            notes.append("[IPID INFO] High-jump IP ID — busy single host with many flows.")

    # ── Final multi_signal decision ───────────────────────────────────────
    multi_signal = multi_score >= 25   # threshold: at least one MODERATE signal

    return {
        "multi_signal": multi_signal,
        "multi_score":  min(100, multi_score),
        "notes":        notes,
        "fields":       analysis,
    }

def analyse_tcp_timestamp_clock_skew(responses: list) -> dict:
    """
    TCP Timestamp Clock-Skew Analysis (Kohno et al. 2005 / USPTO 11303736).

    Different physical machines have different clock frequencies.
    By plotting TCP timestamp values against capture time, each host
    produces a distinct linear slope (clock rate).

    If multiple distinct slopes exist → multiple physical machines.

    Returns dict with:
      clocks_detected  — number of distinct clock rates found
      slopes           — list of (slope_hz, r_squared) tuples
      multi_signal     — True if > 1 distinct clock
      notes            — observations
    """
    # Collect (capture_time_relative, tcp_ts_val) pairs
    points = []
    t0 = None
    for r in responses:
        if r.responded and r.tcp_ts_val is not None and r.rtt_ms is not None:
            cap_t = r.rtt_ms / 1000.0  # use RTT as proxy for relative time
            if t0 is None:
                t0 = cap_t
            points.append((cap_t - t0, r.tcp_ts_val))

    if len(points) < 4:
        return {"clocks_detected": 0, "slopes": [],
                "multi_signal": False, "notes": ["Too few TS samples for clock analysis"]}

    # Simple linear regression to estimate clock rate
    xs = [p[0] for p in points]
    ys = [p[1] for p in points]

    n = len(xs)
    sum_x  = sum(xs); sum_y  = sum(ys)
    sum_xx = sum(x*x for x in xs)
    sum_xy = sum(x*y for x,y in zip(xs,ys))

    denom = n*sum_xx - sum_x**2
    if denom == 0:
        return {"clocks_detected": 1, "slopes": [(0, 0)],
                "multi_signal": False, "notes": ["Clock rate indeterminate"]}

    slope = (n*sum_xy - sum_x*sum_y) / denom  # ticks per second (clock Hz)

    # Residuals
    intercept = (sum_y - slope*sum_x) / n
    residuals = [y - (slope*x + intercept) for x,y in zip(xs,ys)]
    rss = sum(r**2 for r in residuals)
    tss = sum((y - sum_y/n)**2 for y in ys)
    r2  = 1 - rss/tss if tss > 0 else 1.0

    # Check if residuals suggest two slopes (bimodal residuals)
    sorted_res = sorted(residuals)
    mid = sorted_res[len(sorted_res)//2]
    low_r  = [r for r in residuals if r <= mid]
    high_r = [r for r in residuals if r >  mid]
    bimodal_clock = False
    if len(low_r) >= 2 and len(high_r) >= 2:
        import statistics as _st
        low_m  = _st.mean(low_r)
        high_m = _st.mean(high_r)
        spread = abs(high_m - low_m)
        # If residual spread > 10% of the timestamp range, two clocks likely
        ts_range = max(ys) - min(ys) if max(ys) != min(ys) else 1
        if spread / ts_range > 0.10:
            bimodal_clock = True

    notes = []
    if bimodal_clock:
        notes.append(
            "TCP timestamp clock-skew: bimodal residuals detected — "
            "two distinct clock rates suggest separate physical machines"
        )
    else:
        freq_label = "~10ms" if 90 < slope < 110 else                      "~1ms"  if 900 < slope < 1100 else                      f"~{slope:.0f} ticks/s"
        notes.append(f"TCP timestamp clock: single rate {freq_label}  R²={r2:.3f}")

    return {
        "clocks_detected": 2 if bimodal_clock else 1,
        "slopes":          [(round(slope, 2), round(r2, 4))],
        "multi_signal":    bimodal_clock,
        "notes":           notes,
    }

# ═══════════════════════════════════════════════════════════════════════
#  SECTION 7 — ANALYSIS ENGINE
# ═══════════════════════════════════════════════════════════════════════

class AnalysisResult:
    def __init__(self):
        self.device_type="unknown"; self.confidence=0.0; self.notes=[]
        self.ipid_analysis={}; self.ttl_analysis={}
        self.size_analysis={}; self.win_analysis={}
        self.baseline_ttl=None; self.baseline_ipid=None; self.baseline_rtt=None
        self._score_single=0.0; self._score_multi=0.0; self._score_protected=0.0


def analyse(target: str, data: ProbeData) -> AnalysisResult:
    res=AnalysisResult()
    responded=[r for r in data.baseline if r.responded]
    if responded:
        res.baseline_ttl=responded[0].resp_ttl
        res.baseline_ipid=responded[0].resp_ipid
        rts=[r.rtt_ms for r in responded if r.rtt_ms]
        if rts: res.baseline_rtt=round(statistics.mean(rts),2)

    all_resp=[r for r in
              (data.baseline+data.ipid_variation+data.ttl_variation+data.size_variation)
              if r.responded]

    if not all_resp:
        res.device_type="protected_or_firewalled"; res.confidence=80.0
        res.notes.append("No responses received across all probe types."); return res

    # IP ID analysis
    ids=[r.resp_ipid for r in all_resp if r.resp_ipid is not None]
    res.ipid_analysis=classify_ipid_pattern(ids)

    # TTL analysis
    ttls=[r.resp_ttl for r in all_resp if r.resp_ttl is not None]
    if ttls:
        uq=sorted(set(ttls)); rng=max(ttls)-min(ttls)
        if len(uq)==1:        tp="stable"
        elif rng<=2:          tp="near_stable"
        elif rng<=10:         tp="minor_variation"
        else:                 tp="inconsistent"
        res.ttl_analysis={"pattern":tp,"unique_values":uq,"range":rng,"mode":max(set(ttls),key=ttls.count)}

    # Packet size handling
    by_size={}
    for r in data.size_variation:
        by_size.setdefault(r.sent_size,[]).append(r)
    if by_size:
        rates={sz:[rr for rr in rs if rr.responded] for sz,rs in by_size.items()}
        rate_vals=[len(v)/len(by_size[sz]) for sz,v in rates.items()]
        rate_var=max(rate_vals)-min(rate_vals) if rate_vals else 0
        ttl_sets=[frozenset(r.resp_ttl for r in v if r.resp_ttl) for v in rates.values()]
        ttl_incon=len(set(ttl_sets))>1
        if rate_var>0.3 or ttl_incon: sp="inconsistent_handling"
        elif rate_var>0.1:            sp="minor_variation"
        else:                         sp="consistent"
        res.size_analysis={"pattern":sp,"rate_variation":round(rate_var,3),"ttl_inconsistent":ttl_incon}

    # TCP window
    wins=[r.resp_win for r in all_resp if r.resp_win is not None]
    if wins:
        uq=sorted(set(wins)); sv=statistics.stdev(wins) if len(wins)>1 else 0
        wp="consistent" if len(uq)==1 else ("near_consistent" if sv<500 else "inconsistent")
        res.win_analysis={"pattern":wp,"stdev":round(sv,2),"unique_values":uq}

    # ── Scoring ──────────────────────────────────────────────────────────
    s1=s_m=s_p=0.0
    pat=res.ipid_analysis.get("pattern","unknown")

    pat_scores = {
        "sequential":           (40, 0,  0),
        "sequential_skip":      (30, 0,  5),
        "low_freq_random":      (20, 0,  5),
        "fixed":                (15, 0, 20),
        "high_jump":            (10,15, 10),
        "global_counter_shared":(15,10,  5),
        "interleaved_multi":    ( 0,55,  5),
        "different_combination":( 0,35, 10),
        "random":               ( 0, 0, 55),
        "irregular":            ( 5,15, 20),
    }
    if pat in pat_scores:
        a,b,c=pat_scores[pat]; s1+=a; s_m+=b; s_p+=c

    # Interleave bonus (only if not already random)
    if pat!="random":
        s_m += res.ipid_analysis.get("interleaved_score",0)*30

    # Cluster bonus
    cs=res.ipid_analysis.get("cluster_score",0)
    if cs>0.4: s_m+=cs*20

    # CV adjustment
    cv=res.ipid_analysis.get("cv",0)
    if cv>3.0 and pat not in ("random","interleaved_multi"):
        s_p+=15; s_m=max(0,s_m-10)
    elif cv>1.5 and pat!="random":
        s_m+=8

    # TTL
    tp=res.ttl_analysis.get("pattern","no_data")
    ttl_scores={"stable":(25,0,0),"near_stable":(15,0,0),
                "minor_variation":(5,15,0),"inconsistent":(0,30,0)}
    if tp in ttl_scores:
        a,b,c=ttl_scores[tp]; s1+=a; s_m+=b; s_p+=c
    if res.ttl_analysis.get("ttl_inconsistent"): s_m+=15; s1-=10

    # Size handling
    sp2=res.size_analysis.get("pattern","no_data")
    size_scores={"consistent":(15,0,0),"minor_variation":(0,10,0),"inconsistent_handling":(0,20,0)}
    if sp2 in size_scores:
        a,b,c=size_scores[sp2]; s1+=a; s_m+=b; s_p+=c

    # Window
    wp=res.win_analysis.get("pattern","no_tcp_data")
    if wp=="consistent": s1+=5
    elif wp=="inconsistent": s_m+=10

    res._score_single=max(0,min(100,s1))
    res._score_multi =max(0,min(100,s_m))
    res._score_protected=max(0,min(100,s_p))

    scores={"single_host":res._score_single,
            "multiple_devices":res._score_multi,
            "protected_or_firewalled":res._score_protected}
    best=max(scores,key=scores.get)
    total=sum(scores.values()) or 1
    conf=round((scores[best]/total)*100,1)
    res.device_type=best; res.confidence=max(40.0,conf)

    # Notes
    res.notes.append(f"IP ID pattern  : {pat}  →  {res.ipid_analysis.get('template_desc','')}")
    res.notes.append(f"Pattern signal : {res.ipid_analysis.get('signal','—')}")
    res.notes.append(f"TTL pattern    : {tp}")
    res.notes.append(f"Size handling  : {sp2}")
    if res.win_analysis: res.notes.append(f"TCP window     : {wp}")
    return res


# ═══════════════════════════════════════════════════════════════════════
#  SECTION 8 — XML REPORT GENERATOR
# ═══════════════════════════════════════════════════════════════════════

def _sub(parent, tag, text):
    el=ET.SubElement(parent,tag); el.text=str(text); return el

def generate_report(all_results, path):
    root=ET.Element("analysis")
    root.set("generated", datetime.now(timezone.utc).isoformat())
    root.set("tool","NetDetective"); root.set("version","2.0.0")

    for entry in all_results:
        t=ET.SubElement(root,"target")
        t.set("ip",entry["ip"]); t.set("status",entry.get("status","unknown"))

        if entry.get("probe_data"):
            pd = entry["probe_data"]
            t.set("protocol", pd.protocol or "unknown")
            if pd.protocol in PROTO_NEEDS_PORT and hasattr(pd,"active_port") and pd.active_port:
                t.set("port", str(pd.active_port))

        r=entry.get("result")
        if r is None:
            res=ET.SubElement(t,"result")
            _sub(res,"device_type",entry.get("status","no_response"))
            _sub(res,"confidence","0%")
            _sub(res,"notes",entry.get("error","no response"))
            continue

        bl=ET.SubElement(t,"baseline")
        _sub(bl,"ttl",str(r.baseline_ttl or "N/A"))
        _sub(bl,"ip_id",str(r.baseline_ipid or "N/A"))
        _sub(bl,"rtt_ms",str(r.baseline_rtt or "N/A"))

        tests=ET.SubElement(t,"tests")
        pi=r.ipid_analysis
        if pi:
            te=ET.SubElement(tests,"test"); te.set("type","ip_id_variation")
            _sub(te,"pattern",pi.get("pattern","n/a"))
            _sub(te,"template_desc",pi.get("template_desc","n/a"))
            _sub(te,"template_signal",pi.get("signal","n/a"))
            _sub(te,"mean_diff",str(pi.get("mean_diff","n/a")))
            _sub(te,"coeff_variation",str(pi.get("cv","n/a")))
            _sub(te,"large_jumps",str(pi.get("large_jumps",0)))
            _sub(te,"interleaved_score",str(pi.get("interleaved_score",0)))
            _sub(te,"cluster_score",str(pi.get("cluster_score",0)))
            seq=ET.SubElement(te,"id_sequence")
            seq.text=",".join(str(v) for v in (pi.get("ids") or [])[:20])

        ti=r.ttl_analysis
        if ti:
            te=ET.SubElement(tests,"test"); te.set("type","ttl_variation")
            _sub(te,"pattern",ti.get("pattern","n/a"))
            _sub(te,"unique_values",",".join(str(v) for v in ti.get("unique_values",[])))
            _sub(te,"range",str(ti.get("range",0)))

        si=r.size_analysis
        if si:
            te=ET.SubElement(tests,"test"); te.set("type","packet_size")
            _sub(te,"pattern",si.get("pattern","n/a"))
            _sub(te,"rate_variation",str(si.get("rate_variation",0)))
            _sub(te,"ttl_inconsistent",str(si.get("ttl_inconsistent",False)))

        sc=ET.SubElement(t,"scores")
        _sub(sc,"single_host",f"{r._score_single:.1f}")
        _sub(sc,"multiple_devices",f"{r._score_multi:.1f}")
        _sub(sc,"protected_or_firewalled",f"{r._score_protected:.1f}")

        res_el=ET.SubElement(t,"result")
        _sub(res_el,"device_type",r.device_type)
        _sub(res_el,"confidence",f"{r.confidence:.1f}%")
        n_el=ET.SubElement(res_el,"notes")
        for n in r.notes:
            ne=ET.SubElement(n_el,"note"); ne.text=n

    xml=minidom.parseString(ET.tostring(root,"unicode")).toprettyxml(indent="  ")
    with open(path,"w",encoding="utf-8") as f: f.write(xml)
    return path


# ═══════════════════════════════════════════════════════════════════════
#  SECTION 9 — TARGET PARSER
# ═══════════════════════════════════════════════════════════════════════

def parse_targets(raw: str) -> List[str]:
    import ipaddress
    results=[]
    if os.path.isfile(raw):
        with open(raw) as f:
            lines=[l.strip() for l in f if l.strip() and not l.startswith("#")]
        raw=",".join(lines)
    for part in raw.split(","):
        part=part.strip()
        if not part: continue
        try:
            net=ipaddress.ip_network(part,strict=False)
            if net.num_addresses==1:
                results.append(str(net.network_address))
            else:
                results.extend(str(ip) for ip in net.hosts())
        except ValueError:
            raise ValueError(
                f"  ✘  '{part}' is not a valid IPv4 address or CIDR.\n"
                f"     Valid examples: 192.168.1.1   10.0.0.0/24   172.16.0.1"
            )
    return results


# ═══════════════════════════════════════════════════════════════════════
#  SECTION 10 — WIZARD HELPERS  (ask settings with full validation)
# ═══════════════════════════════════════════════════════════════════════

def _ask_ipid_settings(ui: UI, cfg: Config, target_label: str):
    """Ask IP ID phase settings. Mutates cfg in-place."""
    ui.ask_header("IP ID VARIATION SETTINGS", target_label)

    mode_idx=ui.choice(
        "IP ID generation mode",
        [
            "auto         — test all 4 modes automatically",
            "sequential   — 200,201,202,203 … (strict increment)",
            "fixed        — 1337,1337,1337  … (same ID every packet)",
            "random       — 41023,7811,52039 … (no pattern)",
            "high-jump    — 2000,2800,3500  … (500-5000 step jumps)",
        ], default=0)
    modes_map=["auto","sequential","fixed","random","high-jump"]
    cfg.ipid_mode=modes_map[mode_idx]

    if cfg.ipid_mode=="sequential":
        ui.hint("Enter a number 0–65535, or press Enter for random start.")
        def _v_seq(raw):
            if not raw: return None
            return _validate_int(raw, 0, 65535, "IP ID start")
        cfg.ipid_start=ui.ask("  Starting IP ID (Enter=random)", default="",
                               validator=_v_seq,
                               hint_text="integer 0–65535  or  leave blank")

    elif cfg.ipid_mode=="fixed":
        def _v_fix(raw): return _validate_int(raw, 0, 65535, "fixed IP ID")
        cfg.ipid_fixed=ui.ask("  Fixed IP ID value", default="1337",
                               validator=_v_fix,
                               hint_text="integer 0–65535  e.g. 1337")

    def _v_cnt(raw): return _validate_int(raw, 1, 500, "probe count")
    cfg.probe_count=ui.ask("  Probes per IP ID mode", default="10",
                            validator=_v_cnt,
                            hint_text="integer 1–500  e.g. 10")


def _ask_ttl_settings(ui: UI, cfg: Config, target_label: str):
    """Ask TTL phase settings. Mutates cfg in-place."""
    ui.ask_header("TTL VARIATION SETTINGS", target_label)

    ttl_idx=ui.choice(
        "TTL values to test",
        [
            "Default   [64]",
            "Common    [64, 128, 255]",
            "Extended  [32, 64, 128, 200, 255]",
            "Custom    — enter your own comma-separated list",
        ], default=0)

    presets={0:[64], 1:[64,128,255], 2:[32,64,128,200,255]}
    if ttl_idx in presets:
        cfg.ttl_values=presets[ttl_idx]
    else:
        def _v_ttl(raw): return _validate_int_list(raw, 1, 255, "TTL values")
        cfg.ttl_values=ui.ask("  TTL values", default="64,128",
                               validator=_v_ttl,
                               hint_text="integers 1–255, comma-separated  e.g. 64,128,255")

    def _v_cnt(raw): return _validate_int(raw, 1, 500, "probe count")
    cfg.probe_count=ui.ask("  Probes per TTL value", default="10",
                            validator=_v_cnt,
                            hint_text="integer 1–500  e.g. 10")


def _ask_size_settings(ui: UI, cfg: Config, target_label: str):
    """Ask packet-size phase settings. Mutates cfg in-place."""
    ui.ask_header("PACKET SIZE VARIATION SETTINGS", target_label)

    sz_idx=ui.choice(
        "Packet sizes to test",
        [
            "Default    [64, 512, 1500]",
            "Tiny       [64, 128, 256]",
            "Standard   [512, 1024, 1500]",
            "Jumbo      [1500, 4096, 9000]",
            "Full range [64, 512, 1500, 4096, 9000]",
            "Custom     — enter your own list",
        ], default=0)

    presets={0:[64,512,1500], 1:[64,128,256], 2:[512,1024,1500],
             3:[1500,4096,9000], 4:[64,512,1500,4096,9000]}
    if sz_idx in presets:
        cfg.packet_sizes=presets[sz_idx]
    else:
        def _v_sz(raw): return _validate_int_list(raw, 28, 9200, "packet sizes")
        cfg.packet_sizes=ui.ask("  Packet sizes (bytes)", default="64,1500",
                                 validator=_v_sz,
                                 hint_text="integers 28–9200, comma-separated  e.g. 64,512,1500")

    def _v_cnt(raw): return _validate_int(raw, 1, 500, "probe count")
    cfg.probe_count=ui.ask("  Probes per packet size", default="10",
                            validator=_v_cnt,
                            hint_text="integer 1–500  e.g. 10")


# ═══════════════════════════════════════════════════════════════════════
#  SECTION 11 — GLOBAL SETTINGS WIZARD
# ═══════════════════════════════════════════════════════════════════════

def _validate_yn(r):
    v = r.strip().lower()
    if v in ("y","yes","n","no"): return v
    raise ValueError("  ✘  Enter y or n  (e.g. y  or  n)")

def _validate_src_port(raw: str) -> str:
    """Validate TCP source port value: 'random' or integer 1-65535."""
    raw = raw.strip().lower()
    if raw == "random":
        return "random"
    try:
        v = int(raw)
        if 1 <= v <= 65535:
            return str(v)
        raise ValueError(
            f"  ✘  Source port {v} out of range.\n"
            f"     Valid: 1–65535  or  random")
    except ValueError as e:
        if "✘" in str(e): raise
        raise ValueError(
            f"  ✘  '{raw}' is not a valid source port.\n"
            f"     Enter an integer 1–65535  or  the word  random")


def _v_proto_list_fn(all_protos):
    """Return a validator for protocol list input."""
    def _v(raw: str) -> List[str]:
        raw = raw.strip()
        if not raw:
            raise ValueError(
                "  ✘  No protocol entered.\n"
                "     Enter a number from the list above, e.g.  0  or  0,1  or  icmp,tcp"
            )
        result = []
        for part in raw.split(","):
            part = part.strip().lower()
            if not part: continue
            if re.fullmatch(r'\d+', part):
                idx = int(part)
                if idx >= len(all_protos):
                    raise ValueError(
                        f"  ✘  Index {idx} is out of range.\n"
                        f"     Valid indices: 0 – {len(all_protos)-1}")
                result.append(all_protos[idx])
            elif part in PROTO_MAP:
                result.append(part)
            else:
                raise ValueError(
                    f"  ✘  '{part}' is not a recognised protocol.\n"
                    f"     Use a number from the list above, or a name like:  icmp  tcp  udp  gre"
                )
        if not result:
            raise ValueError("  ✘  No valid protocols found in input.")
        return list(dict.fromkeys(result))
    return _v


def ask_global_settings(ui: UI, targets: list = None, args=None) -> Config:
    """
    Ask global settings in this order:
      1. Target IP(s)/subnet  (if not already provided)
      2. Protocol(s)
      3. Port + source port   (only if TCP/UDP/SCTP selected)
      4. Timing               (adapted: target-delay skipped for single target)
      5. Output
    """
    cfg = Config()
    _vf = lambda lo,hi,n: lambda r: _validate_float(r,lo,hi,n)
    _vi = lambda lo,hi,n: lambda r: _validate_int(r,lo,hi,n)

    # ── Determine target count for adaptive timing ────────────────────────
    # targets may be None here (asked later) — we set a flag after asking
    n_targets = len(targets) if targets else 0
    multi_target = n_targets > 1

    # ── 1. Protocol selection ─────────────────────────────────────────────
    ui.section("STEP 1 — PROTOCOL")
    ui.info("Select which network protocol(s) to use for probing.")
    ui.info("The tool tries each protocol in order until the target responds.")
    print()

    all_protos = list(PROTO_DESCRIPTIONS.keys())
    for i, p in enumerate(all_protos):
        print(f"    {_c(C.CYAN, f'[{i:>2}]')} {p:<10} {_c(C.DIM, PROTO_DESCRIPTIONS[p])}")
    print()

    cfg.protocols = ui.ask(
        "Protocol(s) to use",
        default="0,1",
        validator=_v_proto_list_fn(all_protos),
        hint_text="number(s) from above, comma-separated  e.g.  0  or  0,1  or  0,1,2"
    )
    ui.ok(f"Selected: {', '.join(cfg.protocols)}")

    # ── 2. Port settings (only when TCP/UDP/SCTP selected) ────────────────
    needs_port = [p for p in cfg.protocols if p in PROTO_NEEDS_PORT]
    if needs_port:
        ui.section(f"STEP 2 — PORTS  (for {', '.join(needs_port)})")

        pi = ui.choice(
            "Destination port(s) to probe",
            [
                "Default  80, 443, 22, 8080",
                "Top 5    80, 443, 22, 25, 8080",
                "Top 10   adds 21, 3306, 3389, 8443, 53",
                "Top 20   adds 110, 143, 993, 995, 587…",
                "Custom   — type your own",
            ], default=0)
        if pi == 0:   cfg.ports = [80,443,22,8080]
        elif pi < 4:  cfg.ports = TOP_PORTS[[5,10,20][pi-1]]
        else:
            cfg.ports = ui.ask(
                "  Destination port(s)", default="80,443",
                validator=lambda r: _validate_int_list(r,1,65535,"destination ports"),
                hint_text="e.g.  80,443,8080  or range  8000-8100"
            )

        if "tcp" in cfg.protocols or "sctp" in cfg.protocols:
            print()
            ui.info("TCP source port — a random port is chosen per SYN by default.")
            ui.info("Random source ports look more like real traffic and avoid easy filtering.")
            sp = ui.choice(
                "TCP source port mode",
                [
                    "random  — new random 1024-65535 per SYN  (recommended)",
                    "fixed   — enter a specific source port number",
                ], default=0)
            if sp == 0:
                cfg.tcp_src_port = "random"
                ui.ok("Source port: random per SYN")
            else:
                cfg.tcp_src_port = ui.ask(
                    "  Fixed source port", default="12345",
                    validator=_validate_src_port,
                    hint_text="integer 1–65535"
                )
                ui.ok(f"Source port: {cfg.tcp_src_port}")
    else:
        ui.section("STEP 2 — PORTS")
        ui.info("No port-based protocols selected — skipping port settings.")

    # ── 3. Timing settings ────────────────────────────────────────────────
    ui.section("STEP 3 — TIMING")
    ui.info("These control how the tool sends packets and waits for replies.")
    print()

    # Timeout — always needed
    print(f"  {_c(C.BOLD+C.WHITE, 'Probe timeout')}")
    print(_c(C.DIM,
        "  How long to wait for a reply to each packet before giving up.\n"
        "  Increase if the target is far away or behind a slow firewall.\n"
        "  Range: 0.5s (fast LAN) – 10s (slow WAN/satellite)"))
    cfg.timeout = ui.ask(
        "  Timeout per probe", default="2.0",
        validator=_vf(0.1, 60, "timeout"),
        hint_text="seconds  e.g. 2.0"
    )
    print()

    # Retries — always needed
    print(f"  {_c(C.BOLD+C.WHITE, 'Retries')}")
    print(_c(C.DIM,
        "  How many times to re-send a packet if no reply arrives.\n"
        "  0 = send once and move on (fastest, misses intermittent drops).\n"
        "  2 = retry twice (good balance — catches packet loss, not too slow).\n"
        "  Use 0 for stable LANs, 3+ for lossy or congested networks."))
    cfg.retries = ui.ask(
        "  Retries per probe", default="2",
        validator=_vi(0, 10, "retries"),
        hint_text="integer  e.g. 2"
    )
    print()

    # Packet delay — always needed
    print(f"  {_c(C.BOLD+C.WHITE, 'Delay between packets')}")
    print(_c(C.DIM,
        "  Pause between sending consecutive packets to the same target.\n"
        "  0.1s = 10 packets/sec (safe for most targets).\n"
        "  Increase to 0.5s+ to avoid rate-limiting or IDS detection.\n"
        "  Decrease to 0.01s only on trusted fast LANs."))
    cfg.delay = ui.ask(
        "  Delay between packets", default="0.1",
        validator=_vf(0, 10, "packet delay"),
        hint_text="seconds  e.g. 0.1"
    )
    print()

    # Target delay — only relevant for multiple targets
    if multi_target or n_targets == 0:
        print(f"  {_c(C.BOLD+C.WHITE, 'Delay between targets')}")
        print(_c(C.DIM,
            "  Pause before moving to the next IP address in your list.\n"
            "  Gives the network time to recover between scans.\n"
            "  0.5s is usually enough; use 2s+ for stealthy scanning.\n"
            "  Not applicable when scanning a single target."))
        cfg.target_delay = ui.ask(
            "  Delay between targets", default="0.5",
            validator=_vf(0, 60, "target delay"),
            hint_text="seconds  e.g. 0.5"
        )
        print()
    else:
        # Single target — target_delay is irrelevant, keep default silently
        cfg.target_delay = 0.0
        ui.info("Single target detected — delay between targets: N/A")
        print()

    # Probe count — always needed
    print(f"  {_c(C.BOLD+C.WHITE, 'Probes per test phase')}")
    print(_c(C.DIM,
        "  How many packets to send in each test phase (IP ID, TTL, size).\n"
        "  More probes = more reliable pattern detection, but slower.\n"
        "  Minimum recommended: 8 probes (enough for pattern analysis).\n"
        "  Single target: 10–20 is usually sufficient.\n"
        "  Subnet with many IPs: keep lower (5–10) to finish in reasonable time."))
    default_probes = "10" if not multi_target else "8"
    cfg.probe_count = ui.ask(
        "  Probes per phase", default=default_probes,
        validator=_vi(3, 500, "probe count"),
        hint_text="integer  e.g. 10"
    )

    # ── 4. Output settings ────────────────────────────────────────────────
    ui.section("STEP 4 — OUTPUT")

    cfg.output_file = ui.ask(
        "XML report filename", default="report.xml",
        validator=_validate_filename,
        hint_text="e.g. report.xml  or  scan_results.xml"
    )

    raw = ui.ask(
        "Verbose output? (y/n)", default="n",
        validator=_validate_yn,
        hint_text="y = show every probe line in real-time,  n = show only summaries"
    )
    cfg.verbose = raw in ("y", "yes")
    return cfg


# ═══════════════════════════════════════════════════════════════════════
#  SECTION 12 — COMMON vs PER-HOST SETTINGS DECISION
# ═══════════════════════════════════════════════════════════════════════

def ask_phase_settings_strategy(ui: UI, cfg: Config) -> Tuple[bool, Dict]:
    """
    Ask: apply same IP ID / TTL / size settings to ALL hosts,
    or configure each host individually?

    Returns (common_mode: bool, common_settings: dict).
    common_settings has keys: ipid_mode, ipid_start, ipid_fixed,
                               ttl_values, packet_sizes, probe_count.
    """
    ui.section("PHASE SETTINGS STRATEGY")
    idx=ui.choice(
        "How do you want to configure IP ID / TTL / Packet Size phases?",
        [
            "Per-host  — ask me for settings before each phase on each target",
            "Common    — set one shared config now, apply to ALL hosts automatically",
        ], default=0)

    if idx==0:
        return False, {}

    # Common settings wizard
    ui.section("COMMON PHASE SETTINGS  (will apply to every host)")
    tmp=copy.deepcopy(cfg)
    _ask_ipid_settings(ui, tmp, "ALL HOSTS")
    _ask_ttl_settings(ui, tmp, "ALL HOSTS")
    _ask_size_settings(ui, tmp, "ALL HOSTS")

    common={
        "ipid_mode":    tmp.ipid_mode,
        "ipid_start":   tmp.ipid_start,
        "ipid_fixed":   tmp.ipid_fixed,
        "ttl_values":   tmp.ttl_values,
        "packet_sizes": tmp.packet_sizes,
        "probe_count":  tmp.probe_count,
    }
    ui.ok("Common phase settings saved. Will apply to all hosts.")
    return True, common


def _apply_common(cfg: Config, common: Dict):
    cfg.ipid_mode   =common["ipid_mode"]
    cfg.ipid_start  =common["ipid_start"]
    cfg.ipid_fixed  =common["ipid_fixed"]
    cfg.ttl_values  =common["ttl_values"]
    cfg.packet_sizes=common["packet_sizes"]
    cfg.probe_count =common["probe_count"]



# ═══════════════════════════════════════════════════════════════════════
#  SECTION 12b — PCAP FILE ANALYSER
# ═══════════════════════════════════════════════════════════════════════
#
# Reads a Wireshark/tcpdump PCAP or PCAPNG file.
# Filters packets by destination IP or subnet.
# Runs all IP-layer, TCP-option, ISN, IP-ID, and TTL analyses passively.
# Produces the same XML report as the live-probe mode.

import ipaddress as _ipmod


def _ip_in_filter(ip_str: str, filt_nets) -> bool:
    """Return True if ip_str is within any of the filter networks."""
    try:
        addr = _ipmod.ip_address(ip_str)
        return any(addr in net for net in filt_nets)
    except Exception:
        return False


def _validate_pcap_path(raw: str) -> str:
    raw = raw.strip()
    if not raw:
        raise ValueError("  ✘  File path cannot be empty.")
    illegal = re.findall(r'[<>"|?*\x00-\x1f]', raw)
    if illegal:
        raise ValueError(
            f"  ✘  Illegal character(s) in path: {illegal}\n"
            f"     Use a plain file path, e.g. /home/user/capture.pcap"
        )
    if not os.path.isfile(raw):
        raise ValueError(
            f"  ✘  File not found: {raw}\n"
            f"     Enter the full path to an existing .pcap or .pcapng file."
        )
    return raw


def _validate_ip_filter(raw: str) -> list:
    """Validate and parse a comma-separated list of IPs or CIDRs."""
    raw = raw.strip()
    if not raw:
        raise ValueError(
            "  ✘  Enter at least one IP address or CIDR subnet.\n"
            "     Examples: 192.168.1.1   or   10.0.0.0/24   or   10.0.0.1,10.0.0.2"
        )
    illegal = re.findall(r'[^0-9a-fA-F.:,/\s]', raw)
    if illegal:
        raise ValueError(
            f"  ✘  Illegal character(s) {set(illegal)} in IP filter.\n"
            f"     Only use: digits, dots, colons, slashes, commas.\n"
            f"     Example: 10.0.0.1,192.168.0.0/24"
        )
    nets = []
    for part in raw.split(","):
        part = part.strip()
        if not part:
            continue
        try:
            nets.append(_ipmod.ip_network(part, strict=False))
        except ValueError:
            raise ValueError(
                f"  ✘  '{part}' is not a valid IP address or CIDR.\n"
                f"     Examples: 192.168.1.1   10.0.0.0/24"
            )
    return nets


class PcapRecord:
    """Lightweight packet record extracted from a PCAP packet."""
    __slots__ = ("src_ip","dst_ip","ttl","ip_id","df","mf","tos","ihl",
                 "frag_offset","proto","checksum","ip_flags_raw",
                 "tcp_sport","tcp_dport","tcp_flags","tcp_window",
                 "tcp_seq","tcp_ack","tcp_opt_order","tcp_opt_str",
                 "tcp_mss","tcp_wscale","tcp_ts_val","ja4ts","pkt_len",
                 "timestamp")
    def __init__(self):
        for s in self.__slots__:
            setattr(self, s, None)


def _extract_pcap_record(pkt) -> "PcapRecord | None":
    """Extract fields from a single Scapy packet."""
    try:
        from scapy.layers.inet import IP, TCP, UDP
    except Exception:
        return None

    if not pkt.haslayer(IP):
        return None

    r = PcapRecord()
    ip = pkt[IP]
    r.src_ip = ip.src
    r.dst_ip = ip.dst
    r.ttl    = ip.ttl
    r.ip_id  = ip.id
    r.tos    = ip.tos
    r.ihl    = ip.ihl
    r.proto  = ip.proto
    r.pkt_len= len(pkt)

    try:
        r.timestamp = float(pkt.time)
    except Exception:
        r.timestamp = 0.0

    # Flags
    try:
        flags_int = int(ip.flags)
        r.df = bool(flags_int & 0x2)
        r.mf = bool(flags_int & 0x1)
        r.ip_flags_raw = flags_int
    except Exception:
        r.df = False; r.mf = False; r.ip_flags_raw = 0

    r.frag_offset = ip.frag
    try:
        r.checksum = ip.chksum
    except Exception:
        r.checksum = None

    # TCP
    if pkt.haslayer(TCP):
        tcp = pkt[TCP]
        r.tcp_sport  = tcp.sport
        r.tcp_dport  = tcp.dport
        r.tcp_flags  = str(tcp.flags)
        r.tcp_window = tcp.window
        r.tcp_seq    = tcp.seq
        r.tcp_ack    = tcp.ack
        try:
            (r.tcp_opt_order, r.tcp_opt_str,
             r.tcp_mss, r.tcp_wscale, r.tcp_ts_val) = _parse_tcp_options(tcp.options)
            r.ja4ts = _build_ja4ts(tcp.window, r.tcp_opt_order, r.tcp_mss, r.tcp_wscale)
        except Exception:
            r.tcp_opt_order = (); r.tcp_opt_str = ""; r.ja4ts = ""

    return r


class PcapIPGroup:
    """All packets from/to a single destination IP address."""
    def __init__(self, ip: str):
        self.ip       = ip
        self.records:  list = []      # list[PcapRecord]

    # convenience builders for analysis functions
    def make_probe_responses(self) -> list:
        """
        Build synthetic ProbeResponse objects from PcapRecords so that the
        existing analysis engine (analyse(), analyse_tcp_options(), etc.) works
        without modification.
        """
        out = []
        for rec in self.records:
            if rec.ttl is None:
                continue
            r = ProbeResponse(
                sent_ipid   = 0,
                sent_ttl    = 0,
                sent_size   = rec.pkt_len or 0,
                resp_ipid   = rec.ip_id,
                resp_ttl    = rec.ttl,
                resp_win    = rec.tcp_window,
                rtt_ms      = None,
                responded   = True,
                probe_type  = "pcap",
                port        = rec.tcp_dport,
                tcp_opt_order = rec.tcp_opt_order or (),
                tcp_opt_str   = rec.tcp_opt_str or "",
                tcp_mss       = rec.tcp_mss,
                tcp_wscale    = rec.tcp_wscale,
                tcp_ts_val    = rec.tcp_ts_val,
                tcp_df        = rec.df or False,
                tcp_isn       = rec.tcp_seq,
                ja4ts         = rec.ja4ts or "",
            )
            # Attach raw IP for deep analyse_ip_layer_fields()
            r._raw_ip = type("FakeIP", (), {
                "ttl":   rec.ttl,
                "id":    rec.ip_id,
                "flags": rec.ip_flags_raw or 0,
                "tos":   rec.tos or 0,
                "ihl":   rec.ihl or 5,
                "proto": rec.proto or 0,
                "chksum": rec.checksum,
                "frag":  rec.frag_offset or 0,
            })()
            out.append(r)
        return out


def analyse_pcap(pcap_path: str, filter_nets: list, ui: "UI",
                 filter_mode: str = "either") -> list:
    """
    Load a PCAP file, filter packets, group by target IP, run analysis.

    filter_mode controls which IP field is checked against filter_nets:
      "src"    — match packets whose SOURCE IP is in filter (responses FROM target)
      "dst"    — match packets whose DESTINATION IP is in filter (probes TO target)
      "either" — match if EITHER src OR dst is in filter (recommended default)

    In a typical capture:
      • Probes sent  TO the target   → src=your_machine,  dst=target
      • Responses FROM the target    → src=target,         dst=your_machine
    Using "either" captures BOTH directions and gives the richest data.

    Returns same format as main() live-probe results:
      [{"ip":..., "status":..., "probe_data":..., "result":...}, ...]
    """
    if not SCAPY_OK:
        ui.err("Scapy not installed — cannot read PCAP files.")
        return []

    try:
        from scapy.utils import rdpcap
    except ImportError:
        ui.err("Scapy rdpcap not available.")
        return []

    ui.step(f"Loading PCAP: {pcap_path}")
    try:
        packets = rdpcap(pcap_path)
    except Exception as e:
        ui.err(f"Failed to read PCAP: {e}")
        return []

    ui.info(f"Loaded {len(packets)} packets from {os.path.basename(pcap_path)}")

    # ── Packet grouping — direction-aware ──────────────────────────────────
    # filter_mode controls how filter_nets is applied:
    #   "src"    → match only packets where src_ip is in filter
    #              Use when you want RESPONSES from the target only
    #   "dst"    → match only packets where dst_ip is in filter
    #              Use when you want PROBES sent to the target only
    #   "either" → match if src OR dst is in filter (default, captures both)
    #              Gives the richest dataset for analysis
    #
    # Key: always group under the TARGET IP (the one in the filter), not
    # necessarily dst — so response packets (src=target) still get grouped
    # under the target.

    mode = filter_mode if filter_mode in ("src","dst","either") else "either"
    ui.info(f"Filter mode: {mode.upper()}  — "
            + {"src":   "matching packets whose SOURCE IP is in filter",
               "dst":   "matching packets whose DESTINATION IP is in filter",
               "either":"matching packets where EITHER src OR dst is in filter",
               }[mode])

    groups: dict = {}
    skipped = 0
    total_matched = 0
    # per-IP direction counters for diagnostics
    dir_counts: dict = {}   # ip -> {"as_src":0, "as_dst":0}

    for pkt in packets:
        rec = _extract_pcap_record(pkt)
        if rec is None:
            skipped += 1
            continue

        target_ip = None

        if not filter_nets:
            # No filter: group all IPv4 packets by dst_ip
            target_ip = rec.dst_ip
        elif mode == "src":
            # Only match when target IP appears as SOURCE (responses from target)
            if rec.src_ip and _ip_in_filter(rec.src_ip, filter_nets):
                target_ip = rec.src_ip
        elif mode == "dst":
            # Only match when target IP appears as DESTINATION (probes to target)
            if rec.dst_ip and _ip_in_filter(rec.dst_ip, filter_nets):
                target_ip = rec.dst_ip
        else:
            # "either": match whichever direction puts the target IP in filter
            # Prefer dst match (most common: probe direction), fallback to src
            if rec.dst_ip and _ip_in_filter(rec.dst_ip, filter_nets):
                target_ip = rec.dst_ip
            elif rec.src_ip and _ip_in_filter(rec.src_ip, filter_nets):
                target_ip = rec.src_ip

        if not target_ip:
            skipped += 1
            continue

        # Track direction counts per target IP
        if target_ip not in dir_counts:
            dir_counts[target_ip] = {"as_src": 0, "as_dst": 0}
        if rec.src_ip == target_ip:
            dir_counts[target_ip]["as_src"] += 1
        else:
            dir_counts[target_ip]["as_dst"] += 1

        if target_ip not in groups:
            groups[target_ip] = PcapIPGroup(target_ip)
        groups[target_ip].records.append(rec)
        total_matched += 1

    # ── Post-match diagnostics ─────────────────────────────────────────────
    ui.info(
        f"Matched {total_matched} packets across "
        f"{len(groups)} target IP(s)  (skipped {skipped} non-matching)"
    )

    for tip, dc in dir_counts.items():
        ui.dim(
            f"  {tip}: {dc['as_src']} packets as SOURCE (responses from target)  +  "
            f"{dc['as_dst']} packets as DESTINATION (probes to target)"
        )

    if not groups:
        mode_hint = {
            "src":    "Try mode EITHER or DST — your target IP may appear as dst in probes.",
            "dst":    "Try mode EITHER or SRC — your target IP may appear as src in responses.",
            "either": "Both src and dst were checked. Verify the IP is in the capture.",
        }[mode]
        ui.warn(
            "No packets matched the IP filter.\n"
            f"  Filter mode used: {mode.upper()}\n"
            f"  Hint: {mode_hint}\n"
            "  Tips:\n"
            "    • Verify IPs: Wireshark → Statistics → Endpoints (IPv4 tab)\n"
            "    • Try a broader subnet, e.g. 10.0.0.0/8 instead of 10.0.0.5\n"
            "    • Confirm the capture contains IPv4 traffic (not IPv6-only)\n"
            "    • For one-sided captures: choose SRC (responses) or DST (requests)"
        )
        return []

    results = []
    cfg     = Config()          # default config for analysis engine

    for ip, group in groups.items():
        ui.target_header(ip, list(groups.keys()).index(ip)+1, len(groups))
        ui.info(f"Packets: {len(group.records)}")

        if len(group.records) < 3:
            ui.warn(f"Too few packets ({len(group.records)}) for reliable analysis")
            results.append({"ip":ip,"status":"insufficient_data","result":None})
            continue

        # Build synthetic ProbeData
        probes   = group.make_probe_responses()
        data     = ProbeData(ip)
        data.protocol = "pcap"
        # Assign all probes to baseline for the analysis engine
        data.baseline       = probes
        data.ipid_variation = probes  # reuse — analyse_ipid uses all
        data.ttl_variation  = probes
        data.size_variation = []

        # Run all analysis layers
        ui.phase_sep("IP LAYER FIELD ANALYSIS", ip)
        ip_layer = analyse_ip_layer_fields(probes)
        for note in ip_layer["notes"]:
            ui.dim(f"  {note}")

        ui.phase_sep("TCP FINGERPRINT ANALYSIS", ip)
        tcp_opts = analyse_tcp_options(probes)
        for note in tcp_opts["notes"]:
            ui.dim(f"  {note}")

        ui.phase_sep("TCP CLOCK SKEW ANALYSIS", ip)
        clock_sk = analyse_tcp_timestamp_clock_skew(probes)
        for note in clock_sk["notes"]:
            ui.dim(f"  {note}")

        ui.phase_sep("IP ID PATTERN + CLASSIFICATION", ip)
        result = analyse(ip, data)

        # Merge extra signals into score
        if ip_layer["multi_signal"]:
            result._score_multi     = min(100, result._score_multi + 25)
            result._score_single    = max(0,   result._score_single - 15)
            result.notes.extend(ip_layer["notes"])
        if tcp_opts.get("multi_signal"):
            result._score_multi     = min(100, result._score_multi + 20)
            result._score_single    = max(0,   result._score_single - 10)
            result.notes.extend(tcp_opts["notes"])
        if clock_sk.get("multi_signal"):
            result._score_multi     = min(100, result._score_multi + 20)
            result.notes.extend(clock_sk["notes"])

        # Re-classify after score updates
        scores = {
            "single_host":             result._score_single,
            "multiple_devices":        result._score_multi,
            "protected_or_firewalled": result._score_protected,
        }
        best  = max(scores, key=scores.get)
        total = sum(scores.values()) or 1
        result.device_type = best
        result.confidence  = max(40.0, round((scores[best]/total)*100, 1))

        ui.result_box(ip, result)
        results.append({
            "ip":         ip,
            "status":     "analyzed",
            "probe_data": data,
            "result":     result,
            "ip_layer":   ip_layer,
            "tcp_opts":   tcp_opts,
            "clock_skew": clock_sk,
        })

    return results


def ask_pcap_mode(ui: "UI", args=None) -> list:
    """
    PCAP mode wizard:
      1. Ask for PCAP file path
      2. Ask for destination IP / subnet filter
      3. Run analysis
      4. Generate XML report
    """
    ui.section("PCAP ANALYSIS MODE")
    ui.info("Analyse an existing Wireshark / tcpdump capture file.")
    ui.info("No packets are sent — fully passive analysis.")
    print()

    # File path
    pcap_path = ui.ask(
        "PCAP file path",
        default="",
        validator=_validate_pcap_path,
        hint_text="full path to .pcap or .pcapng file  e.g. /home/user/capture.pcap"
    )

    # ── IP / subnet filter ────────────────────────────────────────────────
    print()
    ui.info("You will now specify which IP address(es) or subnet to analyse.")
    ui.info("In a packet capture, your target IP can appear as:")
    ui.dim("  SOURCE      — in response packets sent FROM the target (e.g. SYN-ACK)")
    ui.dim("  DESTINATION — in probe packets sent TO the target    (e.g. SYN, ICMP)")
    ui.dim("  EITHER      — match both directions (recommended)")
    print()

    filter_nets = ui.ask(
        "Target IP(s) or subnet to filter",
        default="",
        validator=_validate_ip_filter,
        hint_text="IP or CIDR, comma-separated  e.g. 192.168.1.1  or  10.0.0.0/24"
    )

    # ── Filter direction ───────────────────────────────────────────────────
    dir_choice = ui.choice(
        "Which IP field should be matched against your filter?",
        [
            "EITHER — match packets where src OR dst is in filter  "
            "(recommended: captures both probes and responses)",
            "DST only — match packets where DESTINATION IP is in filter  "
            "(probes sent TO target; use when capture is one-sided outbound)",
            "SRC only — match packets where SOURCE IP is in filter  "
            "(responses FROM target; use when capture is one-sided inbound)",
        ],
        default=0
    )
    filter_mode = ["either", "dst", "src"][dir_choice]

    # Show what this means concretely
    ui.info(
        f"Filter mode: {filter_mode.upper()}  → "
        + {
            "either": "any packet involving " + str([str(n) for n in filter_nets]),
            "dst":    "packets sent TO " + str([str(n) for n in filter_nets]),
            "src":    "packets sent FROM " + str([str(n) for n in filter_nets]),
        }[filter_mode]
    )

    # ── Output file ────────────────────────────────────────────────────────
    output_file = ui.ask(
        "XML report filename",
        default="pcap_report.xml",
        validator=_validate_filename,
        hint_text="e.g. pcap_report.xml"
    )

    # ── Run ────────────────────────────────────────────────────────────────
    results = analyse_pcap(pcap_path, filter_nets, ui, filter_mode=filter_mode)

    if not results:
        ui.warn("No results to report.")
        return []

    ui.step("Generating XML report...")
    path = generate_report(results, output_file)
    ui.ok(f"Report saved: {path}")
    ui.summary(results)
    return results


# ═══════════════════════════════════════════════════════════════════════
#  AUTO-INSTALL REQUIREMENTS
# ═══════════════════════════════════════════════════════════════════════

def _ask_targets_interactive(ui) -> list:
    """
    Interactively ask the user for target IPs/CIDRs/file path.
    Validates inline — loops until valid input is entered.
    Returns a flat list of IP address strings.
    """
    ui.section("TARGET SPECIFICATION")
    ui.info("Enter one or more targets to probe.")
    ui.info("Supported formats:")
    ui.dim("  Single IP    : 192.168.1.1")
    ui.dim("  CIDR subnet  : 10.0.0.0/24")
    ui.dim("  Comma list   : 10.0.0.1,10.0.0.2,10.0.0.3")
    ui.dim("  Range (CIDR) : 192.168.1.0/28")
    ui.dim("  File path    : targets.txt  (one entry per line)")
    print()

    def _v_targets(raw: str) -> list:
        raw = raw.strip()
        if not raw:
            raise ValueError(
                "  \u2718  No targets entered.\n"
                "     Enter at least one IP address, CIDR, or file path."
            )
        illegal = re.findall(r'[;@#$%^&*()+=\[\]{}|\\<>?!]', raw)
        if illegal:
            chars = "".join(sorted(set(illegal)))
            raise ValueError(
                "  \u2718  Illegal character(s) '" + chars + "' found.\n"
                "     Valid: digits, dots, colons, slashes, commas, hyphens.\n"
                "     Example: 192.168.1.1  or  10.0.0.0/24  or  10.0.0.1,10.0.0.2"
            )
        try:
            return parse_targets(raw)
        except ValueError:
            raise

    targets = ui.ask(
        "Target(s)",
        default="",
        validator=_v_targets,
        hint_text="IP, CIDR, comma-separated, or file path"
    )

    shuffle_raw = ui.ask(
        "Shuffle target order? (y/n)",
        default="y",
        validator=_validate_yn,
        hint_text="y = randomise scan order (recommended),  n = keep input order"
    )
    if shuffle_raw in ("y", "yes"):
        import random as _r
        _r.shuffle(targets)
        ui.info(f"Shuffled. Processing {len(targets)} target(s).")
    else:
        ui.info(f"Processing {len(targets)} target(s) in input order.")
    return targets


def _ensure_requirements(ui):
    """Auto-install missing packages before anything else runs."""
    import importlib, subprocess

    REQUIRED = [
        ("scapy",    "scapy>=2.5.0"),
        ("colorama", "colorama>=0.4.6"),
    ]
    missing = []
    for import_name, pip_spec in REQUIRED:
        try:
            importlib.import_module(import_name)
        except ImportError:
            missing.append((import_name, pip_spec))

    if not missing:
        return

    print()
    ui.warn(f"Missing package(s): {', '.join(m[0] for m in missing)}")
    print()
    for import_name, pip_spec in missing:
        ui.step(f"Installing {pip_spec} ...")
        installed = False
        for cmd in [
            [sys.executable,"-m","pip","install",pip_spec,"--break-system-packages","--quiet"],
            [sys.executable,"-m","pip","install",pip_spec,"--quiet"],
        ]:
            try:
                r = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
                if r.returncode == 0:
                    ui.ok(f"Installed {pip_spec}")
                    installed = True
                    break
            except Exception:
                continue
        if not installed:
            ui.warn(f"Auto-install failed. Run manually: pip install {pip_spec}")

    # Reload scapy
    global SCAPY_OK
    try:
        import importlib as _il; _il.invalidate_caches()
        from scapy.config import conf as _c; _c.verb=0
        from scapy.layers.inet import IP,ICMP,TCP
        SCAPY_OK = True
        ui.ok("Scapy loaded.")
    except Exception as e:
        ui.warn(f"Scapy unavailable: {e}"); SCAPY_OK = False
    print()


# ═══════════════════════════════════════════════════════════════════════
#  SECTION 13 — PRIVILEGE CHECK
# ═══════════════════════════════════════════════════════════════════════

def check_root() -> bool:
    if os.name=="nt":
        try:
            import ctypes; return ctypes.windll.shell32.IsUserAnAdmin()!=0
        except: return False
    return os.geteuid()==0


# ═══════════════════════════════════════════════════════════════════════
#  SECTION 14 — MAIN
# ═══════════════════════════════════════════════════════════════════════

def main():
    ui = UI()
    ui.banner()

    # ── Step 0: Auto-install requirements ────────────────────────────────
    _ensure_requirements(ui)

    if not check_root():
        ui.err(
            "Root/administrator privileges are required for raw socket operations.\n"
            "Please run with:  sudo python net_detective.py"
        )
        sys.exit(1)

    if not SCAPY_OK:
        ui.err(
            "Scapy failed to load.\n"
            "Please run:  pip install scapy --break-system-packages"
        )
        sys.exit(1)

    # ── Step 1: Mode selection — fully interactive, no CLI flags needed ───
    ui.section("SELECT ANALYSIS MODE")
    mode = ui.choice(
        "How do you want to analyse targets?",
        [
            "Live probe  — send custom packets to target IP(s) and analyse responses",
            "PCAP file   — analyse an existing Wireshark / tcpdump capture (passive)",
        ],
        default=0
    )

    # ── PCAP mode ─────────────────────────────────────────────────────────
    if mode == 1:
        ask_pcap_mode(ui, None)
        return

    # ── LIVE PROBE mode ───────────────────────────────────────────────────
    # Step 2: Ask targets FIRST so timing settings can adapt to target count
    try:
        targets = _ask_targets_interactive(ui)
    except KeyboardInterrupt:
        ui.warn("\nAborted."); sys.exit(0)
    if not targets:
        ui.err("No valid targets found."); sys.exit(1)

    # Step 3: Global settings — passed targets so timing adapts
    cfg = ask_global_settings(ui, targets=targets)
    ui.show_config(cfg)

    # Step 4: Phase settings strategy (common for all / per-host)
    common_mode, common_settings = ask_phase_settings_strategy(ui, cfg)

    # ── 4. Per-IP loop ───────────────────────────────────────────────────
    base_cfg   = copy.deepcopy(cfg)
    engine     = ProbeEngine(cfg, ui)
    all_results = []

    for idx, target in enumerate(targets):
        ui.target_header(target, idx+1, len(targets))

        try:
            data=ProbeData(target)

            # Protocol negotiation — try each selected protocol in order
            ui.step(f"Negotiating protocol for {target}…")
            ui.dim(f"  Trying: {' → '.join(cfg.protocols)}")
            protocol=engine.negotiate(target)
            if protocol is None:
                ui.warn(f"No response from {target} on any configured protocol — skipping")
                all_results.append({"ip":target,"status":"no_response","result":None})
                continue

            data.protocol=protocol
            engine._last_protocol=protocol
            port_info = (f"  port={cfg.active_port}"
                         if cfg.active_port else "")
            ui.info(f"Protocol: {_c(C.GREEN,protocol.upper())}{port_info}  "
                    f"{_c(C.DIM,PROTO_DESCRIPTIONS.get(protocol,''))}")

            # Baseline (automatic, no user input)
            ui.phase_sep("BASELINE PROBES", target)
            ui.dim("Sending baseline sequential probes (TTL=64, size=64)…")
            engine.cfg.probe_count=base_cfg.probe_count
            data.baseline=engine.baseline(target, protocol)
            ui.phase_summary(data.baseline)

            if not any(r.responded for r in data.baseline):
                ui.warn(f"No baseline responses — aborting {target}")
                all_results.append({"ip":target,"status":"no_response","result":None})
                continue

            # ── PHASE 1: IP ID ────────────────────────────────────────────
            if common_mode:
                _apply_common(engine.cfg, common_settings)
                ui.ask_header("PHASE 1 — IP ID VARIATION (using common settings)", target)
                ui.info(f"Mode: {engine.cfg.ipid_mode}  "
                        f"Probes: {engine.cfg.probe_count}")
            else:
                _ask_ipid_settings(ui, engine.cfg, target)

            ui.run_header("IP ID VARIATION", target)
            data.ipid_variation=engine.phase_ipid(target, protocol)
            ui.phase_summary(data.ipid_variation)

            # ── PHASE 2: TTL ──────────────────────────────────────────────
            if common_mode:
                _apply_common(engine.cfg, common_settings)
                ui.ask_header("PHASE 2 — TTL VARIATION (using common settings)", target)
                ui.info(f"TTLs: {engine.cfg.ttl_values}  "
                        f"Probes/TTL: {engine.cfg.probe_count}")
            else:
                engine.cfg.probe_count=base_cfg.probe_count
                _ask_ttl_settings(ui, engine.cfg, target)

            ui.run_header("TTL VARIATION", target)
            data.ttl_variation=engine.phase_ttl(target, protocol)
            ui.phase_summary(data.ttl_variation)

            # ── PHASE 3: Packet size ──────────────────────────────────────
            if common_mode:
                _apply_common(engine.cfg, common_settings)
                ui.ask_header("PHASE 3 — PACKET SIZE (using common settings)", target)
                ui.info(f"Sizes: {engine.cfg.packet_sizes}  "
                        f"Probes/size: {engine.cfg.probe_count}")
            else:
                engine.cfg.probe_count=base_cfg.probe_count
                _ask_size_settings(ui, engine.cfg, target)

            ui.run_header("PACKET SIZE VARIATION", target)
            data.size_variation=engine.phase_size(target, protocol)
            ui.phase_summary(data.size_variation)

            # ── Analysis ──────────────────────────────────────────────────
            ui.phase_sep("ANALYSIS & CLASSIFICATION", target)
            result=analyse(target, data)
            ui.result_box(target, result)

            all_results.append({"ip":target,"status":"analyzed",
                                 "probe_data":data,"result":result})

        except KeyboardInterrupt:
            ui.warn("\nInterrupted."); break
        except Exception as e:
            ui.err(f"Error processing {target}: {e}")
            if cfg.verbose:
                import traceback; traceback.print_exc()
            all_results.append({"ip":target,"status":"error",
                                 "error":str(e),"result":None})

        if idx<len(targets)-1:
            time.sleep(cfg.target_delay)

    # ── 5. XML report ─────────────────────────────────────────────────────
    ui.step("Generating XML report…")
    path=generate_report(all_results, cfg.output_file)
    ui.ok(f"Report saved: {path}")
    ui.summary(all_results)


if __name__=="__main__":
    main()

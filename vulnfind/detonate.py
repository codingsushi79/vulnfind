"""`vulnfind detonate <file>`: analyse an unknown / suspected-malicious file and report
what it is and what it does.

This is a **defensive** malware-analysis aid for responders and researchers. It only ever
*observes and reports*:

  * Static triage (always on, never executes): file type, cryptographic hashes for
    threat-intel lookups, entropy (packing), printable strings, extracted indicators of
    compromise (URLs, IPs, domains, onion/crypto addresses), and capability signatures
    (persistence, process injection, anti-analysis, ransomware, credential theft, …)
    mapped to behaviour categories.
  * Dynamic behaviour (opt-in, `--run`): executes the sample inside a throwaway container
    with NO network, a read-only root filesystem, every capability dropped and a hard
    timeout, traces its syscalls, and reports the processes it spawned, files it wrote,
    network it tried to reach and persistence it attempted.

It does not, and cannot, produce malware: there is no code path that reconstructs,
repairs, deobfuscates-into-working-form, or weaponizes a sample (`safety.assert_report_only`
enforces this). Use it only on samples you are authorised to handle, on an isolated host.
"""

from __future__ import annotations

import hashlib
import math
import os
import re
from collections import Counter
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

from .models import Finding, ScanResult, Severity as S
from .progress import NULL, Progress
from . import safety
from .sandbox import Sandbox, SandboxUnavailable

MAX_STATIC_BYTES = 64 * 1024 * 1024  # don't slurp multi-GB files into memory for strings


def _F(rule: str, title: str, sev: S, desc: str, fix: str = "", extra: Optional[dict] = None,
       loc: str = "sample") -> Finding:
    return Finding(rule, title, sev, "behavior", loc, description=desc, fix=fix or None, extra=extra or {})


# --- file typing -----------------------------------------------------------------------

def file_type(data: bytes) -> str:
    if data[:4] == b"\x7fELF":
        return "ELF executable (Linux)"
    if data[:2] == b"MZ":
        return "PE executable (Windows)"
    if data[:4] in (b"\xfe\xed\xfa\xce", b"\xfe\xed\xfa\xcf", b"\xcf\xfa\xed\xfe", b"\xca\xfe\xba\xbe"):
        return "Mach-O executable (macOS)"
    if data[:4] == b"PK\x03\x04":
        return "ZIP / JAR / Office archive"
    if data[:2] == b"\x1f\x8b":
        return "gzip archive"
    if data[:3] == b"\x42\x5a\x68":
        return "bzip2 archive"
    head = data[:4096].lstrip()
    if head[:2] == b"#!":
        line = head.splitlines()[0].decode("latin-1", "replace")
        return f"script ({line.strip()})"
    if re.search(rb"\b(function|var|const|require|eval|process)\b", head) and b"\x00" not in data[:1024]:
        return "JavaScript / text script"
    if re.search(rb"\b(import|def |class |print\()", head) and b"\x00" not in data[:1024]:
        return "Python / text script"
    if b"\x00" not in data[:1024]:
        return "text / script"
    return "unknown binary"


def entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = Counter(data)
    n = len(data)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def hashes(data: bytes) -> Dict[str, str]:
    return {algo: hashlib.new(algo, data).hexdigest()
            for algo in ("md5", "sha1", "sha256")}


# --- strings & IOCs --------------------------------------------------------------------

def strings(data: bytes, minlen: int = 5) -> List[str]:
    out, cur = [], bytearray()
    for byte in data:
        if 32 <= byte < 127:
            cur.append(byte)
        else:
            if len(cur) >= minlen:
                out.append(cur.decode("ascii"))
            cur = bytearray()
    if len(cur) >= minlen:
        out.append(cur.decode("ascii"))
    # also pull UTF-16LE strings (common in PE files)
    try:
        wide = data.decode("utf-16-le", "ignore")
        out += [m.group(0) for m in re.finditer(r"[ -~]{%d,}" % minlen, wide)]
    except Exception:
        pass
    return out


_IOC = {
    "url": re.compile(r"\bhttps?://[^\s\"'<>|\\]{4,200}", re.I),
    "onion": re.compile(r"\b[a-z2-7]{16,56}\.onion\b", re.I),
    "ipv4": re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b"),
    "domain": re.compile(r"\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:com|net|org|io|ru|cn|xyz|top|info|biz|cc|su|pw|tk|onion)\b", re.I),
    "btc": re.compile(r"\b(?:bc1[a-z0-9]{20,60}|[13][a-km-zA-HJ-NP-Z1-9]{25,34})\b"),
    "xmr": re.compile(r"\b4[0-9AB][0-9a-zA-Z]{93}\b"),
    "email": re.compile(r"\b[\w.+-]+@[\w-]+\.[\w.-]+\b"),
}
_IOC_NOISE = re.compile(r"\b(?:example\.com|localhost|schemas\.|w3\.org|microsoft\.com/win|gnu\.org|openssl\.org|python\.org)\b", re.I)


def extract_iocs(text: str) -> Dict[str, List[str]]:
    found: Dict[str, List[str]] = {}
    for kind, rx in _IOC.items():
        seen = []
        for m in rx.finditer(text):
            v = m.group(0)
            if kind in ("url", "domain") and _IOC_NOISE.search(v):
                continue
            if kind == "ipv4" and v.startswith(("127.", "0.", "255.255")):
                continue
            if v not in seen:
                seen.append(v)
            if len(seen) >= 50:
                break
        if seen:
            found[kind] = seen
    return found


# --- capability signatures: what the sample is built to do -----------------------------
# (rule_id, severity, regex, behaviour title, ATT&CK-ish tactic, why it matters)
_CAPABILITIES: List[Tuple[str, S, str, str, str, str]] = [
    ("MAL-SHELL-PIPE", S.HIGH, r"(?:curl|wget)\s+[^\n|]{0,200}\|\s*(?:ba)?sh\b",
     "Downloads and pipes a remote script to a shell", "Execution",
     "Classic 'curl | sh' remote-code loader - fetches and runs attacker-controlled code."),
    ("MAL-REV-SHELL", S.CRITICAL, r"/dev/tcp/\d|socket\.socket\([^)]*SOCK_STREAM[^)]*\)[\s\S]{0,300}(?:dup2|/bin/sh)|nc\s+-e\b",
     "Reverse-shell construction", "Command and Control",
     "Builds an interactive reverse shell for remote control of the host."),
    ("MAL-PROC-INJECT", S.CRITICAL, r"VirtualAllocEx|WriteProcessMemory|CreateRemoteThread|NtMapViewOfSection|ptrace\s*\(\s*PTRACE_POKE",
     "Process injection primitives", "Defense Evasion",
     "Writes code into another process - used to hide execution and bypass defences."),
    ("MAL-PERSIST-CRON", S.HIGH, r"crontab\b|/etc/cron|/etc/systemd/system/|systemctl\s+enable|\.bashrc|/etc/rc\.local|LaunchAgents",
     "Persistence via cron / systemd / startup files", "Persistence",
     "Installs itself to survive reboots through scheduled jobs or startup hooks."),
    ("MAL-PERSIST-REGRUN", S.HIGH, r"(?:CurrentVersion\\Run|HKCU\\|HKLM\\|reg\s+add\b|Software\\Microsoft\\Windows\\CurrentVersion)",
     "Persistence via Windows Run registry keys", "Persistence",
     "Adds a registry autostart entry so it runs at every logon."),
    ("MAL-ANTI-ANALYSIS", S.MEDIUM, r"IsDebuggerPresent|CheckRemoteDebuggerPresent|ptrace\s*\(\s*PTRACE_TRACEME|/proc/self/status.{0,40}TracerPid|sandboxie|vmware|VirtualBox|QEMU",
     "Anti-analysis / sandbox-evasion checks", "Defense Evasion",
     "Detects debuggers or VMs to change behaviour when it thinks it is being watched."),
    ("MAL-RANSOM", S.CRITICAL, r"(?is)(?:AES|RSA|ChaCha20)[\s\S]{0,200}(?:encrypt)[\s\S]{0,400}(?:ransom|\.locked|\.encrypted|decrypt.{0,10}key|bitcoin|your files)",
     "File-encryption / ransomware behaviour", "Impact",
     "Encrypts files and references ransom/decryption - consistent with ransomware."),
    ("MAL-KEYLOG", S.HIGH, r"SetWindowsHookEx|GetAsyncKeyState|GetKeyboardState|/dev/input/event|pynput|keylog",
     "Keystroke-capture primitives", "Collection",
     "Hooks keyboard input - used to steal typed credentials."),
    ("MAL-CRED-THEFT", S.HIGH, r"(?i)(?:shadow\b|/etc/passwd|LSASS|mimikatz|\.aws/credentials|id_rsa|login\.keychain|wallet\.dat|cookies\.sqlite)",
     "Reads credential / secret stores", "Credential Access",
     "Targets password, key, cookie or wallet stores for theft."),
    ("MAL-OBFUSCATED-EXEC", S.HIGH, r"(?:base64\s+-d|FromBase64String|atob\()[\s\S]{0,80}(?:\|\s*(?:ba)?sh|eval|exec|IEX|Invoke-Expression)",
     "Executes base64-decoded / obfuscated code", "Defense Evasion",
     "Decodes a blob at runtime and executes it, hiding the real payload from inspection."),
    ("MAL-POWERSHELL-ENC", S.HIGH, r"powershell(?:\.exe)?\s+[^\n]*-(?:enc|encodedcommand|e)\b|-nop\b[^\n]*-w\s+hidden",
     "Hidden / encoded PowerShell execution", "Execution",
     "Runs PowerShell with an encoded, windowless command - a common malware launcher."),
    ("MAL-DISABLE-DEFENSE", S.HIGH, r"(?i)Set-MpPreference|DisableRealtimeMonitoring|ufw\s+disable|iptables\s+-F|systemctl\s+stop\s+(?:firewalld|clamav)|defender",
     "Attempts to disable security tooling", "Defense Evasion",
     "Turns off antivirus or firewall to operate unhindered."),
    ("MAL-WIPE", S.CRITICAL, r"(?i)rm\s+-rf\s+(?:/|/\*|\$HOME|~)|mkfs\.|dd\s+if=/dev/zero\s+of=/dev/|:\(\)\{\s*:\|:&\s*\};:",
     "Destructive / wiper command", "Impact",
     "Deletes or overwrites data wholesale, or forks a fork-bomb - destructive intent."),
]
_CAP_RE = [(rid, sev, re.compile(rx), title, tactic, why) for rid, sev, rx, title, tactic, why in _CAPABILITIES]


def static_findings(data: bytes, filename: str) -> Tuple[List[Finding], Dict[str, object]]:
    sample = data[:MAX_STATIC_BYTES]
    ftype = file_type(sample)
    ent = entropy(sample[: 1 << 20])
    h = hashes(data)
    text = "\n".join(strings(sample))
    iocs = extract_iocs(text)
    findings: List[Finding] = []

    info = {"file": os.path.basename(filename), "type": ftype, "size": len(data), "entropy": round(ent, 2),
            "sha256": h["sha256"], "md5": h["md5"], "sha1": h["sha1"], "iocs": iocs}

    findings.append(_F("MAL-INFO", f"{ftype} · {len(data):,} bytes · SHA-256 {h['sha256'][:16]}…", S.INFO,
                       f"File type: {ftype}\nSize: {len(data):,} bytes\nEntropy: {ent:.2f}/8.0\n"
                       f"MD5: {h['md5']}\nSHA-1: {h['sha1']}\nSHA-256: {h['sha256']}\n"
                       "Look the hashes up in VirusTotal / your threat-intel platform.",
                       extra={"hashes": h, "file_type": ftype}))

    if ent >= 7.2 and "archive" not in ftype and len(data) > 2048:
        findings.append(_F("MAL-PACKED", "High entropy - likely packed or encrypted", S.MEDIUM,
                           f"Entropy is {ent:.2f}/8.0, typical of a packed, encrypted or compressed payload. "
                           "The real logic is hidden until unpacked at runtime; dynamic analysis (--run) sees more.",
                           extra={"entropy": round(ent, 2)}))

    for rid, sev, rx, title, tactic, why in _CAP_RE:
        m = rx.search(text)
        if m:
            snippet = m.group(0)[:160].replace("\n", " ⏎ ")
            findings.append(_F(rid, f"{title}  [{tactic}]", sev, f"{why}\n\nmatched: {snippet}",
                               extra={"tactic": tactic, "signature": snippet}))

    ioc_count = sum(len(v) for v in iocs.values())
    if ioc_count:
        summary = ", ".join(f"{len(v)} {k}" for k, v in iocs.items())
        detail = "\n".join(f"  {k}: " + ", ".join(v[:15]) + (" …" if len(v) > 15 else "")
                           for k, v in iocs.items())
        findings.append(_F("MAL-IOC", f"{ioc_count} indicator(s) of compromise extracted ({summary})", S.LOW,
                           "Embedded indicators (block these at your perimeter and hunt for them in logs):\n" + detail,
                           extra={"iocs": iocs}))
    return findings, info


# --- dynamic behaviour (opt-in): run under strace in a no-network, read-only container --

_HARNESS_TAG = "vulnfind-harness:2"
# strace to trace syscalls; curl/wget so a script sample's phone-home attempt issues a real
# (sandbox-blocked) connect() we can observe; python3 for script samples. No daemon, no server.
_HARNESS_DOCKERFILE = (
    "FROM debian:stable-slim\n"
    "RUN apt-get update && apt-get install -y --no-install-recommends strace ca-certificates "
    "python3 curl wget && rm -rf /var/lib/apt/lists/*\n"
    "RUN useradd -m -u 1000 analyst\n"
    "WORKDIR /work\n"
)


def _ensure_harness(sb: Sandbox, progress: Progress) -> None:
    if sb.image_exists(_HARNESS_TAG):
        return
    import tempfile
    progress.stage("Building analysis harness image (first run only)")
    ctx = tempfile.mkdtemp(prefix="vulnfind-harness-")
    try:
        sb.build(ctx, _HARNESS_TAG, _HARNESS_DOCKERFILE, timeout=600)
    finally:
        import shutil
        shutil.rmtree(ctx, ignore_errors=True)
    sb._images.remove(_HARNESS_TAG) if _HARNESS_TAG in sb._images else None  # keep the cached harness
    progress.done("Harness ready")


def _run_cmd_for(ftype: str) -> List[str]:
    """How to launch the sample inside the container, by detected type.

    The sample is copied to /tmp/run/sample (an exec-allowed tmpfs) before launch, so
    every form references that path."""
    if "Python" in ftype or "python" in ftype:
        return ["python3", "/tmp/run/sample"]
    if "script" in ftype or "JavaScript" in ftype or "text" in ftype:
        return ["sh", "/tmp/run/sample"]
    return ["/tmp/run/sample"]  # native ELF / Mach-O etc.


def parse_strace(text: str) -> Dict[str, List[str]]:
    """Turn strace output into a behaviour summary. Pure function for unit tests."""
    execs, writes, conns, unlinks, chmods, ptrace = [], [], [], [], [], []
    for line in text.splitlines():
        line = line.strip()
        m = re.search(r'execve\("([^"]+)",\s*\[([^\]]*)\]', line)
        if m:
            args = re.findall(r'"([^"]*)"', m.group(2))
            execs.append((m.group(1) + " " + " ".join(args[1:])).strip())
            continue
        m = re.search(r'open(?:at)?\([^,]*,?\s*"([^"]+)".*?O_(?:WRONLY|RDWR|CREAT)', line)
        if m and not m.group(1).startswith(("/proc", "/sys", "/dev/null", "/dev/urandom", "/etc/ld")):
            writes.append(m.group(1))
            continue
        m = re.search(r'connect\(\d+(?:<[^>]*>)?,\s*\{sa_family=AF_INET6?,\s*(?:sin6?_port=htons\((\d+)\))?[^}]*?"([0-9a-fA-F:.]+)"', line)
        if m:
            conns.append(f"{m.group(2)}:{m.group(1) or '?'}")
            continue
        m = re.search(r'unlink(?:at)?\([^,"]*"?([^",)]+)', line)
        if "unlink" in line and m:
            unlinks.append(m.group(1))
            continue
        m = re.search(r'chmod\("([^"]+)",\s*0?(\d+)', line)
        if m:
            chmods.append(f"{m.group(1)} {m.group(2)}")
            continue
        if "ptrace(PTRACE_TRACEME" in line or "PTRACE_ATTACH" in line:
            ptrace.append(line[:120])

    def uniq(xs, n=30):
        seen = []
        for x in xs:
            if x not in seen:
                seen.append(x)
            if len(seen) >= n:
                break
        return seen
    return {"exec": uniq(execs), "write": uniq(writes), "connect": uniq(conns),
            "unlink": uniq(unlinks), "chmod": uniq(chmods), "ptrace": uniq(ptrace)}


_PERSIST_PATHS = ("/etc/cron", "crontab", "/etc/systemd", "/.bashrc", "/.profile",
                  "rc.local", "launchagents", "/etc/rc", "autostart", "/.config/autostart")
_SENSITIVE_READS = ("/etc/shadow", "/etc/passwd", "id_rsa", ".aws/credentials")


def dynamic_findings(behaviour: Dict[str, List[str]]) -> List[Finding]:
    out: List[Finding] = []
    # The first execve is always our own launcher (sh / python3 / the sample itself);
    # only entries after it are processes the sample actually spawned.
    children = behaviour.get("exec", [])[1:]
    if children:
        out.append(_F("MAL-RUN-SPAWN", f"Spawned {len(children)} child process(es) at runtime", S.MEDIUM,
                      "Processes executed:\n  " + "\n  ".join(children[:20]),
                      extra={"processes": children}, loc="runtime"))
    for w in behaviour.get("write", []):
        wl = w.lower()
        if any(pp in wl for pp in _PERSIST_PATHS):
            out.append(_F("MAL-RUN-PERSIST", f"Wrote to a persistence location: {w}", S.HIGH,
                          f"At runtime the sample wrote to {w}, a startup/persistence path - it is installing itself "
                          "to survive reboots.", extra={"path": w}, loc="runtime"))
    writes = [w for w in behaviour.get("write", []) if not any(pp in w.lower() for pp in _PERSIST_PATHS)]
    if writes:
        out.append(_F("MAL-RUN-WRITE", f"Wrote {len(behaviour['write'])} file(s) at runtime", S.LOW,
                      "Files created/modified:\n  " + "\n  ".join(writes[:20]),
                      extra={"files": behaviour["write"]}, loc="runtime"))
    if behaviour.get("connect"):
        out.append(_F("MAL-RUN-NETWORK", f"Attempted {len(behaviour['connect'])} network connection(s)", S.HIGH,
                      "The sandbox has no network, so these failed, but the attempts reveal the sample's command-and-control "
                      "or exfiltration targets:\n  " + "\n  ".join(behaviour["connect"][:20]),
                      extra={"endpoints": behaviour["connect"]}, loc="runtime"))
    if behaviour.get("unlink"):
        out.append(_F("MAL-RUN-DELETE", f"Deleted {len(behaviour['unlink'])} file(s)", S.MEDIUM,
                      "Files deleted at runtime (self-cleanup or destruction):\n  " + "\n  ".join(behaviour["unlink"][:20]),
                      extra={"deleted": behaviour["unlink"]}, loc="runtime"))
    if behaviour.get("ptrace"):
        out.append(_F("MAL-RUN-ANTIDEBUG", "Used ptrace (anti-debugging / tampering)", S.MEDIUM,
                      "The sample called ptrace at runtime, typically to detect or block a debugger.",
                      loc="runtime"))
    return out


def detonate(path: str, *, run: bool = False, timeout: int = 20, sandbox: Optional[Sandbox] = None,
             progress: Progress = NULL) -> ScanResult:
    safety.assert_report_only("analyse and report what the sample does")
    if not os.path.isfile(path):
        raise ValueError(f"{path}: not a file")
    result = ScanResult(root=os.path.abspath(path), scanners=["detonate"])
    with open(path, "rb") as fh:
        data = fh.read(MAX_STATIC_BYTES + 1)
    progress.stage("Static triage")
    findings, info = static_findings(data, path)
    result.findings += findings
    result.files_scanned = 1
    progress.done(f"Static triage · {len(findings)} observation(s)")

    if run:
        sb = sandbox or Sandbox(progress=progress)
        try:
            sb.ensure()
            _ensure_harness(sb, progress)
            progress.stage(f"Detonating in an isolated, no-network container (timeout {timeout}s)")
            ftype = info["type"]
            launch = _run_cmd_for(str(ftype))
            # Copy the read-only sample into an exec-allowed tmpfs, then trace it.
            inner = ("cp /work/in/sample /tmp/run/sample && chmod +x /tmp/run/sample 2>/dev/null; "
                     f"timeout {timeout} strace -f -s 200 {' '.join(launch)} 2>&1 | head -c 2000000 || true")
            rc, out, err = sb.run_blocking(
                _HARNESS_TAG, ["sh", "-c", inner], untrusted=True, user="analyst",
                mounts=[(path, "/work/in/sample")], tmpfs=["/tmp/run:rw,exec,size=256m"],
                workdir="/work", timeout=timeout)
            trace = (out or "") + (err or "")
            if "strace: " in trace and "exec" not in trace and rc != 0 and not trace.strip():
                result.warnings.append("dynamic tracing produced no output; the sample may target a different OS/arch.")
            behaviour = parse_strace(trace)
            dyn = dynamic_findings(behaviour)
            result.findings += dyn
            if not dyn:
                result.findings.append(_F(
                    "MAL-RUN-INERT", "No observable behaviour during the sandbox run", S.INFO,
                    f"The sample ran for up to {timeout}s under syscall tracing and did not spawn child processes, "
                    "write files, attempt network connections, or trigger other traced behaviour. It may be inert, "
                    "need arguments or a specific OS/arch, or be detecting the sandbox. The static indicators above still apply.",
                    loc="runtime"))
            progress.done("Detonation complete")
        except SandboxUnavailable as e:
            result.warnings.append(f"dynamic analysis skipped: {e}")
            progress.done("Dynamic analysis skipped (no container backend)", ok=False)
        finally:
            sb.cleanup()

    from .enrich import prioritise
    prioritise(result.findings)
    result.findings.sort(key=lambda f: (-f.severity, -f.extra.get("priority", 0), f.file))
    return result

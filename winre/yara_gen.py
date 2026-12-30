#!/usr/bin/env python3
"""yara_gen.py — deterministic YARA/Sigma generation from WinRE evidence.

Ported approach from RevAI's yara_gen_v2.py, but Windows-native: rules are
built from what the WinRE pipeline actually collected (static SQL strings/
imports, Malcat strings, dynamic network IOCs). Deterministic — no LLM in the
rule bodies. Every rule records its evidence lineage.

Outputs (per sample, logs/<sha>/yara/):
    CADRE_<family|sha8>.yar     — YARA rules (imports + strings + network)
    CADRE_<sha8>.yml            — Sigma rule (process/network behavior)
    rule_report.json            — what generated each rule + match provenance
"""
from __future__ import annotations

import hashlib
import json
import re
import time
from pathlib import Path

from .noise import (is_background_host as _noise_background_host,
                    is_generic_api_or_crt_string,
                    is_os_or_frida_path)

# High-signal imports that commonly appear in YARA rules.
# Universal benign imports (LoadLibraryW, GetProcAddress, WriteFile) are
# intentionally excluded to prevent mass false positives against goodware.
SIGNAL_IMPORTS = {
    "CreateRemoteThread", "WriteProcessMemory", "VirtualAllocEx",
    "SetWindowsHookExW", "WinHttpOpen", "InternetOpenW", "URLDownloadToFileW",
    "CreateProcessW", "ShellExecuteW", "RegSetValueExW", "RegCreateKeyExW",
    "CryptEncrypt", "CryptDecrypt", "WSAStartup", "send", "recv",
    "VirtualProtect", "ReadProcessMemory", "QueueUserAPC",
    "NtUnmapViewOfSection",
}


def _sanitize_hex(s: str) -> str:
    """Escape a string for a YARA hex string rule."""
    out = []
    for ch in s:
        if ch == '"':
            out.append('\\"')
        elif ch == "\\":
            out.append("\\\\")
        elif 32 <= ord(ch) < 127:
            out.append(ch)
        else:
            out.append(f"\\x{ord(ch):02x}")
    return "".join(out)


def _is_url_or_host(s: str) -> bool:
    t = str(s or "").strip()
    low = t.lower()
    if "://" in low or low.startswith("http") or low.startswith("www.") or ".onion" in low:
        return True
    if re.match(r"^\d{1,3}(\.\d{1,3}){3}(:\d+)?$", low):
        parts = low.split(":", 1)[0].split(".")
        return all(0 <= int(p) <= 255 and (p == "0" or not p.startswith("0")) for p in parts)
    m = re.match(r"^([a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9-]+)*)\.([a-z]{2,12})(?::\d+)?$", low)
    if not m:
        return False
    tld = m.group(2)
    # Reject COFF/ELF section names, truncated/mangled DLL suffixes (e.g.
    # 'B.symtab', 'ntdll.dlH', 'winmm.dlH', 'runtime.H9'), and non-public pseudo-TLDs.
    _non_host_tlds = frozenset({
        "symtab", "strtab", "shstrtab", "text", "data", "rdata", "bss",
        "pdata", "xdata", "idata", "edata", "reloc", "rsrc", "tls", "debug",
        "dlh", "dll", "exe", "sys", "cpl", "ocx", "drv", "pdb", "obj", "lib",
        "cpp", "hpp", "cxx", "inl", "bat", "cmd", "ps1", "vbs", "scr", "tmp",
        "dat", "log", "ini", "cfg", "txt", "xml", "json", "yml", "yaml",
    })
    if tld in _non_host_tlds or len(tld) > 8:
        return False
    # Reject single-uppercase-prefix section/Go tokens like 'B.symtab' or 'A.text'
    if re.match(r"^[A-Z]\.[a-z]", t):
        return False
    return True


# ── YARA curation pass (Z2A 8_ Hunting: sound rules, meta, review gate) ─────

_NOISE_WORDS = {
    "the", "and", "for", "this", "that", "with", "from", "you", "your",
    "have", "will", "can", "not", "are", "was", "were", "has", "had",
    "program", "file", "files", "data", "user", "system", "windows",
    "microsoft", "error", "runtime", "version", "copyright", "software",
    "application", "cannot", "could", "would", "should",
}
_COMMON_DLLS = {"kernel32", "ntdll", "user32", "advapi32", "ws2_32",
                "wininet", "ole32", "shell32", "gdi32", "crypt32", "psapi"}


def _curate(strings: list[str], imports: list[str]) -> dict:
    """Soundness lint for the generated rule (Z2A 8_ slides 4-13)."""
    warnings: list[str] = []
    n = len(strings)
    short = [s for s in strings if len(s) < 8]
    noise = [s for s in strings
             if s.lower().strip() in _NOISE_WORDS
             or (s.lower() in _NOISE_WORDS)]
    dupes = n - len({s.lower() for s in strings})
    if n > 60:
        warnings.append(f"rule uses {n} strings — high recall/low "
                        "diagnosticity; prefer curated subsets")
    if short:
        warnings.append(f"{len(short)} strings < 8 chars — false-positive prone")
    if noise:
        warnings.append(f"{len(noise)} noise/stopword strings — drop them")
    if dupes:
        warnings.append(f"{dupes} case-insensitive duplicates")
    return {
        "warnings": warnings[:6],
        "string_count": n,
        "short_strings": len(short),
        "noise_strings": len(noise),
        "duplicates": dupes,
        "sound": not warnings,
        "curation_note": ("generated rule is a detection STARTING POINT — "
                          "review + trim before release (Z2A 8_)"),
    }


_CRT_SUBSTRINGS = (
    "this program cannot be run in dos mode",
    "this program must be run under win32",
    "xx.cpp",
    "xxtype.cpp",
    "afxwin1.inl",
    "afxwin2.inl",
    "appcore.cpp",
    "notepad.cpp",
    'version="6.0.0.0"',
    "ftp://%s:%s@%s",
    "schemas.microsoft.com",
    "www.w3.org",
    "[[unique]]",
    "c:\\samples\\",
    "c:\\winre\\",
    "/opt/samples/",
    "libgcj_s.dll",
    "ecs.office.com",
    "g.live.com",
    "clients.config.office.net",
    "tzres.dll",
    "winsock2\\parameters",
    "slscr.update.microsoft.com",
    ".c.lencr.org",
    "digicert.com",
    "ocsp.",
    "crl.",
    "sectigo.com",
    "verisign.com",
    "globalsign.com",
    "letsencrypt.org",
    "microsoft visual c++ runtime library",
    "runtime error!",
    "tloss error",
    "sing error",
    "domain error",
    "- unable to initialize heap",
    "- not enough space for",
    "- pure virtual function call",
    "- unable to open console device",
    "- unexpected heap error",
    "- unexpected multithread lock error",
    "- floating point not loaded",
    "active version of the microsoft .net runtime",
    "please contact the application's support team",
    "a buffer overrun has been detected",
    "internal state.  the program cannot safely",
    "now be terminated.",
    "requested the runtime to terminate it in an unusual way",
    "<program name unknown>",
    "corexitprocess",
    "mscoree.dll",
    "flssetvalue",
    "flsgetvalue",
    "flsalloc",
    "flsfree",
    "getprocesswindowstation",
    "getuserobjectinformation",
    "getactivewindow",
    "getlastactivepopup",
    "vc20xc00u",
    "pppppppp",
    "t2wwvpvsw",
    "t.;t$$t(",
    "h((((                  h",
    "abcdefghijklmnopqrstuvwxyz",
    "application/octet-stream",
    "text/plain",
    "text/html",
    "application/xml",
    "image/gif",
    "image/jpeg",
    "no_proxy",
    "http_proxy",
    "all_proxy",
    "ftp@example.com",
    "example.com",
    "curl.haxx.se",
    "no error",
    "unknown error %d",
    "multipart/form-data",
    "content-disposition:",
    "/etc/ssl/certs/ca-certificates.crt",
    "assertion failed:",
    "handles.c, line",
    "streams.c, line",
    "bad_alloc",
    "std::bad_typeid",
    "std::bad_cast",
    "std::exception",
    "borland c++",
    "codegear",
)

_CRT_EXACT = {
    "runtime error",
    "program:",
    "kernel32.dll",
    "user32.dll",
    "advapi32.dll",
    "ntdll.dll",
    "ws2_32.dll",
    "wsprintfa",
    "wsprintfw",
    "exception",
    "description",
    "impersonate",
    "asynchronous",
    "threadingmodel",
    "inprocserver32",
    "localserver32",
    "abcdefghijklmnopqrstuvwxyz",
    "e+000",
    "(null)",
}


def _is_packed_or_opcode_garbage(s: str) -> bool:
    """Reject UPX/packed/x86 opcode/curl-garbled fragments like 'c3=aFL8L',
    'VSQRPh 0', 'QQj jg.F', 'Conto-Type:Rpart/', 'MwCookie:', 'GGw} }B`'."""
    t = str(s or "").strip()
    if len(t) < 6:
        return True
    # Reject Go runtime / x64 REX.W opcode-suffixed fragments
    # (e.g. 'B.symtab', 'debugCal', 'runtime.H9', 'runtime H', 'W0H9P0tK',
    #  'kernel32H', 'advapi32H', 'ntdll.dlH', 'winmm.dlH', 'G0I9F0t9', 'X0H;CPtTH',
    #  'AddVectoH', 'redContiH', 'SystemFuH', 'timeBegiH', 'reflect.H9', 'runtime.').
    if re.search(r"(?:^[A-Z]\.symtab$|^debug[Cc]al\b|^runtime[.\s]?H?\d?$|^reflect\.H?\d?$|\.(?:dl|ex|sy)H$)", t):
        return True
    # 8-byte Go/x64 mov-imm64 chunks ending in REX.W 'H' (0x48) — e.g. 'AddVectoH', 'memprofiH'
    if (7 <= len(t) <= 10 and not any(ch in t for ch in ("://", "\\", " "))
            and t.endswith("H") and re.fullmatch(r"[A-Za-z0-9_]+H", t)):
        return True
    # Short random Go/x64 ASCII-in-opcode tokens (e.g. 'r09q0s-f', '8noneuZ1')
    if (len(t) <= 9 and not any(ch in t for ch in ("://", "\\", " "))
            and re.search(r"\d", t) and re.search(r"[a-z]", t)
            and re.search(r"[A-Z\-]", t) and not t.lower().endswith((".exe", ".dll", ".cpl", ".sys"))):
        return True
    if re.search(r"(?i)^(?:kernel32|advapi32|user32|ntdll|ws2_32|wininet|winmm|ole32|shell32|gdi32|crypt32|psapi)(?:\.dl)?h$", t):
        return True
    # x64 instruction-stream chunks with REX.W 'H'/'I' register-encoding patterns
    if (len(t) <= 16 and not any(ch in t for ch in ("://", "\\", " "))
            and re.search(r"[A-Z0-9]{1,3}[HI][0-9;][A-Z0-9]{1,3}", t)):
        return True
    # UPX-mangled API/CRT fragments (e.g. 'LoadLibra#', 'l*rcmpiA', 'GetEDLL,',
    # 'unsigned char>6', 'AEAEmcs,', 'opyright 2002', 'wodaUCd,', 'CPPrbugHo',
    # 'NnQOPFT;').
    if re.search(r"(?i)(?:unsigned char\s*[><]|opyright\s+20\d\d|loadlibra#|l\*rcmpia|getedll,)", t):
        return True
    if (len(t) <= 16 and not any(ch in t for ch in ("://", "\\", " "))
            and re.search(r"[,;#*]$", t) and re.search(r"[A-Za-z]{4,}", t)):
        return True
    # Repeated character runs (4+) outside simple dividers
    if not any(ch in t for ch in ("://", "\\")) and re.search(r"(.)\1{3,}", t):
        if not re.fullmatch(r"[-_=*# ]+", t):
            return True
    # Monotonic ASCII table runs (5+ consecutive +1 chars)
    seq = 1
    for i in range(1, len(t)):
        if ord(t[i]) == ord(t[i - 1]) + 1:
            seq += 1
            if seq >= 5:
                return True
        else:
            seq = 1
    # Garbled curl/HTTP fragments observed in UPX-compressed streams
    if re.search(r"(?i)(?:conto-type:|mwcookie:|%ld millise\d+ds|curl_easy_perform\(\)\s*w$)", t):
        return True
    # Short x86 opcode fragments with a space (e.g. 'VSQRPh 0', 'QQj jg.F', 'GGw} }B`')
    if len(t) <= 14 and not any(ch in t for ch in ("\\", "://")):
        if " " in t and (
            sum(1 for ch in t if ch.isupper()) >= 3
            or any(ch in t for ch in "'`[]{}<>|^~=$")
        ):
            return True
    # Rare symbol soup without legitimate Windows drive/UNC path or URL structure
    # (catches '1!G1$+$ 0*F)' AND '4M\`dhlps' which contains a lone backslash).
    _is_path_or_url = bool("://" in t or re.match(r"^(?:[A-Za-z]:\\|\\\\)", t) or (t.startswith("\\") and t.endswith((".exe", ".dll", ".cpl"))))
    if not _is_path_or_url:
        rare_syms = sum(1 for ch in t if ch in "`~$^|<>[]{}%!@#&*()+;=?")
        if rare_syms >= 2 and not re.search(r"\s[a-z]{3,}\s", t):
            return True
        if "\\" in t and any(ch in t for ch in "`~$^|<>[]{}%!@"):
            return True
    # High punctuation density (>40% non-alnum) without URL/path separator structure
    if not any(ch in t for ch in ("\\", "://", " ")):
        non_alnum = sum(1 for ch in t if not ch.isalnum())
        if non_alnum / max(1, len(t)) > 0.40:
            return True
    # Short no-space/compressed UPX tokens (e.g. 'c3=aFL8L', 'UJhcZHwpW',
    # '6P8h?CHu', '0!LFH8vhE', 'MItMjh93&', 'J2\\0?.Z8', 'MFj7yaO\\ND(P',
    # '8j0HV?Ihy', 'G1r7VA0e', 'EuCPO3Lf').
    _is_clean_file = bool(re.search(r"\.(?:exe|dll|cpl|bat|cmd|ps1|vbs|scr|tmp|dat)$", t, re.I))
    if (
        len(t) <= 14
        and not _is_path_or_url
        and not _is_clean_file
        and " " not in t
        and (
            any(ch in t for ch in "'`[]{}<>|^~=$?!&()\\")
            or sum(1 for ch in t if not ch.isalnum()) >= 2
            or (
                sum(1 for ch in t if ch.isdigit()) >= 1
                and sum(1 for ch in t if ch.isupper()) >= 2
                and sum(1 for ch in t if ch.islower()) >= 2
            )
            or (
                sum(1 for ch in t if ch.isupper()) >= 4
                and sum(1 for ch in t if ch.islower()) >= 3
                and re.search(r"[A-Z][a-z][A-Z]|[a-z][A-Z]{2}[a-z]", t)
            )
        )
    ):
        return True
    return False


def _is_crt_or_noise_string(s: str) -> bool:
    if is_generic_api_or_crt_string(s):
        return True
    if is_os_or_frida_path(s):
        return True
    if _is_packed_or_opcode_garbage(s):
        return True
    low = str(s or "").strip().lower()
    if not low or low in _CRT_EXACT or low in _NOISE_WORDS:
        return True
    if any(tok in low for tok in _CRT_SUBSTRINGS):
        return True
    if "://" in low and "%s" in low.split("://", 1)[-1].split("/", 1)[0]:
        return True
    if re.search(r"(?i)\.(?:inl|cpp|hpp|cxx|pdb|obj|lib)$", low):
        return True
    if re.fullmatch(r"r60\d{2}", low):
        return True
    return False


def _is_background_host(s: str) -> bool:
    return _noise_background_host(s)


def _resolve_pack_sha(evidence: Path) -> str:
    """Resolve sample SHA-256 across both legacy (<sha>/) and 4-mode (<sha>/<mode>/) packs."""
    meta_p = evidence / "META.json"
    if meta_p.is_file():
        try:
            meta = json.loads(meta_p.read_text(encoding="utf-8")) or {}
            cand = str(meta.get("sha256") or "").strip()
            if re.fullmatch(r"[0-9a-fA-F]{64}", cand):
                return cand.lower()
        except Exception:
            pass
    if evidence.name in ("static", "agentic", "dbg", "dynamic"):
        parent_name = evidence.parent.name
        if parent_name:
            return parent_name
    return evidence.name


def _strings_from_evidence(quick: dict, dynamic: dict | None,
                           deep: dict | None = None) -> list[str]:
    """Collect candidate strings: prioritize high-signal decoded/IOC/export
    strings while filtering compiler CRT boilerplate and case dupes."""
    seen_lower: set[str] = set()
    high_signal: list[str] = []
    general: list[str] = []

    def _add(bucket: list[str], s: object, min_len: int = 8) -> None:
        if not isinstance(s, str):
            return
        val = s.strip()
        if not (min_len <= len(val) <= 256):
            return
        low = val.lower()
        if low in seen_lower or _is_crt_or_noise_string(val):
            return
        if is_os_or_frida_path(val):
            return
        # Never emit OS telemetry / update hosts as rule strings, regardless
        # of which evidence bucket they came from.
        if _is_url_or_host(val) and _is_background_host(val):
            return
        seen_lower.add(low)
        bucket.append(val)

    # 1. Dynamic IOCs / Frida decoded paths (never starve behind 40 static strings)
    if dynamic:
        net = dynamic.get("network_intel") or {}
        for cap in (net.get("captures") or []):
            for d in (cap.get("dns_queries") or []):
                if _is_url_or_host(d) and not _is_background_host(d):
                    _add(high_signal, d, min_len=6)
            for h in (cap.get("http_requests") or []):
                if _is_url_or_host(h) and not _is_background_host(h):
                    _add(high_signal, h, min_len=6)
        frida = dynamic.get("frida_summary") or {}
        for path in (frida.get("decoded_paths") or []):
            _add(high_signal, path, min_len=6)

    # 2. Agent-recovered XOR/decoded strings and PE exports
    agent_hist = ((deep or {}).get("agent") or {}).get("history") or []
    for entry in agent_hist:
        if not isinstance(entry, dict):
            continue
        if entry.get("tool") == "xor_string_search":
            res = entry.get("result") or {}
            for cand in (res.get("candidates") or []):
                txt = cand.get("text") if isinstance(cand, dict) else cand
                _add(high_signal, txt, min_len=6)
    for exp in ((quick or {}).get("pe") or {}).get("exports") or []:
        name = exp.get("name") if isinstance(exp, dict) else exp
        _add(high_signal, name, min_len=6)

    # 3. Quick floss decoded (non-CRT) + malcat + raw strings (non-CRT)
    for s in ((quick or {}).get("floss") or {}).get("decoded_strings") or []:
        _add(high_signal, s, min_len=6)
    malcat = (quick or {}).get("malcat") or {}
    for s in (malcat.get("strings") or []):
        _add(general, s, min_len=8)
    for s in ((quick or {}).get("strings") or {}).get("strings") or []:
        _add(general, s, min_len=8)

    def _drop_truncated_prefix_strings(items: list[str]) -> list[str]:
        return [
            v for v in items
            if not any(
                w != v and w.lower().startswith(v.lower())
                and ("://" in v or "." in v)
                for w in items
            )
        ]

    merged = _drop_truncated_prefix_strings(high_signal[:20] + general)[:40]
    if len(merged) < 40 and len(high_signal) > 20:
        for s in high_signal[20:]:
            if len(merged) >= 40:
                break
            if not any(w != s and w.lower().startswith(s.lower()) and ("://" in s or "." in s) for w in merged):
                merged.append(s)
    return _drop_truncated_prefix_strings(merged)[:40]


def _imports_from_evidence(quick: dict) -> list[str]:
    """Collect high-signal imports from quick (IDA/Ghidra SQL + pe)."""
    out: list[str] = []
    for src in ("ida", "ghidra"):
        imps = ((quick or {}).get(src) or {}).get("imports") or []
        for imp in imps:
            if isinstance(imp, str) and imp in SIGNAL_IMPORTS:
                out.append(imp)
    # pe (pefile) import surface: functions across all DLLs
    for entry in ((quick or {}).get("pe") or {}).get("imports") or []:
        if not isinstance(entry, dict):
            continue
        for fn in entry.get("functions") or []:
            if isinstance(fn, str) and fn in SIGNAL_IMPORTS:
                out.append(fn)
    return sorted(set(out))


_RESERVED_MODE_NAMES = frozenset({"static", "agentic", "dbg", "dynamic", "unknown", "none"})


def _safe_rule_id(sha: str, family: str | None) -> str:
    fam = str(family or "").strip()
    if fam and fam.lower() not in _RESERVED_MODE_NAMES and re.match(r"^[A-Za-z0-9_\-]{1,32}$", fam):
        return f"CADRE_{fam}"
    return f"CADRE_{sha[:8]}"


def _rule_severity_for_verdict(verdict_label: str | None) -> str:
    low = str(verdict_label or "").strip().lower()
    if "malicious" in low:
        return "high"
    if "benign" in low or "clean" in low or "legitimate" in low:
        return "informational"
    return "low"


def _yara_body(rule_id: str, strings: list[str], imports: list[str],
               *, verdict_label: str | None = None) -> str:
    """Build a YARA rule body: stub for benign/clean, else imports + unique strings."""
    severity = _rule_severity_for_verdict(verdict_label)
    desc = "Generated deterministically from WinRE evidence"
    is_benign_stub = severity == "informational"
    if is_benign_stub:
        desc += " (informational: benign/legitimate sample — not a malware hunt rule)"
    quality = "stub" if is_benign_stub else "detection"
    lines = [f'rule {rule_id} {{', "    meta:", "        author = \"WinRE pipeline\"",
             f"        description = \"{desc}\"",
             "        source = \"evidence-pack\"",
             f"        quality = \"{quality}\"",
             f"        severity = \"{severity}\""]
    if is_benign_stub:
        lines.append("    condition:")
        lines.append("        false")
        lines.append("}")
        return "\n".join(lines)
    cond: list[str] = []
    use_strings = len(strings) >= 2
    if imports and use_strings:
        # Both collections present: require one import AND two distinct strings.
        cond.append("any of ($imp*) and 2 of ($s*)")
    elif imports:
        cond.append("any of ($imp*)")
    elif use_strings:
        cond.append("2 of ($s*)")
    elif len(strings) == 1 and len(strings[0]) >= 24:
        # A single high-entropy unique identifier (e.g. a full Go build ID) is safe to match.
        use_strings = True
        cond.append("any of ($s*)")
    else:
        # 0 or 1 short string with no imports can never satisfy "2 of ($s*)".
        cond.append("false")
    if imports or use_strings:
        lines.append("    strings:")
        for i, imp in enumerate(imports):
            lines.append(f"        $imp{i} = \"{_sanitize_hex(imp)}\"")
        if use_strings:
            for i, s in enumerate(strings):
                lines.append(f"        $s{i} = \"{_sanitize_hex(s)}\"")
    lines.append("    condition:")
    lines.append("        " + cond[0])
    lines.append("}")
    return "\n".join(lines)


def _sigma_body(rule_id: str, dynamic: dict | None, sha: str = "",
                *, verdict_label: str | None = None) -> str:
    """Build Sigma rule(s) from filtered dynamic network and process/behavior evidence."""
    if _rule_severity_for_verdict(verdict_label) == "informational":
        rid_hex = hashlib.sha256(rule_id.encode()).hexdigest()[:16]
        return f"""title: {rule_id} informational (benign)
id: {rid_hex}
status: unsupported
description: Benign/clean sample stub — no detection rule emitted.
author: WinRE pipeline
logsource:
  category: process_creation
  product: windows
detection:
  condition: false"""
    net = (dynamic or {}).get("network_intel") or {}
    domains: set[str] = set()
    for cap in (net.get("captures") or []):
        for d in (cap.get("dns_queries") or []):
            if _is_url_or_host(d) and not _is_background_host(d):
                domains.add(d)
        for h in (cap.get("http_requests") or []):
            host = str(h).split("\t")[0].strip()
            if _is_url_or_host(host) and not _is_background_host(host):
                domains.add(host)

    procmon = (dynamic or {}).get("procmon_summary") or {}
    frida = (dynamic or {}).get("frida_summary") or {}
    _tool_noise = ("procmon", "frida-helper", "fakenet", "pe-sieve",
                   "hollows_hunter", "procdump", "conhost.exe",
                   "c:\\samples\\", "c:\\winre\\", "/opt/samples/",
                   "[[unique]]", "ftp://%s")
    _bare_interpreters = frozenset({
        "python.exe", "pythonw.exe", "cmd.exe", "powershell.exe", "pwsh.exe",
        "wscript.exe", "cscript.exe", "rundll32.exe", "regsvr32.exe", "conhost.exe",
    })
    process_cmds: list[str] = []
    proc_source = (procmon.get("sample_process_creates")
                   or procmon.get("process_creates")
                   or procmon.get("processes") or [])
    for item in proc_source:
        if isinstance(item, dict):
            cmd = str(item.get("command_line") or item.get("cmdline")
                      or item.get("detail") or item.get("process_name")
                      or item.get("path") or "").strip()
        elif isinstance(item, (list, tuple)) and item:
            cmd = str(item[0]).strip()
        else:
            cmd = str(item).strip()
        low_cmd = cmd.lower()
        if (cmd and cmd not in process_cmds
                and low_cmd not in _bare_interpreters
                and not is_os_or_frida_path(cmd)
                and not any(tok in low_cmd for tok in _tool_noise)):
            process_cmds.append(cmd)
    file_targets: list[str] = []
    _reg_key_re = re.compile(r"(?i)^(?:software|system|hklm|hkcu|hkcr|hku|hkey_[a-z_]+)\\")
    for src_list in (procmon.get("dropped_files_appdata") or (),
                     procmon.get("dropped_files") or (),
                     frida.get("decoded_paths") or ()):
        for item in src_list:
            val = (item.get("path") if isinstance(item, dict) else item) or ""
            val = str(val).strip()
            low_val = val.lower()
            if (not val or is_os_or_frida_path(val) or _is_background_host(val)
                    or _reg_key_re.match(val)
                    or any(tok in low_val for tok in _tool_noise)):
                continue
            if val not in file_targets:
                file_targets.append(val)

    rid_hex = hashlib.sha256(rule_id.encode()).hexdigest()[:16]
    docs: list[str] = []
    if domains:
        dns_sel = " | ".join(sorted(domains)[:10])
        docs.append(f"""title: {rule_id} behavior
id: {rid_hex}
status: experimental
description: Generated deterministically by WinRE from dynamic evidence
author: WinRE pipeline
logsource:
  category: dns_query
  product: windows
detection:
  selection:
    query:
      - "{dns_sel}"
  condition: selection""")
    elif not process_cmds and not file_targets:
        hash_val = sha if re.fullmatch(r"[0-9a-fA-F]{64}", str(sha or "")) else "null"
        if hash_val != "null":
            docs.append(f"""title: {rule_id} behavior
id: {rid_hex}
status: experimental
description: Generated deterministically by WinRE (hash-only fallback; no clean sample-specific dynamic paths/domains)
author: WinRE pipeline
logsource:
  category: process_creation
  product: windows
detection:
  selection:
    Hashes|contains:
      - "SHA256={hash_val.lower()}"
  condition: selection""")
        else:
            docs.append(f"""title: {rule_id} behavior
id: {rid_hex}
status: experimental
description: Generated deterministically by WinRE from dynamic evidence
author: WinRE pipeline
logsource:
  category: dns_query
  product: windows
detection:
  selection:
    query:
      - "null"
  condition: selection""")

    if process_cmds or file_targets:
        beh_lines = [
            f"title: {rule_id} process and file behavior",
            f"id: {hashlib.sha256((rule_id + ':proc').encode()).hexdigest()[:16]}",
            "status: experimental",
            "description: Generated deterministically by WinRE from Procmon/Frida dynamic evidence",
            "author: WinRE pipeline",
            "logsource:",
            "  category: process_creation" if process_cmds else "  category: file_event",
            "  product: windows",
            "detection:",
        ]
        conds: list[str] = []
        if process_cmds:
            beh_lines.append("  selection_proc:")
            beh_lines.append("    CommandLine|contains:")
            for c in process_cmds[:10]:
                safe_c = c.replace("\\", "\\\\").replace('"', '\\"')
                beh_lines.append(f'      - "{safe_c}"')
            conds.append("selection_proc")
        if file_targets:
            beh_lines.append("  selection_file:")
            beh_lines.append("    TargetFilename|contains:")
            for f in file_targets[:10]:
                safe_f = f.replace("\\", "\\\\").replace('"', '\\"')
                beh_lines.append(f'      - "{safe_f}"')
            conds.append("selection_file")
        beh_lines.append(f"  condition: {' or '.join(conds)}")
        docs.append("\n".join(beh_lines))

    return "\n---\n".join(docs) + "\n"


def generate_rules(evidence: Path, out_dir: Path) -> dict:
    """Generate YARA + Sigma from a WinRE evidence pack. Returns rule_report."""
    sha = _resolve_pack_sha(evidence)
    quick = None
    qj = evidence / "quick" / "quick.json"
    if qj.is_file():
        try:
            # quick.json wraps evidence: {"evidence": {...}, "verdict": ...}
            quick = (json.loads(qj.read_text(encoding="utf-8")) or {}).get("evidence")
        except json.JSONDecodeError:
            quick = None
    deep = None
    dp = evidence / "deep" / "deep.json"
    if dp.is_file():
        try:
            deep = json.loads(dp.read_text(encoding="utf-8"))
        except json.JSONDecodeError:
            deep = None
    dynamic: dict = {}
    dj = evidence / "dynamic" / "network_intel.json"
    if dj.is_file():
        try:
            dynamic["network_intel"] = json.loads(dj.read_text(encoding="utf-8"))
        except json.JSONDecodeError:
            pass
    fj = evidence / "dynamic" / "frida_summary.json"
    if fj.is_file():
        try:
            dynamic["frida_summary"] = json.loads(fj.read_text(encoding="utf-8"))
        except json.JSONDecodeError:
            pass
    pj = evidence / "dynamic" / "procmon_summary.json"
    if pj.is_file():
        try:
            dynamic["procmon_summary"] = json.loads(pj.read_text(encoding="utf-8"))
        except json.JSONDecodeError:
            pass

    strings = _strings_from_evidence(quick or {}, dynamic or None, deep=deep)
    imports = _imports_from_evidence(quick or {})
    # Enrich Go samples with recovered non-generic GoReSym user symbols
    if len(strings) < 4:
        _seen_gs = {s.lower() for s in strings}
        for _h in ((deep or {}).get("agent") or {}).get("history") or []:
            if _h.get("tool") == "goresym_analyze" and isinstance(_h.get("result"), dict):
                for _uf in (_h["result"].get("user_functions") or []):
                    _ufs = str(_uf or "").strip()
                    if (len(_ufs) >= 10 and _ufs.lower() not in _seen_gs
                            and not re.search(r"(?i)(?:\.init\.\d+$|garbageFunc)", _ufs)
                            and not _is_crt_or_noise_string(_ufs)):
                        strings.append(_ufs)
                        _seen_gs.add(_ufs.lower())
                        if len(strings) >= 16:
                            break
    # For packed samples unpacked by x64dbg_unpack, enrich YARA candidates from
    # the pulled unpacked PE dump on the control-plane host (zero execution)
    # when the packed stub yielded fewer than 2 clean strings.
    if len(strings) < 2 or not imports:
        _unp_dir = evidence / "deep" / "x64dbg"
        if _unp_dir.is_dir():
            for _dp in sorted(_unp_dir.glob("*unpacked*.exe")):
                try:
                    _raw = _dp.read_bytes()
                    if _raw[:2] != b"MZ" or len(_raw) > 16 * 1024 * 1024:
                        continue
                    if len(strings) < 2:
                        _seen_s = {s.lower() for s in strings}
                        for _m in re.finditer(rb"[\x20-\x7e]{8,120}", _raw):
                            _cand = _m.group(0).decode("ascii", "ignore").strip()
                            if (not _cand or _cand.lower() in _seen_s
                                    or _is_crt_or_noise_string(_cand)):
                                continue
                            # Prioritize path/registry/API/extension/indicator tokens
                            if (("\\" in _cand or "." in _cand or "_" in _cand
                                 or re.search(r"[a-z][A-Z]", _cand))
                                    and not re.search(r"[,;#*`~$^|<>]$", _cand)):
                                strings.append(_cand)
                                _seen_s.add(_cand.lower())
                                if len(strings) >= 24:
                                    break
                    if not imports:
                        try:
                            import pefile as _pf  # type: ignore
                            _pe = _pf.PE(data=_raw, fast_load=False)
                            _seen_i = set()
                            for _ent in getattr(_pe, "DIRECTORY_ENTRY_IMPORT", ()) or ():
                                for _imp in (_ent.imports or ()):
                                    _nm = _imp.name.decode("ascii", "ignore") if _imp.name else ""
                                    if _nm and _nm.lower() not in _seen_i and len(_nm) >= 5:
                                        imports.append(_nm)
                                        _seen_i.add(_nm.lower())
                                        if len(imports) >= 12:
                                            break
                                if len(imports) >= 12:
                                    break
                        except Exception:
                            pass
                    break
                except OSError:
                    continue
    family = (quick or {}).get("family") or None
    verdict_label = None
    for _vp in (
        evidence / "META.json",
        evidence / "composite.json",
        evidence / "findings.json",
        evidence / "deep" / "deep.json",
    ):
        if _vp.is_file():
            try:
                _vd = json.loads(_vp.read_text(encoding="utf-8")) or {}
                _vv = _vd.get("verdict") or _vd.get("level")
                if not _vv and isinstance(_vd.get("agent"), dict):
                    _vv = _vd["agent"].get("verdict")
                if isinstance(_vv, dict):
                    _vv = _vv.get("level") or _vv.get("verdict")
                if isinstance(_vv, str) and _vv.strip() and _vv.strip().lower() != "unknown":
                    verdict_label = _vv.strip()
                    break
            except (OSError, json.JSONDecodeError):
                pass
    rule_id = _safe_rule_id(sha, family)

    out_dir.mkdir(parents=True, exist_ok=True)
    # Remove any stale mode-named rule files (e.g. CADRE_dynamic.yar).
    for _stale in _RESERVED_MODE_NAMES:
        for _ext in (".yar", ".yml"):
            _sp = out_dir / f"CADRE_{_stale}{_ext}"
            if _sp.is_file():
                _sp.unlink(missing_ok=True)
    yara_path = out_dir / f"{rule_id}.yar"
    yara_body = _yara_body(rule_id, strings, imports, verdict_label=verdict_label)
    yara_path.write_text(yara_body, encoding="utf-8")
    sigma_path = out_dir / f"{rule_id}.yml"
    is_benign_stub = _rule_severity_for_verdict(verdict_label) == "informational"
    sigma_body = _sigma_body(rule_id, dynamic, sha=sha, verdict_label=verdict_label)
    sigma_path.write_text(sigma_body, encoding="utf-8")
    sigma_empty = (
        ('- "null"' in sigma_body or 'Hashes|contains:' in sigma_body)
        and ("selection_proc:" not in sigma_body)
        and ("selection_file:" not in sigma_body)
    )
    sigma_selections = 0 if is_benign_stub else sigma_body.count("\n  selection")
    sigma_status = "stub" if is_benign_stub else ("empty" if sigma_empty else "populated")

    # honesty: a rule with no evidence can never match - say so loudly
    match_condition = ""
    for _ln in yara_body.splitlines():
        _stripped = _ln.strip()
        if _stripped.startswith(("any of", "2 of", "false")):
            match_condition = _stripped
            break
    empty_rule = (match_condition.strip().lower() == "false") or \
        ("condition: false" in yara_body)

    # Validate generated YARA (when yara-python is installed) and Sigma YAML.
    compiled = None
    compile_error = None
    compile_backend = None
    try:
        import yara as _yara_mod  # type: ignore
        compile_backend = "yara-python"
        try:
            _yara_mod.compile(filepath=str(yara_path))
            compiled = True
        except Exception as exc:
            compiled = False
            compile_error = f"{type(exc).__name__}: {str(exc)[:300]}"
    except ImportError:
        compile_backend = "unavailable"
    sigma_valid = None
    sigma_error = None
    try:
        import yaml as _yaml  # type: ignore
        try:
            _yaml.safe_load(sigma_body)
            sigma_valid = True
        except Exception as exc:
            sigma_valid = False
            sigma_error = f"{type(exc).__name__}: {str(exc)[:300]}"
    except ImportError:
        pass
    rule_sha256 = hashlib.sha256(yara_path.read_bytes()).hexdigest()

    # curation lint (Z2A 8_) — warnings land in the rule report for review
    curation = _curate(strings, imports)

    report = {
        "rule_id": rule_id,
        "sha256": sha,
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "yara": str(yara_path),
        "sigma": str(sigma_path),
        "evidence": {
            "imports_used": imports,
            "strings_used": strings,
            "network_used": sorted({s for s in strings if _is_url_or_host(s)}),
        },
        "empty_rule": empty_rule,
        "match_condition": match_condition,
        "compiled": compiled,
        "compile_error": compile_error,
        "compile_backend": compile_backend,
        "rule_sha256": rule_sha256,
        "sigma_valid": sigma_valid,
        "sigma_error": sigma_error,
        "sigma_status": sigma_status,
        "sigma_selection_count": sigma_selections,
        "severity": _rule_severity_for_verdict(verdict_label),
        "quality": "stub" if _rule_severity_for_verdict(verdict_label) == "informational" else "detection",
        "verdict_basis": verdict_label or "unknown",
        "curation": curation,
        "honesty": "rules are deterministic; no LLM-authored content",
    }
    (out_dir / "rule_report.json").write_text(
        json.dumps(report, indent=2) + "\n", encoding="utf-8")
    return report


if __name__ == "__main__":
    import sys
    if len(sys.argv) < 3 or sys.argv[1] in ("-h", "--help"):
        print("usage: yara_gen.py <evidence_dir> <out_dir>")
        sys.exit(0 if len(sys.argv) > 1 else 2)
    rep = generate_rules(Path(sys.argv[1]), Path(sys.argv[2]))
    print(json.dumps(rep, indent=2))

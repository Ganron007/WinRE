#!/usr/bin/env python3
"""Shared noise / OS-artifact filters for WinRE evidence consumers.

Centralised so YARA rule generation, IOC extraction, correlation/RevAI leads
and report behavior context cannot drift on what counts as Windows/Frida/PKI
noise versus sample-attributable evidence.
"""
from __future__ import annotations

import re
from urllib.parse import urlsplit

# Hosts/suffixes that are OS telemetry, update, PKI or CDN infrastructure.
BACKGROUND_HOST_EXACT = frozenset({
    "ecs.office.com",
    "g.live.com",
    "ctldl.windowsupdate.com",
    "dns.msftncsi.com",
    "mobile.events.data.microsoft.com",
    "clients.config.office.net",
    "officeclient.microsoft.com",
    "slscr.update.microsoft.com",
    "www.microsoft.com",
    "microsoft.com",
    "schemas.microsoft.com",
    "www.w3.org",
    "w3.org",
    "windowsupdate.com",
    "msftncsi.com",
    "windows.com",
    "aka.ms",
    "go.microsoft.com",
    "support.microsoft.com",
    "learn.microsoft.com",
    "office.com",
    "officeapps.live.com",
    "live.com",
    "msn.com",
    "bing.com",
    "adnxs.com",
    "doubleclick.net",
    "gstatic.com",
    "akamaitechnologies.com",
    "akamaiedge.net",
    "cloudflare.com",
    "cloudflare-dns.com",
    "verisign.com",
    "example.com",
    "example.net",
    "example.org",
    "localhost",
    "wpad",
})

BACKGROUND_SUFFIXES = (
    ".in-addr.arpa", ".ip6.arpa", ".arpa", ".local", ".lan",
    ".lencr.org", ".letsencrypt.org", ".digicert.com", ".sectigo.com",
    ".globalsign.com", ".verisign.com", ".comodoca.com", ".usertrust.com",
    ".godaddy.com", ".symantec.com", ".thawte.com", ".entrust.net",
    ".startcom.org", ".buypass.com", ".actalis.com", ".quotemedia.com",
    ".windowsupdate.com", ".update.microsoft.com", ".microsoft.com",
    ".msftconnecttest.com", ".msftncsi.com", ".windows.com",
    ".office.com", ".office.net", ".live.com", ".msn.com", ".bing.com",
    ".windows.net", ".msedge.net", ".akamai.net", ".akamaihd.net",
    ".akamaized.net", ".fastly.net", ".cloudfront.net", ".azureedge.net",
    ".googleusercontent.com", ".gvt1.com", ".gvt2.com", ".1e100.net",
    ".doubleverify.com", ".scorecardresearch.com", ".quantserve.com",
    ".digicert.com", ".lencr.org",
)

# Paths that belong to the OS/Frida instrumentation rather than malware.
_OS_PATH_PREFIXES = (
    "c:\\windows\\system32\\", "c:\\windows\\syswow64\\",
    "c:\\windows\\winsxs\\", "c:\\windows\\assembly\\",
    "c:\\windows\\microsoft.net\\", "c:\\windows\\globalization\\",
    "c:\\windows\\registration\\", "c:\\windows\\systemresources\\",
    "c:\\windows\\twain_32\\",
)
_FRIDA_TEMP_RE = re.compile(r"\\temp\\frida-|/temp/frida-|\\frida-[^\\/]*\\", re.I)
_FRIDA_FILE_MARKERS = (
    "frida-agent", "frida-helper", "symsrv.dll", "winre-gh-dec-",
    "self-identity.plist",
)
# FlareVM / Windows OS harness path fragments excluded from Sigma/IOC noise.
_HARNESS_NOISE_SUBSTRINGS = (
    "vmware tools\\",
    "tools.conf",
    "tools-global.conf",
    "\\frida\\",
    "self-identity.plist",
    "\\python313\\",
    "\\site-packages",
    "\\onedrive\\",
    "\\webcache\\",
    "\\webcache",
    "iconcache.db",
    "\\appdata\\local\\microsoft\\",
    "\\microsoft\\protect\\",
    "\\network\\downloader\\",
    "dd_backgrounddownload_",
    "\\systemprofile\\appdata\\",
    "\\wmi\\",
    "\\prefetch\\",
    "\\microsoft\\windows\\caches",
    "\\temp\\tmp",
)
_HARNESS_TEMP_FILE_RE = re.compile(
    r"\\temp\\(?:(?:bit|wct)[0-9a-f]{3,}\.tmp|[a-z0-9]{8}\.[a-z0-9]{3}\\[a-z0-9]{8}\.json)$", re.I
)
_BARE_GENERIC_DIR_RE = re.compile(
    r"^[a-z]:\\users\\[^\\]+\\appdata\\(?:local|local\\temp|local\\microsoft|roaming)\\?$", re.I
)

OS_MODULE_NAMES = frozenset({
    "ntdll.dll", "kernel32.dll", "kernelbase.dll", "user32.dll", "gdi32.dll",
    "advapi32.dll", "ws2_32.dll", "wsock32.dll", "ole32.dll", "oleaut32.dll",
    "shell32.dll", "shlwapi.dll", "crypt32.dll", "rpcrt4.dll", "ucrtbase.dll",
    "msvcrt.dll", "combase.dll", "sechost.dll", "bcrypt.dll", "wininet.dll",
    "winhttp.dll", "urlmon.dll", "psapi.dll", "version.dll", "comctl32.dll",
    "comdlg32.dll", "imm32.dll", "mpr.dll", "netapi32.dll", "wtsapi32.dll",
    "dnsapi.dll", "iphlpapi.dll", "win32u.dll", "setupapi.dll", "cfgmgr32.dll",
    "dbghelp.dll", "wintrust.dll", "msasn1.dll", "ntasn1.dll", "tzres.dll",
    "symsrv.dll", "kernel.appcore.dll", "profapi.dll", "sspicli.dll",
    "cryptsp.dll", "dwmapi.dll", "uxtheme.dll", "oleacc.dll", "clbcatq.dll",
    "msctf.dll", "textinputframework.dll", "coreuiproxy.dll", "propsys.dll",
    "wintypes.dll", "iertutil.dll", "winmm.dll", "winscard.dll", "cryptbase.dll",
    "nsi.dll", "mswsock.dll", "wshqos.dll", "dnsrslvr.dll", "netutils.dll",
    # Windows/harness host executables that pe-sieve commonly dumps when a
    # sample is hosted by rundll32/notepad/powershell or injects into them.
    "notepad.exe", "rundll32.exe", "powershell.exe", "cmd.exe",
    "explorer.exe", "regsvr32.exe", "mshta.exe", "wscript.exe",
    "cscript.exe", "svchost.exe", "dllhost.exe", "taskhostw.exe",
    "winlogon.exe", "lsass.exe", "services.exe", "csrss.exe", "smss.exe",
})

# Exact/low-value strings that leak from CRT/ATL/compiler/library boilerplate.
CRT_SUBSTRINGS = (
    "this program cannot be run in dos mode",
    "this program must be run under win32",
    "xx.cpp", "libgcj_s.dll", "ecs.office.com", "g.live.com",
    "clients.config.office.net", "tzres.dll", "winsock2\\parameters",
    "slscr.update.microsoft.com", ".c.lencr.org", "digicert.com", "ocsp.",
    "crl.", "sectigo.com", "verisign.com", "globalsign.com",
    "letsencrypt.org", "microsoft visual c++ runtime library", "runtime error!",
    "tloss error", "sing error", "domain error", "- unable to initialize heap",
    "- not enough space for", "- pure virtual function call",
    "- unable to open console device", "- unexpected heap error",
    "- unexpected multithread lock error", "- floating point not loaded",
    "active version of the microsoft .net runtime",
    "please contact the application's support team",
    "a buffer overrun has been detected", "internal state.  the program cannot safely",
    "now be terminated.", "requested the runtime to terminate it in an unusual way",
    "<program name unknown>", "corexitprocess", "mscoree.dll", "flssetvalue",
    "flsgetvalue", "flsalloc", "flsfree", "getprocesswindowstation",
    "getuserobjectinformation", "getactivewindow", "getlastactivepopup",
    "vc20xc00u", "pppppppp", "t2wwvpvsw", "t.;t$$t(", "h((((                  h",
    "abcdefghijklmnopqrstuvwxyz", "application/octet-stream", "text/plain",
    "text/html", "application/xml", "image/gif", "image/jpeg", "no_proxy",
    "http_proxy", "all_proxy", "ftp@example.com", "example.com",
    "curl.haxx.se", "no error", "unknown error %d", "multipart/form-data",
    "content-disposition:", "/etc/ssl/certs/ca-certificates.crt",
    "getprocaddress", "loadlibrary", "virtualalloc", "virtualprotect",
    "writeprocessmemory", "createremotethread", "createthread",
    "getmodulehandle", "isdebuggerpresent", "checkremotedebuggerpresent",
    "freelibrary", "exitprocess", "getlasterror", "setlasterror",
    "getcurrentprocess", "getcurrentthread", "getprocaddressforcaller",
)

CRT_EXACT = frozenset({
    "runtime error", "program:", "kernel32.dll", "user32.dll",
    "advapi32.dll", "ntdll.dll", "ws2_32.dll",
    "abcdefghijklmnopqrstuvwxyz", "e+000", "(null)", "getprocaddress",
})

# CamelCase WinAPI-shaped identifiers: behavioral plumbing, not family markers.
_API_SHAPE = re.compile(
    r"^(?:Nt|Zw|Rtl|WSA|Get|Set|Create|Open|Close|Read|Write|Load|Free|Alloc|"
    r"Virtual|Heap|File|Find|Enum|Reg|Query|Delete|Remove|Initialize|"
    r"Uninitialize|Is|Has|Can|Wait|Sleep|Exit|Terminate|Start|Stop|Send|Recv|"
    r"Receive|Connect|Socket|Execute|Shell|Register|Unregister|Crypt|BCrypt|"
    r"Adjust|Change|Move|Copy|Compare|Convert|Format|Message|Dialog|Show|"
    r"Update|Draw|Paint|Peek|Translate|Dispatch|End|Begin|Destroy|Replace|"
    r"Enable|Disable|Insert|Append|Cancel|Release|Reset|Select|Parse|Print|"
    r"Refresh|Validate|Verify|Call|Commit|Flush|Map|Unmap|Track|Expand|"
    r"Interlocked|Try|Acquire|Unlock|Exchange|Increment|Decrement|Signal|"
    r"Setup|Teardown|Resolve|Suspend|Resume|Restore|Save|Submit|Encode|"
    r"Decode|Duplicate|Attach|Detach|Notify|Kill|Pt|Reply|Post|Enqueue|"
    r"Dequeue|Def|Broadcast)[A-Z0-9_][A-Za-z0-9_]{0,40}$")

_HEX_PREFIX_RE = re.compile(r"^[0-9a-f]{4,16}[._-](.+)$", re.I)


def _normalize_host(value: str) -> str:
    raw = str(value or "").strip().strip(".,;:()[]{}<>`\"'")
    if not raw:
        return ""
    if "://" in raw:
        try:
            raw = urlsplit(raw).hostname or ""
        except Exception:
            raw = raw.split("://", 1)[-1].split("/", 1)[0]
    raw = raw.split("/", 1)[0]
    if raw.startswith("["):
        raw = raw.split("]", 1)[0].lstrip("[")
    elif raw.count(":") == 1:
        head, _, tail = raw.partition(":")
        if tail.isdigit():
            raw = head
    return raw.rstrip(".").lower()


def is_background_host(value: str) -> bool:
    """True for OS telemetry/update/PKI/CDN/example hosts that are not C2."""
    raw = str(value or "").strip()
    if not raw:
        return True
    low = _normalize_host(raw)
    if not low:
        return True
    # If the input was a URL/path, also inspect the raw lower form for noise
    # substrings before canonicalising.
    raw_low = raw.lower()
    if low in BACKGROUND_HOST_EXACT:
        return True
    dotted = "." + low if not low.startswith(".") else low
    if dotted.endswith(BACKGROUND_SUFFIXES):
        return True
    if low.startswith(("ocsp.", "crl.")):
        return True
    for token in (
            "ecs.office.com", "g.live.com", "slscr.update.microsoft.com",
            ".lencr.org", "ocsp.", "crl.", "digicert.com", "sectigo.com",
            "globalsign.com", "verisign.com", "letsencrypt.org",
            ".microsoft.com", ".office.com", ".office.net"):
        if token in raw_low or token in low:
            return True
    return False


def is_os_or_frida_path(value: str) -> bool:
    """True for Windows OS DLL reads, Frida instrumentation paths/agents."""
    raw = str(value or "").strip().strip('"').strip("'")
    if not raw:
        return True
    low = raw.replace("/", "\\").lower()
    for prefix in ("\\\\?\\", "\\??\\"):
        if low.startswith(prefix):
            low = low[len(prefix):]
    if _FRIDA_TEMP_RE.search(low) or low.endswith("\\frida"):
        return True
    if any(tok in low for tok in _HARNESS_NOISE_SUBSTRINGS):
        return True
    if _HARNESS_TEMP_FILE_RE.search(low):
        return True
    if _BARE_GENERIC_DIR_RE.match(low):
        return True
    base = low.rsplit("\\", 1)[-1]
    for marker in _FRIDA_FILE_MARKERS:
        if marker in base or marker in low:
            # symsrv.dll is OS symbol-server noise only in frida/temp context;
            # still never a malware payload when pe-sieve dumped it.
            return True
    if base == "tzres.dll" or base.endswith("\\tzres.dll"):
        return True
    if "winsock2\\parameters" in low:
        return True
    if low.startswith(_OS_PATH_PREFIXES):
        # System32/SysWOW64/WinSxS DLLs are OS reads/patched OS modules.
        if base.endswith((".dll", ".mui", ".nls", ".sys")):
            return True
        # Direct OS/harness module names under system dirs.
        if base in OS_MODULE_NAMES:
            return True
    if base in OS_MODULE_NAMES:
        # A bare OS DLL name is noise ONLY if not a sample-created payload
        # path outside system directories; the caller (correlation/yara)
        # treats bare module dumps as OS/Frida modules.
        return True
    if base.startswith(("api-ms-win-", "ext-ms-win-")):
        return True
    return False


def is_os_module_name(name: str) -> bool:
    """True when a pe-sieve module/dump filename names a Windows OS module."""
    raw = str(name or "").strip().strip('"').strip("'")
    if not raw:
        return False
    base = raw.replace("/", "\\").rsplit("\\", 1)[-1].lower()
    candidates = {base}
    m = _HEX_PREFIX_RE.match(base)
    if m:
        candidates.add(m.group(1).lower())
    for cand in list(candidates):
        stem = cand.rsplit(".", 1)[0] if "." in cand else cand
        if cand in OS_MODULE_NAMES or stem in {x.rsplit(".", 1)[0] for x in OS_MODULE_NAMES}:
            return True
        if cand.startswith(("api-ms-win-", "ext-ms-win-")):
            return True
        if ".frida-agent." in cand or ".frida-helper." in cand:
            return True
    return False


def is_generic_api_or_crt_string(value: str) -> bool:
    """True for CRT/compiler/API boilerplate and universal PE noise strings."""
    s = str(value or "").strip()
    if not s:
        return True
    low = s.lower()
    if low in CRT_EXACT or low in {
            "the", "and", "for", "this", "that", "with", "from", "you", "your",
            "have", "will", "can", "not", "are", "was", "were", "has", "had",
            "program", "file", "files", "data", "user", "system", "windows",
            "microsoft", "error", "runtime", "version", "copyright", "software",
            "application", "cannot", "could", "would", "should"}:
        return True
    if any(tok in low for tok in CRT_SUBSTRINGS):
        return True
    if low.startswith((
            "<?xml", "<assembly", "<dependency", "<dependentassembly",
            "<trustinfo", "<compatibility", "<requestedexecutionlevel",
            "<description", "version=", "type=", "manifestversion=",
            "software\\microsoft", "error : ", "error: ", "unable to ",
            "invalid parameter passed to ", "isolationaware ",
            "\\internet explorer", "hardware\\", "system\\currentcontrolset",
            "software\\", 'name=\\"', 'id=\\"', 'classid=\\"', 'progid=\\"',
            'path=\\"', 'file=\\"', 'key=\\"')):
        return True
    if re.fullmatch(r"r60\d{2}", low):
        return True
    if _API_SHAPE.match(s) and len(s) < 48:
        return True
    if s.startswith("?") or re.fullmatch(r"\.[a-z0-9_$]+", low):
        return True
    if re.fullmatch(r"[A-Z]{8,}", s):
        return True
    if s.startswith("_") and len(s) >= 8:
        return True
    if re.match(r"^v\d+\.\d+(\.\d+)?$", low):
        return True
    if low.startswith("#") and low[1:] in (
            "strings", "us", "blob", "~", "guid", "methods", "fields",
            "custom", "pdb", "ti"):
        return True
    if re.fullmatch(r"[hmsdmy]{1,4}([:/\-.][hmsdmy]{1,4})+", low):
        return True
    if s.startswith("http") and is_background_host(s):
        return True
    if is_os_or_frida_path(s):
        return True
    return False


__all__ = [
    "BACKGROUND_HOST_EXACT", "BACKGROUND_SUFFIXES", "CRT_EXACT",
    "CRT_SUBSTRINGS", "OS_MODULE_NAMES", "is_background_host",
    "is_generic_api_or_crt_string", "is_os_module_name",
    "is_os_or_frida_path",
]

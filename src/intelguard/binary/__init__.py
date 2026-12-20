"""Static executable triage.

IntelGuard fed five whole-file numbers (size, sections, entry point, imports,
entropy) into a regression trained on a ChatGPT-generated dataset, then reported
"99.9% accuracy" on that same synthetic distribution. IntelGuard2 instead reports
*evidence*: each indicator is a concrete, verifiable property of the file
(packer section names, writable+executable sections, process-injection API
sets, embedded URLs...), mapped to MITRE ATT&CK, and combined with a noisy-OR
so the score is explainable line by line. Optional YARA rules add signature
matches. It is a triage aid, not an antivirus verdict.
"""

from __future__ import annotations

import hashlib
import math
import re
from collections import Counter
from datetime import UTC, datetime
from pathlib import Path

from ..models import BinaryReport, Indicator

PACKER_SECTIONS = {
    "upx0": "UPX", "upx1": "UPX", "upx2": "UPX", ".aspack": "ASPack", ".adata": "ASPack", ".petite": "Petite",
    ".nsp0": "NsPack", ".nsp1": "NsPack", ".mpress1": "MPRESS", ".mpress2": "MPRESS", ".themida": "Themida",
    ".vmp0": "VMProtect", ".vmp1": "VMProtect", ".enigma1": "Enigma", "pec2": "PECompact", ".packed": "generic",
}

API_GROUPS: list[tuple[str, str, set[str], int, float, list[str]]] = [
    # id, title, apis, min matches, weight, ATT&CK
    ("process-injection", "Process injection API set",
     {"VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread", "NtUnmapViewOfSection", "QueueUserAPC",
      "SetThreadContext", "NtWriteVirtualMemory", "RtlCreateUserThread"}, 2, 0.45, ["T1055"]),
    ("keylogging", "Keyboard capture APIs", {"SetWindowsHookExA", "SetWindowsHookExW", "GetAsyncKeyState",
                                             "GetKeyboardState"}, 2, 0.35, ["T1056.001"]),
    ("anti-debug", "Anti-debugging checks", {"IsDebuggerPresent", "CheckRemoteDebuggerPresent",
                                             "NtQueryInformationProcess", "OutputDebugStringA"}, 2, 0.15, ["T1622"]),
    ("download-exec", "Download-and-execute capability", {"URLDownloadToFileA", "URLDownloadToFileW",
                                                         "InternetOpenUrlA", "InternetOpenUrlW", "WinHttpOpen",
                                                         "ShellExecuteA", "ShellExecuteW", "WinExec"}, 2, 0.3, ["T1105"]),
    ("credential-access", "Credential access APIs", {"CredEnumerateA", "CredEnumerateW", "LsaRetrievePrivateData",
                                                     "MiniDumpWriteDump", "CryptUnprotectData"}, 1, 0.35, ["T1003", "T1555"]),
    ("encryption-traversal", "File encryption with directory traversal (ransomware pattern)",
     {"CryptEncrypt", "BCryptEncrypt", "CryptGenKey", "FindFirstFileW", "FindNextFileW", "MoveFileExW"}, 4, 0.4, ["T1486"]),
    ("service-persistence", "Service / registry persistence", {"CreateServiceA", "CreateServiceW",
                                                               "RegSetValueExA", "RegSetValueExW", "RegCreateKeyExW"}, 2, 0.15, ["T1543.003", "T1547.001"]),
    ("token-manipulation", "Privilege / token manipulation", {"AdjustTokenPrivileges", "OpenProcessToken",
                                                              "DuplicateTokenEx", "ImpersonateLoggedOnUser"}, 2, 0.2, ["T1134"]),
    ("dynamic-resolution", "Runtime API resolution", {"LoadLibraryA", "LoadLibraryW", "GetProcAddress",
                                                      "LdrLoadDll"}, 2, 0.05, ["T1106"]),
]

STRING_RULES: list[tuple[str, str, re.Pattern[bytes], float, list[str]]] = [
    ("encoded-powershell", "Encoded PowerShell command", re.compile(rb"powershell[^\n]{0,40}-e(nc|ncodedcommand)?\s", re.I), 0.4, ["T1059.001"]),
    ("run-key", "Registry Run-key persistence path", re.compile(rb"Software\\Microsoft\\Windows\\CurrentVersion\\Run", re.I), 0.25, ["T1547.001"]),
    ("shadow-delete", "Shadow-copy deletion command", re.compile(rb"vssadmin(\.exe)?\s+delete\s+shadows|wmic\s+shadowcopy\s+delete", re.I), 0.55, ["T1490"]),
    ("tor", "Tor .onion address", re.compile(rb"[a-z2-7]{16,56}\.onion", re.I), 0.3, ["T1090.003"]),
    ("crypto-wallet", "Cryptocurrency wallet address", re.compile(rb"\b(bc1[a-z0-9]{25,39}|[13][a-km-zA-HJ-NP-Z1-9]{25,34})\b"), 0.15, ["T1486"]),
    ("mimikatz", "Credential-dumping tool strings", re.compile(rb"sekurlsa::|mimikatz|lsadump::", re.I), 0.6, ["T1003.001"]),
]

URL_RE = re.compile(rb"https?://[\w.-]{4,}(?::\d+)?(?:/[\w./%?=&-]*)?", re.I)
IP_RE = re.compile(rb"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")


def shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = Counter(data)
    n = len(data)
    return -sum(c / n * math.log2(c / n) for c in counts.values())


def noisy_or(weights: list[float]) -> float:
    miss = 1.0
    for w in weights:
        miss *= 1 - w
    return 1 - miss


def verdict_for(score: int) -> str:
    if score >= 70:
        return "malicious-likely"
    if score >= 40:
        return "suspicious"
    if score >= 15:
        return "low-risk"
    return "clean"


def _strings_indicators(data: bytes, indicators: list[Indicator]) -> list[str]:
    interesting: list[str] = []
    for sid, title, rx, w, attack in STRING_RULES:
        if m := rx.search(data):
            indicators.append(Indicator(id=f"string.{sid}", title=title, weight=w, attack=attack,
                                        detail=m.group(0)[:120].decode(errors="replace")))
    urls = {u.decode(errors="replace") for u in URL_RE.findall(data)}
    benign = ("microsoft.com", "verisign.com", "digicert.com", "w3.org", "sectigo.com", "globalsign", "symantec", "xmlsoap.org")
    urls = {u for u in urls if not any(b in u.lower() for b in benign)}
    ips = {i.decode() for i in IP_RE.findall(data) if not i.startswith((b"0.", b"127.", b"255.")) and not i.endswith(b".0")}
    if urls:
        indicators.append(Indicator(id="string.urls", title="Embedded URLs", weight=min(0.08 * len(urls), 0.25),
                                    detail=", ".join(sorted(urls)[:5]), attack=["T1071.001"]))
    if ips:
        indicators.append(Indicator(id="string.ips", title="Embedded IP addresses", weight=min(0.05 * len(ips), 0.2),
                                    detail=", ".join(sorted(ips)[:5])))
    interesting.extend(sorted(urls)[:20])
    interesting.extend(sorted(ips)[:20])
    return interesting


def analyze_bytes(data: bytes, filename: str = "sample", yara_rules: Path | None = None) -> BinaryReport:
    report = BinaryReport(
        filename=filename, size=len(data), md5=hashlib.md5(data).hexdigest(),
        sha1=hashlib.sha1(data).hexdigest(), sha256=hashlib.sha256(data).hexdigest(),
        file_type="unknown", entropy=round(shannon_entropy(data), 3),
    )
    indicators: list[Indicator] = []

    if data[:2] == b"MZ":
        _analyze_pe(data, report, indicators)
    elif data[:4] == b"\x7fELF":
        report.file_type = "ELF"
    elif data[:4] in (b"\xcf\xfa\xed\xfe", b"\xca\xfe\xba\xbe"):
        report.file_type = "Mach-O"

    if report.file_type != "PE" and report.entropy > 7.5 and report.size > 4096:
        indicators.append(Indicator(id="file.high-entropy", title="Whole-file entropy near random", weight=0.3,
                                    detail=f"entropy {report.entropy:.2f}/8 (encrypted or compressed)", attack=["T1027"]))

    report.strings_of_interest = _strings_indicators(data, indicators)

    if yara_rules is not None:
        try:
            import yara  # type: ignore[import-not-found]

            rules = yara.compile(filepath=str(yara_rules)) if yara_rules.is_file() else yara.compile(
                filepaths={p.stem: str(p) for p in yara_rules.glob("*.yar*")})
            for m in rules.match(data=data):
                report.yara_matches.append(m.rule)
                indicators.append(Indicator(id=f"yara.{m.rule}", title=f"YARA rule matched: {m.rule}", weight=0.6,
                                            detail=", ".join(m.tags) or "signature match"))
        except ImportError:
            pass

    report.indicators = sorted(indicators, key=lambda i: i.weight, reverse=True)
    report.score = round(100 * noisy_or([i.weight for i in indicators]))
    report.verdict = verdict_for(report.score)
    return report


def analyze_file(path: Path, yara_rules: Path | None = None) -> BinaryReport:
    return analyze_bytes(path.read_bytes(), path.name, yara_rules)


def _analyze_pe(data: bytes, report: BinaryReport, ind: list[Indicator]) -> None:
    import pefile

    try:
        pe = pefile.PE(data=data, fast_load=False)
    except pefile.PEFormatError as exc:
        report.file_type = "PE (malformed)"
        ind.append(Indicator(id="pe.malformed", title="Malformed PE headers", weight=0.3, detail=str(exc)[:200],
                             attack=["T1027"]))
        return

    report.file_type = "PE32+" if pe.OPTIONAL_HEADER.Magic == 0x20B else "PE32"
    report.file_type += " DLL" if pe.FILE_HEADER.Characteristics & 0x2000 else " executable"
    try:
        report.imphash = pe.get_imphash() or None
    except Exception:
        report.imphash = None

    ep = pe.OPTIONAL_HEADER.AddressOfEntryPoint
    ep_section = None
    for idx, s in enumerate(pe.sections):
        name = s.Name.rstrip(b"\x00").decode(errors="replace")
        ent = s.get_entropy()
        chars = s.Characteristics
        w, x = bool(chars & 0x80000000), bool(chars & 0x20000000)
        contains_ep = s.VirtualAddress <= ep < s.VirtualAddress + max(s.Misc_VirtualSize, s.SizeOfRawData)
        if contains_ep:
            ep_section = (idx, name, w)
        report.sections.append({
            "name": name, "virtual_size": s.Misc_VirtualSize, "raw_size": s.SizeOfRawData,
            "entropy": round(ent, 3), "flags": ("R" if chars & 0x40000000 else "-") + ("W" if w else "-") + ("X" if x else "-"),
            "entry_point": contains_ep,
        })
        if name.lower() in PACKER_SECTIONS:
            ind.append(Indicator(id=f"pe.packer.{name.lower()}", title=f"Packer section ({PACKER_SECTIONS[name.lower()]})",
                                 weight=0.35, detail=f"section `{name}`", attack=["T1027.002"]))
        if w and x:
            ind.append(Indicator(id=f"pe.wx.{idx}", title="Writable and executable section", weight=0.25,
                                 detail=f"section `{name}` is RWX (self-modifying / unpacking stub)", attack=["T1027.002"]))
        if ent > 7.2 and s.SizeOfRawData > 1024:
            ind.append(Indicator(id=f"pe.entropy.{idx}", title="High-entropy section", weight=0.25,
                                 detail=f"`{name}` entropy {ent:.2f}/8 (packed or encrypted payload)", attack=["T1027"]))
        if s.SizeOfRawData == 0 and s.Misc_VirtualSize > 65536 and x:
            ind.append(Indicator(id=f"pe.empty-exec.{idx}", title="Empty-on-disk executable section", weight=0.25,
                                 detail=f"`{name}` has no raw data but {s.Misc_VirtualSize} bytes in memory", attack=["T1027.002"]))

    if ep_section is None and ep:
        ind.append(Indicator(id="pe.ep-outside", title="Entry point outside all sections", weight=0.35,
                             detail=f"RVA 0x{ep:x}", attack=["T1027"]))
    elif ep_section is not None:
        idx, name, writable = ep_section
        if idx == len(pe.sections) - 1 and len(pe.sections) > 1:
            ind.append(Indicator(id="pe.ep-last", title="Entry point in last section", weight=0.2,
                                 detail=f"entry point lives in `{name}`, typical of appended packer stubs", attack=["T1027.002"]))
        if writable:
            ind.append(Indicator(id="pe.ep-writable", title="Entry point in writable section", weight=0.2,
                                 detail=f"`{name}` is writable", attack=["T1027.002"]))

    imported: set[str] = set()
    for entry in getattr(pe, "DIRECTORY_ENTRY_IMPORT", []):
        dll = entry.dll.decode(errors="replace")
        names = [i.name.decode(errors="replace") for i in entry.imports if i.name]
        report.imports[dll] = names
        imported.update(names)
    total_imports = sum(len(v) for v in report.imports.values())
    if total_imports < 10 and not pe.FILE_HEADER.Characteristics & 0x2000:
        ind.append(Indicator(id="pe.few-imports", title="Very small import table", weight=0.2,
                             detail=f"{total_imports} imported functions; real APIs are likely resolved at runtime",
                             attack=["T1027", "T1106"]))
    for gid, title, apis, min_hits, w, attack in API_GROUPS:
        hits = sorted(imported & apis)
        if len(hits) >= min_hits:
            ind.append(Indicator(id=f"api.{gid}", title=title, weight=w, detail=", ".join(hits), attack=attack))

    sec_dir = pe.OPTIONAL_HEADER.DATA_DIRECTORY[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_SECURITY"]]
    report.signed = sec_dir.VirtualAddress != 0 and sec_dir.Size > 0
    if not report.signed:
        ind.append(Indicator(id="pe.unsigned", title="No Authenticode signature", weight=0.05,
                             detail="unsigned binaries deserve more scrutiny, but many legitimate tools are unsigned"))

    ts = pe.FILE_HEADER.TimeDateStamp
    if ts and datetime.fromtimestamp(ts, UTC) > datetime.now(UTC):
        ind.append(Indicator(id="pe.future-timestamp", title="Compile timestamp in the future", weight=0.15,
                             detail=datetime.fromtimestamp(ts, UTC).isoformat(), attack=["T1070.006"]))

    overlay_start = pe.get_overlay_data_start_offset()
    if overlay_start is not None and not report.signed:
        overlay = data[overlay_start:]
        if len(overlay) > 1024 and shannon_entropy(overlay[:1 << 20]) > 7.2:
            ind.append(Indicator(id="pe.overlay", title="Large high-entropy overlay", weight=0.25,
                                 detail=f"{len(overlay)} bytes appended after the image (embedded payload?)", attack=["T1027.009"]))
    pe.close()

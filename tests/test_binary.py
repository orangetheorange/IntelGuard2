import os
import struct

from intelguard.binary import analyze_bytes, noisy_or, shannon_entropy


def build_pe(sections: list[tuple[bytes, int, bytes]], entry_section: int = 0) -> bytes:
    """Build a minimal, valid PE32 with the given (name, characteristics, data) sections."""
    file_align, sect_align = 0x200, 0x1000
    n = len(sections)
    dos = b"MZ" + b"\x00" * 58 + struct.pack("<I", 0x40)
    coff = struct.pack("<HHIIIHH", 0x14C, n, 0x5F000000, 0, 0, 0xE0, 0x0102)
    headers_size = 0x200
    raw_ptr, rva = headers_size, sect_align
    sect_headers, bodies, rvas = b"", b"", []
    for name, chars, data in sections:
        raw_size = (len(data) + file_align - 1) // file_align * file_align
        sect_headers += struct.pack("<8sIIIIIIHHI", name.ljust(8, b"\x00"), max(len(data), 1), rva, raw_size,
                                    raw_ptr, 0, 0, 0, 0, chars)
        bodies += data.ljust(raw_size, b"\x00")
        rvas.append(rva)
        raw_ptr += raw_size
        rva += (max(len(data), 1) + sect_align - 1) // sect_align * sect_align
    opt = struct.pack("<HBBIIIIIIIIIHHHHHHIIIIHHIIIIII",
                      0x10B, 14, 0, 0, 0, 0, rvas[entry_section], rvas[0], 0, 0x400000, sect_align, file_align,
                      6, 0, 0, 0, 6, 0, 0, rva, headers_size, 0, 2, 0, 0x100000, 0x1000, 0x100000, 0x1000, 0, 16)
    opt += b"\x00" * (16 * 8)
    header = dos + b"PE\x00\x00" + coff + opt + sect_headers
    return header.ljust(headers_size, b"\x00") + bodies


CODE = 0x60000020  # RX code
RWX = 0xE0000020


def test_entropy_and_noisy_or():
    assert shannon_entropy(b"\x00" * 100) == 0
    assert 7.9 < shannon_entropy(os.urandom(65536)) <= 8
    assert noisy_or([]) == 0
    assert round(noisy_or([0.5, 0.5]), 2) == 0.75


def test_benign_pe_scores_low():
    pe = build_pe([(b".text", CODE, b"\x90\xc3" * 300)])
    rep = analyze_bytes(pe, "hello.exe")
    assert rep.file_type == "PE32 executable"
    assert rep.sections[0]["name"] == ".text"
    assert rep.sections[0]["entry_point"]
    assert rep.score < 40, rep.indicators
    assert rep.verdict in {"clean", "low-risk"}


def test_packed_pe_is_flagged():
    payload = os.urandom(8192)
    pe = build_pe([(b"UPX0", RWX, b""), (b"UPX1", RWX, payload)], entry_section=1)
    rep = analyze_bytes(pe, "packed.exe")
    ids = {i.id for i in rep.indicators}
    assert "pe.packer.upx1" in ids
    assert any(i.startswith("pe.wx.") for i in ids)
    assert any(i.startswith("pe.entropy.") for i in ids)
    assert "pe.ep-last" in ids
    assert rep.score >= 70
    assert rep.verdict == "malicious-likely"
    assert all(i.attack for i in rep.indicators if i.id.startswith("pe.packer"))


def test_string_indicators():
    blob = b"MZ-not-really " + b"cmd /c vssadmin delete shadows /all /quiet " + b"http://evil.example.net/payload.bin"
    rep = analyze_bytes(blob, "script.bin")
    ids = {i.id for i in rep.indicators}
    assert "string.shadow-delete" in ids
    assert "string.urls" in ids
    assert "http://evil.example.net/payload.bin" in rep.strings_of_interest


def test_non_pe_high_entropy():
    rep = analyze_bytes(b"\x7fELF" + os.urandom(20000), "blob")
    assert rep.file_type == "ELF"
    assert "file.high-entropy" in {i.id for i in rep.indicators}

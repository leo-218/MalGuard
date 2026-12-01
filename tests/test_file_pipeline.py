import pytest
from core.file_analyzer import validate_file, analyze_file
from core.feature_extractor import extract_features
from core.yara_scanner import YaraScanner

def test_unicode_pe_path_and_features(tmp_path, pe_bytes):
    path = tmp_path / "kiểm tra mã độc.exe"
    path.write_bytes(pe_bytes)
    assert validate_file(path) == path
    metadata = analyze_file(path)
    features = extract_features(path)
    assert len(metadata["sha256"]) == 64
    assert features["number_of_sections"] == 1
    assert features["section_details"][0]["name"] == ".text"
    assert features["has_certificate_table"] is False

@pytest.mark.parametrize("data", [b"",b"hello",b"MZ"+b"\x00"*100])
def test_bad_inputs_rejected(tmp_path,data):
    path=tmp_path/"invalid.exe"
    path.write_bytes(data)
    with pytest.raises(ValueError):
        validate_file(path)

def test_oversize_rejected(tmp_path,monkeypatch):
    import core.file_analyzer as module
    monkeypatch.setattr(module,"MAX_FILE_SIZE",10)
    path=tmp_path/"large.exe"
    path.write_bytes(b"x"*11)
    with pytest.raises(ValueError,match="size"):
        validate_file(path)

@pytest.mark.parametrize("rule,strings", [
    ("Anti_Debugging_Indicators",b"IsDebuggerPresent\0CheckRemoteDebuggerPresent"),
    ("Anti_VM_Indicators",b"VMware\0VirtualBox"),
    ("Credential_Access_Indicators",b"lsass.exe\0MiniDumpWriteDump\0OpenProcess"),
    ("Downloader_Indicators",b"URLDownloadToFileW\0CreateProcessW"),
    ("Process_Injection_Indicators",b"OpenProcess\0VirtualAllocEx\0WriteProcessMemory"),
    ("Network_Communication_Indicators",b"InternetOpen\0InternetConnect\0https://example.invalid"),
    ("Registry_Persistence_Indicators",b"CurrentVersion\\Run\0RegSetValueExW"),
    ("Ransomware_Indicators",b"your files have been encrypted\0decrypt your files\0decryption key"),
])
def test_real_rules_with_inert_pe(rule,strings,tmp_path,pe_bytes):
    data=bytearray(pe_bytes)
    data[600:600+len(strings)]=strings
    path=tmp_path/"rule_fixture.exe"
    path.write_bytes(data)
    assert rule in {m["rule"] for m in YaraScanner().scan(path)}

def test_one_api_does_not_prove_injection(tmp_path,pe_bytes):
    data=bytearray(pe_bytes)
    data[600:611]=b"OpenProcess"
    path=tmp_path/"one_api.exe"
    path.write_bytes(data)
    assert "Process_Injection_Indicators" not in {m["rule"] for m in YaraScanner().scan(path)}

def test_yara_evidence_contains_offset_and_bounded_data(tmp_path):
    path=tmp_path/"marker.txt"
    path.write_bytes(b"prefix MALGUARD_TEST_SAMPLE_2026")
    match=next(m for m in YaraScanner().scan(path) if m["test_only"])
    assert match["evidence"][0]["offset"] == 7
    assert len(match["evidence"][0]["preview_hex"]) <= 128

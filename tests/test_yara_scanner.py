from core.yara_scanner import YaraScanner


def test_yara_marker(tmp_path):
    sample = tmp_path / "sample.txt"

    sample.write_text(
        "MALGUARD_TEST_SAMPLE_2026"
    )

    scanner = YaraScanner()
    matches = scanner.scan(sample)

    assert any(
        match["rule"] == "MalGuard_Test_Indicator"
        for match in matches
    )


def test_clean_text(tmp_path):
    sample = tmp_path / "clean.txt"

    sample.write_text("Hello World")

    scanner = YaraScanner()

    assert scanner.scan(sample) == []
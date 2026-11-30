rule MalGuard_Test_Indicator
{
    meta:
        description = "Harmless scanner test marker"
        severity = "info"
        test_only = true

    strings:
        $marker = "MALGUARD_TEST_SAMPLE_2026" ascii

    condition:
        $marker
}

import "pe"

rule Credential_Access_Indicators
{
    meta:
        description = "Potential credential access indicators"
        author = "MalGuard"
        severity = "high"
        confidence = "medium"
        category = "credential_access"
        mitre_attack = "T1003"

    strings:
        $target1 = "lsass.exe" ascii wide nocase
        $target2 = "sekurlsa" ascii wide nocase

        $api1 = "MiniDumpWriteDump" ascii wide
        $api2 = "ReadProcessMemory" ascii wide
        $api3 = "OpenProcess" ascii wide

    condition:
        pe.is_pe and
        any of ($target*) and
        2 of ($api*)
}
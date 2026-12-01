import "pe"

rule Process_Injection_Indicators
{
    meta:
        description = "Potential process injection indicators"
        author = "MalGuard"
        severity = "high"
        confidence = "medium"
        category = "process_injection"
        mitre_attack = "T1055"

    strings:
        // Cac API lien quan den thao tac process
        $api1 = "OpenProcess" ascii wide
        $api2 = "VirtualAllocEx" ascii wide
        $api3 = "WriteProcessMemory" ascii wide
        $api4 = "CreateRemoteThread" ascii wide
        $api5 = "NtCreateThreadEx" ascii wide

    condition:
        pe.is_pe and
        $api3 and
        2 of ($api1, $api2, $api4, $api5)
}
import "pe"

rule Registry_Persistence_Indicators
{
    meta:
        description = "Potential registry persistence"
        author = "MalGuard"
        severity = "medium"
        confidence = "medium"
        category = "persistence"
        mitre_attack = "T1547.001"

    strings:
        // Registry Run va RunOnce
        $reg1 = "CurrentVersion\\Run" ascii wide nocase
        $reg2 = "CurrentVersion\\RunOnce" ascii wide nocase

        // API thay doi Registry
        $api1 = "RegSetValueExA" ascii wide
        $api2 = "RegSetValueExW" ascii wide
        $api3 = "RegCreateKeyExA" ascii wide
        $api4 = "RegCreateKeyExW" ascii wide

    condition:
        pe.is_pe and
        any of ($reg*) and
        any of ($api*)
}
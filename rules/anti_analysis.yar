import "pe"

rule Anti_Debugging_Indicators
{
    meta:
        description = "Potential anti-debugging indicators"
        author = "MalGuard"
        severity = "medium"
        confidence = "low"
        category = "anti_analysis"
        mitre_attack = "T1622"

    strings:
        $debug1 = "IsDebuggerPresent" ascii wide
        $debug2 = "CheckRemoteDebuggerPresent" ascii wide
        $debug3 = "NtQueryInformationProcess" ascii wide
        $debug4 = "OutputDebugString" ascii wide

    condition:
        pe.is_pe and
        2 of ($debug*)
}


rule Anti_VM_Indicators
{
    meta:
        description = "Potential virtualization awareness"
        author = "MalGuard"
        severity = "medium"
        confidence = "low"
        category = "anti_analysis"
        mitre_attack = "T1497.001"

    strings:
        $vm1 = "VMware" ascii wide nocase
        $vm2 = "VirtualBox" ascii wide nocase
        $vm3 = "VBoxGuest" ascii wide nocase
        $vm4 = "VMTools" ascii wide nocase
        $vm5 = "VBOX HARDDISK" ascii wide nocase

    condition:
        pe.is_pe and
        2 of ($vm*)
}
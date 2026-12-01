import "pe"

rule Downloader_Indicators
{
    meta:
        description = "Potential downloader indicators"
        author = "MalGuard"
        severity = "medium"
        confidence = "medium"
        category = "downloader"
        mitre_attack = "T1105"

    strings:
        $download1 = "URLDownloadToFileA" ascii wide
        $download2 = "URLDownloadToFileW" ascii wide

        $exec1 = "ShellExecuteA" ascii wide
        $exec2 = "ShellExecuteW" ascii wide
        $exec3 = "CreateProcessA" ascii wide
        $exec4 = "CreateProcessW" ascii wide
        $exec5 = "WinExec" ascii wide

    condition:
        pe.is_pe and
        any of ($download*) and
        any of ($exec*)
}
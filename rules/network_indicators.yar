import "pe"

rule Network_Communication_Indicators
{
    meta:
        description = "Network communication indicators"
        author = "MalGuard"
        severity = "low"
        confidence = "low"
        category = "network"

    strings:
        // Windows network APIs
        $net1 = "InternetOpen" ascii wide
        $net2 = "InternetConnect" ascii wide
        $net3 = "HttpSendRequest" ascii wide
        $net4 = "WinHttpOpen" ascii wide
        $net5 = "WinHttpConnect" ascii wide
        $net6 = "WinHttpSendRequest" ascii wide

        // URL indicators
        $url1 = "http://" ascii wide nocase
        $url2 = "https://" ascii wide nocase

    condition:
        pe.is_pe and
        2 of ($net*) and
        any of ($url*)
}

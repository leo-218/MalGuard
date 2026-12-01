import "pe"

rule Ransomware_Indicators
{
    meta:
        description = "Potential ransomware-related strings"
        author = "MalGuard"
        severity = "high"
        confidence = "medium"
        category = "ransomware"
        mitre_attack = "T1486"

    strings:
        // Cac chuoi thuong gap trong ransom note
        $note1 = "your files have been encrypted" ascii wide nocase
        $note2 = "decrypt your files" ascii wide nocase
        $note3 = "decryption key" ascii wide nocase
        $note4 = "ransom payment" ascii wide nocase
        $note5 = "recover your files" ascii wide nocase

        // Chi bao lien quan den ma hoa
        $crypto1 = "CryptEncrypt" ascii wide
        $crypto2 = "BCryptEncrypt" ascii wide

    condition:
        pe.is_pe and
        (
            3 of ($note*) or
            (
                2 of ($note*) and
                any of ($crypto*)
            )
        )
}
import "pe"

rule UPX_Section_Indicator
{
    meta:
        description = "PE contains UPX section names"
        severity = "low"
        confidence = "low"

    condition:
        pe.is_pe and
        for any i in (0..pe.number_of_sections - 1):
        (
            pe.sections[i].name == "UPX0" or
            pe.sections[i].name == "UPX1"
        )
}
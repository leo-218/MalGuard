import "pe"
import "math"

rule Writable_Executable_Section
{
    meta:
        description = "PE contains a writable executable section"
        severity = "medium"
        confidence = "low"

    condition:
        pe.is_pe and
        for any i in (0..pe.number_of_sections - 1):
        (
            pe.sections[i].characteristics &
                pe.SECTION_MEM_WRITE != 0
            and
            pe.sections[i].characteristics &
                pe.SECTION_MEM_EXECUTE != 0
        )
}

rule High_Entropy_Executable_Section
{
    meta:
        description = "High entropy executable section"
        severity = "medium"
        confidence = "low"
        category = "pe_anomaly"

    condition:
        pe.is_pe and
        for any i in (0..pe.number_of_sections - 1):
        (
            pe.sections[i].raw_data_size > 4096
            and
            (pe.sections[i].characteristics &
                pe.SECTION_MEM_EXECUTE) != 0
            and
            math.entropy(
                pe.sections[i].raw_data_offset,
                pe.sections[i].raw_data_size
            ) > 7.2
        )
}

rule Suspicious_PE_Sections
{
    meta:
        description = "Unusual PE section names"
        author = "MalGuard"
        severity = "medium"
        confidence = "low"
        category = "pe_anomaly"

    condition:
        pe.is_pe and
        pe.number_of_sections > 0 and

        for any i in (0..pe.number_of_sections - 1):
        (
            pe.sections[i].name == ".packed" or
            pe.sections[i].name == ".aspack" or
            pe.sections[i].name == ".vmp0" or
            pe.sections[i].name == ".vmp1" or
            pe.sections[i].name == ".themida"
        )
}
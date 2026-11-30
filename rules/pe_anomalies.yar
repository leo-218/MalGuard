import "pe"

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
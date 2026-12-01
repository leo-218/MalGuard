"""Human-readable labels in exact EMBER v2 order; hashes remain hash buckets."""

def ember_feature_names():
    names = ["bytes.frequency[{}]".format(i) for i in range(256)]
    names += ["byte_entropy.bucket[{}]".format(i) for i in range(256)]
    names += ["strings.count", "strings.mean_length", "strings.printable_count"]
    names += ["strings.character_frequency[{}]".format(i + 32) for i in range(96)]
    names += ["strings.entropy", "strings.paths", "strings.urls", "strings.registry", "strings.MZ"]
    names += ["general." + n for n in (
        "size", "virtual_size", "has_debug", "exports", "imports", "has_relocations",
        "has_resources", "has_signature", "has_tls", "symbols")]
    names += ["header.timestamp"]
    for group in ("machine", "characteristics", "subsystem", "dll_characteristics", "magic"):
        names += ["header.{}.hash_bucket[{}]".format(group, i) for i in range(10)]
    names += ["header." + n for n in (
        "major_image_version", "minor_image_version", "major_linker_version", "minor_linker_version",
        "major_os_version", "minor_os_version", "major_subsystem_version", "minor_subsystem_version",
        "size_of_code", "size_of_headers", "size_of_heap_commit")]
    names += ["sections." + n for n in ("count", "empty", "unnamed", "read_execute", "write")]
    for group in ("sizes", "entropy", "virtual_sizes", "entry_name", "entry_characteristics"):
        names += ["sections.{}.hash_bucket[{}]".format(group, i) for i in range(50)]
    names += ["imports.libraries.hash_bucket[{}]".format(i) for i in range(256)]
    names += ["imports.functions.hash_bucket[{}]".format(i) for i in range(1024)]
    names += ["exports.hash_bucket[{}]".format(i) for i in range(128)]
    for directory in ("export", "import", "resource", "exception", "certificate", "relocation",
                      "debug", "architecture", "global_ptr", "tls", "load_config", "bound_import",
                      "iat", "delay_import", "clr"):
        names += ["directories." + directory + ".size", "directories." + directory + ".rva"]
    if len(names) != 2381:
        raise ValueError("Invalid EMBER v2 feature names")
    return names

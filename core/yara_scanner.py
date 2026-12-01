import hashlib
from pathlib import Path
import yara
from config import RULES_DIR, YARA_TIMEOUT, MAX_FILE_SIZE

class YaraScanner:
    def __init__(self, rules_dir=None):
        root = Path(rules_dir or RULES_DIR)
        sources, digest = {}, hashlib.sha256()
        for path in sorted(root.rglob("*")):
            if path.is_file() and path.suffix.lower() in {".yar", ".yara"}:
                source = path.read_text(encoding="utf-8-sig")
                if not source.strip():
                    continue
                namespace = path.relative_to(root).as_posix()
                sources[namespace] = source
                digest.update(namespace.encode("utf-8") + b"\0" + source.encode("utf-8") + b"\0")
        if not sources:
            raise ValueError("No YARA rules found")
        self.rules = yara.compile(sources=sources)
        self.rule_file_count = len(sources)
        self.rule_count = sum(1 for _ in self.rules)
        self.ruleset_sha256 = digest.hexdigest()

    def scan(self, file_path):
        path = Path(file_path)
        if path.stat().st_size > MAX_FILE_SIZE:
            raise ValueError("File exceeds size limit")
        matches = self.rules.match(data=path.read_bytes(), timeout=YARA_TIMEOUT)
        results = []
        for match in matches:
            evidence = []
            for string in match.strings:
                for instance in string.instances:
                    if len(evidence) >= 20:
                        break
                    raw = bytes(instance.matched_data)
                    evidence.append({"identifier": string.identifier, "offset": instance.offset,
                                     "matched_length": instance.matched_length,
                                     "preview_hex": raw[:64].hex()})
            results.append({
                "rule": match.rule, "namespace": match.namespace,
                "severity": match.meta.get("severity", "unknown"),
                "confidence": match.meta.get("confidence", "unknown"),
                "description": match.meta.get("description", ""),
                "category": match.meta.get("category", "uncategorized"),
                "mitre_attack": match.meta.get("mitre_attack", ""),
                "test_only": match.meta.get("test_only", False),
                "evidence": evidence})
        return results

import argparse
import json
import yara

from core.file_analyzer import analyze_file
from core.feature_extractor import extract_features
from core.yara_scanner import YaraScanner

def main():
    parser = argparse.ArgumentParser(
        description="MalGuard Static Malware Analyzer"
    )

    parser.add_argument("file")

    args = parser.parse_args()

    try:
        metadata = analyze_file(args.file)

        features = extract_features(args.file)

        scanner = YaraScanner()

        matches = scanner.scan(args.file)
        
        result = {
            "metadata": metadata,
            "features": features,
            "matches": matches  
        }

        print(json.dumps(result, indent=4))

    except (OSError, ValueError, yara.Error) as error:
        print(f"Analysis failed: {error}")
        return 1

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
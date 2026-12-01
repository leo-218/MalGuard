import argparse
import json

from core.hybrid_engine import HybridEngine
from core.report_generator import generate_report

def main():
    parser = argparse.ArgumentParser(
        description="MalGuard Static Malware Analyzer"
    )

    parser.add_argument("file", help="Path to a Windows PE file to analyze")

    args = parser.parse_args()

    try:
        engine = HybridEngine()

        result = engine.analyze(args.file, explain=True)

        report_path = generate_report(result)

        print(f"\nReport generated: {report_path}")

    except Exception as error:
        print(f"Analysis failed: {error}")
        return 1

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
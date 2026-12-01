import argparse
import json
import sys
from core.analysis_service import analyze_in_subprocess
from core.report_generator import generate_report

def main():
    parser = argparse.ArgumentParser(description="MalGuard static Windows PE analyzer")
    parser.add_argument("file", help="PE file to analyze; never executed")
    parser.add_argument("--no-explain", action="store_true", help="Skip optional SHAP")
    parser.add_argument("--json", action="store_true", help="Print result JSON")
    args = parser.parse_args()
    try:
        result = analyze_in_subprocess(args.file, explain=not args.no_explain)
        report = generate_report(result)
        if args.json:
            print(json.dumps(result, indent=2, ensure_ascii=True, allow_nan=False))
        else:
            print("{} | risk: {}".format(result["classification"], result["risk_score"]))
            print("Report: {}".format(report))
        return 0 if result["status"] == "completed" else 2
    except Exception as exc:
        print("Analysis failed: {}".format(exc), file=sys.stderr)
        return 1

if __name__ == "__main__":
    raise SystemExit(main())

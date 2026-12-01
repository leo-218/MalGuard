"""One short-lived application process per file, supervised by analysis_service."""
import argparse
import json
import sys
import traceback
from pathlib import Path
from core.input_errors import InputFileAccessError

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("input")
    parser.add_argument("output")
    parser.add_argument("--explain", action="store_true")
    args = parser.parse_args()
    try:
        from core.file_analyzer import validate_file
        validate_file(args.input)
    except OSError as exc:
        payload = InputFileAccessError.from_os_error("worker_input", exc).as_payload()
    except ValueError as exc:
        payload = {"ok": False, "kind": "input", "message": str(exc)}
    else:
        try:
            from core.hybrid_engine import HybridEngine
            result = HybridEngine().analyze(args.input, explain=args.explain)
            payload = {"ok": True, "result": result}
        except OSError as exc:
            payload = InputFileAccessError.from_os_error("worker_analysis", exc).as_payload()
        except Exception as exc:
            traceback.print_exc(file=sys.stderr)
            payload = {"ok": False, "kind": "internal", "message": str(exc)}
    Path(args.output).write_text(json.dumps(payload, ensure_ascii=False, allow_nan=False), encoding="utf-8")

if __name__ == "__main__":
    main()

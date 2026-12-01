"""Run parsers outside the web process and enforce an end-to-end deadline."""
import json
import os
import signal
import subprocess
import sys
import tempfile
from pathlib import Path
from config import BASE_DIR, ANALYSIS_TIMEOUT, MAX_FILE_SIZE
from core.input_errors import InputFileAccessError

class AnalysisUnavailable(RuntimeError):
    pass

def stop_process_tree(process):
    if os.name == "nt":
        subprocess.run(["taskkill", "/PID", str(process.pid), "/T", "/F"],
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False)
    else:
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
    process.kill()
    process.communicate()

def analyze_in_subprocess(file_path, explain=True, timeout=None):
    path = Path(file_path).resolve()
    with tempfile.TemporaryDirectory(prefix="malguard_analysis_") as directory:
        if not path.is_file():
            raise FileNotFoundError("File does not exist")
        try:
            with path.open("rb") as source:
                data = source.read(MAX_FILE_SIZE + 1)
        except OSError as error:
            raise InputFileAccessError.from_os_error("input_read", error) from error
        if not 0 < len(data) <= MAX_FILE_SIZE:
            raise ValueError("File is empty or exceeds size limit")
        snapshot = Path(directory) / ("sample" + path.suffix)
        try:
            snapshot.write_bytes(data)
        except OSError as error:
            raise InputFileAccessError.from_os_error("snapshot_write", error) from error
        output = Path(directory) / "result.json"
        command = [sys.executable, "-B", "-m", "core.analysis_worker", str(snapshot), str(output)]
        if explain:
            command.append("--explain")
        options = {"start_new_session": True} if os.name != "nt" else {}
        process = subprocess.Popen(command, cwd=str(BASE_DIR), stdout=subprocess.PIPE,
                                   stderr=subprocess.PIPE, encoding="utf-8", errors="replace", **options)
        try:
            stdout, stderr = process.communicate(timeout=ANALYSIS_TIMEOUT if timeout is None else timeout)
        except subprocess.TimeoutExpired as exc:
            stop_process_tree(process)
            raise TimeoutError("Analysis exceeded its time limit") from exc
        if process.returncode or not output.is_file():
            raise AnalysisUnavailable("Analysis worker failed: " + (stderr or stdout).strip()[-2000:])
        payload = json.loads(output.read_text(encoding="utf-8"))
    if not payload.get("ok"):
        if payload.get("kind") == "file_access":
            raise InputFileAccessError(payload.get("operation", "worker_input"),
                                       payload.get("errno"), payload.get("winerror"))
        if payload.get("kind") == "input":
            raise ValueError(payload["message"])
        raise AnalysisUnavailable(payload.get("message", "Analysis unavailable"))
    payload["result"]["metadata"]["file_name"] = path.name
    return payload["result"]

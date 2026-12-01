import json
import subprocess
import tempfile
from pathlib import Path
import numpy as np
from config import EMBER_PYTHON, EMBER_TIMEOUT, EMBER_FEATURE_VERSION, EMBER_FEATURE_DIM
from core.file_analyzer import validate_file

def validate_worker_info(info, expected):
    if not isinstance(info, dict):
        raise ValueError("Invalid worker metadata")
    for key in ("feature_version", "feature_dim", "extractor_sha256", "lief_version", "sklearn_version", "numpy_version"):
        if key in expected and info.get(key) != expected[key]:
            raise ValueError("EMBER worker mismatch for {}: expected {!r}, got {!r}".format(
                key, expected[key], info.get(key)))

class EmberExtractor:
    def __init__(self, python_executable=None, timeout=None, expected=None):
        self.python = Path(python_executable or EMBER_PYTHON).resolve()
        self.worker = Path(__file__).with_name("ember_worker.py")
        self.timeout = EMBER_TIMEOUT if timeout is None else timeout
        self.expected = dict(expected or {})
        self.expected.update(feature_version=EMBER_FEATURE_VERSION, feature_dim=EMBER_FEATURE_DIM)
        for path in (self.python, self.worker):
            if not path.is_file():
                raise FileNotFoundError("EMBER runtime not found: {}. Run scripts/setup.ps1 or set MALGUARD_EMBER_PYTHON.".format(path))
        self.runtime = None

    def _run(self, arguments):
        try:
            result = subprocess.run(
                [str(self.python), "-B", "-I", str(self.worker)] + list(arguments),
                capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=self.timeout)
        except subprocess.TimeoutExpired as exc:
            raise TimeoutError("EMBER extraction timed out") from exc
        if result.returncode:
            raise RuntimeError("EMBER worker failed: {}".format((result.stderr or result.stdout).strip()[-4000:]))
        try:
            info = json.loads(result.stdout.strip().splitlines()[-1])
        except (ValueError, IndexError) as exc:
            raise RuntimeError("Invalid EMBER worker response") from exc
        validate_worker_info(info, self.expected)
        self.runtime = info
        return info

    def check_runtime(self):
        return self._run(["--info"])

    def extract(self, file_path):
        path = Path(validate_file(file_path)).resolve()
        with tempfile.TemporaryDirectory(prefix="malguard_ember_") as tmp:
            output = Path(tmp) / "features.npy"
            self._run([str(path), str(output)])
            if not output.is_file():
                raise RuntimeError("EMBER worker did not produce features")
            features = np.asarray(np.load(output, allow_pickle=False), dtype=np.float32)
        if features.shape != (EMBER_FEATURE_DIM,) or not np.isfinite(features).all():
            raise ValueError("Invalid EMBER feature vector")
        return features

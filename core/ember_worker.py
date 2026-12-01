"""Legacy process boundary; sample files are read as data, never executed."""
import argparse
import hashlib
import json
import sys
from pathlib import Path
# -I excludes the script directory: add only our trusted project root.
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

def runtime_info():
    import lief
    import numpy as np
    import sklearn
    from vendor.ember_features import PEFeatureExtractor
    from config import EXTRACTOR_PATH, EMBER_LIEF_VERSION
    if lief.__version__.split("-")[0] != EMBER_LIEF_VERSION:
        raise RuntimeError("EMBER worker requires LIEF {}".format(EMBER_LIEF_VERSION))
    extractor = PEFeatureExtractor(feature_version=2, print_feature_warning=False)
    return extractor, {
        "python": sys.version.split()[0], "lief_version": lief.__version__,
        "numpy_version": np.__version__, "sklearn_version": sklearn.__version__,
        "feature_version": 2, "feature_dim": extractor.dim,
        "extractor_sha256": hashlib.sha256(EXTRACTOR_PATH.read_bytes()).hexdigest(),
        "backend": "vendored-ember-v2",
    }

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--info", action="store_true")
    parser.add_argument("input", nargs="?")
    parser.add_argument("output", nargs="?")
    args = parser.parse_args()
    extractor, info = runtime_info()
    if args.info:
        print(json.dumps(info))
        return
    if not args.input or not args.output:
        parser.error("INPUT and OUTPUT required unless --info is used")
    import numpy as np
    from config import MAX_FILE_SIZE, EMBER_FEATURE_DIM
    path = Path(args.input)
    if not 0 < path.stat().st_size <= MAX_FILE_SIZE:
        raise ValueError("Invalid input file size")
    data = path.read_bytes()
    if not data.startswith(b"MZ"):
        raise ValueError("Input is not an MZ/PE file")
    raw = extractor.raw_features(data)
    if raw["general"]["vsize"] <= 0 or not raw["header"]["coff"]["machine"]:
        raise ValueError("EMBER could not parse the PE file")
    features = np.asarray(extractor.process_raw_features(raw), dtype=np.float32)
    if features.shape != (EMBER_FEATURE_DIM,) or not np.isfinite(features).all():
        raise ValueError("Invalid EMBER feature vector")
    np.save(args.output, features, allow_pickle=False)
    print(json.dumps(info))

if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        print("{}: {}".format(type(exc).__name__, ascii(str(exc))), file=sys.stderr)
        sys.exit(1)

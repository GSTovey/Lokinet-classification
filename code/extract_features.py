import argparse
import sys
from pathlib import Path


CODE_ROOT = Path(__file__).resolve().parent
REPO_ROOT = CODE_ROOT.parent
if str(CODE_ROOT) not in sys.path:
    sys.path.insert(0, str(CODE_ROOT))

from feature_extraction.feature import extract_dir
from feature_extraction.pcap_summary import build_training_frame


def main() -> None:
    parser = argparse.ArgumentParser(description="Extract UDP flow features from pcap data.")
    parser.add_argument("--normal-pcap-dir", type=Path, default=REPO_ROOT / "data/normal_pcap")
    parser.add_argument("--lokinet-pcap-dir", type=Path, default=REPO_ROOT / "data/lokinet_pcap")
    parser.add_argument("--normal-feature-dir", type=Path, default=REPO_ROOT / "data/features/normal")
    parser.add_argument("--lokinet-feature-dir", type=Path, default=REPO_ROOT / "data/features/lokinet")
    parser.add_argument("--pcap-feature-dir", type=Path, default=REPO_ROOT / "data/features/pcap_summary")
    parser.add_argument("--overwrite", action="store_true")
    args = parser.parse_args()

    extract_dir(args.normal_pcap_dir, args.normal_feature_dir, args.overwrite)
    extract_dir(args.lokinet_pcap_dir, args.lokinet_feature_dir, args.overwrite)
    build_training_frame(
        args.lokinet_feature_dir,
        args.normal_feature_dir,
        sample_level="pcap",
        pcap_feature_dir=args.pcap_feature_dir,
        write_summary=True,
    )


if __name__ == "__main__":
    main()

import argparse
import os
import sys
import warnings
from pathlib import Path

os.environ.setdefault("LOKY_MAX_CPU_COUNT", "1")

import joblib
from sklearn.ensemble import HistGradientBoostingClassifier
from sklearn.metrics import accuracy_score, classification_report
from sklearn.model_selection import train_test_split

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT / "code") not in sys.path:
    sys.path.insert(0, str(ROOT / "code"))

from feature_extraction.pcap_summary import AGGREGATIONS, LABELS, build_training_frame


warnings.filterwarnings(
    "ignore",
    message="Could not find the number of physical cores.*",
    category=UserWarning,
)


def create_model(sample_level: str):
    return HistGradientBoostingClassifier(
        random_state=42,
        learning_rate=0.06 if sample_level == "pcap" else 0.08,
        max_iter=300 if sample_level == "pcap" else 160,
        max_leaf_nodes=31,
        l2_regularization=0.01 if sample_level == "pcap" else 0.0,
    )


def train_and_eval(
    lokinet_csv_dir: Path,
    normal_csv_dir: Path,
    model_path: Path | None,
    sample_level: str,
    pcap_feature_dir: Path | None,
    write_summary: bool = False,
) -> None:
    data, common = build_training_frame(
        lokinet_csv_dir,
        normal_csv_dir,
        sample_level,
        pcap_feature_dir,
        write_summary=write_summary,
    )
    x = data[common]
    y = data["label"].astype(int)

    x_train, x_test, y_train, y_test = train_test_split(
        x, y, test_size=0.2, random_state=42, stratify=y
    )
    model = create_model(sample_level)
    model.fit(x_train, y_train)
    pred = model.predict(x_test)
    print("=" * 50)
    print("模型评估结果：\n", classification_report(y_test, pred, labels=[0, 1]))
    print("=" * 50)
    print("Test Acc: {0:>6.2%}".format(accuracy_score(y_test, pred)))
    if model_path is not None:
        model_path.parent.mkdir(parents=True, exist_ok=True)
        joblib.dump(
            {
                "model": model,
                "features": common,
                "labels": LABELS,
                "sample_level": sample_level,
                "aggregations": AGGREGATIONS if sample_level == "pcap" else None,
            },
            model_path,
        )


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--normal-feature-dir",
        type=Path,
        default=ROOT / "data/features/normal",
    )
    parser.add_argument(
        "--lokinet-feature-dir",
        type=Path,
        default=ROOT / "data/features/lokinet",
    )
    parser.add_argument(
        "--pcap-feature-dir",
        type=Path,
        default=ROOT / "data/features/pcap_summary",
    )
    parser.add_argument("--sample-level", choices=["pcap", "flow"], default="pcap")
    parser.add_argument(
        "--model-path",
        type=Path,
        default=ROOT / "code/output/models/histgb_lokinet_normal_pcap.joblib",
    )
    parser.add_argument("--write-summary", action="store_true")
    args = parser.parse_args()

    train_and_eval(
        args.lokinet_feature_dir,
        args.normal_feature_dir,
        args.model_path,
        args.sample_level,
        args.pcap_feature_dir,
        write_summary=args.write_summary,
    )


if __name__ == "__main__":
    main()

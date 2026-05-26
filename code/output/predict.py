import argparse
import hashlib
import os
import sys
import uuid
import warnings
from pathlib import Path

os.environ.setdefault("LOKY_MAX_CPU_COUNT", "1")

import joblib
import pandas as pd

CODE_ROOT = Path(__file__).resolve().parents[1]
if str(CODE_ROOT) not in sys.path:
    sys.path.insert(0, str(CODE_ROOT))

from feature_extraction.data import clean_features, read_data
from feature_extraction.feature import create_commands, generate_features
from feature_extraction.pcap_summary import aggregate_csv_file
from output.settings import SETTINGS


warnings.filterwarnings(
    "ignore",
    message="Could not find the number of physical cores.*",
    category=UserWarning,
)

LABEL_NAMES = {
    0: "lokinet",
    1: "normal",
}


def load_model(path):
    model_obj = joblib.load(path)
    if isinstance(model_obj, dict) and "model" in model_obj:
        labels = model_obj.get("labels")
        if labels:
            label_names = {value: key for key, value in labels.items()}
        else:
            label_names = LABEL_NAMES
        return {
            "model": model_obj["model"],
            "features": model_obj.get("features"),
            "sample_level": model_obj.get("sample_level", "flow"),
            "label_names": label_names,
        }
    return {
        "model": model_obj,
        "features": None,
        "sample_level": "flow",
        "label_names": LABEL_NAMES,
    }


def build_feature_paths(source_path, target_dir):
    source_path = Path(source_path)
    target_dir = Path(target_dir)
    target_dir.mkdir(parents=True, exist_ok=True)
    if source_path.is_file():
        digest = hashlib.sha1(str(source_path.resolve()).encode("utf-8")).hexdigest()[:12]
        output_name = f"{source_path.stem}_{digest}_{uuid.uuid4().hex[:8]}.csv"
        return [source_path], [target_dir / output_name]
    input_paths, output_paths = create_commands(source_path, target_dir)
    return [Path(path) for path in input_paths], [Path(path) for path in output_paths]


def feature_process(source_path, target_dir):
    input_paths, output_paths = build_feature_paths(source_path, target_dir)
    generate_features([str(path) for path in input_paths], [str(path) for path in output_paths])
    return output_paths


def data_processs(path_or_paths):
    if isinstance(path_or_paths, (list, tuple)):
        frames = [pd.read_csv(path) for path in path_or_paths if Path(path).exists()]
        if not frames:
            raise ValueError(f"no feature csv found: {path_or_paths}")
        datas = pd.concat(frames, ignore_index=True)
    else:
        datas = read_data(path_or_paths)
    datas = clean_features(datas)
    return datas


def select_model_features(datas, feature_names):
    if feature_names is None:
        return datas
    missing = [name for name in feature_names if name not in datas.columns]
    if missing:
        raise ValueError(f"missing model features: {missing}")
    return datas[feature_names]


def pcap_data_process(output_paths):
    frames = []
    total_flows = 0
    for path in output_paths:
        frame, flow_count = aggregate_csv_file(Path(path))
        frames.append(frame)
        total_flows += flow_count
    if not frames:
        raise ValueError(f"no feature csv found: {output_paths}")
    return pd.concat(frames, ignore_index=True).fillna(0), total_flows


def predict(source_path=None):
    source_path = source_path if source_path is not None else SETTINGS.SOURCE_PATH
    model_info = load_model(SETTINGS.MODEL_PATH)
    output_paths = feature_process(source_path, SETTINGS.TARGET_PATH)
    if model_info["sample_level"] == "pcap":
        datas, _ = pcap_data_process(output_paths)
    else:
        datas = data_processs(output_paths)
    datas = select_model_features(datas, model_info["features"])
    result = model_info["model"].predict(datas).tolist()
    return result


def predict_summary(file_path, model_path=SETTINGS.MODEL_PATH):
    model_info = load_model(model_path)
    model = model_info["model"]
    label_names = model_info["label_names"]
    output_paths = feature_process(file_path, SETTINGS.TARGET_PATH)
    if model_info["sample_level"] == "pcap":
        datas, total_flows = pcap_data_process(output_paths)
    else:
        datas = data_processs(output_paths)
        total_flows = len(datas)
    datas = select_model_features(datas, model_info["features"])

    predictions = model.predict(datas)
    counts = pd.Series(predictions).value_counts().to_dict()
    if hasattr(model, "predict_proba"):
        probabilities = model.predict_proba(datas)
        mean_probabilities = probabilities.mean(axis=0)
        class_probabilities = {
            label_names.get(int(label), str(label)): float(mean_probabilities[index])
            for index, label in enumerate(model.classes_)
        }
        predicted_label = int(model.classes_[mean_probabilities.argmax()])
        confidence = float(mean_probabilities.max())
    else:
        predicted_label = int(pd.Series(predictions).mode().iloc[0])
        confidence = counts[predicted_label] / len(predictions)
        class_probabilities = {
            label_names.get(int(label), str(label)): count / len(predictions)
            for label, count in counts.items()
        }

    return {
        "file": str(Path(file_path).resolve()),
        "predicted_type": label_names.get(predicted_label, str(predicted_label)),
        "confidence": confidence,
        "sample_level": model_info["sample_level"],
        "total_flows": int(total_flows),
        "flow_counts": {
            label_names.get(int(label), str(label)): int(count)
            for label, count in sorted(counts.items())
        },
        "class_probabilities": class_probabilities,
    }


def main():
    parser = argparse.ArgumentParser(description="Predict traffic type for a pcap file.")
    parser.add_argument("--file", type=Path, required=True, help="pcap file to predict")
    parser.add_argument("--model-path", type=Path, default=SETTINGS.MODEL_PATH)
    args = parser.parse_args()

    summary = predict_summary(args.file, args.model_path)
    print(f"文件: {summary['file']}")
    print(f"预测类型: {summary['predicted_type']}")
    print(f"置信度: {summary['confidence']:.2%}")
    print(f"流数量: {summary['total_flows']}")
    print("类别平均概率:")
    for label, probability in summary["class_probabilities"].items():
        print(f"  {label}: {probability:.2%}")
    if summary["sample_level"] == "pcap":
        print("文件级别预测数量:")
    else:
        print("流级别预测数量:")
    for label, count in summary["flow_counts"].items():
        print(f"  {label}: {count}")


if __name__ == "__main__":
    main()

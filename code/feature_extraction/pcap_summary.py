from pathlib import Path

import pandas as pd
from pandas.errors import EmptyDataError


DROP_COLUMNS = {
    "src_ip",
    "dst_ip",
    "src_port",
    "dst_port",
    "protocol",
    "timestamp",
    "label",
    "source_file",
}
LABELS = {
    "lokinet": 0,
    "normal": 1,
}
AGGREGATIONS = ("mean", "std", "min", "max", "median")


def read_csvs(path: Path, label: int) -> pd.DataFrame:
    frames = []
    paths = [path] if path.is_file() else sorted(path.glob("*.csv"))
    for csv_path in paths:
        try:
            df = pd.read_csv(csv_path)
        except EmptyDataError:
            continue
        if len(df) == 0:
            continue
        df["label"] = label
        frames.append(df)
    if not frames:
        raise ValueError(f"no rows found in {path}")
    return pd.concat(frames, ignore_index=True)


def clean_numeric_features(data: pd.DataFrame, features: list[str]) -> pd.DataFrame:
    data[features] = data[features].apply(pd.to_numeric, errors="coerce")
    data = data.replace([float("inf"), float("-inf")], pd.NA)
    data = data.dropna(subset=features + ["label"], how="any")
    data[features] = data[features].astype(float)
    return data


def build_flow_training_frame(
    lokinet_csv_dir: Path, normal_csv_dir: Path
) -> tuple[pd.DataFrame, list[str]]:
    lokinet = read_csvs(lokinet_csv_dir, LABELS["lokinet"])
    normal = read_csvs(normal_csv_dir, LABELS["normal"])
    common = [
        c for c in lokinet.columns if c in normal.columns and c not in DROP_COLUMNS
    ]
    data = pd.concat(
        [
            lokinet[common + ["label"]],
            normal[common + ["label"]],
        ],
        ignore_index=True,
    )
    data = data.drop_duplicates(ignore_index=True)
    data = clean_numeric_features(data, common)
    if not common:
        raise ValueError("no shared feature columns found for lokinet and normal data")
    if data["label"].nunique() < 2:
        raise ValueError("training data must contain both lokinet and normal rows")
    return data, common


def aggregate_feature_frame(df: pd.DataFrame) -> tuple[pd.DataFrame, int]:
    if df.empty:
        raise ValueError("no UDP flow features extracted")

    columns = [c for c in df.columns if c not in DROP_COLUMNS]
    numeric = df[columns].apply(pd.to_numeric, errors="coerce")
    numeric = numeric.replace([float("inf"), float("-inf")], pd.NA)
    numeric = numeric.dropna(axis=1, how="all")
    if numeric.empty:
        raise ValueError("no usable numeric features extracted")

    row = {}
    summaries = {
        "mean": numeric.mean(numeric_only=True),
        "std": numeric.std(numeric_only=True).fillna(0),
        "min": numeric.min(numeric_only=True),
        "max": numeric.max(numeric_only=True),
        "median": numeric.median(numeric_only=True),
    }
    for suffix in AGGREGATIONS:
        for column, value in summaries[suffix].items():
            row[f"{column}_{suffix}"] = value
    return pd.DataFrame([row]).fillna(0), len(df)


def aggregate_csv_file(csv_path: Path) -> tuple[pd.DataFrame, int]:
    try:
        df = pd.read_csv(csv_path)
    except EmptyDataError as exc:
        raise ValueError(f"no UDP flow features extracted from {csv_path}") from exc
    try:
        return aggregate_feature_frame(df)
    except ValueError as exc:
        raise ValueError(f"{exc} from {csv_path}") from exc


def aggregate_csvs(path: Path, label: int) -> pd.DataFrame:
    rows = []
    for csv_path in sorted(path.glob("*.csv")):
        try:
            frame, _ = aggregate_csv_file(csv_path)
        except ValueError:
            continue
        row = frame.iloc[0].to_dict()
        row["source_file"] = csv_path.name
        row["label"] = label
        rows.append(row)

    if not rows:
        raise ValueError(f"no rows found in {path}")
    return pd.DataFrame(rows)


def write_pcap_feature_sets(
    lokinet: pd.DataFrame, normal: pd.DataFrame, output_dir: Path
) -> None:
    for name, frame in (("lokinet", lokinet), ("normal", normal)):
        target_dir = output_dir / name
        target_dir.mkdir(parents=True, exist_ok=True)
        frame.to_csv(target_dir / "summary.csv", index=False)


def build_pcap_training_frame(
    lokinet_csv_dir: Path,
    normal_csv_dir: Path,
    output_dir: Path | None = None,
    write_summary: bool = False,
) -> tuple[pd.DataFrame, list[str]]:
    lokinet = aggregate_csvs(lokinet_csv_dir, LABELS["lokinet"])
    normal = aggregate_csvs(normal_csv_dir, LABELS["normal"])
    if output_dir is not None and write_summary:
        write_pcap_feature_sets(lokinet, normal, output_dir)

    common = sorted((set(lokinet.columns) & set(normal.columns)) - DROP_COLUMNS)
    data = pd.concat(
        [
            lokinet[common + ["label"]],
            normal[common + ["label"]],
        ],
        ignore_index=True,
    )
    data = data.replace([float("inf"), float("-inf")], pd.NA).fillna(0)
    data[common] = data[common].astype(float)
    if not common:
        raise ValueError("no shared aggregate feature columns found")
    if data["label"].nunique() < 2:
        raise ValueError("training data must contain both lokinet and normal rows")
    return data, common


def build_training_frame(
    lokinet_csv_dir: Path,
    normal_csv_dir: Path,
    sample_level: str = "pcap",
    pcap_feature_dir: Path | None = None,
    write_summary: bool = False,
) -> tuple[pd.DataFrame, list[str]]:
    if sample_level == "flow":
        return build_flow_training_frame(lokinet_csv_dir, normal_csv_dir)
    if sample_level == "pcap":
        return build_pcap_training_frame(
            lokinet_csv_dir, normal_csv_dir, pcap_feature_dir, write_summary
        )
    raise ValueError(f"unsupported sample level: {sample_level}")

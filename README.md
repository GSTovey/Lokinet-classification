# Lokinet Classification

Lokinet Classification is a Python project for classifying network traffic as Lokinet or normal traffic from pcap captures. It extracts flow-level features from pcap files, trains a scikit-learn classifier, and provides command-line prediction utilities for new captures.

## What This Project Does

- Extracts UDP flow features from pcap files with the local feature extraction pipeline.
- Builds pcap-level summary features for model training.
- Trains a `HistGradientBoostingClassifier` model to distinguish Lokinet traffic from normal traffic.
- Predicts the traffic type of a new pcap file and reports confidence, flow counts, and class probabilities.
- Includes Docker files for running the project in a Python 3.11 environment.

Raw pcap files are intentionally not tracked in Git. Keep local captures under `data/lokinet_pcap/`, `data/normal_pcap/`, or another local-only directory.

## Project Layout

```text
code/
  extract_features.py        Extract features from local pcap datasets
  run.py                     Train the classifier
  predict.py                 Predict one pcap file from the command line
  feature_extraction/        Feature extraction and pcap aggregation code
  output/
    models/                  Trained model artifacts
    predict.py               Prediction implementation
data/
  features/                  Extracted CSV features used for training
  lokinet_pcap/              Local Lokinet pcap files, ignored by Git
  normal_pcap/               Local normal pcap files, ignored by Git
Dockerfile
docker-compose.yml
docker-requirements.txt
```

## Requirements

- Python 3.11
- Dependencies listed in `docker-requirements.txt`
- Local pcap files if you want to regenerate features from raw captures

Install dependencies locally:

```powershell
python -m pip install -r docker-requirements.txt
```

## Usage

### 1. Prepare Local Data

Place raw captures locally. These files are ignored by Git and should not be committed.

```text
data/lokinet_pcap/
data/normal_pcap/
```

### 2. Extract Features

Run this when you need to regenerate CSV features from local pcap files:

```powershell
python code/extract_features.py --overwrite
```

By default this reads:

- `data/lokinet_pcap/`
- `data/normal_pcap/`

and writes:

- `data/features/lokinet/`
- `data/features/normal/`
- `data/features/pcap_summary/`

### 3. Train the Model

Train with the existing extracted feature CSV files:

```powershell
python code/run.py
```

The default model output is:

```text
code/output/models/histgb_lokinet_normal_pcap.joblib
```

You can change the sample level or paths:

```powershell
python code/run.py --sample-level pcap --model-path code/output/models/model.joblib
```

### 4. Predict a Pcap File

Use the trained model to classify a new local pcap:

```powershell
python code/predict.py --file path\to\sample.pcap
```

The command prints the predicted type, confidence, flow count, and class probabilities.

### 5. Run with Docker

Build the image:

```powershell
docker build -t lokinet-classification .
```

Run a container:

```powershell
docker compose up -d
```

The Docker image does not include raw pcap files. Mount or copy local captures at runtime if you need to run prediction against private pcap data inside the container.

## Git Data Policy

Do not commit raw pcap files. The repository ignores:

- `*.pcap`, `*.pcapng`, and common compressed pcap formats
- local pcap data directories
- Python caches
- generated temporary prediction outputs
- large local archive files such as `*.tar`

Commit code, documentation, model definitions, and small derived artifacts only when they are safe to share.

from pathlib import Path


REPO_ROOT = Path(__file__).resolve().parents[2]
CODE_ROOT = Path(__file__).resolve().parents[1]


class Settings:
    def __init__(self):
        self.SOURCE_PATH = REPO_ROOT / "data" / "pcap" / "uploads"
        self.TARGET_PATH = CODE_ROOT / "output" / "temp"
        self.MODEL_PATH = REPO_ROOT / "code" / "output" / "models" / "histgb_lokinet_normal_pcap.joblib"


SETTINGS = Settings()

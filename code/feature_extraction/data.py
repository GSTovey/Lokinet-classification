import os

import pandas as pd


def read_data(source_path):
    files = os.listdir(source_path)
    datas = []
    for num, file in enumerate(files):
        path = os.path.join(source_path, file)
        data = pd.read_csv(path)
        if num == 0:
            datas = data
        else:
            datas = pd.concat([datas, data])
    return datas


def clean_features(datas):
    datas = datas.drop(columns=["src_ip", "dst_ip", "timestamp"])
    return datas

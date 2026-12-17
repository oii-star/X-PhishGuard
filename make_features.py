# run the extractor on all 500 samples and save the numbers to data/features.csv
import time
import pandas as pd
from extractor import extract, FEATURE_NAMES

data = pd.read_csv("data/dataset.csv", dtype={"serial_number": str})
print("samples:", len(data))

rows = []
start = time.time()
for i, row in data.iterrows():
    with open("data/html/" + row["serial_number"] + ".txt", "rb") as f:
        html = f.read()
    rows.append(extract(row["url"], html))
    if len(rows) % 100 == 0:
        print("done", len(rows))
took = time.time() - start

features = pd.DataFrame(rows, columns=FEATURE_NAMES)
features["label"] = data["label"].values
features["split"] = data["split"].values
features.to_csv("data/features.csv", index=False)

print()
print("features per sample:", len(FEATURE_NAMES))
print("total time:", round(took, 1), "sec")
print("average per page:", round(took / len(data) * 1000), "ms")
print()

# quick look: average value of each feature for legit (0) and phishing (1)
print(features.groupby("label")[FEATURE_NAMES].mean().round(2).T)

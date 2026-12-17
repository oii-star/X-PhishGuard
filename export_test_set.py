# export_test_set.py
# runs on the GATEWAY (ubuntu)
# copies the 400 test samples (the ones the model never saw in training)
# into one small package, so kali can send them to the gateway in the benchmark
import os
import shutil
import tarfile
import pandas as pd

OUT = "kali_pack"

data = pd.read_csv("data/dataset.csv", dtype={"serial_number": str})
test = data[data["split"] == "test"]
print("test samples:", len(test))
print(test["label"].value_counts())

os.makedirs(OUT + "/test_html", exist_ok=True)

# only 3 columns are needed on kali
test[["serial_number", "url", "label"]].to_csv(OUT + "/test_set.csv", index=False)

# the pages stay as .txt so nobody opens them in a browser by mistake
for serial in test["serial_number"]:
    shutil.copy("data/html/" + serial + ".txt", OUT + "/test_html/" + serial + ".txt")

# one compressed file is easier to copy with scp than 400 files
with tarfile.open("kali_pack.tar.gz", "w:gz") as tar:
    tar.add(OUT)

size_mb = os.path.getsize("kali_pack.tar.gz") / 1024 / 1024
print("saved kali_pack.tar.gz,", round(size_mb, 1), "MB")

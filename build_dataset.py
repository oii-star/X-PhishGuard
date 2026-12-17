# build a balanced dataset (1000 phishing + 1000 legit) from CompPhish
# (version 1 used 250 + 250, we made it bigger to reduce bias)
import os
import zipfile
import pandas as pd
from sklearn.model_selection import train_test_split

N_PER_CLASS = 1000
MIN_SIZE = 500   # skip pages that are almost empty (dead links, error pages)

mapping = pd.read_excel("data/Mapping_File.xlsx")
mapping["serial_number"] = mapping["serial_number"].astype(int).astype(str)
print("rows in mapping file:", len(mapping))

z = zipfile.ZipFile("data/All_HTML.zip")

# files inside the zip are named like 123.txt
# so we make a dict: serial number -> file name inside the zip
files = {}
for info in z.infolist():
    name = os.path.basename(info.filename)
    if name.endswith(".txt") and info.file_size >= MIN_SIZE:
        serial = name.replace(".txt", "")
        files[serial] = info.filename
print("html files in zip (bigger than", MIN_SIZE, "bytes):", len(files))

# keep only the urls that have a usable html file
mapping = mapping[mapping["serial_number"].isin(files.keys())]
print("urls with usable html:", len(mapping))
print(mapping["label"].value_counts())

# random pick, random_state=42 so we get the same samples every time
phish = mapping[mapping["label"] == 1].sample(N_PER_CLASS, random_state=42)
legit = mapping[mapping["label"] == 0].sample(N_PER_CLASS, random_state=42)
data = pd.concat([phish, legit])

# 80% for training, 20% kept aside for testing (and for the kali demo)
train, test = train_test_split(data, test_size=0.2, stratify=data["label"], random_state=42)
train = train.copy()
test = test.copy()
train["split"] = "train"
test["split"] = "test"
data = pd.concat([train, test])

# copy only the chosen pages out of the zip, as .txt (never as .html)
os.makedirs("data/html", exist_ok=True)
for serial in data["serial_number"]:
    content = z.read(files[serial])
    with open("data/html/" + serial + ".txt", "wb") as f:
        f.write(content)
z.close()

data.to_csv("data/dataset.csv", index=False)

print()
print("saved", len(data), "samples to data/dataset.csv")
print(data.groupby(["split", "label"]).size())

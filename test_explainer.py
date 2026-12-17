# try the explainer on the 100 test samples:
# show 2 full examples, count the risk levels, and draw one shap chart
import pandas as pd
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

from explainer import analyze

data = pd.read_csv("data/dataset.csv", dtype={"serial_number": str})
test = data[data["split"] == "test"]


def read_html(serial):
    with open("data/html/" + serial + ".txt", "rb") as f:
        return f.read()


def show(row):
    result = analyze(row["url"], read_html(row["serial_number"]))
    real = "phishing" if row["label"] == 1 else "legit"
    print("real label :", real)
    print("probability:", result["probability"])
    print("risk       :", result["risk"], "->", result["action"])
    print("time       :", result["time_ms"], "ms")
    print("why:")
    for r in result["reasons"]:
        if r["impact"] > 0:
            arrow = "+ raises risk"
        else:
            arrow = "- lowers risk"
        print("   ", arrow, " ", r["text"], " (", r["impact"], ")")
    print()
    return result


# one phishing and one legit example (urls are not printed on purpose)
phish_row = test[test["label"] == 1].iloc[0]
legit_row = test[test["label"] == 0].iloc[0]
print("===== example 1 =====")
example = show(phish_row)
print("===== example 2 =====")
show(legit_row)

# run all 100 and count the levels for each real class
rows = []
for i, row in test.iterrows():
    r = analyze(row["url"], read_html(row["serial_number"]))
    rows.append({"label": row["label"], "risk": r["risk"], "ms": r["time_ms"]})
rows = pd.DataFrame(rows)

print("===== all test samples =====")
print(pd.crosstab(rows["label"], rows["risk"]))
print()
print("average time per request (features + model + shap):", round(rows["ms"].mean(), 1), "ms")

# bar chart of the first example's explanation
names = [r["feature"] for r in example["reasons"]][::-1]
impacts = [r["impact"] for r in example["reasons"]][::-1]
colors = ["red" if v > 0 else "green" for v in impacts]
plt.figure(figsize=(7, 3.5))
plt.barh(names, impacts, color=colors)
plt.axvline(0, color="black", linewidth=0.8)
plt.xlabel("SHAP value (red = towards phishing, green = towards legit)")
plt.title("Why this page got risk = " + example["risk"] + " (p = " + str(example["probability"]) + ")")
plt.savefig("shap_example.png", dpi=150, bbox_inches="tight")
print("saved shap_example.png")

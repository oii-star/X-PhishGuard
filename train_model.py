# train 3 models on the same features, compare them on the test set,
# save the random forest for the gateway,
# and train a second random forest that only uses the url features
# (used when a request comes without html)
import time
import joblib
import pandas as pd
import matplotlib
matplotlib.use("Agg")   # the gateway has no screen, so we draw straight into a file
import matplotlib.pyplot as plt

from sklearn.ensemble import RandomForestClassifier
from sklearn.tree import DecisionTreeClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler
from sklearn.metrics import accuracy_score, precision_score, recall_score, f1_score
from sklearn.metrics import confusion_matrix, ConfusionMatrixDisplay

from extractor import FEATURE_NAMES, URL_FEATURES

df = pd.read_csv("data/features.csv")
train = df[df["split"] == "train"]
test = df[df["split"] == "test"]
y_train = train["label"]
y_test = test["label"]
print("train:", len(train), " test:", len(test))
print()


def scores(name, y_true, pred, train_time, predict_ms):
    tn, fp, fn, tp = confusion_matrix(y_true, pred).ravel()
    return {
        "model": name,
        "accuracy": round(accuracy_score(y_true, pred), 3),
        "precision": round(precision_score(y_true, pred), 3),
        "recall": round(recall_score(y_true, pred), 3),
        "f1": round(f1_score(y_true, pred), 3),
        "fpr": round(fp / (fp + tn), 3),   # legit pages blocked by mistake
        "train_sec": round(train_time, 2),
        "ms_per_sample": round(predict_ms, 3),
    }


models = {
    "Random Forest": RandomForestClassifier(n_estimators=100, random_state=42),
    "Decision Tree": DecisionTreeClassifier(random_state=42),
    # logistic regression needs the numbers on the same scale, so we add a scaler first
    "Logistic Regression": make_pipeline(StandardScaler(), LogisticRegression(max_iter=1000)),
}

results = []
for name, model in models.items():
    start = time.time()
    model.fit(train[FEATURE_NAMES], y_train)
    train_time = time.time() - start

    start = time.time()
    pred = model.predict(test[FEATURE_NAMES])
    predict_ms = (time.time() - start) / len(test) * 1000

    results.append(scores(name, y_test, pred, train_time, predict_ms))

# second model: random forest on the url features only
url_model = RandomForestClassifier(n_estimators=100, random_state=42)
start = time.time()
url_model.fit(train[URL_FEATURES], y_train)
train_time = time.time() - start
start = time.time()
pred = url_model.predict(test[URL_FEATURES])
predict_ms = (time.time() - start) / len(test) * 1000
results.append(scores("RF (URL only)", y_test, pred, train_time, predict_ms))

results = pd.DataFrame(results)
print(results.to_string(index=False))
results.to_csv("results_models.csv", index=False)

# confusion matrix for the main random forest (url + html)
rf = models["Random Forest"]
pred = rf.predict(test[FEATURE_NAMES])
cm = confusion_matrix(y_test, pred)
print()
print("random forest confusion matrix:")
print(cm)

ConfusionMatrixDisplay(cm, display_labels=["Legit", "Phishing"]).plot(cmap="Blues")
plt.title("Random Forest - Confusion Matrix (test set, " + str(len(test)) + " pages)")
plt.savefig("confusion_matrix.png", dpi=150, bbox_inches="tight")

# which features the forest relied on the most
importance = pd.Series(rf.feature_importances_, index=FEATURE_NAMES)
importance = importance.sort_values(ascending=False)
print()
print("top 10 features (random forest):")
print(importance.head(10).round(3).to_string())

joblib.dump(rf, "model.joblib")
joblib.dump(url_model, "url_model.joblib")
print()
print("saved model.joblib, url_model.joblib, results_models.csv, confusion_matrix.png")

# check if all the libraries we need are installed on the gateway
import sys
import platform
from importlib.metadata import version, PackageNotFoundError

print("python version:", sys.version.split()[0])
print("system:", platform.platform())
print()

libs = ["flask", "streamlit", "scikit-learn", "shap", "pandas", "numpy",
        "beautifulsoup4", "joblib", "matplotlib", "openpyxl"]
missing = []

for lib in libs:
    try:
        print(lib, "->", version(lib))
    except PackageNotFoundError:
        print(lib, "-> NOT INSTALLED")
        missing.append(lib)

print()
if len(missing) == 0:
    print("everything is installed")
else:
    print("missing:", missing)

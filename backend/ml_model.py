
import pandas as pd
import joblib

from pathlib import Path
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import Pipeline
from sklearn.model_selection import train_test_split
from sklearn.metrics import classification_report


BASE_DIR = Path(__file__).resolve().parent.parent
DATASET_PATH = BASE_DIR / "dataset" / "prompts.csv"
MODEL_PATH = BASE_DIR / "models" / "prompt_model.pkl"


def train_model():
    data = pd.read_csv(DATASET_PATH)

    X = data["text"].astype(str)
    y = data["label"].astype(int)

    if y.nunique() < 2 or y.value_counts().min() < 2:
        raise ValueError("Dataset needs at least two examples per class.")

    X_train, X_test, y_train, y_test = train_test_split(
        X,
        y,
        test_size=0.25,
        random_state=42,
        stratify=y
    )

    model = Pipeline([
        ("tfidf", TfidfVectorizer(
            lowercase=True,
            ngram_range=(1, 2),
            sublinear_tf=True
        )),
        ("classifier", LogisticRegression(
            max_iter=1000,
            class_weight="balanced"
        ))
    ])

    model.fit(X_train, y_train)

    predictions = model.predict(X_test)

    print("\nMODEL EVALUATION")
    print(classification_report(
        y_test,
        predictions,
        zero_division=0
    ))

    MODEL_PATH.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump(model, MODEL_PATH)

    print(f"Model saved to: {MODEL_PATH}")


def predict_prompt(text: str) -> dict:
    if not MODEL_PATH.exists():
        raise FileNotFoundError(
            "Model not trained. Run train_model() first."
        )

    model = joblib.load(MODEL_PATH)

    probabilities = model.predict_proba([text])[0]
    classes = list(model.classes_)

    suspicious_index = classes.index(1)
    risk_probability = float(probabilities[suspicious_index])

    return {
        "prediction": int(model.predict([text])[0]),
        "risk_probability": round(risk_probability, 4)
    }


if __name__ == "__main__":
    train_model()

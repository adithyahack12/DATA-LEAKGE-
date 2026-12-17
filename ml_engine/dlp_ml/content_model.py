"""TF-IDF + Logistic Regression content classifier for confidential vs normal documents."""

from dataclasses import dataclass
from pathlib import Path
from typing import Sequence

import joblib
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import accuracy_score, f1_score, precision_score, recall_score
from sklearn.model_selection import train_test_split
from sklearn.pipeline import Pipeline

from dlp_ml.pii_detector import make_synthetic_aadhaar


@dataclass(frozen=True)
class ContentPrediction:
    """Classification output for extracted document text."""

    confidential_prob: float
    predicted_label: int
    top_terms: list[str]


def generate_synthetic_content_dataset() -> tuple[list[str], list[int]]:
    """Build a documented synthetic dataset with explicit confidential vs normal labels.

    Labelling policy (to avoid noisy proxy datasets such as raw Enron or SMS spam):
      - Label 1 (confidential): Synthetic HR payroll, KYC records with Aadhaar/PAN,
        internal financial statements, NDA source-code/API key exports, and customer PII tables.
      - Label 0 (normal): Synthetic academic notes, public project announcements,
        generic meeting agendas, software READMEs, and non-sensitive operational logs.
    """
    aadhaar_1 = make_synthetic_aadhaar("23456789012")
    aadhaar_2 = make_synthetic_aadhaar("34567890123")
    aadhaar_3 = make_synthetic_aadhaar("45678901234")

    confidential_templates = [
        f"CONFIDENTIAL HR PAYROLL SHEET Employee ID EMP1042 Salary INR 145000 PAN ABCPK1234F Aadhaar {aadhaar_1}",
        f"KYC Verification Form Customer Name Synthetic User PAN BGHPT4321K UIDAI Aadhaar {aadhaar_2} Bank IFSC SBIN0001234",
        "STRICTLY CONFIDENTIAL Q4 Financial Audit Revenue Breakdown EBITDA margin internal board deck",
        "Private database dump export users_table password_hash reset_token oauth_client_secret production",
        f"Employee onboarding dossier confidential tax declaration Form 16 PAN PQRSX9876M Aadhaar {aadhaar_3}",
        "Internal M&A acquisition valuation term sheet restricted access executive committee only",
        "Customer credit card settlement batch account balance statement IFSC HDFC0004567 wire transfer",
        "Restricted security incident report vulnerability exploit payload internal network credentials",
        "Confidential clinical patient intake chart medical diagnosis prescription insurance policy number",
        "Salary revision appraisal letter confidential CTC bonus payout bank account transfer details",
        "Proprietary algorithm architecture specification trade secret unreleased patent draft",
        "Vendor contract NDA pricing schedule confidential discount terms legal department review",
    ]

    normal_templates = [
        "B.Tech Major Project Weekly Standup Agenda discuss UI layout milestones and sprint demo",
        "Introduction to Python FastAPI documentation tutorial routes dependency injection and Pydantic",
        "College seminar schedule for Friday morning auditorium guest lecture on cloud computing",
        "Shopping list office stationery notebooks whiteboard markers printer paper sticky notes",
        "Open source README installation instructions python -m venv pip install pytest",
        "Weather forecast sunny afternoon light breeze weekend football match schedule",
        "System health log service started listening on port 8000 database connection initialized",
        "Library book catalog programming fundamentals data structures algorithms operating systems",
        "Cafeteria weekly menu rice dal vegetables fruit salad evening tea snacks",
        "Public university notice holiday announcement annual tech fest registration open",
        "Git workflow cheat sheet branch commit pull request merge review checklist",
        "User interface color palette typography spacing guidelines material design components",
    ]

    # Expand with neutral organizational tags across both classes so TF-IDF learns
    # sensitivity terms (confidential, payroll, aadhaar, pan) rather than tag artifacts.
    texts: list[str] = []
    labels: list[int] = []
    departments = ["Engineering", "Finance", "Operations", "HR", "Compliance"]
    quarters = ["Q1", "Q2", "Q3", "Q4"]

    for idx in range(4):
        dept = departments[idx % len(departments)]
        qtr = quarters[idx % len(quarters)]
        tag = f"Unit {dept} Cycle {qtr} Batch-{idx + 1}"
        for doc in confidential_templates:
            texts.append(f"{doc} {tag}")
            labels.append(1)
        for doc in normal_templates:
            texts.append(f"{doc} {tag}")
            labels.append(0)

    return texts, labels


class ContentClassifier:
    """TF-IDF + Logistic Regression classifier for document sensitivity."""

    def __init__(self, pipeline: Pipeline | None = None) -> None:
        lr_kwargs: dict[str, object] = {
            "class_weight": "balanced",
            "max_iter": 1000,
            "random_state": 42,
        }
        if "alpha" in LogisticRegression().get_params():
            lr_kwargs["alpha"] = 0.25
        else:
            lr_kwargs["C"] = 4.0

        self.pipeline: Pipeline = pipeline or Pipeline(
            steps=[
                (
                    "tfidf",
                    TfidfVectorizer(
                        ngram_range=(1, 2),
                        max_features=4000,
                        sublinear_tf=True,
                        stop_words="english",
                    ),
                ),
                ("clf", LogisticRegression(**lr_kwargs)),
            ]
        )

    def fit(self, texts: Sequence[str], labels: Sequence[int]) -> None:
        self.pipeline.fit(list(texts), list(labels))

    def evaluate(self, texts: Sequence[str], labels: Sequence[int]) -> dict[str, float]:
        preds = self.pipeline.predict(list(texts))
        return {
            "accuracy": round(float(accuracy_score(labels, preds)), 4),
            "precision": round(float(precision_score(labels, preds, zero_division=0)), 4),
            "recall": round(float(recall_score(labels, preds, zero_division=0)), 4),
            "f1": round(float(f1_score(labels, preds, zero_division=0)), 4),
        }

    def predict(self, text: str, top_k: int = 5) -> ContentPrediction:
        if not text or not text.strip():
            return ContentPrediction(confidential_prob=0.0, predicted_label=0, top_terms=[])

        probs = self.pipeline.predict_proba([text])[0]
        conf_prob = round(float(probs[1]), 4)
        pred_label = int(conf_prob >= 0.5)

        vectorizer: TfidfVectorizer = self.pipeline.named_steps["tfidf"]
        clf: LogisticRegression = self.pipeline.named_steps["clf"]
        vec = vectorizer.transform([text])
        feature_names = vectorizer.get_feature_names_out()
        coefs = clf.coef_[0]

        scored_terms: list[tuple[float, str]] = []
        for col_idx, tfidf_val in zip(vec.indices, vec.data):
            contribution = float(tfidf_val * coefs[col_idx])
            if contribution > 0:
                scored_terms.append((contribution, str(feature_names[col_idx])))
        scored_terms.sort(reverse=True)
        top_terms = [term for _, term in scored_terms[:top_k]]

        return ContentPrediction(
            confidential_prob=conf_prob,
            predicted_label=pred_label,
            top_terms=top_terms,
        )

    def save(self, path: Path) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        joblib.dump(self.pipeline, path)

    @classmethod
    def load(cls, path: Path) -> "ContentClassifier":
        pipeline = joblib.load(path)
        return cls(pipeline=pipeline)


def train_and_evaluate_content_model() -> tuple[ContentClassifier, dict[str, float]]:
    """Train on the synthetic dataset with stratified split and return model + metrics."""
    texts, labels = generate_synthetic_content_dataset()
    x_train, x_test, y_train, y_test = train_test_split(
        texts, labels, test_size=0.25, stratify=labels, random_state=42
    )
    model = ContentClassifier()
    model.fit(x_train, y_train)
    metrics = model.evaluate(x_test, y_test)
    # Refit on full synthetic corpus for production artifact after reporting holdout metrics.
    model.fit(texts, labels)
    return model, metrics

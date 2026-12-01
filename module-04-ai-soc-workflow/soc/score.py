"""Stage 5 · score: a calibrated logistic regression, trained on past labelled incidents, gives each
incident a confidence score: the probability that it is a real attack."""
import hashlib
from dataclasses import dataclass

import numpy as np
import pandas as pd
from rich.table import Table
from rich.text import Text
from sklearn.calibration import CalibratedClassifierCV
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import f1_score, precision_score, recall_score
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import StandardScaler

from soc.common import CONFIG, DATA, OUT, POLICY, console, headline, out, read_out, reveal, stage_header, write_json
from soc.enrich import FEATURES


@dataclass
class Model:
    scaler: StandardScaler
    clf: CalibratedClassifierCV
    version: str            # hash of the training labels: which model made a decision (audit trail)

    def proba(self, df: pd.DataFrame) -> np.ndarray:
        return self.clf.predict_proba(self.scaler.transform(df[FEATURES].astype(float)))[:, 1]


def training_set() -> tuple[pd.DataFrame, np.ndarray]:
    """Past incidents plus any analyst feedback (out/feedback_labels.csv, written by stage 8)."""
    history = pd.read_csv(DATA / "history_incidents.csv")
    weights = np.ones(len(history))
    path = OUT / "feedback_labels.csv"
    if path.exists():
        fb = pd.read_csv(path)
        relabel = fb[fb.incident_id.str.startswith("H-")]               # broad rules can relabel the past too
        history.loc[history.incident_id.isin(relabel.incident_id), "is_attack"] = 0
        new = fb[~fb.incident_id.str.startswith("H-")]
        history = pd.concat([history, new], ignore_index=True)
        weights = np.r_[weights, np.full(len(new), CONFIG["score"]["analyst_label_weight"])]
    return history, weights


def train(data: pd.DataFrame, weights: np.ndarray) -> Model:
    X, y = data[FEATURES].astype(float), data.is_attack.astype(int)
    scaler = StandardScaler().fit(X)              # scaled outside the calibrator, so the sample weights reach the model
    clf = CalibratedClassifierCV(LogisticRegression(max_iter=1000), method="sigmoid", cv=5)
    clf.fit(scaler.transform(X), y, sample_weight=weights)
    version = hashlib.sha256(pd.util.hash_pandas_object(data[FEATURES + ["is_attack"]]).values.tobytes()
                             + weights.tobytes()).hexdigest()[:8]
    return Model(scaler, clf, f"logreg-{version}")


def evaluate(history: pd.DataFrame, threshold: float) -> dict:
    train_df, test_df = train_test_split(history, test_size=0.25, stratify=history.is_attack, random_state=CONFIG["seed"])
    model = train(train_df, np.ones(len(train_df)))
    pred = model.proba(test_df) >= threshold
    return dict(n_train=len(train_df), n_test=len(test_df), precision=precision_score(test_df.is_attack, pred),
                recall=recall_score(test_df.is_attack, pred), f1=f1_score(test_df.is_attack, pred))


def score_incidents() -> tuple[pd.DataFrame, Model]:
    incidents = read_out("incidents_enriched.csv", "enrich")
    model = train(*training_set())
    return incidents.assign(p_attack=model.proba(incidents).round(3)), model


def coefficients(model: Model) -> pd.Series:
    coef = np.mean([c.estimator.coef_[0] for c in model.clf.calibrated_classifiers_], axis=0)
    return pd.Series(coef, index=FEATURES).sort_values()


def prob_text(p: float, threshold: float) -> Text:
    style = "attack" if p >= 0.8 else "human" if p >= threshold else "auto"
    return Text(f"{p:.2f}", style=style)


def run(opts) -> None:
    stage_header(5, "score", "A calibrated classifier, trained on past labelled incidents, gives each incident "
                              "a confidence: P(real attack).", "8.4")
    threshold = POLICY["auto_close_below"]
    history, _ = training_set()
    metrics = evaluate(history, threshold)
    scored, model = score_incidents()
    scored.to_csv(out("scored.csv"), index=False)
    write_json("model.json", {"version": model.version, "metrics": metrics, "threshold": threshold})
    headline((len(history), "labelled past incidents"), (f"F1 {metrics['f1']:.2f}", "on held-out data"),
             ((scored.p_attack >= threshold).sum(), f"incidents above {threshold}"))
    console.print(f"  held-out set ({metrics['n_test']} incidents, threshold {threshold}): "
                  f"precision [num]{metrics['precision']:.2f}[/] · recall [num]{metrics['recall']:.2f}[/] · "
                  f"F1 [num]{metrics['f1']:.2f}[/]   model [dim]{model.version}[/]")
    reveal(opts)

    table = Table(title="Confidence per incident", title_justify="left")
    for col in ("incident", "accounts", "P(attack)", "", "UEBA risk", "TI hit", "backup srv", "GB out"):
        table.add_column(col, justify="right" if col not in ("incident", "accounts", "") else "left")
    for x in scored.sort_values("p_attack", ascending=False).itertuples():
        bar = "█" * round(x.p_attack * 20)
        table.add_row(x.incident_id, x.users.replace(";", ", "), prob_text(x.p_attack, threshold),
                      Text(bar, style=prob_text(x.p_attack, threshold).style), f"{x.ueba_risk:.0f}",
                      "yes" if x.ti_hit else "·", "yes" if x.backup_server else "·", f"{x.gb_out:g}")
    console.print(table)
    console.print("[dim]  A probability is not a verdict: stage 7 decides what happens at each confidence level.[/]")
    if opts.verbose:
        console.print("logistic regression weights (scaled features):")
        console.print(coefficients(model).round(2).to_string())

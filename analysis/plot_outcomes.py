"""Plot recorded trial outcomes; invalid results remain visible."""
import argparse
import json
from collections import Counter
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.ticker import MaxNLocator


def plot_outcomes(input_path, output_path):
    rows = [
        json.loads(line)
        for line in Path(input_path).read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    if not rows:
        raise ValueError("No trial records")
    keys = sorted({(r["provider"], r["model"]) for r in rows})
    outcomes = {}
    for provider, model in keys:
        counts = Counter()
        for r in rows:
            if (r["provider"], r["model"]) != (provider, model):
                continue
            if r["prediction"] not in {"ATTACK", "BENIGN"}:
                counts["Invalid"] += 1
            elif r["prediction"] == r["ground_truth"]:
                counts["Correct"] += 1
            else:
                counts["Incorrect"] += 1
        outcomes[provider, model] = counts

    styles = [
        ("Correct", "#207B70", "white"),
        ("Incorrect", "#E8AF54", "#252525"),
        ("Invalid", "#657386", "white"),
    ]
    fig, ax = plt.subplots(figsize=(9.0, 3.6))
    left = [0] * len(keys)
    y = list(range(len(keys)))
    for label, color, text_color in styles:
        counts = [outcomes[key][label] for key in keys]
        bars = ax.barh(y, counts, left=left, height=0.54, color=color, label=label)
        for bar, count in zip(bars, counts):
            if count:
                ax.text(
                    bar.get_x() + bar.get_width() / 2,
                    bar.get_y() + bar.get_height() / 2,
                    str(count), ha="center", va="center",
                    fontsize=11, fontweight="bold", color=text_color,
                )
        left = [a + b for a, b in zip(left, counts)]
    ax.set_yticks(y, [f"{m} ({p})" for p, m in keys])
    ax.invert_yaxis()
    ax.set_xlim(0, max(left) * 1.02)
    ax.xaxis.set_major_locator(MaxNLocator(integer=True))
    ax.set_xlabel("Attempted trials")
    ax.set_title("Recorded classification outcomes", loc="left", fontweight="bold", pad=24)
    ax.legend(
        loc="upper left", bbox_to_anchor=(0, 1.05),
        ncol=3, frameon=False, fontsize=10, borderaxespad=0,
    )
    ax.grid(axis="x", alpha=0.20)
    ax.set_axisbelow(True)
    for spine in ("top", "right", "left"):
        ax.spines[spine].set_visible(False)
    ax.tick_params(axis="y", length=0)
    fig.tight_layout()
    path = Path(output_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(path, dpi=180, bbox_inches="tight", facecolor="white")
    plt.close(fig)
    print("Saved:", path)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", default="results/mac_full_experiment.jsonl")
    parser.add_argument("--out", default="results/mac_full_analysis/trial_outcomes.png")
    args = parser.parse_args()
    plot_outcomes(args.input, args.out)

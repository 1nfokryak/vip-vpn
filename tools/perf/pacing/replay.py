"""Пересчёт двух фаз архива. Ввод исключительно из локальных файлов."""

import argparse
import hashlib
import itertools
import json
import math
from collections import Counter
from pathlib import Path
from statistics import median, pstdev

HASHES = {
    "ab_results.json": "01da714f4611ff081965a3f21f4bc388705e0ab40ed217b311032f395585069e",
    "ab_summary_corrected.json": "9d21fff1426c135d4766458ea5bd9e44d1efd2050861098af101a2fccb169e3d",
    "confirm_htb_results.json": "30071057b58676432c1a498523c843a0d9c9d3b068702a9f5c1f190e5a467219",
    "run_ab_experiments.py": "27c918ae0815bb2292bc027b2ddb84fa12b911dba0a892efbad31a883cdcc84d",
    "analyze_ab.py": "8215a3de410d8a85dc6dc663bd09edfc59bb4262b847fb00a53be9d2a61150a3",
    "run_confirm_htb.py": "493c9ea5e308a8d493e967d40e795395aa4f3ca40a110c3c8744ab454f5dd243",
}
BASE = ("A0_baseline_pre", "A0_baseline_post")
ARMS = ("C0_fq_unshaped", "C1_htb115_b32k", "C2_htb115_b128k")
PRIMARY = ("rtx1_pct", "rtx4_pct")


def load_archive(folder):
    archive = {}
    for name, digest in HASHES.items():
        data = (folder / name).read_bytes()
        if hashlib.sha256(data).hexdigest() != digest:
            raise ValueError(f"{name} не совпадает с исходным архивом")
        if name.endswith(".json"):
            archive[name] = json.loads(data)
    screening = {}
    expected = {r["arm"]: r for r in archive["ab_summary_corrected.json"]}
    for name, row in archive["ab_results.json"].items():
        one, four, probe = row["stream1"], row["stream4"], row["bloat"]
        if not math.isclose(median([r["total_mbps"] for r in one]),
                            expected[name]["s1_total_med"], abs_tol=0.01):
            raise ValueError("Разные медианы скорости в архиве")
        screening[name] = {
            "s1_mbps": [r["total_mbps"] for r in one],
            "payload_mbps": [r["payload_mbps"] for r in one],
            "s4_mbps": [r["agg_mbps"] for r in four],
            "incomplete": sum(4 - len(r["per_stream"]) for r in four),
            "idle": probe["idle_rtts"],
            "loaded": probe["loaded_rtts"],
            "idle_reference": probe["idle_p50"],
            "cpu4_pct": row["stream4_counters"]["cpu_pct"]["active"],
            "softirq4_pct": row["stream4_counters"]["cpu_pct"]["softirq"],
            "rtx1_pct": row["stream1_counters"]["retrans_pct"],
            "rtx4_pct": row["stream4_counters"]["retrans_pct"],
        }
    confirmation = []
    for row in archive["confirm_htb_results.json"]:
        if row["s4_complete"] != "4/4" or not row["s1"]:
            raise ValueError("Неполный замер подтверждения")
        values = {
            "payload_mbps": row["s1"]["payload_mbps"],
            "s1_mbps": row["s1"]["total_mbps"],
            "ttfb_ms": row["s1"]["ttfb_ms"],
            "s4_mbps": row["s4_agg_mbps"],
            "fairness": row["s4_fairness"],
        }
        counters = []
        for n in (1, 4):
            c = row[f"s{n}_counters"]
            values[f"rtx{n}_pct"] = c["nstat_rtx_pct"]
            values[f"cpu{n}_pct"] = c["cpu_active_pct"]
            values[f"softirq{n}_pct"] = c["cpu_softirq_pct"]
            counters.append({k: c[k] for k in (
                "htb_1_10_bytes", "htb_1_10_drops", "fq_bytes", "filt_hits")})
        confirmation.append(dict(arm=row["arm"], round=row["round"],
                                 values=values, counters=counters))
    return dict(screening=screening, confirmation=confirmation)


def percentile(values, proportion):
    data = sorted(values)
    i, f = divmod((len(data) - 1) * proportion, 1)
    a = data[int(i)]
    b = data[min(int(i) + 1, len(data) - 1)]
    return a + f * (b - a)


def holm(pvalues):
    adjusted = {}
    running = 0
    for i, (name, p) in enumerate(sorted(pvalues.items(), key=lambda item: item[1])):
        running = max(running, (len(pvalues) - i) * p)
        adjusted[name] = min(1.0, running)
    return adjusted


def mw(x, y):
    """Двусторонняя нормальная аппроксимация из исходной методики."""
    pairs = len(x) * len(y)
    u = sum((a > b) + (a == b) / 2 for a in x for b in y)
    n = len(x) + len(y)
    correction = sum(t ** 3 - t for t in Counter(x + y).values()) / (n * (n - 1))
    variance = pairs * (n + 1 - correction) / 12
    if variance <= 0:
        return 1.0
    return math.erfc(max(0, abs(u - pairs / 2) - 0.5) / math.sqrt(2 * variance))


def paired(x, y):
    if not 1 <= len(x) == len(y) <= 6:
        raise ValueError("Ожидаются 1–6 полных раундов")
    # Миллидоли исходной единицы устраняют погрешность сравнения равных сумм.
    d = [round((b - a) * 1000) for a, b in zip(x, y)]
    extreme = sum(abs(sum(s * v for s, v in zip(signs, d))) >= abs(sum(d))
                  for signs in itertools.product((-1, 1), repeat=len(d)))
    return extreme / 2 ** len(d)


def bootstrap_ci(x, y):
    """Все парные выборки с возвращением, включая повторения индексов."""
    if not 1 <= len(x) == len(y) <= 6:
        raise ValueError("Ожидаются 1–6 полных раундов")
    n = len(x)
    deltas = []
    for indices in itertools.combinations_with_replacement(range(n), n):
        copies = math.factorial(n) // math.prod(
            math.factorial(k) for k in Counter(indices).values())
        delta = median(y[i] for i in indices) - median(x[i] for i in indices)
        deltas.extend([delta] * copies)
    return [percentile(deltas, p) for p in (0.025, 0.975)]


def relative(value, base):
    return 100 * (value - base) / base if base else None


def screening(data):
    vectors, spikes = {}, []
    for name, row in data.items():
        vectors[name] = {k: row[k] for k in ("s1_mbps", "payload_mbps", "s4_mbps")}
        vectors[name]["delta_ms"] = [v - row["idle_reference"] for v in row["loaded"]]
        spikes.extend((name, v) for v in vectors[name]["delta_ms"] if v >= 250)
    baseline = {k: vectors[BASE[0]][k] + vectors[BASE[1]][k] for k in vectors[BASE[0]]}
    medians = {k: median(v) for k, v in baseline.items()}
    result = {}
    for name, row in data.items():
        r = {k: row[k] for k in ("incomplete", "rtx1_pct", "rtx4_pct",
                                 "cpu4_pct", "softirq4_pct")}
        for key in ("s1_mbps", "payload_mbps", "s4_mbps"):
            r[key] = median(row[key])
            r[key + "_change_pct"] = relative(r[key], medians[key])
        r["loaded_n"] = len(row["loaded"])
        r["spikes"] = sum(k == name for k, _ in spikes)
        r["loaded_sd_ms"] = pstdev(row["loaded"])
        for key in ("idle", "loaded", "delta_ms"):
            samples = row[key] if key in row else vectors[name][key]
            label = key if key == "delta_ms" else key + "_ms"
            r[label + "_p50_p95_p99"] = [
                percentile(samples, p) for p in (0.5, 0.95, 0.99)]
        result[name] = r
    for key in ("s1_mbps", "payload_mbps", "s4_mbps", "delta_ms"):
        pvalues = {k: mw(v[key], baseline[key]) for k, v in vectors.items() if k not in BASE}
        for name, p in holm(pvalues).items():
            result[name][key + "_holm"] = p
    n = sum(r["loaded_n"] for r in result.values())
    return dict(arms=result, pooled=medians, loaded_n=n, spikes=len(spikes),
                arms_with_spikes=len({k for k, _ in spikes}), spike_pct=100 * len(spikes) / n,
                range_ms=[f(v for _, v in spikes) for f in (min, max)] if spikes else None)


def confirmation(rows):
    by_round = {(r["arm"], r["round"]): r for r in rows}
    keys = set(itertools.product(ARMS, range(1, 7)))
    if len(rows) != len(keys) or set(by_round) != keys:
        raise ValueError("Требуются шесть полных раундов без повторов")
    fields = rows[0]["values"].keys()
    if any(r["values"].keys() != fields for r in rows):
        raise ValueError("Метрики раундов различаются")
    vectors = {arm[:2]: {key: [by_round[arm, i]["values"][key] for i in range(1, 7)]
                         for key in fields} for arm in ARMS}
    medians = {arm: {k: median(v) for k, v in metrics.items()} for arm, metrics in vectors.items()}
    contrasts = {}
    for a, b in itertools.combinations(vectors, 2):
        metrics = {}
        for k in fields:
            x, y = vectors[a][k], vectors[b][k]
            metrics[k] = dict(delta=median(y) - median(x),
                              change_pct=relative(median(y), median(x)),
                              paired_bootstrap_ci95=bootstrap_ci(x, y), mw_p=mw(x, y))
        contrasts[b + "-" + a] = metrics
    for k in fields:
        for name, adj in holm({c: r[k]["mw_p"] for c, r in contrasts.items()}).items():
            contrasts[name][k]["mw_holm"] = adj
    primary = {k: paired(vectors["C0"][k], vectors["C1"][k]) for k in PRIMARY}
    all_counts = [c for r in rows for c in r["counters"]]
    htb = [c for r in rows if r["arm"] != ARMS[0] for c in r["counters"]]
    quality = dict(
        intervals=len(all_counts),
        positive_fq_bytes=sum(c["fq_bytes"] > 0 for c in all_counts),
        positive_filter_hits=sum(c["filt_hits"] > 0 for c in all_counts),
        htb_intervals=len(htb),
        positive_htb_bytes=sum(c["htb_1_10_bytes"] > 0 for c in htb),
        htb_class_drops=sum(c["htb_1_10_drops"] for c in htb),
        fq_drops=None,
        reason="Шаблон сохранял fq@10, чтение ожидало fq@10: и возвращало нули.",
        scope="nstat и CPU относятся ко всему хосту. Потеря пакетов на линии неизвестна.",
    )
    return dict(medians=medians, contrasts=contrasts, primary_paired_p=primary,
                primary_paired_holm=holm(primary), quality=quality)


def rounded(item):
    if isinstance(item, dict):
        return {k: rounded(v) for k, v in item.items()}
    if isinstance(item, list):
        return [rounded(v) for v in item]
    return round(item, 6) if isinstance(item, float) else item


def write_json(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, ensure_ascii=False, allow_nan=False, indent=2) + "\n",
                    encoding="utf-8")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--import-dir", type=Path)
    parser.add_argument("--series", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    if args.series.resolve() == args.output.resolve():
        parser.error("Нужны разные файлы для измерений и результатов")
    if args.import_dir:
        write_json(args.series, load_archive(args.import_dir))
    raw = args.series.read_bytes()
    data = json.loads(raw)
    result = dict(status="BLOCKED", deployed=False, archive="2026-12-30",
                  series_sha256=hashlib.sha256(raw).hexdigest(),
                  screening=screening(data["screening"]),
                  confirmation=confirmation(data["confirmation"]))
    write_json(args.output, rounded(result))


if __name__ == "__main__":
    main()

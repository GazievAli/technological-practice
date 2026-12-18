"""Преобразует открытые сигналы браслета Empatica E4 в события по 1 секунде."""
from __future__ import annotations

import csv
import json
import math
from collections import defaultdict
from datetime import datetime, timedelta
from pathlib import Path

ROOT = Path(__file__).resolve().parent
RAW = ROOT / "data" / "empatica_e4_stress_S01"
OUT = ROOT / "data" / "wearable_samples.csv"


def read_signal(name: str) -> tuple[datetime, float, list[list[float]]]:
    """Файлы Empatica: строка начала UTC, строка частоты, затем значения."""
    path = RAW / name
    with path.open(encoding="utf-8-sig", newline="") as stream:
        rows = list(csv.reader(stream))
    if len(rows) < 3 or not rows[0] or not rows[1]:
        raise ValueError(f"Неполный файл сигнала: {path}")
    start = datetime.fromisoformat(rows[0][0].strip())
    rate = float(rows[1][0])
    values = []
    for line_no, row in enumerate(rows[2:], start=3):
        try:
            sample = [float(v) for v in row if v.strip()]
        except ValueError as exc:
            raise ValueError(f"Некорректное число в {path}, строка {line_no}") from exc
        if sample:
            if not all(math.isfinite(v) for v in sample):
                raise ValueError(f"NaN/Infinity в {path}, строка {line_no}")
            values.append(sample)
    return start, rate, values


def second_means(start: datetime, rate: float, values: list[list[float]], anchor: datetime) -> dict[int, list[float]]:
    """Усредняет многоканальные отсчёты по секундам относительно HR-времени."""
    sums: dict[int, list[float]] = defaultdict(list)
    for index, sample in enumerate(values):
        offset = (start - anchor).total_seconds() + index / rate
        bucket = math.floor(offset)
        sums[bucket].append(sample)
    result: dict[int, list[float]] = {}
    for second, samples in sums.items():
        width = max(map(len, samples))
        result[second] = [
            sum(s[i] for s in samples if len(s) > i) / sum(len(s) > i for s in samples)
            for i in range(width)
        ]
    return result


def main() -> int:
    start, rate, hr_rows = read_signal("HR.csv")
    if rate != 1.0 or not all(len(row) == 1 for row in hr_rows):
        raise ValueError("Для примера ожидается HR.csv с частотой 1 Hz")
    channels = {}
    for filename in ("ACC.csv", "EDA.csv", "TEMP.csv"):
        channel_start, channel_rate, channel_rows = read_signal(filename)
        channels[filename.split(".")[0]] = second_means(channel_start, channel_rate, channel_rows, start)

    OUT.parent.mkdir(parents=True, exist_ok=True)
    fields = ["event_id", "timestamp", "sensor_id", "event_type", "payload", "calibration_status", "battery_level", "source_label", "source_id"]
    with OUT.open("w", encoding="utf-8", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=fields)
        writer.writeheader()
        for i, row in enumerate(hr_rows):
            payload: dict = {"heart_rate_bpm": round(row[0], 3)}
            if i in channels["EDA"]:
                payload["eda_microsiemens"] = round(channels["EDA"][i][0], 6)
            if i in channels["TEMP"]:
                payload["skin_temperature_c"] = round(channels["TEMP"][i][0], 4)
            if i in channels["ACC"] and len(channels["ACC"][i]) == 3:
                # Empatica stores acceleration in 1/64 g units.
                payload["acceleration_g"] = [round(v / 64.0, 5) for v in channels["ACC"][i]]
            writer.writerow({
                "event_id": f"urn:physionet:wearable:S01:hr-{i + 1:05d}",
                "timestamp": (start + timedelta(seconds=i)).isoformat(timespec="seconds") + "Z",
                "sensor_id": "Empatica E4 / participant S01",
                "event_type": "sensor_reading",
                "payload": json.dumps(payload, ensure_ascii=False, sort_keys=True, separators=(",", ":")),
                "calibration_status": "unknown",
                "battery_level": "",
                "source_label": "measured",
                "source_id": "physionet:wearable-device-dataset:STRESS/S01",
            })
    print(f"Подготовлено событий: {len(hr_rows)}; файл: {OUT}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

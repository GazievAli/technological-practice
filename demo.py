"""Короткая автономная демонстрация. Временные файлы удаляются автоматически."""
from pathlib import Path
from tempfile import TemporaryDirectory

import main


def demo():
    with TemporaryDirectory() as folder:
        report = main.run(limit=5, ring_size=2, output_dir=Path(folder))
        ring = report["ring_buffer"]
        print("Подписано записей:", report["processed_rows"])
        print("В буфере остались номера:", ring["first_retained_seq"], ring["last_seq"])
        print("Вытеснено из буфера:", ring["evicted_records"])
        for name, case in report["tampering_cases"].items():
            codes = sorted({issue["code"] for issue in case["issues"]})
            print(name, "—", ", ".join(codes) or "нарушение пропущено")
        check = main.verify_saved(Path(folder))
        print("Исходный журнал без изменений:", check["valid"])
    archive = main.verify_saved(main.ROOT / "archive", require_timestamp=True)
    print("Архивных записей:", archive["records"])
    print("Подписи и метка RFC 3161 верны:", archive["valid"])
    if not (archive["valid"] and check["valid"] and all(
        case["detected"] for case in report["tampering_cases"].values()
    )):
        raise SystemExit(1)


if __name__ == "__main__":
    demo()

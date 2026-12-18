"""Учебный защищённый журнал: SHA-256, Ed25519 и метка времени RFC 3161."""
from __future__ import annotations

import argparse
from copy import deepcopy
import base64
import csv
import hashlib
import json
import secrets
import sys

from collections import Counter, deque
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.x509.oid import ExtendedKeyUsageOID

ROOT = Path(__file__).resolve().parent
DEFAULT_SOURCE = ROOT / "data" / "wearable_samples.csv"
DEFAULT_RESULTS = ROOT / "results"
DEFAULT_TSA_URL = "http://timestamp.digicert.com"
DEFAULT_RING_SIZE = 256
RING_SCAN_INTERVAL = 32
ZERO_HASH = "0" * 64
SOURCE_ID = "physionet:wearable-device-dataset:STRESS/S01"
REQUIRED_COLUMNS = {"event_id", "timestamp", "sensor_id", "event_type", "payload", "calibration_status", "battery_level", "source_label", "source_id"}
ALLOWED_EVENT_TYPES = {"sensor_reading", "geofence_violation", "bracelet_removed", "stress_critical", "time_sync_failure"}

# Отпечатки зафиксированы по сертификатам, опубликованным DigiCert в 2026 году.
# При ротации TSA сертификатов отпечатки нужно обновить по официальной странице.
PINNED_TSA_CERTS = {
    "responder.cer": "2da09da7f4131f9fe72db6c5e6e9c9656755af043f1ea742cc0d2120e141ebfc",
    "intermediate.pem": "ca0b1554ecd901ea19dcad8749e9f2648c8d6dfcea1add9d2c2109415bb82ccd",
    "root.pem": "33846b545a49c9be4903c60e01713c1bd4e4ef31ea65cd95d69e62794f30b941",
}


class ProjectError(RuntimeError):
    """Ошибка входных данных, ключа или проверки."""


def canonical(obj: Any) -> bytes:
    """Однозначная сериализация для хеширования; NaN и Infinity запрещены."""
    try:
        return json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")
    except (TypeError, ValueError) as exc:
        raise ProjectError(f"Данные нельзя канонизировать как JSON: {exc}") from exc


def _reject_nonstandard_json_constant(value: str) -> None:
    """Запретить NaN и Infinity, которые json.loads допускает вне стандарта JSON."""
    raise ValueError(f"Недопустимая константа JSON: {value}")


def read_events(path: Path) -> tuple[list[dict], Counter]:
    """Прочитать и проверить CSV. Возвращает события и частоты меток источника."""
    if not path.is_file():
        raise ProjectError(f"Файл датасета не найден: {path}")
    events: list[dict] = []
    labels: Counter = Counter()
    seen_ids: set[str] = set()
    try:
        with path.open("r", encoding="utf-8-sig", newline="") as stream:
            reader = csv.DictReader(stream)
            if not reader.fieldnames:
                raise ProjectError("В CSV нет строки заголовков")
            missing_columns = REQUIRED_COLUMNS - set(reader.fieldnames)
            if missing_columns:
                raise ProjectError(f"В CSV отсутствуют обязательные столбцы: {', '.join(sorted(missing_columns))}")
            for row_no, row in enumerate(reader, start=2):
                for field in REQUIRED_COLUMNS - {"battery_level"}:
                    if field == "calibration_status":
                        continue
                    if not (row.get(field) or "").strip():
                        raise ProjectError(f"В строке {row_no} пустое обязательное поле {field}")
                label = (row.get("source_label") or "").strip()
                labels[label] += 1
                event_type = (row.get("event_type") or "").strip()
                if event_type not in ALLOWED_EVENT_TYPES:
                    raise ProjectError(f"В строке {row_no} неизвестный тип события {event_type!r}")
                timestamp = (row.get("timestamp") or "").strip()
                try:
                    parsed_timestamp = datetime.fromisoformat(timestamp.replace("Z", "+00:00"))
                    if parsed_timestamp.tzinfo is None or parsed_timestamp.utcoffset() != timedelta(0):
                        raise ValueError("timestamp должен содержать временную зону UTC")
                except ValueError as exc:
                    raise ProjectError(f"В строке {row_no} timestamp должен быть корректным временем UTC в формате ISO 8601: {exc}") from exc
                try:
                    payload = json.loads(row["payload"], object_pairs_hook=unique_fields, parse_constant=_reject_nonstandard_json_constant)
                except ValueError as exc:
                    raise ProjectError(f"В строке {row_no} некорректный JSON в payload: {exc}") from exc
                if not isinstance(payload, dict):
                    raise ProjectError(f"В строке {row_no} payload должен быть JSON-объектом")
                row_id = (row.get("event_id") or "").strip()
                if row_id in seen_ids:
                    raise ProjectError(f"Повтор event_id {row_id!r} в строке {row_no}")
                seen_ids.add(row_id)
                battery = (row.get("battery_level") or "").strip()
                if battery:
                    try:
                        battery = float(battery)
                    except ValueError as exc:
                        raise ProjectError(f"В строке {row_no} battery_level не число") from exc
                    if not 0 <= battery <= 100:
                        raise ProjectError(f"В строке {row_no} battery_level должен быть от 0 до 100")
                else:
                    battery = None
                calibration = (row.get("calibration_status") or "unknown").strip() or "unknown"
                if calibration not in {"valid", "expired", "unknown"}:
                    raise ProjectError(f"В строке {row_no} неизвестный calibration_status {calibration!r}")
                events.append({
                    "event_id": row_id,
                    "timestamp": parsed_timestamp.isoformat().replace("+00:00", "Z"),
                    "sensor_id": row["sensor_id"].strip(),
                    "event_type": event_type,
                    "payload": payload,
                    "calibration_status": calibration,
                    "battery_level": battery,
                    "source_label": label,
                    "source_id": row["source_id"].strip(),
                    "@context": {
                        "@vocab": "https://example.org/wearable/",
                        "event_id": "@id",
                        "timestamp": {"@id": "https://schema.org/dateCreated", "@type": "http://www.w3.org/2001/XMLSchema#dateTime"},
                        "sensor_id": "sensorId", "event_type": "eventType", "payload": "payload",
                        "calibration_status": "calibrationStatus", "battery_level": "batteryLevel",
                        "source_id": "sourceId", "source_label": "sourceLabel",
                    },
                    "@type": "WearableEvent",
                })
    except UnicodeDecodeError as exc:
        raise ProjectError(f"CSV не читается как UTF-8: {exc}") from exc
    if not events:
        raise ProjectError("Датасет не содержит событий")
    return events, labels


def iter_sealed(events: list[dict], private: Ed25519PrivateKey):
    """Потоково выдавать подписанные блоки, не сохраняя всю цепочку в памяти."""
    previous = ZERO_HASH
    for seq, event in enumerate(events, start=1):
        body = {"seq": seq, "previous_hash": previous, "event": event}
        digest = hashlib.sha256(canonical(body)).hexdigest()
        signature = base64.b64encode(private.sign(bytes.fromhex(digest))).decode("ascii")
        yield {**body, "hash": digest, "signature_ed25519": signature}
        previous = digest


def seal(events: list[dict], private: Ed25519PrivateKey) -> list[dict]:
    """Создать список подписанных блоков (удобно для небольших тестов)."""
    return list(iter_sealed(events, private))


def _issue(seq: int, code: str, message: str) -> dict:
    return {"seq": seq, "code": code, "message": message}


def verify(
    blocks: list[dict],
    public: Ed25519PublicKey,
    start_seq: int = 1,
    initial_previous_hash: str = ZERO_HASH,
) -> list[dict]:
    """Проверить порядок, цепочку, хеши и Ed25519. Ошибочные строки не обрывают проверку."""
    problems: list[dict] = []
    previous = initial_previous_hash
    if not isinstance(blocks, list) or not blocks:
        return [_issue(0, "empty_log", "Журнал пуст или имеет неверный формат")]
    for position, block in enumerate(blocks, start=1):
        if not isinstance(block, dict):
            problems.append(_issue(position, "invalid_block", "Блок должен быть JSON-объектом"))
            previous = ZERO_HASH
            continue
        if set(block) != {"seq", "previous_hash", "event", "hash", "signature_ed25519"}:
            problems.append(_issue(position, "fields", "Лишние или отсутствующие поля блока"))
        seq = block.get("seq")
        expected_seq = start_seq + position - 1
        if type(seq) is not int or seq != expected_seq:
            problems.append(_issue(position, "sequence", "Неверный номер записи или пропуск блока"))
        prev_value = block.get("previous_hash")
        if prev_value != previous:
            problems.append(_issue(position, "chain_link", "Хеш предыдущего блока не совпадает"))
        body = {"seq": seq, "previous_hash": prev_value, "event": block.get("event")}
        try:
            digest = hashlib.sha256(canonical(body)).hexdigest()
        except ProjectError as exc:
            problems.append(_issue(position, "invalid_json", str(exc)))
            previous = block.get("hash") if isinstance(block.get("hash"), str) else ZERO_HASH
            continue
        stored_hash = block.get("hash")
        if not isinstance(stored_hash, str) or stored_hash != digest:
            problems.append(_issue(position, "hash", "Содержимое блока изменено или хеш неверен"))
        try:
            signature_text = block.get("signature_ed25519")
            if not isinstance(signature_text, str):
                raise ValueError("подпись отсутствует")
            signature = base64.b64decode(signature_text, validate=True)
            if len(signature) != 64:
                raise ValueError("неверная длина подписи Ed25519")
            public.verify(signature, bytes.fromhex(digest))
        except Exception as exc:  # В журнале это диагностируется, а не завершает проверку.
            problems.append(_issue(position, "signature", f"Подпись Ed25519 неверна: {type(exc).__name__}"))
        previous = stored_hash if isinstance(stored_hash, str) else digest
    return problems


class CircularAuditBuffer:
    """Ограниченное окно последних блоков с контролем поступления и цепочки."""
    def __init__(self, capacity: int):
        if capacity < 1:
            raise ValueError("Размер кольцевого буфера должен быть положительным")
        self.capacity = capacity
        self._blocks = deque()
        self.anchor_seq = 1
        self.anchor_hash = ZERO_HASH
        self.last_seq = 0
        self.last_hash = ZERO_HASH
        self.evicted_records = 0
        self.append_checks = 0

    def __len__(self) -> int:
        return len(self._blocks)

    def append(self, block: dict, public: Ed25519PublicKey) -> None:
        """Проверить новый блок до помещения и сдвинуть окно при переполнении."""
        if not isinstance(block, dict):
            raise ProjectError("Кольцевой буфер принимает только блоки-объекты")
        expected_seq = self.last_seq + 1
        if block.get("seq") != expected_seq:
            raise ProjectError(f"Кольцевой буфер ожидал seq={expected_seq}, получено {block.get('seq')!r}")
        if block.get("previous_hash") != self.last_hash:
            raise ProjectError("Новый блок не ссылается на хеш предыдущего блока")
        issues = verify([block], public, start_seq=expected_seq, initial_previous_hash=self.last_hash)
        if issues:
            raise ProjectError(f"Новый блок не прошёл проверку перед буфером: {issues[:3]}")

        if len(self._blocks) == self.capacity:
            self._blocks.popleft()
            self.evicted_records += 1
        self._blocks.append(block)
        first = self._blocks[0]
        self.anchor_seq = first["seq"]
        self.anchor_hash = first["previous_hash"]
        self.last_seq = expected_seq
        self.last_hash = block["hash"]
        self.append_checks += 1

    def verify_window(self, public: Ed25519PublicKey) -> list[dict]:
        """Полностью перепроверить сохранённое окно относительно якоря."""
        return verify(
            list(self._blocks), public,
            start_seq=self.anchor_seq,
            initial_previous_hash=self.anchor_hash,
        )

    def snapshot(self) -> list[dict]:
        return list(self._blocks)


def public_key_fingerprint(public: Ed25519PublicKey) -> str:
    der = public.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    return hashlib.sha256(der).hexdigest()


def _load_tsa_certificates() -> tuple[x509.Certificate, x509.Certificate, x509.Certificate]:
    folder = ROOT / "trust"
    loaded: dict[str, x509.Certificate] = {}
    for filename, expected in PINNED_TSA_CERTS.items():
        path = folder / filename
        if not path.is_file():
            raise ProjectError(f"Не найден закреплённый TSA-сертификат: {path}")
        data = path.read_bytes()
        cert = x509.load_pem_x509_certificate(data) if filename.endswith(".pem") else x509.load_der_x509_certificate(data)
        actual = cert.fingerprint(hashes.SHA256()).hex()
        if actual != expected:
            raise ProjectError(f"Отпечаток сертификата {filename} не совпал с закреплённым")
        loaded[filename] = cert
    return loaded["responder.cer"], loaded["intermediate.pem"], loaded["root.pem"]


def _validate_tsa_certificate_chain(issued_at: datetime) -> x509.Certificate:
    leaf, intermediate, root = _load_tsa_certificates()
    for cert, label in ((leaf, "ответчик TSA"), (intermediate, "промежуточный CA"), (root, "корневой сертификат")):
        if not cert.not_valid_before_utc <= issued_at <= cert.not_valid_after_utc:
            raise ProjectError(f"Сертификат {label} недействителен на момент TSA-метки")
    eku_ext = leaf.extensions.get_extension_for_class(x509.ExtendedKeyUsage)
    if not eku_ext.critical or list(eku_ext.value) != [ExtendedKeyUsageOID.TIME_STAMPING]:
        raise ProjectError("Сертификат TSA не ограничен критическим назначением timeStamping")
    key_usage = leaf.extensions.get_extension_for_class(x509.KeyUsage).value
    if not key_usage.digital_signature:
        raise ProjectError("Сертификат TSA не разрешает подпись")
    for cert, label in ((intermediate, "промежуточный CA"), (root, "корневой сертификат")):
        constraints = cert.extensions.get_extension_for_class(x509.BasicConstraints).value
        if not constraints.ca:
            raise ProjectError(f"Сертификат {label} не является CA")
    try:
        leaf.verify_directly_issued_by(intermediate)
        intermediate.verify_directly_issued_by(root)
    except Exception as exc:
        raise ProjectError(f"Не удалось проверить цепочку сертификатов TSA: {exc}") from exc
    return leaf


def request_timestamp(chain_head: str, output_dir: Path, tsa_url: str = DEFAULT_TSA_URL) -> dict:
    """Запросить RFC 3161 для 64-символьного хеша головы цепочки и проверить ответ."""
    try:
        import rfc3161ng
        from pyasn1.codec.der import encoder
    except ImportError as exc:
        raise ProjectError("Для метки RFC 3161 установите зависимости из requirements.txt") from exc
    message = chain_head.encode("ascii")  # TSA получает только итоговый хеш, не строки датасета.
    leaf, _, _ = _load_tsa_certificates()
    nonce = secrets.randbits(128)
    certificate_der = leaf.public_bytes(serialization.Encoding.DER)
    tsa = rfc3161ng.RemoteTimestamper(
        tsa_url, certificate=certificate_der, hashname="sha256", include_tsa_certificate=True, timeout=30
    )
    try:
        response = tsa(data=message, return_tsr=True, nonce=nonce)
        if int(response.status["status"]) != 0:
            raise ProjectError(f"TSA вернул статус {response.status}")
        token = response.time_stamp_token
        tsa.check(token, data=message, nonce=nonce)
        issued_at = rfc3161ng.get_timestamp(token, naive=False)
        _validate_tsa_certificate_chain(issued_at)
    except ProjectError:
        raise
    except Exception as exc:
        raise ProjectError(f"Ошибка запроса или проверки RFC 3161: {type(exc).__name__}: {exc}") from exc

    output_dir.mkdir(parents=True, exist_ok=True)
    tsr_bytes = encoder.encode(response)
    (output_dir / "chain_head.tsr").write_bytes(tsr_bytes)
    metadata = {
        "protocol": "RFC 3161",
        "tsa_url": tsa_url,
        "message": "ASCII hex хеш последнего блока подписанного журнала",
        "chain_head": chain_head,
        "nonce": str(nonce),
        "issued_at_utc": issued_at.isoformat(),
        "response_sha256": hashlib.sha256(tsr_bytes).hexdigest(),
        "verified": True,
        "tsa_leaf_certificate_sha256": PINNED_TSA_CERTS["responder.cer"],
        "tsa_trust_anchor_sha256": PINNED_TSA_CERTS["root.pem"],
    }
    (output_dir / "timestamp.json").write_text(json.dumps(metadata, ensure_ascii=False, indent=2), encoding="utf-8")
    return metadata


def unique_fields(pairs):
    """Запретить неоднозначный JSON с повторяющимися ключами."""
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"Повтор поля {key}")
        obj[key] = value
    return obj


def verify_saved(
    output_dir: Path = DEFAULT_RESULTS,
    expected_key_fingerprint: str | None = None,
    require_timestamp: bool = False,
) -> dict:
    """Проверить сохранённый JSONL, подписи, необязательный внешний ключевой отпечаток и TSA-токен."""
    key_path, log_path = output_dir / "public_key.pem", output_dir / "signed_log.jsonl"
    if not key_path.is_file() or not log_path.is_file():
        raise ProjectError(f"Не найден сохранённый журнал или открытый ключ в {output_dir}")
    try:
        public = serialization.load_pem_public_key(key_path.read_bytes())
    except Exception as exc:
        raise ProjectError(f"Открытый ключ повреждён: {exc}") from exc
    if not isinstance(public, Ed25519PublicKey):
        raise ProjectError("Открытый ключ должен быть Ed25519")
    fingerprint = public_key_fingerprint(public)
    key_pin_ok = expected_key_fingerprint is None or fingerprint.lower() == expected_key_fingerprint.strip().lower()
    if expected_key_fingerprint is not None and not key_pin_ok:
        raise ProjectError("Отпечаток открытого ключа не совпадает с переданным доверенным значением")
    try:
        lines = log_path.read_text(encoding="utf-8").splitlines()
        blocks = [json.loads(line, object_pairs_hook=unique_fields, parse_constant=_reject_nonstandard_json_constant) for line in lines]
    except ValueError as exc:
        raise ProjectError(f"Файл журнала не является корректным UTF-8 JSONL: {exc}") from exc
    problems = verify(blocks, public)
    timestamp_status: dict = {"present": False, "valid": None}
    timestamp_path, metadata_path = output_dir / "chain_head.tsr", output_dir / "timestamp.json"
    if timestamp_path.exists() or metadata_path.exists():
        timestamp_status = {"present": True, "valid": False}
        try:
            import rfc3161ng
            from pyasn1.codec.der import encoder
            from pyasn1.codec.der import decoder
            from rfc3161ng import TimeStampResp
            if not timestamp_path.is_file() or not metadata_path.is_file() or not blocks:
                raise ProjectError("TSA-ответ или его метаданные отсутствуют")
            metadata = json.loads(metadata_path.read_text(encoding="utf-8"))
            raw = timestamp_path.read_bytes()
            if hashlib.sha256(raw).hexdigest() != metadata.get("response_sha256"):
                raise ProjectError("Хеш сохранённого TSA-ответа не совпадает с метаданными")
            response, rest = decoder.decode(raw, asn1Spec=TimeStampResp())
            if rest or int(response.status["status"]) != 0:
                raise ProjectError("Сохранённый TSA-ответ имеет неверный формат или статус")
            chain_head = blocks[-1].get("hash")
            if metadata.get("chain_head") != chain_head:
                raise ProjectError("RFC 3161-токен относится к другой голове цепочки")
            leaf, _, _ = _load_tsa_certificates()
            certificate_der = leaf.public_bytes(serialization.Encoding.DER)
            tsa = rfc3161ng.RemoteTimestamper(metadata["tsa_url"], certificate=certificate_der, hashname="sha256")
            message = chain_head.encode("ascii")
            tsa.check(response.time_stamp_token, data=message, nonce=int(metadata["nonce"]))
            issued_at = rfc3161ng.get_timestamp(response.time_stamp_token, naive=False)
            _validate_tsa_certificate_chain(issued_at)
            timestamp_status = {"present": True, "valid": True, "issued_at_utc": issued_at.isoformat(), "tsa_url": metadata["tsa_url"]}
        except ProjectError:
            raise
        except Exception as exc:
            raise ProjectError(f"Не удалось проверить сохранённую RFC 3161-метку: {type(exc).__name__}: {exc}") from exc
    if require_timestamp and not timestamp_status["valid"]:
        raise ProjectError("Для этого журнала не найден корректный RFC 3161-токен")
    return {
        "records": len(blocks),
        "chain_and_signatures_valid": not problems,
        "issues": problems[:100],
        "public_key_sha256": fingerprint,
        "public_key_pinned_out_of_band": expected_key_fingerprint is not None,
        "timestamp": timestamp_status,
        "valid": not problems and (not require_timestamp or timestamp_status["valid"] is True),
    }


def _scenario_results(blocks: list[dict], private: Ed25519PrivateKey) -> tuple[dict, list[dict]]:
    """Проверить четыре способа изменения журнала на первых блоках."""
    if len(blocks) < 3:
        return {}, []
    sample = blocks[:5]
    public = private.public_key()

    def check(changed):
        errors = verify(changed, public)
        return {"detected": bool(errors), "issues": errors[:5]}

    cases: dict[str, dict] = {}
    examples: list[dict] = []

    changed_time = deepcopy(sample)
    event = changed_time[1]["event"]
    event["timestamp"] = "2001-01-01T00:00:00Z" if event["timestamp"] == "2000-01-01T00:00:00Z" else "2000-01-01T00:00:00Z"
    cases["подмена времени"] = check(changed_time)
    examples.append({"scenario": "timestamp_substitution", "synthetic": True, "target_seq": 2, "altered_block": changed_time[1]})

    # Оставляем блок после пропуска, чтобы была видна разорванная связь.
    end = min(3, len(sample) - 1)
    deleted = sample[:1] + sample[end:]
    cases["удаление участка журнала"] = check(deleted)
    examples.append({"scenario": "log_segment_deletion", "synthetic": True, "deleted_seq": [b["seq"] for b in sample[1:end]]})

    # Геолокационный тип отсутствует в реальном наборе, поэтому тест явно синтетический.
    geo_event = {**sample[0]["event"], "event_id": "urn:synthetic:geofence-001", "event_type": "geofence_violation",
        "payload": {"latitude": 55.751244, "longitude": 37.618423}, "source_label": "synthetic_demo", "source_id": "synthetic-demo"}
    geo_block = seal([geo_event], private)[0]
    foreign_geo = [deepcopy(geo_block)]
    foreign_geo[0]["event"]["payload"] = {"latitude": 59.934280, "longitude": 30.335099}
    cases["подмена чужими координатами"] = check(foreign_geo)
    examples.append({"scenario": "foreign_coordinates_injection", "synthetic": True, "original_block": geo_block, "altered_block": foreign_geo[0]})

    replayed = sample[:2] + [sample[1]] + sample[2:]
    cases["повтор записи"] = check(replayed)
    examples.append({"scenario": "replay", "synthetic": True, "replayed_original_seq": 2, "inserted_at_position": 3, "block": sample[1]})
    return cases, examples


def synthetic_event_examples(template: dict) -> list[dict]:
    """Создать четыре события для отсутствующих каналов Empatica E4."""
    examples = [
        ("geofence_violation", {"latitude": 55.751244, "longitude": 37.618423, "note": "synthetic coordinates"}),
        ("bracelet_removed", {"contact_sensor": "open", "sensor_technology": "capacitive", "note": "synthetic sensor state"}),
        ("stress_critical", {"synthetic_stress_index": 0.8, "threshold": 0.7, "unit": "normalized_demo_only"}),
        ("time_sync_failure", {"clock_offset_seconds": 12.4, "allowed_offset_seconds": 5.0, "reference": "synthetic_utc_clock"}),
    ]
    output = []
    for index, (event_type, payload) in enumerate(examples, start=1):
        event = dict(template)
        event.update({
            "event_id": f"urn:synthetic:wearable-event:{index}",
            "timestamp": "2026-12-12T12:00:00Z",
            "sensor_id": "synthetic-event-generator",
            "event_type": event_type,
            "payload": payload,
            "calibration_status": "unknown",
            "battery_level": None,
            "source_label": "synthetic_demo",
            "source_id": "synthetic-demo",
        })
        output.append(event)
    return output


def run(
    source: Path = DEFAULT_SOURCE,
    limit: int | None = None,
    output_dir: Path = DEFAULT_RESULTS,
    timestamp: bool = False,
    tsa_url: str = DEFAULT_TSA_URL,
    private_key_file: Path | None = None,
    ring_size: int = DEFAULT_RING_SIZE,
) -> dict:
    if limit is not None and limit < 1:
        raise ProjectError("--limit должен быть положительным числом")
    if ring_size < 1:
        raise ProjectError("--ring-size должен быть положительным числом")
    events, all_labels = read_events(source)
    source_rows = len(events)
    if limit is not None:
        events = events[:limit]
    processed_labels = Counter(event["source_label"] for event in events)

    if private_key_file:
        try:
            private = serialization.load_pem_private_key(private_key_file.read_bytes(), password=None)
        except Exception as exc:
            raise ProjectError(f"Не удалось загрузить закрытый ключ: {exc}") from exc
        if not isinstance(private, Ed25519PrivateKey):
            raise ProjectError("Закрытый ключ должен быть Ed25519")
    else:
        private = Ed25519PrivateKey.generate()
    public = private.public_key()
    fingerprint = public_key_fingerprint(public)
    output_dir.mkdir(parents=True, exist_ok=True)
    # Удалить доказательства и сводку предыдущего запуска, чтобы не смешать их с новым журналом.
    for stale_name in ("chain_head.tsr", "timestamp.json", "validation_report.json"):
        stale = output_dir / stale_name
        if stale.exists():
            stale.unlink()
    (output_dir / "public_key.pem").write_bytes(public.public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))
    (output_dir / "public_key_sha256.txt").write_text(fingerprint + "\n", encoding="ascii")
    log_path = output_dir / "signed_log.jsonl"
    ring = CircularAuditBuffer(ring_size)
    first_blocks: list[dict] = []
    chain_head = ZERO_HASH
    full_window_scans = 0
    with log_path.open("w", encoding="utf-8", newline="\n") as log_stream:
        for block in iter_sealed(events, private):
            ring.append(block, public)
            log_stream.write(json.dumps(block, ensure_ascii=False, separators=(",", ":")) + "\n")
            if len(first_blocks) < 5:
                first_blocks.append(block)
            chain_head = block["hash"]
            if ring.append_checks % min(RING_SCAN_INTERVAL, ring_size) == 0:
                issues = ring.verify_window(public)
                full_window_scans += 1
                if issues:
                    raise ProjectError(f"Периодическая проверка кольцевого окна выявила ошибки: {issues[:3]}")
    issues = ring.verify_window(public)
    full_window_scans += 1
    if issues:
        raise ProjectError(f"Итоговая проверка кольцевого окна выявила ошибки: {issues[:3]}")
    blocks = first_blocks
    cases, examples = _scenario_results(blocks, private)
    (output_dir / "tampering_dataset.jsonl").write_text("".join(json.dumps(x, ensure_ascii=False) + "\n" for x in examples), encoding="utf-8")
    event_examples = synthetic_event_examples(events[0])
    (output_dir / "synthetic_event_examples.jsonl").write_text(
        "".join(json.dumps(x, ensure_ascii=False, separators=(",", ":")) + "\n" for x in event_examples), encoding="utf-8")

    timestamp_result = request_timestamp(chain_head, output_dir, tsa_url) if timestamp else None
    report = {
        "source_id": SOURCE_ID,
        "source_rows": source_rows,
        "processed_rows": len(events),
        "processing_complete": len(events) == source_rows,
        "source_labels": dict(all_labels),
        "processed_labels": dict(processed_labels),
        "chain_head": chain_head,
        "chain_and_signatures_valid": True,
        "ring_buffer": {
            "capacity": ring.capacity,
            "retained_records": len(ring),
            "first_retained_seq": ring.anchor_seq,
            "last_seq": ring.last_seq,
            "anchor_hash": ring.anchor_hash,
            "evicted_records": ring.evicted_records,
            "append_checks": ring.append_checks,
            "full_window_scans": full_window_scans,
            "window_valid": True,
            "note": "Полный JSONL архив сохраняется отдельно; кольцевой буфер содержит ограниченное окно последних блоков.",
        },
        "public_key_sha256": fingerprint,
        "public_key_pinned_out_of_band": False,
        "rfc3161_timestamp": timestamp_result or {"present": False, "note": "Запустите main.py --timestamp для отметки головы цепочки"},
        "tampering_cases": cases,
        "synthetic_event_examples": len(event_examples),
        "limitations": [
            "Реальный источник — измерения браслета Empatica E4 одного обезличенного участника стресс-сессии PhysioNet.",
            "Заряд батареи и калибровка сенсоров отсутствуют в выгрузке; значение заряда null, калибровка unknown.",
            "Геолокация, снятие браслета и ошибки синхронизации не измеряются набором; сценарий координат синтетический.",
            "Критический стресс, снятие, геозона и сбой часов представлены отдельными synthetic_demo примерами, а не реальными показаниями участника.",
            "Для юридического доверия отпечаток Ed25519 должен быть сохранён отдельно от журнала.",
            "Цепочка доказывает неизменность после подписи, но не истинность исходного измерения.",
        ],
    }
    (output_dir / "validation_report.json").write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
    return report


def _positive_int(raw: str) -> int:
    value = int(raw)
    if value < 1:
        raise argparse.ArgumentTypeError("значение должно быть положительным")
    return value


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, default=DEFAULT_SOURCE, help="CSV-датасет")
    parser.add_argument("--limit", type=_positive_int, help="Обработать только первые N строк")
    parser.add_argument("--ring-size", type=_positive_int, default=DEFAULT_RING_SIZE, help=f"Ёмкость кольцевого окна (по умолчанию {DEFAULT_RING_SIZE})")
    parser.add_argument("--output-dir", type=Path, default=DEFAULT_RESULTS, help="Папка результатов")
    parser.add_argument("--private-key", type=Path, help="Защищённый Ed25519 ключ; без него создаётся временный ключ")
    parser.add_argument("--timestamp", action="store_true", help="Запросить RFC 3161 для хеша головы журнала")
    parser.add_argument("--tsa-url", default=DEFAULT_TSA_URL, help="Адрес RFC 3161 TSA")
    parser.add_argument("--verify-existing", action="store_true", help="Проверить сохранённые журнал и TSA-токен")
    parser.add_argument("--expected-key-sha256", help="Доверенный отпечаток открытого ключа, полученный отдельно")
    parser.add_argument("--require-timestamp", action="store_true", help="Считать отсутствие действительной TSA-метки ошибкой")
    args = parser.parse_args()
    if not args.verify_existing and (args.require_timestamp or args.expected_key_sha256):
        parser.error("Для проверки метки или ключа нужен --verify-existing")
    if not args.verify_existing and args.output_dir.resolve() == (ROOT / "archive").resolve():
        parser.error("Папка archive предназначена для проверки готового журнала")
    try:
        if args.verify_existing:
            result = verify_saved(args.output_dir, args.expected_key_sha256, args.require_timestamp)
        else:
            result = run(args.source, args.limit, args.output_dir, args.timestamp, args.tsa_url, args.private_key, args.ring_size)
        print(json.dumps(result, ensure_ascii=False, indent=2))
        return 1 if args.verify_existing and not result["valid"] else 0
    except (ProjectError, OSError) as exc:
        print(f"Ошибка: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())

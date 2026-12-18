# Журнал событий браслета Empatica E4

Технологическая практика, тема 14 «Разметка данных для юридической значимости и цепочки доверия».

[Отчёт по практике (PDF)](Report.pdf)

Программа объединяет показания браслета за каждую секунду, связывает записи хешами SHA-256 и подписывает их ключом Ed25519. Проверка показывает, в какой строке нарушены порядок, ссылка на предыдущий блок, хеш или подпись.

## Запуск в PowerShell

Проверено в Windows с Python 3.13.3. Выполните из корня проекта

    python -m venv .venv
    .\.venv\Scripts\python.exe -m pip install -r requirements.txt
    .\.venv\Scripts\python.exe demo.py

Демонстрация подписывает пять событий во временной папке. В буфере ёмкостью два блока остаются записи 4 и 5. На копиях программа проверяет подмену времени, удаление записей, замену координат и повтор блока. Затем проверяет журнал из 2 215 событий в каталоге archive и сохранённую метку DigiCert. После установки зависимостей демонстрация работает без сети.

## Полный запуск и проверка

    .\.venv\Scripts\python.exe prepare_dataset.py
    .\.venv\Scripts\python.exe main.py
    .\.venv\Scripts\python.exe main.py --verify-existing
    .\.venv\Scripts\python.exe -m unittest discover -s tests -v

Первая команда пересобирает data/wearable_samples.csv из HR, ACC, EDA и TEMP. Готовый CSV входит в репозиторий. Вторая команда создаёт журнал results/signed_log.jsonl, открытый ключ, сводку validation_report.json и примеры вмешательств tampering_dataset.jsonl. Повторный запуск заменяет результаты и по умолчанию создаёт новую пару ключей.

Для проверки сохранённого журнала используйте --verify-existing. При проверке код 0 означает успех, 1 — нарушение целостности, 2 — ошибку параметров, чтения или обязательной проверки. Для отдельного опыта с пятью записями используйте одну и ту же папку в обеих командах

    .\.venv\Scripts\python.exe main.py --limit 5 --ring-size 2 --output-dir example
    .\.venv\Scripts\python.exe main.py --verify-existing --output-dir example

## Метка времени

Проверить готовый журнал с обязательной меткой RFC 3161 можно без подключения к сети

    .\.venv\Scripts\python.exe main.py --verify-existing --output-dir archive --require-timestamp

Для нового запроса к DigiCert нужен доступ к сети

    .\.venv\Scripts\python.exe main.py --timestamp --output-dir online

Метка связывает время выпуска с отпечатком конечного хеша журнала. Для подтверждения происхождения ключа передайте через --expected-key-sha256 отпечаток, полученный независимо. Сверка с копией из того же каталога подтверждает лишь согласованность файлов.

## Данные

Источник — A. Hongn, F. Bosch, L. E. Prado, P. Bonomini. [Wearable Device Dataset from Induced Stress and Structured Exercise Sessions, v1.0.0](https://physionet.org/content/wearable-device-dataset/1.0.0/). PhysioNet, 2025. DOI 10.13026/zzf8-xv61. Данные сеанса STRESS/S01 и производная таблица распространяются по [ODC-By 1.0](data/empatica_e4_stress_S01/LICENSE.txt). Включены четыре исходных сигнала. В первой строке каждого CSV указано время начала в UTC, во второй — частота отсчётов. Временные метки сдвинуты для обезличивания. [Контрольные суммы SHA-256](data/empatica_e4_stress_S01/SOURCE_SHA256SUMS.txt).

В event_schema.json описаны поля записи, в event_catalog.json перечислены типы событий. Сведения о заряде и калибровке отсутствуют. Геозона, снятие браслета, критический стресс и сбой часов показаны отдельно в archive/synthetic_event_examples.jsonl с меткой synthetic_demo. В журнал измерений эти примеры не включены.

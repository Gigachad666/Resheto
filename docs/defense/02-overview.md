# Как устроено «Решето»

**Простыми словами.** Пользователь может проверить файл, поручить программе присматривать за папкой и процессами или показать ей запись сетевого трафика. Если правило срабатывает, программа показывает объект и причину. Подтверждённое обнаружение файла можно поместить в карантин и при необходимости восстановить. Фоновая работа продолжается после закрытия окна. [ДОК 63d9877:README.md] [ДОК 63d9877:ReadMeToo_Lab6.md]

**Для специалиста.** `Resheto::Core` анализирует файлы и события наблюдения, `Resheto::Network` разбирает пакеты и ведёт состояние потоков. `resheto-service` принимает локальные кадрированные JSON-команды, управляет заданиями, сохраняет результаты в SQLite и выполняет подтверждённые реакции. GUI на Qt Widgets показывает состояние. Для захвата и анализа сеть запускается в `resheto-network-worker`. Этот исполнитель передаёт порции службе. [КОД CMakeLists.txt:26] [КОД src/service/protocol.cpp] [КОД src/service/server.cpp:145] [КОД src/network/session.cpp:43]

```mermaid
flowchart LR
  GUI[GUI Qt Widgets] <-->|локальный IPC| S[resheto-service]
  S --> M[Ручная проверка]
  S --> O[Наблюдение]
  S <-->|порции и подтверждения| N[Сетевой процесс]
  M --> F[Файловый анализ]
  O --> F
  O --> B[Поведенческие правила]
  F --> H[(SQLite)]
  B --> H
  S --> H
  S --> Q[Каталог карантина]
```

Схема служебного режима. При обычном запуске отдельно доступны GUI/CLI и библиотечные точки входа. [КОД src/gui/startup.cpp] [КОД src/core/api.h] [КОД src/network/api.h] [ДОК 63d9877:docs/integration.md]

## Кто что делает

| Часть | Файлы и ключевые операции | Поток данных |
| --- | --- | --- |
| GUI | `mainwindow.cpp`, `networkpanel.cpp`, `reactionpanel.cpp`, `startup.cpp` | Выбор источника, команда, статус, таблица и переход по идентификатору результата. [КОД src/gui/mainwindow.cpp] [КОД src/gui/networkpanel.cpp] [КОД src/gui/reactionpanel.cpp] |
| Диспетчер и IPC | `server.cpp`, `client.cpp`, `protocol.cpp`, `settings.cpp` | GUI отправляет запрос, служба валидирует и вызывает контроллер, SQLite или действие. [КОД src/service/server.cpp] [КОД src/service/protocol.cpp] |
| Чтение и обход | `controller.cpp`, `scanner.cpp`, `file_access.cpp` | `Controller` выполняет `runJob`, тот обходит каталог и вызывает `scanFile`, `ReadFile` проверяет объект. [КОД src/core/controller.cpp:18] [КОД src/core/scanner.cpp:36] [КОД src/core/file_access.cpp] |
| Сигнатуры | `signatures.cpp`, `search.cpp`, `import.cpp` | `Snapshot` → `SearchIndex` → HASH или PATTERN. Импорт готовит версионный SQLite-снимок. [КОД src/core/signatures.cpp] [КОД src/core/search.cpp:6] [КОД src/core/import.cpp] |
| Статика | `executable.cpp`, `heuristic.cpp` | `executableFeatures` читает структуры, `evaluateHeuristics` оценивает JSON-условия и веса. [КОД src/core/executable.cpp:15] [КОД src/core/heuristic.cpp:79] |
| Наблюдение | `file_monitor.cpp`, `process.cpp`, `monitor.cpp`, `behavior.cpp` | Уведомления ФС и снимки процессов → ограниченная очередь → `scanFile` или `BehaviorAnalyzer::observe`. [КОД src/core/monitor.cpp:135] [КОД src/core/behavior.cpp:36] |
| Сеть | `capture.cpp`, `pcap.cpp`, `packet.cpp`, `analyzer.cpp`, `runner.cpp`, `session.cpp`, `worker.cpp` | Npcap/libpcap или classic PCAP → пакет → поток и правила → порция → запись с подтверждением. [КОД src/network/runner.cpp] [КОД src/network/worker.cpp:25] [ДОК 63d9877:docs/integration.md] |
| Хранение | `core/database.cpp`, `network/store.cpp`, `service/notifications.cpp` | `Store` и `NetworkStore` пишут в свои таблицы SQLite. Уведомление ссылается на объект и задание. [КОД src/core/database.cpp] [КОД src/network/store.cpp] [КОД src/service/notifications.cpp] |
| Реакция и ОС | `quarantine.cpp`, `quarantine_file.cpp`, `process_reaction.cpp`, `windows_service.cpp` | Явная команда → повторная проверка идентичности → действие → запись результата. SCM интегрирует жизненный цикл службы с Windows. [КОД src/service/quarantine.cpp] [КОД src/service/process_reaction.cpp] [КОД src/service/windows_service.cpp] |

## Кто работает параллельно

Ручной контроллер имеет своего исполнителя. Наблюдение состоит из сборщика и одного обработчика, где файловые задания, события процессов и проверка их образов делят очередь. Сетевой процесс имеет отдельный цикл. Внутри одного файлового задания SHA‑256 и PATTERN выполняются последовательно при блочном чтении. Общая SQLite-история связывает результаты, её записи могут конкурировать за ресурс. [КОД src/core/controller.cpp:18] [КОД src/core/monitor.cpp:54] [КОД src/core/monitor.cpp:334] [КОД src/core/scanner.cpp:59] [КОД src/network/session.cpp:43]

## Windows и Linux

Общие модели, алгоритмы, интерфейс, SQLite и Qt остаются в C++. Файловые уведомления используют `ReadDirectoryChangesW` и inotify. Снимки процессов используют Toolhelp и procfs. Живой трафик читает Npcap или libpcap. IPC представлен именованным каналом или Unix-сокетом через Qt. Подтверждённое завершение процесса использует Windows-дескриптор или Linux pidfd. SCM и пользовательский systemd относятся к организации запуска службы. [КОД src/core/file_monitor.cpp] [КОД src/core/process.cpp] [КОД src/network/capture.cpp] [КОД src/service/process_reaction.cpp] [ДОК 63d9877:docs/integration.md]

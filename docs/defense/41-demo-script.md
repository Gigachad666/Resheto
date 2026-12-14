# Показ на 2, 5 или 10 минут

## Подготовка Windows

Команды выполняются из корня **отдельной рабочей копии** проекта. В каждой консоли путь Qt должен совпадать с используемой сборкой. Если в каталоге лежит уже упакованный комплект, в обеих консолях укажи его путь в `$bin`. Для защиты обычно достаточно обычного запуска службы из консоли. Живой показ требует работающего Npcap, офлайн-PCAP доступен отдельно. [ДОК 63d9877:README.md] [ДОК 63d9877:docs/integration.md]

```powershell
$env:QT_ROOT = 'C:/Qt/6.8.3/msvc2022_64'
$env:PATH = "$env:QT_ROOT/bin;$env:PATH"
cmake -S . -B build/windows -G "Visual Studio 17 2022" -A x64 -DCMAKE_PREFIX_PATH="$env:QT_ROOT"
cmake --build build/windows --config Release
ctest --test-dir build/windows -C Release --output-on-failure
```

До показа, в **первом PowerShell**. При повторе выбери новый каталог и endpoint. Эти генераторы создают учебные входы. `positive.exe` и `positive.elf` предназначены для проверки файлов, запускать их для показа не требуется. [КОД src/prepare.cpp] [КОД src/prepare_lab4.cpp] [КОД src/network_prepare.cpp] [ДОК 63d9877:docs/integration.md]

```powershell
$bin = './build/windows/Release'
$demo = './build/defense-show-01'
$endpoint = 'resheto-defense-01'
& "$bin/resheto-prepare.exe" --source data/demo_signatures.json --output $demo
if ($LASTEXITCODE -ne 0) { throw 'Подготовка сигнатур не удалась' }
& "$bin/resheto-lab4-prepare.exe" --output "$demo/lab4" --heuristics data/heuristic_rules.json --behavior data/behavior_rules.json
if ($LASTEXITCODE -ne 0) { throw 'Подготовка PE/ELF не удалась' }
& "$bin/resheto-network-prepare.exe" --output "$demo/network" --rules data/network_rules.json
if ($LASTEXITCODE -ne 0) { throw 'Подготовка PCAP не удалась' }
New-Item -ItemType Directory -Path "$demo/watched","$demo/processes" -ErrorAction Stop | Out-Null
Copy-Item -LiteralPath "$bin/resheto-safe-helper.exe" -Destination "$demo/processes"
& "$bin/resheto-service.exe" --endpoint $endpoint --db "$demo/signatures.db" --heuristics data/heuristic_rules.json --network-rules data/network_rules.json --storage "$demo/history.db"
```

После сообщения `READY`, во **втором PowerShell** с тем же Qt в `PATH`. Используй те же каталог и endpoint. Для запуска помощника оставь третье окно терминала или используй `Start-Process` во втором после запуска GUI. [ДОК 63d9877:docs/integration.md, «Показ реагирования» и «Показ файлов и процессов»] [КОД src/gui/startup.cpp]

```powershell
$bin = './build/windows/Release'
$demo = './build/defense-show-01'
$endpoint = 'resheto-defense-01'
& "$bin/resheto.exe" --service $endpoint --path "$demo/fixtures/exact.bin" --watch-path "$demo/watched" --process-scope "$demo/processes" --behavior data/behavior_rules.json
```

## Показ за 2 минуты

1. Нажми «Проверить» для `exact.bin`. В «Уведомлениях» открой «К результату» и покажи имя, путь и основание. Это безвредная контрольная копия с точным байтовым шаблоном, ожидаемое смещение 7. [КОД src/prepare.cpp:43] [КОД data/demo_signatures.json] [ДОК 63d9877:docs/integration.md, «Показ реагирования»]
2. Выбери «В карантин…», подтверди, покажи запись с SHA‑256 и нажми «Восстановить». В «Журнале» покажи историю обеих операций. Скажи: «Служба сверяет экземпляр перед переносом и проверяет восстановленные байты». [КОД src/service/quarantine.cpp] [ДОК 63d9877:docs/integration.md, «Показ реагирования»]
3. Итог одной фразой: «Показал цепочку от анализа до реакции. Для наблюдения и сети действует тот же принцип: задание, основание, запись в истории». [ДОК 63d9877:ReadMeToo_Lab6.md]

## Показ за 5 минут

1. Выполни предыдущий сценарий. Снова открой ручную проверку и проверь `lab4/fixtures/positive.elf`. Покажи правило W+X и объясни, что область разрешает и запись, и исполнение. [ДОК 63d9877:docs/integration.md] [КОД data/heuristic_rules.json]
2. Открой параметры. Включи файловое и процессное наблюдение. Для быстрого показа поведения оставь проверку образов выключенной. Нажми «Начать наблюдение». Скопируй `masked.bin` в отдельную папку `watched`. В соседней вкладке запусти собственного помощника. Покажи, что пункты в истории относятся к разным объектам. [ДОК 63d9877:docs/integration.md, «Показ файлов и процессов»] [КОД src/gui/mainwindow.cpp]

```powershell
$demo = './build/defense-show-01'
Copy-Item -LiteralPath "$demo/fixtures/masked.bin" -Destination "$demo/watched/masked.bin"
& "$demo/processes/resheto-safe-helper.exe" --children 3 --delay-ms 1000 --hold-ms 10000
```

3. Выбери «Сеть» → «Файл PCAP» → `network/control.pcap`, начни разбор. В «Трафике» покажи потоки, в «Обнаружениях» — три основания. Объясни, что наблюдение можно остановить отдельно и его история остаётся. [ДОК 63d9877:docs/integration.md] [ДОК 63d9877:docs/testing.md]

## Показ за 10 минут

1. После `exact.bin` проверь `fixtures/hash.bin`, чтобы показать второе основание по SHA‑256. Для наглядного изменения подай `lab4/fixtures/negative.exe` в файловое наблюдение, дождись результата и замени своей копией `positive.exe` под тем же именем. [КОД src/prepare.cpp] [КОД src/prepare_lab4.cpp] [ДОК 63d9877:docs/integration.md, «Показ файлов и процессов»]
2. На первом запуске помощника задай `--children 1 --hold-ms 6000`, на втором — три потомка. Для остановки после появления строки подожди, пока родителю исполнится пять секунд, и выбери «Завершить процесс…» для **этого помощника**. Покажи PID, путь и запись действия. Если он успел завершиться, объясни отказ и повтори запуск. [КОД tests/helpers/safe_process.cpp] [КОД src/service/process_reaction.cpp] [ДОК 63d9877:docs/integration.md, «Завершение процесса»]
3. В сети покажи `ordinary.pcap` и `control.pcap`. Если работает Npcap, выбери «Локальный показ» → «1. Подготовить порты» → «2. Начать захват». После готовности в меню «3. Отправить трафик» выбери подготовленный сценарий, например «Двадцать разных портов». Покажи сетевой результат. Без Npcap выполни офлайн-часть и объясни различие входов. [ДОК 63d9877:README.md, «Работа в приложении»] [ДОК 63d9877:docs/testing.md]
4. Закрой и открой окно, пока наблюдение запущено. Покажи прошлые строки, останови наблюдение и захват их кнопками. В завершение открой график N5 или B и объясни, что именно теряется. Останови тестовую службу `Ctrl+C` в первом терминале. [ДОК 63d9877:ReadMeToo_Lab6.md] [ИЗМЕРЕНО 63d9877:resheto-graph-guide.pdf, B/N5]

## Если что-то пошло не так

| Симптом | Как действовать на защите |
| --- | --- |
| PowerShell не видит `resheto-service.exe` | Укажи каталог, где лежат программа и служба, а не только корень сборки. У сборки Visual Studio это обычно `build/windows/Release`. [ДОК 63d9877:docs/integration.md] |
| Ошибка Qt, SQLite или отсутствует READY | Сверь `PATH` Qt либо упакованные DLL и `sqldrivers/qsqlite.dll`. Проверь новый путь истории и уникальный endpoint. [ДОК 63d9877:docs/integration.md, «Настройки и диагностика»] |
| Сеть не видит интерфейс | Покажи две готовые PCAP-записи. Объясни, что живому режиму нужен отдельно доступный Npcap либо libpcap с правами. [ДОК 63d9877:README.md] |
| Нет процессного срабатывания | Убедись, что наблюдение уже началось, выбран каталог образа помощника и запуск был с тремя потомками. Для первого показа отключи проверку образов, чтобы выделить сам сценарий. [ДОК 63d9877:docs/integration.md] [КОД src/core/monitor.cpp] |
| Нужно показать именно рабочую базу | Открой отдельный обычный запуск `./scripts/start.ps1` с рабочей HASH-базой и проверь собственный безопасный файл. Загрузка и отсутствие ожидаемого совпадения — нормальный результат. Контрольные совпадения показываются предыдущей отдельной поставкой. [ДОК 63d9877:README.md] [ДОК 63d9877:docs/signature_sources.md] |

Для Linux команды сборки и запуска есть в [документе испытаний](../testing.md#сборка-и-живой-показ-на-linux). Для рассказа о замерах используй [сводку](33-tests-and-performance.md). Команды сверены с исходниками и прежними сценариями.

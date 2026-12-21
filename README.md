# Fiber NOC 6.7 — ABillS MariaDB integration

**Статус:** тестова версія на базі V5.1. Новий інтерфейс 6.1: бічне меню, окремі сторінки ONU, OLT, MikroTik та білінгу, графік двох напрямків ONU/OLT RX. Історія OLT RX накопичується після оновлення; додано окрему таблицю SQLite без зміни старої історії. Немає синтетичних показників у робочій панелі. Деталі змін: [UPGRADE-V6.md](UPGRADE-V6.md).

Мульти-NAS, зіставлення абонентів через CSV, VLAN Dry Run. Пряма інтеграція БД та реальна зміна VLAN ще не активовані. Білінг керує IP/DHCP; MikroTik API лише для читання.


Ціль: 12 OLT, 5 000 ONU. BDCOM P3310B / MikroTik. Основа — вебпанель V4.2 та Telnet/парсери V4.7. Опитування лише читання. Перевірено синтетичні 5 000 ONU, міграцію тестової бази, HTML і парсери; не перевірено на реальному обладнанні чи в Docker.

## 6.7 — ABillS через MariaDB

Підтримуються дві таблиці зі структури оператора: `dhcphosts_hosts` (uid, ip, mac, nas, disable) та `users_pi` (uid, fio, city, address_street, address_build, address_flat, contract_id). Числовий IPv4 конвертується INET_NTOA(); таблиці з’єднуються за uid. Не читаємо паспортні дані, телефон, email, баланс або тариф. Статус DHCP не є статусом рахунку.

Створіть **окремого** користувача MariaDB для адреси сервера Fiber NOC, яку бачить MariaDB. Замініть FIBER_NOC_IP та пароль; якщо база називається інакше, замініть abills:

```sql
CREATE USER 'fiber_noc'@'FIBER_NOC_IP' IDENTIFIED BY 'YOUR_UNIQUE_STRONG_PASSWORD';
GRANT SELECT (uid, ip, mac, nas, disable) ON abills.dhcphosts_hosts TO 'fiber_noc'@'FIBER_NOC_IP';
GRANT SELECT (uid, fio, city, address_street, address_build, address_flat, contract_id) ON abills.users_pi TO 'fiber_noc'@'FIBER_NOC_IP';
SHOW GRANTS FOR 'fiber_noc'@'FIBER_NOC_IP';
```

- Порт 3306 дозволяйте тільки з IP сервера Fiber NOC у керуючій мережі; не відкривайте MariaDB публічно. При недовіреній мережі потрібен TLS з перевіркою сертифіката, або захищений тунель. Для TLS чекбокс використовує системні довірені CA і перевірку імені/IP.
- Admin → Білінг → ABillS MariaDB → заповнити реальний локальний IP, порт, ім’я БД, логін, пароль → Зберегти. Пароль зберігається у захищеному config.json, не виводиться в HTML. Viewer не може змінити джерело або запустити синхронізацію.
- Необов’язкова прив’язка NAS: `3=CORE1` (ID із ABillS, точна назва MikroTik у Fiber NOC). Для прив’язаних NAS шукаємо в їхньому scope; без прив’язки — лише точна унікальна пара IP+MAC серед неприв’язаних записів. Якщо в ABillS звіряється лише IP або MAC, чи різні UID конфліктують, не підставляємо ім’я. Якщо VLAN відсутній в одному з джерел, точний IP+MAC може зіставитися з окремою позначкою, що VLAN не підтверджено.
- Один фоновий SELECT кожні 300–3600 с, максимум 50 000 DHCP-рядків; ручна синхронізація не частіше 60 с. Кеш лише в пам’яті, не в SQLite. При втраті доступу показуємо діагностичний статус, через два інтервали перестаємо використовувати старий кеш. Запити не блокують сторінки та OLT/MikroTik.
- CSV залишається сумісним. Склад тарифів/балансу, історична прив’язка offline ONU і справжня карта з координатами ще не реалізовані. Місто/адреса готові для наступного етапу.
- Для оновлення існуючої інсталяції скопіюйте також новий requirements.txt і перебудуйте Docker, щоб встановити PyMySQL. Тести виконано з імітацією MariaDB; на фізичному сервері ABillS підключення ще не перевірено.

## 6.6 — Reboot, кілька графіків, пагінація

- Reboot доступний лише Admin та лише для явно дозволеної OLT. POST створює фонову операцію, перенаправляє на GET-сторінку статусу (оновлення 5 с); CLI-команда надсилається лише один раз після перевірки прошивки та MAC. Очікування prompt саме на reboot — 15 с, передкомандні show — до 30 с кожна. Підключення/авторизація та зайняті CLI workers можуть подовжувати операцію.
- Після відповіді або таймауту виконуються до трьох read-only перевірок (цільові моменти 15, 40, 80 с від надсилання). Підтверджуємо лише перереєстрацію того самого MAC за новим Uptime/LastRegTime, а не просто online. Без доказу — «не підтверджено». Не повторюємо reboot і не вводимо автоматичне y/n. Верифікація та передкомандні запити можуть тривати довше через час відповіді.
- До двох фонових операцій одночасно, одна на OLT; повторний POST для тієї ж ONU повертає існуючий статус. Cooldown 60 с після завершення для цієї ONU. Спільні CLI locks з колектором; вже запущене опитування OLT не переривається. Статуси операцій зберігаються в пам'яті процесу на час роботи; після рестарту панелі перевірте ONU вручну.
- Трафік: виберіть до 8 графіків одночасно з різних NAS; період спільний, зображення читають існуючу історію SQLite (немає додаткових запитів до MikroTik).
- ONU: 100/200/300/400/500 записів на сторінці, за замовчуванням 100, навігація зверху й знизу та збереження розміру в URL під час переходів.
- Перевірено автоматичними тестами з імітацією обладнання. Фізичні OLT та MikroTik не тестувалися.

## 6.5 — Трафік MikroTik

- В меню MikroTik → Редагувати → Моніторинг трафіку виберіть до 20 портів на кожному роутері. Ethernet, SFP, VLAN, bridge та інші статичні інтерфейси; можна ввести назву вручну. Зміни не модифікують конфігурацію RouterOS.
- Сторінка «Трафік» доступна Admin та Viewer: поточні RX/TX, стан, час оновлення (UTC), графік вибраного порту за 1h / 24h / 7d / 30d / 90d / 365d. Не сумуємо VLAN і trunk, щоб уникнути подвійного підрахунку.
- Один компактний API-запит /interface/print зі stats і .proplist на роутер за цикл; зберігаються тільки вибрані порти. Для роутерів без вибраних портів — каталог кожні 900 с. Налаштування polling.traffic = 60 с (мінімум 60). Запити виконуються фоново в існуючому NAS worker pool; реальний інтервал залежить від відповідей.
- Швидкість визначається різницею 64-бітних лічильників байтів та фактичним інтервалом; перший запит створює baseline. Пропущені вимірювання, reset лічильників, зміна ID або down не перетворюються на хибні піки.
- Окремі таблиці SQLite: сирі точки 7 днів, 5-хв усереднення/піки 90 днів, годинні 365 днів. Видалення прострочених рядків порціями. 5 роутерів × 4 порти × 1 точка/хв ≈ 28 800 сирих точок/день; фактичний CPU/диск залежить від обладнання й існуючої БД.
- Перевірено тестами з імітацією RouterOS; на реальних 6.49.11/7 та Docker ще не перевірено. Після оновлення перевірте, чи API повертає RX/TX counters. Не відкривайте API в Інтернет.

## Оновлення існуючої установки

У каталозі проєкту:

```
docker compose down
cp -a data "data-backup-$(date +%Y%m%d-%H%M%S)"
```

Розпакуйте ZIP поверх старих файлів (не замінюйте `data/config.json` або `data/onu.db`).

```
docker compose up -d --build
docker compose logs -f --tail=100 panel
```

Міграція додає колонки й індекси до SQLite та таблицю FDB cache; існуючі записи зберігаються, крім штатного видалення історії старше 90 днів. Перша побудова індексу на великій старій базі може зайняти час і дисковий простір. Не запускайте кілька реплік panel з однією БД: планувальник працює в одному процесі.

Для відкату зупиніть контейнер, відновіть старі файли та резервну копію data, потім перезберіть Docker. Не копіюйте лише файл бази під час активної роботи (WAL).

## Налаштування

Вебпанель: `http://IP:8080/polling`. Інтервали в секундах — мінімальний час між завершенням попереднього й запуском наступного опитування; реальні інтервали можуть бути більшими через час відповіді, зайняті workers і backoff. Зміни кількості workers потребують перезапуску. Інші зміни застосовуються після поточних запланованих циклів. Старе поле interval залишено сумісним у конфігурації, але планувальник V5 використовує polling. Якщо polling відсутнє, застосовуються defaults.

- status 60; inventory 900; signal 120; fdb 300; optics 300; active 900; info 3600; dhcp 120; arp 180; ppp 300; history 300.
- telnet_workers 2 (максимум 2), snmp_workers 3 (максимум 4), nas_workers 2 (максимум 2).
- Один фоновий CLI-сеанс на OLT; окремий SNMP-колектор. Стартові зсуви та повтори з backoff. Ручна діагностика використовує ті ж обмеження; не запускайте її масово.
- Спільний кеш NAS. DHCP і ARP мають різні інтервали. PPP опитується лише для NAS з `"ppp": true`. API читає таблиці, а не окремий запит на кожну ONU. `/diagnostics` для NAS показує кеш, а не примусовий повторний запит.
- Telnet raw debug вимкнено; діагностика повертає кількість рядків та модель, без паролів чи сирого виводу.
- Підтримується старий об'єкт mikrotik або масив mikrotiks. При наявності масиву він має пріоритет; редагуйте NAS у вебінтерфейсі або JSON.
- Поле port OLT зберігається (наприклад 2323); авторизація V4.7, Enable пароль лише якщо його запитує OLT.

## Навантаження і зберігання

Панель відображає 100–500 ONU на сторінку; читання сторінок не опитує мережеве обладнання. Дані IP/MAC/VLAN кешуються з часом спостереження. ONU не видаляються при неповних відповідях; застарілі записи позначаються, статус застарілих ONU не включається у відсоток online. Історія записується лише при нових вимірюваннях, з мінімальним інтервалом history, SQLite WAL і пакетними записами. Видалення за 90 днів порціями кожні 10 хвилин. За 5 000 ONU, 5 хв і 90 днів теоретична верхня межа 129,6 млн рядків. Рекомендовано для початку history=900 (до 43,2 млн рядків) та контролювати диск; фактичний розмір залежить від кількості вимірів і індексів. Автоматичної агрегації історії та CPU-based adaptive polling у цій версії немає. Є backoff за помилками; перевіряйте CPU/RAM та реальний час виконання команд на обладнанні.

## Безпека

HTTP Basic і Telnet без шифрування; відкривайте через VPN/ізольовану management мережу, не в Інтернет. SNMP community read-only, MikroTik API read-only. `chmod 600 data/config.json`. Не додавайте реальні паролі до архівів. Команди CLI тільки для читання, крім сесійних enable/terminal length. SNMP OID та статуси залежать від прошивки.

## Тести

```
python -m unittest test_firmware test_v4 test_v5 test_v6 test_security test_ui_v61 -v
```

Синтетичний тест виконує міграцію старої схеми, запис 5 000 ONU на 10 OLT, повторне оновлення без дублювання історії, MAC/VLAN/IP mapping, HTML списку і деталей, WAL. Зовнішній RouterOS API підмінено; тест не перевіряє пропускну здатність реальних пристроїв. Тести й scheduler.py включено в ZIP; Dockerfile копіює scheduler.py.

## V5.1 Security Edition
Read [SECURITY.md](SECURITY.md) before upgrading. Default web binding and data ownership changed.


## V6.2: профілі прошивок BDCOM

Підтримується ідентифікація 7 збірок з інвентаризації (та старий P3310B 63244):

| Модель | Версія | Build | OLT (Telnet 23) |
|---|---|---|---|
| P3310C | 10.1.0E | 37276 | 192.168.20.45 |
| P3310C | 10.1.0E | 46085 | 192.168.20.34, 192.168.21.29, 192.168.21.41 |
| P3310D | 10.1.0F | 69083 | 192.168.20.21 |
| P3310D | 10.1.0F | 74816 | 192.168.20.17 |
| P3608B | 10.1.0F | 72136 | 192.168.20.12, 192.168.20.30, 192.168.21.26 |
| P3608B | 10.1.0F | 108072 | 192.168.21.25 |
| P3600-16E | 10.1.0G | 104155 | 192.168.20.240, 192.168.20.242 |

- /olts показує очікувану і фактичну модель/прошивку та посилання для додавання ще не налаштованих OLT. Натисніть IP, введіть свої SNMP read-only community і Telnet credentials. Існуючі записи, порти та credentials не змінюються автоматично; для цих 12 OLT перевірте порт 23.
- /diagnostics → Identify firmware примусово оновлює ідентифікацію. Фоновий кеш ідентифікації 24 годин, після невизначеної версії — 15 хвилин; кеш у пам'яті.
- Профілі наразі використовують спільний набір EPON show-команд. FDB має резервний варіант brief (приймається лише при розпізнаних VLAN/MAC/ONU); оптика має резервний запит по відомих PON, максимум 16, не по кожній ONU. Успішний синтаксис FDB кешується за пристроєм і прошивкою.
- Розпізнання і резервні команди перевірені синтетично; справжні таблиці та SNMP OID для кожної збірки ще потребують перевірки на обладнанні. Невідомі версії залишаються на загальному read-only профілі. Конфігураційні команди і реальна зміна VLAN не активовані.
- Рекомендується поетапно додати одну OLT кожної збірки і виконати Identify firmware / Read MAC / Read active ONU / Read ONU info / Read optics / Test SNMP. Після перевірки додайте інші. Якщо команда не повернула розпізнані дані, надішліть очищений текст її виводу (без паролів та приватних даних), щоб уточнити парсер.


## V6.3: RouterOS ARP and device management

- ARP reads use /ip/arp/print with a limited .proplist; a single legacy read fallback is tried on a RouterOS trap other than permission denial. DHCP/ARP trap messages are displayed with the reason (credentials excluded). RouterOS permissions remain read-only; check API and read policies on the configured account.
- The MikroTik page has an admin-only, CSRF-protected, explicitly confirmed Remove from panel action. It removes that source from configuration/cache and stops new polling. It does NOT send RouterOS commands or delete ONU/history. Explicit OLT NAS filters referencing the removed device are retained to avoid silently broadening MAC/IP matching; the UI warns to review them.
- Legacy ONU info tables without VendorID/ModelID and with E0/... short names and auto_configured status are parsed. Numeric distance/RTT is accepted only with explicit matching column headers.
- SNMP failures display the failing optical OID alias and a redacted error instead of just RuntimeError. A command timeout never exposes the community.
- Run tests: python -m unittest test_mikrotik test_firmware test_v4 test_v5 test_v6 test_security test_ui_v61 -v
- Compatibility tests are synthetic, not real-device tests. If CLI info still fails, provide the header and several rows of show epon onu-information (remove private descriptions and substitute MACs while preserving their format). If aggregate output times out, first test show epon onu-information interface epon0/1 manually.

## V6.4 — Session login and guarded OLT operations

- Browser entry redirects to /login. Existing admin login/password remains usable. Session cookies use HttpOnly, SameSite=Strict, Secure when HTTPS, 8h lifetime; restart invalidates sessions. HTTP Basic is retained for explicit non-browser recovery. Use only HTTPS or a protected management VPN. Existing technician accounts are treated as Viewer; only Admin and Viewer are assignable.
- Admin → Користувачі: create users, edit roles/passwords, delete additional users. Primary admin and the current administrator cannot be demoted/deleted through the UI. New passwords are PBKDF2 hashed (minimum 14 characters).
- OLT → Бекап OLT: exports running-config only, no flash write. Files under data/olt-backups are private (0700 directory, 0600 files) and admin-downloadable. They can contain credentials and are not encrypted at rest; protect server and backups.
- OLT settings: reboot and VLAN 3000 permissions are disabled by default. Enable only after verifying exact firmware and testing on one non-production ONU. Actions require confirmation, fresh ONU identity, live MAC verification and a known actual build. No automatic retry or unexpected prompt confirmation.
- VLAN 3000: access/untagged on UNI 1 only. Existing TAG or TRANSPARENT mode must be readable; PON trunk must explicitly allow 3000. The administrator must verify the correct uplink, transport and billing path before enabling. Default syntax is `epon onu port 1 ctc vlan mode tag 3000`; optional per-OLT pvid syntax only when verified. Read-back must report TAG and PVID 3000. No shared templates/SLA/trunks changed, no flash write. Binding templates can restore the old VLAN on re-registration; persistent per-ONU override is not verified.
- Diagnostics → Зразок ONU info returns the first 24 lines of a read-only table for admin troubleshooting; redact subscriber descriptions/MACs before sharing. SNMP timeout on 192.168.21.29 requires device/network troubleshooting.
- Tests: python -m unittest test_actions test_firmware test_mikrotik test_v4 test_v5 test_v6 test_security test_ui_v61 -v. Tests use simulated devices, not production equipment.

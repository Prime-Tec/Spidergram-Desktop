<p align="center">
  <img src="docs/images/icon.png" width="112" alt="Иконка Spidergram">
</p>

<h1 align="center">Spidergram Desktop</h1>

<p align="center">
  <b>Spidergram для компьютера: переписку не может прочитать даже сервер Telegram</b><br>
  Неофициальный клиент Telegram для Windows с тем же сквозным шифрованием, что в <a href="https://github.com/Prime-Tec/Spidergram">Spidergram для Android</a>
</p>

<p align="center">
  <a href="https://github.com/Prime-Tec/Spidergram-Desktop/releases/latest"><img alt="Версия v0.1.0" src="https://img.shields.io/badge/%D0%B2%D0%B5%D1%80%D1%81%D0%B8%D1%8F-v0.1.0-0969da"></a>
  <img alt="Windows x64" src="https://img.shields.io/badge/Windows-x64-0078d4">
  <a href="#работает-и-без-vpn"><img alt="Запасной канал: Yandex Cloud, без VPN" src="https://img.shields.io/badge/%D0%B7%D0%B0%D0%BF%D0%B0%D1%81%D0%BD%D0%BE%D0%B9%20%D0%BA%D0%B0%D0%BD%D0%B0%D0%BB-Yandex%20Cloud%2C%20%D0%B1%D0%B5%D0%B7%20VPN-2da44e"></a>
  <img alt="Постквантовый обмен ключами" src="https://img.shields.io/badge/%D0%BE%D0%B1%D0%BC%D0%B5%D0%BD%20%D0%BA%D0%BB%D1%8E%D1%87%D0%B0%D0%BC%D0%B8-X25519%20%2B%20ML--KEM--768-6f42c1">
  <a href="LICENSE"><img alt="Лицензия GPL v3" src="https://img.shields.io/badge/%D0%BB%D0%B8%D1%86%D0%B5%D0%BD%D0%B7%D0%B8%D1%8F-GPL%20v3-blue"></a>
</p>

<p align="center">
<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/hero-dark.png">
  <img src="docs/images/hero-light.png" width="800" alt="Окно Spidergram на компьютере: слева список чатов, справа зашифрованный чат с обычным текстом и замками у времени">
</picture>
</p>

<p align="center"><sub>Интерфейс настоящий, люди и сообщения выдуманные, рамка окна дорисована.</sub></p>

## Что видит сервер

Сообщение шифруется на компьютере отправителя, а расшифровать его могут только устройства участников чата. Telegram доставляет и хранит его, но вместо текста у него замок и иероглифы.

<p align="center">
<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/server-dark.png">
  <img src="docs/images/server-light.png" width="600" alt="Одни и те же три сообщения: на вашем экране обычный текст, на сервере Telegram замок и иероглифы">
</picture>
</p>

На странице Spidergram для Android подробно рассказано, [почему именно иероглифы](https://github.com/Prime-Tec/Spidergram#почему-иероглифы) и [как устроена защита](https://github.com/Prime-Tec/Spidergram#как-устроена-защита). Формат сообщений и обмен ключами здесь те же.

## Что умеет

- **Шифрует группы, темы и личные чаты**: текст, фото, видео, файлы, голосовые, стикеры (включая большую анимацию премиум-стикеров), GIF, аудио, контакты, опросы и списки дел.
- **Замок у поля ввода** включает и выключает шифрование, правая кнопка мыши по нему открывает устройства чата и их коды.
- **Запрет копирования** в личном чате: сообщения нельзя скопировать и переслать, а окно не попадает на снимки экрана.
- **Режим призрака**: скрывает «прочитано», «в сети», «печатает…» и просмотр историй.
- **Премиум для своих и живые аватарки**: премиум-реакции, анимированные эмодзи, эффекты сообщений, статус у имени, цвета имени и профиля, обои «для обоих» и видеоаватарки в списке чатов без подписки Telegram Premium.
- **Мелочи**: темы `.spidertheme`, больше десяти папок, метки в «Избранном», архив GIF.

Ключи лежат на диске зашифрованными средствами Windows (DPAPI): скопированный файл с ключами на другом компьютере не откроется.

**Пока нет:** отправки файлов больше 2 ГБ частями с компьютера (приём таких файлов с телефона работает), встроенной вкладки плейлистов музыки (она скрыта) и отложенных сообщений через запасной канал без Telegram (в зашифрованном чате отложка пока идёт только через Telegram).

## Работает и без VPN

Когда Telegram не открывается, зашифрованные чаты продолжают работать через запасной канал: небольшой сервер в российском Yandex Cloud. Он хранит записи под ещё одним слоем шифрования и не знает, какой это чат, кто пишет и что. [Подробнее о том, что видит Яндекс](https://github.com/Prime-Tec/Spidergram#работает-и-без-vpn).

Войти в аккаунт и пользоваться обычными, незашифрованными чатами можно только через Telegram.

## Установка

Скачайте установщик `Spidergram-Setup.exe` (или переносную версию `Spidergram-portable.exe`) на странице [последнего выпуска](https://github.com/Prime-Tec/Spidergram-Desktop/releases/latest). Права администратора для установки не нужны.

Программа сама проверяет новые выпуски при запуске и предлагает обновиться прямо из окна: скачивает файл с GitHub, сверяет его контрольную сумму `SHA256SUMS.txt`, устанавливает обновление и перезапускается. Профиль и ключи при обновлении сохраняются.

После входа компьютер становится в чатах новым устройством. В группе он получит ключи, когда вы подтвердите его с телефона или это сделает администратор. В личном чате ключ приходит сразу, а собеседник видит предупреждение о новом устройстве.

## Статус

Первый выпуск (`v0.1.0`), ранняя версия. Шифрование, обмен ключами, запасной канал, «Премиум для своих», шифрованные стикеры/GIF/аудио и защита от утечек проверяются автоматическими тестами при каждом изменении кода; автообновление проверено на живой установке Windows, но переписка между живыми аккаунтами ещё обкатывается. Криптографические алгоритмы взяты готовыми из библиотек [noble](https://paulmillr.com/noble/). Независимого аудита не было, сертифицированным средством криптозащиты Spidergram не является.

Метаданные остаются видны Telegram: кто кому пишет и когда, на какое сообщение ответ, реакции, примерный размер вложения.

<details>
<summary><b>Для разработчиков</b></summary>

<br>

Интерфейс и работа с Telegram взяты из [Telegram Web A](https://github.com/Ajaxy/telegram-tt), в окно Windows его превращает [Tauri v2](https://v2.tauri.app/). Шифрование добавлено отдельной папкой, в остальном коде только точечные вызовы в неё.

| Что | Где |
|---|---|
| Формат шифротекста, ключи, вложения | [`src/spidergram/core`](src/spidergram/core) |
| Обмен ключами, запасной канал, режим призрака | [`src/spidergram/engine`](src/spidergram/engine) |
| Связь с кодом Telegram Web A | [`src/spidergram/runtime`](src/spidergram/runtime) |
| Замок, окно шифрования, окно настроек | [`src/spidergram/ui`](src/spidergram/ui) |
| Хранение ключей в Windows (DPAPI) | [`tauri/src/dpapi.rs`](tauri/src/dpapi.rs) |
| Запросы к запасному каналу | [`tauri/src/relay.rs`](tauri/src/relay.rs) |
| Автообновление и проверка SHA-256 | [`tauri/src/updater.rs`](tauri/src/updater.rs) |
| Защита окна от снимков экрана | [`tauri/src/protection.rs`](tauri/src/protection.rs) |

Для сборки нужны Node.js 24, Rust и свои `TELEGRAM_API_ID` и `TELEGRAM_API_HASH` с [my.telegram.org](https://my.telegram.org) в файле `.env`:

```sh
cp .env.example .env
npm ci
npm run tauri:dev     # запуск для разработки
npm run tauri:build   # установщик для Windows
npx vitest run --config vitest.spidergram.config.ts   # тесты шифрования
```

Подробности о Tauri: [`docs/TAURI.md`](docs/TAURI.md). Исходное описание Telegram Web A и список сторонних библиотек с лицензиями: [`docs/TELEGRAM-WEB-A.md`](docs/TELEGRAM-WEB-A.md).
</details>

## Лицензия

GPL v3, как у [Telegram Web A](https://github.com/Ajaxy/telegram-tt), на котором основана программа. Это неофициальный клиент: он не связан с Telegram и использует собственный api_id.

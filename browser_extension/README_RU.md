# CSASF Authenticated Browser Adapter 1.1.0

## Установка

1. Создать в CSASF профиль с `mode=gui_extension`, например `profile_id=work-account`.
2. В Chrome создать отдельный профиль браузера для соответствующего аккаунта. Не используйте один Chrome profile для разных учётных записей, если нужна изоляция cookies/sessionStorage.
3. Открыть `chrome://extensions`, включить Developer mode, выбрать Load unpacked и указать этот каталог.
4. Открыть настройки расширения и задать `http://127.0.0.1:8765`, CSASF API Bearer token и уникальный profile ID.

## Модель безопасности

- Расширение использует `activeTab` и `scripting`; оно работает с текущей вкладкой после явного открытия popup.
- Оно не имеет разрешения `cookies`, не читает пароли, cookies или sessionStorage.
- API host permissions ограничены локальным Control Plane.
- Команды привязаны к profile ID и expected origin.
- Любое действие `click/fill/press/select_option/check/uncheck` требует отдельного клика пользователя «Подтвердить и выполнить» в popup.
- Команда с другого origin отклоняется. Команды имеют срок действия 10 минут.
- Снимок страницы включает заголовки, ссылки, кнопки и видимый screenshot; значения полей ввода и содержимое password inputs не читаются.
- Не устанавливайте расширение в один Chrome profile, настроенный для нескольких аккаунтов, если требуется разделение сессий.

Расширение не является скрытым unattended browser controller: для выполнения GUI-команды пользователь открывает popup и подтверждает её.

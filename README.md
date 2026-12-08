# ldap — вход через LDAP-каталог


> Самостоятельный пакет и отдельный git-репозиторий. Остальные модули не нужны.

Аутентификация через LDAP-каталог (FreeIPA, OpenLDAP и совместимые): поиск
пользователя сервисной учётной записью, проверка пароля отдельным bind,
создание и обновление пользователя, перенос групп и команда диагностики.

Модуль не знает о моделях проекта: работу с профилем и внешними
идентичностями подключает настройка `LDAP_USER_SYNC_HANDLER`.

## Возможности

- Backend Django: каталог проверяется раньше локального пароля.
- Создание пользователя при первом входе и связывание локальной учётки.
- Заполнение профиля по `LDAP_ATTRIBUTE_MAP`.
- Синхронизация групп каталога с `auth.Group` (allow/deny/локальные префиксы).
- Обработчик проекта вместо встроенной синхронизации.
- `manage.py ldap_check` — диагностика DNS, bind, поиска и пароля.
- Понятные ошибки конфигурации без падения входа.

## Состав

```text
django_modules/ldap/
├── config.py             # LDAPConfig, LDAP_* настройки
├── client.py             # LDAPClient, LDAPConnector, LDAPUser
├── sync.py               # sync_ldap_user, resolve_user, apply_profile, sync_groups
├── backends.py           # LDAPAuthBackend
├── exceptions.py         # LDAPIntegrationError и наследники
├── apps.py               # LDAPExtensionConfig
└── management/commands/ldap_check.py
```

## Установка

Установка из публичного git-репозитория (тег `v1.0.1`):

```bash
pip install "django-module-ldap @ git+https://github.com/Vlad-Korolev/django-module-ldap.git@v1.0.1"
```

Пакет самодостаточен: локальная папка и остальные модули не нужны.

`ldap3` устанавливается как зависимость пакета.

```python
INSTALLED_APPS += ["django_modules.ldap"]

AUTHENTICATION_BACKENDS = [
    "rules.permissions.ObjectPermissionBackend",          # если используется rules
    "django_modules.ldap.backends.LDAPAuthBackend",
    "django.contrib.auth.backends.ModelBackend",          # локальный резерв
]
```

Backend должен идти до `ModelBackend`: сначала проверяется каталог, затем
локальный пароль. Если каталог недоступен, вход по локальному паролю работает.

## Настройки

| Настройка | По умолчанию | Назначение |
|---|---|---|
| `LDAP_ENABLED` | `False` | Главный выключатель |
| `LDAP_URI` | — | `ldap://host[:389]` или `ldaps://host[:636]` |
| `LDAP_BASE_DN` | — | Ветка поиска пользователей |
| `LDAP_USER_FILTER` | `(uid={login})` | Фильтр, `{login}` обязателен |
| `LDAP_BIND_DN` | — | Сервисная учётная запись для поиска |
| `LDAP_BIND_PASSWORD` | — | Её пароль |
| `LDAP_CONNECT_TIMEOUT` | `5` | Таймаут подключения, секунды |
| `LDAP_RECEIVE_TIMEOUT` | `10` | Таймаут ответа, секунды |
| `LDAP_START_TLS` | `False` | STARTTLS для `ldap://` |
| `LDAP_TLS_VALIDATE` | `True` | Проверка сертификата |
| `LDAP_TLS_CA_CERT_FILE` | — | Сертификат внутреннего CA |
| `LDAP_AUTO_CREATE_USERS` | `True` | Создавать пользователя при первом входе |
| `LDAP_LINK_LOCAL_USERS` | `True` | Связывать существующую локальную учётку |
| `LDAP_SYNC_GROUPS` | `False` | Переносить группы каталога |
| `LDAP_GROUPS` | `()` | Разрешённые группы; пусто — все |
| `LDAP_GROUPS_DENY` | `()` | Запрещённые группы, важнее разрешённых |
| `LDAP_LOCAL_GROUP_PREFIX` | — | Префикс локальных групп, которые не трогаются |
| `LDAP_GROUP_DN_MARKERS` | `(",cn=groups,cn=accounts,",)` | Маркеры DN групп; `"*"` — без фильтра |
| `LDAP_ATTRIBUTE_MAP` | `first_name/last_name/email` | Поле профиля → атрибут каталога |
| `LDAP_USER_SYNC_HANDLER` | — | Обработчик проекта вместо встроенной синхронизации |

`LDAP_ATTRIBUTE_MAP` дополняет значения по умолчанию, а не заменяет их:

```python
LDAP_ATTRIBUTE_MAP = {
    "first_name": "givenName",
    "last_name": "sn",
    "email": "mail",
    "department": "ou",
}
```

## Проверка настроек

```python
from django_modules.ldap import LDAPConfig

config = LDAPConfig.from_settings()
config.enabled        # LDAP_ENABLED
config.is_configured  # все обязательные параметры заданы
config.problems()     # список причин, почему вход невозможен
```

`problems()` проверяет схему, хост, порт, путь, DN, плейсхолдер фильтра,
STARTTLS и файл CA.

## Синхронизация пользователя

Без обработчика расширение само находит или создаёт пользователя по
`USERNAME_FIELD` и заполняет поля из `LDAP_ATTRIBUTE_MAP` (только непустыми
значениями каталога).

Если проекту нужны свои данные (например, таблица внешних идентичностей),
задайте обработчик:

```python
LDAP_USER_SYNC_HANDLER = "myapp.services.ldap.sync_user"
```

```python
def sync_user(ldap_user, config):
    """Вернуть пользователя или None, чтобы запретить вход."""
    user = find_or_create(...)
    apply_profile(user, ldap_user, config)
    save_external_identity(...)
    return user
```

Обработчик вызывается внутри транзакции; группы синхронизирует расширение
после его возврата.

## Группы

- `LDAP_GROUPS` задан — синхронизируются только эти группы; членства, которых
  нет в каталоге, снимаются.
- `LDAP_GROUPS` пуст — синхронизируются все группы каталога.
- `LDAP_GROUPS_DENY` — группы, которые не добавляются и не снимаются никогда;
  сравнение без учёта регистра.
- `LDAP_LOCAL_GROUP_PREFIX` — локальные группы: не добавляются, не снимаются
  и не показываются в интерфейсе проекта.
- `LDAP_GROUP_DN_MARKERS` — какие DN считать группами каталога. По умолчанию
  FreeIPA (`cn=groups,cn=accounts`), поэтому роли (`cn=roles`) и PBAC
  (`cn=pbac`) не переносятся. Для OpenLDAP задайте свой маркер, например
  `("ou=groups,",)`; значение `("*",)` отключает фильтр.

## Диагностика

```bash
python manage.py ldap_check
python manage.py ldap_check --login user
python manage.py ldap_check --login user --apply
```

Команда проверяет DNS, сервисный bind, поиск, пароль (скрыто) и показывает,
что попадёт в профиль и группы. Пароль в вывод не попадает.

## API

```python
from django_modules.ldap import (
    LDAPConfig, LDAPClient, LDAPUser,
    LDAPIntegrationError, LDAPConfigurationError, LDAPUnavailableError,
)
from django_modules.ldap.sync import (
    sync_ldap_user, default_sync, resolve_user,
    apply_profile, sync_groups, group_names_for_sync,
)
from django_modules.ldap.backends import LDAPAuthBackend, build_client
```

`LDAPUser`: `dn`, `login`, `attributes`; методы `values(attr)`, `first(attr)`,
свойства `display_name`, `is_locked`.

`LDAPClient`: `authenticate(login, password)`, `find_user(login)`,
`check_password(user, password)`, `check_service_bind()`,
`resolve_addresses()`.

`build_client(config)` — точка подмены клиента в тестах.

## Требования

- Django ≥ 4.2;
- `ldap3>=2.9` (extra `ldap`);
- сетевой доступ приложения к DNS и порту каталога.

## Тесты

```bash
pytest tests/test_ldap.py
```

`ldap3` не требуется для тестов: клиент подменяется, настройки и
синхронизация проверяются отдельно.

## Миграция из `apps.extensions`

Импорты: `apps.extensions.ldap...` → `django_modules.ldap...`.

Backend:

```python
AUTHENTICATION_BACKENDS = [
    "django_modules.ldap.backends.LDAPAuthBackend",
    "django.contrib.auth.backends.ModelBackend",
]
```

Шаблонов у модуля нет.

## Ограничения

- Каталог считается доступным по схеме `ldap`/`ldaps`; другие схемы
  отклоняются на этапе `problems()`.
- Атрибут блокировки — `nsAccountLock` (FreeIPA/389). Для других каталогов
  переопределите `LDAPUser.is_locked` или не используйте его.
- Пароль проверяется отдельным bind; пустой пароль запрещён (анонимный bind).

# django_modules/ldap/client.py
"""Клиент LDAP-каталога на базе ldap3."""

from __future__ import annotations

import logging
import socket
import ssl
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .config import LDAPConfig
from .exceptions import (
    LDAPConfigurationError,
    LDAPUnavailableError,
)

try:  # pragma: no cover - зависит от установленного пакета
    from ldap3 import NONE as LDAP_NO_INFO
    from ldap3 import SUBTREE as LDAP_SUBTREE
    from ldap3 import Connection, Server, Tls
    from ldap3.core.exceptions import LDAPException
except ImportError:  # pragma: no cover - ldap3 входит в зависимости проекта
    LDAP_NO_INFO = LDAP_SUBTREE = None
    Connection = Server = Tls = None
    LDAPException = Exception

logger = logging.getLogger(__name__)

# Атрибуты, нужные любому входу: логин, отображение, группы и блокировка.
BASE_ATTRIBUTES = ("uid", "cn", "displayName", "memberOf", "nsAccountLock")

LOCKED_ATTRIBUTE = "nsAccountLock"
INVALID_CREDENTIALS = 49

# RFC 4515: символы, ломающие фильтр поиска.
_FILTER_ESCAPES = {
    "\\": r"\5c",
    "*": r"\2a",
    "(": r"\28",
    ")": r"\29",
    "\x00": r"\00",
}


def escape_filter_chars(value: str) -> str:
    """Экранирует значение для фильтра LDAP."""
    return "".join(_FILTER_ESCAPES.get(char, char) for char in value)


def _as_text(value: Any) -> str:
    """Приводит значение атрибута LDAP к строке."""
    if isinstance(value, bytes):
        return value.decode("utf-8", "replace")
    if isinstance(value, bool):
        return "true" if value else "false"
    return str(value)


def _resolve_host_addresses(host: str, port: int) -> list[str]:
    """Разрешает имя каталога и объясняет отказ понятным текстом."""
    try:
        infos = socket.getaddrinfo(host, port, proto=socket.IPPROTO_TCP)
    except socket.gaierror as exc:
        raise LDAPUnavailableError(
            f"Не удалось разрешить имя {host} (порт {port}): {exc.strerror or exc}. "
            "Сервер приложения должен видеть DNS домена каталога: подключите его "
            "к сети предприятия или укажите IP в LDAP_URI."
        ) from exc

    addresses: list[str] = []
    for info in infos:
        address = str(info[4][0])
        if address not in addresses:
            addresses.append(address)
    if not addresses:
        raise LDAPUnavailableError(
            f"Для {host} (порт {port}) не найдено ни одного адреса"
        )
    return addresses


def _is_invalid_credentials(connection: Any) -> bool:
    """Каталог отклонил именно учётные данные (код 49)."""
    result = getattr(connection, "result", None)
    if not isinstance(result, dict):
        return False
    description = str(result.get("description", "")).lower()
    return (
        result.get("result") == INVALID_CREDENTIALS
        or description == "invalidcredentials"
    )


def _result_text(connection: Any) -> str:
    """Краткое описание результата операции ldap3."""
    result = getattr(connection, "result", None)
    if not isinstance(result, dict):
        return "нет ответа"
    return str(result.get("description") or result.get("message") or "нет ответа")


@dataclass(frozen=True, slots=True)
class LDAPUser:
    """Пользователь, найденный в каталоге."""

    dn: str
    login: str
    attributes: dict[str, tuple[str, ...]]

    def values(self, attribute: str) -> tuple[str, ...]:
        """Все значения атрибута."""
        return self.attributes.get(attribute, ())

    def first(self, attribute: str) -> str:
        """Первое значение атрибута или пустая строка."""
        values = self.values(attribute)
        return values[0] if values else ""

    @property
    def display_name(self) -> str:
        """Отображаемое имя: displayName, cn или логин."""
        return self.first("displayName") or self.first("cn") or self.login

    @property
    def is_locked(self) -> bool:
        """Учётная запись каталога заблокирована (nsAccountLock)."""
        return any(
            value.strip().lower() in {"true", "yes", "1"}
            for value in self.values(LOCKED_ATTRIBUTE)
        )


class LDAPConnector:
    """Открывает соединения с сервером каталога."""

    def __init__(self, config: LDAPConfig):
        self._config = config

    def connect(self, user: str, password: str) -> Any:
        """Открывает соединение и выполняет bind.

        При неверном пароле возвращает незабинденное соединение
        (``connection.bound is False``), чтобы вызывающий код мог отличить
        отказ в доступе от недоступности сервера.
        """
        if Connection is None:
            raise LDAPConfigurationError(
                "Не установлен пакет ldap3: выполните pip install ldap3"
            )

        config = self._config
        # Отдельная проверка DNS: без неё ldap3 сообщает невнятное
        # «invalid server address» и непонятно, что делать.
        _resolve_host_addresses(config.host, config.port)
        try:
            server = Server(
                config.host,
                port=config.port,
                use_ssl=config.use_ssl,
                get_info=LDAP_NO_INFO,
                tls=self._tls(),
                connect_timeout=config.connect_timeout,
            )
            connection = Connection(
                server,
                user=user,
                password=password,
                auto_bind=False,
                auto_escape=False,
                receive_timeout=config.receive_timeout,
            )
            # Connection.open() — метод стратегии ldap3, он возвращает None
            # и при успехе, поэтому ориентируемся на состояние closed.
            if connection.closed:
                connection.open(read_server_info=False)
            if connection.closed:
                reason = getattr(connection, "last_error", None) or _result_text(
                    connection
                )
                raise LDAPUnavailableError(
                    f"Не удалось подключиться к {config.host}:{config.port}: {reason}"
                )
            if config.start_tls and not connection.start_tls():
                raise LDAPUnavailableError(
                    f"{config.host}:{config.port}: не удалось выполнить STARTTLS"
                )
            connection.bind()
        except LDAPException as exc:
            raise LDAPUnavailableError(f"{config.host}:{config.port}: {exc}") from exc
        return connection

    def _tls(self) -> Any:
        """Параметры TLS для STARTTLS и ldaps://."""
        config = self._config
        if not config.uses_tls:
            return None
        ca_file = config.tls_ca_cert_file or None
        if ca_file and not Path(ca_file).exists():
            raise LDAPConfigurationError(f"Файл CA не найден: {ca_file}")
        return Tls(
            validate=ssl.CERT_REQUIRED if config.tls_validate else ssl.CERT_NONE,
            ca_certs_file=ca_file,
        )


class LDAPClient:
    """Поиск пользователя и проверка пароля в каталоге."""

    def __init__(self, config: LDAPConfig, connector: LDAPConnector | None = None):
        self._config = config
        self._connector = connector or LDAPConnector(config)

    def authenticate(self, login: str, password: str) -> LDAPUser | None:
        """Проверяет пару логин-пароль; None, если вход невозможен."""
        if not login or not password:
            return None
        user = self.find_user(login)
        if user is None:
            logger.warning("LDAP: пользователь %s не найден в каталоге", login)
            return None
        if not self.check_password(user, password):
            logger.warning("LDAP: каталог отклонил пароль для %s", login)
            return None
        return user

    def find_user(self, login: str) -> LDAPUser | None:
        """Ищет пользователя сервисной учётной записью."""
        config = self._require_config()
        connection = self._service_connection()
        try:
            try:
                search_filter = config.user_filter.format(
                    login=escape_filter_chars(login)
                )
            except (KeyError, IndexError, ValueError) as exc:
                raise LDAPConfigurationError(
                    f"Некорректный фильтр пользователей: {config.user_filter}"
                ) from exc
            found = connection.search(
                search_base=config.base_dn,
                search_filter=search_filter,
                search_scope=LDAP_SUBTREE,
                attributes=self._requested_attributes(),
                size_limit=2,
            )
            if not found:
                raise LDAPUnavailableError(
                    f"Поиск не выполнен: {_result_text(connection)}"
                )
            entries = list(connection.entries)
        finally:
            self._close(connection)

        if not entries:
            return None
        if len(entries) > 1:
            logger.warning(
                "LDAP: по логину %s найдено несколько записей, взята первая", login
            )
        return _user_from_entry(entries[0], login)

    def check_password(self, user: LDAPUser, password: str) -> bool:
        """Проверяет пароль пользователя отдельным bind."""
        if not password:
            return False
        connection = self._connector.connect(user.dn, password)
        invalid = False
        text = "нет ответа"
        try:
            if getattr(connection, "bound", False):
                return True
            invalid = _is_invalid_credentials(connection)
            text = _result_text(connection)
        finally:
            self._close(connection)
        if invalid:
            return False
        raise LDAPUnavailableError(f"Проверка пароля не выполнена: {text}")

    def check_service_bind(self) -> None:
        """Проверяет, что сервисная учётная запись подключается."""
        self._close(self._service_connection())

    def resolve_addresses(self) -> list[str]:
        """Возвращает IP сервера каталога или понятную ошибку DNS."""
        self._require_config()
        config = self._config
        return _resolve_host_addresses(config.host, config.port)

    def _service_connection(self) -> Any:
        """Соединение сервисной учётной записи или понятная ошибка."""
        config = self._require_config()
        connection = self._connector.connect(config.bind_dn, config.bind_password)
        if getattr(connection, "bound", False):
            return connection
        invalid = _is_invalid_credentials(connection)
        text = _result_text(connection)
        self._close(connection)
        if invalid:
            raise LDAPConfigurationError(
                "Каталог отклонил сервисную учётную запись: проверьте "
                "LDAP_BIND_DN и LDAP_BIND_PASSWORD"
            )
        raise LDAPUnavailableError(f"Сервисный bind не выполнен: {text}")

    def _requested_attributes(self) -> list[str]:
        """Базовые атрибуты плюс всё, что нужно для профиля."""
        names = set(BASE_ATTRIBUTES)
        names.update(self._config.attribute_map.values())
        return sorted(names)

    def _require_config(self) -> LDAPConfig:
        problems = self._config.problems()
        if problems:
            raise LDAPConfigurationError(
                "Проверьте настройки LDAP: " + ", ".join(problems)
            )
        return self._config

    @staticmethod
    def _close(connection: Any) -> None:
        try:
            connection.unbind()
        except LDAPException:  # закрытие не должно ломать вход
            logger.debug("LDAP: не удалось закрыть соединение", exc_info=True)


def _user_from_entry(entry: Any, fallback_login: str) -> LDAPUser:
    """Собирает LDAPUser из записи ldap3."""
    raw = getattr(entry, "entry_attributes_as_dict", None) or {}
    attributes: dict[str, tuple[str, ...]] = {}
    for name, values in raw.items():
        if values is None:
            continue
        if not isinstance(values, (list, tuple, set)):
            values = [values]
        prepared = tuple(
            text for value in values if (text := _as_text(value).strip())
        )
        if prepared:
            attributes[str(name)] = prepared

    uid_values = attributes.get("uid") or (fallback_login,)
    login = uid_values[0] or fallback_login
    dn = str(getattr(entry, "entry_dn", "") or "")
    return LDAPUser(dn=dn, login=login, attributes=attributes)

# django_modules/ldap/config.py
"""Настройки подключения к LDAP-каталогу."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit

from django.conf import settings

# Обязательный плейсхолдер логина в фильтре поиска.
USER_FILTER_PLACEHOLDER = "{login}"

ALLOWED_SCHEMES = frozenset({"ldap", "ldaps"})
DEFAULT_PORTS = {"ldap": 389, "ldaps": 636}

# Поля профиля по умолчанию: подходят для AbstractUser и inetOrgPerson.
DEFAULT_ATTRIBUTE_MAP = {
    "first_name": "givenName",
    "last_name": "sn",
    "email": "mail",
}


def _as_names(value) -> tuple[str, ...]:
    """Приводит настройку-список к кортежу строк; строка — один элемент."""
    if not value:
        return ()
    if isinstance(value, str):
        value = (value,)
    return tuple(str(item).strip() for item in value if str(item).strip())


@dataclass(frozen=True, slots=True)
class LDAPConfig:
    """Параметры LDAP, прочитанные из настроек Django."""

    enabled: bool
    uri: str
    base_dn: str
    bind_dn: str
    bind_password: str
    user_filter: str
    connect_timeout: float
    receive_timeout: float
    start_tls: bool
    tls_validate: bool
    tls_ca_cert_file: str
    auto_create_users: bool
    link_local_users: bool
    sync_groups: bool
    groups: tuple[str, ...]
    groups_deny: tuple[str, ...]
    local_group_prefix: str
    group_dn_markers: tuple[str, ...]
    attribute_map: dict[str, str]
    user_sync_handler: str

    @classmethod
    def from_settings(cls) -> "LDAPConfig":
        """Собирает конфигурацию из app.settings на момент вызова."""
        attribute_map = dict(DEFAULT_ATTRIBUTE_MAP)
        attribute_map.update(getattr(settings, "LDAP_ATTRIBUTE_MAP", {}) or {})
        return cls(
            enabled=bool(getattr(settings, "LDAP_ENABLED", False)),
            uri=str(getattr(settings, "LDAP_URI", "") or "").strip(),
            base_dn=str(getattr(settings, "LDAP_BASE_DN", "") or "").strip(),
            bind_dn=str(getattr(settings, "LDAP_BIND_DN", "") or "").strip(),
            bind_password=str(getattr(settings, "LDAP_BIND_PASSWORD", "") or ""),
            user_filter=str(
                getattr(settings, "LDAP_USER_FILTER", "(uid={login})") or ""
            ).strip(),
            connect_timeout=float(getattr(settings, "LDAP_CONNECT_TIMEOUT", 5.0)),
            receive_timeout=float(getattr(settings, "LDAP_RECEIVE_TIMEOUT", 10.0)),
            start_tls=bool(getattr(settings, "LDAP_START_TLS", False)),
            tls_validate=bool(getattr(settings, "LDAP_TLS_VALIDATE", True)),
            tls_ca_cert_file=str(
                getattr(settings, "LDAP_TLS_CA_CERT_FILE", "") or ""
            ).strip(),
            auto_create_users=bool(getattr(settings, "LDAP_AUTO_CREATE_USERS", True)),
            link_local_users=bool(getattr(settings, "LDAP_LINK_LOCAL_USERS", True)),
            sync_groups=bool(getattr(settings, "LDAP_SYNC_GROUPS", False)),
            groups=_as_names(getattr(settings, "LDAP_GROUPS", ())),
            groups_deny=_as_names(getattr(settings, "LDAP_GROUPS_DENY", ())),
            local_group_prefix=str(
                getattr(settings, "LDAP_LOCAL_GROUP_PREFIX", "") or ""
            ).strip(),
            group_dn_markers=tuple(
                marker.casefold()
                for marker in _as_names(
                    getattr(settings, "LDAP_GROUP_DN_MARKERS", ())
                )
            )
            or (",cn=groups,cn=accounts,",),
            attribute_map={
                str(field): str(attribute)
                for field, attribute in attribute_map.items()
                if field and attribute
            },
            user_sync_handler=str(
                getattr(settings, "LDAP_USER_SYNC_HANDLER", "") or ""
            ).strip(),
        )

    @property
    def uses_tls(self) -> bool:
        """Нужно ли настраивать TLS: STARTTLS или сразу ldaps://."""
        return self.start_tls or self.use_ssl

    @property
    def scheme(self) -> str:
        """Схема адреса: ldap или ldaps; без схемы считается ldap."""
        return self._split_uri().scheme.lower()

    @property
    def host(self) -> str:
        """Имя или IP сервера каталога."""
        return self._split_uri().hostname or ""

    @property
    def port(self) -> int:
        """Порт каталога: явный из адреса или стандартный для схемы."""
        try:
            port = self._split_uri().port
        except ValueError:
            port = None
        if port:
            return port
        return DEFAULT_PORTS.get(self.scheme, 389)

    @property
    def use_ssl(self) -> bool:
        """Соединение сразу по TLS (ldaps://)."""
        return self.scheme == "ldaps"

    def _split_uri(self):
        """Разбирает адрес; без схемы подставляет ldap://."""
        raw = self.uri if "://" in self.uri else f"ldap://{self.uri}"
        return urlsplit(raw)

    def problems(self) -> list[str]:
        """Список причин, по которым вход через каталог невозможен."""
        problems: list[str] = []
        if not self.uri:
            problems.append("не задан адрес каталога (LDAP_URI)")
        else:
            parsed = self._split_uri()
            if parsed.scheme.lower() not in ALLOWED_SCHEMES:
                problems.append(
                    f"адрес каталога должен начинаться с ldap:// или ldaps://: {self.uri}"
                )
            elif not parsed.hostname:
                problems.append(f"в адресе каталога не указан сервер: {self.uri}")
            else:
                try:
                    parsed.port
                except ValueError:
                    problems.append(f"в адресе каталога некорректный порт: {self.uri}")
                if parsed.username or parsed.password:
                    problems.append(
                        "в адресе каталога не должно быть логина и пароля: "
                        "используйте LDAP_BIND_DN"
                    )
                if parsed.path not in ("", "/"):
                    problems.append(
                        "в адресе каталога не должно быть пути: "
                        "ветка поиска задаётся в LDAP_BASE_DN"
                    )
        if not self.base_dn:
            problems.append("не задана ветка поиска (LDAP_BASE_DN)")
        if not self.bind_dn:
            problems.append("не задан DN сервисной учётной записи (LDAP_BIND_DN)")
        if not self.bind_password:
            problems.append("не задан пароль сервисной учётной записи")
        if USER_FILTER_PLACEHOLDER not in self.user_filter:
            problems.append(
                f"в фильтре пользователей нет плейсхолдера {USER_FILTER_PLACEHOLDER}"
            )
        if self.start_tls and self.use_ssl:
            problems.append("STARTTLS не нужен для ldaps:// — отключите LDAP_START_TLS")
        if self.tls_ca_cert_file and not Path(self.tls_ca_cert_file).exists():
            problems.append(f"файл CA не найден: {self.tls_ca_cert_file}")
        return problems

    @property
    def is_configured(self) -> bool:
        """Все обязательные параметры заданы."""
        return not self.problems()

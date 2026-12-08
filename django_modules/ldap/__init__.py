# django_modules/ldap/__init__.py
"""Вход через LDAP-каталог.

Публичный API разнесён по подмодулям, чтобы импорт пакета не тянул модели
Django на этапе загрузки приложений:

- ``config`` — :class:`LDAPConfig`;
- ``client`` — :class:`LDAPClient`, :class:`LDAPUser`;
- ``sync`` — синхронизация пользователя и групп (импортирует модели Django);
- ``backends`` — :class:`LDAPAuthBackend` (backend аутентификации);
- ``management.commands.ldap_check`` — диагностика.

Безопасные для импорта на старте имена доступны здесь, остальное — из подмодулей.
"""
__version__ = "1.0.1"


from .client import LDAPClient, LDAPUser
from .config import LDAPConfig
from .exceptions import (
    LDAPConfigurationError,
    LDAPIntegrationError,
    LDAPUnavailableError,
)

__all__ = [
    "LDAPClient",
    "LDAPConfigurationError",
    "LDAPConfig",
    "LDAPIntegrationError",
    "LDAPUnavailableError",
    "LDAPUser",
]

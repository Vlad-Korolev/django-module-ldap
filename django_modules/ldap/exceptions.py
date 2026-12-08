# django_modules/ldap/exceptions.py
"""Исключения интеграции с LDAP-каталогом."""

from __future__ import annotations


class LDAPIntegrationError(Exception):
    """Базовая ошибка интеграции с каталогом."""


class LDAPConfigurationError(LDAPIntegrationError):
    """Каталог включён, но настроен не полностью или неверно."""


class LDAPUnavailableError(LDAPIntegrationError):
    """Сервер каталога недоступен или ответил ошибкой."""

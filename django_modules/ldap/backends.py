# django_modules/ldap/backends.py
"""Аутентификация через LDAP-каталог."""

from __future__ import annotations

import logging

from django.contrib.auth import get_user_model
from django.contrib.auth.backends import BaseBackend

from .client import LDAPClient
from .config import LDAPConfig
from .exceptions import LDAPIntegrationError
from .sync import sync_ldap_user

logger = logging.getLogger(__name__)


def build_client(config: LDAPConfig) -> LDAPClient:
    """Создаёт клиент каталога; в тестах подменяется заглушкой."""
    return LDAPClient(config)


class LDAPAuthBackend(BaseBackend):
    """Проверяет пароль в каталоге и синхронизирует пользователя."""

    def authenticate(self, request, username=None, password=None, **kwargs):
        config = LDAPConfig.from_settings()
        if not config.enabled:
            return None
        if not config.is_configured:
            logger.warning(
                "LDAP: вход отключён из-за настроек: %s", ", ".join(config.problems())
            )
            return None

        model = get_user_model()
        login = str(
            username or kwargs.get(model.USERNAME_FIELD) or ""
        ).strip()
        # Пустой пароль — попытка анонимного bind, такой вход запрещён.
        if not login or not password:
            return None

        client = build_client(config)
        try:
            ldap_user = client.authenticate(login=login, password=password)
        except LDAPIntegrationError as exc:
            logger.warning("LDAP: вход %s не выполнен: %s", login, exc)
            return None
        except Exception:  # noqa: BLE001 - вход не должен падать из-за сбоя каталога
            logger.exception("LDAP: непредвиденная ошибка при входе %s", login)
            return None

        if ldap_user is None:
            # Причина уже записана в warning клиентом каталога.
            return None
        if ldap_user.is_locked:
            logger.warning("LDAP: учётная запись %s заблокирована", login)
            return None

        try:
            user = sync_ldap_user(ldap_user, config)
        except Exception:  # noqa: BLE001 - вход не должен падать из-за синхронизации
            logger.exception("LDAP: ошибка синхронизации пользователя %s", login)
            return None

        if user is None or not user.is_active:
            return None
        logger.info("LDAP: пользователь %s вошёл через каталог", user.get_username())
        return user

    def get_user(self, user_id):
        model = get_user_model()
        try:
            return model._default_manager.get(pk=user_id)
        except model.DoesNotExist:
            return None

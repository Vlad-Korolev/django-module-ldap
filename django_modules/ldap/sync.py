# django_modules/ldap/sync.py
"""Создание пользователя и синхронизация групп по данным каталога."""

from __future__ import annotations

import logging
from typing import Any

from django.contrib.auth import get_user_model
from django.contrib.auth.models import Group
from django.db import IntegrityError, transaction
from django.utils.module_loading import import_string

from .client import LDAPUser
from .config import LDAPConfig

logger = logging.getLogger(__name__)

GROUPS_ATTRIBUTE = "memberOf"

# Ветка каталога с настоящими группами (FreeIPA). Роли (cn=roles,cn=accounts)
# и PBAC-разрешения (cn=pbac) не синхронизируются: это административные
# сущности IPA, а не аудитории проекта. Настройка LDAP_GROUP_DN_MARKERS
# переопределяет маркеры; значение "*" отключает фильтр по DN.
ACCOUNT_GROUP_MARKERS = (",cn=groups,cn=accounts,",)


def sync_ldap_user(ldap_user: LDAPUser, config: LDAPConfig) -> Any | None:
    """Создаёт или обновляет пользователя и его группы.

    Обработчик проекта задаётся настройкой ``LDAP_USER_SYNC_HANDLER``;
    без него используется встроенная синхронизация по ``LDAP_ATTRIBUTE_MAP``.
    Возвращает None, если пользователь отключён или не может быть создан.
    """
    with transaction.atomic():
        handler_path = config.user_sync_handler
        if handler_path:
            handler = import_string(handler_path)
            user = handler(ldap_user, config)
        else:
            user = default_sync(ldap_user, config)

        if user is None or not user.is_active:
            return None
        if config.sync_groups:
            sync_groups(user, ldap_user, config)
        return user


def default_sync(ldap_user: LDAPUser, config: LDAPConfig) -> Any | None:
    """Встроенная синхронизация: найти или создать пользователя и заполнить профиль."""
    user = resolve_user(ldap_user, config)
    if user is None or not user.is_active:
        return None
    apply_profile(user, ldap_user, config)
    return user


def resolve_user(ldap_user: LDAPUser, config: LDAPConfig) -> Any | None:
    """Находит пользователя по логину или создаёт нового."""
    model = get_user_model()
    username_field = model.USERNAME_FIELD
    lookup = {f"{username_field}__iexact": ldap_user.login}

    local = model._default_manager.filter(**lookup).first()
    if local is not None:
        if not config.link_local_users:
            logger.warning(
                "LDAP: локальный пользователь %s уже существует, привязка отключена",
                ldap_user.login,
            )
            return None
        return local

    if not config.auto_create_users:
        logger.info(
            "LDAP: пользователь %s не найден, создание отключено", ldap_user.login
        )
        return None

    user = model(**{username_field: ldap_user.login})
    if hasattr(user, "set_unusable_password"):
        user.set_unusable_password()
    try:
        with transaction.atomic():
            user.save()
    except IntegrityError:
        # Параллельный первый вход мог создать того же пользователя.
        return model._default_manager.filter(
            **{username_field: ldap_user.login}
        ).first()
    logger.info("LDAP: создан пользователь %s", ldap_user.login)
    return user


def apply_profile(user: Any, ldap_user: LDAPUser, config: LDAPConfig) -> bool:
    """Переносит непустые атрибуты каталога в поля профиля."""
    changed: list[str] = []
    for field, attribute in config.attribute_map.items():
        if not hasattr(user, field):
            logger.debug(
                "LDAP: у модели %s нет поля %s из LDAP_ATTRIBUTE_MAP",
                type(user).__name__,
                field,
            )
            continue
        value = ldap_user.first(attribute).strip()
        if not value or getattr(user, field) == value:
            continue
        setattr(user, field, value)
        changed.append(field)
    if not changed:
        return False
    auto_fields = [
        field.name
        for field in user._meta.fields
        if getattr(field, "auto_now", False) or getattr(field, "auto_now_add", False)
    ]
    user.save(update_fields=[*changed, *auto_fields])
    return True


def sync_groups(user: Any, ldap_user: LDAPUser, config: LDAPConfig) -> list[str]:
    """Приводит группы пользователя в соответствие с каталогом.

    Членства, которых нет в каталоге, снимаются, кроме групп из
    ``LDAP_GROUPS_DENY``, групп с локальным префиксом и групп вне
    ``LDAP_GROUPS``, если список разрешённых задан.
    """
    names = group_names_for_sync(ldap_user, config)
    managed = _managed_groups(user, config)
    managed_ids = set(managed.values_list("id", flat=True))

    keep_ids: set[int] = set()
    for name in names:
        group, _ = Group.objects.get_or_create(name=name)
        keep_ids.add(group.pk)
        if group.pk not in managed_ids:
            user.groups.add(group)
            logger.info(
                "LDAP: %s добавлен в группу %s", user.get_username(), name
            )

    stale = managed_ids - keep_ids
    if stale:
        user.groups.remove(*stale)
    return names


def group_names_for_sync(ldap_user: LDAPUser, config: LDAPConfig) -> list[str]:
    """Имена групп каталога, которые попадут в Django-группы.

    Учитываются только группы из ``cn=groups``; роли и PBAC-разрешения IPA
    пропускаются даже при явном указании в ``LDAP_GROUPS``.
    """
    allowed = {name.casefold() for name in config.groups}
    denied = {name.casefold() for name in config.groups_deny}
    protected = config.local_group_prefix.casefold()
    names: list[str] = []
    for dn in ldap_user.values(GROUPS_ATTRIBUTE):
        name = _first_rdn_value(dn)
        if not name:
            continue
        if not _is_account_group(dn, config):
            continue
        folded = name.casefold()
        if allowed and folded not in allowed:
            continue
        if denied and folded in denied:
            logger.warning(
                "LDAP: группа %s запрещена для синхронизации (LDAP_GROUPS_DENY)",
                name,
            )
            continue
        if protected and folded.startswith(protected):
            logger.warning(
                "LDAP: группа %s пропущена — префикс %s зарезервирован "
                "для локальных групп",
                name,
                config.local_group_prefix,
            )
            continue
        if name not in names:
            names.append(name)
    return names


def _managed_groups(user: Any, config: LDAPConfig):
    """Группы пользователя, которыми управляет каталог."""
    groups = user.groups.all()
    if config.groups:
        groups = groups.filter(name__in=list(config.groups))
    if config.groups_deny:
        groups = groups.exclude(name__in=list(config.groups_deny))
    if config.local_group_prefix:
        groups = groups.exclude(
            name__istartswith=config.local_group_prefix
        )
    return groups


def _is_account_group(dn: str, config: LDAPConfig) -> bool:
    """Группа каталога (cn=groups), а не роль и не PBAC-разрешение."""
    markers = config.group_dn_markers or ACCOUNT_GROUP_MARKERS
    if "*" in markers:
        return True
    normalized = dn.casefold()
    return any(marker in normalized for marker in markers)


def _first_rdn_value(dn: str) -> str:
    """Значение первого RDN: «cn=readers,cn=groups,…» → «readers»."""
    head = dn.split(",", 1)[0]
    if "=" not in head:
        return ""
    return head.split("=", 1)[1].strip()

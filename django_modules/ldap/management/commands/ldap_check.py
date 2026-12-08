# django_modules/ldap/management/commands/ldap_check.py
"""Проверка подключения к LDAP и входа пользователя."""

from __future__ import annotations

import getpass

from django.core.management.base import BaseCommand, CommandError

from django_modules.ldap.backends import build_client
from django_modules.ldap.config import LDAPConfig
from django_modules.ldap.exceptions import LDAPIntegrationError
from django_modules.ldap.sync import group_names_for_sync, sync_ldap_user


class Command(BaseCommand):
    """Диагностика LDAP без входа через браузер.

    Команда рассчитана на запуск в сети предприятия: показывает настройки,
    проверяет DNS и сервисный bind, ищет пользователя, проверяет его пароль
    и по флагу --apply создаёт или обновляет учётную запись.
    """

    help = "Проверяет LDAP-каталог: DNS, сервисный bind, поиск и вход пользователя."

    def add_arguments(self, parser):
        parser.add_argument("--login", help="логин пользователя для проверки входа")
        parser.add_argument(
            "--password",
            help="пароль пользователя; не указывайте — команда спросит его скрыто",
        )
        parser.add_argument(
            "--no-password",
            action="store_true",
            help="не проверять пароль пользователя, только поиск в каталоге",
        )
        parser.add_argument(
            "--apply",
            action="store_true",
            help="создать или обновить пользователя по данным каталога",
        )
        parser.add_argument(
            "--attributes",
            action="store_true",
            help="показать все атрибуты, полученные из каталога",
        )

    def handle(self, *args, **options):
        config = LDAPConfig.from_settings()
        self._print_config(config)

        if not config.enabled:
            raise CommandError("Вход через LDAP выключен: задайте LDAP_ENABLED=1")
        if not config.is_configured:
            raise CommandError(
                "Настройки LDAP неполные: " + "; ".join(config.problems())
            )

        client = build_client(config)
        try:
            addresses = client.resolve_addresses()
        except LDAPIntegrationError as exc:
            raise CommandError(f"Каталог недоступен: {exc}") from exc
        self.stdout.write(f"DNS:              {config.host} → {', '.join(addresses)}")

        try:
            client.check_service_bind()
        except LDAPIntegrationError as exc:
            raise CommandError(f"Сервисный bind не выполнен: {exc}") from exc
        self.stdout.write(self.style.SUCCESS("Сервисный bind: OK"))

        login = (options["login"] or "").strip()
        if not login:
            self.stdout.write("Логин не указан: проверены DNS и сервисный bind.")
            return

        try:
            ldap_user = client.find_user(login)
        except LDAPIntegrationError as exc:
            raise CommandError(f"Поиск пользователя не выполнен: {exc}") from exc
        if ldap_user is None:
            raise CommandError(
                f"Пользователь {login} не найден в {config.base_dn} "
                f"по фильтру {config.user_filter}"
            )

        self.stdout.write(self.style.SUCCESS(f"Найден: {ldap_user.dn}"))
        self._print_profile(ldap_user, config, options["attributes"])

        if not options["no_password"]:
            password = options["password"]
            if password is None:
                password = getpass.getpass(f"Пароль {login}: ")
            try:
                accepted = client.check_password(ldap_user, password)
            except LDAPIntegrationError as exc:
                raise CommandError(f"Проверка пароля не выполнена: {exc}") from exc
            if not accepted:
                raise CommandError(f"Каталог отклонил пароль пользователя {login}")
            self.stdout.write(self.style.SUCCESS("Пароль: OK (bind выполнен)"))

        if ldap_user.is_locked:
            raise CommandError(
                f"Учётная запись {login} заблокирована в каталоге (nsAccountLock)"
            )

        if options["apply"]:
            user = sync_ldap_user(ldap_user, config)
            if user is None:
                raise CommandError(
                    "Пользователь не создан и не обновлён: проверьте "
                    "LDAP_AUTO_CREATE_USERS, LDAP_LINK_LOCAL_USERS и признак is_active"
                )
            self.stdout.write(
                self.style.SUCCESS(
                    f"Синхронизирован пользователь {user.get_username()} "
                    f"(id={user.pk})"
                )
            )

    def _print_config(self, config: LDAPConfig) -> None:
        """Печатает параметры подключения без секретов."""
        tls = "ldaps://" if config.use_ssl else ("STARTTLS" if config.start_tls else "нет")
        self.stdout.write(f"Адрес:            {config.uri or '—'}")
        self.stdout.write(f"Сервер и порт:    {config.host or '—'}:{config.port}")
        self.stdout.write(f"Ветка поиска:     {config.base_dn or '—'}")
        self.stdout.write(f"Фильтр:           {config.user_filter or '—'}")
        self.stdout.write(f"Сервисная учётка: {config.bind_dn or '—'}")
        self.stdout.write(
            "Пароль сервисной учётки: "
            + ("задан" if config.bind_password else "НЕ ЗАДАН")
        )
        self.stdout.write(f"TLS:              {tls}")
        if config.uses_tls:
            self.stdout.write(
                "Проверка сертификата: "
                + ("включена" if config.tls_validate else "ОТКЛЮЧЕНА")
            )
            self.stdout.write(f"CA-файл:          {config.tls_ca_cert_file or '—'}")
        if config.sync_groups:
            self.stdout.write(f"Разрешены:        {', '.join(config.groups) or 'все'}")
            self.stdout.write(f"Запрещены:        {', '.join(config.groups_deny) or '—'}")
            self.stdout.write(
                f"Локальный префикс: {config.local_group_prefix or '—'}"
            )
        self.stdout.write("")

    def _print_profile(self, ldap_user, config: LDAPConfig, show_attributes: bool) -> None:
        """Показывает, что попадёт в профиль пользователя."""
        self.stdout.write(f"Имя в каталоге: {ldap_user.display_name}")
        self.stdout.write("Профиль:")
        for field, attribute in config.attribute_map.items():
            value = ldap_user.first(attribute) or "—"
            self.stdout.write(f"  {field:<12} {value}  ({attribute})")
        groups = ldap_user.values("memberOf")
        self.stdout.write(f"Группы в каталоге: {len(groups)}")
        for dn in groups:
            self.stdout.write(f"  {dn}")
        self._print_group_sync(ldap_user, config)
        if ldap_user.is_locked:
            self.stdout.write(self.style.WARNING("Признак блокировки: nsAccountLock"))
        if show_attributes:
            self.stdout.write("Атрибуты каталога:")
            for name in sorted(ldap_user.attributes):
                values = ", ".join(ldap_user.values(name))
                self.stdout.write(f"  {name}: {values}")

    def _print_group_sync(self, ldap_user, config: LDAPConfig) -> None:
        """Показывает, какие группы попадут в Django-группы."""
        if not config.sync_groups:
            self.stdout.write("Перенос групп: выключен (LDAP_SYNC_GROUPS=0)")
            return
        names = group_names_for_sync(ldap_user, config)
        if names:
            self.stdout.write(f"Группы для приложения: {', '.join(names)}")
            return
        self.stdout.write(
            self.style.WARNING(
                "Группы для приложения: ничего не подходит. Проверьте "
                f"LDAP_GROUPS (сейчас: {', '.join(config.groups) or '—'}), "
                f"LDAP_GROUPS_DENY (сейчас: {', '.join(config.groups_deny) or '—'}) "
                f"и LDAP_LOCAL_GROUP_PREFIX (сейчас: {config.local_group_prefix or '—'})"
            )
        )

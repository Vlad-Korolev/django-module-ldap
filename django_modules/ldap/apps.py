# django_modules/ldap/apps.py
"""AppConfig расширения LDAP."""

from django.apps import AppConfig


class LDAPExtensionConfig(AppConfig):
    """Расширение: вход через LDAP-каталог."""

    default_auto_field = "django.db.models.BigAutoField"
    name = "django_modules.ldap"
    label = "ldap"
    verbose_name = "LDAP"

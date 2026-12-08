"""Тесты расширения ldap: настройки, клиент, синхронизация и backend."""

from unittest.mock import patch

import pytest
from django.contrib.auth.models import Group, User
from django.test import RequestFactory, override_settings

from django_modules.ldap import LDAPConfig, LDAPUser
from django_modules.ldap.backends import LDAPAuthBackend
from django_modules.ldap.client import (
    _user_from_entry,
    escape_filter_chars,
)
from django_modules.ldap.sync import (
    apply_profile,
    group_names_for_sync,
    resolve_user,
    sync_groups,
    sync_ldap_user,
)

LDAP_SETTINGS = dict(
    LDAP_ENABLED=True,
    LDAP_URI="ldap://ldap.example.com:389",
    LDAP_BASE_DN="dc=example,dc=com",
    LDAP_BIND_DN="cn=service,dc=example,dc=com",
    LDAP_BIND_PASSWORD="secret",
    LDAP_USER_FILTER="(uid={login})",
)


def make_ldap_user(login="alice", **attributes):
    base = {
        "uid": (login,),
        "cn": (login.title(),),
        "givenName": (login.title(),),
        "sn": ("Smith",),
        "mail": (f"{login}@example.com",),
    }
    base.update(attributes)
    return LDAPUser(
        dn=f"uid={login},cn=users,cn=accounts,dc=example,dc=com",
        login=login,
        attributes=base,
    )


# ── Настройки ────────────────────────────────────────────────────


@override_settings(**LDAP_SETTINGS)
def test_config_reads_settings_and_is_configured():
    config = LDAPConfig.from_settings()

    assert config.enabled is True
    assert config.scheme == "ldap"
    assert config.host == "ldap.example.com"
    assert config.port == 389
    assert config.is_configured is True
    assert config.problems() == []
    assert config.attribute_map["first_name"] == "givenName"


@override_settings(**LDAP_SETTINGS)
def test_config_merges_attribute_map():
    with override_settings(LDAP_ATTRIBUTE_MAP={"department": "ou"}):
        config = LDAPConfig.from_settings()

    assert config.attribute_map["first_name"] == "givenName"
    assert config.attribute_map["department"] == "ou"


@override_settings(**LDAP_SETTINGS)
def test_config_problems_explain_misconfiguration():
    with override_settings(LDAP_URI="https://ldap.example.com", LDAP_BASE_DN=""):
        problems = LDAPConfig.from_settings().problems()

    assert any("ldap://" in problem for problem in problems)
    assert any("LDAP_BASE_DN" in problem for problem in problems)


@override_settings(**LDAP_SETTINGS)
def test_config_defaults_and_group_markers():
    config = LDAPConfig.from_settings()

    assert config.user_filter == "(uid={login})"
    assert config.group_dn_markers == (",cn=groups,cn=accounts,",)

    with override_settings(LDAP_GROUP_DN_MARKERS=("ou=groups,",)):
        custom = LDAPConfig.from_settings()
    assert custom.group_dn_markers == ("ou=groups,",)


# ── Клиент ───────────────────────────────────────────────────────


def test_escape_filter_chars():
    assert escape_filter_chars("a*b(c)") == r"a\2ab\28c\29"


def test_ldap_user_helpers():
    user = make_ldap_user(displayName=("Alice Smith",), nsAccountLock=("true",))

    assert user.first("displayName") == "Alice Smith"
    assert user.values("uid") == ("alice",)
    assert user.display_name == "Alice Smith"
    assert user.is_locked is True


def test_user_from_entry():
    class Entry:
        entry_dn = "uid=bob,dc=example,dc=com"
        entry_attributes_as_dict = {
            "uid": ["bob"],
            "cn": ["Bob"],
            "mail": [b"bob@example.com"],
        }

    user = _user_from_entry(Entry(), "fallback")

    assert user.login == "bob"
    assert user.first("mail") == "bob@example.com"
    assert user.dn == "uid=bob,dc=example,dc=com"


# ── Синхронизация ────────────────────────────────────────────────


@override_settings(**LDAP_SETTINGS)
@pytest.mark.django_db
def test_sync_creates_user_and_profile():
    ldap_user = make_ldap_user()

    user = sync_ldap_user(ldap_user, LDAPConfig.from_settings())

    assert user is not None
    assert user.username == "alice"
    assert user.first_name == "Alice"
    assert user.last_name == "Smith"
    assert user.email == "alice@example.com"
    assert user.has_usable_password() is False


@override_settings(**LDAP_SETTINGS)
@pytest.mark.django_db
def test_resolve_user_can_refuse_linking():
    User.objects.create_user(username="alice", password="secret")

    with override_settings(LDAP_LINK_LOCAL_USERS=False):
        assert resolve_user(make_ldap_user(), LDAPConfig.from_settings()) is None


@override_settings(**LDAP_SETTINGS)
@pytest.mark.django_db
def test_sync_returns_none_for_inactive_user():
    ldap_user = make_ldap_user()
    user = sync_ldap_user(ldap_user, LDAPConfig.from_settings())
    user.is_active = False
    user.save(update_fields=["is_active"])

    assert sync_ldap_user(ldap_user, LDAPConfig.from_settings()) is None


@override_settings(**LDAP_SETTINGS)
@pytest.mark.django_db
def test_apply_profile_updates_only_changed_fields():
    user = User.objects.create_user(
        username="alice", first_name="Old", email="old@example.com"
    )
    changed = apply_profile(user, make_ldap_user(), LDAPConfig.from_settings())

    user.refresh_from_db()
    assert changed is True
    assert user.first_name == "Alice"
    assert user.email == "alice@example.com"


def _member_of(*names):
    return tuple(
        f"cn={name},cn=groups,cn=accounts,dc=example,dc=com" for name in names
    )


@override_settings(**LDAP_SETTINGS)
@pytest.mark.django_db
def test_sync_groups_adds_and_removes_managed_groups():
    user = User.objects.create_user(username="alice")
    stale = Group.objects.create(name="readers")
    local = Group.objects.create(name="local-team")
    user.groups.add(stale, local)

    ldap_user = make_ldap_user(memberOf=_member_of("editors"))

    with override_settings(
        LDAP_SYNC_GROUPS=True,
        LDAP_GROUPS=("readers", "editors"),
        LDAP_LOCAL_GROUP_PREFIX="local-",
    ):
        names = sync_groups(user, ldap_user, LDAPConfig.from_settings())

    assert names == ["editors"]
    assert set(user.groups.values_list("name", flat=True)) == {"editors", "local-team"}


@override_settings(**LDAP_SETTINGS)
def test_group_names_respect_allow_deny_and_markers():
    ldap_user = make_ldap_user(
        memberOf=_member_of("readers", "admins", "local-team")
    )

    with override_settings(
        LDAP_GROUPS=("readers", "admins"),
        LDAP_GROUPS_DENY=("admins",),
        LDAP_LOCAL_GROUP_PREFIX="local-",
    ):
        names = group_names_for_sync(ldap_user, LDAPConfig.from_settings())
    assert names == ["readers"]

    with override_settings(LDAP_GROUP_DN_MARKERS=("ou=groups,",)):
        other = make_ldap_user(
            memberOf=("cn=readers,ou=groups,dc=example,dc=com",)
        )
        names = group_names_for_sync(other, LDAPConfig.from_settings())
    assert names == ["readers"]

    with override_settings(LDAP_GROUP_DN_MARKERS=("*",)):
        names = group_names_for_sync(ldap_user, LDAPConfig.from_settings())
    assert names == ["readers", "admins", "local-team"]


def test_group_names_ignore_roles():
    ldap_user = make_ldap_user(
        memberOf=(
            "cn=readers,cn=groups,cn=accounts,dc=example,dc=com",
            "cn=admins,cn=roles,cn=accounts,dc=example,dc=com",
        )
    )
    with override_settings(**LDAP_SETTINGS):
        names = group_names_for_sync(ldap_user, LDAPConfig.from_settings())
    assert names == ["readers"]


# ── Backend ──────────────────────────────────────────────────────


@override_settings(LDAP_ENABLED=False)
def test_backend_returns_none_when_disabled():
    request = RequestFactory().post("/login/")
    assert LDAPAuthBackend().authenticate(request, username="alice", password="x") is None


@override_settings(**LDAP_SETTINGS)
@pytest.mark.django_db
def test_backend_authenticates_and_creates_user():
    class FakeClient:
        def authenticate(self, login, password):
            assert login == "alice"
            assert password == "secret"
            return make_ldap_user()

    with patch("django_modules.ldap.backends.build_client", return_value=FakeClient()):
        user = LDAPAuthBackend().authenticate(
            RequestFactory().post("/login/"), username="alice", password="secret"
        )

    assert user is not None
    assert user.username == "alice"


@override_settings(**LDAP_SETTINGS)
def test_backend_rejects_empty_password():
    request = RequestFactory().post("/login/")
    assert LDAPAuthBackend().authenticate(request, username="alice", password="") is None

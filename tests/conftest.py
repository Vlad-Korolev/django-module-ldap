import pytest

from django.contrib.auth.models import AnonymousUser, User


@pytest.fixture
def user(db):
    return User.objects.create_user(username="tester", password="secret")


@pytest.fixture
def request_factory():
    from django.test import RequestFactory

    return RequestFactory()


@pytest.fixture
def anonymous_request(request_factory):
    request = request_factory.get("/")
    request.user = AnonymousUser()
    return request

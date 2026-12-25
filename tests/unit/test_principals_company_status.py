"""A company that cannot be confirmed active is switched off."""

from inspect import signature
from types import SimpleNamespace

import pytest

from cogno_aegis.principals import company_disabled, disabled_from_settings

FLAG = "is_closed"


class Store:
    def __init__(self, answer):
        self.answer, self.asked = answer, []

    async def get(self, tenant_id):
        self.asked.append(tenant_id)
        if isinstance(self.answer, Exception):
            raise self.answer
        return self.answer


def config(**settings):
    return SimpleNamespace(settings=settings)


@pytest.mark.parametrize("settings", [{}, {"language": "en"}, {FLAG: False}], ids=repr)
async def test_an_active_company(settings):
    assert disabled_from_settings(settings, flag=FLAG) is False
    assert await company_disabled(Store(config(**settings)), "acorn", flag=FLAG) is False


@pytest.mark.parametrize("value", [True, None, 0, 1, "", "false", "no", [], {}], ids=repr)
async def test_only_the_literal_false_confirms_it(value):
    assert disabled_from_settings({FLAG: value}, flag=FLAG) is True
    assert await company_disabled(Store(config(**{FLAG: value})), "acorn", flag=FLAG) is True


@pytest.mark.parametrize("settings", [None, "", "{}", 0, [], [FLAG]], ids=repr)
def test_settings_nobody_can_read(settings):
    assert disabled_from_settings(settings, flag=FLAG) is True


@pytest.mark.parametrize("answer", [None, object(), SimpleNamespace(settings=None)], ids=["none", "bare", "null"])
async def test_a_configuration_with_no_settings(answer, caplog):
    assert await company_disabled(Store(answer), "acorn", flag=FLAG) is True
    assert caplog.records == []


async def test_a_store_that_fails_closes_the_door_and_logs_only_the_class(caplog):
    broken = Store(RuntimeError("postgres://reader:hidden-word@example.com/x"))
    assert await company_disabled(broken, "acorn", flag=FLAG) is True
    assert [r.getMessage() for r in caplog.records] == ["event=company_status_unreadable error=RuntimeError"]
    assert "hidden-word" not in caplog.text
    assert await company_disabled(SimpleNamespace(get=lambda tenant_id: config()), "acorn", flag=FLAG) is True


async def test_a_store_nobody_passed():
    assert await company_disabled(None, "acorn", flag=FLAG) is True
    for almost in (False, None, 1, "true"):
        assert await company_disabled(None, "acorn", flag=FLAG, serve_without_store=almost) is True
    assert await company_disabled(None, "acorn", flag=FLAG, serve_without_store=True) is False
    assert await company_disabled(Store(config(**{FLAG: True})), "acorn", flag=FLAG,
                                  serve_without_store=True) is True


@pytest.mark.parametrize("tenant_id", ["", "  ", None, 7], ids=repr)
async def test_a_company_nobody_named(tenant_id):
    store = Store(config())
    for served_alone in (False, True):
        assert await company_disabled(store, tenant_id, flag=FLAG, serve_without_store=served_alone) is True
    assert store.asked == []


async def test_a_company_the_store_does_not_know():
    class Known(Store):
        async def get(self, tenant_id):
            return {"acorn": config()}.get(tenant_id)

    for unknown in ("birch", "acorn ", "Acorn"):
        assert await company_disabled(Known(None), unknown, flag=FLAG) is True
        assert await company_disabled(Known(None), unknown, flag=FLAG, serve_without_store=True) is True
    assert await company_disabled(Known(None), "acorn", flag=FLAG) is False


def test_serving_without_a_store_is_the_one_option():
    options = [p.name for p in signature(company_disabled).parameters.values() if p.default is not p.empty]
    assert options == ["serve_without_store"]

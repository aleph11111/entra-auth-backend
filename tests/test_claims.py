from entra_auth.claims import extract_display_name, extract_email, has_app_role


def test_extract_email_precedence():
    assert extract_email({"email": "a@b.c", "preferred_username": "x@y.z"}) == "a@b.c"
    assert extract_email({"preferred_username": "x@y.z"}) == "x@y.z"
    assert extract_email({"upn": "u@p.n"}) == "u@p.n"


def test_extract_email_none_when_blank_or_missing():
    assert extract_email({}) is None
    assert extract_email({"email": "   "}) is None
    assert extract_email({"email": 123}) is None


def test_extract_display_name_prefers_name():
    assert extract_display_name({"name": "Ada Lovelace"}, "a@b.c") == "Ada Lovelace"
    assert extract_display_name({"name": "  "}, "a@b.c") == "a@b.c"
    assert extract_display_name({}, "a@b.c") == "a@b.c"


def test_has_app_role():
    assert has_app_role({"roles": ["User", "Admin"]}, "User") is True
    assert has_app_role({"roles": ["Admin"]}, "User") is False
    assert has_app_role({}, "User") is False
    assert has_app_role({"roles": "User"}, "User") is False  # non-list → False

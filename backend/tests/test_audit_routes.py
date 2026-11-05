from tests.conftest import PASSWORD


def _noise(client, count):
    for _ in range(count):
        client.post("/api/v1/auth/login", json={"username": "nobody", "password": PASSWORD})
        client.cookies.clear()


def test_admin_reads_newest_first_with_paging(login, client):
    admin = login("admin1")
    # Stay under the login limit for this one username.
    _noise(client, 3)

    first_page = admin.get("/api/v1/audit/events", params={"limit": 2}).json()
    assert len(first_page) == 2
    assert first_page[0]["sequence_no"] > first_page[1]["sequence_no"]

    second_page = admin.get(
        "/api/v1/audit/events",
        params={"limit": 2, "before_sequence": first_page[1]["sequence_no"]},
    ).json()
    assert second_page[0]["sequence_no"] < first_page[1]["sequence_no"]


def test_filter_by_action(login):
    admin = login("admin1")
    rows = admin.get("/api/v1/audit/events", params={"action": "auth.login"}).json()
    assert rows and {row["action"] for row in rows} == {"auth.login"}


def test_invalid_query_values_are_rejected(login):
    admin = login("admin1")
    for params in (
        {"limit": 0},
        {"limit": 100000},
        {"before_sequence": -1},
        {"action": "'; drop table audit_log; --"},
    ):
        response = admin.get("/api/v1/audit/events", params=params)
        assert response.status_code == 422, params


def test_reading_the_log_is_itself_logged(login, repository):
    login("admin1").get("/api/v1/audit/events")
    assert repository.audit[-1]["action"] == "audit.read"


def test_verify_passes_on_an_untouched_log(login):
    response = login("admin1").get("/api/v1/audit/verify").json()
    assert response["ok"] is True
    assert response["rule"] == "audit.chain_intact"
    assert response["entries_checked"] >= 1


def test_verify_reports_a_tampered_entry(login, repository, client):
    admin = login("admin1")
    _noise(client, 2)
    repository.audit[1]["action"] = "auth.logout"

    response = admin.get("/api/v1/audit/verify").json()
    assert response["ok"] is False
    assert response["rule"] == "audit.entry_altered"
    assert "Entry 2" in response["reason"]
    assert repository.audit[-1]["outcome"] == "failure"


def test_verify_reports_a_removed_entry(login, repository, client):
    admin = login("admin1")
    _noise(client, 3)
    del repository.audit[1]

    response = admin.get("/api/v1/audit/verify").json()
    assert response["ok"] is False
    assert response["rule"] == "audit.chain_broken"

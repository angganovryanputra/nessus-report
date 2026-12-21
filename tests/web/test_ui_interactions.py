"""UI interaction markup: styled file pickers and disclosure panels."""
import pytest
from test_requests import _create, _hosts, _make_client, _rid


@pytest.fixture
def request_id(admin, app, write_nessus):
    cid = _make_client(app)
    return _rid(_create(admin, cid, write_nessus(_hosts(1, 2)).read_bytes()))


def test_dropzones_are_labels_with_cta(admin):
    body = admin.get("/requests/new").text
    assert '<label class="dropzone" data-file-drop>' in body
    assert "Choose a file" in body
    assert "style=" not in body


def test_request_detail_disclosures(admin, request_id):
    body = admin.get(f"/requests/{request_id}").text
    assert body.count('class="card disclosure"') == 2

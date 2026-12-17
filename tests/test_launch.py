"""End-to-end tests of login, launch and JWKS against a simulated LMS.

These tests generate throwaway RSA keys (tool and simulated LMS) in a temporary directory, marked ``keys``.
"""

import json
import time
from contextlib import closing
from urllib.parse import parse_qs, urlparse

import jwt
import pytest
from jwcrypto.jwk import JWK

from lunes_lti import cms, create_app, lti, session_token, storage
from lunes_lti.config import Config, Platform

pytestmark = pytest.mark.keys

ISSUER = "https://lms.example.org"
CLIENT_ID = "client-1"
DEPLOYMENT_ID = "deployment-1"
TOOL_URL = "https://tool.example.org"
HTTPS = "https://localhost"


# The real check of the CMS, before the app fixture replaces it (FR-15 test)
REAL_FIND_UNIT = cms.find_unit


@pytest.fixture(scope="module")
def platform_key():
    return JWK.generate(kty="RSA", size=2048, kid="platform-key")


@pytest.fixture
def app(tmp_path, platform_key, monkeypatch):
    public_jwk = json.loads(platform_key.export_public()) | {"alg": "RS256"}
    monkeypatch.setattr(lti.MessageLaunch, "fetch_public_key", lambda self, url: {"keys": [public_jwk]})
    # The launch checks that the CMS still offers the set (FR-07); here it always does
    monkeypatch.setattr(cms, "find_unit", lambda cms_url, job_id, unit_id, timeout: cms.Unit(unit_id, "Organe", 6))
    config = Config(
        base_url=TOOL_URL,
        data_dir=tmp_path / "data",
        cms_url="https://cms.example.org/api/v2",
        platforms=[
            Platform(
                issuer=ISSUER,
                client_id=CLIENT_ID,
                auth_login_url=f"{ISSUER}/auth",
                auth_token_url=f"{ISSUER}/token",
                key_set_url=f"{ISSUER}/certs",
                deployment_ids=[DEPLOYMENT_ID],
            )
        ],
    )
    return create_app(config)


LOGIN_PARAMS = {
    "iss": ISSUER,
    "login_hint": "hint",
    "target_link_uri": f"{TOOL_URL}/lti/launch",
    "client_id": CLIENT_ID,
    "lti_message_hint": "message-hint",
}


def login(client, **extra):
    return client.post("/lti/login", data=LOGIN_PARAMS | {"lti1p3_new_window": "1"} | extra, base_url=HTTPS)


LEARNER_ROLE = "http://purl.imsglobal.org/vocab/lis/v2/membership#Learner"


def id_token(platform_key, nonce, custom=None, roles=(LEARNER_ROLE,)):
    now = int(time.time())
    claims = {
        "iss": ISSUER,
        "aud": CLIENT_ID,
        "sub": "user-42",
        "iat": now,
        "exp": now + 60,
        "nonce": nonce,
        "name": "Ada Lovelace",
        "email": "ada@example.org",
        lti.CLAIM + "ext": {"user_username": "ada.l"},
        lti.CLAIM + "message_type": "LtiResourceLinkRequest",
        lti.CLAIM + "version": "1.3.0",
        lti.DEPLOYMENT_ID_CLAIM: DEPLOYMENT_ID,
        lti.ROLES_CLAIM: list(roles),
        lti.CLAIM + "target_link_uri": f"{TOOL_URL}/lti/launch",
        lti.RESOURCE_LINK_CLAIM: {"id": "resource-1"},
        lti.CONTEXT_CLAIM: {"id": "course-1", "title": "Kurs"},
        lti.AGS_CLAIM: {
            "scope": ["https://purl.imsglobal.org/spec/lti-ags/scope/score"],
            "lineitem": f"{ISSUER}/lineitems/1/lineitem?type_id=1",
        },
        lti.LAUNCH_PRESENTATION_CLAIM: {"return_url": f"{ISSUER}/course/view.php?id=1"},
        lti.CUSTOM_CLAIM: {"job_id": "3", "unit_id": "7"} if custom is None else custom,
    }
    private_pem = platform_key.export_to_pem(private_key=True, password=None)
    return jwt.encode(claims, private_pem, algorithm="RS256", headers={"kid": "platform-key"})


def test_jwks_publishes_only_the_public_key(app):
    keys = app.test_client().get("/lti/jwks").get_json()["keys"]
    assert len(keys) == 1
    assert keys[0]["kty"] == "RSA" and keys[0]["alg"] == "RS256" and keys[0]["use"] == "sig"
    assert keys[0]["kid"]
    assert "d" not in keys[0]


def test_login_shows_cookie_check_first(app):
    response = app.test_client().post("/lti/login", data=LOGIN_PARAMS, base_url=HTTPS)
    assert response.status_code == 200
    assert "lti1p3_test_cookie" in response.get_data(as_text=True)


def test_login_redirects_to_the_platform_with_iframe_compatible_cookies(app):
    response = login(app.test_client())
    assert response.status_code == 302
    location = urlparse(response.location)
    assert f"{location.scheme}://{location.netloc}{location.path}" == f"{ISSUER}/auth"
    query = parse_qs(location.query)
    assert query["redirect_uri"] == [f"{TOOL_URL}/lti/launch"]
    assert query["client_id"] == [CLIENT_ID]
    assert query["lti_message_hint"] == ["message-hint"]

    cookies = response.headers.getlist("Set-Cookie")
    assert {cookie.split("=")[0] for cookie in cookies} == {"lti1p3-session-id", f"lti1p3-{query['state'][0]}"}
    for cookie in cookies:
        for attribute in ("Secure", "HttpOnly", "SameSite=None", "Partitioned", "Path=/lti/"):
            assert attribute in cookie


def test_launch_redirects_into_the_app_and_stores_no_personal_data(app, platform_key, caplog):
    caplog.set_level("INFO", logger="lunes_lti")
    client = app.test_client()
    query = parse_qs(urlparse(login(client).location).query)

    response = client.post(
        "/lti/launch",
        data={"id_token": id_token(platform_key, query["nonce"][0]), "state": query["state"][0]},
        base_url=HTTPS,
    )

    assert response.status_code == 302
    prefix = f"{TOOL_URL}/jobs/3/units/7#lti_token="
    assert response.location.startswith(prefix)
    state = app.extensions["lunes_lti"]
    launch_id = session_token.verify(state.token_secret, response.location[len(prefix) :])
    launch = storage.get_launch(state.config.database_path, launch_id)
    assert (launch.subject, launch.context_id, launch.resource_link_id) == ("user-42", "course-1", "resource-1")
    assert launch.lineitem == f"{ISSUER}/lineitems/1/lineitem?type_id=1"
    assert launch.return_url == f"{ISSUER}/course/view.php?id=1"
    assert (launch.job_id, launch.unit_id) == (3, 7)
    assert launch.role == "learner"
    assert "LTI launch: role learner, job 3, unit 7" in caplog.text
    assert "user-42" not in caplog.text

    database = state.config.database_path.read_bytes()
    for personal in (b"Ada Lovelace", b"ada@example.org", b"ada.l"):
        assert personal not in database


def test_launch_by_a_teacher_is_stored_as_instructor(app, platform_key):
    client = app.test_client()
    query = parse_qs(urlparse(login(client).location).query)
    instructor = "http://purl.imsglobal.org/vocab/lis/v2/membership#Instructor"
    token = id_token(platform_key, query["nonce"][0], roles=[instructor])

    response = client.post("/lti/launch", data={"id_token": token, "state": query["state"][0]}, base_url=HTTPS)

    assert response.status_code == 302
    state = app.extensions["lunes_lti"]
    launch_id = session_token.verify(state.token_secret, response.location.split("#lti_token=")[1])
    assert storage.get_launch(state.config.database_path, launch_id).role == "instructor"


def test_launch_of_a_withdrawn_set_explains_it(app, platform_key, monkeypatch):
    monkeypatch.setattr(cms, "find_unit", lambda cms_url, job_id, unit_id, timeout: None)
    client = app.test_client()
    query = parse_qs(urlparse(login(client).location).query)

    response = client.post(
        "/lti/launch",
        data={"id_token": id_token(platform_key, query["nonce"][0]), "state": query["state"][0]},
        base_url=HTTPS,
    )

    assert response.status_code == 404
    page = response.get_data(as_text=True)
    assert "Dieses Vokabelset gibt es in Lunes nicht mehr." in page
    # No link out of the iframe: the learner stays on the course page
    assert "<a " not in page
    with storage.connect(app.extensions["lunes_lti"].config.database_path) as connection:
        assert connection.execute("SELECT COUNT(*) FROM launches").fetchone()[0] == 0


def _launch_count(app):
    with closing(storage.connect(app.extensions["lunes_lti"].config.database_path)) as connection:
        return connection.execute("SELECT COUNT(*) FROM launches").fetchone()[0]


def test_launch_with_a_forged_signature_is_rejected(app, platform_key):
    # TC-09 (NFR-03): an id_token signed with another key under the platform's key ID
    forged_key = JWK.generate(kty="RSA", size=2048, kid="platform-key")
    client = app.test_client()
    query = parse_qs(urlparse(login(client).location).query)

    response = client.post(
        "/lti/launch",
        data={"id_token": id_token(forged_key, query["nonce"][0]), "state": query["state"][0]},
        base_url=HTTPS,
    )

    assert response.status_code == 400
    assert _launch_count(app) == 0


def test_replayed_launch_is_rejected(app, platform_key):
    # TC-09 (NFR-03): the same id_token and state sent again from the same browser, with its cookies
    client = app.test_client()
    query = parse_qs(urlparse(login(client).location).query)
    data = {"id_token": id_token(platform_key, query["nonce"][0]), "state": query["state"][0]}

    first = client.post("/lti/launch", data=data, base_url=HTTPS)
    replay = client.post("/lti/launch", data=data, base_url=HTTPS)

    assert first.status_code == 302
    assert replay.status_code == 400
    assert _launch_count(app) == 1


def test_launch_without_login_cookies_is_rejected(app, platform_key):
    query = parse_qs(urlparse(login(app.test_client()).location).query)
    response = app.test_client().post(
        "/lti/launch",
        data={"id_token": id_token(platform_key, query["nonce"][0]), "state": query["state"][0]},
        base_url=HTTPS,
    )
    assert response.status_code == 400


def test_launch_without_vocabulary_set_is_rejected(app, platform_key):
    client = app.test_client()
    query = parse_qs(urlparse(login(client).location).query)
    response = client.post(
        "/lti/launch",
        data={"id_token": id_token(platform_key, query["nonce"][0], custom={}), "state": query["state"][0]},
        base_url=HTTPS,
    )
    assert response.status_code == 422


class FakeResponse:
    def __init__(self, body=None):
        self.ok = True
        self.status_code = 200
        self.headers = {}
        self._body = body
        self.content = json.dumps(body).encode() if body is not None else b""

    def json(self):
        return self._body


def test_result_is_sent_to_the_gradebook_with_ags(app, platform_key, monkeypatch):
    requests_sent = []

    def post(session, url, data=None, headers=None):
        requests_sent.append({"url": url, "data": data, "headers": headers})
        return FakeResponse({"access_token": "platform-access-token"}) if url == f"{ISSUER}/token" else FakeResponse()

    monkeypatch.setattr("requests.Session.post", post)
    client = app.test_client()
    query = parse_qs(urlparse(login(client).location).query)
    redirect = client.post(
        "/lti/launch",
        data={"id_token": id_token(platform_key, query["nonce"][0]), "state": query["state"][0]},
        base_url=HTTPS,
    )
    token = redirect.location.split("#lti_token=")[1]

    response = client.post(
        "/lti/results",
        json={"correct": 6, "total": 8, "durationSeconds": 95},
        headers={"Authorization": f"Bearer {token}"},
    )

    assert response.status_code == 204
    token_request, score_request = requests_sent
    assert token_request["url"] == f"{ISSUER}/token"
    assertion = token_request["data"]["client_assertion"]
    jwk = client.get("/lti/jwks").get_json()["keys"][0]
    assert jwt.get_unverified_header(assertion)["kid"] == jwk["kid"]
    public_pem = JWK(**jwk).export_to_pem()
    claims = jwt.decode(assertion, public_pem, algorithms=["RS256"], audience=f"{ISSUER}/token")
    assert claims["iss"] == CLIENT_ID

    assert score_request["url"] == f"{ISSUER}/lineitems/1/lineitem/scores?type_id=1"
    assert score_request["headers"]["Authorization"] == "Bearer platform-access-token"
    assert score_request["headers"]["Content-Type"] == "application/vnd.ims.lis.v1.score+json"
    score = json.loads(score_request["data"])
    assert (score["scoreGiven"], score["scoreMaximum"], score["userId"]) == (6, 8, "user-42")
    assert (score["activityProgress"], score["gradingProgress"]) == ("Completed", "FullyGraded")
    assert score["comment"] == "Bearbeitungszeit: 1 min 35 s"
    assert set(score["submission"]) == {"startedAt", "submittedAt"}


DEEP_LINK_RETURN_URL = f"{ISSUER}/mod/lti/contentitem_return.php"


def deep_link_token(platform_key, nonce, accept_multiple=False):
    now = int(time.time())
    claims = {
        "iss": ISSUER,
        "aud": CLIENT_ID,
        "sub": "teacher-1",
        "iat": now,
        "exp": now + 60,
        "nonce": nonce,
        "name": "Grace Hopper",
        lti.CLAIM + "message_type": "LtiDeepLinkingRequest",
        lti.CLAIM + "version": "1.3.0",
        lti.DEPLOYMENT_ID_CLAIM: DEPLOYMENT_ID,
        lti.CLAIM + "roles": ["http://purl.imsglobal.org/vocab/lis/v2/membership#Instructor"],
        lti.CONTEXT_CLAIM: {"id": "course-1"},
        "https://purl.imsglobal.org/spec/lti-dl/claim/deep_linking_settings": {
            "deep_link_return_url": DEEP_LINK_RETURN_URL,
            "accept_types": ["ltiResourceLink"],
            "accept_presentation_document_targets": ["iframe", "window"],
            "accept_multiple": accept_multiple,
            "data": "opaque-lms-data",
        },
    }
    private_pem = platform_key.export_to_pem(private_key=True, password=None)
    return jwt.encode(claims, private_pem, algorithm="RS256", headers={"kid": "platform-key"})


def test_deep_linking_returns_the_chosen_set_signed_to_the_lms(app, platform_key, monkeypatch):
    from lunes_lti import cms

    monkeypatch.setattr(cms, "list_jobs", lambda cms_url: [cms.Job(3, "Bäcker:in")])
    monkeypatch.setattr(cms, "list_units", lambda cms_url, job_id: [cms.Unit(7, "Organe", 6)])
    state = app.extensions["lunes_lti"]

    client = app.test_client()
    query = parse_qs(urlparse(login(client).location).query)
    picker = client.post(
        "/lti/launch",
        data={"id_token": deep_link_token(platform_key, query["nonce"][0]), "state": query["state"][0]},
        base_url=HTTPS,
    )
    assert picker.status_code == 200
    page = picker.get_data(as_text=True)
    assert "Bäcker:in" in page
    picker_token = page.split('name="token" value="')[1].split('"')[0]

    response = client.post("/lti/deep-link", data={"token": picker_token, "job_id": "3", "unit_id": "7"})

    page = response.get_data(as_text=True)
    assert f'action="{DEEP_LINK_RETURN_URL}"' in page
    response_jwt = page.split('name="JWT" value="')[1].split('"')[0]
    jwk = client.get("/lti/jwks").get_json()["keys"][0]
    assert jwt.get_unverified_header(response_jwt)["kid"] == jwk["kid"]
    claims = jwt.decode(response_jwt, JWK(**jwk).export_to_pem(), algorithms=["RS256"], audience=ISSUER)
    assert claims["iss"] == CLIENT_ID
    assert claims[lti.CLAIM + "message_type"] == "LtiDeepLinkingResponse"
    assert claims[lti.DEPLOYMENT_ID_CLAIM] == DEPLOYMENT_ID
    assert claims["https://purl.imsglobal.org/spec/lti-dl/claim/data"] == "opaque-lms-data"
    (item,) = claims["https://purl.imsglobal.org/spec/lti-dl/claim/content_items"]
    assert item["type"] == "ltiResourceLink"
    assert item["url"] == f"{TOOL_URL}/lti/launch"
    assert item["custom"] == {"job_id": "3", "unit_id": "7"}
    assert item["title"] == "Lunes: Organe"
    assert item["lineItem"]["scoreMaximum"] == 100
    assert b"Grace Hopper" not in state.config.database_path.read_bytes()


def test_deep_linking_returns_several_sets_if_the_lms_accepts_them(app, platform_key, monkeypatch):
    from lunes_lti import cms

    monkeypatch.setattr(cms, "list_jobs", lambda cms_url: [cms.Job(3, "Bäcker:in")])
    monkeypatch.setattr(cms, "list_units", lambda cms_url, job_id: [cms.Unit(7, "Organe", 6), cms.Unit(8, "Herz", 4)])

    client = app.test_client()
    query = parse_qs(urlparse(login(client).location).query)
    picker = client.post(
        "/lti/launch",
        data={"id_token": deep_link_token(platform_key, query["nonce"][0], accept_multiple=True),
              "state": query["state"][0]},
        base_url=HTTPS,
    )
    picker_token = picker.get_data(as_text=True).split('name="token" value="')[1].split('"')[0]
    page = client.post(
        "/lti/deep-link", data={"token": picker_token, "job_id": "3", "unit_id": ["7", "8"], "choose": "1"}
    ).get_data(as_text=True)

    response_jwt = page.split('name="JWT" value="')[1].split('"')[0]
    jwk = client.get("/lti/jwks").get_json()["keys"][0]
    claims = jwt.decode(response_jwt, JWK(**jwk).export_to_pem(), algorithms=["RS256"], audience=ISSUER)
    items = claims["https://purl.imsglobal.org/spec/lti-dl/claim/content_items"]
    assert [item["title"] for item in items] == ["Lunes: Organe", "Lunes: Herz"]
    assert [item["custom"]["unit_id"] for item in items] == ["7", "8"]
    assert [item["lineItem"]["label"] for item in items] == ["Lunes: Organe", "Lunes: Herz"]


def test_content_change_does_not_change_a_reported_score(app, platform_key, monkeypatch):
    """FR-15 (TC-22 without the real CMS): after a score was sent, a word is added to and then removed from the set in
    the CMS, and the learner launches the activity again without finishing the exercise. No further score may reach the
    LMS, and the one sent stays as it was."""
    # The CMS as seen through its HTTP API; the launch check (FR-07) really reads it
    monkeypatch.setattr(cms, "find_unit", REAL_FIND_UNIT)
    words = ["Herz", "Lunge", "Leber", "Niere", "Magen", "Darm", "Milz", "Haut"]
    monkeypatch.setattr(
        cms,
        "_get",
        lambda url, timeout=cms.TIMEOUT: {
            "https://cms.example.org/api/v2/jobs/3/units": [{"id": 7, "title": "Organe", "number_words": len(words)}],
            "https://cms.example.org/api/v2/units/7/words": [{"id": i, "word": w} for i, w in enumerate(words)],
        }[url],
    )
    requests_sent = []

    def post(session, url, data=None, headers=None):
        requests_sent.append({"url": url, "data": data})
        return FakeResponse({"access_token": "platform-access-token"}) if url == f"{ISSUER}/token" else FakeResponse()

    monkeypatch.setattr("requests.Session.post", post)
    client = app.test_client()

    def launch():
        query = parse_qs(urlparse(login(client).location).query)
        redirect = client.post(
            "/lti/launch",
            data={"id_token": id_token(platform_key, query["nonce"][0]), "state": query["state"][0]},
            base_url=HTTPS,
        )
        assert redirect.status_code == 302
        token = redirect.location.split("#lti_token=")[1]
        # What the app does when it opens the set after a launch
        assert client.get("/lti/session", headers={"Authorization": f"Bearer {token}"}).status_code == 200
        return token

    token = launch()
    response = client.post(
        "/lti/results", json={"correct": 6, "total": 8}, headers={"Authorization": f"Bearer {token}"}
    )
    assert response.status_code == 204
    scores = [request for request in requests_sent if "/scores" in request["url"]]
    assert len(scores) == 1
    reported = json.loads(scores[0]["data"])

    words.append("Galle")  # a word added in the CMS
    assert cms.list_units("https://cms.example.org/api/v2", 3)[0].number_words == 9
    launch()
    words.remove("Herz")
    words.remove("Galle")  # a word removed in the CMS: now 7 words
    assert len(cms.list_words("https://cms.example.org/api/v2", 7)) == 7
    launch()

    scores = [request for request in requests_sent if "/scores" in request["url"]]
    assert len(scores) == 1
    assert json.loads(scores[0]["data"]) == reported
    assert (reported["scoreGiven"], reported["scoreMaximum"]) == (6, 8)

import asyncio
import datetime
import json
import threading
import time

import josepy as jose
import pytest
from acme import challenges, errors, messages
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from fastapi.testclient import TestClient
from sqlmodel import Session, delete, select

import main

SERIAL = "abc12345"
NAME = f"*.{SERIAL}.ip.example.com"
CLIENT_CERT_INFO = f"Subject%3D%22CN%3Dwirenboard-{SERIAL.upper()}%22"


def make_key():
    return ec.generate_private_key(ec.SECP256R1())


def make_csr(key, names=(NAME,)) -> bytes:
    csr = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, names[0])]))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(n) for n in names]), critical=False)
        .sign(key, hashes.SHA256())
    )
    return csr.public_bytes(serialization.Encoding.PEM)


ISSUER_KEY = ec.generate_private_key(ec.SECP256R1())


def make_chain(public_key, days_left: float, lifetime_days: float = 90) -> str:
    """A certificate for public_key, signed by a fake CA, expiring in days_left."""
    now = datetime.datetime.now(datetime.timezone.utc)
    not_after = now + datetime.timedelta(days=days_left)
    cert = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, NAME)]))
        .issuer_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Fake CA")]))
        .public_key(public_key)
        .serial_number(x509.random_serial_number())
        .not_valid_before(not_after - datetime.timedelta(days=lifetime_days))
        .not_valid_after(not_after)
        .sign(ISSUER_KEY, hashes.SHA256())
    )
    return cert.public_bytes(serialization.Encoding.PEM).decode()


def csr_public_key(csr: bytes):
    return x509.load_pem_x509_csr(csr).public_key()


@pytest.fixture(autouse=True)
def clean_db():
    main.create_db_and_tables()
    with Session(main.engine) as session:
        session.exec(delete(main.IssuedCertificate))
        session.exec(delete(main.CertbotBackendAccount))
        session.commit()
    yield
    assert not main._inflight, "in-flight issuances leaked"


@pytest.fixture
def fake_ca(monkeypatch):
    """Replace the CAs with a slow fake that issues a certificate for the CSR's key."""
    calls = []

    async def issue_through_cas(csr, wb_serial):
        calls.append(wb_serial)
        await asyncio.sleep(0.2)
        return "fakeca", make_chain(csr_public_key(csr), days_left=90)

    monkeypatch.setattr(main, "issue_through_cas", issue_through_cas)
    return calls


def issue(csr):
    return main.issue_cert(csr=csr, x_forwarded_tls_client_cert_info=CLIENT_CERT_INFO)


def test_fingerprint_depends_on_key_and_names_only():
    key = make_key()
    assert main.request_fingerprint(make_csr(key)) == main.request_fingerprint(make_csr(key))
    assert main.request_fingerprint(make_csr(key)) != main.request_fingerprint(make_csr(make_key()))
    assert main.request_fingerprint(make_csr(key)) != main.request_fingerprint(
        make_csr(key, names=(NAME, f"{SERIAL}.ip.example.com"))
    )


def test_concurrent_requests_for_one_serial_issue_once(fake_ca):
    calls = fake_ca
    key = make_key()
    csr = make_csr(key)

    async def run():
        return await asyncio.gather(issue(csr), issue(csr), issue(csr))

    results = asyncio.run(run())
    assert calls == [SERIAL]
    assert len({r["fullchain_pem"] for r in results}) == 1


def test_failure_is_shared_and_the_next_request_retries(monkeypatch):
    calls = []

    async def issue_through_cas(csr, wb_serial):
        calls.append(wb_serial)
        await asyncio.sleep(0.2)
        if len(calls) == 1:
            raise main.HTTPException(status_code=502, detail="all CAs failed")
        return "fakeca", make_chain(csr_public_key(csr), days_left=90)

    monkeypatch.setattr(main, "issue_through_cas", issue_through_cas)
    csr = make_csr(make_key())

    async def run():
        return await asyncio.gather(issue(csr), issue(csr), return_exceptions=True)

    first, second = asyncio.run(run())
    assert calls == [SERIAL], "a request joining a running issuance must not start another"
    assert isinstance(first, main.HTTPException) and isinstance(second, main.HTTPException)

    third = asyncio.run(issue(csr))
    assert calls == [SERIAL, SERIAL]
    assert "fullchain_pem" in third


def test_request_with_another_key_waits_for_the_running_issuance(monkeypatch):
    events = []

    async def issue_through_cas(csr, _wb_serial):
        events.append("start")
        await asyncio.sleep(0.2)
        events.append("end")
        return "fakeca", make_chain(csr_public_key(csr), days_left=90)

    monkeypatch.setattr(main, "issue_through_cas", issue_through_cas)

    async def run():
        return await asyncio.gather(issue(make_csr(make_key())), issue(make_csr(make_key())))

    first, second = asyncio.run(run())
    assert events == ["start", "end", "start", "end"]
    assert first != second


def test_request_with_another_key_is_not_failed_by_the_running_issuance(monkeypatch):
    calls = []

    async def issue_through_cas(csr, wb_serial):
        calls.append(wb_serial)
        await asyncio.sleep(0.2)
        if len(calls) == 1:
            raise main.HTTPException(status_code=502, detail="all CAs failed")
        return "fakeca", make_chain(csr_public_key(csr), days_left=90)

    monkeypatch.setattr(main, "issue_through_cas", issue_through_cas)
    second_csr = make_csr(make_key())

    async def run():
        return await asyncio.gather(issue(make_csr(make_key())), issue(second_csr), return_exceptions=True)

    first, second = asyncio.run(run())
    assert isinstance(first, main.HTTPException)
    assert x509.load_pem_x509_certificate(second["fullchain_pem"].encode()).public_key() == csr_public_key(
        second_csr
    )
    assert calls == [SERIAL, SERIAL]


def test_issuance_finishes_when_the_client_goes_away(fake_ca):
    calls = fake_ca
    key = make_key()
    csr = make_csr(key)

    async def run():
        request = asyncio.ensure_future(issue(csr))
        await asyncio.sleep(0.05)
        request.cancel()  # what a disconnected client amounts to at worst
        await asyncio.sleep(0.4)

    asyncio.run(run())
    assert calls == [SERIAL]
    assert main.find_reusable_certificate(SERIAL, main.request_fingerprint(csr)) is not None


def test_cancelled_joiner_does_not_cancel_the_issuance(fake_ca):
    calls = fake_ca
    csr = make_csr(make_key())

    async def run():
        first = asyncio.ensure_future(issue(csr))
        await asyncio.sleep(0.02)
        joiner = asyncio.ensure_future(issue(csr))
        await asyncio.sleep(0.02)
        joiner.cancel()  # the retrying PLC gave up again
        return await first

    result = asyncio.run(run())
    assert calls == [SERIAL]
    assert x509.load_pem_x509_certificate(result["fullchain_pem"].encode()).public_key() == csr_public_key(
        csr
    )


def test_repeat_request_reuses_certificate(fake_ca):
    calls = fake_ca
    key = make_key()
    csr = make_csr(key)

    first = asyncio.run(issue(csr))
    second = asyncio.run(issue(csr))
    assert calls == [SERIAL]
    assert first == second


@pytest.mark.parametrize(
    "lifetime_days, days_left, reused",
    [(90, 80, True), (90, 46, True), (90, 44, False), (45, 30, True), (45, 20, False), (90, -1, False)],
)
def test_certificate_is_reused_during_the_first_half_of_its_lifetime(lifetime_days, days_left, reused):
    key = make_key()
    fingerprint = main.request_fingerprint(make_csr(key))
    chain = make_chain(key.public_key(), days_left=days_left, lifetime_days=lifetime_days)
    main.store_certificate(SERIAL, fingerprint, "fakeca", chain)
    assert (main.find_reusable_certificate(SERIAL, fingerprint) is not None) is reused
    assert main.find_reusable_certificate("otherserial", fingerprint) is None


@pytest.mark.parametrize("days_left, reused", [(80, True), (60, False)])
def test_reuse_follows_the_configured_fraction(days_left, reused, monkeypatch):
    monkeypatch.setattr(main.settings, "cert_reuse_min_remaining_fraction", 0.8)
    key = make_key()
    fingerprint = main.request_fingerprint(make_csr(key))
    main.store_certificate(SERIAL, fingerprint, "fakeca", make_chain(key.public_key(), days_left=days_left))
    assert (main.find_reusable_certificate(SERIAL, fingerprint) is not None) is reused


def test_reuse_can_be_disabled(monkeypatch):
    key = make_key()
    fingerprint = main.request_fingerprint(make_csr(key))
    main.store_certificate(SERIAL, fingerprint, "fakeca", make_chain(key.public_key(), days_left=80))
    monkeypatch.setattr(main.settings, "cert_reuse_enabled", False)
    assert main.find_reusable_certificate(SERIAL, fingerprint) is None


CERT_URL = "https://ca.example/cert/1"


class FakeResponse:
    def __init__(self, body=None, text=""):
        self.body = body
        self.text = text

    def json(self):
        return self.body


class FakeAcmeClient:
    """Stands in for acme.client.ClientV2: replays order states, serves one certificate."""

    def __init__(self, statuses, new_order_status="pending", chain=""):
        self.statuses = list(statuses)
        self.new_order_status = new_order_status
        self.chain = chain
        self.polled = 0
        self.finalized = 0

    def _post_as_get(self, url):
        if url == CERT_URL:
            return FakeResponse(text=self.chain)
        self.polled += 1
        body = {"status": self.statuses.pop(0), "identifiers": [], "authorizations": []}
        if body["status"] == "valid":
            body["certificate"] = CERT_URL
        return FakeResponse(body)

    def new_order(self, _csr):
        return messages.OrderResource(
            body=messages.Order(
                status=messages.Status.from_json(self.new_order_status), identifiers=[], authorizations=[]
            ),
            uri="https://ca.example/order/1",
            authorizations=[],
        )

    def begin_finalization(self, orderr):
        self.finalized += 1
        return orderr.update(body=orderr.body.update(status=messages.STATUS_PROCESSING))


def make_issuer(fake_client):
    issuer = main.CertificateIssuer(main.CA_PROVIDERS[0], main.engine)
    issuer.client_acme = fake_client
    return issuer


def order_resource(authorizations=()):
    return messages.OrderResource(
        body=messages.Order(status=messages.STATUS_PENDING, identifiers=[]),
        uri="https://ca.example/order/1",
        authorizations=list(authorizations),
    )


async def _no_sleep(_seconds):
    return None


def deadline(seconds=30):
    return datetime.datetime.now() + datetime.timedelta(seconds=seconds)


@pytest.mark.parametrize("final", ["ready", "processing", "valid"])
def test_wait_for_order_ready_returns_server_state(final, monkeypatch):
    monkeypatch.setattr(main.asyncio, "sleep", _no_sleep)
    client = FakeAcmeClient(["pending", "pending", final])
    orderr = asyncio.run(make_issuer(client).wait_for_order_ready(order_resource(), deadline()))
    assert orderr.body.status == messages.Status.from_json(final)
    assert client.polled == 3


def test_wait_for_order_ready_raises_on_invalid_order(monkeypatch):
    monkeypatch.setattr(main.asyncio, "sleep", _no_sleep)
    client = FakeAcmeClient(["invalid"])
    with pytest.raises(errors.Error):
        asyncio.run(make_issuer(client).wait_for_order_ready(order_resource(), deadline()))


def sign_with(client, csr, monkeypatch):
    monkeypatch.setattr(main.asyncio, "sleep", _no_sleep)
    issuer = make_issuer(client)
    monkeypatch.setattr(issuer, "get_acme_client_and_account", lambda: None)
    return asyncio.run(issuer.sign(csr))


@pytest.mark.parametrize(
    "new_order_status, statuses, finalized",
    [
        ("valid", ["valid"], 0),  # an order already finalized elsewhere: just collect it
        ("ready", ["valid"], 1),
        ("pending", ["pending", "ready", "processing", "valid"], 1),
        ("pending", ["processing", "valid"], 0),  # finalized by someone else meanwhile
    ],
)
def test_sign_finalizes_only_ready_orders(new_order_status, statuses, finalized, monkeypatch):
    key = make_key()
    chain = make_chain(key.public_key(), days_left=90)
    client = FakeAcmeClient(statuses, new_order_status=new_order_status, chain=chain)
    assert sign_with(client, make_csr(key), monkeypatch) == chain
    assert client.finalized == finalized
    assert not client.statuses, "every order state should have been polled"


def test_sign_reports_an_order_rejected_during_finalization(monkeypatch):
    client = FakeAcmeClient([], new_order_status="ready")
    rejected = {
        "status": "invalid",
        "identifiers": [],
        "authorizations": [],
        "error": {"type": "urn:ietf:params:acme:error:badCSR", "detail": "key too weak"},
    }
    client._post_as_get = lambda _url: FakeResponse(rejected)
    with pytest.raises(main.CaAttemptError) as excinfo:
        sign_with(client, make_csr(make_key()), monkeypatch)
    assert client.finalized == 1
    assert isinstance(excinfo.value.__cause__, errors.IssuanceError)


def test_sign_fails_on_an_order_in_an_unexpected_state(monkeypatch):
    client = FakeAcmeClient([], new_order_status="invalid")
    with pytest.raises(main.CaAttemptError, match="status"):
        sign_with(client, make_csr(make_key()), monkeypatch)


def test_sign_rejects_a_certificate_for_another_key(monkeypatch):
    chain = make_chain(make_key().public_key(), days_left=90)
    client = FakeAcmeClient(["valid"], new_order_status="valid", chain=chain)
    with pytest.raises(main.CaAttemptError, match="does not match"):
        sign_with(client, make_csr(make_key()), monkeypatch)


def authorization(status, serial=SERIAL):
    return messages.AuthorizationResource(
        uri=f"https://ca.example/authz/{serial}/{status}",
        body=messages.Authorization(
            identifier=messages.Identifier(typ=messages.IDENTIFIER_FQDN, value=f"{serial}.ip.example.com"),
            status=messages.Status.from_json(status),
            challenges=[
                messages.ChallengeBody(
                    chall=challenges.DNS01(token=status.encode() * 8),
                    status=messages.Status.from_json(status),
                    uri=f"https://ca.example/chall/{serial}/{status}",
                )
            ],
        ),
    )


class ChallengeClient:
    def __init__(self):
        self.net = type("Net", (), {"key": main.CertificateIssuer.create_account_key()})()
        self.answered = []

    def answer_challenge(self, challb, _response):
        self.answered.append(challb.uri)


def test_validate_challenges_publishes_only_pending_authorizations(monkeypatch):
    published = []

    def fake_post(_url, data, timeout):  # pylint: disable=unused-argument
        published.append(json.loads(data)["domain"])
        return type("Response", (), {"status_code": 200, "text": ""})()

    monkeypatch.setattr(main.requests, "post", fake_post)
    monkeypatch.setattr(main.asyncio, "sleep", _no_sleep)
    client = ChallengeClient()
    orderr = order_resource([authorization("valid"), authorization("pending", serial="other123")])
    asyncio.run(make_issuer(client).validate_challenges(orderr, deadline()))
    assert published == ["_acme-challenge.other123.ip.example.com."]
    assert client.answered == ["https://ca.example/chall/other123/pending"]


def test_wait_for_order_ready_raises_the_ca_error(monkeypatch):
    monkeypatch.setattr(main.asyncio, "sleep", _no_sleep)
    client = FakeAcmeClient([])
    client._post_as_get = lambda _url: FakeResponse(
        {
            "status": "invalid",
            "identifiers": [],
            "authorizations": [],
            "error": {"type": "urn:ietf:params:acme:error:unauthorized", "detail": "bad TXT"},
        }
    )
    with pytest.raises(errors.IssuanceError) as excinfo:
        asyncio.run(make_issuer(client).wait_for_order_ready(order_resource(), deadline()))
    assert "bad TXT" in str(excinfo.value.error)


def test_wait_for_order_ready_gives_up_at_the_deadline(monkeypatch):
    monkeypatch.setattr(main.asyncio, "sleep", _no_sleep)
    client = FakeAcmeClient(["pending"] * 1000)
    with pytest.raises(errors.TimeoutError):
        asyncio.run(make_issuer(client).wait_for_order_ready(order_resource(), deadline(0.05)))


@pytest.mark.usefixtures("fake_ca")
def test_certificate_is_returned_when_storing_it_fails(monkeypatch, caplog):
    def broken_store(*_args):
        raise RuntimeError("disk full")

    monkeypatch.setattr(main, "store_certificate", broken_store)
    csr = make_csr(make_key())
    result = asyncio.run(issue(csr))
    assert x509.load_pem_x509_certificate(result["fullchain_pem"].encode()).public_key() == csr_public_key(
        csr
    )
    assert "Failed to store the certificate for abc12345" in caplog.text


def test_storing_drops_only_the_serials_expired_certificates():
    def stored():
        with Session(main.engine) as session:
            return sorted(
                (c.wb_serial, c.ca_name) for c in session.exec(select(main.IssuedCertificate)).all()
            )

    key = make_key()
    fingerprint = main.request_fingerprint(make_csr(key))
    with Session(main.engine) as session:
        for serial, ca_name, days_left in [
            (SERIAL, "expired", -1),
            (SERIAL, "valid", 50),
            ("otherserial", "expired-other", -1),
        ]:
            now = main.utcnow()
            session.add(
                main.IssuedCertificate(
                    wb_serial=serial,
                    request_fingerprint=fingerprint,
                    ca_name=ca_name,
                    fullchain_pem="",
                    not_before=now - datetime.timedelta(days=90),
                    not_after=now + datetime.timedelta(days=days_left),
                    issued_at=now - datetime.timedelta(days=60),
                )
            )
        session.commit()

    main.store_certificate(SERIAL, fingerprint, "new", make_chain(key.public_key(), days_left=90))
    assert stored() == [(SERIAL, "new"), (SERIAL, "valid"), ("otherserial", "expired-other")]


def test_malformed_request_is_logged(caplog):
    with TestClient(main.app) as test_client:
        response = test_client.post(
            "/api/v1/issue",
            headers={"x-forwarded-tls-client-cert-info": CLIENT_CERT_INFO},
            data={"not_csr": "x"},
        )
    assert response.status_code == 422
    assert f"wirenboard-{SERIAL.upper()}" in caplog.text
    assert "csr" in caplog.text


def test_mismatched_serial_is_logged(caplog):
    csr = make_csr(make_key(), names=("*.other123.ip.example.com",))
    with pytest.raises(main.HTTPException):
        asyncio.run(issue(csr))
    assert "Rejected the CSR from wirenboard-ABC12345" in caplog.text
    assert "other123" in caplog.text


def test_garbage_csr_is_rejected_with_422(caplog):
    with pytest.raises(main.HTTPException) as excinfo:
        asyncio.run(issue(b"not a csr"))
    assert excinfo.value.status_code == 422
    assert "unparsable CSR" in caplog.text


def test_concurrent_first_requests_register_one_account(monkeypatch):
    registered, active, overlaps = [], [], []

    def find_account(_self):
        return registered[0] if registered else None

    def register_account(_self):
        active.append(1)
        if len(active) > 1:
            overlaps.append(len(active))
        time.sleep(0.05)
        registered.append("account")
        active.pop()

    monkeypatch.setattr(main.CertificateIssuer, "find_account", find_account)
    monkeypatch.setattr(main.CertificateIssuer, "register_account", register_account)
    monkeypatch.setattr(main.CertificateIssuer, "use_account", lambda _self, _account: None)
    issuers = [main.CertificateIssuer(main.CA_PROVIDERS[0], main.engine) for _ in range(4)]
    threads = [threading.Thread(target=issuer.get_acme_client_and_account) for issuer in issuers]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert registered == ["account"]
    assert not overlaps


def test_existing_account_is_used_without_taking_the_lock(monkeypatch):
    used = []
    monkeypatch.setattr(main.CertificateIssuer, "find_account", lambda _self: "account")
    monkeypatch.setattr(main.CertificateIssuer, "use_account", lambda _self, account: used.append(account))
    issuer = main.CertificateIssuer(main.CA_PROVIDERS[0], main.engine)
    with main._account_registration_lock:  # as if another request were registering
        thread = threading.Thread(target=issuer.get_acme_client_and_account)
        thread.start()
        thread.join(timeout=2)
        assert not thread.is_alive(), "a routine issuance waited on the registration lock"
    assert used == ["account"]


ZEROSSL = main.AcmeProvider(
    name="zerossl",
    directory_url="https://zerossl.example/directory",
    eab_kid="kid-1",
    eab_hmac_key=jose.b64.b64encode(b"0123456789abcdef0123456789abcdef").decode(),
)


class FakeNet:
    account = None


class Registrar:
    """Stands in for ClientV2 while registering: records the registration message."""

    def __init__(self):
        self.net = FakeNet()
        self.registrations = []

    def new_account(self, reg_msg):
        self.registrations.append(reg_msg)
        return type("Registration", (), {"uri": "https://ca.example/acct/1"})()


@pytest.fixture
def fake_connect(monkeypatch):
    """Replace connect(): no network, a Registrar as client, and record the directory URLs."""
    connected = []

    def connect(self, directory_url):
        connected.append(directory_url)
        self.directory = messages.Directory({"newAccount": directory_url + "/new-account"})
        self.client_acme = Registrar()

    monkeypatch.setattr(main.CertificateIssuer, "connect", connect)
    return connected


@pytest.mark.parametrize("provider", [None, ZEROSSL], ids=["letsencrypt", "zerossl-eab"])
def test_registered_account_is_stored_and_used_again(provider, fake_connect):
    provider = provider or main.CA_PROVIDERS[0]
    registering = main.CertificateIssuer(provider, main.engine)
    registering.get_acme_client_and_account()
    (reg_msg,) = registering.client_acme.registrations
    assert (reg_msg.external_account_binding is not None) is bool(provider.eab_kid)

    account = registering.find_account()
    assert account.account_uri == "https://ca.example/acct/1"
    assert (account.eab_kid, account.eab_hmac_key) == (provider.eab_kid, provider.eab_hmac_key)

    # The next issuance finds the stored account and signs as it, without registering again.
    issuer = main.CertificateIssuer(provider, main.engine)
    issuer.get_acme_client_and_account()
    assert issuer.client_acme.registrations == []
    assert issuer.client_acme.net.account == {"uri": "https://ca.example/acct/1"}
    assert issuer.acc_key == registering.acc_key
    assert fake_connect == [provider.directory_url, provider.directory_url]


def ca(name):
    return main.AcmeProvider(
        name=name, directory_url=f"https://{name}.example/dir", eab_kid=None, eab_hmac_key=None
    )


@pytest.fixture
def two_cas(monkeypatch):
    """Two CAs whose sign() fails as told per CA name; records the order they were tried in."""
    tried, failures = [], {}

    async def sign(self, csr):
        tried.append(self.provider_name)
        if self.provider_name in failures:
            raise failures[self.provider_name]
        return make_chain(csr_public_key(csr), days_left=90)

    monkeypatch.setattr(main, "CA_PROVIDERS", [ca("primary"), ca("fallback")])
    monkeypatch.setattr(main.CertificateIssuer, "sign", sign)
    return tried, failures


def test_issue_through_cas_falls_back_to_the_next_ca(two_cas):
    tried, failures = two_cas
    failures["primary"] = main.CaAttemptError("primary: rate limited")
    csr = make_csr(make_key())
    ca_name, chain = asyncio.run(main.issue_through_cas(csr, SERIAL))
    assert tried == ["primary", "fallback"]
    assert ca_name == "fallback"
    assert x509.load_pem_x509_certificate(chain.encode()).public_key() == csr_public_key(csr)


def test_issue_through_cas_stops_at_the_first_ca_that_issues(two_cas):
    tried, _ = two_cas
    ca_name, _chain = asyncio.run(main.issue_through_cas(make_csr(make_key()), SERIAL))
    assert (tried, ca_name) == (["primary"], "primary")


def test_issue_through_cas_answers_503_when_the_dns_side_fails(two_cas):
    tried, failures = two_cas
    failures["primary"] = main.DnsAuthError("DNS helper unreachable")
    with pytest.raises(main.HTTPException) as excinfo:
        asyncio.run(main.issue_through_cas(make_csr(make_key()), SERIAL))
    assert excinfo.value.status_code == 503
    assert tried == ["primary"], "another CA would need the same DNS record"


def test_issue_through_cas_answers_502_when_every_ca_fails(two_cas):
    tried, failures = two_cas
    failures["primary"] = main.CaAttemptError("primary: timed out")
    failures["fallback"] = main.CaAttemptError("fallback: rejected")
    with pytest.raises(main.HTTPException) as excinfo:
        asyncio.run(main.issue_through_cas(make_csr(make_key()), SERIAL))
    assert excinfo.value.status_code == 502
    assert "fallback: rejected" in excinfo.value.detail
    assert tried == ["primary", "fallback"]


@pytest.mark.usefixtures("fake_connect")
def test_each_ca_and_eab_key_finds_its_own_account(monkeypatch):
    registered = []

    def new_account(_self, _reg_msg):
        registered.append(f"https://ca.example/acct/{len(registered)}")
        return type("Registration", (), {"uri": registered[-1]})()

    monkeypatch.setattr(Registrar, "new_account", new_account)
    providers = [
        main.CA_PROVIDERS[0],  # Let's Encrypt, no EAB
        ca("other"),  # another CA without EAB: only the directory tells it from Let's Encrypt
        ZEROSSL,
        # the same CA with rotated EAB credentials: only the EAB key tells it from ZEROSSL
        main.AcmeProvider(
            name="zerossl",
            directory_url=ZEROSSL.directory_url,
            eab_kid="kid-2",
            eab_hmac_key=ZEROSSL.eab_hmac_key,
        ),
    ]
    for provider in providers:
        main.CertificateIssuer(provider, main.engine).register_account()
    found = [main.CertificateIssuer(p, main.engine).find_account().account_uri for p in providers]
    assert found == registered

import asyncio
import datetime
import threading
import time

import pytest
from acme import messages
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from sqlmodel import Session, delete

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

    async def issue_through_cas(csr, wb_serial):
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


def test_repeat_request_reuses_certificate(fake_ca):
    calls = fake_ca
    key = make_key()
    csr = make_csr(key)

    first = asyncio.run(issue(csr))
    second = asyncio.run(issue(csr))
    assert calls == [SERIAL]
    assert first == second


def test_new_key_gets_new_certificate(fake_ca):
    calls = fake_ca
    for _ in range(2):
        key = make_key()
        csr = make_csr(key)
        asyncio.run(issue(csr))
    assert calls == [SERIAL, SERIAL]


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
    with pytest.raises(main.errors.Error):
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


def test_sign_fails_on_an_order_in_an_unexpected_state(monkeypatch):
    client = FakeAcmeClient([], new_order_status="invalid")
    with pytest.raises(main.CaAttemptError, match="status"):
        sign_with(client, make_csr(make_key()), monkeypatch)


def test_sign_rejects_a_certificate_for_another_key(monkeypatch):
    chain = make_chain(make_key().public_key(), days_left=90)
    client = FakeAcmeClient(["valid"], new_order_status="valid", chain=chain)
    with pytest.raises(main.CaAttemptError, match="does not match"):
        sign_with(client, make_csr(make_key()), monkeypatch)


def test_validate_challenges_skips_non_pending_authorizations(monkeypatch):
    def fail_post(*_args, **_kwargs):
        raise AssertionError("no TXT record should be published for a valid authorization")

    monkeypatch.setattr(main.requests, "post", fail_post)
    authz = messages.AuthorizationResource(
        uri="https://ca.example/authz/1",
        body=messages.Authorization(
            identifier=messages.Identifier(typ=messages.IDENTIFIER_FQDN, value=f"{SERIAL}.ip.example.com"),
            status=messages.STATUS_VALID,
            challenges=[],
        ),
    )
    asyncio.run(make_issuer(FakeAcmeClient([])).validate_challenges(order_resource([authz]), deadline()))


async def _no_sleep(_seconds):
    return None


def test_malformed_request_is_logged(caplog):
    from fastapi.testclient import TestClient  # pylint: disable=import-outside-toplevel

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


def test_account_lookup_and_registration_run_one_at_a_time_per_ca(monkeypatch):
    active, overlaps = [], []

    def lookup_or_register(_self):
        active.append(1)
        if len(active) > 1:
            overlaps.append(len(active))
        time.sleep(0.05)
        active.pop()

    monkeypatch.setattr(main.CertificateIssuer, "_get_acme_client_and_account", lookup_or_register)
    issuers = [main.CertificateIssuer(main.CA_PROVIDERS[0], main.engine) for _ in range(4)]
    threads = [threading.Thread(target=issuer.get_acme_client_and_account) for issuer in issuers]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert not overlaps

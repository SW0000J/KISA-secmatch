"""메일 서버(SMTP)로 보내는 부분의 시험. 실제 메일 서버에는 연결하지 않는다."""

import os
import shutil
import smtplib
import socketserver
import ssl
import stat
import sys
import threading
from collections.abc import Iterator
from datetime import UTC, datetime
from email.message import EmailMessage
from pathlib import Path
from typing import Any

import pytest

from kisa_secmatch import cli
from kisa_secmatch.batch import Checked
from kisa_secmatch.cli import main
from kisa_secmatch.models import Coverage, Finding, Verdict
from kisa_secmatch.notify import config, make_sender, ready, send_notice
from kisa_secmatch.notify import smtp as module
from kisa_secmatch.notify.config import NotifyError, Server
from kisa_secmatch.notify.message import envelope
from kisa_secmatch.notify.outbox import FileSender
from kisa_secmatch.notify.smtp import SmtpSender, connect, probe
from kisa_secmatch.scan import Result

NOW = datetime(2026, 12, 21, tzinfo=UTC)
# 재시도 전에 기다린 시간. 시험에서는 실제로 기다리지 않는다.
WAITS: list[float] = []
SECRET = "pw-1234"  # noqa: S105 - 시험용 값
SERVER = Server("mail.example.com", 587, "starttls", "alert@example.com")
WINDOWS = Path(__file__).resolve().parents[2] / "shared/examples/windows.tsv"


class Fake:
    """smtplib.SMTP 대신 쓰는 가짜. 무엇을 했는지 기록한다."""

    calls: list[tuple[Any, ...]] = []
    offers_tls = True
    login_error: Exception | None = None
    refused: dict[str, Exception] = {}
    # 오류 없이 거부한 주소를 돌려주는 경우
    quietly_refused: set[str] = set()
    disconnect_at: int | None = None
    connect_error: Exception | None = None
    # 연결 실패를 몇 번 낼지. -1이면 계속 낸다.
    connect_failures = -1
    quit_error: Exception | None = None
    sender_reply: tuple[int, bytes] = (250, b"ok")

    def __init__(self, host: str, port: int, **options: Any) -> None:
        if Fake.connect_error and Fake.connect_failures != 0:
            Fake.connect_failures -= 1
            raise Fake.connect_error
        Fake.calls.append(("connect", type(self).__name__, host, port, options))
        self.esmtp_features = {"auth": "PLAIN LOGIN LOGIN"}
        self.sock = None
        self.sent = 0

    def quit(self) -> None:
        Fake.calls.append(("quit",))
        if Fake.quit_error:
            raise Fake.quit_error

    def mail(self, sender: str) -> tuple[int, bytes]:
        Fake.calls.append(("mail", sender))
        return Fake.sender_reply

    def rset(self) -> None:
        Fake.calls.append(("rset",))

    def ehlo(self) -> None:
        Fake.calls.append(("ehlo",))

    def has_extn(self, name: str) -> bool:
        return name == "starttls" and Fake.offers_tls

    def starttls(self, context: ssl.SSLContext) -> None:
        Fake.calls.append(("starttls", context))

    def login(self, user: str, password: str) -> None:
        if Fake.login_error:
            raise Fake.login_error
        password.encode("ascii")  # smtplib처럼 ASCII가 아니면 실패한다.
        Fake.calls.append(("login", user, password))

    def send_message(self, message: EmailMessage) -> dict[str, Any]:
        if Fake.disconnect_at is not None and self.sent == Fake.disconnect_at:
            raise smtplib.SMTPServerDisconnected("끊김")
        self.sent += 1
        address = str(message["To"])
        if address in Fake.refused:
            raise Fake.refused[address]
        if address in Fake.quietly_refused:
            return {address: (550, b"mailbox unavailable")}
        Fake.calls.append(("send", address))
        return {}

    def close(self) -> None:
        Fake.calls.append(("close",))


class FakeSsl(Fake):
    pass


@pytest.fixture(autouse=True)
def fake(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    Fake.calls = []
    WAITS.clear()
    Fake.offers_tls = True
    Fake.login_error = None
    Fake.refused = {}
    Fake.quietly_refused = set()
    Fake.disconnect_at = None
    Fake.connect_error = None
    Fake.connect_failures = -1
    Fake.quit_error = None
    Fake.sender_reply = (250, b"ok")
    monkeypatch.setattr(module.smtplib, "SMTP", Fake)
    monkeypatch.setattr(module.smtplib, "SMTP_SSL", FakeSsl)
    monkeypatch.delenv(config.LOGIN_ENV, raising=False)
    yield


def messages(*addresses: str) -> list[EmailMessage]:
    settings = config.Settings("smtp", "alert@example.com", ("example.com",), addresses)
    return [envelope(settings, item, "시험", "본문", NOW) for item in addresses]


def names() -> list[str]:
    return [str(call[0]) for call in Fake.calls]


def test_mail_is_sent_after_encrypting_and_login() -> None:
    failed = SmtpSender(SERVER, SECRET, sleep=WAITS.append).send(
        messages("a@example.com", "b@example.com")
    )
    assert failed == {}
    assert names() == [
        "connect",
        "ehlo",
        "starttls",
        "ehlo",
        "login",
        "send",
        "send",
        "quit",
    ]
    context = Fake.calls[2][1]
    assert context.verify_mode is ssl.CERT_REQUIRED and context.check_hostname
    assert Fake.calls[4] == ("login", "alert@example.com", SECRET)


def test_ssl_server_is_encrypted_from_the_start() -> None:
    server = Server("mail.example.com", 465, "ssl", "alert@example.com")
    assert (
        SmtpSender(server, SECRET, sleep=WAITS.append).send(messages("a@example.com"))
        == {}
    )
    kind, name, _, port, options = Fake.calls[0]
    assert (name, port) == ("FakeSsl", 465)
    assert options["context"].verify_mode is ssl.CERT_REQUIRED
    assert "starttls" not in names()


def test_server_without_encryption_gets_no_password() -> None:
    Fake.offers_tls = False
    failed = SmtpSender(SERVER, SECRET, sleep=WAITS.append).send(
        messages("a@example.com")
    )
    assert "STARTTLS" in failed["a@example.com"]
    assert "login" not in names() and "close" in names()


def test_login_failure_fails_every_mail_without_password() -> None:
    Fake.login_error = smtplib.SMTPAuthenticationError(
        535, b"5.7.8 bad credentials\r\nX-Evil: 1"
    )
    failed = SmtpSender(SERVER, SECRET, sleep=WAITS.append).send(
        messages("a@example.com", "b@example.com")
    )
    assert set(failed) == {"a@example.com", "b@example.com"}
    assert "535 5.7.8 bad credentials X-Evil: 1" in failed["a@example.com"]
    assert SECRET not in str(failed)
    # 서버 응답의 줄바꿈이 터미널이나 메일에 그대로 나가지 않는다.
    assert "\r" not in failed["a@example.com"] and "\n" not in failed["a@example.com"]
    assert "send" not in names()


def test_refused_address_does_not_stop_others() -> None:
    Fake.refused = {
        "a@example.com": smtplib.SMTPRecipientsRefused(
            {"a@example.com": (550, b"no such user\r\nX-Evil: 1")}
        )
    }
    failed = SmtpSender(SERVER, SECRET, sleep=WAITS.append).send(
        messages("a@example.com", "b@example.com")
    )
    assert list(failed) == ["a@example.com"]
    assert "\r" not in failed["a@example.com"] and "\n" not in failed["a@example.com"]
    assert ("send", "b@example.com") in Fake.calls


def test_quietly_refused_address_is_failed() -> None:
    Fake.quietly_refused = {"a@example.com"}
    failed = SmtpSender(SERVER, SECRET, sleep=WAITS.append).send(
        messages("a@example.com", "b@example.com")
    )
    assert list(failed) == ["a@example.com"] and "550" in failed["a@example.com"]


def test_lost_connection_fails_the_rest() -> None:
    Fake.disconnect_at = 0
    failed = SmtpSender(SERVER, SECRET, sleep=WAITS.append).send(
        messages("a@example.com", "b@example.com", "c@example.com")
    )
    assert list(failed) == ["a@example.com", "b@example.com", "c@example.com"]
    assert all("연결이 끊김" in reason for reason in failed.values())


def test_unreachable_server_fails_every_mail() -> None:
    Fake.connect_error = OSError("연결 거부")
    failed = SmtpSender(SERVER, SECRET, sleep=WAITS.append).send(
        messages("a@example.com")
    )
    assert "연결하지 못함" in failed["a@example.com"]
    assert failed["a@example.com"].endswith("(3번 시도)")
    assert WAITS == list(module.RETRY_DELAYS)


# 재시도


def test_short_outage_is_retried() -> None:
    Fake.connect_error = OSError("연결 거부")
    Fake.connect_failures = 1
    assert (
        SmtpSender(SERVER, SECRET, sleep=WAITS.append).send(messages("a@example.com"))
        == {}
    )
    assert WAITS == [module.RETRY_DELAYS[0]]
    assert ("send", "a@example.com") in Fake.calls


def test_wrong_password_is_not_retried() -> None:
    Fake.login_error = smtplib.SMTPAuthenticationError(535, b"bad credentials")
    failed = SmtpSender(SERVER, SECRET, sleep=WAITS.append).send(
        messages("a@example.com")
    )
    assert not WAITS and "번 시도" not in failed["a@example.com"]
    assert names().count("connect") == 1


def test_busy_server_login_is_retried() -> None:
    Fake.login_error = smtplib.SMTPAuthenticationError(454, b"try again later")
    SmtpSender(SERVER, SECRET, sleep=WAITS.append).send(messages("a@example.com"))
    assert names().count("connect") == len(module.RETRY_DELAYS) + 1


def test_disconnect_while_logging_in_is_retried() -> None:
    Fake.login_error = smtplib.SMTPServerDisconnected("끊김")
    SmtpSender(SERVER, SECRET, sleep=WAITS.append).send(messages("a@example.com"))
    assert names().count("connect") == len(module.RETRY_DELAYS) + 1


@pytest.mark.parametrize(
    ("error", "expected"),
    [
        (smtplib.SMTPResponseException(399, b"x"), False),
        (smtplib.SMTPResponseException(400, b"x"), True),
        (smtplib.SMTPResponseException(499, b"x"), True),
        (smtplib.SMTPResponseException(500, b"x"), False),
        (smtplib.SMTPServerDisconnected("x"), True),
        (smtplib.SMTPRecipientsRefused({"a": (450, b"x"), "b": (550, b"x")}), False),
        (smtplib.SMTPRecipientsRefused({"a": (450, b"x"), "b": (451, b"x")}), True),
        (smtplib.SMTPRecipientsRefused({}), False),
        (smtplib.SMTPNotSupportedError("x"), False),
        (TimeoutError("x"), True),
        (ssl.SSLCertVerificationError("x"), False),
    ],
)
def test_temporary_failures(error: BaseException, expected: bool) -> None:
    assert module._is_temporary(error) is expected


def test_bad_certificate_is_not_retried() -> None:
    Fake.connect_error = ssl.SSLCertVerificationError("certificate verify failed")
    failed = SmtpSender(SERVER, SECRET, sleep=WAITS.append).send(
        messages("a@example.com")
    )
    assert not WAITS and "연결하지 못함" in failed["a@example.com"]


def test_only_temporarily_refused_address_is_retried() -> None:
    Fake.refused = {
        "a@example.com": smtplib.SMTPRecipientsRefused(
            {"a@example.com": (550, b"no user")}
        ),
        "b@example.com": smtplib.SMTPRecipientsRefused(
            {"b@example.com": (451, b"later")}
        ),
    }
    Fake.quietly_refused = {"c@example.com"}
    failed = SmtpSender(SERVER, SECRET, sleep=WAITS.append).send(
        messages("a@example.com", "b@example.com", "c@example.com", "d@example.com")
    )
    assert set(failed) == {"a@example.com", "b@example.com", "c@example.com"}
    assert failed["b@example.com"].endswith("(3번 시도)")
    assert "번 시도" not in failed["a@example.com"] + failed["c@example.com"]
    # 처음 보낸 d는 다시 보내지 않는다.
    assert Fake.calls.count(("send", "d@example.com")) == 1


def test_mail_after_lost_connection_is_sent_on_retry() -> None:
    Fake.disconnect_at = 1
    failed = SmtpSender(SERVER, SECRET, sleep=WAITS.append).send(
        messages("a@example.com", "b@example.com")
    )
    # 다시 연결하면 새 연결에서 처음부터 센다.
    assert failed == {}
    assert Fake.calls.count(("send", "a@example.com")) == 1
    assert Fake.calls.count(("send", "b@example.com")) == 1


def test_nothing_to_send_does_not_connect() -> None:
    assert SmtpSender(SERVER, SECRET, sleep=WAITS.append).send([]) == {}
    assert not Fake.calls


def test_probe_reports_without_sending() -> None:
    found = probe(SERVER)
    assert found.logins == ["LOGIN", "PLAIN"] and not found.logged_in
    assert "login" not in names() and "send" not in names()
    assert probe(SERVER, SECRET).logged_in


# 비밀번호


def test_password_comes_from_environment_first(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    (tmp_path / config.LOGIN_FILE).write_text("from-file\n", encoding="utf-8")
    if os.name == "posix":
        (tmp_path / config.LOGIN_FILE).chmod(0o600)
    assert config.read_password(tmp_path) == "from-file"
    monkeypatch.setenv(config.LOGIN_ENV, "from-env")
    assert config.read_password(tmp_path) == "from-env"


@pytest.mark.parametrize("text", [None, "", "\n"])
def test_missing_password_is_explained(tmp_path: Path, text: str | None) -> None:
    if text is not None:
        (tmp_path / config.LOGIN_FILE).write_text(text, encoding="utf-8")
        if os.name == "posix":
            (tmp_path / config.LOGIN_FILE).chmod(0o600)
    with pytest.raises(NotifyError, match=config.LOGIN_ENV):
        config.read_password(tmp_path)


def test_password_readable_by_others_is_refused(tmp_path: Path) -> None:
    if os.name != "posix":
        pytest.skip("Linux에서만 확인함")
    path = tmp_path / config.LOGIN_FILE
    path.write_text("secret\n", encoding="utf-8")
    path.chmod(0o644)
    with pytest.raises(NotifyError, match="읽을 수 있는 비밀번호"):
        config.read_password(tmp_path)
    path.chmod(0o600)
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert config.read_password(tmp_path) == "secret"


def test_linked_password_file_is_refused(tmp_path: Path) -> None:
    target = tmp_path / "elsewhere.txt"
    target.write_text("secret\n", encoding="utf-8")
    try:
        (tmp_path / config.LOGIN_FILE).symlink_to(target)
    except OSError:
        pytest.skip("링크를 만들 권한이 없음")
    with pytest.raises(NotifyError, match="링크"):
        config.read_password(tmp_path)


# 설정과 명령


def smtp_folder(folder: Path, *addresses: str) -> None:
    config.setup(folder, "alert@example.com", [], SERVER)
    for address in addresses:
        config.add(folder, address)


def test_settings_keep_server_but_not_password(tmp_path: Path) -> None:
    smtp_folder(tmp_path, "a@example.com")
    settings = config.load(tmp_path)
    assert settings.method == "smtp" and settings.server == SERVER
    text = (tmp_path / config.CONFIG).read_text(encoding="utf-8")
    assert "port = 587" in text and SECRET not in text and "password" not in text
    config.setup(tmp_path, "alert@example.com", [])
    assert config.load(tmp_path).server is None


@pytest.mark.parametrize(
    ("host", "port", "security", "user", "message"),
    [
        ("mail example.com", None, "starttls", "a", "주소"),
        ("mail.example.com\nX", None, "starttls", "a", "주소"),
        ("mail.example.com", 0, "starttls", "a", "포트"),
        ("mail.example.com", 70000, "ssl", "a", "포트"),
        ("mail.example.com", None, "plain", "a", "암호화"),
        ("mail.example.com", None, "ssl", "a b", "계정"),
        ("mail.example.com", None, "ssl", "", "계정"),
        ("mail.example.com", None, "ssl", "김철수@example.com", "계정"),
        ("mail.example.com", None, "ssl", "a\tb", "계정"),
    ],
)
def test_bad_server_settings_are_refused(
    host: str, port: int | None, security: str, user: str, message: str
) -> None:
    with pytest.raises(NotifyError, match=message):
        config.check_server(host, port, security, user)


def test_default_ports() -> None:
    assert config.check_server("10.0.0.5", None, "ssl", "a").port == 465
    assert config.check_server("Mail.Example.com", None, "starttls", "a").host == (
        "mail.example.com"
    )


def test_sender_follows_settings(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    config.setup(tmp_path, "alert@example.com", [])
    assert isinstance(make_sender(tmp_path, config.load(tmp_path), NOW), FileSender)
    smtp_folder(tmp_path, "a@example.com")
    with pytest.raises(NotifyError, match=config.LOGIN_ENV):
        make_sender(tmp_path, config.load(tmp_path), NOW)
    with pytest.raises(NotifyError, match=config.LOGIN_ENV):
        ready(tmp_path)
    monkeypatch.setenv(config.LOGIN_ENV, SECRET)
    sender = make_sender(tmp_path, config.load(tmp_path), NOW)
    outcome = send_notice(tmp_path, ["a@example.com"], "시험", "x", NOW, sender)
    assert outcome.sent == ["a@example.com"]
    assert not (tmp_path / "outbox").exists()


def test_notify_without_password_stops_before_scan(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    smtp_folder(tmp_path, "a@example.com")
    code = main(
        ["--inventory", str(WINDOWS), "--data", str(tmp_path), "--notify", "--no-open"]
    )
    assert code == 5
    assert config.LOGIN_ENV in capsys.readouterr().err
    assert not (tmp_path / "report.html").exists()


def test_smtp_commands(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    data = ["--data", str(tmp_path)]
    assert main(["notify", "probe", *data]) == 5
    setup = [
        "notify",
        "setup",
        "--from",
        "alert@example.com",
        "--smtp",
        "mail.example.com",
    ]
    assert main([*setup, "--security", "ssl", *data]) == 0
    out = capsys.readouterr().out
    assert "mail.example.com:465 (ssl)" in out and config.LOGIN_ENV in out
    assert main(["notify", "probe", *data]) == 0
    assert "PLAIN" in capsys.readouterr().out
    assert main(["notify", "probe", "--login", *data]) == 5
    monkeypatch.setenv(config.LOGIN_ENV, SECRET)
    assert main(["notify", "probe", "--login", *data]) == 0
    assert "로그인 성공" in capsys.readouterr().out
    assert main(["notify", "add", "a@example.com", *data]) == 0
    assert ("send", "a@example.com") in Fake.calls
    assert "메일을 보냄: a@example.com" in capsys.readouterr().out
    Fake.login_error = smtplib.SMTPAuthenticationError(535, b"bad")
    assert main(["notify", "test", *data]) == 5


# SMTP 검토에서 찾은 경우


def test_odd_quit_reply_keeps_result() -> None:
    Fake.quit_error = smtplib.SMTPResponseException(250, b"odd")
    assert (
        SmtpSender(SERVER, SECRET, sleep=WAITS.append).send(messages("a@example.com"))
        == {}
    )
    assert "close" in names()


def test_password_characters_never_reach_messages() -> None:
    # smtplib은 ASCII가 아닌 비밀번호에서 글자와 위치가 든 오류를 낸다.
    failed = SmtpSender(SERVER, "abc\u00e99xyz", sleep=WAITS.append).send(
        messages("a@example.com")
    )
    assert "보낼 수 없는 글자" in failed["a@example.com"]
    assert (
        "\u00e9" not in failed["a@example.com"] and "xe9" not in failed["a@example.com"]
    )


def test_non_ascii_password_is_refused_without_showing_it(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv(config.LOGIN_ENV, "비밀번호1")
    with pytest.raises(NotifyError) as caught:
        config.read_password(tmp_path)
    assert "비밀번호1" not in str(caught.value) and "쓸 수 없는 글자" in str(
        caught.value
    )


def test_password_file_with_bom_is_read(tmp_path: Path) -> None:
    (tmp_path / config.LOGIN_FILE).write_bytes(b"\xef\xbb\xbfabc123\r\n")
    if os.name == "posix":
        (tmp_path / config.LOGIN_FILE).chmod(0o600)
    assert config.read_password(tmp_path) == "abc123"


def test_broken_password_file_does_not_show_bytes(tmp_path: Path) -> None:
    (tmp_path / config.LOGIN_FILE).write_bytes(b"ab\xffcd\n")
    if os.name == "posix":
        (tmp_path / config.LOGIN_FILE).chmod(0o600)
    with pytest.raises(NotifyError) as caught:
        config.read_password(tmp_path)
    assert "xff" not in str(caught.value) and "UTF-8" in str(caught.value)


def test_notepad_name_is_explained(tmp_path: Path) -> None:
    (tmp_path / f"{config.LOGIN_FILE}.txt").write_text("abc\n", encoding="utf-8")
    with pytest.raises(NotifyError, match="이름을 smtp.secret로"):
        config.read_password(tmp_path)


@pytest.mark.parametrize("key", ["password", "Password", "pass", "secret"])
def test_password_in_settings_is_refused(tmp_path: Path, key: str) -> None:
    smtp_folder(tmp_path, "a@example.com")
    path = tmp_path / config.CONFIG
    text = path.read_text(encoding="utf-8").replace(
        "[sender]\n", f'[sender]\n{key} = "x"\n'
    )
    path.write_text(text, encoding="utf-8")
    with pytest.raises(NotifyError, match="smtp.secret"):
        config.load(tmp_path)


def test_setup_keeps_server_unless_asked(tmp_path: Path) -> None:
    data = ["--data", str(tmp_path)]
    base = ["notify", "setup", "--from", "alert@example.com"]
    assert main([*base, "--smtp", "mail.example.com", "--port", "25", *data]) == 0
    assert main([*base, "--allow", "example.org", *data]) == 0
    assert config.load(tmp_path).server == Server(
        "mail.example.com", 25, "starttls", "alert@example.com"
    )
    assert main([*base, "--no-smtp", *data]) == 0
    assert config.load(tmp_path).server is None


def test_company_certificate_file_is_used(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    with pytest.raises(NotifyError, match="인증서"):
        config.check_server("mail.example.com", None, "starttls", "a", "ca.pem")
    certificate = tmp_path / "company-ca.pem"
    certificate.write_text("x", encoding="utf-8")
    server = config.check_server(
        "mail.example.com", None, "starttls", "a", str(certificate)
    )
    seen: list[Any] = []
    original = ssl.create_default_context

    def create(**options: Any) -> ssl.SSLContext:
        seen.append(options.get("cafile"))
        return original()

    monkeypatch.setattr(module.ssl, "create_default_context", create)
    SmtpSender(server, SECRET, sleep=WAITS.append).send(messages("a@example.com"))
    assert seen == [str(certificate)]
    config.setup(tmp_path, "alert@example.com", [], server)
    assert config.load(tmp_path).server == server


def test_probe_checks_sender_address() -> None:
    found = probe(SERVER, SECRET, "alert@example.com")
    assert found.sender_accepted
    assert names()[-3:] == ["mail", "rset", "quit"]
    Fake.sender_reply = (553, b"sender not owned by user")
    with pytest.raises(NotifyError, match="553"):
        probe(SERVER, SECRET, "other@example.com")


def test_saved_mail_is_not_called_sent(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    config.setup(tmp_path, "alert@example.com", [])
    config.add(tmp_path, "a@example.com")
    node = Finding("Node.js", "1.0", "CVE-2026-0001", Verdict.AFFECTED, "이유", ())

    def scan_all(fetcher: Any, loaded: Any, **_: Any) -> list[Checked]:
        return [
            Checked(item.name, Result(item.inventory, [node], Coverage(), [], 1, 1, 90))
            for item in loaded
        ]

    monkeypatch.setattr(cli, "scan_all", scan_all)
    main(
        ["--inventory", str(WINDOWS), "--data", str(tmp_path), "--notify", "--no-open"]
    )
    out = capsys.readouterr().out
    assert "저장함 (보내지 않음)" in out and "알림을 보냄" not in out


# 예시 파일


EXAMPLES = Path(__file__).resolve().parents[2] / "shared/examples"


def test_example_settings_work_when_copied(tmp_path: Path) -> None:
    shutil.copy(EXAMPLES / "notify.example.toml", tmp_path / config.CONFIG)
    settings = config.load(tmp_path)
    assert settings.method == "smtp" and settings.server is not None
    assert settings.server.host == "mail.example.com" and settings.server.port == 25
    assert settings.recipients == ("you@example.com",)


def test_example_password_is_refused_until_changed(tmp_path: Path) -> None:
    shutil.copy(EXAMPLES / "smtp.secret.example", tmp_path / config.LOGIN_FILE)
    if os.name == "posix":
        (tmp_path / config.LOGIN_FILE).chmod(0o600)
    with pytest.raises(NotifyError, match="예시 값"):
        config.read_password(tmp_path)


def load_checker() -> Any:
    sys.path.insert(0, str(EXAMPLES.parents[1] / "scripts"))
    import check_private  # noqa: PLC0415

    return check_private


def test_examples_hold_only_example_values() -> None:
    checker = load_checker()
    for name in checker.EXAMPLES:
        body = (EXAMPLES.parents[1] / name).read_bytes()
        assert checker.example_problem(name, body) == "", name


@pytest.mark.parametrize(
    ("before", "after"),
    [
        ('host = "mail.example.com"', 'host = "mail.company.co.kr"'),
        ('user = "alert@example.com"', 'user = "kim@company.co.kr"'),
        ('addresses = ["you@example.com"]', 'addresses = ["you@evil-example.com"]'),
        ("[recipients]", 'password = "x"\n[recipients]'),
        ('# cafile = "C', 'cafile = "C'),
    ],
)
def test_real_values_in_settings_example_are_caught(before: str, after: str) -> None:
    checker = load_checker()
    text = (EXAMPLES / "notify.example.toml").read_text(encoding="utf-8")
    assert before in text
    changed = text.replace(before, after, 1).encode()
    assert checker.example_problem(checker.EXAMPLE_SETTINGS, changed)


@pytest.mark.parametrize(
    "body",
    [b"Real-pass-1\n# x\n", b"CHANGE-ME\nsecond-line\n", b"", b"\xff\n"],
)
def test_real_value_in_password_example_is_caught(body: bytes) -> None:
    checker = load_checker()
    assert checker.example_problem(checker.EXAMPLE_LOGIN, body)


def test_generated_settings_cannot_be_an_example(tmp_path: Path) -> None:
    checker = load_checker()
    config.setup(tmp_path, "alert@example.com", [], SERVER)
    body = (tmp_path / config.CONFIG).read_bytes()
    assert "실제 설정" in checker.example_problem(checker.EXAMPLE_SETTINGS, body)


# 실제 통신으로 확인: 암호화를 지원하지 않는 서버에는 비밀번호를 보내지 않는다.


class PlainServer(socketserver.StreamRequestHandler):
    """STARTTLS를 알리지 않는 SMTP 서버."""

    received: list[bytes] = []

    def handle(self) -> None:
        self.wfile.write(b"220 plain.example ESMTP\r\n")
        for line in self.rfile:
            PlainServer.received.append(line)
            word = line.split(b" ")[0].strip().upper()
            if word in {b"EHLO", b"HELO"}:
                self.wfile.write(b"250-plain.example\r\n250 AUTH PLAIN LOGIN\r\n")
            elif word == b"QUIT":
                self.wfile.write(b"221 bye\r\n")
                return
            else:
                self.wfile.write(b"502 no\r\n")


def test_real_plain_server_gets_no_password(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.undo()  # 진짜 smtplib을 쓴다.
    PlainServer.received = []
    with socketserver.ThreadingTCPServer(("127.0.0.1", 0), PlainServer) as server:
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        port = server.server_address[1]
        target = Server("127.0.0.1", port, "starttls", "alert@example.com")
        failed = SmtpSender(target, SECRET, sleep=WAITS.append).send(
            messages("a@example.com")
        )
        with pytest.raises(NotifyError, match="STARTTLS"):
            connect(target)
        server.shutdown()
    assert "STARTTLS" in failed["a@example.com"]
    sent = b"".join(PlainServer.received)
    assert b"AUTH" not in sent and SECRET.encode() not in sent

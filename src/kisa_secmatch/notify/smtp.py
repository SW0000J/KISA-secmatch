"""메일 서버(SMTP)로 알림을 보낸다.

암호화 연결만 쓴다. 서버 인증서가 맞지 않거나, STARTTLS를 지원하지 않으면 로그인하지
않고 멈춘다. 비밀번호가 암호화되지 않은 채 사내망에 흐르지 않게 한다.
"""

import smtplib
import ssl
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from email.message import EmailMessage
from typing import Any

from kisa_secmatch.notify.config import NotifyError, Server

_TIMEOUT = 30
_MAX_REASON = 200
_ACCEPTED = 250
_TEMPORARY, _PERMANENT = 400, 500
# 일시적인 실패를 다시 보내기 전에 기다리는 시간(초). 처음까지 모두 세 번 보낸다.
RETRY_DELAYS = (10, 60)


@dataclass
class Probe:
    """비밀번호 없이 메일 서버에 연결해 알아낸 것."""

    tls: str = ""
    certificate: str = ""
    logins: list[str] = field(default_factory=list)
    logged_in: bool = False
    # 보내는 주소(MAIL FROM)를 서버가 받는지
    sender_accepted: bool = False


class TemporaryError(NotifyError):
    """잠시 뒤 다시 하면 될 수 있는 실패(연결 끊김, 시간 초과, 서버의 4xx 응답)."""


class SmtpSender:
    """메일 여러 개를 한 번의 연결로 보낸다.

    일시적인 실패는 같은 실행 안에서 몇 번 더 보낸다. 비밀번호 오류나 없는 주소처럼
    다시 해도 안 되는 실패는 바로 멈춘다. 그래도 보내지 못한 메일은 알림 기록을
    바꾸지 않으므로 다음 실행에 다시 보낸다.
    """

    def __init__(
        self,
        server: Server,
        password: str,
        *,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        """``server``에 ``password``로 로그인해 보낸다."""
        self._server = server
        self._password = password
        self._sleep = sleep

    def send(self, messages: Sequence[EmailMessage]) -> dict[str, str]:
        """보내지 못한 받는 주소와 이유를 돌려준다."""
        pending = list(messages)
        failed: dict[str, str] = {}
        tries = 0
        while pending:
            tries += 1
            result, temporary = self._send_once(pending)
            for message in pending:
                address = str(message["To"])
                if address in result:
                    failed[address] = result[address]
                else:
                    failed.pop(address, None)
            pending = [m for m in pending if str(m["To"]) in temporary]
            if pending and tries > len(RETRY_DELAYS):
                for message in pending:
                    address = str(message["To"])
                    failed[address] += f" ({tries}번 시도)"
                break
            if pending:
                self._sleep(RETRY_DELAYS[tries - 1])
        return failed

    def _send_once(
        self, messages: Sequence[EmailMessage]
    ) -> tuple[dict[str, str], set[str]]:
        """한 번 연결해 보낸다. 보내지 못한 주소의 이유와, 그중 일시적인 것을 돌려준다."""
        addresses = [str(message["To"]) for message in messages]
        try:
            client = connect(self._server)
        except NotifyError as error:
            return _all(addresses, error)
        failed: dict[str, str] = {}
        temporary: set[str] = set()
        try:
            try:
                _login(client, self._server.user, self._password)
            except NotifyError as error:
                return _all(addresses, error)
            for number, message in enumerate(messages):
                address = addresses[number]
                try:
                    refused = client.send_message(message)
                except smtplib.SMTPServerDisconnected as error:
                    _fail_rest(failed, temporary, addresses[number:], error)
                    break
                except smtplib.SMTPException as error:
                    # SMTPException도 OSError의 하위라 연결 오류보다 먼저 잡는다.
                    failed[address] = f"메일 서버가 받지 않음: {_reason(error)}"
                    if _is_temporary(error):
                        temporary.add(address)
                    continue
                except OSError as error:
                    _fail_rest(failed, temporary, addresses[number:], error)
                    break
                if refused:
                    failed[address] = f"메일 서버가 받지 않음: {_reason(refused)}"
                    if all(_temporary_code(code) for code, _ in refused.values()):
                        temporary.add(address)
        finally:
            _quit(client)
        return failed, temporary


def _all(
    addresses: Sequence[str], error: NotifyError
) -> tuple[dict[str, str], set[str]]:
    """모든 주소가 같은 이유로 실패했다."""
    failed = dict.fromkeys(addresses, str(error))
    return failed, set(addresses) if isinstance(error, TemporaryError) else set()


def _temporary_code(code: int) -> bool:
    return _TEMPORARY <= code < _PERMANENT


def _is_temporary(error: BaseException) -> bool:
    """다시 하면 될 수 있는 실패인지 본다. 인증서 문제는 설정 문제라 다시 하지 않는다."""
    if isinstance(error, ssl.SSLError):
        return False
    if isinstance(error, smtplib.SMTPServerDisconnected):
        return True
    if isinstance(error, smtplib.SMTPRecipientsRefused):
        codes = [code for code, _ in error.recipients.values()]
        return bool(codes) and all(_temporary_code(code) for code in codes)
    if isinstance(error, smtplib.SMTPResponseException):
        return _temporary_code(error.smtp_code)
    if isinstance(error, smtplib.SMTPException):
        return False
    return isinstance(error, OSError)


def _failure(message: str, error: BaseException) -> NotifyError:
    kind = TemporaryError if _is_temporary(error) else NotifyError
    return kind(f"{message}: {_reason(error)}")


def _login(client: smtplib.SMTP, user: str, password: str) -> None:
    """로그인한다. 실패해도 오류 문구에 비밀번호가 들어가지 않게 한다."""
    try:
        client.login(user, password)
    except (UnicodeError, ValueError):
        # 인코딩 오류 문구에는 비밀번호의 글자와 위치가 들어 있다.
        raise NotifyError(
            "메일 서버에 로그인하지 못함: 계정이나 비밀번호에 보낼 수 없는 글자가 있음"
        ) from None
    except (smtplib.SMTPException, OSError) as error:
        raise _failure("메일 서버에 로그인하지 못함", error) from error


def _quit(client: smtplib.SMTP) -> None:
    """연결을 끝낸다. QUIT에 이상한 응답이 와도 보낸 결과를 버리지 않는다."""
    try:
        client.quit()
    except (smtplib.SMTPException, OSError):
        _close(client)


def _fail_rest(
    failed: dict[str, str],
    temporary: set[str],
    rest: Sequence[str],
    error: Exception,
) -> None:
    """연결이 끊기면 남은 메일도 보내지 못한다. 다시 연결하면 보낼 수 있다."""
    reason = f"메일 서버와 연결이 끊김: {_reason(error)}"
    for address in rest:
        failed[address] = reason
        temporary.add(address)


def connect(server: Server) -> smtplib.SMTP:
    """암호화 연결을 만든다. 로그인은 하지 않는다.

    Raises:
        NotifyError: 연결하지 못했거나 암호화할 수 없을 때.
    """
    # 사내 인증 기관을 더할 수는 있어도 검증을 끄지는 않는다.
    context = ssl.create_default_context(cafile=server.cafile or None)
    try:
        if server.security == "ssl":
            client: smtplib.SMTP = smtplib.SMTP_SSL(
                server.host, server.port, timeout=_TIMEOUT, context=context
            )
            client.ehlo()
            return client
        client = smtplib.SMTP(server.host, server.port, timeout=_TIMEOUT)
    except (smtplib.SMTPException, OSError) as error:
        raise _failure("메일 서버에 연결하지 못함", error) from error
    try:
        client.ehlo()
        if not client.has_extn("starttls"):
            raise NotifyError(
                "메일 서버가 암호화 연결(STARTTLS)을 지원하지 않아 보내지 않음"
            )
        client.starttls(context=context)
        client.ehlo()
    except NotifyError:
        _close(client)
        raise
    except (smtplib.SMTPException, OSError) as error:
        _close(client)
        raise _failure("메일 서버와 암호화 연결을 하지 못함", error) from error
    return client


def probe(server: Server, password: str | None = None, sender: str = "") -> Probe:
    """메일 서버에 연결해 암호화와 로그인 방식을 확인한다. 메일은 보내지 않는다.

    ``password``를 주면 로그인하고, 보내는 주소(``sender``)를 서버가 받는지까지
    확인한 뒤 되돌린다. 로그인 계정과 보내는 주소가 다르면 로그인은 되어도 메일은
    거부될 수 있다.
    """
    client = connect(server)
    found = Probe()
    try:
        sock = client.sock
        if isinstance(sock, ssl.SSLSocket):
            found.tls = sock.version() or ""
            found.certificate = _common_name(sock.getpeercert() or {})
        # "AUTH LOGIN"과 예전 형식 "AUTH=LOGIN"을 함께 알리는 서버가 있다.
        found.logins = sorted(
            set(str(client.esmtp_features.get("auth", "")).upper().split())
        )
        if password is not None:
            _login(client, server.user, password)
            found.logged_in = True
            if sender:
                try:
                    code, reply = client.mail(sender)
                    found.sender_accepted = code == _ACCEPTED
                    client.rset()
                except (smtplib.SMTPException, OSError) as error:
                    raise NotifyError(
                        f"보내는 주소를 확인하지 못함: {_reason(error)}"
                    ) from error
                if not found.sender_accepted:
                    detail = _reason(smtplib.SMTPResponseException(code, reply))
                    raise NotifyError(f"메일 서버가 보내는 주소를 받지 않음: {detail}")
    finally:
        _quit(client)
    return found


def _common_name(certificate: dict[str, Any]) -> str:
    """서버 인증서의 이름(CN)."""
    for group in certificate.get("subject", ()):
        for key, value in group:
            if key == "commonName":
                return str(value)
    return ""


def _close(client: smtplib.SMTP) -> None:
    try:
        client.close()
    except OSError:
        pass


def _reason(error: object) -> str:
    """서버 응답을 짧게 줄인다. 받는 쪽 서버의 응답이라 제어 문자를 지운다."""
    text = str(error)
    if isinstance(error, smtplib.SMTPResponseException):
        detail = error.smtp_error
        message = (
            detail.decode("utf-8", "replace") if isinstance(detail, bytes) else detail
        )
        text = f"{error.smtp_code} {message}"
    text = " ".join("".join(c if c.isprintable() else " " for c in text).split())
    return text[:_MAX_REASON] or type(error).__name__

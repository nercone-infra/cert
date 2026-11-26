"""The Conet certificate protocol.

The protocol runs over TLS (terminated by HAProxy in front of the CA) and
is deliberately not HTTP: one request and one response per connection.

    request  = "CONET-CERT/1" SP command [SP argument] [SP length] LF [body]
    response = "CONET-CERT/1" SP "OK" SP length LF body
             / "CONET-CERT/1" SP "ERROR" SP code SP message LF

Commands:

    CA                     the PEM certificate of the Conet CA
    SIGN <length>          sign the PEM certificate request in the body
    LETSENCRYPT <file>     a file of the Let's Encrypt certificate
                           (fullchain or privkey, client certificate required)

Only version 1 is accepted. A peer that sends any other version receives
an UNSUPPORTED_VERSION error, so a future version is never misread.
"""

from dataclasses import dataclass
from enum import Enum
from typing import BinaryIO, ClassVar, Optional


class ProtocolError(Exception):
    """Raised when a message does not follow the Conet certificate protocol."""


class VersionError(ProtocolError):
    """Raised when a message uses a protocol version other than 1."""


class Command(Enum):
    CA = "CA"
    SIGN = "SIGN"
    LETSENCRYPT = "LETSENCRYPT"


class LetsEncryptFile(Enum):
    FULLCHAIN = "fullchain"
    PRIVKEY = "privkey"

    @property
    def filename(self) -> str:
        return f"{self.value}.pem"


class ErrorCode(Enum):
    UNSUPPORTED_VERSION = "UNSUPPORTED_VERSION"
    BAD_REQUEST = "BAD_REQUEST"
    TOO_LARGE = "TOO_LARGE"
    FORBIDDEN = "FORBIDDEN"
    NOT_FOUND = "NOT_FOUND"
    UNAVAILABLE = "UNAVAILABLE"


class Frame:
    NAME: ClassVar[str] = "CONET-CERT/1"
    LINE_LIMIT: ClassVar[int] = 512

    @classmethod
    def line(cls, stream: BinaryIO) -> str:
        raw = stream.readline(cls.LINE_LIMIT + 1)
        if not raw.endswith(b"\n") or len(raw) > cls.LINE_LIMIT:
            raise ProtocolError("missing or overlong line")
        try:
            line = raw[:-1].decode("ascii")
        except UnicodeDecodeError:
            raise ProtocolError("line is not ASCII") from None
        version, _, rest = line.partition(" ")
        if version != cls.NAME:
            raise VersionError(f"unsupported version {version!r}")
        return rest

    @staticmethod
    def length(text: str, limit: int) -> int:
        if not text.isdigit() or len(text) > 9:
            raise ProtocolError(f"invalid length {text!r}")
        value = int(text)
        if value > limit:
            raise ProtocolError(f"length {value} exceeds {limit}")
        return value

    @staticmethod
    def body(stream: BinaryIO, length: int) -> bytes:
        body = stream.read(length)
        if len(body) != length:
            raise ProtocolError("truncated body")
        return body


@dataclass(frozen=True)
class Request:
    command: Command
    argument: Optional[str] = None
    body: bytes = b""

    BODY_LIMIT: ClassVar[int] = 16384

    @classmethod
    def read(cls, stream: BinaryIO) -> "Request":
        fields = Frame.line(stream).split(" ")
        try:
            command = Command(fields[0])
        except ValueError:
            raise ProtocolError(f"unknown command {fields[0]!r}") from None
        if command is Command.CA and len(fields) == 1:
            return cls(command)
        if command is Command.SIGN and len(fields) == 2:
            return cls(command, body=Frame.body(stream, Frame.length(fields[1], cls.BODY_LIMIT)))
        if command is Command.LETSENCRYPT and len(fields) == 2:
            try:
                return cls(command, LetsEncryptFile(fields[1]).value)
            except ValueError:
                raise ProtocolError(f"unknown file {fields[1]!r}") from None
        raise ProtocolError(f"invalid arguments for {command.value}")

    def encode(self) -> bytes:
        fields = [Frame.NAME, self.command.value]
        if self.argument is not None:
            fields.append(self.argument)
        if self.command is Command.SIGN:
            fields.append(str(len(self.body)))
        return " ".join(fields).encode("ascii") + b"\n" + self.body


@dataclass(frozen=True)
class Response:
    body: bytes = b""
    error: Optional[ErrorCode] = None
    message: str = ""

    BODY_LIMIT: ClassVar[int] = 1048576

    @classmethod
    def ok(cls, body: bytes) -> "Response":
        return cls(body)

    @classmethod
    def failure(cls, error: ErrorCode, message: str) -> "Response":
        return cls(error=error, message=message)

    @classmethod
    def read(cls, stream: BinaryIO) -> "Response":
        status, _, rest = Frame.line(stream).partition(" ")
        if status == "OK":
            return cls.ok(Frame.body(stream, Frame.length(rest, cls.BODY_LIMIT)))
        if status == "ERROR":
            code, _, message = rest.partition(" ")
            try:
                return cls.failure(ErrorCode(code), message)
            except ValueError:
                raise ProtocolError(f"unknown error code {code!r}") from None
        raise ProtocolError(f"unknown status {status!r}")

    def encode(self) -> bytes:
        if self.error is None:
            return f"{Frame.NAME} OK {len(self.body)}\n".encode("ascii") + self.body
        message = "".join(character if " " <= character <= "~" else "?" for character in self.message)
        return f"{Frame.NAME} ERROR {self.error.value} {message}\n".encode("ascii")

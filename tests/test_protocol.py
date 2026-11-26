"""The Conet certificate protocol (see the module documentation of conet_cert.protocol)."""

import io

import pytest

from conet_cert.protocol import Command, ErrorCode, ProtocolError, Request, Response, VersionError


def parse(data: bytes) -> Request:
    return Request.read(io.BytesIO(data))


def test_ca():
    assert parse(b"CONET-CERT/1 CA\n") == Request(Command.CA)


def test_sign_reads_exactly_the_body():
    stream = io.BytesIO(b"CONET-CERT/1 SIGN 5\nhellotrailing")
    assert Request.read(stream) == Request(Command.SIGN, body=b"hello")
    assert stream.read() == b"trailing"


@pytest.mark.parametrize("file", ["fullchain", "privkey"])
def test_letsencrypt(file):
    assert parse(f"CONET-CERT/1 LETSENCRYPT {file}\n".encode()) == Request(Command.LETSENCRYPT, file)


@pytest.mark.parametrize("request_", [Request(Command.CA), Request(Command.SIGN, body=b"pem"), Request(Command.LETSENCRYPT, "privkey")])
def test_request_round_trip(request_):
    assert parse(request_.encode()) == request_


@pytest.mark.parametrize("data", [b"CONET-CERT/2 CA\n", b"CONET-CERT/1.1 CA\n", b"conet-cert/1 CA\n", b"GET / HTTP/1.1\r\n", b"CA\n"])
def test_other_versions_are_rejected(data):
    with pytest.raises(VersionError):
        parse(data)


@pytest.mark.parametrize("data", [
    b"",
    b"CONET-CERT/1 CA",
    b"CONET-CERT/1 CA extra\n",
    b"CONET-CERT/1 ca\n",
    b"CONET-CERT/1 SIGN\n",
    b"CONET-CERT/1 SIGN -1\n",
    b"CONET-CERT/1 SIGN 1e3\n",
    b"CONET-CERT/1 SIGN 10\nshort",
    b"CONET-CERT/1 SIGN 16385\n" + b"x" * 16385,
    b"CONET-CERT/1 LETSENCRYPT\n",
    b"CONET-CERT/1 LETSENCRYPT cert\n",
    b"CONET-CERT/1 LETSENCRYPT ../privkey\n",
    b"CONET-CERT/1 UNKNOWN\n",
    b"CONET-CERT/1 CA\xff\n",
    b"CONET-CERT/1 " + b"A" * 600 + b"\n",
])
def test_invalid_requests_are_rejected(data):
    with pytest.raises(ProtocolError):
        parse(data)


def test_ok_response_round_trip():
    response = Response.ok(b"-----BEGIN CERTIFICATE-----\n")
    assert Response.read(io.BytesIO(response.encode())) == response


@pytest.mark.parametrize("code", list(ErrorCode))
def test_error_response_round_trip(code):
    response = Response.failure(code, "not allowed")
    assert Response.read(io.BytesIO(response.encode())) == response


def test_error_message_is_one_ascii_line():
    encoded = Response.failure(ErrorCode.BAD_REQUEST, "line\nbreak é").encode()
    assert encoded.count(b"\n") == 1
    assert encoded.endswith(b"\n")
    encoded.decode("ascii")


@pytest.mark.parametrize("data", [b"CONET-CERT/2 OK 0\n", b"CONET-CERT/1 MAYBE\n", b"CONET-CERT/1 ERROR NOPE x\n", b"CONET-CERT/1 OK 5\nabc"])
def test_invalid_responses_are_rejected(data):
    with pytest.raises(ProtocolError):
        Response.read(io.BytesIO(data))

"""Strict compact JWS credentials for the gateway trust boundary."""

import argparse
import base64
import binascii
import json
import os
import re
from dataclasses import dataclass, field
from hmac import compare_digest
from time import time

from cf_v2.hash_provider import HashProvider

MAX_LIFETIME = 300
COOKIE = "__Host-cf-gateway"
SCOPES = frozenset({"read", "operate"})
IDENTIFIER = re.compile(r"[A-Za-z0-9_.-]{1,64}")
SEGMENT = re.compile(r"[A-Za-z0-9_-]+")
HEADER = {"alg": "HS512", "typ": "JWT"}


class CredentialError(ValueError):
    def __init__(self, reason="gw_auth_invalid"):
        super().__init__(reason)


def encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def decode(segment: str) -> bytes:
    if not SEGMENT.fullmatch(segment):
        raise CredentialError()
    try:
        result = base64.b64decode(segment + "=" * (-len(segment) % 4), altchars=b"-_", validate=True)
    except (ValueError, binascii.Error):
        raise CredentialError() from None
    if encode(result) != segment:
        raise CredentialError()
    return result


def unique_object(items):
    result = dict(items)
    if len(result) != len(items):
        raise CredentialError()
    return result


@dataclass(frozen=True)
class SigningKey:
    kid: str
    secret: bytes = field(repr=False)
    starts: int
    ends: int

    def __post_init__(self):
        if not IDENTIFIER.fullmatch(self.kid) or not 64 <= len(self.secret) <= 128 or not 0 <= self.starts < self.ends:
            raise ValueError("Invalid gateway signing key configuration")


@dataclass(frozen=True)
class Identity:
    subject: str
    scopes: frozenset[str]
    deadline: int


@dataclass(frozen=True)
class Credentials:
    issuer: str
    audience: str
    active: SigningKey
    previous: SigningKey | None = None

    def __post_init__(self):
        if not IDENTIFIER.fullmatch(self.issuer) or not IDENTIFIER.fullmatch(self.audience):
            raise ValueError("Invalid gateway issuer or audience")
        if self.previous and (
            self.previous.kid == self.active.kid or compare_digest(self.previous.secret, self.active.secret)
            or not self.previous.starts < self.active.starts < self.previous.ends <= self.active.starts + MAX_LIFETIME
        ):
            raise ValueError("Invalid gateway key rotation overlap")

    @classmethod
    def from_environment(cls, env=None):
        env = os.environ if env is None else env

        def read_key(label, required):
            fields = [env.get(f"CF_GATEWAY_{label}_{suffix}") for suffix in ("KID", "SECRET", "START", "END")]
            if not required and all(value is None for value in fields):
                return None
            if not all(fields) or not all(re.fullmatch(r"[0-9]{1,12}", value) for value in fields[2:]):
                raise ValueError("Incomplete gateway signing key configuration")
            return SigningKey(fields[0], decode(fields[1]), int(fields[2]), int(fields[3]))

        configured = cls(env.get("CF_GATEWAY_ISSUER", ""), env.get("CF_GATEWAY_AUDIENCE", ""),
                         read_key("ACTIVE", True), read_key("PREVIOUS", False))
        if not configured.active.starts <= int(time()) < configured.active.ends:
            raise ValueError("Gateway active signing key is outside its validity window")
        return configured

    def verify(self, token, now=None):
        now = time() if now is None else now
        if type(token) is not str or not 1 <= len(token) <= 2048 or token.count(".") != 2:
            raise CredentialError()
        head, body, signature = token.split(".")
        try:
            header = json.loads(decode(head).decode("utf-8"), object_pairs_hook=unique_object)
            if type(header) is not dict or header.keys() != {*HEADER, "kid"} or any(
                header[name] != value for name, value in HEADER.items()
            ):
                raise CredentialError()
            key = next((item for item in (self.active, self.previous) if item and item.kid == header["kid"]), None)
            if key is None:
                raise CredentialError()
            actual = decode(signature)
            signed = f"{head}.{body}".encode("ascii")
            if len(actual) != 64 or not compare_digest(HashProvider.gateway_mac(key.secret, signed), actual):
                raise CredentialError()
            claims = json.loads(decode(body).decode("utf-8"), object_pairs_hook=unique_object)
        except (ValueError, RecursionError):
            raise CredentialError() from None
        if type(claims) is not dict or claims.keys() != {"iss", "aud", "sub", "scope", "iat", "exp"}:
            raise CredentialError()
        subject, scopes, issued, expiry = (claims[name] for name in ("sub", "scope", "iat", "exp"))
        if (claims["iss"] != self.issuer or claims["aud"] != self.audience or type(subject) is not str
                or not IDENTIFIER.fullmatch(subject) or type(scopes) is not list or not 1 <= len(scopes) <= 2
                or any(type(scope) is not str or scope not in SCOPES for scope in scopes)
                or len(set(scopes)) != len(scopes) or type(issued) is not int or type(expiry) is not int
                or not 0 < expiry - issued <= MAX_LIFETIME or issued > now + 5
                or not key.starts <= issued < key.ends or now < key.starts):
            raise CredentialError()
        deadline = min(expiry, key.ends)
        if now >= deadline:
            raise CredentialError("gw_auth_expired")
        return Identity(subject, frozenset(scopes), deadline)

    def issue(self, subject, scopes, ttl=MAX_LIFETIME, now=None):
        issued = int(time()) if now is None else now
        expiry = min(issued + ttl, self.active.ends)
        claims = {"iss": self.issuer, "aud": self.audience, "sub": subject, "scope": list(scopes),
                  "iat": issued, "exp": expiry}
        header = HEADER | {"kid": self.active.kid}
        signed = ".".join(encode(json.dumps(value, separators=(",", ":")).encode()) for value in (header, claims))
        token = f"{signed}.{encode(HashProvider.gateway_mac(self.active.secret, signed.encode('ascii')))}"
        self.verify(token, issued)
        return token


def main():
    parser = argparse.ArgumentParser(description="Issue a gateway token on a trusted operator host")
    parser.add_argument("subject")
    parser.add_argument("scopes", nargs="+", choices=sorted(SCOPES))
    parser.add_argument("--ttl", type=int, default=MAX_LIFETIME, choices=range(1, MAX_LIFETIME + 1), metavar="SECONDS")
    args = parser.parse_args()
    try:
        print(Credentials.from_environment().issue(args.subject, args.scopes, args.ttl))
    except ValueError:
        parser.exit(2, "Invalid gateway issuer configuration or token inputs\n")


if __name__ == "__main__":
    main()

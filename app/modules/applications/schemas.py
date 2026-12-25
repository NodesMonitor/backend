import ipaddress
import re
from typing import Annotated, Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, SecretStr, model_validator

Port = Annotated[int, Field(ge=1, le=65535, strict=True)]
Domain = re.compile(r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}")


class Input(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)


class Settings(Input):
    panel_ip: str
    api_port: Port = 2222
    tcp: list[Port] = Field(default=[443], min_length=1, max_length=32)
    udp: list[Port] = Field(default=[], max_length=32)
    http: bool = True
    ipv6: bool = False
    restrict_userns: bool = False
    site: bool = False
    transport: Literal["reality", "tls"] = "reality"
    email: str = Field(default="", max_length=200)
    cloudflare: bool = False
    acme: Literal["auto", "dns-01", "http-01"] = "auto"

    @model_validator(mode="after")
    def check(self):
        ip = ipaddress.IPv4Address(self.panel_ip)
        if (
            ip.is_loopback
            or ip.is_unspecified
            or ip.is_multicast
            or ip.is_reserved
            or int(ip) < 2**24
        ):
            raise ValueError("Invalid address")
        if self.email and not re.fullmatch(
            r"[a-zA-Z0-9._+%-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,63}", self.email
        ):
            raise ValueError("Invalid contact")
        if self.site and (not self.email or not self.http or 443 not in self.tcp):
            raise ValueError("Site requires HTTP, HTTPS and contact")
        if self.acme == "dns-01" and not self.cloudflare:
            raise ValueError("DNS-01 requires Cloudflare")
        if not self.site and self.acme != "auto":
            raise ValueError("Certificate requires site")
        if self.cloudflare and not self.site:
            raise ValueError("Cloudflare requires site")
        tcp = self.tcp + [self.api_port] + ([80] if self.http else [])
        if self.site:
            tcp.append(8443 if self.transport == "reality" else 8080)
        if len(tcp) != len(set(tcp)) or len(self.udp) != len(set(self.udp)):
            raise ValueError("Port collision")
        return self


class Defaults(Input):
    settings: Settings
    token: SecretStr | None = None
    clear_token: bool = False


class Plan(Input):
    settings: Settings
    retry_of: UUID | None = Field(default=None, strict=False)
    domain: str = Field(default="", max_length=253)

    @model_validator(mode="after")
    def check(self):
        if (self.settings.site and not Domain.fullmatch(self.domain)) or (
            not self.settings.site and self.domain
        ):
            raise ValueError("Invalid domain")
        return self


class Install(Input):
    check_id: UUID = Field(strict=False)
    confirmed: bool

    @model_validator(mode="after")
    def confirm_install(self):
        if not self.confirmed:
            raise ValueError("Confirmation required")
        return self

    secret: SecretStr
    token: SecretStr | None = None

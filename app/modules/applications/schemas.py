import ipaddress
import re
from typing import Annotated, Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, SecretStr, field_validator, model_validator

Port = Annotated[int, Field(ge=1, le=65535, strict=True)]
Domain = re.compile(r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}")


class Input(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)


def validate_address(value):
    ip = ipaddress.IPv4Address(value)
    if ip.is_loopback or ip.is_unspecified or ip.is_multicast or ip.is_reserved or int(ip) < 2**24:
        raise ValueError("Invalid address")


def validate_website(self):
    if self.email and not re.fullmatch(
        r"[a-zA-Z0-9._+%-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,63}", self.email
    ):
        raise ValueError("Invalid contact")
    if self.site and (not self.email):
        raise ValueError("Site requires contact")
    if self.acme == "dns-01" and not self.cloudflare:
        raise ValueError("DNS-01 requires Cloudflare")
    if not self.site and self.acme != "auto":
        raise ValueError("Certificate requires site")
    if self.cloudflare and not self.site:
        raise ValueError("Cloudflare requires site")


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
        validate_address(self.panel_ip)
        validate_website(self)
        if self.site and (not self.http or 443 not in self.tcp):
            raise ValueError("Site requires HTTP and HTTPS")
        tcp = self.tcp + [self.api_port] + ([80] if self.http else [])
        if self.site:
            tcp.append(8443 if self.transport == "reality" else 8080)
        if len(tcp) != len(set(tcp)) or len(self.udp) != len(set(self.udp)):
            raise ValueError("Port collision")
        return self


class Defaults(Input):
    settings: Settings
    base_domain: str | None = None
    token: SecretStr | None = None
    clear_token: bool = False

    @field_validator("base_domain")
    @classmethod
    def validate_base_domain(cls, value):
        if value is None:
            return None
        name = value.strip().lower().removesuffix(".")
        # Reserve a 15-character label and the separating dot.
        if value.strip() and (len(name) > 237 or not Domain.fullmatch(name)):
            raise ValueError("Invalid base domain")
        return name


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


class Confirmation(Input):
    check_id: UUID = Field(strict=False)
    confirmed: bool

    @model_validator(mode="after")
    def confirm_install(self):
        if not self.confirmed:
            raise ValueError("Confirmation required")
        return self


class Install(Confirmation):
    secret: SecretStr
    token: SecretStr | None = None


class HostConfirmation(Confirmation):
    token: SecretStr | None = None


class BlocklistCheck(Input):
    """Only the fixed legacy Remnanode table is in scope."""


class BlocklistRemoval(Confirmation):
    """A distinct confirmation prevents applying other host plans."""


class AccessProfile(Input):
    panel_ip: str | None = None
    api_port: Port | None = None

    @model_validator(mode="after")
    def validate_access(self):
        if self.panel_ip is not None:
            validate_address(self.panel_ip)
        if not self.panel_ip and self.api_port is None:
            raise ValueError("Choose address or port")
        if self.api_port is not None and self.api_port < 1024:
            raise ValueError("Choose an unprivileged API port")
        return self


class WebsiteProfile(Input):
    site: bool
    domain: str = Field(default="", max_length=253)
    transport: Literal["reality", "tls"] = "reality"
    email: str = Field(default="", max_length=200)
    cloudflare: bool = False
    acme: Literal["auto", "dns-01", "http-01"] = "auto"

    @model_validator(mode="after")
    def validate_site(self):
        validate_website(self)
        if (self.site and not Domain.fullmatch(self.domain)) or (not self.site and self.domain):
            raise ValueError("Invalid domain")
        return self


class HostProfile(Input):
    groups: list[
        Literal[
            "transport",
            "buffers",
            "conntrack",
            "routing",
            "limits",
            "kernel",
            "apparmor",
            "clock",
            "docker",
            "logs",
            "ufw",
        ]
    ] = Field(max_length=11)
    ipv6: Literal["keep", "enable", "disable"] = "keep"
    ipv6_ports: bool = False
    tcp: list[Port] = Field(default=[80, 443], max_length=32)
    udp: list[Port] = Field(default=[], max_length=32)

    @model_validator(mode="after")
    def validate_profile(self):
        if not self.groups and self.ipv6 == "keep":
            raise ValueError("Empty profile")
        if self.ipv6_ports and ("ufw" not in self.groups or self.ipv6 == "disable"):
            raise ValueError("IPv6 ports require UFW and IPv6")
        for values in (self.groups, self.tcp, self.udp):
            if len(values) != len(set(values)):
                raise ValueError("Duplicate option")
        return self

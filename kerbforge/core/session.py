from __future__ import annotations
from dataclasses import dataclass
from ldap3 import Server, Connection, NONE
from ldap3.core.exceptions import LDAPException
from .config import AppConfig
from .target import Target
from .exceptions import ProtocolError

@dataclass
class LDAPSession:
    target: Target
    connection: Connection

    @classmethod
    def connect(cls, config: AppConfig) -> "LDAPSession":
        target = Target.from_config(config.target)
        server = Server(target.host, port=target.port, use_ssl=target.use_ssl,
                        connect_timeout=config.target.connect_timeout, get_info=NONE)
        password = config.password()
        if config.authentication.mode == "simple":
            if not config.authentication.username or password is None:
                raise ProtocolError(
                    f"Set authentication.username and environment variable "
                    f"{config.authentication.password_env}, or use anonymous mode."
                )
            conn = Connection(server, user=config.authentication.username,
                              password=password, auto_bind=False,
                              receive_timeout=config.target.receive_timeout,
                              raise_exceptions=True)
        else:
            conn = Connection(server, auto_bind=False,
                              receive_timeout=config.target.receive_timeout,
                              raise_exceptions=True)
        try:
            conn.open()
            conn.bind()
        except LDAPException as exc:
            try:
                conn.unbind()
            except Exception:
                pass
            raise ProtocolError(f"LDAP connection/bind failed: {exc}") from exc
        return cls(target, conn)

    def close(self) -> None:
        if self.connection.bound:
            self.connection.unbind()

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()

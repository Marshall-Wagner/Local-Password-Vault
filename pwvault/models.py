"""Data model for vault items."""

from __future__ import annotations

import time
import uuid
from dataclasses import asdict, dataclass, field, fields

ITEM_TYPES = ("login", "note", "card", "identity", "alias", "other")
ITEM_TYPE_LABELS = {
    "login": "Login",
    "note": "Secure note",
    "card": "Credit card",
    "identity": "Identity",
    "alias": "Email alias",
    "other": "Other",
}
MAX_PASSWORD_HISTORY = 10


@dataclass
class CustomField:
    name: str
    value: str
    hidden: bool = False

    @classmethod
    def from_dict(cls, data: dict) -> "CustomField":
        return cls(
            name=str(data.get("name", "")),
            value=str(data.get("value", "")),
            hidden=bool(data.get("hidden", False)),
        )


@dataclass
class Entry:
    title: str
    username: str = ""
    email: str = ""
    password: str = ""
    urls: list[str] = field(default_factory=list)
    notes: str = ""
    totp: str = ""
    folder: str = ""
    item_type: str = "login"
    custom_fields: list[CustomField] = field(default_factory=list)
    password_history: list[dict] = field(default_factory=list)
    source: str = ""
    created: float = field(default_factory=time.time)
    modified: float = field(default_factory=time.time)
    id: str = field(default_factory=lambda: uuid.uuid4().hex)

    # ------------------------------------------------------------------ helpers
    @property
    def login_name(self) -> str:
        """What you type in the 'username' box: the username, else the email."""
        return self.username or self.email

    @property
    def primary_url(self) -> str:
        return self.urls[0] if self.urls else ""

    def set_password(self, new_password: str) -> None:
        """Change the password, remembering the previous one in the history."""
        if new_password == self.password:
            return
        if self.password:
            self.password_history.insert(0, {"password": self.password, "retired": time.time()})
            del self.password_history[MAX_PASSWORD_HISTORY:]
        self.password = new_password

    def touch(self) -> None:
        self.modified = time.time()

    def matches(self, query: str) -> bool:
        """Case-insensitive search across the non-secret fields."""
        if not query:
            return True
        haystack = " ".join(
            [self.title, self.username, self.email, self.folder, self.notes, *self.urls]
        ).lower()
        return all(word in haystack for word in query.lower().split())

    def fingerprint(self) -> tuple:
        """Identity used to detect duplicates when importing."""
        url = self.primary_url.strip().lower().rstrip("/")
        return (
            self.item_type,
            self.title.strip().lower(),
            self.login_name.strip().lower(),
            self.password,
            url,
            self.notes.strip() if not self.password else "",
        )

    # ------------------------------------------------------------ serialization
    def to_dict(self) -> dict:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict) -> "Entry":
        known = {f.name for f in fields(cls)}
        values = {k: v for k, v in data.items() if k in known}
        values["custom_fields"] = [
            CustomField.from_dict(cf) for cf in data.get("custom_fields", []) if isinstance(cf, dict)
        ]
        values["urls"] = [str(u) for u in data.get("urls", []) if u]
        if values.get("item_type") not in ITEM_TYPES:
            values["item_type"] = "other"
        return cls(**values)

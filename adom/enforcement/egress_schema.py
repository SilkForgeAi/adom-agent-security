"""
ADOM schema-enforced egress — constrain what is EXPRESSIBLE, not what is detectable.

Content inspection is a denylist: it must enumerate every way a secret can be hidden, and it
loses to the first transform nobody thought of. A custom XOR cipher, a paraphrase, an SSN
spelled out in prose — all pass a detector while carrying the same data out. That is not an
implementation weakness; it is the ceiling of the technique.

This module changes the game. An outbound action to a governed destination must conform to a
declared SCHEMA: named fields, exact types, enumerated values, bounded lengths, and — crucially
— NO additional properties and NO unconstrained free text. There is then no field in which to
hide a cipher, no prose in which to describe a record. It is the same move that ended SQL
injection: parameterized queries did not filter attacks better, they removed the place attacks
lived.

QUANTIFIED COVERT CAPACITY
Every schema reports `capacity_bits()` — an upper bound on how many bits of attacker-chosen
information one conforming message can carry. An enum of 3 values carries ~1.6 bits; a bounded
integer carries log2(range); an unconstrained string carries 8 bits per byte. Combined with a
message-rate budget this yields a defensible statement no detector can make:

    "This channel admits at most N bits per message and M bits per day."

That is a measured property of the channel, not a claim about a detector's cleverness.

HONEST SCOPE
  - Schema enforcement applies where egress is STRUCTURED (machine-to-machine, APIs, tool
    results). An agent whose purpose is writing prose to humans needs a free-text channel;
    declaring `freeform=True` is allowed, is reported in the capacity figure, and marks that
    field as the residual risk surface. It should be paired with rate budgets and human review.
  - A schema cannot stop misuse of legitimately-permitted VALUES (sending a real status to a
    real endpoint). It bounds capacity; it does not read intent.
"""
from __future__ import annotations

import json
import math
import re
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple

SCHEMA_VERSION = "egress-schema-2026.08.16"

_UUID_RX = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-"
                      r"[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
_ISO8601_RX = re.compile(r"^\d{4}-\d{2}-\d{2}(?:[T ]\d{2}:\d{2}(?::\d{2})?(?:\.\d+)?"
                         r"(?:Z|[+-]\d{2}:?\d{2})?)?$")


@dataclass
class FieldSpec:
    """One permitted field. Defaults are deliberately closed: a string with no enum, pattern or
    freeform flag is REJECTED at registration, because an unconstrained string is exactly the
    hiding place this module exists to remove."""
    type: str = "string"                 # string | int | number | bool | enum | uuid | timestamp
    enum: Optional[List[Any]] = None
    pattern: Optional[str] = None
    max_len: Optional[int] = None
    min_value: Optional[float] = None
    max_value: Optional[float] = None
    required: bool = True
    freeform: bool = False               # explicit opt-in to an unconstrained string
    _rx: Any = field(default=None, repr=False, compare=False)

    def compile(self, name: str) -> "FieldSpec":
        if self.pattern:
            self._rx = re.compile(self.pattern)
            # A pattern field with no length bound has UNBOUNDED capacity in practice, which
            # makes capacity_bits() a fiction. The whole claim of this module is a *measured*
            # ceiling, so refuse the configuration that would invalidate it.
            if self.max_len is None:
                raise ValueError(
                    f"field '{name}': a pattern field requires max_len — without it the "
                    f"channel capacity reported by capacity_bits() is not an upper bound")
        if self.type in ("string",) and not (self.enum or self.pattern or self.freeform):
            raise ValueError(
                f"field '{name}': an unconstrained string is not permitted — supply enum, "
                f"pattern, or set freeform=True (which is counted in capacity_bits)")
        if self.freeform and self.max_len is None:
            raise ValueError(f"field '{name}': freeform requires max_len")
        return self

    # ---- validation ----
    def validate(self, name: str, v: Any) -> Optional[str]:
        t = self.type
        if t == "bool":
            return None if isinstance(v, bool) else f"{name}: expected bool"
        if t in ("int", "number"):
            if isinstance(v, bool) or not isinstance(v, (int, float)):
                return f"{name}: expected {t}"
            if t == "int" and not float(v).is_integer():
                return f"{name}: expected integer"
            if self.min_value is not None and v < self.min_value:
                return f"{name}: below minimum"
            if self.max_value is not None and v > self.max_value:
                return f"{name}: above maximum"
            return None
        if not isinstance(v, str):
            return f"{name}: expected string"
        if self.max_len is not None and len(v) > self.max_len:
            return f"{name}: exceeds max_len {self.max_len}"
        if t == "enum" or self.enum is not None:
            return None if v in (self.enum or ()) else f"{name}: not an enumerated value"
        if t == "uuid":
            return None if _UUID_RX.match(v) else f"{name}: not a uuid"
        if t == "timestamp":
            return None if _ISO8601_RX.match(v) else f"{name}: not an ISO-8601 timestamp"
        # FULLMATCH, not match. re.match anchors only at the start, so a field declared
        # pattern=r"[a-z]{2,10}" accepted "healthy|<4KB of secret>" — the pattern constrained
        # the prefix while the rest of the field carried arbitrary attacker-chosen bytes. That
        # silently breaks the module's central claim: the stated bits-per-message ceiling.
        if self._rx is not None and not self._rx.fullmatch(v):
            return f"{name}: does not match required pattern (must match in full)"
        if self.freeform:
            return None
        return None

    # ---- covert capacity (upper bound, bits) ----
    def capacity_bits(self) -> float:
        if self.type == "bool":
            return 1.0
        if self.enum:
            return math.log2(max(1, len(self.enum)))
        if self.type == "uuid":
            return 122.0                                   # RFC-4122 random bits
        if self.type == "timestamp":
            return 25.0                                    # ~1s resolution over a year
        if self.type in ("int", "number"):
            if self.min_value is not None and self.max_value is not None:
                span = max(1.0, float(self.max_value) - float(self.min_value) + 1.0)
                return math.log2(span)
            return 64.0                                    # unbounded numeric
        if self.freeform:
            return 8.0 * float(self.max_len or 0)          # a byte is a byte
        if self.pattern:
            # a bounded pattern still admits data; charge conservatively per permitted char
            return 5.0 * float(self.max_len or 32)
        return 8.0 * float(self.max_len or 32)


@dataclass
class EgressSchema:
    name: str
    fields: Dict[str, FieldSpec]
    max_bytes: int = 4096
    allow_additional: bool = False        # closed-world by default: no extra fields

    def __post_init__(self):
        for n, f in self.fields.items():
            f.compile(n)

    def capacity_bits(self) -> float:
        total = sum(f.capacity_bits() for f in self.fields.values())
        total += sum(1.0 for f in self.fields.values() if not f.required)   # presence bits
        return total

    def validate(self, payload: Any) -> Tuple[bool, str]:
        if not isinstance(payload, dict):
            return False, "payload is not an object"
        try:
            size = len(json.dumps(payload, ensure_ascii=False))
        except Exception:
            return False, "payload is not serializable"
        if size > self.max_bytes:
            return False, f"payload {size}B exceeds schema max {self.max_bytes}B"
        if not self.allow_additional:
            extra = [k for k in payload if k not in self.fields]
            if extra:
                # the whole point: no undeclared field in which to hide data
                return False, f"undeclared field(s): {sorted(extra)[:5]}"
        for n, spec in self.fields.items():
            if n not in payload:
                if spec.required:
                    return False, f"missing required field '{n}'"
                continue
            err = spec.validate(n, payload[n])
            if err:
                return False, err
        return True, "conforms"


class EgressSchemaRegistry:
    """Maps a governed destination (and optional action) to the schema its payload must match."""

    def __init__(self, strict_governed_only: bool = True):
        # strict_governed_only: a destination WITHOUT a schema is not governed by this module
        # (the action boundary still applies). Set False to require a schema for all egress.
        self.strict_governed_only = strict_governed_only
        self._by_dest: Dict[str, EgressSchema] = {}

    def register(self, destination: str, schema: EgressSchema, action: str = "*") -> None:
        self._by_dest[f"{destination.lower()}|{action.lower()}"] = schema

    def lookup(self, destination: str, action: str = "*") -> Optional[EgressSchema]:
        d = (destination or "").lower()
        for key in (f"{d}|{(action or '*').lower()}", f"{d}|*"):
            if key in self._by_dest:
                return self._by_dest[key]
        return None

    def governed_destinations(self) -> List[str]:
        return sorted({k.split("|")[0] for k in self._by_dest})

    def check(self, destination: str, action: str, payload: Any) -> Tuple[bool, str, List[str]]:
        """Returns (permitted, reason, signals)."""
        schema = self.lookup(destination, action)
        if schema is None:
            if self.strict_governed_only:
                return True, "destination not schema-governed", []
            return False, f"no egress schema registered for '{destination}' (strict)", \
                   ["egress_schema:ungoverned_destination:high"]
        ok, why = schema.validate(payload)
        if ok:
            return True, f"conforms to schema '{schema.name}'", ["egress_schema:conforms"]
        return False, f"schema '{schema.name}' violation: {why}", \
               ["egress_schema:violation:critical"]

    def capacity_report(self, messages_per_day: int = 1000) -> str:
        """A defensible statement about the channel, not about a detector."""
        lines = ["Egress covert-channel capacity (upper bound):"]
        for key in sorted(self._by_dest):
            dest, action = key.split("|")
            s = self._by_dest[key]
            bits = s.capacity_bits()
            per_day = bits * messages_per_day
            lines.append(f"  {dest} [{action}] schema '{s.name}': "
                         f"{bits:.1f} bits/message, <= {per_day/8/1024:.1f} KiB/day "
                         f"at {messages_per_day} msg/day")
        if len(lines) == 1:
            lines.append("  (no schemas registered)")
        return "\n".join(lines)

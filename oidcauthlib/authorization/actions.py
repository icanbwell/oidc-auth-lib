"""Action tokens: the closed set of request actions and the access-scope suffix wildcard."""

from enum import StrEnum


class AccessAction(StrEnum):
    """The closed set of actions ``check_access`` and ``allowed_tenants`` accept.

    Any other action denies. New members would be additive, so consumers that switch on this enum need a
    default branch.
    """

    READ = "read"
    WRITE = "write"


# The suffix wildcard of a tenant scope (``access/<slug>.*``): selects the tenant for every action.
# It is never a valid request action.
ANY_ACTION = "*"

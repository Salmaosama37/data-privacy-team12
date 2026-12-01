"""Role-based access control. Checked on the SERVER for every API call
(the UI hiding a button is only cosmetic)."""
from functools import wraps

from flask import g, jsonify

ANALYST = {"data.prepare", "attack.run", "release.candidate_download", "release.view",
           "release.download"}
PERMISSIONS = {
    # data steward / data protection officer: owns the data and the releases
    "steward": ANALYST | {"release.publish", "release.withdraw", "incident.manage",
                          "users.manage", "audit.view", "data.view_internal"},
    # privacy analyst: runs the attacks and anonymisation, cannot publish
    "analyst": set(ANALYST),
    # external researcher: may only download the currently published release
    "researcher": {"release.view", "release.download"},
}
ROLES = list(PERMISSIONS)


def has(role, perm):
    return perm in PERMISSIONS.get(role, set())


def requires(perm):
    def deco(fn):
        @wraps(fn)
        def wrapper(*a, **kw):
            user = getattr(g, "user", None)
            if user is None:
                return jsonify(error="Login required."), 401
            if not has(user["role"], perm):
                g.audit("access.denied", outcome="denied", detail={"permission": perm})
                return jsonify(error="Forbidden: role '%s' lacks permission '%s'."
                               % (user["role"], perm)), 403
            return fn(*a, **kw)
        return wrapper
    return deco

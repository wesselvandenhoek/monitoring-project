import hashlib
import hmac
import json

AGENT_SECRET_KEY = b"SuperGeheimeSleutelVoorSprint6_2026!"


def hash_password(password: str) -> str:
    """
    >>> hash_password("welkom").startswith("vaste_project_salt_99:")
    True
    """
    salt = "vaste_project_salt_99"
    hashed = hashlib.sha256((salt + password).encode("utf-8")).hexdigest()
    return f"{salt}:{hashed}"


def verify_password(stored_password: str, provided_password: str) -> bool:
    """
    >>> verify_password(hash_password("welkom"), "welkom")
    True
    >>> verify_password(hash_password("welkom"), "fout")
    False
    """
    return hmac.compare_digest(stored_password, hash_password(provided_password))


def generate_signature(payload: dict) -> str:
    """
    >>> len(generate_signature({"agent_id": "test"})) == 64
    True
    """
    canonical_data = json.dumps(payload, sort_keys=True).encode("utf-8")
    return hmac.new(AGENT_SECRET_KEY, canonical_data, hashlib.sha256).hexdigest()


def verify_signature(payload: dict, received_signature: str) -> bool:
    """
    >>> d = {"agent_id": "test"}
    >>> verify_signature(d, generate_signature(d))
    True
    >>> verify_signature(d, "ongeldig")
    False
    """
    if not received_signature:
        return False
    expected_signature = generate_signature(payload)
    return hmac.compare_digest(expected_signature, received_signature)

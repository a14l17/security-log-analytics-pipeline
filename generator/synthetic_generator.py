"""
Synthetic security event generator.

Produces a realistic mix of benign traffic plus deliberately injected attack
patterns so the detection layer has something to detect:

  - Brute force:      one source IP hammering login attempts against one
                       or many usernames in a short window
  - Port scan:        one source IP sweeping many destination ports on a
                       target in a short window
  - Impossible travel: the same username logging in successfully from two
                       geographically distant countries within minutes

Run standalone to print NDJSON to stdout, or import `generate_event_stream`
to drive the Kafka producer.

Can run as a standalone
"""
import random
import time
from typing import Iterator, Union

from event_schemas import AuthEvent, AuthResult, NetworkEvent, NetworkAction

USERNAMES = ["ckan", "admin", "svc_backup", "jwood", "root", "alin", "analyst01"]
COUNTRIES = ["US", "GB", "DE", "AU", "SG", "BR", "IN"]
USER_AGENTS = ["OpenSSH_8.9", "libssh2/1.10", "PuTTY/0.78", "OpenSSH_9.3"]
##private network identifier
INTERNAL_HOSTS = [f"10.0.1.{i}" for i in range(10, 40)]

def _random_ip() -> str:
    return f"{random.randint(1,223)}.{random.randint(0,255)}.{random.randint(0,255)}.{random.randint(1,254)}"

## arbitary choice of success rate being 85%
def benign_auth_event() -> AuthEvent:
    return AuthEvent.new(
        source_ip=_random_ip(),
        username=random.choice(USERNAMES),
        result=random.choices([AuthResult.SUCCESS, AuthResult.FAILURE], weights=[0.85, 0.15])[0],
        country=random.choice(COUNTRIES),
        user_agent=random.choice(USER_AGENTS),
    )


def benign_network_event() -> NetworkEvent:
    return NetworkEvent.new(
        source_ip=_random_ip(),
        dest_ip=random.choice(INTERNAL_HOSTS),
        dest_port=random.choice([443, 80, 22, 5432, 3306]),
        protocol="tcp",
        action=NetworkAction.ALLOW,
        bytes_transferred=random.randint(200, 50_000),
    )


def brute_force_burst(target_user: str = None) -> Iterator[AuthEvent]:
    """One attacker IP, many failed logins in quick succession."""
    attacker_ip = _random_ip()
    target_user = target_user or random.choice(USERNAMES)
    for _ in range(random.randint(15, 30)):
        yield AuthEvent.new(
            source_ip=attacker_ip,
            username=target_user,
            result=AuthResult.FAILURE,
            country=random.choice(COUNTRIES),
            user_agent="libssh2/1.10",
        )


def port_scan_burst() -> Iterator[NetworkEvent]:
    """One attacker IP sweeping many ports on one target host."""
    attacker_ip = _random_ip()
    target_host = random.choice(INTERNAL_HOSTS)
    ports = random.sample(range(1, 65535), k=random.randint(20, 50))
    for port in ports:
        yield NetworkEvent.new(
            source_ip=attacker_ip,
            dest_ip=target_host,
            dest_port=port,
            protocol="tcp",
            action=NetworkAction.DENY,
            bytes_transferred=random.randint(40, 200),
        )


def impossible_travel_pair() -> Iterator[AuthEvent]:
    """Same user, successful logins from two distant countries within minutes."""
    user = random.choice(USERNAMES)
    country_a, country_b = random.sample(COUNTRIES, 2)
    yield AuthEvent.new(_random_ip(), user, AuthResult.SUCCESS, country_a, random.choice(USER_AGENTS))
    yield AuthEvent.new(_random_ip(), user, AuthResult.SUCCESS, country_b, random.choice(USER_AGENTS))


def generate_event_stream(
    attack_probability: float = 0.03,
) -> Iterator[Union[AuthEvent, NetworkEvent]]:
    """
    Infinite generator of events, mostly benign with occasional injected
    attack bursts. `attack_probability` controls how often an attack
    scenario fires per benign-event tick.
    """
    while True:
        roll = random.random()
        if roll < attack_probability * 0.4:
            yield from brute_force_burst()
        elif roll < attack_probability * 0.8:
            yield from port_scan_burst()
        elif roll < attack_probability:
            yield from impossible_travel_pair()
        else:
            yield benign_auth_event() if random.random() < 0.5 else benign_network_event()


if __name__ == "__main__":
    import json
    for event in generate_event_stream():
        print(json.dumps(event.to_dict()))
        time.sleep(0.05)

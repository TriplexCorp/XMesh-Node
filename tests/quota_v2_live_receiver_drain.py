#!/usr/bin/env python3
"""CI-only receiver evidence during a live MAIN + CDN fence. Never settle bytes."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
import hashlib
import json
import os
from pathlib import Path
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import uuid

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "experiments/xray-dataplane-fence"))
import test_xray_patched_fence as lab

LOCAL = "127.0.0.1"
ALIASES = (lab.EMAIL_A, lab.EMAIL_A_CDN)
TAGS = ("vless-share", "vless-cdn")
LIMIT = 8 * 1024 * 1024


def configs(port):
    # Allocate distinct ports before either process starts.
    ports = set()
    while len(ports) < 6:
        ports.add(lab.reserve_port())
    api, main, cdn, *socks = sorted(ports)
    a, b = str(uuid.uuid4()), str(uuid.uuid4())
    server = {
        "api": {"tag": "xmesh_stats_api", "services": ["StatsService"]}, "stats": {},
        "policy": {"levels": {"0": {"statsUserUplink": True, "statsUserDownlink": True}}},
        "inbounds": [{"listen": LOCAL, "port": api, "protocol": "dokodemo-door",
                      "tag": "xmesh_stats_in", "settings": {"address": LOCAL, "port": api, "network": "tcp"}}],
        "outbounds": [{"protocol": "freedom", "tag": "direct", "settings": {"finalRules": [
            {"action": "allow", "network": "tcp", "ip": [LOCAL + "/32"], "port": str(port)}]}}],
        "routing": {"rules": [{"type": "field", "inboundTag": ["xmesh_stats_in"], "outboundTag": "xmesh_stats_api"}]},
    }
    for i, listen in enumerate((main, cdn)):
        clients = [{"id": a, "email": ALIASES[i], "level": 0}]
        if i == 0:
            clients.append({"id": b, "email": lab.EMAIL_B, "level": 0})
        server["inbounds"].append({"tag": TAGS[i], "listen": LOCAL, "port": listen,
                                   "protocol": "vless", "settings": {"decryption": "none", "clients": clients}})
    client = {"inbounds": [], "outbounds": [], "routing": {"rules": []}}
    for i, (listen, remote, user) in enumerate(zip(socks, (main, cdn, main), (a, a, b))):
        incoming, outgoing = f"socks-{i}", f"route-{i}"
        client["inbounds"].append({"tag": incoming, "listen": LOCAL, "port": listen,
                                   "protocol": "socks", "settings": {"auth": "noauth", "udp": False}})
        client["outbounds"].append({"tag": outgoing, "protocol": "vless", "settings": {"vnext": [
            {"address": LOCAL, "port": remote, "users": [{"id": user, "encryption": "none"}]}]}})
        client["routing"]["rules"].append({"type": "field", "inboundTag": [incoming], "outboundTag": outgoing})
    return server, client, api, socks


def stop(process):
    if process.poll() is None:
        process.terminate()
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=5)


def read_exact(sock, count):
    data = bytearray()
    while len(data) < count:
        block = sock.recv(count - len(data))
        assert block, "premature EOF"
        data.extend(block)
    return bytes(data)


def probe(local, peer):
    payload = os.urandom(128)
    local.sendall(payload)
    assert read_exact(peer, len(payload)) == payload
    peer.sendall(payload)
    assert read_exact(local, len(payload)) == payload


def send(sock, data, done):
    for pos in range(0, len(data), 8192):
        if done.wait(.004):
            return
        try:
            sock.sendall(data[pos:pos + 8192])
        except (BrokenPipeError, ConnectionResetError):
            return
    raise AssertionError("traffic budget exhausted before fence")


def receive(sock, data, ready):
    # Count only actual bytes read, including any queued before close.
    total = 0
    while True:
        try:
            chunk = sock.recv(16384)
        except ConnectionResetError:
            break
        if not chunk:
            break
        assert chunk == data[total:total + len(chunk)], "corrupt or reordered prefix"
        total += len(chunk)
        if total >= 32768:
            ready.set()
    return total


def interrupted_prefix(local_port, listener, direction, consumed):
    # A transport can accept the full write even if the application stops
    # consuming bytes. Keep this stream separate from the live fence probes.
    port = listener.getsockname()[1]
    with lab.raw_connect_socks(local_port, port, LOCAL) as local:
        # Force the SOCKS route to connect before testing the reverse path.
        local.sendall(b"X")
        with listener.accept()[0] as peer:
            peer.settimeout(5)
            assert read_exact(peer, 1) == b"X"
            tx, rx = (local, peer) if direction == "uplink" else (peer, local)
            payload = os.urandom(4096)
            tx.sendall(payload)
            assert read_exact(rx, consumed) == payload[:consumed]
            unread = payload[consumed:]
            deadline = time.monotonic() + 5
            while True:
                queued = rx.recv(len(unread), socket.MSG_PEEK)
                assert queued and unread.startswith(queued)
                if queued == unread:
                    break
                assert time.monotonic() < deadline, "tail never reached receiver"
                time.sleep(.005)
            # Linux abortive close discards the queued suffix. MSG_PEEK
            # observes it without moving the application read position.
            rx.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
            rx.close()
            try:
                assert tx.recv(1) == b"", "unexpected data after receiver reset"
            except ConnectionResetError:
                pass
            return len(unread)


def live_fence(control, revocation, root):
    # A previously started transport operation can hit the raw counter
    # after the fence. Recognize only the lab helper's exact HTTP rejection.
    reason = b"observed checkpoint rejected: unsafe Xray StatsService counter mutation or reset\n"
    try:
        return lab.request_fence(control, lab.EMAIL_A, revocation)
    except AssertionError as exc:
        response = exc.args[0] if exc.args else None
        if not isinstance(response, bytearray) or not response.startswith(b"HTTP/1.1 409 Conflict\r\n"):
            raise
        if response.partition(b"\r\n\r\n")[2] != reason:
            raise

    digest = hashlib.sha256(lab.EMAIL_A_USER_KEY.encode()).hexdigest()
    marker = root / f"taint-{digest}.json"
    journal = root / f"observed-{digest}.json"
    assert not journal.exists() and marker.stat().st_mode & 0o077 == 0
    original = marker.read_bytes()
    assert json.loads(original) == {"schemaVersion": 1, "canonicalUser": lab.EMAIL_A_USER_KEY}
    assert lab.request_fence(control, lab.EMAIL_A, revocation, expected_status=409) == reason
    assert not journal.exists() and marker.read_bytes() == original
    return None


def exercise(binary, root, stack, *, resets):
    listener = stack.enter_context(socket.socket())
    listener.bind((LOCAL, 0))
    listener.listen(4)
    listener.settimeout(8)
    port = listener.getsockname()[1]
    server, client, api, socks = configs(port)
    control = root / "drain.sock"
    processes = []
    for name, cfg in (("server", server), ("client", client)):
        path = root / (name + ".json")
        path.write_text(json.dumps(cfg))
        env = os.environ.copy()
        env.pop("XMESH_EXPERIMENTAL_DRAIN", None)
        if name == "server":
            env.update(XMESH_EXPERIMENTAL_DRAIN="1", XMESH_EXPERIMENTAL_SCOPED_INBOUNDS=",".join(TAGS),
                       XMESH_EXPERIMENTAL_DRAIN_SOCKET=str(control), XMESH_EXPERIMENTAL_OBSERVED_DIR=str(root))
        proc = subprocess.Popen([binary, "run", "-config", str(path)], env=env, stdout=subprocess.DEVNULL)
        stack.callback(stop, proc)
        processes.append(proc)
        if name == "server":
            lab.await_socket(control, proc)
            assert control.stat().st_mode & 0o077 == 0

    pairs = []
    for local_port in socks:
        local = stack.enter_context(lab.raw_connect_socks(local_port, port, LOCAL))
        local.sendall(b"X")
        peer = stack.enter_context(listener.accept()[0])
        peer.settimeout(8)
        assert read_exact(peer, 1) == b"X"
        probe(local, peer)
        pairs.append((local, peer))

    # For each direction independently prove the difference between
    # a transport precharge and a prefix consumed by the application.
    gaps = []
    for i, direction in enumerate(("uplink", "downlink")):
        gap = 0
        for consumed in ((0, 137) if resets else ()):
            before = lab.query_direction_counters(binary, api, ALIASES[i])
            dropped = interrupted_prefix(socks[i], listener, direction, consumed)
            after = lab.query_direction_counters(binary, api, ALIASES[i])
            expected = dict(before)
            expected["uplink"] += 1  # route marker
            expected[direction] += 4096
            assert after == expected, (direction, before, after, expected)
            assert dropped == 4096 - consumed
            gap += dropped
            probe(*pairs[2])
            print(f"NONFINAL reset {direction} precharged=4096 consumed={consumed} unread={dropped}")
        gaps.append(gap)

    # Concurrent writes in opposite directions for the same billing identity.
    # User B remains live across both the first fence and the replay.
    done = threading.Event()
    revocation = str(uuid.uuid4())
    with ThreadPoolExecutor(max_workers=4) as pool:
        flows = []
        try:
            for tx, rx in (pairs[0], pairs[1][::-1]):
                data = os.urandom(LIMIT)
                ready = threading.Event()
                flows.append((ready, pool.submit(send, tx, data, done), pool.submit(receive, rx, data, ready)))
            assert all(event.wait(5) for event, _, _ in flows)
            prior = [lab.query_direction_counters(binary, api, alias) for alias in ALIASES]
            assert all(not tx.done() and not rx.done() for _, tx, rx in flows)
            proof = live_fence(control, revocation, root)
        finally:
            done.set()
        for _, tx, _ in flows:
            tx.result(timeout=8)
        received = [rx.result(timeout=9) for _, _, rx in flows]

    if proof is None:
        probe(*pairs[2])
        assert all(p.poll() is None for p in processes)
        print("NONFINAL tainted meter rejected twice without checkpoint, second user isolated")
        return False

    assert proof["fenced"] and proof["drained"] and proof["active"] == 0
    assert proof["finalMeterVerified"] is False and proof["refundable"] is False
    cp = proof["observedCheckpoint"]
    # DispatchLink may use a reader for uplink. Downlink must always
    # pass the scoped writer. Check every reported alias and direction.
    outcomes = proof["writerOutcomes"]
    assert "writerOutcomes" not in cp
    assert lab.verify_live_runtime(cp, processes[0].pid)
    assert all(cp[k] == v for k, v in lab.test_lease_scope(lab.EMAIL_A, revocation).items())
    assert cp["finalMeterVerified"] is False and cp["refundableBytes"] == 0
    journal = root / ("observed-" + hashlib.sha256(lab.EMAIL_A_USER_KEY.encode()).hexdigest() + ".json")
    original = journal.read_bytes()
    assert json.loads(original) == cp
    rows = cp["inboundMeters"]
    assert sorted(row["email"] for row in rows) == sorted(ALIASES)
    for direction in ("uplinkBytes", "downlinkBytes"):
        assert sum(row[direction] for row in rows) == cp[direction]
    charges = {f"user>>>{row['email']}>>>traffic>>>{direction}": row[direction + "Bytes"]
               for row in rows for direction in ("uplink", "downlink")}
    assert outcomes.keys() <= charges.keys()
    for alias in ALIASES:
        assert f"user>>>{alias}>>>traffic>>>downlink" in outcomes
    for name, result in outcomes.items():
        assert result["invalid"] is False
        assert result["returnedBytes"] > 0 and result["uncertainBytes"] >= 0
        assert result["returnedBytes"] + result["uncertainBytes"] == charges[name], (name, result, charges)
    print("NONFINAL scoped writer outcomes reconciled", len(outcomes))
    for i, alias in enumerate(ALIASES):
        row = next(item for item in rows if item["email"] == alias)
        direction = ("uplink", "downlink")[i]
        charge = row[direction + "Bytes"]
        # The handshake sent one byte up, followed by a 128-byte echo in both directions.
        delivered = received[i] + (129 if i == 0 else 128)
        # Include the two partial streams but never count the peeked suffix.
        if resets:
            delivered += 137 + (2 if i == 0 else 0)
        assert 32768 <= received[i] <= LIMIT
        assert prior[i][direction] <= charge and delivered + gaps[i] <= charge, (alias, delivered, charge)
        print(f"NONFINAL {direction} received={delivered} charged={charge} gap={charge-delivered}")
    for _ in range(3):
        probe(*pairs[2])
        for row in rows:
            assert lab.query_direction_counters(binary, api, row["email"]) == {
                key: row[key + "Bytes"] for key in ("uplink", "downlink")}
    replay = lab.request_fence(control, lab.EMAIL_A, revocation)
    assert replay["writerOutcomes"] == outcomes
    assert replay["observedCheckpoint"] == cp and journal.read_bytes() == original
    assert replay["finalMeterVerified"] is False and replay["refundable"] is False
    probe(*pairs[2])
    assert all(p.poll() is None for p in processes)
    print("PASS: live two-alias drain, receiver prefixes, stable replay, second user isolated, no refund")
    return True


if __name__ == "__main__":
    if not (__debug__ and os.getenv("GITHUB_ACTIONS") == "true" and
            os.getenv("RUNNER_ENVIRONMENT") == "github-hosted" and
            os.getenv("XMESH_DISPOSABLE_XRAY_PATCH_EXPERIMENT") == "1"):
        raise SystemExit("disposable hosted run only")
    for resets in (False, True):
        # Rejection is never a successful meter sample. Require a complete
        # positive run in a fresh process and journal for each scenario.
        for attempt in range(3):
            with tempfile.TemporaryDirectory(prefix="xmesh-rx-") as directory, ExitStack() as stack:
                if exercise(sys.argv[1], Path(directory), stack, resets=resets):
                    break
        else:
            raise AssertionError(f"no stable live checkpoint (resets={resets})")

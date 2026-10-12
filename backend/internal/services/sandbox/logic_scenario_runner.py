"""Fixed AICR test harness. Runs only in a network-none disposable sandbox.

Profiles are operator-pinned test fixtures, not LLM code. No redirects, external
hosts, package installation, shell interpolation, or raw response logging.
"""
import concurrent.futures
import hashlib
import http.client
import json
import os
from pathlib import Path
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time


def matches(assertion, responses):
    index = assertion["response"]
    if index < 0 or index >= len(responses):
        raise ValueError("assertion response missing")
    value = responses[index]
    for key in assertion["field"].split("."):
        if not isinstance(value, dict) or key not in value:
            raise ValueError("assertion field missing")
        value = value[key]
    # Missing fields and transport failures are not invariant violations.
    return type(value) is type(assertion["equals"]) and value == assertion["equals"]


def evaluate(scenario, control, probe):
    control_ok = all(matches(a, control) for a in scenario["control_assertions"])
    preconditions = all(matches(a, probe) for a in scenario["preconditions"])
    failed = [i for i, a in enumerate(scenario["invariants"]) if not matches(a, probe)]
    defenses = scenario.get("defense_assertions", [])
    defense_ok = bool(defenses) and all(matches(a, probe) for a in defenses)
    outcome = "inconclusive"
    if control_ok and preconditions:
        if failed:
            outcome = "observed_violation"
        elif defense_ok:
            outcome = "protection_observed"
    return {
        "id": scenario["id"], "kind": scenario["kind"],
        "control_passed": control_ok, "preconditions_passed": preconditions,
        "violated_invariants": failed,
        "defense_assertions_passed": defense_ok,
        "defense_assertions_checked": len(defenses),
        "control_responses": len(control), "probe_responses": len(probe),
        "outcome": outcome,
    }


def request(profile, step):
    path = step["path"]
    if not path.startswith("/") or path.startswith("//") or "://" in path or "\n" in path or "\r" in path:
        raise ValueError("non-local request")
    headers = dict(profile.get("actors", {}).get(step.get("actor", ""), {}))
    body = None
    if "body" in step:
        body = json.dumps(step["body"]).encode()
        headers["Content-Type"] = "application/json"
    connection = http.client.HTTPConnection("127.0.0.1", profile["port"], timeout=8)
    try:
        connection.request(step["method"], path, body=body, headers=headers)
        response = connection.getresponse()
        raw = response.read(1048577)
        if len(raw) > 1048576:
            raise ValueError("response size limit")
        # Never follow redirects, even redirects to another loopback port.
        if 300 <= response.status < 400 or response.status >= 500:
            raise ValueError("redirect or server failure")
        try:
            data = json.loads(raw)
        except (ValueError, UnicodeError):
            data = None
        return {"status": response.status, "json": data, "body": raw.decode("utf-8", errors="strict")}
    finally:
        connection.close()


def execute_steps(profile, steps):
    responses = []
    for step in steps:
        for _ in range(max(1, step.get("repeat", 1))):
            parallel = max(1, step.get("parallel", 1))
            if parallel > 8:
                raise ValueError("concurrency limit")
            if parallel == 1:
                responses.append(request(profile, step))
            else:
                barrier = threading.Barrier(parallel, timeout=10)
                def invoke(_):
                    barrier.wait()
                    return request(profile, step)
                with concurrent.futures.ThreadPoolExecutor(max_workers=parallel) as pool:
                    responses.extend(pool.map(invoke, range(parallel)))
            if len(responses) > 64:
                raise ValueError("request limit")
    return responses


def safe_copy(workspace, destination):
    total = 0
    def ignore(directory, names):
        nonlocal total
        ignored = []
        for name in names:
            path = Path(directory) / name
            if name == ".git" or path.is_symlink():
                ignored.append(name)
            elif path.is_file():
                total += path.stat().st_size
                if total > 1024 * 1024 * 1024:
                    raise ValueError("fixture copy size limit")
        return ignored
    shutil.copytree(workspace, destination, ignore=ignore)


def verify_source_pins(profile, workspace):
    workspace = Path(workspace).resolve()
    pins = dict(profile.get("source_pins", {}))
    if profile["source_file"] in pins and pins[profile["source_file"]] != profile["source_sha256"]:
        raise ValueError("conflicting source pin")
    pins[profile["source_file"]] = profile["source_sha256"]
    for relative, digest in pins.items():
        source = (workspace / relative).resolve()
        if source == workspace or workspace not in source.parents or not source.is_file():
            raise ValueError("source outside workspace or missing")
        if hashlib.sha256(source.read_bytes()).hexdigest() != digest:
            raise ValueError("source hash mismatch")


def run_branch(profile, steps, workspace):
    # Each control/probe gets fresh filesystem/database fixtures and a fresh
    # server. No state, cookies or authentication leaks from the other branch.
    with tempfile.TemporaryDirectory(prefix="aicr-logic-") as temp:
        root = Path(temp) / "project"
        safe_copy(workspace, root)
        verify_source_pins(profile, root)
        env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": temp,
               "APP_ENV": "testing", "NODE_ENV": "test", "AICR_TEST_MODE": "1",
               "TMPDIR": temp, "NO_PROXY": "*", "no_proxy": "*"}
        if profile.get("reset"):
            subprocess.run(profile["reset"], cwd=root, env=env, check=True,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=30)
        # Fixtures may reset data, but may not replace the code under test with
        # a repaired implementation or a synthetic stub.
        verify_source_pins(profile, root)
        server = subprocess.Popen(profile["start"], cwd=root, env=env,
                                  stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                  start_new_session=True)
        try:
            deadline = time.monotonic() + 30
            while True:
                if server.poll() is not None:
                    raise ValueError("test server exited")
                try:
                    with socket.create_connection(("127.0.0.1", profile["port"]), timeout=0.5):
                        break
                except OSError:
                    if time.monotonic() >= deadline:
                        raise ValueError("test server startup timeout")
                    time.sleep(0.1)
            verify_source_pins(profile, root)
            responses = execute_steps(profile, steps)
            verify_source_pins(profile, root)
            return responses
        finally:
            # Kill the process group, including children started by frameworks.
            import signal
            try:
                os.killpg(server.pid, signal.SIGTERM)
                server.wait(timeout=3)
            except (ProcessLookupError, subprocess.TimeoutExpired):
                try:
                    os.killpg(server.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                server.wait(timeout=3)


def main(payload):
    # Prevent same-UID application processes from reading harness memory or
    # opening its stdout via /proc. Fail closed if this Linux protection is
    # unavailable; normal app stdout/stderr are separately sent to DEVNULL.
    import ctypes
    if ctypes.CDLL(None, use_errno=True).prctl(4, 0, 0, 0, 0) != 0:
        raise ValueError("harness process protection unavailable")
    profile = payload["profile"]
    workspace = Path("/workspace").resolve()
    verify_source_pins(profile, workspace)
    digest = profile["source_sha256"]
    result = {"version": 1, "nonce": payload["nonce"], "source_sha256": digest,
              "success": True, "observations": []}
    for scenario in profile["scenarios"]:
        try:
            control = run_branch(profile, scenario["control"], workspace)
            probe = run_branch(profile, scenario["probe"], workspace)
            observation = evaluate(scenario, control, probe)
        except Exception:
            # Do not log credentials, bodies, server messages or local env.
            result["success"] = False
            observation = {"id": scenario["id"], "kind": scenario["kind"],
                           "outcome": "inconclusive", "error": "fixture_execution_or_assertion_failed"}
        result["observations"].append(observation)
    return result


if __name__ == "__main__":
    try:
        print(json.dumps(main(json.loads(sys.argv[1])), separators=(",", ":")))
    except Exception:
        print(json.dumps({"version": 1, "success": False, "error": "fixture_setup_failed"}))
        sys.exit(1)

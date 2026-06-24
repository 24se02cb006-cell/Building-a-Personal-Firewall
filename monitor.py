import argparse
import json
import shutil
import subprocess
import time
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Iterable


@dataclass
class FirewallRules:
    allow_ips: set[str] = field(default_factory=set)
    block_ips: set[str] = field(default_factory=set)
    allow_ports: set[int] = field(default_factory=set)
    block_ports: set[int] = field(default_factory=set)
    allow_processes: set[str] = field(default_factory=set)
    block_processes: set[str] = field(default_factory=set)

    @classmethod
    def from_file(cls, path: Path) -> "FirewallRules":
        if not path.exists():
            return cls()

        data = json.loads(path.read_text())
        return cls(
            allow_ips=set(data.get("allow_ips", [])),
            block_ips=set(data.get("block_ips", [])),
            allow_ports={int(port) for port in data.get("allow_ports", [])},
            block_ports={int(port) for port in data.get("block_ports", [])},
            allow_processes={name.lower() for name in data.get("allow_processes", [])},
            block_processes={name.lower() for name in data.get("block_processes", [])},
        )


@dataclass
class ConnectionRecord:
    local_address: str
    remote_address: str
    status: str
    pid: int | None
    process_name: str


def split_endpoint(endpoint: str) -> tuple[str, int | None]:
    cleaned = endpoint.strip()
    if not cleaned or cleaned in {"*", "*:*"}:
        return cleaned, None

    if cleaned.startswith("[") and "]" in cleaned:
        host, _, port_text = cleaned.rpartition(":")
        host = host[1:-1]
    else:
        host, _, port_text = cleaned.rpartition(":")

    try:
        return host, int(port_text)
    except ValueError:
        return cleaned, None


def parse_lsof_name(name: str) -> tuple[str, str, str]:
    text = name.strip()
    status = "UNKNOWN"

    if text.endswith(")") and "(" in text:
        text, _, status_part = text.rpartition(" (")
        status = status_part[:-1]

    protocol, _, address_text = text.partition(" ")
    if "->" in address_text:
        local_text, _, remote_text = address_text.partition("->")
    else:
        local_text, remote_text = address_text, ""

    return local_text.strip(), remote_text.strip(), status or protocol


def run_lsof() -> str:
    lsof_path = shutil.which("lsof")
    if not lsof_path:
        raise RuntimeError("lsof is not available on this system")

    completed = subprocess.run(
        [lsof_path, "-nP", "-iTCP", "-iUDP", "-F", "pcn"],
        check=True,
        capture_output=True,
        text=True,
    )
    return completed.stdout


def collect_connections() -> list[ConnectionRecord]:
    output = run_lsof()
    records: list[ConnectionRecord] = []
    current_pid: int | None = None
    current_process = "unknown"

    for line in output.splitlines():
        if not line:
            continue

        field_type = line[0]
        payload = line[1:]

        if field_type == "p":
            try:
                current_pid = int(payload)
            except ValueError:
                current_pid = None
        elif field_type == "c":
            current_process = payload.lower()
        elif field_type == "n":
            local_text, remote_text, status = parse_lsof_name(payload)
            if remote_text:
                records.append(
                    ConnectionRecord(
                        local_address=local_text,
                        remote_address=remote_text,
                        status=status,
                        pid=current_pid,
                        process_name=current_process,
                    )
                )

    return records


def decision_for_connection(conn: ConnectionRecord, rules: FirewallRules) -> tuple[str, str]:
    remote_host, remote_port = split_endpoint(conn.remote_address)
    process_name = conn.process_name

    if remote_host and remote_host in rules.allow_ips:
        return "allow", f"remote IP {remote_host} is allow-listed"
    if remote_host and remote_host in rules.block_ips:
        return "block", f"remote IP {remote_host} is block-listed"

    if remote_port is not None and remote_port in rules.allow_ports:
        return "allow", f"remote port {remote_port} is allow-listed"
    if remote_port is not None and remote_port in rules.block_ports:
        return "block", f"remote port {remote_port} is block-listed"

    if process_name in rules.allow_processes:
        return "allow", f"process {process_name} is allow-listed"
    if process_name in rules.block_processes:
        return "block", f"process {process_name} is block-listed"

    return "allow", "no matching block rule"


def terminate_connection_owner(pid: int | None) -> str:
    if pid is None:
        return "no pid available"

    try:
        subprocess.run(["kill", "-TERM", str(pid)], check=True)
        return f"sent SIGTERM to pid {pid}"
    except subprocess.CalledProcessError as exc:
        return f"could not terminate pid {pid}: {exc}"


def iter_active_connections() -> Iterable:
    yield from collect_connections()


def print_snapshot(rules: FirewallRules, enforce: bool) -> None:
    active_connections = list(iter_active_connections())
    timestamp = datetime.now().isoformat(timespec="seconds")
    print(f"\n{timestamp} - active connections: {len(active_connections)}")

    for conn in active_connections:
        decision, reason = decision_for_connection(conn, rules)
        process_name = conn.process_name

        if decision == "block" and enforce:
            action = terminate_connection_owner(conn.pid)
        else:
            action = "monitor only"

        print(
            f"{decision.upper()} | local: {conn.local_address or '-'} | "
            f"remote: {conn.remote_address or '-'} | status: {conn.status} | "
            f"pid: {conn.pid} | process: {process_name} | reason: {reason} | action: {action}"
        )
        print("-" * 72)


def main() -> None:
    parser = argparse.ArgumentParser(description="Personal firewall monitor with simple allow/block rules.")
    parser.add_argument("--rules", default="rules.json", help="Path to the firewall rules file.")
    parser.add_argument("--interval", type=float, default=0.0, help="Refresh interval in seconds. 0 prints once and exits.")
    parser.add_argument("--enforce", action="store_true", help="Terminate the process owner when a block rule matches.")
    args = parser.parse_args()

    rules = FirewallRules.from_file(Path(args.rules))

    try:
        if args.interval <= 0:
            print_snapshot(rules, args.enforce)
            return

        while True:
            print_snapshot(rules, args.enforce)
            time.sleep(args.interval)
    except KeyboardInterrupt:
        print("\nStopped.")


if __name__ == "__main__":
    main()
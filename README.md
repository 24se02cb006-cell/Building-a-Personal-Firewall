# PersonalFirewall

A small Python personal firewall monitor that inspects active TCP/UDP internet connections and applies simple allow/block rules.

## What it does

- Lists active incoming and outgoing internet connections.
- Matches connections against IP, port, and process-name rules.
- Prints an allow or block decision for each connection.
- Optionally terminates the process that owns a blocked connection with `--enforce`.

## Setup

No third-party packages are required.

## Run

Print one snapshot:

```bash
python3 monitor.py
```

Refresh every 3 seconds:

```bash
python3 monitor.py --interval 3
```

Enforce block rules:

```bash
sudo python3 monitor.py --enforce
```

## Rules

Edit `rules.json` to add IPs, ports, or process names to the allow/block lists.

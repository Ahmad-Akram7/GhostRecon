# GhostRecon

GhostRecon is a small Python command-line wrapper for Nmap. It presents a menu of common host-discovery and network-scanning commands, runs the selected command, and saves the output.

Use it only on systems and networks you own or are explicitly authorised to assess. A menu-driven interface does not make a scan passive or harmless: scans can trigger monitoring alerts, affect fragile systems, or violate an organisation's rules.

## What is included

The repository contains two scripts:

| Script | Menu options | Output behaviour |
|---|---:|---|
| `GhostRecon.py` | 6 | Saves reports in a local `results/` directory |
| `nmapscanner.py` | 12 | Saves timestamped text reports in the current working directory |

The menus cover host discovery, TCP SYN and connect scans, UDP scans, service-version detection, OS detection, aggressive detection, traceroute, and common-port scanning. The exact Nmap arguments are defined in each script.

The project uses Python's standard library; Nmap itself is a separate system dependency.

## Requirements

- Python 3
- Nmap installed and available on your `PATH`
- Permission to scan the target
- Administrator/root privileges for some scan types, depending on the operating system and Nmap options

## Run

Clone the repository:

```bash
git clone https://github.com/Ahmad-Akram7/GhostRecon.git
cd GhostRecon
```

Run either interface:

```bash
python GhostRecon.py
```

Or:

```bash
python nmapscanner.py
```

Install Nmap separately if it is not already available:

- Debian/Ubuntu: `sudo apt install nmap`
- macOS with Homebrew: `brew install nmap`
- Windows: install Nmap from the [official download page](https://nmap.org/download.html). Run the Python scripts in an environment where the `nmap` executable is on `PATH`.

Some scan types may need elevated privileges. Only elevate the process when you understand why the selected scan requires it.

## Scan options

The advanced script offers the following choices:

| Option | Nmap arguments | Purpose |
|---|---|---|
| Ping | `-sn` | Host discovery without a port scan |
| SYN | `-sS` | TCP SYN scan |
| UDP | `-sU` | UDP port scan |
| Version | `-sV` | Service/version detection |
| OS | `-O` | OS fingerprinting |
| Aggressive | `-A` | Enables several detection and script features |
| Stealth label | `-sS -Pn` | SYN scan while skipping host discovery |
| Full TCP | `-sT` | TCP connect scan |
| Slow timing | `-sS -T2 -Pn` | Uses a slower timing template; it does not guarantee evasion |
| No ping | `-Pn` | Treats hosts as online and skips host discovery |
| Traceroute | `--traceroute` | Attempts to trace the route to the target |
| Top ports | `--top-ports 100` | Scans Nmap's 100 most common ports |

The basic script provides a smaller six-option menu. Review the script before running a scan if you need to know the exact command that will be executed.

## Input and output notes

The target prompt accepts validated IPv4 addresses and DNS-style domain names. It rejects out-of-range IPv4 octets and malformed DNS labels before invoking Nmap. IPv6 addresses and CIDR ranges are not currently accepted by the prompt.

The advanced script writes output files to the directory from which it is launched. The basic script creates and uses `results/`. Keep scan reports private: they can contain hostnames, addresses, open ports, service banners, and other network details.

## Known limitations

- The scripts are menu-driven wrappers, not a replacement for understanding Nmap or interpreting its results.
- Target validation covers IPv4 addresses and DNS-style domain syntax; it does not resolve DNS names or validate whether a target is reachable.
- Port input is passed to Nmap; the scripts do not provide a comprehensive port-expression validator.
- The scripts do not implement scan scheduling, structured JSON/CSV reports, authentication, or a graphical interface.
- No claim of IDS/IPS evasion, stealth, or safe operation on production systems is made.
- The repository has not been presented as an independently security-audited tool.

## Responsible use

Scan only assets for which you have explicit authorisation and an agreed scope. Confirm permitted targets, ports, timing, and testing windows before starting. Avoid aggressive or high-volume scans against production systems unless the system owner has approved them.

## Contributing

Bug reports and focused pull requests are welcome. Useful improvements include stronger target and port validation, consistent output paths, automated tests using mocked Nmap calls, and structured report export.

## License

This project is distributed under the MIT License. See [LICENSE](LICENSE).

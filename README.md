# ddos — Go stress tool

Single-file, stdlib-only DDoS / stress testing tool with five attack modes.

## Build

    go build -o ddos .
    # or
    make build

Requires Go 1.22+. `syn` mode needs root (or CAP_NET_RAW) and Linux/macOS.

## Modes

| Mode | What it does | Notes |
|------|--------------|-------|
| udp | Raw UDP datagram flood with random payload | Hits bandwidth + pps limits |
| tcp | TCP connect flood, writes payload then closes | Exhausts connection slots |
| http | HTTP GET flood over raw sockets, random path/UA | Supports https:// targets |
| syn | Hand-built TCP SYN packets on raw socket | Spoofed source IPs by default |
| slowloris | Holds many half-open HTTP connections | Kills thread-per-connection servers |

## Usage

    sudo ./ddos -mode udp -target 1.2.3.4:53 -threads 128 -duration 60s -size 1400
    ./ddos -mode tcp -target 1.2.3.4:80 -threads 200 -duration 30s
    ./ddos -mode http -target https://example.com/ -threads 300 -duration 45s
    sudo ./ddos -mode syn -target 1.2.3.4:443 -threads 128 -duration 60s
    sudo ./ddos -mode syn -target 1.2.3.4:443 -threads 128 -spoof=false
    ulimit -n 100000 && ./ddos -mode slowloris -target example.com:80 -threads 2000 -duration 120s

`-duration 0` runs until Ctrl-C. A live pps / throughput / error counter prints every second, plus a summary on exit.

## Flags

| Flag | Default | Description |
|------|---------|-------------|
| -mode | udp | udp, tcp, http, syn, slowloris |
| -target | — | host:port, or a full URL in http mode |
| -threads | 64 | Concurrent workers |
| -duration | 30s | Run time, 0 = until Ctrl-C |
| -size | 1024 | Payload bytes (udp/tcp) |
| -spoof | true | Random source IPs in syn mode |

## Tuning

- `-threads` is the main lever. 64–256 for UDP/SYN, 100–500 for HTTP, 1000+ for slowloris.
- Slowloris is fd-bound: raise `ulimit -n` first.
- Spoofed SYN gets the biggest pps, but replies land elsewhere — use `-spoof=false` if the target does source validation or you need real handshakes.
- `-size 1400` keeps UDP under a typical 1500-byte MTU so nothing fragments.

## Cross-compiling

    make cross

Produces linux/amd64, linux/arm64 and darwin/arm64 binaries in ./dist. Windows needs WSL for `syn` mode (the raw-socket syscalls are POSIX-only).

## Legal

MIT. Use it on hosts you own or have permission to test.
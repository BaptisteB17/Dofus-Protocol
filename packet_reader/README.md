# Dofus 3 Live Packet Reader

Passive, read-only live packet reader built directly on top of this repository's `type-urls.json` mappings and `.proto` definitions. It never modifies, hooks, or injects into the Dofus client.

## Setup

Install Python dependencies:

```sh
pip install -r packet_reader/requirements.txt
```

Capture driver / permissions by OS:

- **Windows**: Install [Npcap](https://npcap.com/) with **"Install Npcap in WinPcap API-compatible Mode"** checked. Run your terminal as Administrator if you restricted Npcap to administrators.
- **macOS**: Run with `sudo`, or add your user to the `access_bpf` group.
- **Linux**: Run with `sudo`, or grant capabilities to Python (`sudo setcap cap_net_raw,cap_net_admin=eip $(readlink -f $(which python3))`).

No `protoc` installation is required — protobuf wire decoding and `.proto` schema loading are implemented in pure Python.

## Usage

From the repository root, while Dofus is open:

```sh
python3 -m packet_reader
```

By default, the reader:

1. Finds the running Dofus process and its active TCP connection(s) to pick the right interface and BPF filter (falling back to `tcp port 5555` if none are detected).
2. Reassembles TCP streams in both directions and handles starting mid-session (scans forward to resync on the next valid frame boundary).
3. Unwraps `GameMessage` (`REQ`/`RSP`/`EVT` + `google.protobuf.Any`) and `LoginMessage` frames.
4. Resolves obfuscated `type.ankama.com/<key>` URLs against the latest build's `type-urls.json` and automatically switches to another build in the repo if a captured key matches it.

Example output:

```text
11:32:45.123  C->S  REQ  #42    ChatChannelMessageRequest (ab12)  [38B]
11:32:45.210  S->C  EVT         ChatChannelMessageEvent (cd34)    [64B]
11:32:45.211  S->C  RSP  #42    Pong (ef56)                       [2B]
```

### Useful flags

```sh
# Decode message payloads using the build's .proto files (names, enums, nested messages, maps)
python3 -m packet_reader --decode

# Machine-readable newline-delimited JSON
python3 -m packet_reader --decode --json

# Filter packet names (regex, case-insensitive)
python3 -m packet_reader --exclude "Ping|Pong"
python3 -m packet_reader --include "Chat|Exchange"

# Force a specific build instead of auto-detection
python3 -m packet_reader --build 3.8.4.9

# Show full package-qualified protobuf names
python3 -m packet_reader --full-names

# Skip process auto-detection and sniff port 5555 on a specific interface
python3 -m packet_reader --no-process-detect --iface en0 --port 5555

# List available builds or capture interfaces
python3 -m packet_reader --list-builds
python3 -m packet_reader --list-interfaces

# Read from an offline capture file instead of live sniffing
python3 -m packet_reader --pcap capture.pcapng --decode
```

## Notes

- Dofus 3 sends plaintext protobuf over TCP (typically port `5555`), length-prefixed with an unsigned varint. Pass `--auto-layout` if you ever need to probe alternative framing headers.
- Run the unit tests (no capture driver or `scapy` required):

```sh
python3 -m unittest discover -s tests -v
```

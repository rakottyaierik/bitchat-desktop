# bitchat for computers

A Python version of [bitchat](https://github.com/permissionlesstech/bitchat) with a local web page as its interface. It speaks the same Bluetooth protocol as the iPhone and Android apps: it shows up in their people list, chats with them, and relays their messages.

## Start

    python run.py

You need Python 3.11 or newer and Bluetooth turned on. The first run installs what it needs into `.venv`; later runs start straight away. The page opens at http://127.0.0.1:8765 and is reachable only from this computer. Closing the tab does not stop the node: press Ctrl+C in the terminal to leave the mesh.

Options: `--port 9000`, `--no-browser`, `--no-radio`, `-v` (log what the radio is doing).

## What works

| | |
|---|---|
| Public mesh chat | Signed, and recent history syncs in both directions |
| Private messages | End-to-end encrypted, with delivered and read receipts, 255 bytes each as on phones |
| Relaying | Everything the phones expect a node to carry, including encrypted traffic it cannot read |
| Pictures | Sent as small JPEGs. Received pictures, voice notes and files can be opened |
| Location channels | Public geohash chat over the internet |

## What the phone apps have and this does not

- Private messages inside location channels, and falling back to the internet when someone leaves Bluetooth range
- Private groups, courier delivery, notice boards and live voice. Group, board and live voice packets are still relayed
- Favourites, QR verification, Cashu, and Tor. Without Tor, relays for location channels see your IP address

## Platforms

- **Windows** finds phones and can be found by them. Phones may see the computer's Bluetooth name, which the phone apps avoid broadcasting.
- **macOS and Linux** can find and connect to phones, but do not advertise. Two such computers cannot link to each other without a phone or Windows PC between them. These platforms are untested.

## Your data

Nothing is saved. Every start creates new encryption keys, a new peer ID and a new random name, and all of it, along with messages, pictures and your block list, exists only in memory. Stopping bitchat erases it, and an open page clears itself.

This cannot reach what is already elsewhere: other people's devices keep the messages they received, nearby nodes may replay recent public messages for up to six hours, and files you save from the page stay where you saved them.

Because your identity changes, people see you as a stranger after every restart, blocks have to be set again, and a private message sent to your previous identity cannot reach you.


## Tests

After the first run has created `.venv`:

```bash
# Windows
.venv\Scripts\python -m pip install pytest
.venv\Scripts\python -m pytest

# macOS / Linux
.venv/bin/python -m pip install pytest
.venv/bin/python -m pytest


The tests check the wire format against the vectors upstream publishes for its own apps, and run meshes of several simulated nodes.

Upstream is in the public domain; the test vectors and `relays.csv` come from it.

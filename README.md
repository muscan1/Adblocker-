# Simple DNS Ad Blocker

This Python script blocks many advertising and tracking domains by running a
small DNS server. A browser or phone that uses this server cannot look up
blocked domains, so the ads or trackers hosted there usually cannot load.

It uses only Python's standard library. You do not need to install Python
packages or add a browser extension.

## What you'll need

- Python 3.8 or newer.
- An internet connection the first time you start the script, so it can
  download its default blocklist.
- Administrator/root permission to listen on DNS port 53.
- For phones and other computers: devices on the same Wi-Fi network as the
  computer running the script.

## Start it on one computer

Open a terminal in the folder containing `adblock_dns.py`, then run:

```bash
python adblock_dns.py
```

On some computers, the command is `python3` instead:

```bash
python3 adblock_dns.py
```

The script downloads the StevenBlack hosts blocklist and listens only on your
own computer (`127.0.0.1`) by default. It uses Cloudflare's DNS resolver
(`1.1.1.1`) for domains that are not blocked. Stop it with **Ctrl+C**.

To make the computer itself use the blocker, set its DNS server to
`127.0.0.1` in its network settings. Keep the script running while you browse.
Some operating systems reserve port 53; if startup reports a permission
problem, run the terminal as Administrator on Windows or use `sudo` on Linux
and macOS:

```bash
sudo python3 adblock_dns.py
```

## Use it with a phone or other devices on your Wi-Fi

1. Find the local Wi-Fi IP address of the computer running the script. It
   usually looks like `192.168.1.25` or `10.0.0.12`. On Windows, run
   `ipconfig`; on macOS or Linux, run `ip addr` or check your network settings.
2. Start the server so it accepts connections from the local network:

   ```bash
   python3 adblock_dns.py --listen 0.0.0.0
   ```

   If port 53 requires elevated permissions, use the appropriate administrator
   command described above. Allow incoming DNS traffic (UDP and TCP port 53)
   through the computer's firewall on your **private/home network**.
3. In the phone's Wi-Fi network settings, choose manual/static DNS and enter
   the computer's local IP address as the DNS server. Do not add a different
   secondary DNS server, or the phone may use it and bypass filtering.
4. Keep the computer awake and the script running. If the computer's local IP
   changes, update the phone's DNS setting.

The exact menu names differ by phone. This works for devices configured to use
the DNS server, not automatically for every phone or every network.

## Blocklists and options

You can add a local hosts-format or plain-domain list:

```bash
python3 adblock_dns.py --blocklist my-blocklist.txt
```

You can use multiple files and online lists. An explicitly supplied URL
replaces the default online list:

```bash
python3 adblock_dns.py \
  --blocklist my-blocklist.txt \
  --blocklist-url https://example.com/hosts.txt
```

Run without internet access by using only a local list:

```bash
python3 adblock_dns.py --offline --blocklist my-blocklist.txt
```

Other useful options:

- `--upstream 8.8.8.8` selects another upstream DNS server.
- `--timeout 8` changes the upstream reply timeout to eight seconds.
- `--help` displays all command-line options.

A plain list can contain one domain per line. Hosts-style entries such as
`0.0.0.0 ads.example.com` are also accepted. Lines beginning with `#` or `!`
are treated as comments.

## Important limitations and safety

- DNS blocking is broad and cannot remove ad spaces from web pages. It may
  also block a feature if that feature shares a domain with an ad or tracker.
- Some browsers and phones use encrypted DNS (such as DNS-over-HTTPS or
  Android Private DNS), which can bypass the DNS server configured for Wi-Fi.
  You may need to turn that feature off for the network if you want filtering.
- Ads served from the same domain as the content, including some in-app and
  video ads, may not be blocked.
- When using `--listen 0.0.0.0`, only allow access from your trusted local
  network. Do not expose port 53 to the public internet; this simple script is
  not designed to be an internet-facing DNS service.
- The default blocklist is downloaded at startup. The script does not
  automatically refresh it while running; restart the script to fetch updates.

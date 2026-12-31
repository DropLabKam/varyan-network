# Run your own Varyan network

A control room for setting up and watching your own small network for family and friends, on servers you rent.
You give it the address of a new server and it installs everything, tests it, and puts things back if a step fails.
The people you invite connect with the [Varyan app](https://varyan.net).

> **This is an early version.** It has been tested on simulated servers, not yet on a rented one. Try it on a fresh
> server before anyone depends on it.

> **Two routes need extra files.** This copy sets up the direct route on as many servers as you like, with or without relay
> servers. The DNS and asymmetric routes need a few files that are not public. Write to info@varyan.net if you need them.
> Without them, leave the domain empty when you add a server.

Each group runs its own copy, on its own computer. Nothing is sent to anyone else.

## Start it

You need Python 3.10 or newer and `ssh` (Windows 10 and 11, macOS and Linux have `ssh` already).

    python server.py

It opens in your browser. Only this computer can open it, and only while that window stays open.

## Keep the `data` folder secret

`data` holds the key to all your servers. Anyone who has it controls them.
Keep a safe copy: without it the dashboard can't sign in to your servers any more. Never put it on GitHub.

## Add your servers

Rent empty servers with Ubuntu or Debian (ordinary 64-bit Intel/AMD, their own public address).

1. **First add an exit server**, somewhere the internet is open. Traffic leaves there, and it keeps the accounts for all your servers.
2. **A relay server is optional.** Everything works without one. It passes traffic on to your exits when phones can't
   reach those directly, for example because it is in the phones' own country. It keeps no accounts.
3. Add more of either whenever you like. Accounts are copied to each new exit.

The dashboard shows one line to paste into the new server once. That lets it sign in. It never asks for a password.

With the extra files: for the DNS and asymmetric routes an exit server needs its own domain. Where you bought the domain, create
name servers `ns1` and `ns2` with the server's address, and make them the domain's name servers.
If you do that after installing and you have a relay server, open **Manage** on it and choose **Repair**.

## Send accounts to people

**People** gives each person one text for the Varyan app (`varyan://...`) and ordinary `vless://` links.

- The Varyan text holds every route at once, and the app picks the best by itself: direct, second exit, asymmetric, DNS only,
  and those through a relay if there is one. It has room for two exits and one relay. Routes you have not set up are left out. It needs Varyan 0.21.27 or newer on
  Android, 1.0.2 on iPhone; older versions also show routes that don't exist.
- The ordinary links are one route each. They work in Varyan too, and in apps such as v2rayNG and Streisand.

## What gets installed

| | Exit server | Relay server |
|---|---|---|
| Programs | 3x-ui 3.13.0, Xray 26.12.22, DNS tunnel, asymmetric tunnel | Xray 26.12.22, DNS tunnel, asymmetric tunnel |
| Open ports | 22 (SSH), 443, 2443, UDP 53 and the asymmetric route's UDP ports | 22 (SSH), 443, 8441, 8443, 8444 |
| Accounts | Yes | No |

- Our files are in `/opt/room` and the services are called `room-...`. 3x-ui itself is not changed.
- The firewall closes every other port, except those that programs already on the server were using.
  If the dashboard can't sign in after that, the server opens itself again within a minute.
- 3x-ui can't be reached from the internet. **People > Open 3x-ui** opens it through SSH.
- A relay server looks for the best DNS servers every night.

## When something breaks

- **A step fails while installing:** the new server is emptied again and your other servers get their old settings back. Fix what the message says and try again.
- **A server acts up:** Manage > Repair. It fixes missing or changed parts and keeps the accounts.
- **A server is blocked or dies:** phones move to another route by themselves, usually within half a minute. Add a new server to replace it.

## Updating your servers

When you get a newer copy of the dashboard, keep your `data` folder and open **Manage > Repair** on each server, one at a time.
That installs the newer programs and keeps the accounts. People are disconnected for a few seconds. If a new program
refuses to run, the one from before is put back. A copy of the accounts from before a 3x-ui update stays on the server in `/opt/room`.

## Not in this version

- Removing a server, or moving it to a new address
- The Cloudflare route, download addresses (the page only shows the form in the demo), and limiting DNS to Telegram
- Servers whose public address is translated (some cloud companies do this)
- Choosing DNS servers for the phones: the app brings its own list and tests it

## How far it has been tested

Tested on simulated Ubuntu 22.04 servers on one computer: installing, a failed install, a busy port, repair,
updating from the version before, restarting every server, and a dead main server. On 2026-12-29 also with exits only, and every
route with the app's own engine, with and without a relay. **Not yet tested** on a rented server, from inside Iran, with a real
domain, or on Debian. This public copy has small changes made after those tests, and has not been through a whole installation itself. Try it on a fresh rented server before anyone depends on it.

## For developers

`installer.py` does the work, `server.py` serves the page, and `index.html` is the page. Opened by itself, the page is a
demo with made-up data. `files/sha256.json` lists the fingerprints of the programs, and the installer refuses any other version.

## Other people's work in here

- `files/xray.gz` is [Xray-core](https://github.com/XTLS/Xray-core) 26.12.22 for Linux, under the Mozilla Public License 2.0. Its source code is at that address.
- `files/install-3x-ui.sh` is the install script of [3x-ui](https://github.com/MHSanaei/3x-ui) 3.13.0, under the GNU General Public License 3.0. It downloads 3x-ui from there.
- The DNS route uses [MasterDnsVPN](https://github.com/masterking32/MasterDnsVPN), under the MIT License.

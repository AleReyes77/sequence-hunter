# Sequence Hunter

[Español](README.es.md)

Most security tools look at one request at a time: an endpoint, its parameters, its response. But some authorization flaws only appear when several actions happen **in a certain order**. A session that should be dead after it is revoked. A permission that lingers in a token after the role changed. An invoice that prints before the order is paid. A coupon that is redeemed twice if the two requests arrive together.

Sequence Hunter records a flow of HTTP interactions, replays it in clean isolated worlds, and reorders the events that *should* take a permission away. When an old request still works after the permission is gone, it has found an order-dependent authorization flaw — and it reduces the proof to the fewest steps that still trigger it.

> It runs end to end on your computer against a built-in practice lab. Point it at a real target only with written permission from its owner.

## What it finds

Eight families of order-dependent flaw, each with a plain explanation and a fix:

| Code | Flaw | Example |
|---|---|---|
| SH-01 | A credential outlives its session | A download still works after the session is revoked |
| SH-02 | A withdrawn permission still works | An export keeps working after the role drops to reader |
| SH-03 | A revoked session comes back to life | Revoke, then change the role — and the old session works again |
| SH-04 | A required step can be skipped | The invoice prints without paying |
| SH-05 | An action ignores that its requirement was undone | Shipping goes out after the payment was refunded |
| SH-06 | A one-time action repeats | A reward is claimed again and again |
| SH-07 | Simultaneous copies win the race | A coupon is redeemed several times at once |
| SH-08 | Someone reaches what they shouldn't | An archived document opens for anyone |

## How it is different

It is not another parameter scanner. The unit of analysis is the **sequence**, not the request. It understands events that remove authority (logout, role change, session revoke, password change, ownership transfer, refund) and deliberately slides them across the flow, replaying frozen requests over the cut and comparing each answer against three controls: the same request before the change, a freshly logged-in twin, and an anonymous visitor. A difference between those is the difference between a real flaw and noise.

## Getting started

You need Python 3.11 or newer. There is nothing to install.

```
python -m sequence_hunter serve
```

Open `http://127.0.0.1:5620`. In VS Code, F5 works too. The console opens with a practice lab, **Bóveda**, that has ten flaws planted on purpose (and a fixed copy, to show it does not cry wolf). Press **Buscar fallos**.

To check the detector against the planted list from the terminal:

```
python -m sequence_hunter demo
```

## Against your own target

1. Write a scenario, or record one: open the **Grabar** tab, use the app through the built-in mirror, and Sequence Hunter drafts the scenario for you. You can also import a Burp Suite `Save items` file or a browser HAR.
2. For anything that is not your own localhost, the scenario must carry an `authorization` block — the host, a reference to the written permission, and an expiry date. Without it, only loopback addresses are allowed.
3. Run the hunt. Export the result as HTML, Markdown, SARIF (for the GitHub Security tab), JUnit (for CI), or JSON. Each finding also ships as a standalone Python program that reproduces it with no credentials inside.

## Burp Suite

- Send selected requests straight to the console: install `burp/sequence_hunter_burp.py` in Burp (Jython 2.7) and right-click in the HTTP history.
- Or route Sequence Hunter's own traffic through Burp: `python -m sequence_hunter serve --proxy http://127.0.0.1:8080`.

## Commands

| Command | What it does |
|---|---|
| `serve` | Opens the web console and the practice lab |
| `demo` | Hunts both labs and checks the result against the planted flaws |
| `hunt <scenario>` | Hunts a scenario; `--out` writes every report format |
| `replay <scenario> <result>` | Re-runs saved findings to see what is already fixed |
| `verify <result>` | Checks that the evidence chain was not altered |
| `record <target>` | Records a sequence while you use the app |
| `draft <capture>` | Turns a Burp or HAR file into a scenario |

## Safety

Sequence Hunter is for authorized testing of your own systems. It refuses any non-loopback host without a written-authorization block, keeps a request budget and a rate limit, and follows no redirects. The reports it produces hide the credentials it sees and seal each step in a hash chain. A scenario you record may hold test credentials you entered; it is kept only in your local `data/` folder, so do not share one that carries real credentials.

## License

[AGPL-3.0-or-later](LICENSE). The core is open; see [docs/OPEN-CORE.md](docs/OPEN-CORE.md).

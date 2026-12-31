# The logo

DefectDojo shows the VulnAgent logo from [default/](default/). To show your own instead, put
your files here (next to this README, not in `default/`), then run `sudo ./setup.sh --branding` (or a full `sudo ./setup.sh`).
Reload DefectDojo with Ctrl+F5 afterwards, because browsers keep logos in their cache. They keep the
tab icon longest: if yours doesn't show, open DefectDojo in a private window to check it.

| File | Where it shows | Shown at |
|---|---|---|
| `logo.svg` or `logo.png` | the wide logo at the top left of every page, and on the login page. The cover page of reports shows `logo.png` only | 20 pixels high in the header |
| `symbol.svg` or `symbol.png` | the small square logo in the footer of every page | 40 pixels high |
| `favicon.svg` or `favicon.png` | the icon in the browser tab | 16 to 32 pixels |

Each file is optional: for what is missing, the VulnAgent one is used. To get DefectDojo's own
back, set `BRANDING_VULNAGENT=false` in `.env` and run `sudo ./setup.sh --branding`. Add
`logo.png` even if you have a `logo.svg`, or the cover page of reports keeps DefectDojo's logo.
Apart from that page, DefectDojo loads only SVG files, so `setup.sh` wraps a PNG into an SVG of the same size. For an SVG, check that its
`<svg ...>` tag has a `viewBox` and a width and height in pixels (not `100%`), or the logo
shows 0 pixels wide. The header is light, so a white logo is invisible there.

`setup.sh` also hides the sidebar links *Support* and *Upgrade to Pro*. To keep them, set
`BRANDING_HIDE_SUPPORT=false` in `.env` and run `sudo ./setup.sh --branding`. DefectDojo's Pro
banner, its *Book a Pro demo* link and its GitHub star prompt are turned off in `.env` with
`DD_OS_MESSAGE_ENABLED=False` and `DD_GITHUB_STAR_PROMPT_ENABLED=False` (then `docker compose up -d`).

How it works: DefectDojo has no setting for a logo, so `setup.sh` writes
`docker-compose.override.yml`, which mounts your files over the ones in the web container.
The hidden links are one CSS rule added to a copy of DefectDojo's `datatables-dd.css`, in
`.generated/`. That copy belongs to one DefectDojo version: after an upgrade, `setup.sh` makes
a new one, so upgrade with `./setup.sh` (see README.md). The pages are only hidden from the
menu: the support page still opens if someone types its address.

Everything in this folder except this README and `default/` stays out of git, and `backup.sh`
saves it.

## The VulnAgent logo

A shield (protection) with a V for VulnAgent, whose right arm makes it a check mark as well:
scanned and patched. The lettering is Inter Display Bold, drawn as shapes, so no font is needed.

| Color | Where |
|---|---|
| `#14213D` | shield and *Vuln* |
| `#0A7F6D` | *Agent* |
| `#2DD4B4` | right arm of the V |

The pages load the logo and the tab icon with `?v=vulnagent` in the address, so that browsers don't show an
old one from their cache. After a change of the files in `default/`, change that value too: `IMAGES` in
`extra_settings/vulnagent_menu.py`, and the two places in `vulnagent_reports.py`.

`favicon.svg` turns light by itself in a browser with a dark theme.

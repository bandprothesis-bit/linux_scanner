# Your logo

Put your own files here, then run `sudo ./setup.sh --branding` (or a full `sudo ./setup.sh`).
Reload DefectDojo with Ctrl+F5 afterwards, because browsers keep logos in their cache.

| File | Where it shows | Shown at |
|---|---|---|
| `logo.svg` or `logo.png` | the wide logo at the top left of every page, and on the login page | 20 pixels high in the header |
| `symbol.svg` or `symbol.png` | the small square logo in the footer of every page | 40 pixels high |
| `favicon.svg` or `favicon.png` | the icon in the browser tab | 16 to 32 pixels |

Each file is optional: what is missing stays DefectDojo's own. DefectDojo's pages load only
SVG files, so `setup.sh` wraps a PNG into an SVG of the same size. For an SVG, check that its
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

Everything in this folder except this README stays out of git, and `backup.sh` saves it.

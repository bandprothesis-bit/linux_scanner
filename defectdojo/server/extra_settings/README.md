Python files placed here (for example `local_settings.py`) are copied into DefectDojo's
settings at every start, to change settings that have no environment variable. See
DefectDojo's documentation on `local_settings.py`. This README itself is ignored.

`setup.sh` creates `local_settings.py` if it is missing and adds a line that loads
`vulnagent_menu.py`, which puts *AI-Agents* in the Findings menu and takes *Finding Templates* off it, hides the Metrics menu, takes *Add Asset* off the Assets menu, takes *Tool Type*, *Tool Configuration*, *Note Types* and *CI/CD Infrastructure* off the Configuration menu, leaves only *Active Engagements* in the Engagements menu, puts *Machines* on the dashboard and takes the weekly activity off it, shows *VulnAgent* in the browser tab, removes the text
at the bottom of the pages, shows the date of the last scan as the status of the agents' engagements, and lists the machines with open Critical or High vulnerabilities on *Vulnerable Endpoints*, which replaces the Endpoints menu, and counts the findings of each group of machines on *Open*, *All* and *Closed Findings Groups*. It also makes the pages say *Groups* instead of *Organizations*, and adds the three reports of `vulnagent_reports.py` to the Reports menu and the page *SMTP Settings* of `vulnagent_mail.py` to the Configuration menu, and *Server Certificate* of `vulnagent_certificate.py` (the web container does its part in `nginx/start.sh`), and the tab *Actions* of `vulnagent_actions.py` to each machine's page, and *Ask VulnAgent* of `vulnagent_ask.py` to the main menu and the Configuration menu (what its AI model can look up is in `vulnagent_lookups.py`). Your own settings in that file stay. After a change here, run `sudo ./setup.sh`: it restarts DefectDojo when these files
are newer than what it runs with.

`vulnagent_menu.py` also hides every way to delete a finding and makes the server refuse it.

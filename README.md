# CyberWatch

One dashboard for cybersecurity news, advisories and vulnerabilities. It refreshes every morning.

Open `output/index.html` in your browser and bookmark it. Each run rebuilds the file.

## What it pulls
| Area | Sources |
|---|---|
| Exploited vulns | CISA Known Exploited Vulnerabilities (KEV) catalog |
| New CVEs | NVD CVE API (every CVE published since the last run) |
| Exploit likelihood | FIRST EPSS scores |
| Exploit evidence | CISA SSVC verdicts from cve.org (exploitation active, PoC, automatable), public PoC repos on GitHub (nomi-sec/PoC-in-GitHub), Metasploit modules |
| Advisories | CISA, CISA ICS, NCSC UK, Microsoft MSRC, Cisco PSIRT, ZDI, SANS ISC, Exploit-DB |
| News | BleepingComputer, The Hacker News, SecurityWeek, Dark Reading, The Record, Help Net Security, Krebs, Schneier |
| Research | Google Project Zero, Unit 42, Cisco Talos, Microsoft Security Blog |

**Vendor focus.** `assets` in `sources.json` lists the vendors you support. Every tab is filtered to those vendors by default. The **◉ My vendors / ○ Everything** button in the header switches between the two views. The morning notification counts only your vendors (new KEV entries, critical CVEs and stories). Feeds tagged with `"vendor"` (the vendors' own security bulletins) always count as that vendor.

The dashboard has these tabs:
- **Briefing**: counts, the top open risks, KEV additions in the last 14 days, CVEs trending in the news, the highest-risk new critical CVEs, and the latest advisories and headlines.
- **Patch first**: one ranked list with a 0–100 score per CVE, and chips that explain the score. The score combines KEV status, CISA's SSVC verdict, Metasploit and public PoCs, EPSS, CVSS, news coverage, whether it hits your assets, and how recent it is. Patched, not-applicable and accepted items are hidden.
- **My vendors**: one card per vendor in your list. Each card counts open KEV entries (last 12 months by default), new CVEs and articles. Click a card to see only that vendor.
- **Teams**: one card per team (from `"team"` on each vendor in `sources.json`). Each card shows urgent CVEs (score 70+), open KEV entries, new critical CVEs and stories from the last 7 days. Pick a team to see its ranked to-do list and its advisories and news. A CVE or article goes to every team whose vendors it mentions. **Copy link to this team's view** gives a link such as `…/index.html#team=Network` that opens straight to that team. Team labels also appear on Patch first rows, articles and the CVE panel.
- **This month**: every CVE published this calendar month that matches one of your vendors, at any severity. It shows totals (exploited, critical, high, still open), a per-vendor breakdown you can click to filter, and a ranked list you can filter by severity, team and exploited status. Older CVEs that CISA added to KEV this month are listed separately. The tab resets on the 1st.
- **Triage**: open any CVE to set *Open / Investigating / Patched / Not applicable / Risk accepted* and add a note. This is stored in your browser, so use **Sources → Export backup** to keep a copy.
- **Vulnerabilities**: the full KEV catalog and new NVD CVEs. You can filter by severity, sort by CVSS or EPSS, show only ransomware-linked entries, and show only watchlist hits.
- **Advisories / News & Research**: items grouped by day. When several outlets cover the same story, it appears once, with an "Also covered by" list. Also has source filters, read and unread tracking, and NEW badges for items since the last update.
- **CVE drawer**: click any CVE to see its KEV details, CVSS, EPSS, references and every article that mentions it.
- **Sources**: the status of each feed.

Press `/` to search.

## Commands
```bash
python3 cyberwatch.py            # fetch now + rebuild dashboard (~2–5 min)
python3 cyberwatch.py --open     # ...and open it
python3 cyberwatch.py --render   # rebuild page from stored data only
./schedule.sh install 07:00      # daily job (already installed for 07:00)
./schedule.sh run-now | status | uninstall
```
If the Mac is asleep at 07:00, the job runs when it wakes. A macOS notification sums up what's new. The log is in `logs/cyberwatch.log`.

## Customise
Edit `sources.json`. **Start with `assets`**: list the products you run and the `match` terms that identify them, plus an optional `version`. Use specific phrases such as "Google Chrome", not "Chrome", to avoid false matches. Then run `python3 cyberwatch.py --render`.

Each vendor has a `"team"` (e.g. `"Network"` or `"Systems"`). Use a list such as `["Network", "Voice"]` if several teams share a vendor. New team names appear on the Teams tab automatically. Feeds marked `"bundle": true` (Microsoft MSRC) collapse into one entry per day.

You can also add or remove feeds there (any RSS or Atom URL, with category `advisory`, `news` or `research`). You can also change the `watchlist`, the vendors and products that get highlighted.

The script needs only the Python standard library, nothing to install. Data is kept in `data/cyberwatch.db` (SQLite): 90 days of articles and 60 days of CVEs.

If you move this folder, run `./schedule.sh install` again so the schedule points to the new location.

## Hosting on GitHub Pages (free)
`.github/workflows/cyberwatch.yml` runs the fetcher every day at 22:00 UTC (06:00 Taipei) and publishes `output/` to GitHub Pages. The database is kept in the Actions cache, not in git.

> **Visibility:** GitHub Pages sites are public on free and Pro plans, even when the repo is private. Anyone with the URL can see the dashboard, including your vendor list. Search engines are told not to index it (`noindex`). Your triage marks and notes are never published, because they stay in your browser.

1. Create an **empty** repo on github.com (no README), for example `cyberwatch`.
2. In this folder, run:
   ```bash
   git init -b main && git add . && git commit -m "CyberWatch"
   git remote add origin https://github.com/<your-user>/cyberwatch.git
   git push -u origin main
   ```
   When git asks for a password, use a personal access token (Settings → Developer settings → Fine-grained tokens, with this repo's *Contents: read and write* and *Workflows: read and write*), not your GitHub password.
3. Go to repo **Settings → Pages → Build and deployment → Source: GitHub Actions**.
4. Optional but recommended: get a free NVD API key at https://nvd.nist.gov/developers/request-an-api-key. Add it under **Settings → Secrets and variables → Actions → New repository secret**, named `NVD_API_KEY`.
5. Go to **Actions → CyberWatch daily briefing → Run workflow**. The first run takes about 10–15 minutes because it backfills. Your dashboard is then at `https://<your-user>.github.io/cyberwatch/`.

To change vendors or feeds, edit `sources.json` on GitHub (or locally and push). The next run picks it up, or you can start one with **Run workflow**.

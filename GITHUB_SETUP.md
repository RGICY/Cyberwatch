# Hosting CyberWatch on GitHub Pages — step by step

The result: a GitHub-run job builds the dashboard at about 06:00 Taipei time every day and
publishes it at `https://<your-username>.github.io/<repo-name>/`. Your Mac doesn't need to be on.

Allow about 20 minutes, plus 10–15 minutes for the first build.

---

## 1. Create a GitHub account (skip if you have one)
Sign up at https://github.com and verify your email.

## 2. Create an empty repository
1. Top right **+** → **New repository**.
2. Name it, e.g. `cyberwatch`.
3. Choose **Public**. GitHub Pages is free only for public repos. The page will show your vendor list and team names.
4. Leave **Add README**, **.gitignore** and **license** all unticked. The repo must be empty.
5. Click **Create repository**.

## 3. Create a token so your Mac can push
1. Click your avatar → **Settings** → **Developer settings** → **Personal access tokens** → **Fine-grained tokens** → **Generate new token**.
2. Name: `cyberwatch-push`. Expiration: 90 days, or whatever you prefer.
3. Repository access: **Only select repositories** → `cyberwatch`.
4. Permissions → Repository permissions:
   - **Contents** → Read and write
   - **Workflows** → Read and write. This is required because the repo contains `.github/workflows/`.
5. Click **Generate token** and copy it. You'll only see it once.

## 4. Push the project from your Mac
In Terminal (replace `YOUR-USERNAME`):

```bash
cd ~/CyberWatch/cyberwatch
git init -b main
git add .
git commit -m "CyberWatch dashboard"
git remote add origin https://github.com/YOUR-USERNAME/cyberwatch.git
git push -u origin main
```

When it asks for a password, paste the **token**, not your GitHub password.
`.gitignore` keeps `data/`, `output/` and `logs/` out of the repo, so nothing local gets uploaded except the code and `sources.json`.

## 5. Turn on Pages
Repo → **Settings** → **Pages** → **Build and deployment** → Source: **GitHub Actions**.

## 6. (Recommended) Add a free NVD API key
Without a key the first build is slow, and NVD may throttle it.
1. Request a key at https://nvd.nist.gov/developers/request-an-api-key. It arrives by email; click the link to activate it.
2. Repo → **Settings** → **Secrets and variables** → **Actions** → **New repository secret**.
3. Name: `NVD_API_KEY`. Value: the key.

## 7. Run the first build
1. Repo → **Actions** tab. If asked, click **I understand my workflows, go ahead and enable them**.
2. Click **CyberWatch daily briefing** → **Run workflow** → **Run workflow**.
3. Wait for both jobs (**build** and **deploy**) to turn green. The first run backfills data, so it takes about 10–15 minutes. Daily runs take a few minutes.
4. Open **Settings** → **Pages** (or the deploy job) to get the site link:
   `https://YOUR-USERNAME.github.io/cyberwatch/`

Team links also work there, e.g. `.../cyberwatch/#team=Network`.

---

## Day to day

| Task | How |
|---|---|
| Change vendors, teams or feeds | Edit `sources.json` (on github.com with the pencil icon, or locally then `git commit` + `git push`). Then **Actions → Run workflow**, or wait for the next morning. |
| Rebuild now | **Actions → CyberWatch daily briefing → Run workflow** |
| Check a failed run | **Actions** → click the red run → open the **build** step log |
| Change build time | Edit the `cron:` line in `.github/workflows/cyberwatch.yml` (UTC; `0 22 * * *` = 06:00 Taipei) |

## Good to know
- **Scheduled runs can start 5–30 minutes late.** GitHub queues them, which is why the job is set for 06:00.
- **GitHub pauses schedules after 60 days with no repo activity.** The workflow makes a small keep-alive commit on the 1st of each month to prevent this.
- **History lives in the Actions cache.** If GitHub ever evicts it, the next run just backfills again. It's slower once, with no other impact.
- **Triage marks and notes are saved in your browser**, not on GitHub. Each person's marks are their own. Use **Sources → Export / Import backup** to move them.
- **Your Mac's 7am job can stay or go.** To keep only the hosted version, run `./schedule.sh uninstall`.
- **The token is only needed for pushing.** When it expires, generate a new one the same way.

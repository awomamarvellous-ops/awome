# AWOMÉ: fix for "Bindings cannot be added to a Worker that only has static assets"

Your site was created as a Cloudflare Worker with static files only, so the dashboard blocks bindings. The fix is to give the Worker a small script and a settings file. Do this on github.com in your awome-site repository.

## Before you start (on Cloudflare)

1. Make sure the D1 database awome-db exists (Storage and Databases, D1). Open it and copy its Database ID.
2. In Workers and Pages, note your Worker's exact name.

## Step 1: Delete the old backend files

In the repository, open _worker.js and _routes.json (if they are there), tap the three dots, and choose Delete file, then Commit. These are only for the other kind of Cloudflare project.

## Step 2: Add the new files

1. Add file, Upload files: worker.js and wrangler.jsonc (from this package). Commit.
2. Add file, Create new file. Name it exactly .assetsignore (with the dot at the start). Paste the contents of assetsignore.txt. Commit.

The other files (index.html, admin.html, catalog.js, hero.webp, robots.txt, sitemap.xml) stay as they are.

## Step 3: Fill in two values

Open wrangler.jsonc on GitHub, tap the pencil, and edit:

- name: change awome-site to your Worker's exact name.
- database_id: paste your Database ID in place of PASTE-YOUR-DATABASE-ID-HERE.

Commit. Cloudflare now rebuilds automatically. Open your project, then Deployments, and wait for a successful build.

If your project's Build settings show a Deploy command, it should be: npx wrangler deploy

## Step 4: Set your Admin password

When the build has succeeded, open the project, then Settings, then Variables and secrets, tap Add, choose Secret, and use the name ADMIN_PASSWORD with a long password only you know. Save. If it asks you to deploy, do so.

## Step 5: Open Admin

Go to your-site/admin and log in. The database tables are created automatically the first time.

If a build fails, copy the error message from Deployments and send it to Claude.

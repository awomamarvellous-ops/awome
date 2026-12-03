# AWOMÉ update: staff logins, order alerts, Buy now, colour photos, new categories

## Step 1: Update GitHub

In your repository, upload these files so they replace the old ones: index.html, admin.html, worker.js, catalog.js.

Then add one new file: _headers (upload it as it is). It adds security protection and speeds up image loading.

Then edit the file .assetsignore (pencil icon), delete what is inside, paste the contents of assetsignore.txt, and commit.

Leave wrangler.jsonc, hero.webp, og-image.jpg, robots.txt and sitemap.xml alone.

Wait for the Cloudflare build to show Success.

## Step 2: Log in

Open your-site/admin.

- Username: owner
- Password: the one you already chose. If you never set one, you will see the setup screen. Use the setup code you were given and choose a password of at least 12 characters.

## Step 3: Turn on phone alerts (Alerts tab)

1. Install Telegram and chat with @BotFather.
2. Send /newbot, follow the steps, and copy the token.
3. Paste the token in the Alerts tab.
4. Open your new bot in Telegram and send it the word hi.
5. Tap Turn on alerts. You will get a test message, then a message for every order.

## Step 4: Secure it (Security tab)

- Turn on 2-step login with an authenticator app (Google Authenticator or Authy).
- Add staff in the Team tab. Staff can manage orders and products only.

## Step 5: Make it yours (Site tab)

Upload up to 3 homepage photos. They play as a slideshow behind the headline.

If anything looks wrong after the update, tell Claude what you see.

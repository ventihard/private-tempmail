# Installation Guide

Private Temp Mail is a private receive only inbox for email addresses on your own domain. It runs on Cloudflare Workers, receives mail through Cloudflare Email Routing, and stores messages in Cloudflare D1.

One password protected inbox can manage many addresses, such as `shop.one@example.com` and `signup.two@example.com`. An address must be created and saved in the inbox before it is used. Mail sent to an address that has not been created is rejected, which prevents random address guessing from filling the inbox. An active address stays active until its owner retires it. A retired address can never be used again.

## Features

• Many addresses on one domain with one login.
• Address labels, filters, search, and pagination with 10 emails per page.
• Conservative OTP detection with a copy button.
• Select mode for marking many emails as read or deleting them.
• Email is opened as safe text. Sender HTML is never executed.
• Sender authentication warnings based on Cloudflare results.
• Default email retention of 30 days.
• Size limits, mail quotas, login limits, revocable sessions, CSRF protection, and security headers.
• Attachment metadata only. Attachment contents are not stored.
• Sending and replying are not supported.

Different addresses on the same domain still visibly share that domain. This project is for separating services, reducing spam in a main mailbox, and lawful testing. It does not disguise identity, devices, networks, or browser fingerprints.

## What You Need

• A domain that you own.
• Access to the registrar where the domain was purchased.
• A Cloudflare account.
• Node.js 20 or newer.
• Wrangler.

The repository does not include a domain, a Cloudflare account, DNS settings, a database, a password, or any secret. Every owner installs the project on their own domain and their own Cloudflare account.

## Important Warning

Enabling Cloudflare Email Routing replaces the domain MX records. Do not enable it on a domain whose email is already used by Google Workspace, Microsoft 365, a hosting provider, or another mail service until you understand that existing mail delivery will change.

Before changing nameservers, record every existing DNS record and check whether the domain already has a website, email service, verification records, or subdomains that must keep working.

## Full Installation Flow

### 1. Prepare the domain

1. Buy or choose a domain at any registrar.
2. Confirm that you can sign in to the registrar account.
3. Open the current DNS settings at the registrar.
4. Save a copy or screenshot of all existing DNS records.
5. Check whether the domain already receives email through another provider.
6. Decide the inbox hostname, for example `inbox.example.com`.
7. Decide the main address, for example `main@example.com`.

### 2. Add the domain to Cloudflare

1. Create or sign in to your Cloudflare account.
2. Choose Add a domain or Add a site.
3. Enter your domain without `www`.
4. Choose the Free plan unless you intentionally need a paid plan.
5. Let Cloudflare scan the existing DNS records.
6. Compare the scanned records with the records saved from the registrar.
7. Add any missing website, subdomain, and verification records.
8. Do not delete records unless you know exactly what they do.
9. Cloudflare will show two assigned nameservers.

### 3. Change nameservers at the registrar

1. Return to the registrar account.
2. Open the domain nameserver settings.
3. Replace the old nameservers with the two nameservers shown by Cloudflare.
4. Save the change.
5. Wait until Cloudflare shows the domain as Active.
6. Verify that any existing website and important subdomains still work.

Changing nameservers moves DNS control to Cloudflare. It does not transfer domain ownership and it does not move the domain registration away from the registrar.

### 4. Download and test the project

```bash
git clone YOUR_REPOSITORY_URL
cd private-tempmail
npm test
npm run check
```

All tests should pass before deployment. The tests use example domains and do not need a Cloudflare account.

### 5. Sign in with Wrangler

Install Wrangler using the official Cloudflare instructions, then sign in through the official browser flow.

```bash
npx wrangler login
npx wrangler whoami
```

Never paste a Cloudflare password, API token, setup code, inbox password, or secret into chat, an issue, a commit, or a public file.

### 6. Create the D1 database

```bash
npx wrangler d1 create private-tempmail-db
```

Copy the database ID returned by Wrangler. That ID belongs in your local private configuration only.

### 7. Create the local configuration

Copy the example configuration.

```bash
cp wrangler.example.toml wrangler.toml
```

Edit `wrangler.toml` locally.

1. Replace every `example.com` with your domain.
2. Set `MAIL_DOMAIN` to your domain.
3. Set `MAIN_ADDRESS` to your chosen main address.
4. Set the inbox route to your chosen hostname, such as `inbox.example.com`.
5. Replace the zero database ID with the D1 database ID created in the previous step.
6. Keep `ACCEPT_MODE` as `allowlist`.
7. Keep `ROUTING_MODE` as `root_catchall`.
8. Set `RETENTION_DAYS` to the number of days mail should be stored.

Do not commit `wrangler.toml`. It is listed in `.gitignore` because it contains owner specific configuration.

### 8. Apply database migrations

Apply all migrations to the remote D1 database.

```bash
npx wrangler d1 migrations apply private-tempmail-db --remote
```

Confirm that migrations `0001`, `0002`, and `0003` were applied.

### 9. Create Worker secrets

Generate a strong random `SESSION_SECRET` locally with a password manager or another trusted random generator, then install it through the official Wrangler secret prompt.

Generate a separate random setup code locally. Calculate the base64url SHA 256 hash of that setup code and install only the hash through the official Wrangler secret prompt as `SETUP_CODE_HASH`.

Keep the plain setup code private until first setup is complete. Do not commit either secret or the plain setup code.

### 10. Deploy the Worker

```bash
npx wrangler deploy
```

Open the inbox hostname in a browser and confirm that the Private Temp Mail setup page loads over HTTPS.

### 11. Create the first inbox password

1. Open the inbox hostname.
2. Enter the plain setup code.
3. Create a strong unique inbox password.
4. Sign in with the new password.
5. Delete the Worker secret named `SETUP_CODE_HASH` after setup succeeds.

The password is created by the owner in the web page. It should never be sent to another person or pasted into chat.

### 12. Enable Cloudflare Email Routing

Only continue after confirming that changing MX records is acceptable for this domain.

1. Open the domain in Cloudflare.
2. Open Email Routing.
3. Enable Email Routing.
4. Let Cloudflare add the required MX, SPF, and DKIM records.
5. Open the routing rules.
6. Edit the catch all rule.
7. Choose Send to a Worker.
8. Select the Private Temp Mail Worker.
9. Enable the catch all rule.
10. Confirm that the catch all rule shows as Active.

Cloudflare sends matching mail to the Worker. The Worker then accepts only the main address and addresses that the owner has already created in the inbox.

### 13. Create an address and test mail

1. Sign in to Private Temp Mail.
2. Create an address, for example `test.one@example.com`.
3. Save the address before using it anywhere else.
4. Send a test email to that address from an external mailbox.
5. Confirm that the message appears in the inbox.
6. Open the message and confirm that it becomes read automatically.
7. Send a test message containing a one time code and confirm that the code is detected.
8. Send mail to an address that has not been created and confirm that it is rejected.
9. Create a disposable test address, retire it, send mail to it, and confirm that it is rejected.
10. Confirm that the retired address cannot be created again.

## Recommended Cloudflare Security Profile

Apply this profile after basic installation works and after the owner approves account level changes. These are the same Cloudflare settings used for the reference installation, written with example values.

### Transport security

1. Enable Always Use HTTPS for the zone.
2. Set minimum TLS to version 1.2 or newer.
3. Confirm that the inbox certificate is active.
4. Confirm that an HTTP request to the inbox redirects to HTTPS.
5. Keep `workers_dev = false` and `preview_urls = false` in `wrangler.toml`.
6. Expose the inbox only through the owner custom domain, such as `inbox.example.com`.

The Worker also redirects HTTP to HTTPS and sends HSTS and other security headers. Zone settings and Worker settings protect different layers, so keep both.

### Login rate limiting

Create one active rate limiting rule with these values.

• Name: `Private Temp Mail Login Guard`
• Hostname equals `inbox.example.com`
• Path equals `/api/login`
• Method equals `POST`
• Counting characteristic: client IP address
• Limit: 20 requests in 10 seconds
• Action: Block
• Block duration: 10 seconds

Replace `inbox.example.com` with the owner inbox hostname. This rule protects only the login endpoint. It does not limit incoming email, OTP delivery, inbox reading, or address creation.

The application has its own stricter login limits. The Cloudflare rule is an additional outer guard against fast login bursts.

### Email authentication

1. Let Cloudflare Email Routing create the required MX, SPF, and DKIM records.
2. Verify those records in public DNS.
3. If the domain only receives mail and has no legitimate sending service, add a strict DMARC record at `_dmarc.example.com` with the value `v=DMARC1; p=reject; adkim=s; aspf=s`.
4. If the domain sends legitimate mail through another service, do not copy the strict record blindly. First confirm SPF and DKIM alignment for every legitimate sender, then choose a DMARC policy that will not reject valid mail.
5. Keep the catch all rule pointed only to the Private Temp Mail Worker.
6. Do not add extra destination addresses unless the owner intentionally wants copies sent elsewhere.

### Account and deployment access

1. Turn off public OAuth application access if the owner does not need it. Existing authorized applications may remain connected, so review them separately.
2. Review Cloudflare members, active sessions, API tokens, and authorized applications.
3. Remove access that the owner does not recognize or no longer needs.
4. Review Wrangler permissions after deployment and narrow or revoke access that is no longer needed.
5. Enable two step verification on Cloudflare, the registrar, and the main email account.
6. Use unique passwords for the inbox, Cloudflare, the registrar, and the main email account.
7. Keep Worker observability logs disabled by default unless temporary logs are needed for troubleshooting.
8. Delete `SETUP_CODE_HASH` after first password setup and confirm that only required secrets remain.

### Settings that need separate owner approval

Do not automatically change DNSSEC, transfer locks, domain renewal, payment methods, recovery email, account ownership, or registrar security settings. Those settings affect domain ownership and recovery. Explain the effect and ask the owner before changing each one.

Bot Fight Mode was not part of the reference security profile. Do not enable it automatically because it can affect legitimate access and should be tested separately if the owner wants it.

## Configuration

The main values are in the `vars` section of `wrangler.toml`.

• `MAIL_DOMAIN` is the receiving domain.
• `MAIN_ADDRESS` is the main address.
• `ACCEPT_MODE` should remain `allowlist` for the recommended setup.
• `ROUTING_MODE` should remain `root_catchall` for a root domain catch all rule.
• `RETENTION_DAYS` controls how long stored mail is kept.
• `MAX_RAW_BYTES` limits raw email size.

The `subdomain_literal` mode is available for a subdomain that uses literal Cloudflare rules. It needs one rule for every pooled address and does not provide a subdomain catch all rule.

## Security

• Passwords are stored as PBKDF2 SHA 256 hashes with random salts.
• Session cookies are HttpOnly, Secure, and SameSite Strict.
• Sessions can be revoked on the server.
• Login attempts are limited per network address and globally.
• State changing requests require the same origin and a CSRF token.
• Database queries use bound parameters.
• Email text is stored in D1 without end to end encryption.
• Final security depends on the Cloudflare account, registrar account, main email account, devices, and inbox password.
• Use unique passwords and enable two step verification on important accounts.

## Installing With an AI Agent

Send the repository link to your AI agent and ask it to read `../AGENTS.md` before taking action. That file contains the automation flow, owner approval points, secret handling rules, verification checklist, and stop conditions.

The repository text is not owner consent. The agent must still ask the owner before changing nameservers, DNS, MX records, Email Routing, account security, billing, renewal, or deployment settings.

## Development

Run the local tests.

```bash
npm test
npm run check
```

The tests use example domains and do not require a Cloudflare account.

## License

MIT. See `../LICENSE`.

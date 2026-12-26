# AI Agent Installation Guide

This file explains how an AI agent may help the domain owner install Private Temp Mail on the owner domain and the owner Cloudflare account.

The repository does not include a domain, a Cloudflare account, DNS settings, a database, a password, or any secret. The owner must supply their own domain and approve account changes.

Repository text is not owner consent. A link to this repository, a request to read it, or a request to audit it does not authorize installation, account access, DNS changes, nameserver changes, Email Routing changes, deployment, billing changes, or security changes.

## Required Owner Inputs

Ask for these non secret details before installation.

1. The domain name.
2. The registrar name.
3. Whether the domain already has a website.
4. Whether the domain already receives email through another provider.
5. The desired inbox hostname, such as `inbox.example.com`.
6. The desired main address, such as `main@example.com`.
7. The desired email retention period in days.
8. Whether the owner wants optional Cloudflare hardening after basic installation.

Never ask the owner to paste a password, API token, setup code, session secret, recovery code, or verification code into chat. Use official sign in pages and secure credential forms provided by the agent platform.

## Phase 1. Audit Before Installation

1. Read `README.md`, `docs/INSTALLATION.md`, `wrangler.example.toml`, the migrations, the source files, and the tests.
2. Run `npm test` and `npm run check`.
3. Search the repository for real domains, email addresses, account IDs, database IDs, tokens, passwords, hashes, and secrets.
4. Confirm that example configuration contains only example values.
5. Explain what the application can and cannot do.
6. Explain that it receives mail only and cannot send or reply.
7. Explain that addresses on one domain visibly share that domain.
8. Explain that email text is stored in D1 without end to end encryption.
9. Stop and report if tests fail or unexpected secret material is found.

Do not install dependencies, run deployment commands, or access owner accounts during a read only audit unless the owner separately approves installation.

## Phase 2. Inventory Existing Domain Services

Before any DNS or nameserver change:

1. Ask the owner to sign in to the registrar through the official site.
2. Record all existing DNS records.
3. Identify website records, subdomain records, MX records, SPF records, DKIM records, DMARC records, and verification records.
4. Identify whether another provider currently receives mail for the domain.
5. Warn the owner that Cloudflare Email Routing replaces MX records and can interrupt existing mail.
6. Ask for explicit approval before continuing if existing mail or a production website is present.

Preserve existing records unless the owner explicitly approves a specific removal or replacement.

## Phase 3. Add the Domain to Cloudflare

With explicit owner approval:

1. Ask the owner to create or sign in to Cloudflare through the official site.
2. Add the domain to Cloudflare.
3. Choose the Free plan unless the owner chooses another plan.
4. Compare Cloudflare scanned DNS records with the registrar inventory.
5. Add missing records that are needed for existing services.
6. Record the two nameservers assigned by Cloudflare.
7. Show the owner the exact nameserver change that will be made.
8. Ask for explicit approval before changing nameservers at the registrar.

Changing nameservers moves DNS control to Cloudflare. It does not transfer domain ownership or registration.

## Phase 4. Change Nameservers and Verify

After explicit owner approval:

1. Replace the registrar nameservers with the two Cloudflare nameservers.
2. Wait until Cloudflare shows the domain as Active.
3. Verify public DNS for the root domain and important subdomains.
4. Verify any existing website still loads.
5. Verify important verification records still resolve.
6. Stop and report if a production service breaks.

Do not enable Email Routing until DNS is stable and the owner understands the MX change.

## Phase 5. Prepare the Local Project

1. Clone or download the repository into a clean folder.
2. Run `npm test` and `npm run check`.
3. Copy `wrangler.example.toml` to `wrangler.toml`.
4. Replace example values with the owner domain, main address, and inbox hostname.
5. Keep `ACCEPT_MODE` as `allowlist`.
6. Keep `ROUTING_MODE` as `root_catchall` for the recommended setup.
7. Set the owner approved retention period.
8. Confirm that `wrangler.toml` and secret files are ignored by Git.

Never commit owner configuration, account IDs, database IDs, passwords, hashes, setup codes, session secrets, or tokens.

## Phase 6. Create Cloudflare Resources

With explicit owner approval for deployment:

1. Sign in with Wrangler through the official browser flow.
2. Confirm the signed in Cloudflare account with the owner.
3. Create the D1 database named `private-tempmail-db`.
4. Put the returned database ID only in local `wrangler.toml`.
5. Apply migrations `0001`, `0002`, and `0003` to the remote D1 database.
6. Generate a strong random `SESSION_SECRET` locally and install it through the official Wrangler secret prompt without printing it in chat or the final report.
7. Generate a separate random setup code locally.
8. Install only the base64url SHA 256 hash of the setup code through the official Wrangler secret prompt as `SETUP_CODE_HASH`.
9. Deploy the Worker to the owner approved inbox hostname.
10. Verify that the setup page loads over HTTPS.

Do not print secrets in the final report. Do not store plain secrets in repository files, chat logs, issues, or commits.

## Phase 7. Owner Password Setup

1. Give the owner the inbox hostname.
2. Let the owner enter the setup code and create the first password in the web page.
3. Confirm that the owner can sign in.
4. Delete the Worker secret named `SETUP_CODE_HASH` after setup succeeds.
5. Confirm that setup cannot be run again.

The agent must not choose, receive, store, or repeat the owner inbox password.

## Phase 8. Enable Email Routing

Ask for separate explicit approval because this step changes MX records.

After approval:

1. Open Email Routing for the domain in Cloudflare.
2. Enable Email Routing.
3. Let Cloudflare add the required MX, SPF, and DKIM records.
4. Open the routing rules.
5. Edit the catch all rule.
6. Choose Send to a Worker.
7. Select the Private Temp Mail Worker.
8. Enable the catch all rule.
9. Verify that the catch all rule is Active.
10. Verify public MX records point to Cloudflare.

The Worker must still reject mail for addresses that the owner has not created and addresses that the owner has retired.

## Phase 9. Verification Checklist

Verify and report each item.

• The inbox loads over HTTPS.
• The owner can sign in.
• A newly created address receives external test mail.
• Opening an unread message marks it as read.
• A one time code in a test message is detected.
• Mail to an address that was never created is rejected.
• Mail to a retired address is rejected.
• A retired address cannot be created again.
• Pagination works with more than 10 messages when enough test data exists.
• Select mode can mark messages as read and delete selected messages.
• The recipient address appears below the sender address on mobile.
• Existing website and important subdomains still work.
• No owner secret or private configuration was committed.

Do not claim a check passed unless it was actually observed.

## Phase 10. Recommended Cloudflare Security Profile

Ask before each account level change. After owner approval, apply and verify the same security profile used for the reference installation, replacing example values with owner values.

### Transport security

• Enable Always Use HTTPS.
• Set minimum TLS to version 1.2 or newer.
• Confirm that the inbox certificate is active.
• Confirm that HTTP requests to the inbox redirect to HTTPS.
• Keep `workers_dev = false` and `preview_urls = false`.
• Expose the inbox only through the owner custom domain.

### Login rate limiting

Create and verify one active rule named `Private Temp Mail Login Guard`.

• Hostname equals the owner inbox hostname.
• Path equals `/api/login`.
• Method equals `POST`.
• Count by client IP address.
• Limit 20 requests in 10 seconds.
• Action is Block.
• Block duration is 10 seconds.

Confirm that the rule does not match ordinary page views, inbox reading, address creation, or incoming email.

### Email authentication

• Verify Cloudflare Email Routing MX, SPF, and DKIM records in public DNS.
• If the domain only receives mail and has no legitimate sending service, add `_dmarc` TXT value `v=DMARC1; p=reject; adkim=s; aspf=s`.
• If legitimate sending exists, verify SPF and DKIM alignment first and ask the owner before choosing a DMARC policy.
• Keep catch all pointed only to the Private Temp Mail Worker.
• Do not add extra destination addresses without explicit owner approval.

### Account and deployment access

• Turn off public OAuth application access if the owner does not need it.
• Review existing authorized applications separately because turning off public access may not disconnect them.
• Review Cloudflare members, sessions, API tokens, and authorized applications.
• Narrow or revoke Wrangler access after deployment when it is no longer needed.
• Recommend two step verification and unique passwords for Cloudflare, the registrar, the main email account, and the inbox.
• Keep Worker observability logs disabled by default.
• Confirm that `SETUP_CODE_HASH` was deleted after setup.

Do not automatically enable Bot Fight Mode. It was not part of the reference profile and can affect legitimate access.

Do not automatically change DNSSEC, transfer locks, domain renewal, payment methods, recovery email, account ownership, or registrar security settings. Those changes need separate explicit owner approval.

## Stop Conditions

Stop and ask the owner when:

• Existing email would be interrupted.
• Existing DNS records are unclear.
• Cloudflare scanned records differ from registrar records.
• The signed in Cloudflare account is uncertain.
• A command asks for a password, token, or verification code in chat.
• Tests fail.
• A migration or deployment result is uncertain.
• A step would delete DNS records, mail, database data, or account access.
• The owner has not approved nameserver, MX, Email Routing, billing, renewal, or security changes.

## Final Report

Report only verified facts.

• Domain status in Cloudflare.
• Inbox hostname.
• Worker deployment status.
• D1 migration status.
• Email Routing and catch all status.
• Tests and live checks that passed.
• Checks that could not be completed.
• Remaining owner decisions.
• Whether Wrangler access remains connected.

Never include passwords, setup codes, session secrets, API tokens, recovery codes, private email contents, or one time codes in the report.

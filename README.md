# Private Temp Mail

A private receive only inbox for email addresses on your own domain.

Create addresses such as `shop.one@example.com` and `signup.two@example.com`, receive mail and one time codes in one password protected inbox, then retire an address when you no longer need it.

## Features

• Many addresses on one domain with one login.
• Address labels, filters, and search.
• One time code detection with a copy button.
• Select mode for bulk read and delete actions.
• Safe text email display. Sender HTML is never executed.
• Default email retention of 30 days.
• Receive only. Sending and replying are not supported.

## Built With

• Cloudflare Workers
• Cloudflare Email Routing
• Cloudflare D1

## Start Here

You need your own domain and your own Cloudflare account. This repository does not include a domain, account, database, password, or secret.

Read the [full installation guide](docs/INSTALLATION.md) before changing DNS or enabling Email Routing.

Installing with an AI agent? Ask the agent to read [AGENTS.md](AGENTS.md) first.

## Security Notes

Addresses must be created before use. Mail to uncreated or retired addresses is rejected. Email is stored in D1 without end to end encryption, so protect the Cloudflare account, registrar account, main email account, devices, and inbox password.

## License

MIT. See [LICENSE](LICENSE).

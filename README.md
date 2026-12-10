# Dayli

Simple reminders, to-dos and notes for your iPhone home screen.

- `public/`: the website (app, icons, offline support)
- `wrangler.jsonc`: tells Cloudflare Workers to serve the `public` folder

Cloudflare: Workers & Pages → Create application → Import a repository → pick this repo.
Project name must be `dayli` (same as in wrangler.jsonc). Build command: empty. Deploy command: `npx wrangler deploy`.

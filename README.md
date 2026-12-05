# Coloured Book

A Facebook-style community app for following the Coloured Conscious: accounts, follow, posts, likes, comments.
Runs entirely on Cloudflare (Workers + D1). Frontend: `public/index.html`. API: `src/index.js`.

## Deploy
1. Install Wrangler and log in: `npm i -g wrangler && wrangler login`
2. Create the database: `wrangler d1 create coloured-book`, then paste the `database_id` it prints into `wrangler.toml`.
3. Create the tables: `wrangler d1 execute coloured-book --remote --file=schema.sql`
4. Deploy: `wrangler deploy`
5. Open the web address it prints and **sign up first**: the first account becomes the author page, "The Coloured Conscious".

To deploy from GitHub instead, push this folder to a repo and connect it under Workers & Pages in Cloudflare.

## Before you invite followers
- Add a privacy notice and consent text (POPIA applies, you store people's names and passwords).
- Add rate limiting (Cloudflare dashboard, Security) and a way to report abusive posts.
- Image uploads (R2), notifications and direct messages are the next phase.

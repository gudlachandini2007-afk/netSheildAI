# ShieldX — NetShield AI

## Run in VS Code

```bash
npm install
npm run dev
```

Open `http://localhost:3000` for the ShieldX dashboard and `http://localhost:3000/portal` for Apex Trust Bank.
Copy `.env.example` to `.env` for local environment settings. Set the demo bank passwords there if you want to use the staff portals. Configure SMTP/SMS settings only if live delivery is required. Do not commit `.env`.

## Deploy Netlify frontend with a Render backend

Netlify serves the built frontend; it does not run this app's Express API. Deploy the same GitHub repository as a **Web Service** on Render for the backend:

- Build command: `npm ci --include=dev && npm run build`
- Start command: `npm start`
- Set `NODE_ENV` to `production`.
- Set `ALLOWED_ORIGINS` to the exact Netlify site origin, for example `https://netsheildai.netlify.app`. If your site has a different URL, use that instead.
- Set `BANK_STAFF_PASSWORD`, `BANK_WIRE_PASSWORD`, and `BANK_ADMIN_PASSWORD` as Render environment variables if you use the staff portals.

After Render creates the service, set `VITE_API_BASE_URL` in the Netlify site's environment variables to the Render service URL, without a trailing slash, then trigger a new Netlify deploy. The frontend uses this URL for all `/api/...` requests. Keep `VITE_API_BASE_URL` blank for local development.

The app currently stores demo data in local JSON files. On a hosted service, that data may be lost when the service restarts or is redeployed; use persistent storage before relying on it. This project is a prototype and should not store real banking or personal data.

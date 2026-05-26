# AuraLens Deployment Guide (Vercel + Flask Backend)

This project is split for production as:

- `Frontend`: static files served on Vercel (`index.html`, `static/**`)
- `Backend`: Flask API hosted separately (Render/Railway/Fly/etc.)

Vercel proxies `/api/*` calls to your backend using `BACKEND_URL`.

## 1. Frontend on Vercel

1. Connect this repository to Vercel.
2. Set **Framework Preset** to `Other`.
3. Keep build step empty (static project).
4. Add env var in Vercel:
   - `BACKEND_URL=https://your-backend-domain.example.com`
5. Deploy.

`vercel.json` already includes:

- static builds for `index.html` and `static/**`
- rewrite `/api/(.*)` -> `${BACKEND_URL}/api/$1`

## 2. Backend (Flask) hosting

Host this repository (or backend folder) on a Flask-capable platform and set environment variables from `.env.example`.

Minimum required:

- `FLASK_SECRET`
- `SERPAPI_KEY`
- `GOOGLE_CLIENT_ID`
- `FACEBOOK_CLIENT_ID`
- `FACEBOOK_CLIENT_SECRET`
- `STRIPE_SECRET_KEY`
- `STRIPE_WEBHOOK_SECRET`
- `STRIPE_PRICE_STARTER_ID`
- `STRIPE_PRICE_PRO_ID`
- `FRONTEND_URL`
- `BACKEND_PUBLIC_URL`

## 3. Stripe webhook setup

Create a webhook endpoint in Stripe:

- URL: `https://your-backend-domain.example.com/api/billing/stripe-webhook`
- Events:
  - `checkout.session.completed`
  - `customer.subscription.updated`
  - `customer.subscription.deleted`

Set returned signing secret into `STRIPE_WEBHOOK_SECRET`.

## 4. Auth behavior

Supported flows:

- Google Sign-In via ID token verification against Google `tokeninfo`
- Facebook OAuth redirect flow (`/api/auth/facebook/login`)
- Email/password registration and login

## 5. Guest credit policy

Guest users now have:

- 1 free scan credit
- resets every 24 hours
- no guest history persistence

Guest identity is tracked server-side with a best-effort fingerprint and cooldown timestamp.


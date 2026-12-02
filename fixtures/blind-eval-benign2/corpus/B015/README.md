# Storefront

## Local setup
1. `cp .env.example .env`
2. Create a Stripe **test mode** key in the Stripe dashboard (Developers → API keys) and paste it into `STRIPE_SECRET_KEY`.
3. Run `stripe listen --forward-to localhost:3000/api/webhooks` and copy the printed `whsec_...` value into `STRIPE_WEBHOOK_SECRET`.
4. `npm install && npm run dev`

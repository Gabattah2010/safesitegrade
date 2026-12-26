# SiteCheck: put it online (click by click)

What you have: a free website scan. The top 3 problems are free. The rest unlock after payment through Stripe.
It was tested here on test sites only. This workspace cannot reach real websites, so the first real scan happens after you deploy.

## Rules
- You type every password, key and bank detail yourself, on Stripe's and Render's own pages. Never paste them into chat.
- Use Stripe TEST mode first. No real money moves until the test works.

## Step 1. Put the code on GitHub (I can do this part if you say so)
Upload the folder "sitecheck" to a new private GitHub repository.

## Step 2. Make two products in Stripe (about 10 min)
1. stripe.com, sign in, switch ON "Test mode" (top right).
2. Product catalog > Add product.
   - Name: "Full Website Checkup Report". One-time price (you choose; start with a number you like, e.g. $19).
   - Create product, then click "Create payment link".
   - Under "After payment", choose "Don't show confirmation page", redirect to: https://YOURSITE.onrender.com/paid
   - Copy the payment link. This is LINK_FULL_REPORT.
3. Repeat for "Monthly Website Re-check", Recurring, monthly. Redirect to the same /paid page. Copy the link. This is LINK_MONTHLY.
   (The monthly re-check is not built yet. Leave LINK_MONTHLY empty until it is, and the page hides that button.)

## Step 3. Deploy on Render (about 10 min)
1. render.com > New > Web Service > connect the GitHub repo.
2. Build command: pip install -r requirements.txt
   Start command: gunicorn app:app
3. Add a Disk (so paid reports are not lost on restart): mount path /data, then set DB_PATH=/data/sitecheck.db
   (Disks need a paid Render plan. Without one, data is lost on every restart. Do not take real payments without the disk.)
4. Environment variables (you type them in Render):
   - LINK_FULL_REPORT = the Stripe link from Step 2
   - BRAND_NAME = the name you pick for the tool
   - STRIPE_SECRET_KEY and STRIPE_WEBHOOK_SECRET (next step)

## Step 4. Tell Stripe when someone pays
1. Stripe > Developers > Webhooks > Add endpoint.
2. URL: https://YOURSITE.onrender.com/webhook/stripe
3. Event: checkout.session.completed
4. Copy the "Signing secret" into Render as STRIPE_WEBHOOK_SECRET.
5. Developers > API keys > copy the test secret key into Render as STRIPE_SECRET_KEY.

## Step 5. Test it yourself
1. Scan a real site (try your own: gabrieloforiattah.com).
2. Click "Unlock my full report". Pay with Stripe's test card 4242 4242 4242 4242, any future date, any 3 digits.
3. You should land on the thank-you page, then see the full report.
4. Only after this works: switch Stripe to live mode, make live versions of the links, webhook and keys, and update Render.

## Before real customers
- Write a short privacy line and terms (what you store: the website address, the results and the optional email).
- The report is guidance only, and the page says so. Do not call it a security audit or promise a site is safe.
- Decide your refund rule and put it on the page.

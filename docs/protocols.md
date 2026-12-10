# Protocol references

Reviewed December 10, 2026. Only symmetric HMAC signing is implemented.

- Stripe: https://github.com/stripe/stripe-php/blob/master/lib/WebhookSignature.php
- GitHub: https://docs.github.com/en/webhooks/using-webhooks/validating-webhook-deliveries
- Shopify: https://shopify.dev/docs/apps/build/webhooks/verify-deliveries
- Standard Webhooks: https://github.com/standard-webhooks/standard-webhooks/blob/main/spec/standard-webhooks.md
- Polar: https://www.npmjs.com/package/@polar-sh/sdk (original UTF-8 and decoded Standard keys)
- Svix: https://docs.svix.com/receiving/verifying-payloads/how-manual
- Clerk: https://clerk.com/docs/guides/development/webhooks/overview
- Resend: https://resend.com/changelog/managing-webhooks-via-api
- GitLab: https://docs.gitlab.com/user/project/integrations/webhooks/
- Paystack: https://paystack.com/docs/payments/webhooks/ (current and legacy protocols)
- Flutterwave v4: https://flutterwavedoc.readme.io/v4.0/docs/webhooks
- Razorpay: https://hdfcbank-collectnow-docs.razorpay.com/webhooks/validate-test/
- Lemon Squeezy: https://docs.lemonsqueezy.com/help/webhooks/signing-requests
- Slack: https://docs.slack.dev/authentication/verifying-requests-from-slack/
- Linear: https://linear.app/developers/webhooks
- Paddle: https://developer.paddle.com/webhooks/about/signature-verification/

The adapter fixtures use independently generated Node HMAC values. They are not live provider deliveries or official SDK equivalence tests. Review exact account-specific signing settings before production.

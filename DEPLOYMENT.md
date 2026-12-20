# Polar Dashboard deployment

Frontend: GitHub Pages, main branch root. Intended host: https://polar.tmt11.com/
Worker: polar-api. Route: polar.tmt11.com/api/* (fail closed).
Verify proxied DNS, custom domain / existing frontend routing and HTTPS. No CNAME is added automatically because the user's domain routing is already configured.

## Deploy
Cloudflare dashboard > Workers & Pages > polar-api > Edit code.
Replace the default Worker module with the complete contents of worker.js and Deploy.
Do not deploy the frontend as Worker code. Keep the existing bindings and variables.

Required secrets: POLAR_CLIENT_ID, POLAR_CLIENT_SECRET.
Required text variables: POLAR_REDIRECT_URI (https://polar.tmt11.com/api/callback), TEAM_DOMAIN (HTTPS issuer without trailing path), POLICY_AUD (Access application audience), ALLOWED_EMAIL (single allowed identity).
Required KV binding: POLAR_TOKENS.

## Security and verification
Keep Access restricted to one email. Ensure the custom hostname and API route are protected by the appropriate Access application. A different application may issue a different audience; check configuration rather than disabling JWT validation. Disable workers.dev and preview URLs if unnecessary. Worker rejects other origins and verifies JWT signature, issuer, expiration, audience and email. No CORS access is provided. Tokens encrypted in KV with AES-GCM using a key derived from the Polar client secret. Rotating that secret requires reconnecting to Polar. KV is eventually consistent; refresh coordination is per isolate, so simultaneous refreshes across isolates can require reconnecting. This is a single-user initial implementation.
Do not log request query strings containing OAuth codes or response bodies containing health data. Review Cloudflare observability settings.

1. In a private browser without an Access session, open https://polar.tmt11.com/api/status. It must not return authenticated JSON; expect an Access login or 403.
2. In an authenticated browser, open the same URL. Expect {"connected":false}.
3. Open https://polar.tmt11.com/ and click Connect Polar. Authorize the requested read scopes. The callback returns to the dashboard. Status should report connected (KV propagation may take time).
4. Select a short date range and load data; compare with Polar Flow. Then try longer ranges.
5. Check browser network responses for no-store and ensure no tokens appear in browser responses.

The frontend splits long ranges into 14-day batches to bound Worker subrequests. Detailed sleep data is retrieved by date. Missing measurements are shown as missing, not fabricated. Only OAuth tokens are persisted. No dedicated fitness database or offline health data cache.

API reference: https://www.polar.com/polar-api-v4/
Live OAuth and data retrieval have not been tested until deployment and user authorisation.

## Daily step activity (v4)

The MCP tools include daily recorded step totals and coverage metadata. For a dashboard/API request, opt in with `/api/data?from=2026-12-01&to=2026-12-07&activity=true`. The current frontend does not request or plot this extra data by default. Existing requests keep their previous behavior.

1. Verify the AccessLink client is permitted to use `activity:read` in the Polar developer console (https://admin.polaraccesslink.com/).
2. Deploy the updated Worker while retaining all existing secrets, bindings, Access audiences and email restrictions. Confirm `/api/status` reports `2026-12-20-activity1`.
3. Click Connect Polar again (`/api/connect`) and authorize the additional read scope. An old OAuth token is not automatically granted this permission. Do not remove the existing scopes.
4. Open the authenticated API URL above and verify that `activity` contains dates with `steps`, `recordedMinutes`, `sampleCount`, `deviceCount`, `status`, and `source`. Compare several days (including a training day and a non-training day) with Polar Flow. Check `errors.activity` if access fails; the other data categories should still be returned.
5. Test the existing MCP `get_health_data` and `get_health_summary` tools on the same short range. Refresh/reconnect the ChatGPT app if its tool descriptions are cached. No new MCP tool or input argument is required.

The v4 API returns timestamped per-device step buckets; the Worker adds nonoverlapping samples. Identical duplicate buckets from the same device are deduplicated; conflicting or overlapping samples are marked unavailable rather than summing multiple devices. Missing samples/days are not zero, and valid samples can represent partial days. Polar steps include training and other activity. The daily activity goal percentage, calories, and steps excluding training are not calculated. Data is still not persisted beyond the access token.

Run the local parser and mocked API checks with `node tests/activity.test.mjs`. Real OAuth and comparison against Polar Flow remain necessary after deployment.

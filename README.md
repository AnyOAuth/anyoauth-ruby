# anyoauth-sdk

Google and GitHub login for your app. [Quickstart](https://anyoauth.com/docs/) · [Frontend integrations](https://anyoauth.com/docs/frontend-integrations/) · [Custom integration](https://anyoauth.com/docs/custom-integration/)

## Install

Run `gem build anyoauth-sdk.gemspec` in the current checkout, then install the resulting gem. Require `anyoauth`.

The new helpers are in the updated source; initial published `0.1.0` packages predate them. Registry publication and GitHub source distribution are separate steps.

## Custom backend integration

Register your exact callback and keep credentials on your backend. This SDK exposes the two manual methods; the managed router currently ships in the Node SDK.

### Start login

```ruby
require "anyoauth"

client = AnyOAuth::Client.new(ENV.fetch("ANYOAUTH_CLIENT_ID", "YOUR_CLIENT_ID"), ENV.fetch("ANYOAUTH_CLIENT_SECRET", "YOUR_CLIENT_SECRET"), ENV.fetch("ANYOAUTH_API_ORIGIN", "https://api.anyoauth.com"))

# After this call, save loginAttempt in the browser-bound server session, persist it, then redirect to url.
login = client.start_login({"provider" => "google", "redirectUri" => ENV.fetch("ANYOAUTH_REDIRECT_URI", "https://your-app.example/auth/callback")})
```

Save `loginAttempt` in the initiating browser's server session, persist it, then redirect to `url`.

### Complete login

```ruby
require "anyoauth"

client = AnyOAuth::Client.new(ENV.fetch("ANYOAUTH_CLIENT_ID", "YOUR_CLIENT_ID"), ENV.fetch("ANYOAUTH_CLIENT_SECRET", "YOUR_CLIENT_SECRET"), ENV.fetch("ANYOAUTH_API_ORIGIN", "https://api.anyoauth.com"))

# Inside your callback route: session is the initiating browser's server-side session.
# pendingLogin is the loginAttempt you saved before redirecting. Reject a missing session/attempt.
result = client.complete_login({"loginAttempt" => session["pendingLogin"]})
```

Here `session.pendingLogin` (or its language equivalent) is the saved attempt, not a global value. Keep it for `pending`; clear it for terminal results. Only `succeeded` with `profile` creates your application's session. Use `profile.subject` as the user key, rotate your session ID, and destroy that session on logout. Names and emails may be null.

Attempts expire in ten minutes and terminal results are one-time. On an uncertain retrieval failure, start again rather than automatically retrying. [Custom integration guide](https://anyoauth.com/docs/custom-integration/).

## Reference and compatibility

[sdk.json](sdk.json) defines public methods, inputs, outputs and supported managed integrations. [schema.json](schema.json) contains HTTP and SDK models. Field names stay camelCase; methods use the language's normal casing. Existing SDK methods and HTTP payloads remain compatible.

- `start_login`
- `complete_login`
- `get_profile`
- `get_providers`
- `revoke_profile_token`
- `create_login_attempt`
- `create_login_url`
- `validate_login_callback`

## Verify

Run `node verify.mjs` with the native toolchain installed. Tests use local fixtures, not production credentials.

License: MIT.

## Source and releases

Repository: https://github.com/AnyOAuth/anyoauth-ruby

Initial source prerelease: https://github.com/AnyOAuth/anyoauth-ruby/releases/tag/v0.2.0. See the installation section for availability of the new API. Source is generated in the AnyOAuth monorepo; propose changes there so every language stays aligned. Registry publication and GitHub distribution are separate release steps.

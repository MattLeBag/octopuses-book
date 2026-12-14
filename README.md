# Octopuses – Underwater Wonders

One-page site plus `/buy`, deployed on Vercel from `main`.

## Password gate
`middleware.js` asks every visitor for a password before any page is shown (stays signed in for 30 days; `/__logout` signs out).

To change the password, run this with the new password and paste the two hashes into `middleware.js`:

```
node -e "const c=require('crypto'),h=s=>c.createHash('sha256').update(s).digest('hex'),p=process.argv[1];console.log('PASS_HASH',h(p));console.log('TOKEN_HASH',h(h('octo-session:'+p)))" "new-password-here"
```

To remove the gate, delete `middleware.js`.

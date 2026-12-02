# life-desk-probe

A throwaway Hermes Agent plugin that tests whether an approval gate can be enforced in code on a Hermes instance.
It has one **fake** action (`fake.send`) that only appends a line to a file in the plugin's own data folder.

- The model can only *propose* the fake action (`life_desk_propose`).
- A `pre_tool_call` hook blocks every tool not on a short allowlist (terminal, file writes, messaging, etc.).
- Execution happens only after the owner taps Approve on Telegram (or types `/ldapprove <id> <hash8>`), checked against
  the owner's Telegram user ID, expiry (24 h), single use, and a SHA-256 hash of the payload.
- Non-owner Telegram senders are dropped silently.

Configuration comes from environment variables (`LIFE_DESK_OWNER_TELEGRAM_ID`, `TELEGRAM_BOT_TOKEN`, `TELEGRAM_ALLOWED_USERS`); none are stored here.

**Warning:** once enabled, this plugin blocks the agent's own terminal and file tools. Use it only on a disposable test instance.

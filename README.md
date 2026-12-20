# schoolbell-web

School bell server for Linux with a web interface (Hungarian UI). Rust port + web migration of the
C# desktop "Csengető" app. The server plays the bells on **its own** sound output (Mon–Fri, at the
minutes in the active schedule); you manage everything from a browser.

Features: login (Argon2id passwords, sessions, CSRF protection, lockout after 5 failed logins),
schedules with **edit** and **copy**, delete with confirmation, activate, pause ("Szünet"), sound
library (upload MP3/WAV, preview in the browser, test-play on the server).

## Build and run

    sudo apt install libasound2-dev pkg-config     # build dependency
    cargo build --release
    ./target/release/schoolbell-web                # listens on 127.0.0.1:8080, data in ./data

On first start an `admin` user is created and its random password is printed **once** in the
terminal/journal. Change it with `schoolbell-web set-password admin`; add users the same way.

Options: `--data DIR`, `--listen ADDR`, `--tz ZONE` (default Europe/Budapest), `--secure-cookies`,
`--trust-proxy` (see `schoolbell-web help`).

## Moving your old schedules

    schoolbell-web import-xml schedule.xml --data /var/lib/schoolbell

Times and names are imported. The old sound files were Windows paths, so upload them on the *Hangok*
page and pick them in each schedule (*Szerkesztés*).

## Hosting

Do not expose it over plain HTTP: put it behind HTTPS. `deploy/Caddyfile` is a two-line reverse
proxy that gets a certificate automatically; `deploy/schoolbell.service` is a systemd unit (run with
`--secure-cookies --trust-proxy` behind the proxy). The service user needs access to the sound card
(`audio` group). Check with `aplay -l` that the server has an output device.

## Notes

- All users have the same rights (anyone who can log in can change everything).
- Sessions are in memory: restarting the server logs everyone out. "Szünet" also resets on restart.
- Data: `data.json`, `users.json` (mode 600) and `sounds/` in the data directory – back these up.

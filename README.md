# Home dashboard

A self-hosted dashboard for an old tablet or laptop: on a bedside table, a kitchen bench or a wall. One web page, no account, no subscription.

- Screens you design yourself on a 12 x 8 grid, with ready-made designs (Clean, Photo bar, Day planner, Flip clock, Home, Kitchen, Christmas, Family wall, Photo frame, Night clock, Music and more) and three styles: Boxes, Clean and Photo bar
- A greeting widget with your own rotating messages
- An old-style flip clock whose number cards flip over, in charcoal or cream, with or without seconds
- Clock, date, weather and forecast (Open-Meteo), tides, sun and moon, world clocks, countdowns (once or every year, in days or ticking to the second), notes
- Calendars from iCal links, and Google Calendar, Google Tasks and Gmail through your own Google Apps Script (read-only)
- A calendar with Day, Work week, Week and Month views you switch on the screen, like Teams or Outlook
- To-do and shopping lists you tick on the screen, or a list from Google Tasks that you change on your phone, and a kitchen timer
- Bright flat scenery backgrounds drawn in code (harbour by day, hills, beach, mountain lake, dunes, autumn, soft shapes, and a Christmas room with a flickering fire and a twinkling tree), each with matching box colours
- Photo frame background from uploaded photos or your Immich server
- Spotify Now playing with play, pause, skip, volume and speaker choice, plus YouTube and Spotify players (with big YouTube and Stremio buttons while nothing plays) and app buttons
- A Google TV remote: arrows, OK, Back, Home, volume, play and pause, power and app buttons (home server version)
- Screen loops, schedules, night dimming and custom CSS
- A touch-friendly Admin page

It runs two ways:

1. **Single file.** Open `home-dashboard.html` in Edge or Chrome. Settings and photos stay in that browser.
2. **Docker on a home server (recommended).** Settings and photos live on the server, every screen shows the same thing, and you change it from your phone or laptop at `/admin`. The server also reads Immich, Google and calendar links itself, so keys and private links stay on the server.

## Run it with Docker

1. Copy `.env.example` to `.env` and set `ADMIN_PIN` to 6 or more digits. Never commit `.env`.
2. Run `docker compose up -d --build`.
3. On the dashboard screen, open `http://<server-address>:9696/`. Enter the PIN once to set it up.
4. On your phone or laptop, open `http://<server-address>:9696/admin` to change screens, widgets, backgrounds and photos. Changes show on the dashboard within a few seconds.

Settings, photos and the Immich key are kept in the `dashboard-data` Docker volume. Back it up with your other volumes.

Without the PIN, a device can view the dashboard and tick list items, but it can't change settings, upload photos or see private links and keys. Admin unlocks with a cookie that lasts a year on that device. Use Advanced, Lock Admin on this device to remove it.

### Immich

In Immich, make an API key (Account Settings, API Keys). If your version offers permissions, tick only `asset.read`, `asset.view`, `album.read` and `search.read`. In Admin, Immich photos, enter an Immich address that works from the dashboard container, such as the server's home network address, or `http://immich-server:2283` if both containers share a Docker network. With the Docker version, Immich needs no CORS changes.

### Spotify

Spotify needs Premium and your own free developer app at developer.spotify.com/dashboard (Web API and Web Playback SDK). Spotify only accepts redirect addresses that start with `https://`, or `http://127.0.0.1:<port>` on the same machine. So the dashboard screen needs to open the dashboard from an https address:

- **A reverse proxy you already run** (Nginx Proxy Manager, Caddy, Traefik, or the one in front of Immich): add a host such as `dashboard.example.com` with a certificate, pointing to port 9696. Turn off response buffering for `/api/events` if your proxy buffers.
- **Nginx Proxy Manager**: Hosts, Proxy Hosts, Add Proxy Host. Domain: a name that points to your server, such as `dashboard.example.com`. Scheme `http`, forward to the server's address and port 9696 (or `home-dashboard` and port 8080 if both share a Docker network). On the SSL tab, request a Let's Encrypt certificate and tick Force SSL. If the name only points inside your home, use the DNS Challenge. If it's reachable from the internet, add an Access List that allows only your home network, because anyone with the address could otherwise see the dashboard.
- **Tailscale**, if you use it on the server and the dashboard device: `tailscale serve --bg 9696` gives an `https://<machine>.<tailnet>.ts.net` address.

Then register that address with a trailing slash, for example `https://dashboard.example.com/`, as the Redirect URI. Admin, Spotify shows the exact address to copy. Sign in on the dashboard device itself. The Spotify sign-in stays in that browser.

Spotify's 2026 rules limit personal developer apps to five listed users, and sign-ins last six months. Some people report that the in-browser speaker part (Web Playback SDK) doesn't connect for apps in development mode. Controlling Spotify on your phone, computer or other speakers works either way.

### Google TV remote

The TV remote widget controls a Google TV or Android TV on your home network, the same way the Google TV app on a phone does. The server talks to the TV, so it only works with the Docker version, and only on devices unlocked with the Admin PIN.

1. On the TV, find its IP address in Settings, Network and Internet. Reserve that address for the TV in your router so it doesn't change.
2. In Admin, Google TV remote, type the address and press Start pairing. The TV shows a 6-character code. Type it and press Pair.
3. Add a TV remote widget to a screen. Change its volume, media and app buttons in its settings.

The server needs to reach the TV on ports 6466 and 6467. Docker's usual network can reach devices on your home network, so most setups need no change. The pairing certificate is made on the server and kept in the `dashboard-data` volume (`tv.json`). Forget this TV in Admin removes it.

### Google Calendar and Gmail

Admin, Google gives you a script to paste into Google Apps Script and deploy as a web app. With Docker, the server calls it, so the link and its key never reach devices without the PIN.

## Single-file version

Download `home-dashboard.html` (also served at `/download` by the Docker version) and open it full screen with F11. Live calendars, Immich and Spotify have limits in this mode, which Admin explains.

## Files

- `home-dashboard.html`: the whole dashboard page
- `server.js`: the Docker server (Node 20+, no dependencies)
- `tv-remote.js`: the Google TV remote protocol, used by the server
- `Dockerfile`, `docker-compose.yml`, `.env.example`

## Notes

There's no licence file yet. Add one if you want others to reuse the code.

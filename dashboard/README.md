# Triage dashboard (React + TypeScript)

Source for a small analyst dashboard that talks to the Python REST API:
verdict/status statistics, top sender domains, a case queue sorted by
risk score, and a findings panel that shows exactly why each score was
given (all URLs rendered defanged).

> Honest note: this dashboard source is **not compiled or bundled in this
> repository** and `node_modules` is not committed. To run it locally:
> start the API (`python -m phishing_analyser serve`), then
> `npm install && npm run dev` in this folder. Vite proxies `/api` to
> the Python service on port 8765.

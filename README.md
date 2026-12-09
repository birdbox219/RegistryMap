# Windows Registry Atlas

Explore the Windows Registry through a synchronized tree, map, field guide, and value inspector. Offline Case opens binary Windows Registry hives in the browser and displays decoded values alongside their original file offsets and bytes.

## Run locally

Serve the ready-to-run site in `dist/`.

```sh
python -m http.server 8000 --directory dist
```

Open http://localhost:8000. Choose **Offline case** and then **Sample case** to try the bundled synthetic hives. **Open hives** opens your own REGF 1.3–1.5 files read-only. Case data stays in the browser session. A hive with mismatched sequence numbers is shown as **Base hive only**.

## Rebuild the case assets

```sh
npm ci
npm run build:case
```

`src/` contains the hive reader, worker, hash library, and synthetic samples. `dist/` is the deployable website. The static build bundles the worker and sample data so file analysis can run locally after the page loads.

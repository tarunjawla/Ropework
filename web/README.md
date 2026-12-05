# Web lab

The "break it" lab in a browser. It runs the real Ropework code, compiled to WebAssembly,
in a background worker. Nothing is sent anywhere.

```bash
web/build.sh
python3 -m http.server --directory web
```

Then open http://localhost:8000. The page must be served, not opened as a file, because
browsers block WebAssembly workers on `file://` pages.

The [Web lab workflow](../.github/workflows/pages.yml) publishes it to GitHub Pages.
